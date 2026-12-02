//! Local-only IPC. Authentication preface is separate from the v1 JSON codec.
#[path = "../../../crates/native-messaging/src/transport.rs"]
#[cfg(unix)]
mod transport;

#[cfg(unix)]
mod unix {
    use super::transport::{self, local};
    use keeweb_desktop::{edit::FieldName, session::Session};
    use std::fs::{self, DirBuilder};
    use std::io::{Read, Write};
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };
    use std::time::{Duration, Instant};
    use tauri::{AppHandle, Manager};
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};
    use vault_core::EntryId;
    use vault_protocol::{
        decode_request, encode_response, EntrySummary, ErrorCode, FrameKind, Operation, Response,
        ResponsePayload, VaultState, RESPONSE_TIMEOUT, VERSION,
    };
    use vault_security::pairing::{Pairing, PairingToken, TOKEN_BYTES};
    use zeroize::{Zeroize, Zeroizing};

    pub struct Server {
        stop: Arc<AtomicBool>,
        path: Arc<SocketPath>,
    }

    impl Server {
        pub fn stop(&self) {
            self.stop.store(true, Ordering::Release);
            self.path.remove();
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn peer_uid(stream: UnixStream) -> std::io::Result<(UnixStream, u32)> {
        stream.set_nonblocking(true)?;
        let stream = tokio::net::UnixStream::from_std(stream)?;
        let uid = stream.peer_cred()?.uid();
        let stream = stream.into_std()?;
        stream.set_nonblocking(false)?;
        Ok((stream, uid))
    }

    fn private_directory(path: &Path, uid: u32) -> std::io::Result<()> {
        match DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o777 != 0o700 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    struct SocketPath {
        path: PathBuf,
        device: u64,
        inode: u64,
    }

    impl SocketPath {
        fn remove(&self) {
            // Do not unlink a replacement endpoint belonging to a later process.
            if fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
                metadata.file_type().is_socket()
                    && metadata.dev() == self.device
                    && metadata.ino() == self.inode
            }) {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    impl Drop for SocketPath {
        fn drop(&mut self) {
            self.remove();
        }
    }

    struct Rate {
        window: Instant,
        count: u32,
    }

    impl Rate {
        fn new() -> Self {
            Self {
                window: Instant::now(),
                count: 0,
            }
        }

        // There is exactly one configured extension origin. A connection
        // handles exactly one request; this bounds aggregate authenticated traffic.
        fn accept(&mut self, now: Instant) -> bool {
            if now.saturating_duration_since(self.window) >= Duration::from_secs(1) {
                self.window = now;
                self.count = 0;
            }
            if self.count >= 10 {
                return false;
            }
            self.count += 1;
            true
        }
    }

    pub fn start(app: AppHandle) -> std::io::Result<Server> {
        let path = local::socket_path().ok_or(std::io::ErrorKind::NotFound)?;
        let configured = std::env::var("KEEWEB_ALLOWED_ORIGIN").unwrap_or_default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?;
        let uid = {
            let _guard = runtime.enter();
            let (own, _other) = UnixStream::pair()?;
            peer_uid(own)?.1
        };
        let parent = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
        let base = parent.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
        let base_meta = fs::symlink_metadata(base)?;
        if !base_meta.is_dir() || base_meta.uid() != uid || base_meta.mode() & 0o022 != 0 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        private_directory(parent, uid)?;
        // Never unlink an existing endpoint: it may belong to a live instance.
        let listener = UnixListener::bind(&path)?;
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_socket() || metadata.uid() != uid {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        let path = Arc::new(SocketPath {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        });
        fs::set_permissions(&path.path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let cleanup = Arc::clone(&path);
        let _ = std::thread::Builder::new()
            .name("keeweb-ipc".into())
            .spawn(move || {
                let _guard = runtime.enter();
                let mut rate = Rate::new();
                let pending_dialog = Arc::new(AtomicBool::new(false));
                while !flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if let Ok((stream, peer)) = peer_uid(stream) {
                                let _ = serve_with(
                                    stream,
                                    peer == uid,
                                    &configured,
                                    local::token,
                                    |op, until| {
                                        if flag.load(Ordering::Acquire) {
                                            Err(ErrorCode::AppDown)
                                        } else if rate.accept(Instant::now()) {
                                            dispatch(&app, op, until, &pending_dialog)
                                        } else {
                                            Err(ErrorCode::RateLimited)
                                        }
                                    },
                                );
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
                cleanup.remove();
            })?;
        Ok(Server { stop, path })
    }

    fn authenticate(
        peer_verified: bool,
        origin: &str,
        configured: &str,
        pairing: &Pairing,
        candidate: &PairingToken,
    ) -> bool {
        transport::allowed_origin(origin, configured)
            & pairing.authenticate(peer_verified, candidate)
    }

    fn serve_with(
        stream: UnixStream,
        peer_verified: bool,
        configured: &str,
        lookup: impl FnOnce(Instant) -> Result<PairingToken, ErrorCode>,
        dispatch: impl FnOnce(&Operation, Instant) -> Result<ResponsePayload, ErrorCode>,
    ) -> Result<(), ErrorCode> {
        let until = Instant::now() + RESPONSE_TIMEOUT;
        let mut stream = local::Deadline { stream, until };
        let mut candidate = Zeroizing::new([0; TOKEN_BYTES]);
        stream
            .read_exact(&mut candidate[..])
            .map_err(transport::io_code)?;
        let candidate = PairingToken::from_secret(candidate);
        let origin = transport::read_frame(&mut stream, FrameKind::Ipc)?
            .ok_or(ErrorCode::Unauthenticated)?;
        let origin = std::str::from_utf8(&origin).map_err(|_| ErrorCode::Unauthenticated)?;
        let mut pairing = Pairing::default();
        if peer_verified && transport::allowed_origin(origin, configured) {
            if let Ok(token) = lookup(until) {
                pairing.replace(token);
            }
        }
        let authenticated = authenticate(peer_verified, origin, configured, &pairing, &candidate);
        stream
            .write_all(&[u8::from(authenticated)])
            .map_err(transport::io_code)?;
        if !authenticated {
            return Err(ErrorCode::Unauthenticated);
        }
        let bytes =
            transport::read_frame(&mut stream, FrameKind::Ipc)?.ok_or(ErrorCode::Invalid)?;
        let request = decode_request(FrameKind::Ipc, &bytes)?;
        let outcome = dispatch(&request.operation, until);
        let mut response = Response {
            v: VERSION,
            id: request.id.clone(),
            outcome,
        };
        let encoded = encode_response(FrameKind::Ipc, &request, &response);
        if let Ok(ResponsePayload::Reveal { username, password }) = &mut response.outcome {
            username.zeroize();
            password.zeroize();
        }
        let encoded = Zeroizing::new(match encoded {
            Ok(bytes) => bytes,
            Err(code) => {
                response.outcome = Err(code);
                encode_response(FrameKind::Ipc, &request, &response)?
            }
        });
        transport::write_frame(&mut stream, FrameKind::Ipc, &encoded)
    }

    fn origin(value: &str, exact: bool) -> Option<String> {
        let url = url::Url::parse(value).ok()?;
        if !matches!(url.scheme(), "https" | "http")
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return None;
        }
        if exact && (url.path() != "/" || url.query().is_some() || url.fragment().is_some()) {
            return None;
        }
        let canonical = url.origin().ascii_serialization();
        if exact && value != canonical && value.strip_suffix('/') != Some(canonical.as_str()) {
            return None;
        }
        Some(canonical)
    }

    fn entry_id(id: EntryId) -> String {
        id.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn matches(session: &mut Session, requested: &str) -> Result<Vec<EntrySummary>, ErrorCode> {
        session.require_open().map_err(|_| ErrorCode::Locked)?;
        let requested = origin(requested, true).ok_or(ErrorCode::Invalid)?;
        let mut result = Vec::new();
        for id in session.search("").map_err(|_| ErrorCode::Locked)? {
            let detail = session.entry_detail(id).map_err(|_| ErrorCode::Locked)?;
            let field = |name| {
                detail
                    .fields
                    .iter()
                    .find(|field| field.field == name && !field.protected)
                    .and_then(|field| field.value.as_deref())
            };
            if field(FieldName::Url)
                .and_then(|url| origin(url, false))
                .as_deref()
                == Some(requested.as_str())
            {
                result.push(EntrySummary {
                    id: entry_id(id),
                    title: field(FieldName::Title).unwrap_or_default().into(),
                    username: field(FieldName::UserName).unwrap_or_default().into(),
                });
            }
        }
        Ok(result)
    }

    fn parse_entry_id(value: &str) -> Option<EntryId> {
        if value.len() != 32 || !value.is_ascii() {
            return None;
        }
        let mut id = [0; 16];
        for (index, byte) in id.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
        }
        Some(id)
    }

    fn state(session: &mut Session) -> VaultState {
        session.expire(Instant::now());
        if session.is_active() {
            VaultState::Unlocked
        } else {
            VaultState::Locked
        }
    }

    fn dispatch_session(
        session: &mut Session,
        op: &Operation,
    ) -> Result<ResponsePayload, ErrorCode> {
        match op {
            Operation::Hello { .. } => Ok(ResponsePayload::Hello {
                app: "KeeWeb".into(),
                contract: VERSION,
                state: state(session),
            }),
            Operation::Status => Ok(ResponsePayload::Status {
                state: state(session),
                // Session deliberately does not expose a path or vault name.
                vault: String::new(),
            }),
            Operation::MatchOrigin { origin } => Ok(ResponsePayload::MatchOrigin {
                entries: matches(session, origin)?,
            }),
            Operation::Reveal { .. } => {
                session.require_open().map_err(|_| ErrorCode::Locked)?;
                Err(ErrorCode::ConsentRequired)
            }
            Operation::Lock => {
                session.lock(false).map_err(|_| ErrorCode::Denied)?;
                Ok(ResponsePayload::Lock)
            }
        }
    }

    fn dispatch(
        app: &AppHandle,
        op: &Operation,
        until: Instant,
        pending_dialog: &Arc<AtomicBool>,
    ) -> Result<ResponsePayload, ErrorCode> {
        if Instant::now() >= until {
            return Err(ErrorCode::Timeout);
        }
        let session = app.state::<Mutex<Session>>();
        if let Operation::Reveal { origin, entry_id } = op {
            // The snapshot is desktop-only and zeroizing. Compare it again
            // after consent so a changed vault/entry cannot substitute a secret.
            let (id, username, password) = {
                let mut session = session.try_lock().map_err(|_| ErrorCode::Timeout)?;
                let entries = matches(&mut session, origin)?;
                let entry = entries
                    .into_iter()
                    .find(|entry| &entry.id == entry_id)
                    .ok_or(ErrorCode::NotFound)?;
                let id = parse_entry_id(entry_id).ok_or(ErrorCode::Invalid)?;
                let password = session
                    .field(id, FieldName::Password)
                    .map_err(|_| ErrorCode::NotFound)?;
                (id, Zeroizing::new(entry.username), password)
            };
            // Never hold the session mutex while waiting for the GUI.
            let (sender, receiver) = std::sync::mpsc::sync_channel(1);
            let origin_label = self::origin(origin, true).ok_or(ErrorCode::Invalid)?;
            if pending_dialog
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(ErrorCode::RateLimited);
            }
            let pending = Arc::clone(pending_dialog);
            app.dialog()
                .message(format!(
                    "Allow KeeWeb to reveal credentials for {origin_label} (account: {})?",
                    username.escape_default()
                ))
                .title("KeeWeb")
                .buttons(MessageDialogButtons::OkCancel)
                .show(move |allowed| {
                    pending.store(false, Ordering::Release);
                    let _ = sender.send(allowed);
                });
            let allowed = receiver
                .recv_timeout(until.saturating_duration_since(Instant::now()))
                .map_err(|_| ErrorCode::Timeout)?;
            if !allowed {
                return Err(ErrorCode::Denied);
            }
            if Instant::now() >= until {
                return Err(ErrorCode::Timeout);
            }
            let mut session = session.try_lock().map_err(|_| ErrorCode::Timeout)?;
            let entries = matches(&mut session, origin)?;
            let entry = entries
                .iter()
                .find(|entry| &entry.id == entry_id)
                .ok_or(ErrorCode::Denied)?;
            let current = session
                .field(id, FieldName::Password)
                .map_err(|_| ErrorCode::Denied)?;
            if entry.username != *username || current.expose_secret() != password.expose_secret() {
                return Err(ErrorCode::Denied);
            }
            return Ok(ResponsePayload::Reveal {
                username: username.to_string(),
                password: password.expose_secret().clone(),
            });
        }
        let outcome = {
            let mut session = session.try_lock().map_err(|_| ErrorCode::Timeout)?;
            dispatch_session(&mut session, op)
        };
        if matches!(op, Operation::Lock) {
            let _ = app.run_on_main_thread({
                let app = app.clone();
                move || {
                    let clipboard = app.state::<Mutex<crate::clipboard::NativePolicy>>();
                    if let Ok(mut clipboard) = clipboard.try_lock() {
                        let _ = clipboard.tick(false);
                    };
                }
            });
        }
        outcome
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const ORIGIN: &str = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";

        fn token(byte: u8) -> PairingToken {
            PairingToken::from_secret(Zeroizing::new([byte; TOKEN_BYTES]))
        }

        #[test]
        fn requires_pairing_token_and_verified_os_peer() {
            let mut pairing = Pairing::default();
            assert!(!authenticate(true, ORIGIN, ORIGIN, &pairing, &token(1)));
            pairing.replace(token(1));
            assert!(!authenticate(true, ORIGIN, ORIGIN, &pairing, &token(2)));
            assert!(!authenticate(false, ORIGIN, ORIGIN, &pairing, &token(1)));
            assert!(!authenticate(true, "wrong", ORIGIN, &pairing, &token(1)));
            assert!(authenticate(true, ORIGIN, ORIGIN, &pairing, &token(1)));
        }

        #[test]
        fn locked_match_and_reveal_do_not_disclose_entries() {
            let mut session = Session::default();
            for op in [
                Operation::MatchOrigin {
                    origin: "https://example.com".into(),
                },
                Operation::Reveal {
                    origin: "https://example.com".into(),
                    entry_id: "synthetic".into(),
                },
            ] {
                assert!(matches!(
                    dispatch_session(&mut session, &op),
                    Err(ErrorCode::Locked)
                ));
            }
        }

        #[test]
        fn socket_refuses_unpaired_and_wrong_token_before_dispatch() {
            for stored in [None, Some(2)] {
                let (mut client, server) = UnixStream::pair().unwrap();
                let worker = std::thread::spawn(move || {
                    serve_with(
                        server,
                        true,
                        ORIGIN,
                        |_| stored.map(token).ok_or(ErrorCode::Unauthenticated),
                        |_, _| panic!("unauthenticated request reached dispatch"),
                    )
                });
                client.write_all(token(1).expose_secret()).unwrap();
                transport::write_frame(&mut client, FrameKind::Ipc, ORIGIN.as_bytes()).unwrap();
                let mut ack = [1];
                client.read_exact(&mut ack).unwrap();
                assert_eq!(ack, [0]);
                assert_eq!(worker.join().unwrap(), Err(ErrorCode::Unauthenticated));
            }
        }

        #[test]
        fn authenticated_socket_returns_exactly_one_locked_response() {
            use vault_protocol::{decode_response, encode_request, Request};

            let (mut client, server) = UnixStream::pair().unwrap();
            let worker = std::thread::spawn(move || {
                let mut session = Session::default();
                serve_with(
                    server,
                    true,
                    ORIGIN,
                    |_| Ok(token(1)),
                    |op, _| dispatch_session(&mut session, op),
                )
            });
            client.write_all(token(1).expose_secret()).unwrap();
            transport::write_frame(&mut client, FrameKind::Ipc, ORIGIN.as_bytes()).unwrap();
            let mut ack = [0];
            client.read_exact(&mut ack).unwrap();
            assert_eq!(ack, [1]);
            let request = Request {
                v: VERSION,
                id: "synthetic".into(),
                operation: Operation::MatchOrigin {
                    origin: "https://example.com".into(),
                },
            };
            let bytes = encode_request(FrameKind::Ipc, &request).unwrap();
            transport::write_frame(&mut client, FrameKind::Ipc, &bytes).unwrap();
            let bytes = transport::read_frame(&mut client, FrameKind::Ipc)
                .unwrap()
                .unwrap();
            let response = decode_response(FrameKind::Ipc, &request, &bytes).unwrap();
            assert!(matches!(response.outcome, Err(ErrorCode::Locked)));
            assert_eq!(worker.join().unwrap(), Ok(()));
            assert_eq!(
                transport::read_frame(&mut client, FrameKind::Ipc).unwrap(),
                None
            );
        }

        #[test]
        fn socket_pair_has_same_os_uid() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .unwrap();
            let _guard = runtime.enter();
            let (left, right) = UnixStream::pair().unwrap();
            assert_eq!(peer_uid(left).unwrap().1, peer_uid(right).unwrap().1);
        }

        #[test]
        fn rate_limit_resets_after_one_second() {
            let mut rate = Rate::new();
            let now = rate.window;
            for _ in 0..10 {
                assert!(rate.accept(now));
            }
            assert!(!rate.accept(now));
            assert!(rate.accept(now + Duration::from_secs(1)));
        }

        #[test]
        fn exact_origin_includes_scheme_and_port() {
            let requested = origin("https://example.com", true);
            assert_eq!(requested, origin("https://example.com/path", false));
            assert_ne!(requested, origin("https://other.example.com", true));
            assert_ne!(requested, origin("https://example.com:8443", true));
            assert_ne!(requested, origin("http://example.com", true));
            assert!(origin("https://example.com/path", true).is_none());
        }
    }
}

#[cfg(unix)]
pub use unix::{start, Server};
