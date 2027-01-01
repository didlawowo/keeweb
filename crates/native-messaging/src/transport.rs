//! Shared local transport helpers. No vault access.
use std::io::{self, Read, Write};
use vault_protocol::{ErrorCode, FrameKind};

pub(crate) fn read_frame(
    reader: &mut impl Read,
    kind: FrameKind,
) -> Result<Option<Vec<u8>>, ErrorCode> {
    let mut prefix = [0; 4];
    loop {
        match reader.read(&mut prefix[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(io_code(error)),
        }
    }
    reader.read_exact(&mut prefix[1..]).map_err(io_code)?;
    let len = kind.decode_length(prefix)?;
    let mut bytes = vec![0; len];
    reader.read_exact(&mut bytes).map_err(io_code)?;
    Ok(Some(bytes))
}

pub(crate) fn write_frame(
    writer: &mut impl Write,
    kind: FrameKind,
    bytes: &[u8],
) -> Result<(), ErrorCode> {
    let prefix = kind.encode_length(bytes.len())?;
    writer.write_all(&prefix).map_err(io_code)?;
    writer.write_all(bytes).map_err(io_code)?;
    writer.flush().map_err(io_code)
}

pub(crate) fn io_code(error: io::Error) -> ErrorCode {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ErrorCode::Timeout,
        _ => ErrorCode::Invalid,
    }
}

fn canonical_extension_origin(value: &str) -> Option<&str> {
    let id = value.strip_prefix("chrome-extension://")?;
    let id = id.strip_suffix('/').unwrap_or(id);
    (id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte))).then_some(id)
}

pub(crate) fn allowed_origin(origin: &str, configured: &str) -> bool {
    match (
        canonical_extension_origin(origin),
        canonical_extension_origin(configured),
    ) {
        (Some(origin), Some(configured)) => origin == configured,
        _ => false,
    }
}

#[cfg(unix)]
pub(crate) mod local {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use vault_security::pairing::{PairingToken, TOKEN_BYTES};

    pub(crate) fn socket_path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                if cfg!(target_os = "macos") {
                    std::env::var_os("HOME")
                        .map(PathBuf::from)
                        .map(|home| home.join("Library/Application Support"))
                } else {
                    None
                }
            })?;
        base.is_absolute().then(|| base.join("keeweb/ipc.sock"))
    }

    /// The secret is provisioned explicitly by the owner through the OS store.
    /// No environment-variable or plaintext-file fallback.
    pub(crate) fn token(deadline: Instant) -> Result<PairingToken, ErrorCode> {
        let mut command = if cfg!(target_os = "macos") {
            let mut command = Command::new("/usr/bin/security");
            command.args([
                "find-generic-password",
                "-s",
                "com.dc-tech.keeweb.ipc",
                "-w",
            ]);
            command
        } else {
            let mut command = Command::new("/usr/bin/secret-tool");
            command.args([
                "lookup",
                "application",
                "com.dc-tech.keeweb",
                "purpose",
                "ipc",
            ]);
            command
        };
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| ErrorCode::Unauthenticated)?;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ErrorCode::Timeout);
                }
            }
        }
        let output = child.wait_with_output().map_err(io_code)?;
        let bytes = vault_security::secrets::SecretBytes::new(output.stdout);
        if output.status.success() {
            parse_token(bytes.expose_secret())
        } else {
            Err(ErrorCode::Unauthenticated)
        }
    }

    fn parse_token(bytes: &[u8]) -> Result<PairingToken, ErrorCode> {
        let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
        if bytes.len() != TOKEN_BYTES * 2 {
            return Err(ErrorCode::Unauthenticated);
        }
        let mut decoded = [0; TOKEN_BYTES];
        for (index, pair) in bytes.chunks_exact(2).enumerate() {
            let high = char::from(pair[0]).to_digit(16);
            let low = char::from(pair[1]).to_digit(16);
            let (Some(high), Some(low)) = (high, low) else {
                decoded.fill(0);
                return Err(ErrorCode::Unauthenticated);
            };
            decoded[index] = ((high << 4) | low) as u8;
        }
        let token = PairingToken::from_secret(decoded.into());
        decoded.fill(0);
        Ok(token)
    }

    pub(crate) struct Deadline {
        pub(crate) stream: UnixStream,
        pub(crate) until: Instant,
    }

    impl Deadline {
        fn remaining(&self) -> io::Result<Duration> {
            let remaining = self.until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                Err(io::ErrorKind::TimedOut.into())
            } else {
                Ok(remaining)
            }
        }
    }

    impl Read for Deadline {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.stream.set_read_timeout(Some(self.remaining()?))?;
            self.stream.read(bytes)
        }
    }

    impl Write for Deadline {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.stream.set_write_timeout(Some(self.remaining()?))?;
            self.stream.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.stream.flush()
        }
    }
}
