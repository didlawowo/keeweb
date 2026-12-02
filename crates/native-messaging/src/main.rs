//! Chrome Native Messaging host: only framing, authentication and relay.
#![forbid(unsafe_code)]

mod transport;

use std::io::{Read, Write};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use vault_protocol::{
    decode_request, encode_response, ErrorCode, FrameKind, Request, RequestIds, Response,
    ResponsePayload, VERSION,
};

fn serve(
    input: &mut impl Read,
    output: &mut impl Write,
    mut relay: impl FnMut(&Request) -> Result<ResponsePayload, ErrorCode>,
) -> Result<(), ErrorCode> {
    let mut ids = RequestIds::default();
    while let Some(bytes) = transport::read_frame(input, FrameKind::NativeRequest)? {
        let request = decode_request(FrameKind::NativeRequest, &bytes)?;
        let start = Instant::now();
        let outcome = ids.accept(&request).and_then(|_| relay(&request));
        let code = outcome.as_ref().err().map_or("OK", |code| code.as_str());
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |time| time.as_secs());
        eprintln!(
            "{{\"timestamp\":{},\"op\":\"{}\",\"code\":\"{}\",\"duration_ms\":{}}}",
            timestamp,
            request.operation.name(),
            code,
            start.elapsed().as_millis()
        );
        let mut response = Response {
            v: VERSION,
            id: request.id.clone(),
            outcome,
        };
        let encoded = match encode_response(FrameKind::NativeResponse, &request, &response) {
            Ok(bytes) => bytes,
            Err(code) => {
                response.outcome = Err(code);
                encode_response(FrameKind::NativeResponse, &request, &response)?
            }
        };
        transport::write_frame(output, FrameKind::NativeResponse, &encoded)?;
    }
    Ok(())
}

#[cfg(unix)]
fn relay(origin: &str, request: &Request) -> Result<ResponsePayload, ErrorCode> {
    use std::os::unix::net::UnixStream;
    use transport::local::{socket_path, token, Deadline};
    use vault_protocol::{decode_response, encode_request, RESPONSE_TIMEOUT};

    let until = Instant::now() + RESPONSE_TIMEOUT;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let path = socket_path().ok_or(ErrorCode::AppDown)?;
    let parent = path.parent().ok_or(ErrorCode::AppDown)?;
    let base = parent.parent().ok_or(ErrorCode::AppDown)?;
    let base = std::fs::symlink_metadata(base).map_err(|_| ErrorCode::AppDown)?;
    let directory = std::fs::symlink_metadata(parent).map_err(|_| ErrorCode::AppDown)?;
    let socket = std::fs::symlink_metadata(&path).map_err(|_| ErrorCode::AppDown)?;
    if !base.is_dir()
        || base.mode() & 0o022 != 0
        || !directory.is_dir()
        || directory.mode() & 0o777 != 0o700
        || !socket.file_type().is_socket()
        || socket.mode() & 0o777 != 0o600
        || directory.uid() != base.uid()
        || socket.uid() != directory.uid()
    {
        return Err(ErrorCode::Unauthenticated);
    }
    // Unix connect can block when the accept backlog fills. Bound the wait
    // and close a late stream when the receiver has gone away.
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .spawn(move || {
            let _ = sender.send(UnixStream::connect(path));
        })
        .map_err(|_| ErrorCode::Internal)?;
    let stream = receiver
        .recv_timeout(until.saturating_duration_since(Instant::now()))
        .map_err(|_| ErrorCode::Timeout)?
        .map_err(|_| ErrorCode::AppDown)?;
    let mut stream = Deadline { stream, until };
    let token = token(until)?;
    stream
        .write_all(token.expose_secret())
        .map_err(transport::io_code)?;
    transport::write_frame(&mut stream, FrameKind::Ipc, origin.as_bytes())?;
    let mut ack = [0];
    stream.read_exact(&mut ack).map_err(transport::io_code)?;
    if ack != [1] {
        return Err(ErrorCode::Unauthenticated);
    }
    let bytes = encode_request(FrameKind::Ipc, request)?;
    transport::write_frame(&mut stream, FrameKind::Ipc, &bytes)?;
    let bytes = transport::read_frame(&mut stream, FrameKind::Ipc)?.ok_or(ErrorCode::AppDown)?;
    decode_response(FrameKind::Ipc, request, &bytes)?.outcome
}

#[cfg(not(unix))]
fn relay(_origin: &str, _request: &Request) -> Result<ResponsePayload, ErrorCode> {
    Err(ErrorCode::AppDown)
}

fn main() -> ExitCode {
    let origin = std::env::args().nth(1).unwrap_or_default();
    let allowed = std::env::var("KEEWEB_ALLOWED_ORIGIN").unwrap_or_default();
    let verified = transport::allowed_origin(&origin, &allowed);
    match serve(
        &mut std::io::stdin().lock(),
        &mut std::io::stdout().lock(),
        |request| {
            if verified {
                relay(&origin, request)
            } else {
                Err(ErrorCode::Unauthenticated)
            }
        },
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => {
            eprintln!("{{\"op\":\"transport\",\"code\":\"{}\"}}", code.as_str());
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_protocol::{decode_response, encode_request, Operation};

    #[test]
    fn framing_uses_native_u32_and_rejects_truncation_and_oversize() {
        let mut output = Vec::new();
        transport::write_frame(&mut output, FrameKind::NativeRequest, b"abc").unwrap();
        assert_eq!(&output[..4], &3_u32.to_ne_bytes());
        assert_eq!(
            transport::read_frame(&mut &output[..], FrameKind::NativeRequest).unwrap(),
            Some(b"abc".to_vec())
        );
        assert_eq!(
            transport::read_frame(&mut &output[..2], FrameKind::NativeRequest),
            Err(ErrorCode::Invalid)
        );
        assert_eq!(
            transport::read_frame(&mut &output[..6], FrameKind::NativeRequest),
            Err(ErrorCode::Invalid)
        );
        let prefix = 65537_u32.to_ne_bytes();
        assert_eq!(
            transport::read_frame(&mut &prefix[..], FrameKind::NativeRequest),
            Err(ErrorCode::TooLarge)
        );
    }

    #[test]
    fn one_protocol_response_per_request_and_no_stdout_noise() {
        let mut input = Vec::new();
        let mut requests = Vec::new();
        for id in ["first", "second"] {
            let request = Request {
                v: VERSION,
                id: id.into(),
                operation: Operation::Status,
            };
            let bytes = encode_request(FrameKind::NativeRequest, &request).unwrap();
            transport::write_frame(&mut input, FrameKind::NativeRequest, &bytes).unwrap();
            requests.push(request);
        }
        let mut output = Vec::new();
        serve(&mut &input[..], &mut output, |_| Err(ErrorCode::AppDown)).unwrap();
        let mut reader = &output[..];
        for request in &requests {
            let bytes = transport::read_frame(&mut reader, FrameKind::NativeResponse)
                .unwrap()
                .unwrap();
            let response = decode_response(FrameKind::NativeResponse, request, &bytes).unwrap();
            assert!(matches!(response.outcome, Err(ErrorCode::AppDown)));
        }
        assert!(reader.is_empty());
    }

    #[test]
    fn exact_extension_origin() {
        let allowed = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
        assert!(transport::allowed_origin(allowed, allowed));
        assert!(!transport::allowed_origin("https://example.com", allowed));
        assert!(!transport::allowed_origin(&format!("{allowed}/"), allowed));
        assert!(!transport::allowed_origin("*", "*"));
    }
}
