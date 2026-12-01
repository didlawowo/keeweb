#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use vault_protocol::{
    decode_request, decode_response, FrameKind, Operation, Request, RequestIds, VERSION,
};

fuzz_target!(|data: &[u8]| {
    for kind in [FrameKind::Ipc, FrameKind::NativeRequest] {
        let _ = decode_request(kind, data);
        let mut ids = RequestIds::default();
        let _ = ids.decode(kind, data);
        let _ = ids.decode(kind, data);
    }
    let request = Request {
        v: VERSION,
        id: "synthetic".into(),
        operation: Operation::Status,
    };
    for kind in [FrameKind::Ipc, FrameKind::NativeResponse] {
        let _ = decode_response(kind, &request, data);
    }
    if let Some(prefix) = data.get(..4).and_then(|bytes| bytes.try_into().ok()) {
        for kind in [
            FrameKind::Ipc,
            FrameKind::NativeRequest,
            FrameKind::NativeResponse,
        ] {
            let _ = kind.decode_length(prefix);
        }
    }
});
