#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // T1 provides serde_json but not the typed IPC decoder yet.
    // Replace this boundary with the real vault-protocol decoder after T7.
    let _ = serde_json::from_slice::<serde_json::Value>(data);
});
