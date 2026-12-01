#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use vault_core::{inspect_header, read, DatabaseKey, ReadLimits};

fuzz_target!(|data: &[u8]| {
    // Exercise the product boundary, including the header and KDF checks
    // added in T2. Bound expensive mutations to keep the smoke run short.
    let limits = ReadLimits {
        max_file_bytes: 64 * 1024,
        max_header_bytes: 64 * 1024,
        max_aes_rounds: 100_000,
        max_argon_memory_bytes: 1024 * 1024,
        max_argon_iterations: 2,
        max_argon_parallelism: 2,
        max_model_bytes: 1024 * 1024,
        max_model_items: 4096,
        max_depth: 32,
    };
    let _ = inspect_header(data, &limits);
    let _ = read(
        data,
        DatabaseKey::new().with_password("synthetic-fixture-only"),
        &limits,
    );
});
