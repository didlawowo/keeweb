#![no_main]
#![forbid(unsafe_code)]

use keepass::{Database, DatabaseKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // An empty key exercises version and malformed database parsing without
    // introducing a real credential. Errors are expected; panics are not.
    let _ = Database::get_version(&mut &data[..]);
    let _ = Database::parse(data, DatabaseKey::new());
});
