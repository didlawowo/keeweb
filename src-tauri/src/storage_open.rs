//! Authenticate an exclusively leased encrypted snapshot. Key files are read
//! separately, with a hard bound and zeroized temporary storage.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use vault_core::{DatabaseKey, ReadError, ReadLimits, Vault};
use vault_storage::FileLease;
use zeroize::Zeroizing;

const MAX_KEYFILE_BYTES: u64 = 1024 * 1024;

fn read_keyfile(mut reader: impl Read) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader
        .by_ref()
        .take(MAX_KEYFILE_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|_| "invalid_input")?;
    if bytes.len() as u64 == MAX_KEYFILE_BYTES {
        let mut probe = Zeroizing::new([0_u8; 1]);
        match reader.read_exact(&mut *probe) {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
            _ => return Err("invalid_input"),
        }
    }
    Ok(bytes)
}

fn database_key(
    password: Option<&str>,
    key_path: Option<&Path>,
) -> Result<DatabaseKey, &'static str> {
    let mut key = DatabaseKey::new();
    if let Some(password) = password {
        key = key.with_password(password);
    }
    if let Some(path) = key_path {
        // Only the separately selected key file is opened here. Never use
        // metadata length as the bound: the reader also detects growth.
        if !fs::metadata(path).map_err(|_| "invalid_input")?.is_file() {
            return Err("invalid_input");
        }
        let file = File::open(path).map_err(|_| "invalid_input")?;
        if !file.metadata().map_err(|_| "invalid_input")?.is_file() {
            return Err("invalid_input");
        }
        let bytes = read_keyfile(file)?;
        key = key
            .with_keyfile(&mut bytes.as_slice())
            .map_err(|_| "invalid_input")?;
    }
    Ok(key)
}

fn storage_error(error: io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::WouldBlock => "locked",
        _ => "invalid_input",
    }
}

fn read_error(error: ReadError) -> &'static str {
    match error {
        // The core intentionally does not distinguish an invalid key from
        // authenticated data corruption. Keep that information redacted.
        ReadError::InvalidVault => "invalid_credentials",
        ReadError::ResourceLimit | ReadError::Io => "invalid_input",
        ReadError::MalformedHeader | ReadError::UnsupportedVersion => "invalid_vault",
    }
}

pub(crate) fn open(
    selected: &Path,
    key_path: Option<&Path>,
    password: Option<&str>,
) -> Result<(Vault, Box<dyn Send>), &'static str> {
    if key_path == Some(selected) {
        return Err("invalid_input");
    }
    let limits = ReadLimits::default();
    let max = u64::try_from(limits.max_file_bytes).map_err(|_| "invalid_input")?;
    let lease = FileLease::open_exclusive(selected, max).map_err(storage_error)?;
    let key = database_key(password, key_path)?;
    let vault = lease
        .with_bytes(|bytes| vault_core::read(bytes, key, &limits))
        .map_err(read_error)?;
    Ok((vault, Box::new(lease)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyfile_reader_enforces_actual_bytes_and_probes_only_one_extra() {
        let mut exact = io::repeat(7).take(MAX_KEYFILE_BYTES);
        assert_eq!(
            read_keyfile(&mut exact).unwrap().len() as u64,
            MAX_KEYFILE_BYTES
        );
        let mut large = io::repeat(7).take(MAX_KEYFILE_BYTES + 100);
        assert!(read_keyfile(&mut large).is_err());
        assert_eq!(large.limit(), 99);
    }
}
