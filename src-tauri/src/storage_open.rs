//! Authenticate an exclusively leased encrypted snapshot. Key files are read
//! separately, with a hard bound and zeroized temporary storage.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::SystemTime;

use vault_core::{
    DatabaseKey, KeepassWriter, ReadError, ReadLimits, Vault, VaultPatch, VaultWriter, WriteError,
};
use vault_storage::{replace_with, FileLease};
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

#[derive(PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
}

impl Stamp {
    fn read(path: &Path) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file() {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Ok(Self {
            len: metadata.len(),
            modified: metadata.modified()?,
            #[cfg(unix)]
            device: metadata.dev(),
            #[cfg(unix)]
            inode: metadata.ino(),
        })
    }

    fn matches(&self, path: &Path) -> bool {
        Self::read(path).is_ok_and(|current| current == *self)
    }
}

/// The lease owns the original encrypted bytes as well as the old file lock.
/// The DatabaseKey stays private to this session and is dropped with it.
pub(crate) struct Storage {
    lease: FileLease,
    key: DatabaseKey,
    stamp: Stamp,
    // Once a rename may have happened but could not be verified/released,
    // never replay the old journal against the old encrypted snapshot.
    uncertain: Option<&'static str>,
}

fn write_error(error: WriteError) -> &'static str {
    match error {
        WriteError::XmlLoss(_) => "xml_loss",
        WriteError::MissingField => "not_found",
        WriteError::UnsupportedVersion => "unsupported_write",
        WriteError::Read(error) => read_error(error),
        WriteError::InvalidInput => "unsupported_value",
        WriteError::Io => "storage_io",
        WriteError::Encoding | WriteError::Verification => "verification_failed",
    }
}

impl Storage {
    pub(crate) fn uncertain(&self) -> bool {
        self.uncertain.is_some()
    }

    fn freeze(&mut self, code: &'static str) -> Result<(), &'static str> {
        self.uncertain = Some(code);
        Err(code)
    }

    pub(crate) fn save(
        &mut self,
        destination: &Path,
        patch: &VaultPatch,
    ) -> Result<(), &'static str> {
        if let Some(code) = self.uncertain {
            return Err(code);
        }
        if !self.stamp.matches(destination) {
            return Err("conflict");
        }
        let limits = ReadLimits::default();
        let max = u64::try_from(limits.max_file_bytes).map_err(|_| "invalid_input")?;
        let candidate = self
            .lease
            .with_bytes(|source| {
                KeepassWriter.prepare_patch(source, self.key.clone(), patch, destination, &limits)
            })
            .map_err(write_error)?;
        // Read only the writer's private encrypted staging file, through
        // the same bounded storage API. Candidate drop removes it.
        let staged = FileLease::open_exclusive(candidate.path(), max).map_err(|_| "storage_io")?;
        if !self.stamp.matches(destination) {
            return Err("conflict");
        }
        let mut conflict = false;
        let result = staged.with_bytes(|bytes| {
            replace_with(destination, |file| {
                file.write_all(bytes)?;
                // Last possible caller-side check before storage sync/rename.
                if !self.stamp.matches(destination) {
                    conflict = true;
                    return Err(io::Error::from(io::ErrorKind::AlreadyExists));
                }
                Ok(())
            })
        });
        if let Err(_error) = result {
            if conflict {
                return Err("conflict");
            }
            if self.stamp.matches(destination) {
                return Err("storage_io");
            }
            // replace_with can report a directory sync error AFTER rename.
            // Do not claim that the original is intact, or replay the patch.
            return self.freeze("publication_uncertain");
        }
        // The old lease protects the old inode only. Acquire the new lease
        // before dropping it, then prove it contains the verified candidate.
        let Ok(stamp) = Stamp::read(destination) else {
            return self.freeze("lease_unavailable");
        };
        let Ok(lease) = FileLease::open_exclusive(destination, max) else {
            return self.freeze("lease_unavailable");
        };
        let same_bytes =
            staged.with_bytes(|expected| lease.with_bytes(|actual| actual == expected));
        if !same_bytes || !stamp.matches(destination) {
            return self.freeze("publication_uncertain");
        }
        self.lease = lease;
        self.stamp = stamp;
        // On Windows the candidate must not be deleted while its lease lives.
        drop(staged);
        drop(candidate);
        Ok(())
    }
}

pub(crate) fn open(
    selected: &Path,
    key_path: Option<&Path>,
    password: Option<&str>,
) -> Result<(Vault, Storage), &'static str> {
    if key_path == Some(selected) {
        return Err("invalid_input");
    }
    let limits = ReadLimits::default();
    let max = u64::try_from(limits.max_file_bytes).map_err(|_| "invalid_input")?;
    let stamp = Stamp::read(selected).map_err(storage_error)?;
    let lease = FileLease::open_exclusive(selected, max).map_err(storage_error)?;
    if !stamp.matches(selected) || !lease.with_bytes(|bytes| bytes.len() as u64 == stamp.len) {
        return Err("conflict");
    }
    let key = database_key(password, key_path)?;
    let vault = lease
        .with_bytes(|bytes| vault_core::read(bytes, key.clone(), &limits))
        .map_err(read_error)?;
    if !stamp.matches(selected) {
        let mut vault = vault;
        crate::session::scrub_group(&mut vault.root);
        return Err("conflict");
    }
    Ok((
        vault,
        Storage {
            lease,
            key,
            stamp,
            uncertain: None,
        },
    ))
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
