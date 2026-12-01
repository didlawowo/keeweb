//! Bounded encrypted snapshots held under a native file lock.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

/// An encrypted snapshot and its exclusive native file lock.
///
/// The owned file handle keeps the lock alive until this value is dropped.
/// The type is Send and does not expose a handle that could be unlocked or
/// duplicated by callers. The lock is advisory on POSIX: programs ignoring it
/// can still modify the file. The lock attaches to the opened file, not its
/// pathname; after an atomic replacement it does not protect the new file.
/// Callers must coordinate replacement and lease renewal separately.
pub struct FileLease {
    _file: File,
    bytes: Vec<u8>,
}

impl FileLease {
    /// Open an existing regular file for reading and acquire an exclusive,
    /// non-blocking lock before reading its encrypted bytes.
    ///
    /// Returns WouldBlock on lock contention, InvalidData if the file exceeds
    /// max_bytes, and the underlying I/O error for other failures.
    /// The metadata check avoids reading oversized files; a bounded reader and
    /// a one-byte probe also detect growth past the limit. No file is reopened.
    /// The caller must control the directory containing the file.
    pub fn open_exclusive(path: &Path, max_bytes: u64) -> io::Result<Self> {
        if !fs::metadata(path)?.is_file() {
            return Err(not_regular());
        }
        let mut file = File::open(path)?;
        file.try_lock()?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(not_regular());
        }
        if metadata.len() > max_bytes {
            return Err(too_large());
        }

        let mut bytes = Vec::new();
        (&mut file).take(max_bytes).read_to_end(&mut bytes)?;
        if bytes.len() as u64 == max_bytes {
            let mut probe = [0u8; 1];
            match file.read_exact(&mut probe) {
                Ok(()) => return Err(too_large()),
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
                Err(error) => return Err(error),
            }
        }
        Ok(Self { _file: file, bytes })
    }

    /// Borrow the encrypted snapshot while the lease remains alive.
    pub fn with_bytes<T>(&self, read: impl FnOnce(&[u8]) -> T) -> T {
        read(&self.bytes)
    }
}

fn too_large() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "vault exceeds read limit")
}

fn not_regular() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "vault must be a regular file")
}
