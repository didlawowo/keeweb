//! KDBX 4.x write boundary. The storage layer owns publication.
//!
//! The full upstream database is retained rather than reconstructing it from
//! the read-only domain projection. The authenticated XML is also compared
//! before staging so unsupported XML cannot be silently discarded.

mod xml_guard;

use std::{
    fs::{self, OpenOptions},
    io::Write,
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use keepass::Database;

use crate::{inspect_header, read, DatabaseKey, EntryId, ReadError, ReadLimits, Version};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WriteError {
    Read(ReadError),
    UnsupportedVersion,
    MissingField,
    Encoding,
    Verification,
    /// A structural XML path (names only, never field values).
    XmlLoss(String),
    Io,
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Read(_) => "KDBX input rejected",
            Self::UnsupportedVersion => "unsupported KDBX write version",
            Self::MissingField => "KDBX edit target not found",
            Self::Encoding => "KDBX encoding failed",
            Self::Verification => "KDBX verification failed",
            Self::XmlLoss(path) => return write!(f, "KDBX XML cannot be preserved: {path}"),
            Self::Io => "KDBX temporary file error",
        })
    }
}

impl std::error::Error for WriteError {}

/// Replace an existing field without changing its protection or history.
/// The value is borrowed and never included in an error or log.
pub struct FieldEdit<'a> {
    pub entry: EntryId,
    pub name: &'a str,
    pub value: &'a str,
}

/// An encrypted, verified candidate in the destination directory.
/// Dropping it removes the temporary file. The storage layer must verify
/// external changes and perform atomic publication; this module never replaces
/// the original. Do not publish until independent compatibility is validated.
pub struct Candidate {
    path: PathBuf,
}

impl Candidate {
    /// Stage already verified, encrypted bytes from an alternative backend.
    /// The caller must authenticate and verify them before calling this method.
    pub fn stage(destination: &Path, encrypted: &[u8]) -> Result<Self, WriteError> {
        write_candidate(destination, encrypted)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Candidate {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Replaceable write interface, independent of the upstream database model.
/// Accepts KDBX 4.0 and 4.1, always emits 4.1 with the current backend.
/// A missing edit requests a no-op round-trip.
pub trait VaultWriter {
    fn prepare(
        &self,
        source: &[u8],
        key: DatabaseKey,
        edit: Option<&FieldEdit<'_>>,
        destination: &Path,
        limits: &ReadLimits,
    ) -> Result<Candidate, WriteError>;
}

/// Refuses any original XML content that cannot be verified against the
/// candidate, in addition to the complete model equality check.
pub struct KeepassWriter;

impl VaultWriter for KeepassWriter {
    fn prepare(
        &self,
        source: &[u8],
        key: DatabaseKey,
        edit: Option<&FieldEdit<'_>>,
        destination: &Path,
        limits: &ReadLimits,
    ) -> Result<Candidate, WriteError> {
        let header = inspect_header(source, limits).map_err(WriteError::Read)?;
        if header.version == Version::Kdbx31 {
            return Err(WriteError::UnsupportedVersion);
        }
        // Reuse T2's input framing and model bounds before parsing the full
        // representation. T2's upstream decompression limitation still applies.
        let original = read(source, key.clone(), limits).map_err(WriteError::Read)?;
        if lossy_protected_group(&original.root) {
            return Err(WriteError::XmlLoss(
                "Entry/String/Value (ambiguous protected UTF-8)".into(),
            ));
        }
        drop(original);
        let bytes = catch_unwind(AssertUnwindSafe(|| encode(source, key, edit, limits)))
            .map_err(|_| WriteError::Encoding)??;
        Candidate::stage(destination, &bytes)
    }
}

fn lossy_protected_entry(entry: &crate::Entry) -> bool {
    entry
        .fields
        .iter()
        .any(|field| field.protected && field.value.contains('\u{fffd}'))
        || entry.history.iter().any(lossy_protected_entry)
}

fn lossy_protected_group(group: &crate::Group) -> bool {
    group.entries.iter().any(lossy_protected_entry)
        || group.groups.iter().any(lossy_protected_group)
}

fn encode(
    source: &[u8],
    key: DatabaseKey,
    edit: Option<&FieldEdit<'_>>,
    limits: &ReadLimits,
) -> Result<Vec<u8>, WriteError> {
    let mut db = Database::parse(source, key.clone()).map_err(|_| WriteError::Encoding)?;
    db.upgrade().map_err(|_| WriteError::UnsupportedVersion)?;

    if let Some(edit) = edit {
        if edit.value.len() > limits.max_model_bytes {
            return Err(WriteError::Read(ReadError::ResourceLimit));
        }
        let id = db
            .iter_all_entries()
            .find(|entry| entry.id().uuid().as_bytes() == &edit.entry)
            .map(|entry| entry.id())
            .ok_or(WriteError::MissingField)?;
        let mut entry = db.entry_mut(id).ok_or(WriteError::MissingField)?;
        let protected = entry
            .fields
            .get(edit.name)
            .ok_or(WriteError::MissingField)?
            .is_protected();
        if protected {
            entry.set_protected(edit.name, edit.value);
        } else {
            entry.set_unprotected(edit.name, edit.value);
        }
    }

    let mut bytes = Vec::new();
    db.save(&mut bytes, key.clone())
        .map_err(|_| WriteError::Encoding)?;
    let header = inspect_header(&bytes, limits).map_err(WriteError::Read)?;
    if header.version != Version::Kdbx41 {
        return Err(WriteError::Verification);
    }
    read(&bytes, key.clone(), limits).map_err(WriteError::Read)?;
    let mut original_source = source;
    let original_xml = Database::get_xml(&mut original_source, key.clone())
        .map_err(|_| WriteError::Verification)?;
    let candidate_xml = Database::get_xml(&mut bytes.as_slice(), key.clone())
        .map_err(|_| WriteError::Verification)?;
    xml_guard::verify(&original_xml, &candidate_xml, edit, limits.max_model_bytes)?;
    let reopened = Database::parse(&bytes, key).map_err(|_| WriteError::Verification)?;
    // No assert_eq!: the upstream Debug representation may include values.
    if db != reopened {
        return Err(WriteError::Verification);
    }
    Ok(bytes)
}

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

fn write_candidate(destination: &Path, bytes: &[u8]) -> Result<Candidate, WriteError> {
    let name = destination.file_name().ok_or(WriteError::Io)?;
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    for _ in 0..128 {
        let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".keeweb-write-{}-{serial}.tmp", std::process::id()));
        if path.file_name() == Some(name) {
            continue;
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(WriteError::Io),
        };
        let candidate = Candidate { path };
        let result = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        result.map_err(|_| WriteError::Io)?;
        return Ok(candidate);
    }
    Err(WriteError::Io)
}

#[cfg(test)]
#[path = "../../../tests/roundtrip/roundtrip.rs"]
mod tests;
