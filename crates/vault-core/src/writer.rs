//! KDBX 4.x write boundary. The storage layer owns publication.
//!
//! The full upstream database is retained rather than reconstructing it from
//! the read-only domain projection. The authenticated XML is also compared
//! before staging so unsupported XML cannot be silently discarded.

mod patch;
mod xml_guard;

pub use patch::{PatchOp, VaultPatch};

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
    /// An edit contains input that the KDBX/XML representation cannot preserve.
    InvalidInput,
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
            Self::InvalidInput => "KDBX edit contains input that cannot be preserved",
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

    /// Apply ordered operations atomically in memory, then stage a verified KDBX 4.1.
    /// A failed operation or verification never creates a staging file.
    fn prepare_patch(
        &self,
        source: &[u8],
        key: DatabaseKey,
        patch: &VaultPatch,
        destination: &Path,
        limits: &ReadLimits,
    ) -> Result<Candidate, WriteError>;
}

/// Refuses any original XML content that cannot be verified against the
/// candidate, in addition to the complete model equality check.
pub struct KeepassWriter;

impl KeepassWriter {
    /// Construct an empty patch. This also permits callers to use the patch
    /// builder without naming the type through the private writer module.
    ///
    /// ```
    /// use vault_core::KeepassWriter;
    ///
    /// let mut patch = KeepassWriter::new_patch();
    /// patch.update_field([1; 16], "Title".into(), "Example".into());
    /// patch.delete_entry([2; 16]);
    /// ```
    pub fn new_patch() -> VaultPatch {
        VaultPatch::default()
    }
}

#[derive(Clone, Copy)]
enum Changes<'a> {
    Field(Option<&'a FieldEdit<'a>>),
    Patch(&'a VaultPatch),
}

impl VaultWriter for KeepassWriter {
    fn prepare(
        &self,
        source: &[u8],
        key: DatabaseKey,
        edit: Option<&FieldEdit<'_>>,
        destination: &Path,
        limits: &ReadLimits,
    ) -> Result<Candidate, WriteError> {
        prepare_changes(source, key, Changes::Field(edit), destination, limits)
    }

    fn prepare_patch(
        &self,
        source: &[u8],
        key: DatabaseKey,
        patch: &VaultPatch,
        destination: &Path,
        limits: &ReadLimits,
    ) -> Result<Candidate, WriteError> {
        patch::check_limits(patch, limits)?;
        prepare_changes(source, key, Changes::Patch(patch), destination, limits)
    }
}

fn prepare_changes(
    source: &[u8],
    key: DatabaseKey,
    changes: Changes<'_>,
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
    validate_group_names(&original.root)?;
    if lossy_protected_group(&original.root) {
        return Err(WriteError::XmlLoss(
            "Entry/String/Value (ambiguous protected UTF-8)".into(),
        ));
    }
    drop(original);
    let bytes = catch_unwind(AssertUnwindSafe(|| encode(source, key, changes, limits)))
        .map_err(|_| WriteError::Encoding)??;
    Candidate::stage(destination, &bytes)
}

fn xml_char_is_valid(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r')
        || ('\u{20}'..='\u{d7ff}').contains(&c)
        || ('\u{e000}'..='\u{fffd}').contains(&c)
        || ('\u{10000}'..='\u{10ffff}').contains(&c)
}

fn validate_name(name: &str) -> Result<(), WriteError> {
    if !name.is_empty()
        && !name.chars().all(|c| c == ' ')
        && name.chars().all(xml_char_is_valid)
    {
        Ok(())
    } else {
        Err(WriteError::InvalidInput)
    }
}

fn validate_value(value: &str, protected: bool) -> Result<(), WriteError> {
    if !value.chars().all(xml_char_is_valid)
        || protected && value.contains('\u{fffd}')
        || !protected && !value.is_empty() && value.chars().all(|c| c == ' ')
    {
        return Err(WriteError::InvalidInput);
    }
    Ok(())
}

fn validate_field(name: &str, value: &str, protected: bool) -> Result<(), WriteError> {
    validate_name(name)?;
    validate_value(value, protected)
}

fn validate_group_names(group: &crate::Group) -> Result<(), WriteError> {
    validate_name(&group.name)?;
    for child in &group.groups {
        validate_group_names(child)?;
    }
    Ok(())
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

fn update_field(
    db: &mut Database,
    edit: &FieldEdit<'_>,
    limits: &ReadLimits,
) -> Result<(), WriteError> {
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
    validate_field(edit.name, edit.value, protected)?;
    if protected {
        entry.set_protected(edit.name, edit.value);
    } else {
        entry.set_unprotected(edit.name, edit.value);
    }
    Ok(())
}

fn encode(
    source: &[u8],
    key: DatabaseKey,
    changes: Changes<'_>,
    limits: &ReadLimits,
) -> Result<Vec<u8>, WriteError> {
    let mut db = Database::parse(source, key.clone()).map_err(|_| WriteError::Encoding)?;
    db.upgrade().map_err(|_| WriteError::UnsupportedVersion)?;

    let guard = match changes {
        Changes::Field(edit) => {
            if let Some(edit) = edit {
                update_field(&mut db, edit, limits)?;
            }
            None
        }
        Changes::Patch(patch) => {
            // Obtain the serializer's pre-edit defaults independently of the
            // candidate. The original XML remains a second source of truth.
            let mut original_source = source;
            let original_xml = Database::get_xml(&mut original_source, key.clone())
                .map_err(|_| WriteError::Verification)?;
            let mut baseline = Vec::new();
            db.save(&mut baseline, key.clone())
                .map_err(|_| WriteError::Encoding)?;
            inspect_header(&baseline, limits).map_err(WriteError::Read)?;
            let baseline_xml = Database::get_xml(&mut baseline.as_slice(), key.clone())
                .map_err(|_| WriteError::Verification)?;
            let mut guard =
                xml_guard::PatchGuard::new(&original_xml, &baseline_xml, limits.max_model_bytes)?;
            patch::apply(&mut db, patch, &mut guard, limits)?;
            Some(guard)
        }
    };

    let mut bytes = Vec::new();
    db.save(&mut bytes, key.clone())
        .map_err(|_| WriteError::Encoding)?;
    let header = inspect_header(&bytes, limits).map_err(WriteError::Read)?;
    if header.version != Version::Kdbx41 {
        return Err(WriteError::Verification);
    }
    read(&bytes, key.clone(), limits).map_err(WriteError::Read)?;
    let candidate_xml = Database::get_xml(&mut bytes.as_slice(), key.clone())
        .map_err(|_| WriteError::Verification)?;
    match changes {
        Changes::Field(edit) => {
            let mut original_source = source;
            let original_xml = Database::get_xml(&mut original_source, key.clone())
                .map_err(|_| WriteError::Verification)?;
            xml_guard::verify(&original_xml, &candidate_xml, edit, limits.max_model_bytes)?;
        }
        Changes::Patch(_) => guard
            .ok_or(WriteError::Verification)?
            .verify(&candidate_xml, limits.max_model_bytes)?,
    }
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
