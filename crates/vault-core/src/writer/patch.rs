//! Ordered domain patches. The caller supplies identifiers and field protection.

use std::collections::BTreeSet;

use keepass::Database;

use super::{
    update_field, validate_field, validate_name, xml_guard::PatchGuard, FieldEdit, WriteError,
};
use crate::{EntryId, ReadError, ReadLimits};

/// An ordered, all-or-nothing batch of entry operations.
///
/// Values are intentionally not exposed through Debug or Display.
///
/// # Example
///
/// The caller supplies authenticated source bytes, credentials and existing
/// entry identifiers. Preparation stages an encrypted candidate without
/// replacing the original; dropping the candidate removes the staging file.
///
/// ```no_run
/// use std::path::Path;
/// use vault_core::{
///     DatabaseKey, EntryId, KeepassWriter, PatchOp, ReadLimits, VaultPatch, VaultWriter, WriteError,
/// };
///
/// fn prepare_example(
///     source: &[u8],
///     key: DatabaseKey,
///     entry_id: EntryId,
///     destination: &Path,
/// ) -> Result<(), WriteError> {
///     let mut patch = VaultPatch::default();
///     patch.update_field(entry_id, "Title".into(), "Example".into());
///     patch.ops.push(PatchOp::UpdateField {
///         entry: entry_id,
///         name: "UserName".into(),
///         value: "example".into(),
///     });
///
///     let candidate = KeepassWriter.prepare_patch(
///         source,
///         key,
///         &patch,
///         destination,
///         &ReadLimits::default(),
///     )?;
///     drop(candidate);
///     Ok(())
/// }
/// ```
#[derive(Default)]
pub struct VaultPatch {
    pub ops: Vec<PatchOp>,
}

/// A change to a live entry, never to an entry in its history.
pub enum PatchOp {
    /// Replace an existing field, retaining its protection and history.
    UpdateField {
        entry: EntryId,
        name: String,
        value: String,
    },
    /// Replace an existing field, or add it when the entry does not have it.
    /// An existing field keeps its protection; `protected` applies to an
    /// addition only.
    SetField {
        entry: EntryId,
        name: String,
        value: String,
        protected: bool,
    },
    /// Add a new entry to an existing group with the caller-supplied UUID.
    /// Each tuple contains (name, value, protected); names must be unique.
    CreateEntry {
        group: [u8; 16],
        entry: EntryId,
        fields: Vec<(String, String, bool)>,
    },
    /// Remove an existing live entry and its history from its group.
    DeleteEntry { entry: EntryId },
}

impl VaultPatch {
    /// Append an update; validation is deferred until preparation.
    pub fn update_field(&mut self, entry: EntryId, name: String, value: String) {
        self.ops.push(PatchOp::UpdateField { entry, name, value });
    }

    /// Append an update that adds the field when the entry does not have it.
    pub fn set_field(&mut self, entry: EntryId, name: String, value: String, protected: bool) {
        self.ops.push(PatchOp::SetField {
            entry,
            name,
            value,
            protected,
        });
    }

    /// Append a creation with the exact fields and protection flags supplied.
    pub fn create_entry(
        &mut self,
        group: [u8; 16],
        entry: EntryId,
        fields: Vec<(String, String, bool)>,
    ) {
        self.ops.push(PatchOp::CreateEntry {
            group,
            entry,
            fields,
        });
    }

    /// Append a deletion of a live entry.
    pub fn delete_entry(&mut self, entry: EntryId) {
        self.ops.push(PatchOp::DeleteEntry { entry });
    }
}

pub(super) fn check_limits(patch: &VaultPatch, limits: &ReadLimits) -> Result<(), WriteError> {
    let resource = || WriteError::Read(ReadError::ResourceLimit);
    let mut bytes = 0usize;
    let mut items = patch.ops.len();
    let mut account = |name: &str, value: &str| {
        items = items.checked_add(1).ok_or_else(resource)?;
        bytes = bytes
            .checked_add(name.len())
            .and_then(|n| n.checked_add(value.len()))
            .ok_or_else(resource)?;
        if items > limits.max_model_items || bytes > limits.max_model_bytes {
            return Err(resource());
        }
        Ok(())
    };
    for op in &patch.ops {
        match op {
            PatchOp::UpdateField { name, value, .. } | PatchOp::SetField { name, value, .. } => {
                account(name, value)?
            }
            PatchOp::CreateEntry { fields, .. } => {
                let mut names = BTreeSet::new();
                for (name, value, _) in fields {
                    account(name, value)?;
                    if !names.insert(name) {
                        return Err(WriteError::MissingField);
                    }
                }
            }
            PatchOp::DeleteEntry { .. } => {}
        }
    }
    if items > limits.max_model_items {
        return Err(resource());
    }
    Ok(())
}

pub(super) fn apply(
    db: &mut Database,
    patch: &VaultPatch,
    guard: &mut PatchGuard,
    limits: &ReadLimits,
) -> Result<(), WriteError> {
    for op in &patch.ops {
        match op {
            PatchOp::UpdateField { entry, name, value } => {
                update_field(
                    db,
                    &FieldEdit {
                        entry: *entry,
                        name,
                        value,
                    },
                    limits,
                )?;
                guard.apply(op, None)?;
            }
            PatchOp::SetField {
                entry,
                name,
                value,
                protected,
            } => {
                let id = db
                    .iter_all_entries()
                    .find(|candidate| candidate.id().uuid().as_bytes() == entry)
                    .map(|candidate| candidate.id())
                    .ok_or(WriteError::MissingField)?;
                let mut target = db.entry_mut(id).ok_or(WriteError::MissingField)?;
                let protected = target
                    .fields
                    .get(name)
                    .map_or(*protected, |field| field.is_protected());
                validate_field(name, value, protected)?;
                if protected {
                    target.set_protected(name.as_str(), value.as_str());
                } else {
                    target.set_unprotected(name.as_str(), value.as_str());
                }
                guard.apply(op, None)?;
            }
            PatchOp::CreateEntry {
                group,
                entry,
                fields,
            } => {
                // Parsing the simple hexadecimal UUID avoids a direct uuid
                // dependency and never calls the backend's random-ID creator.
                let id = keepass::db::EntryId::from_uuid(
                    format!("{:032x}", u128::from_be_bytes(*entry))
                        .parse()
                        .map_err(|_| WriteError::Encoding)?,
                );
                if db
                    .iter_all_groups()
                    .any(|candidate| candidate.id().uuid().as_bytes() == entry)
                    || db.deleted_objects.keys().any(|id| id.as_bytes() == entry)
                {
                    return Err(WriteError::MissingField);
                }
                let group_id = db
                    .iter_all_groups()
                    .find(|candidate| candidate.id().uuid().as_bytes() == group)
                    .map(|candidate| candidate.id())
                    .ok_or(WriteError::MissingField)?;
                let mut parent = db.group_mut(group_id).ok_or(WriteError::MissingField)?;
                for (name, value, protected) in fields {
                    validate_field(name, value, *protected)?;
                }
                let mut created = parent
                    .add_entry_with_id(id)
                    .map_err(|_| WriteError::MissingField)?;
                for (name, value, protected) in fields {
                    if *protected {
                        created.set_protected(name.as_str(), value.as_str());
                    } else {
                        created.set_unprotected(name.as_str(), value.as_str());
                    }
                }
                guard.apply(op, Some(&created.times))?;
            }
            PatchOp::DeleteEntry { entry } => {
                let id = db
                    .iter_all_entries()
                    .find(|candidate| candidate.id().uuid().as_bytes() == entry)
                    .map(|candidate| candidate.id())
                    .ok_or(WriteError::MissingField)?;
                db.entry_mut(id).ok_or(WriteError::MissingField)?.remove();
                guard.apply(op, None)?;
            }
        }
    }
    Ok(())
}
