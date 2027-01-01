//! In-memory edits against vault-core. Persistence is deliberately external.

use serde::{Deserialize, Deserializer, Serialize};
use vault_core::{Entry, EntryId, Field, Group, GroupId, PatchOp, VaultPatch};
use zeroize::{Zeroize, Zeroizing};

use crate::session::scrub_entry;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub enum FieldName {
    Title,
    UserName,
    Password,
    Url,
    Notes,
    Otp,
}

impl FieldName {
    pub fn name(self) -> &'static str {
        match self {
            Self::Title => "Title",
            Self::UserName => "UserName",
            Self::Password => "Password",
            Self::Url => "URL",
            Self::Notes => "Notes",
            Self::Otp => "otp",
        }
    }

    fn protected(self) -> bool {
        matches!(self, Self::Password | Self::Otp)
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub field: FieldName,
    #[serde(deserialize_with = "secret_value")]
    pub value: Zeroizing<String>,
}

fn secret_value<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Create {
        group: GroupId,
        changes: Vec<Change>,
    },
    Update {
        id: EntryId,
        changes: Vec<Change>,
    },
    Delete {
        id: EntryId,
        confirmed: bool,
    },
}

impl Request {
    pub fn into_edit(self) -> Result<Edit, &'static str> {
        Ok(match self {
            Self::Create { group, changes } => {
                validate(&changes)?;
                let mut id = [0; 16];
                getrandom::fill(&mut id).map_err(|_| "entropy_unavailable")?;
                id[6] = (id[6] & 15) | 64;
                id[8] = (id[8] & 63) | 128;
                Edit::Create { group, id, changes }
            }
            Self::Update { id, changes } => {
                validate(&changes)?;
                Edit::Update { id, changes }
            }
            Self::Delete {
                id,
                confirmed: true,
            } => Edit::Delete { id },
            Self::Delete { .. } => return Err("confirmation_required"),
        })
    }
}

#[derive(Clone)]
pub enum Edit {
    Create {
        group: GroupId,
        id: EntryId,
        changes: Vec<Change>,
    },
    Update {
        id: EntryId,
        changes: Vec<Change>,
    },
    Delete {
        id: EntryId,
    },
}

fn xml_char_is_valid(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r')
        || ('\u{20}'..='\u{d7ff}').contains(&c)
        || ('\u{e000}'..='\u{fffd}').contains(&c)
        || ('\u{10000}'..='\u{10ffff}').contains(&c)
}

fn validate_name(name: &str) -> Result<(), &'static str> {
    if !name.is_empty()
        && !name.chars().all(|c| c == ' ')
        && name.chars().all(xml_char_is_valid)
    {
        Ok(())
    } else {
        Err("invalid_input")
    }
}

fn validate_value(value: &str, protected: bool) -> Result<(), &'static str> {
    if !value.chars().all(xml_char_is_valid)
        || protected && value.contains('\u{fffd}')
        || !protected && !value.is_empty() && value.chars().all(|c| c == ' ')
    {
        return Err("invalid_input");
    }
    Ok(())
}

fn validate_group_names(group: &Group) -> Result<(), &'static str> {
    validate_name(&group.name)?;
    for child in &group.groups {
        validate_group_names(child)?;
    }
    Ok(())
}

fn validate(changes: &[Change]) -> Result<(), &'static str> {
    if changes.is_empty() || changes.len() > 6 {
        return Err("invalid_input");
    }
    for (index, change) in changes.iter().enumerate() {
        if change.value.len() > 65536
            || changes[..index]
                .iter()
                .any(|previous| previous.field == change.field)
        {
            return Err("invalid_input");
        }
        validate_name(change.field.name())?;
        validate_value(&change.value, change.field.protected())?;
    }
    Ok(())
}

fn apply_changes(entry: &mut Entry, changes: Vec<Change>) {
    for mut change in changes {
        let name = change.field.name();
        let value = std::mem::take(&mut *change.value);
        if let Some(field) = entry.fields.iter_mut().find(|field| field.name == name) {
            field.value.zeroize();
            field.value = value;
            field.protected |= change.field.protected();
        } else {
            entry.fields.push(Field {
                name: name.into(),
                value,
                protected: change.field.protected(),
            });
        }
    }
}

fn group_mut(group: &mut Group, id: GroupId) -> Option<&mut Group> {
    if group.id == id {
        return Some(group);
    }
    group
        .groups
        .iter_mut()
        .find_map(|child| group_mut(child, id))
}

fn entry_mut(group: &mut Group, id: EntryId) -> Option<&mut Entry> {
    if let Some(entry) = group.entries.iter_mut().find(|entry| entry.id == id) {
        return Some(entry);
    }
    group
        .groups
        .iter_mut()
        .find_map(|child| entry_mut(child, id))
}

fn contains_id(group: &Group, id: EntryId) -> bool {
    group.id == id
        || group.entries.iter().any(|entry| entry.id == id)
        || group.groups.iter().any(|child| contains_id(child, id))
}

fn delete(group: &mut Group, id: EntryId) -> bool {
    if let Some(index) = group.entries.iter().position(|entry| entry.id == id) {
        let mut removed = group.entries.remove(index);
        scrub_entry(&mut removed);
        return true;
    }
    group.groups.iter_mut().any(|child| delete(child, id))
}

pub fn apply(root: &mut Group, edit: Edit) -> Result<(), &'static str> {
    match edit {
        Edit::Create { group, id, changes } => {
            validate(&changes)?;
            for change in &changes {
                validate_value(&change.value, change.field.protected())?;
            }
            if id == [0; 16] || contains_id(root, id) {
                return Err("invalid_input");
            }
            let target = group_mut(root, group).ok_or("not_found")?;
            validate_group_names(target)?;
            let mut entry = Entry {
                id,
                fields: vec![],
                attachments: vec![],
                history: vec![],
            };
            apply_changes(&mut entry, changes);
            target.entries.push(entry);
        }
        Edit::Update { id, changes } => {
            validate(&changes)?;
            let entry = entry_mut(root, id).ok_or("not_found")?;
            for change in &changes {
                let protected = entry
                    .fields
                    .iter()
                    .find(|field| field.name == change.field.name())
                    .map_or(change.field.protected(), |field| field.protected);
                validate_value(&change.value, protected)?;
            }
            // T16 preserves the existing field protection and cannot upgrade
            // an unprotected secret. Never present such an edit as protected.
            if changes.iter().any(|change| {
                change.field.protected()
                    && entry
                        .fields
                        .iter()
                        .any(|field| field.name == change.field.name() && !field.protected)
            }) {
                return Err("unsupported_edit");
            }
            apply_changes(entry, changes);
        }
        Edit::Delete { id } => {
            if !delete(root, id) {
                return Err("not_found");
            }
        }
    }
    Ok(())
}

pub fn search(root: &Group, query: &str) -> Result<Vec<EntryId>, &'static str> {
    if query.len() > 1024 {
        return Err("invalid_input");
    }
    fn visit(group: &Group, query: &str, result: &mut Vec<EntryId>) {
        for entry in &group.entries {
            if query.is_empty()
                || entry.fields.iter().any(|field| {
                    !field.protected
                        && matches!(field.name.as_str(), "Title" | "UserName" | "URL")
                        && field.value.to_lowercase().contains(query)
                })
            {
                result.push(entry.id);
            }
        }
        for child in &group.groups {
            visit(child, query, result);
        }
    }
    let mut result = Vec::new();
    visit(root, &query.to_lowercase(), &mut result);
    Ok(result)
}

pub fn entry(root: &Group, id: EntryId) -> Option<&Entry> {
    root.entries
        .iter()
        .find(|entry| entry.id == id)
        .or_else(|| root.groups.iter().find_map(|group| entry(group, id)))
}

#[derive(Serialize)]
pub struct EntryDetail {
    pub fields: Vec<FieldDetail>,
}

#[derive(Serialize)]
pub struct FieldDetail {
    pub field: FieldName,
    pub value: Option<String>,
    pub protected: bool,
}

pub fn detail(entry: &Entry) -> EntryDetail {
    let fields = [
        FieldName::Title,
        FieldName::UserName,
        FieldName::Password,
        FieldName::Url,
        FieldName::Notes,
        FieldName::Otp,
    ]
    .into_iter()
    .map(|name| {
        let field = entry.fields.iter().find(|field| field.name == name.name());
        let protected = name.protected() || field.is_some_and(|field| field.protected);
        FieldDetail {
            field: name,
            value: if protected {
                None
            } else {
                field.map(|field| field.value.clone())
            },
            protected,
        }
    })
    .collect();
    EntryDetail { fields }
}

/// The ordered journal stores zeroizing values. The core patch API owns plain
/// Strings, so scrub the temporary patch on every return path.
pub(crate) struct PreparedPatch(pub VaultPatch);

impl PreparedPatch {
    pub(crate) fn from_edits(edits: &[Edit]) -> Self {
        let mut patch = Self(VaultPatch::default());
        for edit in edits {
            match edit {
                Edit::Create { group, id, changes } => {
                    patch.0.create_entry(
                        *group,
                        *id,
                        changes
                            .iter()
                            .map(|change| {
                                (
                                    change.field.name().into(),
                                    change.value.to_string(),
                                    change.field.protected(),
                                )
                            })
                            .collect(),
                    );
                }
                Edit::Update { id, changes } => {
                    for change in changes {
                        // The entry may not have this field yet (an OTP, for
                        // instance): add it with the protection shown in memory.
                        patch.0.set_field(
                            *id,
                            change.field.name().into(),
                            change.value.to_string(),
                            change.field.protected(),
                        );
                    }
                }
                Edit::Delete { id } => patch.0.delete_entry(*id),
            }
        }
        patch
    }
}

impl Drop for PreparedPatch {
    fn drop(&mut self) {
        for op in &mut self.0.ops {
            match op {
                PatchOp::UpdateField { name, value, .. }
                | PatchOp::SetField { name, value, .. } => {
                    name.zeroize();
                    value.zeroize();
                }
                PatchOp::CreateEntry { fields, .. } => {
                    for (name, value, _) in fields {
                        name.zeroize();
                        value.zeroize();
                    }
                }
                PatchOp::DeleteEntry { .. } => {}
            }
        }
    }
}
