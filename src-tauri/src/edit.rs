//! In-memory edits against vault-core. Persistence is deliberately external.

use vault_core::{Entry, EntryId, Field, Group, GroupId};
use zeroize::{Zeroize, Zeroizing};

use crate::session::scrub_entry;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FieldName {
    Title,
    UserName,
    Password,
    Url,
    Notes,
    Otp,
}

impl FieldName {
    fn name(self) -> &'static str {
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

pub struct Change {
    pub field: FieldName,
    pub value: Zeroizing<String>,
}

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
            if id == [0; 16] || contains_id(root, id) {
                return Err("invalid_input");
            }
            let target = group_mut(root, group).ok_or("not_found")?;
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
