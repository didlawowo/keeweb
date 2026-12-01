//! Read-only adapter for keepass 0.18.
//!
//! The encrypted input and KDF are bounded before calling keepass. The model
//! is bounded before copying each item. keepass 0.18 does not expose a limit on
//! its internal decompression or XML allocations; this is not a hard bound on
//! parser memory, and compressed hostile vaults remain a residual DoS risk.

use std::{
    io::Read,
    panic::{catch_unwind, AssertUnwindSafe},
};

use keepass::{
    db::{EntryRef, GroupRef},
    Database, DatabaseKey,
};

use crate::{
    inspect_header, Attachment, Entry, Field, Group, ReadError, ReadLimits, Vault, Version,
};

/// Open a vault from a reader, enforcing the encrypted input bound while reading.
pub fn open(
    mut source: impl Read,
    key: DatabaseKey,
    limits: &ReadLimits,
) -> Result<Vault, ReadError> {
    let max = u64::try_from(limits.max_file_bytes).map_err(|_| ReadError::ResourceLimit)?;
    let mut bytes = Vec::new();
    source
        .by_ref()
        .take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| ReadError::Io)?;
    read(&bytes, key, limits)
}

/// Authenticate and read a KDBX 3.1, 4.0 or 4.1 vault.
///
/// All upstream errors are redacted; a wrong key and corrupt authenticated
/// content are deliberately indistinguishable. Unwinding upstream panics are
/// contained, but aborts, allocation failure and panic-hook output cannot be
/// contained by this API.
pub fn read(bytes: &[u8], key: DatabaseKey, limits: &ReadLimits) -> Result<Vault, ReadError> {
    let header = inspect_header(bytes, limits)?;
    if header.version != Version::Kdbx31 {
        check_blocks(bytes, header.header_bytes)?;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let db = Database::parse(bytes, key).map_err(|_| ReadError::InvalidVault)?;
        let mut budget = Budget {
            bytes: limits.max_model_bytes,
            items: limits.max_model_items,
            depth: limits.max_depth.min(64),
        };
        Ok(Vault {
            root: group(db.root(), &mut budget, 0)?,
        })
    }))
    .map_err(|_| ReadError::InvalidVault)?
}

// Validate unencrypted KDBX4 block framing before the upstream parser.
// Authentication is still performed by keepass.
fn check_blocks(bytes: &[u8], header_bytes: usize) -> Result<(), ReadError> {
    let start = header_bytes
        .checked_add(64)
        .ok_or(ReadError::MalformedHeader)?;
    let mut rest = bytes.get(start..).ok_or(ReadError::MalformedHeader)?;
    loop {
        let (_, after_mac) = rest
            .split_at_checked(32)
            .ok_or(ReadError::MalformedHeader)?;
        let (size, after_size) = after_mac
            .split_at_checked(4)
            .ok_or(ReadError::MalformedHeader)?;
        let size = u32::from_le_bytes(size.try_into().map_err(|_| ReadError::MalformedHeader)?);
        let size = usize::try_from(size).map_err(|_| ReadError::ResourceLimit)?;
        let (_, remaining) = after_size
            .split_at_checked(size)
            .ok_or(ReadError::MalformedHeader)?;
        if size == 0 {
            return if remaining.is_empty() {
                Ok(())
            } else {
                Err(ReadError::MalformedHeader)
            };
        }
        rest = remaining;
    }
}

struct Budget {
    bytes: usize,
    items: usize,
    depth: usize,
}

impl Budget {
    fn item(&mut self, size: usize) -> Result<(), ReadError> {
        self.items = self.items.checked_sub(1).ok_or(ReadError::ResourceLimit)?;
        self.bytes = self
            .bytes
            .checked_sub(size)
            .ok_or(ReadError::ResourceLimit)?;
        Ok(())
    }

    fn level(&self, depth: usize) -> Result<(), ReadError> {
        if depth > self.depth {
            return Err(ReadError::ResourceLimit);
        }
        Ok(())
    }
}

fn group(source: GroupRef<'_>, budget: &mut Budget, depth: usize) -> Result<Group, ReadError> {
    budget.level(depth)?;
    budget.item(source.name.len())?;
    let mut result = Group {
        id: *source.id().uuid().as_bytes(),
        name: source.name.clone(),
        groups: Vec::new(),
        entries: Vec::new(),
    };
    for child in source.groups() {
        result.groups.push(group(child, budget, depth + 1)?);
    }
    for child in source.entries() {
        result.entries.push(entry(child, budget, depth + 1)?);
    }
    Ok(result)
}

fn entry(source: EntryRef<'_>, budget: &mut Budget, depth: usize) -> Result<Entry, ReadError> {
    budget.level(depth)?;
    budget.item(0)?;
    let mut result = Entry {
        id: *source.id().uuid().as_bytes(),
        fields: Vec::new(),
        attachments: Vec::new(),
        history: Vec::new(),
    };
    for (name, value) in &source.fields {
        budget.item(name.len().saturating_add(value.get().len()))?;
        result.fields.push(Field {
            name: name.clone(),
            value: value.get().clone(),
            protected: value.is_protected(),
        });
    }
    for (name, attachment) in source.attachments_named() {
        budget.item(name.len().saturating_add(attachment.data.get().len()))?;
        result.attachments.push(Attachment {
            name: name.to_owned(),
            data: attachment.data.get().clone(),
            protected: attachment.data.is_protected(),
        });
    }
    if let Some(history) = &source.history {
        for index in 0..history.get_entries().len() {
            let item = source.historical(index).ok_or(ReadError::InvalidVault)?;
            result.history.push(entry(item, budget, depth + 1)?);
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests;
