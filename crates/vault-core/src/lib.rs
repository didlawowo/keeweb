//! KDBX model and read boundary. Encryption and parsing are delegated to keepass.

#![forbid(unsafe_code)]

mod header;
mod model;
mod reader;
mod writer;

pub use header::{inspect_header, Header, ReadError, ReadLimits, Version};
pub use keepass::DatabaseKey;
pub use model::{Attachment, Entry, EntryId, Field, Group, GroupId, Vault};
pub use reader::{open, read};
pub use writer::{
    is_storable_value, Candidate, FieldEdit, KeepassWriter, PatchOp, VaultPatch, VaultWriter,
    WriteError,
};
