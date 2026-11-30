//! KDBX domain model and read-side resource checks.
//!
//! Header inspection is not authentication or decryption. The actual reader
//! must delegate those operations to the `keepass` crate.

#![forbid(unsafe_code)]

mod header;
mod model;

pub use header::{inspect_header, Header, ReadError, ReadLimits, Version};
pub use model::{Attachment, Entry, EntryId, Field, Group, GroupId, Vault};
