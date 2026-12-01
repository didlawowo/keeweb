//! In-memory domain values. No value-bearing type implements Debug or Display.
//! Secret-memory management and the write path are separate tasks.

pub type EntryId = [u8; 16];
pub type GroupId = [u8; 16];

pub struct Vault {
    pub root: Group,
}

pub struct Group {
    pub id: GroupId,
    pub name: String,
    pub groups: Vec<Group>,
    pub entries: Vec<Entry>,
}

pub struct Entry {
    pub id: EntryId,
    /// Standard and custom fields retain their original names and protection.
    pub fields: Vec<Field>,
    pub attachments: Vec<Attachment>,
    pub history: Vec<Entry>,
}

pub struct Field {
    pub name: String,
    pub value: String,
    pub protected: bool,
}

pub struct Attachment {
    pub name: String,
    pub data: Vec<u8>,
    pub protected: bool,
}
