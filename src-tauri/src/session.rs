//! State and redacted WebView projection. A storage lease must outlive the
//! unlocked vault. No path, protected field, key or attachment is serialized.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Serialize;
use vault_core::{Entry, EntryId, Group, Vault};
use zeroize::{Zeroize, Zeroizing};

use crate::edit::{self, Edit, EntryDetail, FieldName, PreparedPatch};
use crate::storage_open::Storage;
use vault_security::secrets::SecretString;

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Provenance required by the strict vault-selection policy. `Front` is never
/// accepted: only a native picker or an explicitly known vault can authorize
/// a path. The existing `select_vault` API remains available to callers which
/// have already performed that validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultPathOrigin {
    Native,
    Known,
    Front,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkKind {
    Http,
    Https,
    Mailto,
    File,
}

/// Validate and canonicalize a vault path without creating, truncating or
/// moving anything. Errors are deliberately static and contain no path or
/// vault data.
pub fn validate_vault_path(
    path: &Path,
    origin: VaultPathOrigin,
    known: &[PathBuf],
) -> Result<PathBuf, &'static str> {
    if origin == VaultPathOrigin::Front
        || !path.is_absolute()
        || !path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| extension.eq_ignore_ascii_case("kdbx"))
    {
        return Err("invalid_input");
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| "invalid_input")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err("invalid_input");
    }
    let canonical = fs::canonicalize(path).map_err(|_| "invalid_input")?;
    if origin == VaultPathOrigin::Known {
        let listed = known.iter().any(|candidate| {
            fs::symlink_metadata(candidate).is_ok_and(|metadata| {
                metadata.is_file() && !metadata.file_type().is_symlink()
            }) && fs::canonicalize(candidate).is_ok_and(|candidate| candidate == canonical)
        });
        if !listed {
            return Err("invalid_input");
        }
    }
    Ok(canonical)
}

/// Validate a link before an opener is called. No input is included in an
/// error, so a rejected link cannot disclose a local path or vault content.
pub fn validate_link(value: &str) -> Result<LinkKind, &'static str> {
    if value.len() > 8192 || value.chars().any(char::is_control) {
        return Err("invalid_link");
    }
    let url = url::Url::parse(value).map_err(|_| "invalid_link")?;
    match url.scheme() {
        "http" | "https" => {
            if url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err("invalid_link");
            }
            if url.scheme() == "http" {
                Ok(LinkKind::Http)
            } else {
                Ok(LinkKind::Https)
            }
        }
        "mailto" => {
            if url.path().is_empty() {
                return Err("invalid_link");
            }
            Ok(LinkKind::Mailto)
        }
        "file" => {
            if url.path().is_empty()
                || url
                    .host_str()
                    .is_some_and(|host| !host.is_empty() && host != "localhost")
            {
                return Err("invalid_link");
            }
            Ok(LinkKind::File)
        }
        _ => Err("unsupported_scheme"),
    }
}

/// Run an opener only after link validation. The closure makes the policy
/// usable by any native opener without changing an existing public API.
pub fn open_link_with(
    value: &str,
    open: impl FnOnce(&str) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    validate_link(value)?;
    open(value)
}

#[derive(Serialize)]
pub struct Status {
    vault_selected: bool,
    key_selected: bool,
    root: Option<GroupSummary>,
    dirty: bool,
    discard_required: bool,
}

#[derive(Serialize)]
struct GroupSummary {
    id: [u8; 16],
    name: String,
    entries: Vec<EntrySummary>,
    groups: Vec<GroupSummary>,
}

#[derive(Serialize)]
struct EntrySummary {
    id: EntryId,
    title: String,
}

fn summarize(group: &Group) -> GroupSummary {
    GroupSummary {
        id: group.id,
        name: group.name.clone(),
        entries: group
            .entries
            .iter()
            .map(|entry| EntrySummary {
                id: entry.id,
                title: entry
                    .fields
                    .iter()
                    .find(|field| field.name == "Title" && !field.protected)
                    .map_or_else(|| "(untitled)".to_owned(), |field| field.value.clone()),
            })
            .collect(),
        groups: group.groups.iter().map(summarize).collect(),
    }
}

pub(crate) fn scrub_entry(entry: &mut Entry) {
    for field in &mut entry.fields {
        field.name.zeroize();
        field.value.zeroize();
    }
    for attachment in &mut entry.attachments {
        attachment.name.zeroize();
        attachment.data.zeroize();
    }
    for historical in &mut entry.history {
        scrub_entry(historical);
    }
}

pub(crate) fn scrub_group(group: &mut Group) {
    group.name.zeroize();
    for entry in &mut group.entries {
        scrub_entry(entry);
    }
    for child in &mut group.groups {
        scrub_group(child);
    }
}

struct Opened {
    vault: Vault,
    // Production storage owns the encrypted snapshot, credentials and lease.
    storage: Option<Storage>,
    journal: Vec<Edit>,
    #[cfg(test)]
    _test_lease: Option<Box<dyn Send>>,
}

impl Drop for Opened {
    fn drop(&mut self) {
        scrub_group(&mut self.vault.root);
    }
}

#[derive(Default)]
pub struct Session {
    selected: Option<PathBuf>,
    key: Option<PathBuf>,
    opened: Option<Opened>,
    last_activity: Option<Instant>,
    dirty: bool,
    discard_required: bool,
}

impl Session {
    pub fn status(&self) -> Status {
        Status {
            vault_selected: self.selected.is_some(),
            key_selected: self.key.is_some(),
            root: self
                .opened
                .as_ref()
                .filter(|_| !self.discard_required)
                .map(|opened| summarize(&opened.vault.root)),
            dirty: self.dirty,
            discard_required: self.discard_required,
        }
    }

    pub fn select_vault(&mut self, path: PathBuf) -> Result<(), &'static str> {
        if self.opened.is_some()
            || !path.is_absolute()
            || !path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("kdbx"))
        {
            return Err("invalid_input");
        }
        self.selected = Some(path);
        self.key = None;
        Ok(())
    }

    /// Strict entry point for a path which has not already been validated by
    /// the native picker. `known` is the trusted list of vault paths.
    pub fn select_vault_strict(
        &mut self,
        path: PathBuf,
        origin: VaultPathOrigin,
        known: &[PathBuf],
    ) -> Result<(), &'static str> {
        let path = validate_vault_path(&path, origin, known)?;
        self.select_vault(path)
    }

    pub fn select_key(&mut self, path: PathBuf) -> Result<(), &'static str> {
        if self.opened.is_some() || self.selected.is_none() || !path.is_absolute() {
            return Err("invalid_input");
        }
        self.key = Some(path);
        Ok(())
    }

    pub fn clear_key(&mut self) -> Result<(), &'static str> {
        if self.opened.is_some() {
            return Err("invalid_input");
        }
        self.key = None;
        Ok(())
    }

    /// Production unlock through the storage lease and bounded KDBX reader.
    pub fn unlock(&mut self, password: Option<Zeroizing<String>>) -> Result<(), &'static str> {
        self.validate_unlock(&password)?;
        let selected = self.selected.as_deref().ok_or("invalid_input")?;
        let (vault, storage) = crate::storage_open::open(
            selected,
            self.key.as_deref(),
            password.as_ref().map(|value| value.as_str()),
        )?;
        self.start(Opened {
            vault,
            storage: Some(storage),
            journal: Vec::new(),
            #[cfg(test)]
            _test_lease: None,
        });
        Ok(())
    }

    fn validate_unlock(&self, password: &Option<Zeroizing<String>>) -> Result<(), &'static str> {
        if self.opened.is_some()
            || (password.is_none() && self.key.is_none())
            || password.as_ref().is_some_and(|value| value.len() > 4096)
        {
            return Err("invalid_input");
        }
        Ok(())
    }

    fn start(&mut self, opened: Opened) {
        self.opened = Some(opened);
        self.last_activity = Some(Instant::now());
        self.dirty = false;
        self.discard_required = false;
    }

    #[cfg(test)]
    fn unlock_with(
        &mut self,
        password: Option<Zeroizing<String>>,
        open: impl FnOnce(
            &Path,
            Option<&Path>,
            Option<&str>,
        ) -> Result<(Vault, Box<dyn Send>), &'static str>,
    ) -> Result<(), &'static str> {
        self.validate_unlock(&password)?;
        let selected = self.selected.as_deref().ok_or("invalid_input")?;
        let (vault, lease) = open(
            selected,
            self.key.as_deref(),
            password.as_ref().map(|value| value.as_str()),
        )?;
        self.start(Opened {
            vault,
            storage: None,
            journal: Vec::new(),
            _test_lease: Some(lease),
        });
        Ok(())
    }

    pub fn edit(&mut self, change: Edit) -> Result<(), &'static str> {
        self.expire(Instant::now());
        if self.discard_required {
            return Err("confirmation_required");
        }
        let opened = self.opened.as_mut().ok_or("locked")?;
        edit::apply(&mut opened.vault.root, change.clone())?;
        opened.journal.push(change);
        self.dirty = true;
        Ok(())
    }

    pub fn search(&mut self, query: &str) -> Result<Vec<EntryId>, &'static str> {
        self.expire(Instant::now());
        if self.discard_required {
            return Err("confirmation_required");
        }
        let opened = self.opened.as_ref().ok_or("locked")?;
        edit::search(&opened.vault.root, query)
    }

    /// Prepare a verified ordered patch, atomically publish, then renew the
    /// lease. Never clear the journal on an error.
    pub fn save(&mut self) -> Result<(), &'static str> {
        let opened = self.opened.as_mut().ok_or("locked")?;
        if !self.dirty {
            return Ok(());
        }
        let selected = self.selected.as_deref().ok_or("invalid_input")?;
        let storage = opened.storage.as_mut().ok_or("storage_unavailable")?;
        let patch = PreparedPatch::from_edits(&opened.journal);
        if let Err(error) = storage.save(selected, &patch.0) {
            if storage.uncertain() {
                // Publication may have happened, but ownership/durability
                // could not be proved. Freeze; don't replay the old journal.
                self.discard_required = true;
            }
            return Err(error);
        }
        opened.journal.clear();
        self.dirty = false;
        if self.discard_required {
            self.lock(false)?;
        } else {
            self.last_activity = Some(Instant::now());
        }
        Ok(())
    }

    pub fn entry_detail(&mut self, id: EntryId) -> Result<EntryDetail, &'static str> {
        Ok(edit::detail(self.entry(id)?))
    }

    fn entry(&mut self, id: EntryId) -> Result<&Entry, &'static str> {
        self.expire(Instant::now());
        if self.discard_required {
            return Err("confirmation_required");
        }
        let opened = self.opened.as_ref().ok_or("locked")?;
        edit::entry(&opened.vault.root, id).ok_or("not_found")
    }

    pub fn field(&mut self, id: EntryId, name: FieldName) -> Result<SecretString, &'static str> {
        let entry = self.entry(id)?;
        let value = entry
            .fields
            .iter()
            .find(|field| field.name == name.name())
            .ok_or("not_found")?;
        if value.value.len() > 65536 {
            return Err("invalid_input");
        }
        Ok(SecretString::new(value.value.clone()))
    }

    pub fn require_open(&mut self) -> Result<(), &'static str> {
        self.expire(Instant::now());
        if self.discard_required {
            return Err("confirmation_required");
        }
        self.opened.as_ref().ok_or("locked")?;
        Ok(())
    }

    pub fn is_active(&self) -> bool {
        self.opened.is_some() && !self.discard_required
    }

    pub fn has_unsaved_changes(&self) -> bool {
        self.dirty
    }

    pub fn activity(&mut self, now: Instant) {
        self.expire(now);
        if self.opened.is_some() && !self.discard_required {
            self.last_activity = Some(now);
        }
    }

    pub fn expire(&mut self, now: Instant) {
        if self
            .last_activity
            .is_some_and(|last| now.saturating_duration_since(last) >= IDLE_TIMEOUT)
        {
            // Dirty state is hidden and frozen, not silently discarded.
            // Full secret eviction requires a real encrypted save or consent.
            let _ = self.lock(false);
        }
    }

    pub fn lock(&mut self, discard_confirmed: bool) -> Result<(), &'static str> {
        if self.dirty && !discard_confirmed {
            self.discard_required = true;
            return Err("confirmation_required");
        }
        self.opened = None;
        self.key = None;
        self.last_activity = None;
        self.dirty = false;
        self.discard_required = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use vault_core::{DatabaseKey, Field, ReadLimits};

    fn session() -> Session {
        let mut state = Session::default();
        state
            .select_vault(std::env::temp_dir().join("synthetic.kdbx"))
            .unwrap();
        state
    }

    fn synthetic() -> Vault {
        Vault {
            root: Group {
                id: [0; 16],
                name: "Synthetic group".into(),
                groups: vec![],
                entries: vec![Entry {
                    id: [1; 16],
                    fields: vec![
                        Field {
                            name: "Title".into(),
                            value: "Synthetic title".into(),
                            protected: false,
                        },
                        Field {
                            name: "Password".into(),
                            value: "not-a-real-password".into(),
                            protected: true,
                        },
                    ],
                    attachments: vec![],
                    history: vec![],
                }],
            },
        }
    }

    struct Lease(Arc<AtomicBool>);

    impl Drop for Lease {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn only_success_exposes_titles_and_lock_releases_lease() {
        let mut state = session();
        assert!(state.status().root.is_none());
        let released = Arc::new(AtomicBool::new(false));
        state
            .unlock_with(Some(Zeroizing::new("synthetic".into())), |_, _, _| {
                Ok((synthetic(), Box::new(Lease(Arc::clone(&released)))))
            })
            .unwrap();
        let root = state.status().root.unwrap();
        assert_eq!(root.entries[0].title, "Synthetic title");
        assert!(!released.load(Ordering::SeqCst));
        assert!(state.clear_key().is_err());
        state.lock(false).unwrap();
        assert!(state.status().root.is_none());
        assert!(released.load(Ordering::SeqCst));
    }

    #[test]
    fn invalid_credentials_and_corrupt_input_remain_locked() {
        let mut state = session();
        assert_eq!(
            state.unlock_with(None, |_, _, _| unreachable!()),
            Err("invalid_input")
        );
        assert_eq!(
            state.unlock_with(
                Some(Zeroizing::new("x".repeat(4097))),
                |_, _, _| unreachable!()
            ),
            Err("invalid_input")
        );
        let result = state.unlock_with(
            Some(Zeroizing::new("synthetic".into())),
            |_, _, password| {
                let key = DatabaseKey::new().with_password(password.unwrap());
                vault_core::open(&b"invalid synthetic KDBX"[..], key, &ReadLimits::default())
                    .map(|vault| (vault, Box::new(()) as Box<dyn Send>))
                    .map_err(|_| "invalid_vault")
            },
        );
        assert_eq!(result, Err("invalid_vault"));
        assert!(state.status().root.is_none());
    }

    #[test]
    fn rejects_relative_paths_and_redacts_protected_titles() {
        let mut state = Session::default();
        assert_eq!(
            state.select_vault(PathBuf::from("synthetic.kdbx")),
            Err("invalid_input")
        );
        let mut vault = synthetic();
        vault.root.entries[0].fields[0].protected = true;
        assert_eq!(summarize(&vault.root).entries[0].title, "(untitled)");
    }

    struct PolicyDir(PathBuf);

    impl PolicyDir {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);
            loop {
                let path = std::env::temp_dir().join(format!(
                    "keeweb-path-policy-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("synthetic policy directory: {error}"),
                }
            }
        }
    }

    impl Drop for PolicyDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn strict_vault_path_policy_rejects_front_and_unknown_paths_without_writes() {
        let dir = PolicyDir::new();
        let known = dir.0.join("known.kdbx");
        let outside = dir.0.join("outside.kdbx");
        fs::write(&known, b"known synthetic vault").unwrap();
        fs::write(&outside, b"outside synthetic vault").unwrap();
        let before = fs::read_dir(&dir.0).unwrap().count();

        let mut session = Session::default();
        assert_eq!(
            session.select_vault_strict(
                outside.clone(),
                VaultPathOrigin::Known,
                &[known.clone()],
            ),
            Err("invalid_input")
        );
        assert_eq!(
            session.select_vault_strict(
                outside.clone(),
                VaultPathOrigin::Front,
                &[known.clone(), outside.clone()],
            ),
            Err("invalid_input")
        );
        let missing = dir.0.join("missing.kdbx");
        assert_eq!(
            session.select_vault_strict(missing.clone(), VaultPathOrigin::Native, &[]),
            Err("invalid_input")
        );
        assert!(!missing.exists());
        assert_eq!(fs::read(&outside).unwrap(), b"outside synthetic vault");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), before);

        session
            .select_vault_strict(known.clone(), VaultPathOrigin::Known, &[known.clone()])
            .unwrap();
        assert_eq!(
            validate_vault_path(&known, VaultPathOrigin::Native, &[]),
            Ok(fs::canonicalize(&known).unwrap())
        );
    }

    #[test]
    fn links_are_validated_before_the_native_opener() {
        for (value, kind) in [
            ("https://example.com/synthetic", LinkKind::Https),
            ("http://example.com/synthetic", LinkKind::Http),
            ("mailto:synthetic@example.com", LinkKind::Mailto),
            ("file:///tmp/synthetic.txt", LinkKind::File),
        ] {
            assert_eq!(validate_link(value), Ok(kind));
        }
        for value in [
            "javascript:alert(1)",
            "ftp://example.com/synthetic",
            "https://user:secret@example.com/",
            "file://remote.example/synthetic",
            "mailto:",
            "https://example.com/\n",
        ] {
            assert!(validate_link(value).is_err(), "{value}");
        }

        let mut opened = 0;
        open_link_with("https://example.com/synthetic", |value| {
            assert_eq!(value, "https://example.com/synthetic");
            opened += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(opened, 1);
        let result = open_link_with("javascript:alert(1)", |_| {
            opened += 1;
            Ok(())
        });
        assert_eq!(result, Err("unsupported_scheme"));
        assert_eq!(opened, 1);
    }

    #[test]
    fn policy_errors_do_not_echo_paths_or_vault_data() {
        let dir = PolicyDir::new();
        let path = dir.0.join("private-vault-name.kdbx");
        fs::write(&path, b"private-vault-content").unwrap();
        let path_text = path.to_string_lossy().into_owned();
        let error = validate_vault_path(&path, VaultPathOrigin::Front, &[]).unwrap_err();
        assert_eq!(error, "invalid_input");
        assert!(!error.contains(path_text.as_str()));
        assert!(!error.contains("private-vault-content"));

        let error = validate_link("javascript:private-vault-content").unwrap_err();
        assert_eq!(error, "unsupported_scheme");
        assert!(!error.contains("private-vault-content"));
    }

    #[test]
    fn inactivity_lock_and_activity_reset() {
        let mut state = session();
        state
            .unlock_with(Some(Zeroizing::new("synthetic".into())), |_, _, _| {
                Ok((synthetic(), Box::new(())))
            })
            .unwrap();
        let start = state.last_activity.unwrap();
        state.activity(start + IDLE_TIMEOUT - Duration::from_secs(1));
        state.expire(start + IDLE_TIMEOUT);
        assert!(state.status().root.is_some());
        state.expire(start + IDLE_TIMEOUT * 2);
        assert!(state.status().root.is_none());
    }

    #[test]
    fn crud_search_and_failed_save_preserve_changes() {
        use crate::edit::{Change, FieldName};

        let mut state = session();
        state
            .unlock_with(Some(Zeroizing::new("synthetic".into())), |_, _, _| {
                Ok((synthetic(), Box::new(())))
            })
            .unwrap();
        state
            .edit(Edit::Create {
                group: [0; 16],
                id: [2; 16],
                changes: vec![Change {
                    field: FieldName::Title,
                    value: Zeroizing::new("New synthetic".into()),
                }],
            })
            .unwrap();
        assert_eq!(state.search("NEW").unwrap(), vec![[2; 16]]);
        state
            .edit(Edit::Update {
                id: [2; 16],
                changes: vec![Change {
                    field: FieldName::Title,
                    value: Zeroizing::new("Changed".into()),
                }],
            })
            .unwrap();
        assert_eq!(state.search("changed").unwrap(), vec![[2; 16]]);
        assert!(state.search("not-a-real-password").unwrap().is_empty());
        state.edit(Edit::Delete { id: [1; 16] }).unwrap();
        assert_eq!(state.search("").unwrap(), vec![[2; 16]]);
        assert_eq!(state.save(), Err("storage_unavailable"));
        assert!(state.has_unsaved_changes());
        let start = state.last_activity.unwrap();
        state.expire(start + IDLE_TIMEOUT);
        assert!(state.status().root.is_none());
        assert!(state.status().discard_required);
        assert_eq!(state.lock(false), Err("confirmation_required"));
        assert!(state.opened.is_some());
        state.lock(true).unwrap();
        assert!(state.opened.is_none());
    }

    #[test]
    fn protected_field_access_is_explicit_and_unrelated_fields_survive_edit() {
        use crate::edit::{Change, FieldName};
        let mut state = session();
        state
            .unlock_with(Some(Zeroizing::new("synthetic".into())), |_, _, _| {
                let mut vault = synthetic();
                vault.root.entries[0].fields.push(Field {
                    name: "Custom".into(),
                    value: "preserve".into(),
                    protected: true,
                });
                Ok((vault, Box::new(())))
            })
            .unwrap();
        let detail = state.entry_detail([1; 16]).unwrap();
        assert!(detail
            .fields
            .iter()
            .find(|field| field.field == FieldName::Password)
            .unwrap()
            .value
            .is_none());
        state
            .edit(Edit::Update {
                id: [1; 16],
                changes: vec![Change {
                    field: FieldName::Title,
                    value: Zeroizing::new("Updated".into()),
                }],
            })
            .unwrap();
        assert_eq!(
            state
                .field([1; 16], FieldName::Password)
                .unwrap()
                .expose_secret(),
            "not-a-real-password"
        );
        assert!(state
            .entry([1; 16])
            .unwrap()
            .fields
            .iter()
            .any(|field| field.name == "Custom" && field.protected && field.value == "preserve"));
        state.lock(true).unwrap();
        assert!(state.field([1; 16], FieldName::Password).is_err());
    }
}
