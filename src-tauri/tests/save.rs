//! Real patch writer and atomic replacement integration, synthetic inputs only.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use keeweb_desktop::edit::{self, Change, Edit, FieldName};
use keeweb_desktop::session::{Session, IDLE_TIMEOUT};
use vault_core::{DatabaseKey, EntryId, ReadLimits};
use vault_storage::FileLease;
use zeroize::Zeroizing;

const PASSWORD: &str = "synthetic-fixture-only";

// Cases written by tests/roundtrip/generate.cjs.
const FIXTURES: [&str; 7] = [
    "patch",
    "patch_unknown",
    "representable",
    "unknown_element",
    "unknown_attribute",
    "unknown_custom_data",
    "lost_value",
];

struct TestDir(PathBuf);

impl TestDir {
    fn with_fixtures() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = loop {
            let path = std::env::temp_dir().join(format!(
                "keeweb-desktop-save-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => break Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("synthetic test directory: {error}"),
            }
        };
        let source =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../fixtures/generated-roundtrip");
        for name in FIXTURES {
            let file = format!("{name}.kdbx");
            if let Err(error) = fs::copy(source.join(&file), dir.0.join(&file)) {
                panic!("{file} unavailable ({error}): run `node tests/roundtrip/generate.cjs` (see fixtures/README.md)");
            }
        }
        dir
    }

    fn assert_no_staging(&self, before: usize) {
        assert_eq!(fs::read_dir(&self.0).unwrap().count(), before);
        assert!(fs::read_dir(&self.0).unwrap().all(|entry| {
            entry
                .unwrap()
                .path()
                .extension()
                .is_some_and(|ext| ext == "kdbx")
        }));
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn password() -> Option<Zeroizing<String>> {
    Some(Zeroizing::new(PASSWORD.into()))
}

fn open(path: &Path) -> Session {
    let mut session = Session::default();
    session.select_vault(path.to_owned()).unwrap();
    session.unlock(password()).unwrap();
    session
}

fn read_model(path: &Path) -> vault_core::Vault {
    let bytes = fs::read(path).unwrap();
    vault_core::read(
        &bytes,
        DatabaseKey::new().with_password(PASSWORD),
        &ReadLimits::default(),
    )
    .unwrap()
}

fn change(field: FieldName, value: &str) -> Change {
    Change {
        field,
        value: Zeroizing::new(value.into()),
    }
}

fn update(session: &mut Session, id: EntryId, field: FieldName, value: &str) {
    session
        .edit(Edit::Update {
            id,
            changes: vec![change(field, value)],
        })
        .unwrap();
}

#[test]
fn ordered_crud_save_reopen_and_renew_lease() {
    let dir = TestDir::with_fixtures();
    let path = dir.0.join("patch.kdbx");
    let before = fs::read_dir(&dir.0).unwrap().count();
    let original = read_model(&path);
    let current = original.root.entries[0].id;
    let sibling = original.root.entries[1].id;
    let new_id = [0x73; 16];
    let temporary = [0x74; 16];
    let mut session = open(&path);
    // Update twice, create twice, update then delete one created entry.
    update(&mut session, current, FieldName::Title, "Intermediate");
    update(&mut session, current, FieldName::Title, "Final title");
    update(
        &mut session,
        current,
        FieldName::Password,
        "updated-fake-password",
    );
    for id in [new_id, temporary] {
        session
            .edit(Edit::Create {
                group: original.root.id,
                id,
                changes: vec![
                    change(FieldName::Title, "New synthetic"),
                    change(FieldName::Password, "created-fake-password"),
                ],
            })
            .unwrap();
    }
    update(&mut session, new_id, FieldName::Title, "Created final");
    update(&mut session, temporary, FieldName::Title, "Will be deleted");
    session.edit(Edit::Delete { id: temporary }).unwrap();
    assert!(session.has_unsaved_changes());
    session.save().unwrap();
    assert!(!session.has_unsaved_changes());
    assert!(session.is_active());
    assert_eq!(session.search("Final title").unwrap(), vec![current]);
    let mut second = Session::default();
    second.select_vault(path.clone()).unwrap();
    assert_eq!(second.unlock(password()), Err("locked"));
    let error = FileLease::open_exclusive(&path, ReadLimits::default().max_file_bytes as u64)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    dir.assert_no_staging(before);
    let first = read_model(&path);
    let created = edit::entry(&first.root, new_id).unwrap();
    assert!(created
        .fields
        .iter()
        .any(|f| f.name == "Title" && f.value == "Created final"));
    assert!(created
        .fields
        .iter()
        .any(|f| f.name == "Password" && f.value == "created-fake-password" && f.protected));
    assert!(edit::entry(&first.root, temporary).is_none());

    // A second save must use the new encrypted source, not replay the old
    // create/delete journal. Delete an already-persisted entry this time.
    session.edit(Edit::Delete { id: new_id }).unwrap();
    update(&mut session, current, FieldName::Title, "Second save");
    session.save().unwrap();
    assert!(!session.has_unsaved_changes());
    let saved = fs::read(&path).unwrap();
    session.save().unwrap();
    assert!(fs::read(&path).unwrap() == saved);
    session.lock(false).unwrap();
    second.unlock(password()).unwrap();
    assert_eq!(second.search("Second save").unwrap(), vec![current]);
    assert_eq!(second.search("Sibling").unwrap(), vec![sibling]);
    assert!(second.search("Created final").unwrap().is_empty());
    assert!(second.search("Will be deleted").unwrap().is_empty());
    assert_eq!(
        second
            .field(current, FieldName::Password)
            .unwrap()
            .expose_secret(),
        "updated-fake-password"
    );
    let reopened = read_model(&path);
    let entry = edit::entry(&reopened.root, current).unwrap();
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "Password" && f.value == "updated-fake-password" && f.protected));
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "VendorField" && f.value == "synthetic & custom"));
    assert!(entry.history.iter().any(|h| h
        .fields
        .iter()
        .any(|f| { f.name == "Password" && f.value == "old-fake-password" && f.protected })));
    assert!(entry.history.iter().any(|h| h
        .fields
        .iter()
        .any(|f| { f.name == "Title" && f.value == "Historical title" })));
    let untouched = edit::entry(&reopened.root, sibling).unwrap();
    let old = edit::entry(&original.root, sibling).unwrap();
    assert_eq!(untouched.fields.len(), old.fields.len());
    assert!(old.fields.iter().all(|f| untouched
        .fields
        .iter()
        .any(|g| { f.name == g.name && f.value == g.value && f.protected == g.protected })));
    assert_eq!(untouched.history.len(), old.history.len());
    dir.assert_no_staging(before);
}

#[test]
fn xml_loss_preserves_bytes_dirty_journal_and_no_staging() {
    let dir = TestDir::with_fixtures();
    let path = dir.0.join("patch_unknown.kdbx");
    let original = fs::read(&path).unwrap();
    let before = fs::read_dir(&dir.0).unwrap().count();
    let mut session = open(&path);
    let id = session.search("Synthetic title").unwrap()[0];
    update(&mut session, id, FieldName::Title, "Never published");
    for _ in 0..2 {
        assert_eq!(session.save(), Err("xml_loss"));
        assert!(session.has_unsaved_changes());
        assert_eq!(session.search("Never published").unwrap(), vec![id]);
        assert!(fs::read(&path).unwrap() == original);
        dir.assert_no_staging(before);
    }
    assert_eq!(session.lock(false), Err("confirmation_required"));
    session.lock(true).unwrap();
}

#[test]
fn fields_absent_from_the_entry_are_added_on_save() {
    let dir = TestDir::with_fixtures();
    let path = dir.0.join("patch.kdbx");
    let before = fs::read_dir(&dir.0).unwrap().count();
    let mut session = open(&path);
    let id = session.search("Synthetic title").unwrap()[0];
    // Notes and otp are absent in this fixture.
    update(&mut session, id, FieldName::Notes, "Added note");
    update(&mut session, id, FieldName::Otp, "synthetic-otp");
    session.save().unwrap();
    assert!(!session.has_unsaved_changes());
    let vault = read_model(&path);
    let fields = &edit::entry(&vault.root, id).unwrap().fields;
    let has = |name, value, protected| {
        fields
            .iter()
            .any(|f| f.name == name && f.value == value && f.protected == protected)
    };
    assert!(has("Notes", "Added note", false));
    assert!(has("otp", "synthetic-otp", true));
    dir.assert_no_staging(before);
}

#[test]
fn unstorable_value_is_refused_and_the_session_still_saves() {
    let dir = TestDir::with_fixtures();
    let path = dir.0.join("patch.kdbx");
    let id = read_model(&path).root.entries[0].id;
    let mut session = open(&path);
    for value in ["   ", "\n", "bad\u{1}"] {
        let changes = vec![change(FieldName::Notes, value)];
        let refused = session.edit(Edit::Update { id, changes });
        assert_eq!(refused, Err("unsupported_value"));
    }
    update(&mut session, id, FieldName::Notes, " a\r\n<b> ");
    session.save().unwrap();
}

#[test]
fn dirty_idle_can_save_then_releases_lease() {
    let dir = TestDir::with_fixtures();
    let path = dir.0.join("patch.kdbx");
    let mut session = open(&path);
    let id = session.search("Synthetic title").unwrap()[0];
    update(&mut session, id, FieldName::Title, "Saved while frozen");
    session.expire(std::time::Instant::now() + IDLE_TIMEOUT);
    assert!(!session.is_active());
    assert!(session.has_unsaved_changes());
    session.save().unwrap();
    assert!(!session.has_unsaved_changes());
    assert!(!session.is_active());
    let mut reopened = open(&path);
    assert_eq!(reopened.search("Saved while frozen").unwrap(), vec![id]);
}
