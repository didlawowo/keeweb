//! Production session unlock integration tests, with only synthetic fixtures.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use keeweb_desktop::edit::{Change, Edit, FieldName};
use keeweb_desktop::session::{
    open_link_with, validate_link, validate_vault_path, LinkKind, Session, VaultPathOrigin,
};
use vault_core::ReadLimits;
use vault_storage::FileLease;
use zeroize::Zeroizing;

const PASSWORD: &str = "synthetic-fixture-only";

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "keeweb-desktop-unlock-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("synthetic test directory: {error}"),
            }
        }
    }

    fn fixture(&self) -> PathBuf {
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../fixtures/generated/synthetic-4.1.kdbx");
        let target = self.0.join("synthetic.kdbx");
        fs::copy(source, &target).expect(
            "synthetic-4.1.kdbx unavailable: run `node fixtures/generate.cjs` (see fixtures/README.md)",
        );
        target
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn selected(path: PathBuf) -> Session {
    let mut session = Session::default();
    session.select_vault(path).unwrap();
    session
}

fn password(value: &str) -> Option<Zeroizing<String>> {
    Some(Zeroizing::new(value.into()))
}

fn max_bytes() -> u64 {
    ReadLimits::default().max_file_bytes as u64
}

fn assert_locked(session: &Session) {
    assert!(!session.is_active());
    let json = serde_json::to_value(session.status()).unwrap();
    assert!(json["root"].is_null());
}

#[test]
fn unlock_real_fixture_redacts_projection_and_releases_lease() {
    let dir = TestDir::new();
    let path = dir.fixture();
    let mut session = selected(path.clone());
    session.unlock(password(PASSWORD)).unwrap();
    assert!(session.is_active());
    let ids = session.search("synthetic EXAMPLE").unwrap();
    assert_eq!(ids.len(), 1);
    let status = serde_json::to_string(&session.status()).unwrap();
    let detail = serde_json::to_string(&session.entry_detail(ids[0]).unwrap()).unwrap();
    assert!(status.contains("Synthetic example"));
    assert!(detail.contains("Synthetic example"));
    for json in [&status, &detail] {
        assert!(!json.contains(PASSWORD));
        assert!(!json.contains("not-a-real-password"));
    }
    let detail = serde_json::to_value(session.entry_detail(ids[0]).unwrap()).unwrap();
    let protected = detail["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|field| field["field"] == "Password")
        .unwrap();
    assert!(protected["value"].is_null());
    assert_eq!(protected["protected"], true);
    let error = FileLease::open_exclusive(&path, max_bytes()).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    let mut contender = selected(path.clone());
    assert_eq!(contender.unlock(password(PASSWORD)), Err("locked"));
    assert_locked(&contender);
    session.lock(false).unwrap();
    assert_locked(&session);
    drop(FileLease::open_exclusive(&path, max_bytes()).unwrap());
    contender.unlock(password(PASSWORD)).unwrap();
    drop(contender);
    drop(FileLease::open_exclusive(&path, max_bytes()).unwrap());
}

#[test]
fn wrong_password_is_redacted_and_releases_lease() {
    let dir = TestDir::new();
    let path = dir.fixture();
    let mut session = selected(path.clone());
    assert_eq!(
        session.unlock(password("wrong-synthetic-password")),
        Err("invalid_credentials")
    );
    assert_locked(&session);
    drop(FileLease::open_exclusive(&path, max_bytes()).unwrap());
}

#[test]
fn oversized_vault_is_rejected_without_loading() {
    let dir = TestDir::new();
    let path = dir.0.join("oversized.kdbx");
    File::create(&path)
        .unwrap()
        .set_len(max_bytes() + 1)
        .unwrap();
    let mut session = selected(path);
    assert_eq!(session.unlock(password(PASSWORD)), Err("invalid_input"));
    assert_locked(&session);
}

#[test]
fn oversized_keyfile_is_rejected_and_releases_vault_lease() {
    let dir = TestDir::new();
    let path = dir.fixture();
    let key = dir.0.join("oversized.key");
    File::create(&key)
        .unwrap()
        .set_len(1024 * 1024 + 1)
        .unwrap();
    let mut session = selected(path.clone());
    session.select_key(key).unwrap();
    assert_eq!(session.unlock(password(PASSWORD)), Err("invalid_input"));
    assert_locked(&session);
    drop(FileLease::open_exclusive(&path, max_bytes()).unwrap());
}

#[test]
fn valid_bounded_keyfile_is_used_for_authentication() {
    let dir = TestDir::new();
    let path = dir.fixture();
    let key = dir.0.join("synthetic.key");
    fs::write(&key, [42_u8; 32]).unwrap();
    let mut session = selected(path.clone());
    session.select_key(key).unwrap();
    // This fixture was encrypted with a password only. Adding a key file
    // must change the composite key, not silently ignore the selected file.
    assert_eq!(
        session.unlock(password(PASSWORD)),
        Err("invalid_credentials")
    );
    assert_locked(&session);
    assert_eq!(session.unlock(None), Err("invalid_credentials"));
    assert_locked(&session);
    drop(FileLease::open_exclusive(&path, max_bytes()).unwrap());
}

#[test]
fn failed_save_on_real_unlocked_fixture_keeps_dirty_state_and_lease() {
    let dir = TestDir::new();
    let path = dir.fixture();
    let mut session = selected(path.clone());
    session.unlock(password(PASSWORD)).unwrap();
    let id = session.search("Synthetic example").unwrap()[0];
    session
        .edit(Edit::Update {
            id,
            changes: vec![Change {
                field: FieldName::Title,
                value: Zeroizing::new("Updated synthetic".into()),
            }],
        })
        .unwrap();
    // Simulate a non-cooperating external writer. Length changes ensure
    // conflict detection even on filesystems with coarse mtime granularity.
    let original = fs::read(&path).unwrap();
    let mut external = fs::OpenOptions::new().append(true).open(&path).unwrap();
    external.write_all(b"external synthetic change").unwrap();
    drop(external);
    let changed = fs::read(&path).unwrap();
    assert_eq!(session.save(), Err("conflict"));
    assert!(fs::read(&path).unwrap() == changed);
    assert!(session.has_unsaved_changes());
    assert_eq!(session.search("Updated synthetic").unwrap(), vec![id]);
    assert!(FileLease::open_exclusive(&path, max_bytes()).is_err());
    assert_eq!(session.lock(false), Err("confirmation_required"));
    session.lock(true).unwrap();
    assert_locked(&session);
    fs::write(&path, original).unwrap();
    session.unlock(password(PASSWORD)).unwrap();
    assert_eq!(session.search("Synthetic example").unwrap(), vec![id]);
    session.lock(false).unwrap();
}

#[test]
fn strict_path_policy_rejects_untrusted_paths_without_writes() {
    let dir = TestDir::new();
    let known = dir.0.join("known.kdbx");
    let outside = dir.0.join("outside.kdbx");
    fs::write(&known, b"known synthetic vault").unwrap();
    fs::write(&outside, b"outside synthetic vault").unwrap();
    let before = fs::read_dir(&dir.0).unwrap().count();

    let mut session = Session::default();
    assert_eq!(
        session.select_vault_strict(
            outside.clone(),
            VaultPathOrigin::Front,
            &[known.clone(), outside.clone()],
        ),
        Err("invalid_input")
    );
    assert_eq!(
        session.select_vault_strict(
            outside.clone(),
            VaultPathOrigin::Known,
            &[known.clone()],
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
    let mut native = Session::default();
    native
        .select_vault_strict(outside, VaultPathOrigin::Native, &[])
        .unwrap();
    assert_eq!(
        validate_vault_path(&known, VaultPathOrigin::Native, &[]),
        Ok(fs::canonicalize(&known).unwrap())
    );
}

#[test]
fn link_policy_validates_before_opening() {
    for (value, kind) in [
        ("http://example.com/synthetic", LinkKind::Http),
        ("https://example.com/synthetic", LinkKind::Https),
        ("mailto:synthetic@example.com", LinkKind::Mailto),
        ("file:///tmp/synthetic.txt", LinkKind::File),
    ] {
        assert_eq!(validate_link(value), Ok(kind));
    }
    for value in [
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
    assert_eq!(
        open_link_with("javascript:private-vault-content", |_| {
            opened += 1;
            Ok(())
        }),
        Err("unsupported_scheme")
    );
    assert_eq!(opened, 1);
}

#[test]
fn path_policy_errors_are_redacted() {
    let dir = TestDir::new();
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
