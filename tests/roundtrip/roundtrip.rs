use super::*;
use keepass::{config::KdfConfig, db::Value};

const PASSWORD: &str = "synthetic-fixture-only";

fn key() -> DatabaseKey {
    DatabaseKey::new().with_password(PASSWORD)
}

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> std::io::Result<Self> {
        loop {
            let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("keeweb-t3-{}-{serial}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut db = Database::new();
    db.config.kdf_config = KdfConfig::Aes { rounds: 100 };
    {
        let mut root = db.root_mut();
        root.name = "Synthetic fixture".into();
        let mut group = root.add_group();
        group.name = "Synthetic group".into();
        let mut entry = group.add_entry();
        entry.set_unprotected("Title", "Synthetic example");
        entry.set_protected("Password", "old-fake-password");
        entry.set_unprotected("UnknownVendorField", "fake-custom-value");
        entry.add_attachment("example.bin", Value::protected(vec![1, 2, 3]));
        entry.edit_tracking(|tracked| {
            tracked.set_protected("Password", "not-a-real-password");
        });
    }
    let mut bytes = Vec::new();
    db.save(&mut bytes, key())?;
    Ok(bytes)
}

#[test]
fn roundtrip_and_edit() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new()?;
    let source = fixture()?;
    let target = dir.0.join("original.kdbx");
    fs::write(&target, &source)?;
    let limits = ReadLimits::default();
    let writer: &dyn VaultWriter = &KeepassWriter;

    let candidate = writer.prepare(&source, key(), None, &target, &limits)?;
    assert_eq!(candidate.path().parent(), target.parent());
    assert_ne!(candidate.path(), target);
    let unchanged = fs::read(candidate.path())?;
    let mut expected = Database::parse(&source, key())?;
    assert!(expected == Database::parse(&unchanged, key())?);
    let temp_path = candidate.path().to_owned();
    drop(candidate);
    assert!(!temp_path.exists());

    let vault = read(&source, key(), &limits)?;
    let group = vault.root.groups.first().ok_or("missing group")?;
    let entry = group.entries.first().ok_or("missing entry")?;
    let edit = FieldEdit {
        entry: entry.id,
        name: "Password",
        value: "edited-synthetic-value",
    };
    let id = expected
        .iter_all_entries()
        .next()
        .ok_or("missing entry")?
        .id();
    expected
        .entry_mut(id)
        .ok_or("missing entry")?
        .set_protected(edit.name, edit.value);

    let candidate = writer.prepare(&source, key(), Some(&edit), &target, &limits)?;
    let written = fs::read(candidate.path())?;
    assert!(expected == Database::parse(&written, key())?);
    let vault = read(&written, key(), &limits)?;
    let group = vault.root.groups.first().ok_or("missing group")?;
    let entry = group.entries.first().ok_or("missing entry")?;
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "Password" && f.value == edit.value && f.protected));
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "UnknownVendorField" && f.value == "fake-custom-value"));
    assert!(entry
        .attachments
        .iter()
        .any(|a| a.name == "example.bin" && a.data == [1, 2, 3] && a.protected));
    assert!(entry.history.iter().any(|h| h
        .fields
        .iter()
        .any(|f| f.name == "Password" && f.value == "old-fake-password")));
    assert!(fs::read(&target)? == source);
    Ok(())
}

#[test]
fn rejected_inputs_leave_no_candidate() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new()?;
    let target = dir.0.join("original.kdbx");
    let source = fixture()?;
    fs::write(&target, &source)?;
    let limits = ReadLimits::default();
    let writer = KeepassWriter;
    assert!(writer
        .prepare(
            &source,
            DatabaseKey::new().with_password("wrong-synthetic-password"),
            None,
            &target,
            &limits,
        )
        .is_err());
    let edit = FieldEdit {
        entry: [0; 16],
        name: "Missing",
        value: "fake",
    };
    assert!(matches!(
        writer.prepare(&source, key(), Some(&edit), &target, &limits),
        Err(WriteError::MissingField)
    ));
    assert!(writer
        .prepare(&source[..12], key(), None, &target, &limits)
        .is_err());
    assert_eq!(fs::read_dir(&dir.0)?.count(), 1);
    assert!(fs::read(&target)? == source);
    Ok(())
}

// Explicit independent-fixture recipe. The regular tests never launch npm.
// Run after generating T1 fixtures, with a new output directory.
#[test]
#[ignore = "requires generated T1 fixtures and an explicit synthetic output directory"]
fn export_for_keepassxc() -> Result<(), Box<dyn std::error::Error>> {
    let output = PathBuf::from(std::env::var("KEEWEB_T3_OUTPUT")?);
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let limits = ReadLimits::default();
    for version in ["4.0", "4.1"] {
        let source = fs::read(
            root.join("fixtures/generated")
                .join(format!("synthetic-{version}.kdbx")),
        )?;
        let target = output.join(format!("roundtrip-{version}.kdbx"));
        let candidate = KeepassWriter.prepare(&source, key(), None, &target, &limits)?;
        let mut expected = Database::parse(&source, key())?;
        expected.upgrade()?;
        let bytes = fs::read(candidate.path())?;
        assert!(expected == Database::parse(&bytes, key())?);
        // Never overwrite an existing export.
        fs::hard_link(candidate.path(), &target)?;
    }
    let source = fixture()?;
    let target = output.join("rich-4.1.kdbx");
    let candidate = KeepassWriter.prepare(&source, key(), None, &target, &limits)?;
    fs::hard_link(candidate.path(), &target)?;
    Ok(())
}

#[test]
fn authenticated_xml_loss_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new()?;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let status = std::process::Command::new("node")
        .arg(root.join("tests/roundtrip/generate.cjs"))
        .arg(&dir.0)
        .status()?;
    assert!(status.success());
    let limits = ReadLimits::default();
    let writer = KeepassWriter;
    for (name, expected_path) in [
        ("unknown_element", "VendorExtension"),
        ("unknown_attribute", "@VendorFlag"),
        ("unknown_custom_data", "VendorExtra"),
        ("lost_value", "DataTransferObfuscation"),
    ] {
        let target = dir.0.join(format!("{name}.kdbx"));
        let source = fs::read(&target)?;
        // Prove the fixture is authenticated and accepted by the T2 parser.
        read(&source, key(), &limits)?;
        let before = fs::read_dir(&dir.0)?.count();
        let error = match writer.prepare(&source, key(), None, &target, &limits) {
            Err(error) => error,
            Ok(_) => return Err("unpreservable XML was accepted".into()),
        };
        assert!(
            matches!(&error, WriteError::XmlLoss(path) if path.contains(expected_path)),
            "{error}"
        );
        assert!(error.to_string().contains(expected_path));
        assert!(fs::read(&target)? == source);
        assert_eq!(fs::read_dir(&dir.0)?.count(), before);
    }

    let target = dir.0.join("representable.kdbx");
    let source = fs::read(&target)?;
    let candidate = writer.prepare(&source, key(), None, &target, &limits)?;
    let written = fs::read(candidate.path())?;
    assert!(Database::parse(&source, key())? == Database::parse(&written, key())?);
    let vault = read(&source, key(), &limits)?;
    let entry = vault.root.entries.first().ok_or("missing entry")?;
    let edit = FieldEdit {
        entry: entry.id,
        name: "VendorField",
        value: "edited & <synthetic>",
    };
    let edited = writer.prepare(&source, key(), Some(&edit), &target, &limits)?;
    let vault = read(&fs::read(edited.path())?, key(), &limits)?;
    let entry = vault.root.entries.first().ok_or("missing entry")?;
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == edit.name && f.value == edit.value));
    assert!(fs::read(&target)? == source);
    Ok(())
}
