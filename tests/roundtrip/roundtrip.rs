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

// Copy the pre-generated synthetic vaults: tests never start node themselves.
fn copy_generated(dir: &TestDir) -> Result<(), Box<dyn std::error::Error>> {
    let source =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/generated-roundtrip");
    for name in FIXTURES {
        let file = format!("{name}.kdbx");
        fs::copy(source.join(&file), dir.0.join(&file)).map_err(|error| {
            format!("{file} unavailable ({error}): run `node tests/roundtrip/generate.cjs` (see fixtures/README.md)")
        })?;
    }
    Ok(())
}

#[test]
fn authenticated_xml_loss_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new()?;
    copy_generated(&dir)?;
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

fn generated_patch_source(dir: &TestDir) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    copy_generated(dir)?;
    Ok(fs::read(dir.0.join("patch.kdbx"))?)
}

#[test]
fn patch_create_and_reopen_exact_fields() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new()?;
    let source = generated_patch_source(&dir)?;
    let target = dir.0.join("patch.kdbx");
    let limits = ReadLimits::default();
    let original = read(&source, key(), &limits)?;
    let entry = [0x73; 16];
    let mut patch = KeepassWriter::new_patch();
    patch.create_entry(
        original.root.id,
        entry,
        vec![
            ("Title".into(), "New & <synthetic>".into(), false),
            ("Password".into(), "new-fake-password".into(), true),
            ("VendorField".into(), "custom".into(), false),
        ],
    );
    let before = fs::read_dir(&dir.0)?.count();
    let writer: &dyn VaultWriter = &KeepassWriter;
    let candidate = writer.prepare_patch(&source, key(), &patch, &target, &limits)?;
    let temp = candidate.path().to_owned();
    assert_eq!(temp.parent(), target.parent());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&temp)?.permissions().mode() & 0o777, 0o600);
    }
    let bytes = fs::read(&temp)?;
    assert_eq!(inspect_header(&bytes, &limits)?.version, Version::Kdbx41);
    let reopened = read(&bytes, key(), &limits)?;
    assert_eq!(reopened.root.entries.len(), original.root.entries.len() + 1);
    let added = reopened
        .root
        .entries
        .iter()
        .find(|candidate| candidate.id == entry)
        .ok_or("missing created entry")?;
    assert_eq!(added.fields.len(), 3);
    for (name, value, protected) in [
        ("Title", "New & <synthetic>", false),
        ("Password", "new-fake-password", true),
        ("VendorField", "custom", false),
    ] {
        assert!(added
            .fields
            .iter()
            .any(|f| f.name == name && f.value == value && f.protected == protected));
    }
    assert!(added.history.is_empty());
    assert!(fs::read(&target)? == source);
    drop(candidate);
    assert!(!temp.exists());
    assert_eq!(fs::read_dir(&dir.0)?.count(), before);
    Ok(())
}

#[test]
fn patch_updates_current_values_and_preserves_history() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new()?;
    let source = generated_patch_source(&dir)?;
    let target = dir.0.join("patch.kdbx");
    let limits = ReadLimits::default();
    let original = read(&source, key(), &limits)?;
    let entry = original.root.entries.first().ok_or("missing entry")?;
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "Password" && f.value == "current-fake-password" && f.protected));
    let patch = VaultPatch {
        ops: vec![
            PatchOp::UpdateField {
                entry: entry.id,
                name: "Title".into(),
                value: "Updated title".into(),
            },
            PatchOp::UpdateField {
                entry: entry.id,
                name: "Password".into(),
                value: "updated-fake-password".into(),
            },
        ],
    };
    let candidate = KeepassWriter.prepare_patch(&source, key(), &patch, &target, &limits)?;
    let bytes = fs::read(candidate.path())?;
    let mut expected = Database::parse(&source, key())?;
    let id = expected
        .iter_all_entries()
        .find(|e| e.id().uuid().as_bytes() == &entry.id)
        .map(|e| e.id())
        .ok_or("missing entry")?;
    {
        let mut current = expected.entry_mut(id).ok_or("missing entry")?;
        current.set_unprotected("Title", "Updated title");
        current.set_protected("Password", "updated-fake-password");
    }
    assert!(expected == Database::parse(&bytes, key())?);
    let reopened = read(&bytes, key(), &limits)?;
    let entry = reopened.root.entries.first().ok_or("missing entry")?;
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "Title" && f.value == "Updated title" && !f.protected));
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "Password" && f.value == "updated-fake-password" && f.protected));
    assert!(entry.history.iter().any(|h| h
        .fields
        .iter()
        .any(|f| { f.name == "Password" && f.value == "old-fake-password" && f.protected })));
    assert!(entry.history.iter().any(|h| h
        .fields
        .iter()
        .any(|f| { f.name == "Title" && f.value == "Historical title" && !f.protected })));
    assert!(fs::read(&target)? == source);
    Ok(())
}

#[test]
fn patch_deletes_exact_entry_subtree() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new()?;
    let source = generated_patch_source(&dir)?;
    let target = dir.0.join("patch.kdbx");
    let limits = ReadLimits::default();
    let original = read(&source, key(), &limits)?;
    let removed = original.root.entries.first().ok_or("missing entry")?.id;
    let mut patch = KeepassWriter::new_patch();
    patch.delete_entry(removed);
    let candidate = KeepassWriter.prepare_patch(&source, key(), &patch, &target, &limits)?;
    let bytes = fs::read(candidate.path())?;
    let mut expected = Database::parse(&source, key())?;
    let id = expected
        .iter_all_entries()
        .find(|e| e.id().uuid().as_bytes() == &removed)
        .map(|e| e.id())
        .ok_or("missing entry")?;
    expected.entry_mut(id).ok_or("missing entry")?.remove();
    assert!(expected == Database::parse(&bytes, key())?);
    let reopened = read(&bytes, key(), &limits)?;
    assert_eq!(reopened.root.entries.len(), 1);
    assert!(reopened.root.entries.iter().all(|e| e.id != removed));
    assert!(reopened.root.entries[0]
        .fields
        .iter()
        .any(|f| f.name == "Title" && f.value == "Sibling"));
    assert!(fs::read(&target)? == source);
    Ok(())
}

#[test]
fn patch_multi_operation_is_atomic_and_ordered() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new()?;
    let source = generated_patch_source(&dir)?;
    let target = dir.0.join("patch.kdbx");
    let limits = ReadLimits::default();
    let original = read(&source, key(), &limits)?;
    let entry = original.root.entries.first().ok_or("missing entry")?.id;
    let new_id = [0x74; 16];
    let before = fs::read_dir(&dir.0)?.count();
    let writer = KeepassWriter;
    for invalid in [
        PatchOp::CreateEntry {
            group: [0; 16],
            entry: new_id,
            fields: vec![],
        },
        PatchOp::DeleteEntry { entry: [0; 16] },
        PatchOp::UpdateField {
            entry,
            name: "Missing".into(),
            value: "fake".into(),
        },
        PatchOp::CreateEntry {
            group: original.root.id,
            entry,
            fields: vec![],
        },
        PatchOp::CreateEntry {
            group: original.root.id,
            entry: new_id,
            fields: vec![
                ("Title".into(), "fake1".into(), false),
                ("Title".into(), "fake2".into(), true),
            ],
        },
    ] {
        let patch = VaultPatch {
            ops: vec![
                PatchOp::UpdateField {
                    entry,
                    name: "Title".into(),
                    value: "Never published".into(),
                },
                invalid,
            ],
        };
        assert!(matches!(
            writer.prepare_patch(&source, key(), &patch, &target, &limits),
            Err(WriteError::MissingField)
        ));
        assert!(fs::read(&target)? == source);
        assert_eq!(fs::read_dir(&dir.0)?.count(), before);
    }
    let mut patch = KeepassWriter::new_patch();
    patch.create_entry(
        original.root.id,
        new_id,
        vec![("Title".into(), "first".into(), false)],
    );
    patch.update_field(new_id, "Title".into(), "second".into());
    patch.delete_entry(entry);
    let candidate = writer.prepare_patch(&source, key(), &patch, &target, &limits)?;
    let reopened = read(&fs::read(candidate.path())?, key(), &limits)?;
    assert!(reopened.root.entries.iter().all(|e| e.id != entry));
    assert!(reopened.root.entries.iter().any(|e| e.id == new_id
        && e.fields
            .iter()
            .any(|f| f.name == "Title" && f.value == "second" && !f.protected)));
    drop(candidate);
    assert!(fs::read(&target)? == source);
    assert_eq!(fs::read_dir(&dir.0)?.count(), before);
    Ok(())
}

#[test]
fn patch_refuses_unrelated_authenticated_xml_loss() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new()?;
    generated_patch_source(&dir)?;
    let target = dir.0.join("patch_unknown.kdbx");
    let source = fs::read(&target)?;
    let limits = ReadLimits::default();
    let original = read(&source, key(), &limits)?;
    let entry = original.root.entries.first().ok_or("missing entry")?.id;
    let mut patch = KeepassWriter::new_patch();
    patch.update_field(entry, "Title".into(), "fake update".into());
    let before = fs::read_dir(&dir.0)?.count();
    assert!(matches!(
        KeepassWriter.prepare_patch(&source, key(), &patch, &target, &limits),
        Err(WriteError::XmlLoss(path)) if path.contains("VendorExtra")
    ));
    assert!(fs::read(&target)? == source);
    assert_eq!(fs::read_dir(&dir.0)?.count(), before);
    Ok(())
}

#[test]
fn patch_set_field_adds_missing_fields_before_history() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new()?;
    let source = generated_patch_source(&dir)?;
    let target = dir.0.join("patch.kdbx");
    let limits = ReadLimits::default();
    let original = read(&source, key(), &limits)?;
    let entry = original.root.entries.first().ok_or("missing entry")?;
    let history_len = entry.history.len();
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "Password" && f.value == "current-fake-password" && f.protected));
    assert!(entry.history.iter().any(|h| h
        .fields
        .iter()
        .any(|f| f.name == "Password" && f.value == "old-fake-password" && f.protected)));
    assert!(!entry
        .fields
        .iter()
        .any(|f| f.name == "Notes" || f.name == "otp"));

    let mut patch = KeepassWriter::new_patch();
    patch.set_field(entry.id, "Notes".into(), "fake-custom-value".into(), false);
    patch.set_field(entry.id, "otp".into(), "not-a-real-password".into(), true);
    let candidate = KeepassWriter.prepare_patch(&source, key(), &patch, &target, &limits)?;
    let bytes = fs::read(candidate.path())?;
    let reopened = read(&bytes, key(), &limits)?;
    let entry = reopened.root.entries.first().ok_or("missing entry")?;
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "Notes" && f.value == "fake-custom-value" && !f.protected));
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "otp" && f.value == "not-a-real-password" && f.protected));
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "Password" && f.value == "current-fake-password" && f.protected));
    assert!(entry.history.iter().any(|h| h
        .fields
        .iter()
        .any(|f| f.name == "Password" && f.value == "old-fake-password" && f.protected)));
    assert_eq!(entry.history.len(), history_len);
    assert!(fs::read(&target)? == source);
    Ok(())
}

#[test]
fn patch_set_field_keeps_existing_protection() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new()?;
    let source = generated_patch_source(&dir)?;
    let target = dir.0.join("patch.kdbx");
    let limits = ReadLimits::default();
    let original = read(&source, key(), &limits)?;
    let entry = original.root.entries.first().ok_or("missing entry")?;
    let field_count = entry.fields.len();
    let mut patch = KeepassWriter::new_patch();
    patch.set_field(
        entry.id,
        "Password".into(),
        "updated-fake-password".into(),
        false,
    );
    patch.set_field(entry.id, "Title".into(), "Updated title".into(), true);
    let candidate = KeepassWriter.prepare_patch(&source, key(), &patch, &target, &limits)?;
    let bytes = fs::read(candidate.path())?;
    let reopened = read(&bytes, key(), &limits)?;
    let entry = reopened.root.entries.first().ok_or("missing entry")?;
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "Password" && f.value == "updated-fake-password" && f.protected));
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "Title" && f.value == "Updated title" && !f.protected));
    assert_eq!(
        entry.fields.iter().filter(|f| f.name == "Password").count(),
        1
    );
    assert_eq!(entry.fields.iter().filter(|f| f.name == "Title").count(), 1);
    assert_eq!(entry.fields.len(), field_count);
    assert!(fs::read(&target)? == source);
    Ok(())
}

#[test]
fn invalid_patch_input_is_refused_without_touching_the_vault(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new()?;
    let source = generated_patch_source(&dir)?;
    let target = dir.0.join("patch.kdbx");
    let limits = ReadLimits::default();
    let original = read(&source, key(), &limits)?;
    let entry = original.root.entries.first().ok_or("missing entry")?.id;
    let new_id = [0x75; 16];
    let invalid_values = [
        ("   ", false),
        ("\t", false),
        ("\r\n", false),
        ("\u{a0}", false),
        ("bad\u{1}value", false),
        ("bad\u{fffd}value", true),
    ];
    for (value, protected) in invalid_values {
        let mut patch = KeepassWriter::new_patch();
        patch.set_field(entry, "Notes".into(), value.into(), protected);
        let before = fs::read_dir(&dir.0)?.count();
        assert!(matches!(
            KeepassWriter.prepare_patch(&source, key(), &patch, &target, &limits),
            Err(WriteError::InvalidInput)
        ));
        assert!(fs::read(&target)? == source);
        assert_eq!(fs::read_dir(&dir.0)?.count(), before);
    }
    for name in ["bad\u{1}name", "", "   "] {
        let mut patch = KeepassWriter::new_patch();
        patch.set_field(entry, name.into(), "fake".into(), false);
        let before = fs::read_dir(&dir.0)?.count();
        assert!(matches!(
            KeepassWriter.prepare_patch(&source, key(), &patch, &target, &limits),
            Err(WriteError::InvalidInput)
        ));
        assert!(fs::read(&target)? == source);
        assert_eq!(fs::read_dir(&dir.0)?.count(), before);
    }
    let mut patch = KeepassWriter::new_patch();
    patch.create_entry(
        original.root.id,
        new_id,
        vec![("Title".into(), "   ".into(), false)],
    );
    let before = fs::read_dir(&dir.0)?.count();
    assert!(matches!(
        KeepassWriter.prepare_patch(&source, key(), &patch, &target, &limits),
        Err(WriteError::InvalidInput)
    ));
    assert!(fs::read(&target)? == source);
    assert_eq!(fs::read_dir(&dir.0)?.count(), before);
    Ok(())
}

#[test]
fn patch_set_field_rejects_unknown_entry() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new()?;
    let source = generated_patch_source(&dir)?;
    let target = dir.0.join("patch.kdbx");
    let limits = ReadLimits::default();
    let mut patch = KeepassWriter::new_patch();
    patch.set_field([0; 16], "Notes".into(), "fake-custom-value".into(), false);
    let before = fs::read_dir(&dir.0)?.count();
    assert!(matches!(
        KeepassWriter.prepare_patch(&source, key(), &patch, &target, &limits),
        Err(WriteError::MissingField)
    ));
    assert_eq!(fs::read_dir(&dir.0)?.count(), before);
    assert!(fs::read(&target)? == source);
    Ok(())
}
