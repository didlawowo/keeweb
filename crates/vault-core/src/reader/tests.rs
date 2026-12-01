use super::*;
use keepass::{config::KdfConfig, db::Value};
use std::{fs, path::PathBuf, process::Command};

const PASSWORD: &str = "synthetic-fixture-only";

fn key() -> DatabaseKey {
    DatabaseKey::new().with_password(PASSWORD)
}

fn rich_fixture() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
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
        entry.add_attachment("example.bin", Value::protected(vec![1, 2, 3]));
        entry.edit_tracking(|tracked| {
            tracked.set_protected("Password", "not-a-real-password");
            tracked.set_unprotected("Custom", "fake-custom-value");
        });
    }
    let mut bytes = Vec::new();
    db.save(&mut bytes, key())?;
    Ok(bytes)
}

#[test]
fn rich_domain_and_limits() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = rich_fixture()?;
    let limits = ReadLimits::default();
    let vault = read(&bytes, key(), &limits)?;
    let group = vault.root.groups.first().ok_or("missing group")?;
    let entry = group.entries.first().ok_or("missing entry")?;
    assert_eq!(group.name, "Synthetic group");
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "Custom" && f.value == "fake-custom-value"));
    assert!(entry
        .fields
        .iter()
        .any(|f| f.name == "Password" && f.value == "not-a-real-password" && f.protected));
    assert!(entry
        .attachments
        .iter()
        .any(|a| a.name == "example.bin" && a.data == [1, 2, 3] && a.protected));
    assert!(entry.history.iter().any(|h| h
        .fields
        .iter()
        .any(|f| f.name == "Password" && f.value == "old-fake-password")));
    for limited in [
        ReadLimits {
            max_model_bytes: 1,
            ..limits
        },
        ReadLimits {
            max_model_items: 1,
            ..limits
        },
        ReadLimits {
            max_depth: 0,
            ..limits
        },
        ReadLimits {
            max_file_bytes: bytes.len() - 1,
            ..limits
        },
    ] {
        assert!(matches!(
            open(bytes.as_slice(), key(), &limited),
            Err(ReadError::ResourceLimit)
        ));
    }
    Ok(())
}

#[test]
fn authenticated_corruption_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = rich_fixture()?;
    let limits = ReadLimits::default();
    let header = inspect_header(&bytes, &limits)?;
    let mut bad = bytes.clone();
    *bad.get_mut(header.header_bytes + 32)
        .ok_or("missing HMAC")? ^= 1;
    assert!(matches!(
        read(&bad, key(), &limits),
        Err(ReadError::InvalidVault)
    ));
    let mut bad = bytes.clone();
    *bad.first_mut().ok_or("missing signature")? ^= 1;
    assert!(matches!(
        read(&bad, key(), &limits),
        Err(ReadError::MalformedHeader)
    ));
    let mut bad = bytes.clone();
    let offset = header.header_bytes + 64 + 32;
    bad.get_mut(offset..offset + 4)
        .ok_or("missing block length")?
        .copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        read(&bad, key(), &limits),
        Err(ReadError::MalformedHeader)
    ));
    assert!(matches!(
        read(
            &bytes,
            DatabaseKey::new().with_password("wrong-fake-password"),
            &limits
        ),
        Err(ReadError::InvalidVault)
    ));
    for size in 0..bytes.len() {
        assert!(read(
            bytes.get(..size).ok_or("invalid test offset")?,
            key(),
            &limits
        )
        .is_err());
    }
    Ok(())
}

// The existing CI generates T1 fixtures after cargo test. Generate them here
// if absent, using the unchanged T1 generator. This test intentionally fails
// if tooling is missing rather than silently skipping coverage.
fn t1_fixtures() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let generated = root.join("fixtures/generated");
    if ["3.1", "4.0", "4.1"]
        .iter()
        .all(|v| generated.join(format!("synthetic-{v}.kdbx")).is_file())
    {
        return Ok(generated);
    }
    let status = Command::new("npm")
        .current_dir(&root)
        .args([
            "install",
            "--prefix",
            "fixtures",
            "--ignore-scripts",
            "--no-package-lock",
            "--no-audit",
            "--no-fund",
        ])
        .env("GIT_CONFIG_COUNT", "2")
        .env("GIT_CONFIG_KEY_0", "url.https://github.com/.insteadOf")
        .env("GIT_CONFIG_VALUE_0", "ssh://git@github.com/")
        .env("GIT_CONFIG_KEY_1", "url.https://github.com/.insteadOf")
        .env("GIT_CONFIG_VALUE_1", "git@github.com:")
        .status()?;
    if !status.success() {
        return Err("synthetic fixture dependency installation failed".into());
    }
    if !Command::new("node")
        .current_dir(&root)
        .arg("fixtures/generate.cjs")
        .status()?
        .success()
    {
        return Err("synthetic fixture generation failed".into());
    }
    Ok(generated)
}

#[test]
fn reads_all_t1_versions() -> Result<(), Box<dyn std::error::Error>> {
    let generated = t1_fixtures()?;
    for (name, version) in [
        ("3.1", Version::Kdbx31),
        ("4.0", Version::Kdbx40),
        ("4.1", Version::Kdbx41),
    ] {
        let bytes = fs::read(generated.join(format!("synthetic-{name}.kdbx")))?;
        let limits = ReadLimits::default();
        assert_eq!(inspect_header(&bytes, &limits)?.version, version);
        let vault = read(&bytes, key(), &limits)?;
        let entry = vault
            .root
            .entries
            .first()
            .ok_or("missing synthetic entry")?;
        assert!(entry
            .fields
            .iter()
            .any(|f| f.name == "Title" && f.value == "Synthetic example"));
        assert!(entry
            .fields
            .iter()
            .any(|f| f.name == "UserName" && f.value == "fixture@example.invalid"));
        assert!(entry
            .fields
            .iter()
            .any(|f| f.name == "Password" && f.value == "not-a-real-password" && f.protected));
    }
    Ok(())
}
