//! Public storage API contract using only synthetic ciphertext.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use vault_storage::{replace_with, write_new_with, FileLease};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "keeweb-lease-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("test directory: {error}"),
            }
        }
    }

    fn assert_only_vault(&self) {
        let entries: Vec<_> = fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries, [std::ffi::OsString::from("vault.kdbx")]);
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn exclusive_lease_is_send_and_held_until_drop() {
    fn assert_send<T: Send>() {}
    assert_send::<FileLease>();
    let dir = TestDir::new();
    let target = dir.0.join("vault.kdbx");
    fs::write(&target, b"encrypted").unwrap();
    let first = FileLease::open_exclusive(&target, 9).unwrap();
    first.with_bytes(|bytes| assert_eq!(bytes, b"encrypted"));
    std::thread::scope(|scope| {
        let target = &target;
        scope
            .spawn(move || {
                let error = FileLease::open_exclusive(target, 9).err().unwrap();
                assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            })
            .join()
            .unwrap();
    });
    drop(first);
    assert!(FileLease::open_exclusive(&target, 9).is_ok());
    dir.assert_only_vault();
}

#[test]
fn reading_is_bounded_and_exact_limit_is_allowed() {
    let dir = TestDir::new();
    let target = dir.0.join("vault.kdbx");
    File::create(&target).unwrap().set_len(1 << 30).unwrap();
    let error = FileLease::open_exclusive(&target, 8).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    fs::write(&target, b"12345678").unwrap();
    let lease = FileLease::open_exclusive(&target, 8).unwrap();
    lease.with_bytes(|bytes| assert_eq!(bytes, b"12345678"));
    drop(lease);
    assert!(FileLease::open_exclusive(&target, 7).is_err());
    fs::write(&target, b"").unwrap();
    let empty = FileLease::open_exclusive(&target, 0).unwrap();
    empty.with_bytes(|bytes| assert!(bytes.is_empty()));
}

#[test]
fn replacement_is_complete_and_staging_is_removed() {
    let dir = TestDir::new();
    let target = dir.0.join("vault.kdbx");
    fs::write(&target, b"old ciphertext").unwrap();
    replace_with(&target, |file| {
        file.write_all(b"new")?;
        assert_eq!(fs::read(&target)?, b"old ciphertext");
        assert_eq!(fs::read_dir(&dir.0)?.count(), 2);
        file.write_all(b" ciphertext")
    })
    .unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"new ciphertext");
    dir.assert_only_vault();
}

#[test]
fn replacement_failure_keeps_original_and_cleans_staging() {
    let dir = TestDir::new();
    let target = dir.0.join("vault.kdbx");
    let original = b"original synthetic ciphertext";
    fs::write(&target, original).unwrap();
    for kind in [
        io::ErrorKind::StorageFull,
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::Interrupted,
    ] {
        let error = replace_with(&target, |file| {
            file.write_all(b"partial ciphertext")?;
            Err(io::Error::from(kind))
        })
        .unwrap_err();
        assert_eq!(error.kind(), kind);
        assert_eq!(fs::read(&target).unwrap(), original);
        dir.assert_only_vault();
    }
}

#[cfg(unix)]
#[test]
fn replacement_and_staging_have_private_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new();
    let target = dir.0.join("vault.kdbx");
    fs::write(&target, b"old").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    replace_with(&target, |file| {
        assert_eq!(file.metadata()?.permissions().mode() & 0o777, 0o600);
        file.write_all(b"new")
    })
    .unwrap();
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o600
    );
    dir.assert_only_vault();
}

#[test]
fn write_new_with_still_refuses_clobber_after_replace() {
    let dir = TestDir::new();
    let target = dir.0.join("vault.kdbx");
    write_new_with(&target, |file| file.write_all(b"original")).unwrap();
    replace_with(&target, |file| file.write_all(b"replacement")).unwrap();
    let error = write_new_with(&target, |file| file.write_all(b"other")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&target).unwrap(), b"replacement");
    dir.assert_only_vault();
}

#[test]
fn missing_paths_and_directories_return_io_errors() {
    let dir = TestDir::new();
    for target in [dir.0.join("missing.kdbx"), dir.0.join("missing/vault.kdbx")] {
        let error = FileLease::open_exclusive(&target, 8).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        let error = replace_with(&target, |_| panic!("writer must not run")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }
    let error = FileLease::open_exclusive(&dir.0, 8).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let error = replace_with(&dir.0, |_| panic!("writer must not run")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}
