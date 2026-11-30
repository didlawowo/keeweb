use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "keeweb-backup-test-{}-{}",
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
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn crc_matches_standard_check_value() {
    assert_eq!(crc_update(0, b"123456789"), 0x6c40_df5f_0b49_7347);
}

#[test]
fn round_trip_and_no_overwrite() {
    let dir = TestDir::new();
    let live = dir.0.join("live.kdbx");
    let restored = dir.0.join("restored.kdbx");
    let bytes = b"synthetic encrypted bytes";
    fs::write(&live, bytes).unwrap();
    let snapshot = create_snapshot(&dir.0, &fs::read(&live).unwrap()).unwrap();
    verify_snapshot(&snapshot).unwrap();
    restore_snapshot(&snapshot, &restored).unwrap();
    assert_eq!(fs::read(&restored).unwrap(), bytes);
    assert_eq!(fs::read(&snapshot).unwrap(), bytes);
    for target in [&live, &snapshot, &restored] {
        assert_eq!(
            restore_snapshot(&snapshot, target).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(target).unwrap(), bytes);
    }
}

#[test]
fn collision_preserves_snapshot() {
    let dir = TestDir::new();
    let time = Duration::new(1, 0);
    let path = create_at(&dir.0, b"synthetic", time).unwrap();
    assert_eq!(
        create_at(&dir.0, b"synthetic", time).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(path).unwrap(), b"synthetic");
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
}

#[test]
fn altered_and_truncated_snapshots_cannot_be_restored() {
    let dir = TestDir::new();
    let snapshot = create_snapshot(&dir.0, b"synthetic").unwrap();
    let target = dir.0.join("restored.kdbx");
    for altered in [b"synthetiX".as_slice(), b"short".as_slice()] {
        fs::write(&snapshot, altered).unwrap();
        assert_eq!(
            verify_snapshot(&snapshot).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            restore_snapshot(&snapshot, &target).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(!target.exists());
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }
}

#[test]
fn retention_removes_oldest_and_ignores_unrelated_files() {
    let dir = TestDir::new();
    let newest = create_at(&dir.0, b"three", Duration::new(3, 0)).unwrap();
    let oldest = create_at(&dir.0, b"one", Duration::new(1, 0)).unwrap();
    let middle = create_at(&dir.0, b"two", Duration::new(2, 0)).unwrap();
    let live = dir.0.join("live.kdbx");
    let staging = dir.0.join(".keeweb-tmp-stale");
    fs::write(&live, b"live").unwrap();
    fs::write(&staging, b"partial").unwrap();
    assert_eq!(
        prune_snapshots(&dir.0, 0).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(prune_snapshots(&dir.0, 2).unwrap(), 1);
    assert!(!oldest.exists());
    assert_eq!(list_snapshots(&dir.0).unwrap(), vec![middle, newest]);
    assert_eq!(fs::read(live).unwrap(), b"live");
    assert!(staging.exists());
}

#[cfg(unix)]
#[test]
fn symlink_is_not_a_snapshot_or_restore_destination() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new();
    let snapshot = create_snapshot(&dir.0, b"synthetic").unwrap();
    let nested = dir.0.join("nested");
    fs::create_dir(&nested).unwrap();
    let alias = nested.join(snapshot.file_name().unwrap());
    symlink(&snapshot, &alias).unwrap();
    assert!(list_snapshots(&nested).unwrap().is_empty());
    assert!(verify_snapshot(&alias).is_err());
    let dangling = dir.0.join("dangling.kdbx");
    let missing = dir.0.join("missing.kdbx");
    symlink(&missing, &dangling).unwrap();
    assert!(restore_snapshot(&snapshot, &dangling).is_err());
    assert!(!missing.exists());
}
