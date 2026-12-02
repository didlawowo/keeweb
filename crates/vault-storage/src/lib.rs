//! Local storage of already encrypted vault bytes.

#![forbid(unsafe_code)]

mod atomic;
mod lease;
mod replace;

pub use atomic::write_new_with;
pub use lease::FileLease;
pub use replace::replace_with;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{self, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            loop {
                let path = std::env::temp_dir().join(format!(
                    "keeweb-storage-test-{}-{}",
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
    fn publishes_complete_file_without_replacing_existing_file() {
        let dir = TestDir::new();
        let target = dir.0.join("vault.kdbx");
        write_new_with(&target, |file| file.write_all(b"synthetic ciphertext")).unwrap();
        let error = write_new_with(&target, |file| file.write_all(b"other")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"synthetic ciphertext");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[test]
    fn injected_write_failures_never_publish_partial_files() {
        let dir = TestDir::new();
        let target = dir.0.join("vault.kdbx");
        for kind in [
            io::ErrorKind::StorageFull,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::Interrupted,
        ] {
            let error = write_new_with(&target, |file| {
                file.write_all(b"partial synthetic ciphertext")?;
                assert!(!target.exists());
                Err(io::Error::from(kind))
            })
            .unwrap_err();
            assert_eq!(error.kind(), kind);
            assert!(!target.exists());
            assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
        }
    }

    #[test]
    fn destination_created_during_write_is_not_replaced() {
        let dir = TestDir::new();
        let target = dir.0.join("vault.kdbx");
        let error = write_new_with(&target, |file| {
            file.write_all(b"snapshot")?;
            fs::write(&target, b"live vault")
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"live vault");
    }

    #[cfg(unix)]
    #[test]
    fn new_file_has_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new();
        let target = dir.0.join("vault.kdbx");
        write_new_with(&target, |file| file.write_all(b"synthetic")).unwrap();
        assert_eq!(
            fs::metadata(target).unwrap().permissions().mode() & 0o077,
            0
        );
    }
}
