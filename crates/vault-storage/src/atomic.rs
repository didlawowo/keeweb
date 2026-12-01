//! Shared local-file implementation. No crypto or network access.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct Staging(PathBuf);

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn stage(parent: &Path) -> io::Result<(Staging, File)> {
    loop {
        let path = parent.join(format!(
            ".keeweb-tmp-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = OpenOptions::new();
        options.write(true).read(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((Staging(path), file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
}

/// Write encrypted bytes to a new file, never replacing an existing path.
///
/// The writer must finish successfully before publication. The staging file is
/// on the same filesystem and is synced before a no-clobber hard link exposes
/// the complete file. Filesystems without hard links fail closed. On Unix the
/// directory is synced too; an error at that final step may leave a complete
/// destination, but never a partial one. On other platforms directory durability
/// is not guaranteed. A killed process may leave an unpublished staging file;
/// such files are not snapshots and are never selected for restoration.
///
/// The caller must control the destination directory. On non-Unix systems its
/// inherited access permissions apply.
pub fn write_new_with(
    destination: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (staging, mut file) = stage(parent)?;
    let result = write(&mut file).and_then(|()| file.sync_all());
    drop(file);
    result?;
    // Unlike rename, hard_link never replaces an existing destination.
    fs::hard_link(&staging.0, destination)?;
    drop(staging);
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

/// Atomically replace an existing regular file with already encrypted bytes.
///
/// The writer receives a private staging file in the destination directory.
/// An error from the writer, staging sync, or rename leaves the original intact
/// and removes the staging file (assuming the filesystem permits cleanup).
/// On Unix the published file has mode 0600 and the parent directory is synced.
/// On other platforms inherited access permissions apply.
///
/// Publication is the successful rename. If the subsequent Unix directory sync
/// fails, this returns an error but the new complete file may already be visible;
/// its durability is uncertain. A process killed before rename may leave an
/// unpublished encrypted staging file; after rename the destination is complete,
/// but a crash before directory sync may lose the rename.
///
/// The caller must control the destination directory and coordinate writers.
/// This function does not acquire or transfer a [crate::FileLease]: a lock on
/// the old file does not follow the pathname to the replacement.
pub fn replace_with(
    destination: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    if !fs::symlink_metadata(destination)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "replacement destination must be a regular file",
        ));
    }
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    let directory = File::open(parent)?;
    let (staging, mut file) = stage(parent)?;
    let result = (|| {
        write(&mut file)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.sync_all()
    })();
    drop(file);
    result?;
    fs::rename(&staging.0, destination)?;
    drop(staging);
    #[cfg(unix)]
    directory.sync_all()?;
    Ok(())
}
