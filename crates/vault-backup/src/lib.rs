//! Local snapshots of already encrypted KDBX bytes.
//!
//! Use a dedicated, caller-controlled snapshot directory per vault. Snapshot
//! names contain the UTC Unix timestamp (seconds and nanoseconds), byte length
//! and CRC-64/ECMA-182. The file itself is an unmodified KDBX byte stream.
//! CRC detects accidental corruption, not malicious replacement of both file
//! and name. Authenticating the KDBX HMAC requires the vault key and is outside
//! this ciphertext-only boundary. No encryption or decryption takes place.

#![forbid(unsafe_code)]

// T6 owns source files only. Reuse the storage implementation without adding
// a manifest dependency; replace this source inclusion when manifests may change.
#[path = "../../vault-storage/src/atomic.rs"]
mod atomic;

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PREFIX: &str = "snapshot-";
const SUFFIX: &str = ".kdbx";
const CRC_POLYNOMIAL: u64 = 0x42f0_e1eb_a9ea_3693;

fn crc_update(mut crc: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        crc ^= u64::from(byte) << 56;
        for _ in 0..8 {
            crc = if crc & (1 << 63) != 0 {
                (crc << 1) ^ CRC_POLYNOMIAL
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn name(timestamp: Duration, length: u64, crc: u64) -> String {
    format!(
        "{PREFIX}{:020}-{:09}-{length:020}-{crc:016x}{SUFFIX}",
        timestamp.as_secs(),
        timestamp.subsec_nanos()
    )
}

fn invalid_snapshot() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid snapshot or integrity mismatch",
    )
}

fn metadata(path: &Path) -> Option<(u64, u64)> {
    let filename = path.file_name()?.to_str()?;
    let mut parts = filename
        .strip_prefix(PREFIX)?
        .strip_suffix(SUFFIX)?
        .split('-');
    let seconds = parts.next()?.parse::<u64>().ok()?;
    let nanos = parts.next()?.parse::<u32>().ok()?;
    let length = parts.next()?.parse::<u64>().ok()?;
    let crc = u64::from_str_radix(parts.next()?, 16).ok()?;
    if parts.next().is_some()
        || nanos >= 1_000_000_000
        || name(Duration::new(seconds, nanos), length, crc) != filename
    {
        return None;
    }
    Some((length, crc))
}

fn copy_checked(source: &Path, mut output: impl Write) -> io::Result<()> {
    let (length, expected_crc) = metadata(source).ok_or_else(invalid_snapshot)?;
    let info = fs::symlink_metadata(source)?;
    if !info.is_file() || info.len() != length {
        return Err(invalid_snapshot());
    }
    let mut input = File::open(source)?;
    let mut buffer = [0; 8192];
    let mut count = 0_u64;
    let mut crc = 0;
    loop {
        let n = match input.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        count = count.checked_add(n as u64).ok_or_else(invalid_snapshot)?;
        if count > length {
            return Err(invalid_snapshot());
        }
        crc = crc_update(crc, &buffer[..n]);
        output.write_all(&buffer[..n])?;
    }
    if count != length || crc != expected_crc {
        return Err(invalid_snapshot());
    }
    Ok(())
}

fn create_at(directory: &Path, encrypted: &[u8], timestamp: Duration) -> io::Result<PathBuf> {
    let path = directory.join(name(
        timestamp,
        encrypted.len() as u64,
        crc_update(0, encrypted),
    ));
    atomic::write_new_with(&path, |file| file.write_all(encrypted))?;
    verify_snapshot(&path)?;
    Ok(path)
}

/// Create and verify a timestamped snapshot without replacing any file.
pub fn create_snapshot(directory: &Path, encrypted: &[u8]) -> io::Result<PathBuf> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| io::Error::other("system clock precedes Unix epoch"))?;
    create_at(directory, encrypted, timestamp)
}

/// Verify the stored ciphertext length and corruption checksum.
pub fn verify_snapshot(snapshot: &Path) -> io::Result<()> {
    copy_checked(snapshot, io::sink())
}

/// Restore to a new path only; no overwrite or confirmation bypass is exposed.
/// Integrity is checked on the exact bytes staged for publication.
pub fn restore_snapshot(snapshot: &Path, destination: &Path) -> io::Result<()> {
    atomic::write_new_with(destination, |file| copy_checked(snapshot, file))
}

/// List recognized regular snapshots, oldest first; ignore unrelated files,
/// symlinks and unpublished staging files.
pub fn list_snapshots(directory: &Path) -> io::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_file() && metadata(&path).is_some() {
            paths.push(path);
        }
    }
    paths.sort_unstable();
    Ok(paths)
}

/// Retain the newest `keep` snapshots. Zero is rejected to avoid deleting all
/// backups accidentally. The directory must be dedicated to this vault's
/// snapshots; no live vault may be placed under a recognized snapshot name.
/// A deletion error stops pruning and is returned to the caller.
pub fn prune_snapshots(directory: &Path, keep: usize) -> io::Result<usize> {
    if keep == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "at least one snapshot must be retained",
        ));
    }
    let paths = list_snapshots(directory)?;
    let remove = paths.len().saturating_sub(keep);
    for path in paths.into_iter().take(remove) {
        fs::remove_file(path)?;
    }
    Ok(remove)
}

#[cfg(test)]
mod tests;
