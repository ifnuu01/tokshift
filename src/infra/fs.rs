//! Cross-platform atomic file writes and advisory cross-process file locking.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::core::AppError;

const MAX_RENAME_RETRIES: usize = 8;
const RENAME_RETRY_BASE_MS: u64 = 15;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Writes `bytes` to `path` atomically:
/// 1. Ensures the parent directory exists.
/// 2. Creates a uniquely named sibling temp file in the same directory (`0600` on Unix).
/// 3. Writes all bytes and calls `sync_all()`.
/// 4. Drops the file handle, then renames into place with bounded retries for
///    transient Windows sharing/lock violations.
/// 5. Cleans up the temp file on any error.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| AppError::WriteFile {
        path: parent.to_path_buf(),
        source,
    })?;

    let tmp_path = unique_sibling_tmp(path);
    let mut file = create_private_new(&tmp_path).map_err(|source| AppError::WriteFile {
        path: tmp_path.clone(),
        source,
    })?;

    if let Err(source) = write_and_sync(&mut file, bytes) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::WriteFile {
            path: tmp_path,
            source,
        });
    }

    // Explicitly close handle before rename (required on Windows).
    drop(file);

    if let Err(source) = rename_with_retry(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::WriteFile {
            path: path.to_path_buf(),
            source,
        });
    }

    set_private_permissions(path);
    Ok(())
}

/// Ensures `path` has restrictive owner-only permissions (`0600`) on Unix.
#[cfg(unix)]
pub fn set_private_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let perms = fs::Permissions::from_mode(0o600);
    if let Err(err) = fs::set_permissions(path, perms) {
        tracing::warn!(path = %path.display(), error = ?err, "failed to set 0600 permissions");
    }
}

/// No-op on non-Unix platforms (Windows inherits directory ACLs).
#[cfg(not(unix))]
pub fn set_private_permissions(_path: &Path) {}

/// Cross-process exclusive advisory file lock backed by `std::fs::File::lock()`.
///
/// The lock is automatically released when the guard is dropped.
#[derive(Debug)]
pub struct FileLock {
    file: File,
    path: PathBuf,
}

impl FileLock {
    /// Opens or creates the sidecar lock file and blocks until an exclusive lock is acquired.
    pub fn acquire(lock_path: &Path) -> Result<Self, AppError> {
        let file = open_lock_file(lock_path)?;
        file.lock().map_err(|source| AppError::WriteFile {
            path: lock_path.to_path_buf(),
            source,
        })?;
        Ok(Self {
            file,
            path: lock_path.to_path_buf(),
        })
    }

    /// Attempts to acquire an exclusive lock without blocking.
    ///
    /// Returns `Ok(None)` if another process or thread currently holds the lock.
    pub fn try_acquire(lock_path: &Path) -> Result<Option<Self>, AppError> {
        let file = open_lock_file(lock_path)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self {
                file,
                path: lock_path.to_path_buf(),
            })),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(source)) => Err(AppError::WriteFile {
                path: lock_path.to_path_buf(),
                source,
            }),
        }
    }

    /// Path to the sidecar lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        if let Err(err) = self.file.unlock() {
            tracing::warn!(path = %self.path.display(), error = ?err, "failed to unlock file");
        }
    }
}

/// Returns the canonical sidecar lock path (`<target>.lock`) for a given file path.
pub fn sidecar_lock_path(target: &Path) -> PathBuf {
    let mut name = target.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

fn open_lock_file(lock_path: &Path) -> Result<File, AppError> {
    if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|source| AppError::WriteFile {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let file = opts.open(lock_path).map_err(|source| AppError::WriteFile {
        path: lock_path.to_path_buf(),
        source,
    })?;
    set_private_permissions(lock_path);
    Ok(file)
}

fn create_private_new(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn write_and_sync(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.sync_all()
}

fn unique_sibling_tmp(target: &Path) -> PathBuf {
    let pid = std::process::id();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());

    let mut name = target.as_os_str().to_os_string();
    name.push(format!(".{pid}.{nanos}.{seq}.tmp"));
    PathBuf::from(name)
}

fn rename_with_retry(src: &Path, dst: &Path) -> io::Result<()> {
    let mut attempt = 0_usize;
    loop {
        match fs::rename(src, dst) {
            Ok(()) => return Ok(()),
            Err(err) if is_transient_lock_error(&err) && attempt < MAX_RENAME_RETRIES => {
                attempt += 1;
                let shift = u32::try_from(attempt.min(4)).unwrap_or(4);
                let delay = Duration::from_millis(RENAME_RETRY_BASE_MS.saturating_mul(1 << shift));
                tracing::debug!(
                    src = %src.display(),
                    dst = %dst.display(),
                    attempt,
                    delay_ms = delay.as_millis(),
                    "retrying atomic rename after transient lock error"
                );
                thread::sleep(delay);
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(windows)]
fn is_transient_lock_error(err: &io::Error) -> bool {
    // ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33).
    matches!(err.raw_os_error(), Some(5 | 32 | 33))
}

#[cfg(not(windows))]
fn is_transient_lock_error(_err: &io::Error) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_atomic_creates_and_replaces_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nested").join("data.json");

        write_atomic(&path, br#"{"v":1}"#).expect("first write");
        assert_eq!(fs::read(&path).expect("read v1"), br#"{"v":1}"#);

        write_atomic(&path, br#"{"v":2}"#).expect("second write");
        assert_eq!(fs::read(&path).expect("read v2"), br#"{"v":2}"#);

        // No leftover temp files.
        let entries: Vec<_> = fs::read_dir(path.parent().expect("parent"))
            .expect("read_dir")
            .filter_map(Result::ok)
            .collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn file_lock_blocks_second_try_acquire_until_dropped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lock_path = sidecar_lock_path(&dir.path().join("vault.json"));

        let first = FileLock::acquire(&lock_path).expect("first lock");
        let second = FileLock::try_acquire(&lock_path).expect("try_acquire");
        assert!(second.is_none());

        drop(first);

        let third = FileLock::try_acquire(&lock_path).expect("try_acquire after drop");
        assert!(third.is_some());
    }
}
