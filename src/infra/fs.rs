//! Cross-platform atomic file writes, bounded reads, advisory file locking,
//! and safe binary / subprocess environment helpers.

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use aes_gcm::aead::{OsRng, rand_core::RngCore};

use crate::core::AppError;

const MAX_RENAME_RETRIES: usize = 8;
const RENAME_RETRY_BASE_MS: u64 = 15;
const LOCK_RETRY_BASE_MS: u64 = 10;
const LOCK_RETRY_MAX_MS: u64 = 50;

/// Default maximum time [`FileLock::acquire`] waits before returning `TimedOut`.
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(15);

/// Sensitive environment variables stripped from spawned child processes.
pub const SENSITIVE_ENV_VARS: &[&str] = &[
    "TOKSHIFT_KEY_HEX",
    "AISW_KEY_HEX",
    "AGY_SWITCH_KEY_HEX",
    "AGY_CLIENT_SECRET",
    "AGY_CLIENT_ID",
    "TOKSHIFT_OAUTH_CLIENT_ID",
    "TOKSHIFT_OAUTH_CLIENT_SECRET",
];

/// Writes `bytes` to `path` atomically:
/// 1. Ensures the parent directory exists (`0700` on Unix).
/// 2. Creates a uniquely named sibling temp file in the same directory (`0600` on Unix).
/// 3. Writes all bytes, calls `sync_all()`, and sets `0600` permissions on the open handle.
/// 4. Drops the file handle, then renames into place with bounded retries for
///    transient Windows sharing/lock violations.
/// 5. Cleans up the temp file on any error.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    warn_if_outside_user_profile(path);

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent).map_err(|source| AppError::WriteFile {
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

    set_private_permissions_on_file(&file, &tmp_path);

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

/// Reads a file up to `max_bytes` bytes, rejecting oversized files before unbounded allocation.
pub fn read_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, AppError> {
    let file = File::open(path).map_err(|source| AppError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|source| AppError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;

    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(AppError::ReadFile {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!("file exceeds maximum allowed size of {max_bytes} bytes"),
            ),
        });
    }

    Ok(buf)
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

/// Emits a warning on Windows when a private file path resolves outside
/// `%USERPROFILE%` and `%LOCALAPPDATA%` (for example via environment overrides).
#[cfg(windows)]
pub fn warn_if_outside_user_profile(path: &Path) {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        return;
    };

    let normalized = absolute
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();

    let in_known_root = ["USERPROFILE", "LOCALAPPDATA"].iter().any(|var| {
        let Some(root) = std::env::var_os(var) else {
            return false;
        };
        let root_norm = root
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        !root_norm.is_empty()
            && (normalized == root_norm
                || normalized
                    .strip_prefix(&root_norm)
                    .is_some_and(|rest| rest.starts_with('\\')))
    });

    if !in_known_root {
        tracing::warn!(
            path = %path.display(),
            "private file path is outside USERPROFILE and LOCALAPPDATA"
        );
    }
}

/// No-op on non-Windows platforms.
#[cfg(not(windows))]
pub fn warn_if_outside_user_profile(_path: &Path) {}

/// Strips [`SENSITIVE_ENV_VARS`] from a `std::process::Command`.
pub fn scrub_sensitive_env(cmd: &mut std::process::Command) {
    for var in SENSITIVE_ENV_VARS {
        cmd.env_remove(var);
    }
}

/// Strips [`SENSITIVE_ENV_VARS`] from a `tokio::process::Command`.
pub fn scrub_sensitive_env_tokio(cmd: &mut tokio::process::Command) {
    for var in SENSITIVE_ENV_VARS {
        cmd.env_remove(var);
    }
}

/// Resolves an executable strictly from absolute entries in `PATH`,
/// skipping empty, `.`, and relative entries to prevent CWD binary hijacking.
pub fn resolve_binary_in_path(name: &str) -> Result<PathBuf, AppError> {
    resolve_binary_with_fallbacks(name, &[])
}

/// Resolves an executable strictly from absolute entries in `PATH`, then checks
/// explicit absolute fallback directories in order.
pub fn resolve_binary_with_fallbacks(
    name: &str,
    extra_dirs: &[PathBuf],
) -> Result<PathBuf, AppError> {
    let path_env = std::env::var_os("PATH");
    let pathext_env = std::env::var_os("PATHEXT");
    resolve_binary_in_dirs(
        name,
        path_env.as_deref(),
        extra_dirs,
        pathext_env.as_deref(),
    )
}

fn resolve_binary_in_dirs(
    name: &str,
    path_env: Option<&OsStr>,
    extra_dirs: &[PathBuf],
    pathext_env: Option<&OsStr>,
) -> Result<PathBuf, AppError> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == ".." || name == "." {
        return Err(AppError::InvalidInput(format!(
            "invalid binary name {name:?}: expected a bare executable name"
        )));
    }

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Some(raw_path) = path_env {
        for dir in std::env::split_paths(raw_path) {
            if is_safe_search_dir(&dir) {
                search_dirs.push(dir);
            }
        }
    }
    for dir in extra_dirs {
        if is_safe_search_dir(dir) {
            search_dirs.push(dir.clone());
        }
    }

    for dir in search_dirs {
        if let Some(found) = find_executable_in_dir(&dir, name, pathext_env) {
            return Ok(found);
        }
    }

    Err(AppError::NotFound(format!(
        "executable {name:?} not found in safe absolute PATH entries"
    )))
}

fn is_safe_search_dir(dir: &Path) -> bool {
    !dir.as_os_str().is_empty() && dir.as_os_str() != "." && dir.is_absolute()
}

#[cfg(windows)]
fn find_executable_in_dir(dir: &Path, name: &str, pathext_env: Option<&OsStr>) -> Option<PathBuf> {
    let default_exts = [".exe", ".cmd", ".bat", ".com"];
    let exts: Vec<String> = pathext_env
        .map(|raw| {
            raw.to_string_lossy()
                .split(';')
                .map(str::trim)
                .filter(|s| s.starts_with('.') && s.len() > 1)
                .map(str::to_ascii_lowercase)
                .collect()
        })
        .filter(|list: &Vec<String>| !list.is_empty())
        .unwrap_or_else(|| default_exts.iter().map(|s| (*s).to_owned()).collect());

    let name_lower = name.to_ascii_lowercase();
    let has_known_ext = exts.iter().any(|ext| name_lower.ends_with(ext));

    if has_known_ext {
        let candidate = dir.join(name);
        if candidate.metadata().is_ok_and(|m| m.is_file()) {
            return Some(candidate);
        }
    }

    for ext in &exts {
        let candidate = dir.join(format!("{name}{ext}"));
        if candidate.metadata().is_ok_and(|m| m.is_file()) {
            return Some(candidate);
        }
    }

    None
}

#[cfg(not(windows))]
fn find_executable_in_dir(dir: &Path, name: &str, _pathext_env: Option<&OsStr>) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let candidate = dir.join(name);
    let metadata = candidate.metadata().ok()?;
    if metadata.is_file() && (metadata.permissions().mode() & 0o111) != 0 {
        Some(candidate)
    } else {
        None
    }
}

/// Cross-process exclusive advisory file lock backed by `std::fs::File::lock()`.
///
/// The lock is automatically released when the guard is dropped.
#[derive(Debug)]
pub struct FileLock {
    file: File,
    path: PathBuf,
}

impl FileLock {
    /// Opens or creates the sidecar lock file and retries acquiring an exclusive
    /// lock until [`DEFAULT_LOCK_TIMEOUT`] elapses.
    pub fn acquire(lock_path: &Path) -> Result<Self, AppError> {
        Self::acquire_with_timeout(lock_path, DEFAULT_LOCK_TIMEOUT)
    }

    /// Opens or creates the sidecar lock file and retries acquiring an exclusive
    /// lock until `timeout` elapses, returning `TimedOut` instead of hanging forever.
    pub fn acquire_with_timeout(lock_path: &Path, timeout: Duration) -> Result<Self, AppError> {
        let file = open_lock_file(lock_path)?;
        let deadline = Instant::now() + timeout;
        let mut backoff_ms = LOCK_RETRY_BASE_MS;

        loop {
            match file.try_lock() {
                Ok(()) => {
                    return Ok(Self {
                        file,
                        path: lock_path.to_path_buf(),
                    });
                }
                Err(fs::TryLockError::WouldBlock) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(AppError::WriteFile {
                            path: lock_path.to_path_buf(),
                            source: io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!(
                                    "timed out acquiring file lock after {} ms",
                                    timeout.as_millis()
                                ),
                            ),
                        });
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    thread::sleep(Duration::from_millis(backoff_ms).min(remaining));
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(LOCK_RETRY_MAX_MS);
                }
                Err(fs::TryLockError::Error(source)) => {
                    return Err(AppError::WriteFile {
                        path: lock_path.to_path_buf(),
                        source,
                    });
                }
            }
        }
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

/// Lock directory shared with a native CLI that locks by creating `<name>.lock` as a folder.
///
/// Removed on drop. A regular file left at the same path would block that CLI for good.
#[derive(Debug)]
pub struct DirLock {
    path: PathBuf,
}

impl DirLock {
    /// Creates `path`, waiting up to `timeout` while another process holds it.
    ///
    /// A lock untouched for longer than `stale_after` is taken over; `None` never takes over.
    pub fn acquire(
        path: &Path,
        timeout: Duration,
        stale_after: Option<Duration>,
    ) -> Result<Self, AppError> {
        let deadline = Instant::now() + timeout;
        loop {
            match fs::create_dir(path) {
                Ok(()) => {
                    return Ok(Self {
                        path: path.to_path_buf(),
                    });
                }
                // Windows reports PermissionDenied while a removed folder is still closing.
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    let is_stale = stale_after.is_some_and(|limit| {
                        fs::metadata(path)
                            .and_then(|meta| meta.modified())
                            .ok()
                            .and_then(|modified| modified.elapsed().ok())
                            .is_some_and(|age| age > limit)
                    });
                    if is_stale && fs::remove_dir(path).is_ok() {
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(AppError::WriteFile {
                            path: path.to_path_buf(),
                            source: io::Error::new(
                                io::ErrorKind::TimedOut,
                                "lock is held by another program",
                            ),
                        });
                    }
                    thread::sleep(Duration::from_millis(LOCK_RETRY_MAX_MS));
                }
                Err(source) => {
                    return Err(AppError::WriteFile {
                        path: path.to_path_buf(),
                        source,
                    });
                }
            }
        }
    }
}

impl DirLock {
    /// Marks the lock as still in use, so other programs do not take it for abandoned.
    pub fn keep_alive(&self) {
        if let Err(err) = open_dir_attributes(&self.path)
            .and_then(|dir| dir.set_modified(std::time::SystemTime::now()))
        {
            tracing::debug!(path = %self.path.display(), error = %err, "failed to renew lock folder");
        }
    }
}

#[cfg(windows)]
fn open_dir_attributes(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

#[cfg(not(windows))]
fn open_dir_attributes(path: &Path) -> io::Result<File> {
    File::open(path)
}

impl Drop for DirLock {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir(&self.path) {
            tracing::warn!(path = %self.path.display(), error = %err, "failed to remove lock folder");
        }
    }
}

/// Returns the canonical sidecar lock path (`<target>.lock`) for a given file path.
pub fn sidecar_lock_path(target: &Path) -> PathBuf {
    let mut name = target.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

#[cfg(unix)]
fn set_private_permissions_on_file(file: &File, path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
        tracing::warn!(path = %path.display(), error = ?err, "failed to set 0600 permissions on open handle");
    }
}

#[cfg(not(unix))]
fn set_private_permissions_on_file(_file: &File, _path: &Path) {}

fn open_lock_file(lock_path: &Path) -> Result<File, AppError> {
    warn_if_outside_user_profile(lock_path);

    if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_private_dir(parent).map_err(|source| AppError::WriteFile {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    #[cfg(unix)]
    reject_symlink_path(lock_path)?;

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

    #[cfg(unix)]
    verify_open_lock_not_symlink(&file, lock_path)?;

    set_private_permissions_on_file(&file, lock_path);
    Ok(file)
}

#[cfg(unix)]
fn reject_symlink_path(lock_path: &Path) -> Result<(), AppError> {
    match fs::symlink_metadata(lock_path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(AppError::WriteFile {
            path: lock_path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to open symlink as lock file",
            ),
        }),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(AppError::WriteFile {
            path: lock_path.to_path_buf(),
            source,
        }),
    }
}

#[cfg(unix)]
fn verify_open_lock_not_symlink(file: &File, lock_path: &Path) -> Result<(), AppError> {
    use std::os::unix::fs::MetadataExt;

    let path_meta = fs::symlink_metadata(lock_path).map_err(|source| AppError::WriteFile {
        path: lock_path.to_path_buf(),
        source,
    })?;
    let file_meta = file.metadata().map_err(|source| AppError::WriteFile {
        path: lock_path.to_path_buf(),
        source,
    })?;

    if path_meta.file_type().is_symlink()
        || path_meta.dev() != file_meta.dev()
        || path_meta.ino() != file_meta.ino()
    {
        return Err(AppError::WriteFile {
            path: lock_path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "lock file changed or resolved to symlink during open",
            ),
        });
    }
    Ok(())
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
    let mut random = [0_u8; 8];
    OsRng.fill_bytes(&mut random);
    let rand_hex = hex::encode(random);

    let mut name = target.as_os_str().to_os_string();
    name.push(format!(".{rand_hex}.tmp"));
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

    #[test]
    fn file_lock_acquire_with_timeout_errors_when_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lock_path = sidecar_lock_path(&dir.path().join("timeout.json"));

        let _held = FileLock::acquire(&lock_path).expect("first lock");
        let err = FileLock::acquire_with_timeout(&lock_path, Duration::from_millis(40))
            .expect_err("second acquire should time out");
        match err {
            AppError::WriteFile { source, .. } => {
                assert_eq!(source.kind(), io::ErrorKind::TimedOut);
            }
            other => panic!("expected WriteFile(TimedOut), got {other:?}"),
        }
    }

    #[test]
    fn read_bounded_allows_exact_limit_and_rejects_oversized() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("payload.bin");
        fs::write(&path, vec![0x42_u8; 64]).expect("write payload");

        let ok = read_bounded(&path, 64).expect("exact limit succeeds");
        assert_eq!(ok.len(), 64);

        let err = read_bounded(&path, 63).expect_err("64 > 63 must fail");
        match err {
            AppError::ReadFile { source, .. } => {
                assert_eq!(source.kind(), io::ErrorKind::InvalidData);
            }
            other => panic!("expected ReadFile(InvalidData), got {other:?}"),
        }
    }

    #[test]
    fn unique_sibling_tmp_uses_random_hex_suffixes() {
        let target = Path::new("/tmp/vault.json");
        let first = unique_sibling_tmp(target);
        let second = unique_sibling_tmp(target);
        assert_ne!(first, second);

        let first_str = first.to_string_lossy();
        let suffix = first_str
            .strip_prefix("/tmp/vault.json.")
            .and_then(|s| s.strip_suffix(".tmp"))
            .expect("expected .<hex>.tmp format");
        assert_eq!(suffix.len(), 16);
        assert!(suffix.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn scrub_sensitive_env_removes_all_secrets_for_std_and_tokio() {
        assert!(SENSITIVE_ENV_VARS.contains(&"TOKSHIFT_OAUTH_CLIENT_SECRET"));

        let mut std_cmd = std::process::Command::new("dummy");
        std_cmd.env("AGY_SWITCH_KEY_HEX", "secret1");
        std_cmd.env("AGY_CLIENT_SECRET", "secret2");
        std_cmd.env("AGY_CLIENT_ID", "secret3");
        std_cmd.env("TOKSHIFT_OAUTH_CLIENT_ID", "secret4");
        std_cmd.env("TOKSHIFT_OAUTH_CLIENT_SECRET", "secret5");
        std_cmd.env("SAFE_VAR", "keep");
        scrub_sensitive_env(&mut std_cmd);

        let std_envs: Vec<_> = std_cmd.get_envs().collect();
        for var in SENSITIVE_ENV_VARS {
            assert!(
                std_envs
                    .iter()
                    .any(|(k, v)| *k == OsStr::new(var) && v.is_none()),
                "expected {var} to be removed on std Command"
            );
        }
        assert!(
            std_envs
                .iter()
                .any(|(k, v)| *k == OsStr::new("SAFE_VAR") && *v == Some(OsStr::new("keep")))
        );

        let mut tokio_cmd = tokio::process::Command::new("dummy");
        tokio_cmd.env("AGY_SWITCH_KEY_HEX", "secret1");
        tokio_cmd.env("AGY_CLIENT_SECRET", "secret2");
        tokio_cmd.env("AGY_CLIENT_ID", "secret3");
        tokio_cmd.env("TOKSHIFT_OAUTH_CLIENT_ID", "secret4");
        tokio_cmd.env("TOKSHIFT_OAUTH_CLIENT_SECRET", "secret5");
        tokio_cmd.env("SAFE_VAR", "keep");
        scrub_sensitive_env_tokio(&mut tokio_cmd);

        let tokio_envs: Vec<_> = tokio_cmd.as_std().get_envs().collect();
        for var in SENSITIVE_ENV_VARS {
            assert!(
                tokio_envs
                    .iter()
                    .any(|(k, v)| *k == OsStr::new(var) && v.is_none()),
                "expected {var} to be removed on tokio Command"
            );
        }
        assert!(
            tokio_envs
                .iter()
                .any(|(k, v)| *k == OsStr::new("SAFE_VAR") && *v == Some(OsStr::new("keep")))
        );
    }

    #[test]
    fn resolve_binary_in_dirs_ignores_cwd_and_relative_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bin_dir = dir.path().join("bin");
        let fallback_dir = dir.path().join("fallback");
        fs::create_dir_all(&bin_dir).expect("create bin");
        fs::create_dir_all(&fallback_dir).expect("create fallback");

        #[cfg(windows)]
        let (bin_name, file_name) = ("mytool", "mytool.exe");
        #[cfg(not(windows))]
        let (bin_name, file_name) = ("mytool", "mytool");

        // Place a decoy in the current working directory and confirm relative/empty PATH skips it.
        let decoy_dir = dir.path().join("decoy");
        fs::create_dir_all(&decoy_dir).expect("create decoy");
        let decoy = decoy_dir.join(file_name);
        fs::write(&decoy, b"decoy").expect("write decoy");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&decoy, fs::Permissions::from_mode(0o755)).expect("chmod decoy");
        }

        // Empty, ".", and relative entries must all be ignored.
        let unsafe_path =
            std::env::join_paths([PathBuf::new(), PathBuf::from("."), PathBuf::from("decoy")])
                .expect("join_paths");
        assert!(resolve_binary_in_dirs(bin_name, Some(&unsafe_path), &[], None).is_err());

        // Reject path separators and traversal names.
        assert!(resolve_binary_in_dirs("sub/mytool", Some(&unsafe_path), &[], None).is_err());
        assert!(resolve_binary_in_dirs("..\\mytool", Some(&unsafe_path), &[], None).is_err());
        assert!(resolve_binary_in_dirs("..", Some(&unsafe_path), &[], None).is_err());

        // Absolute fallback dir succeeds when PATH has no valid match.
        let fallback_bin = fallback_dir.join(file_name);
        fs::write(&fallback_bin, b"fallback").expect("write fallback");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fallback_bin, fs::Permissions::from_mode(0o755))
                .expect("chmod fallback");
        }
        let resolved_fb = resolve_binary_in_dirs(
            bin_name,
            Some(&unsafe_path),
            std::slice::from_ref(&fallback_dir),
            None,
        )
        .expect("resolve fallback");
        assert_eq!(resolved_fb, fallback_bin);

        // Absolute PATH entry wins over fallback.
        let real_bin = bin_dir.join(file_name);
        fs::write(&real_bin, b"real").expect("write real");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o755)).expect("chmod real");
        }
        let safe_path =
            std::env::join_paths([PathBuf::from("."), bin_dir.clone()]).expect("join safe path");
        let resolved = resolve_binary_in_dirs(bin_name, Some(&safe_path), &[fallback_dir], None)
            .expect("resolve safe path");
        assert_eq!(resolved, real_bin);
    }
}
