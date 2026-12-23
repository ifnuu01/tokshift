//! Claude Code (`claude`) provider implementation.
//!
//! Supports lossless multi-account switching for Claude Code's OAuth credentials:
//! - Windows & Linux: `~/.claude/.credentials.json` + `~/.claude.json`
//! - macOS: Keychain (`Claude Code-credentials`) + `~/.claude.json`
//!
//! Preserves sibling keys such as `mcpOAuth` and arbitrary unknown fields inside
//! both `.credentials.json` and the `claudeAiOauth` object.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::{AccountProvider, IdeSyncSupport, OAuthSupport, ProviderCapabilities, QuotaSupport};
use crate::core::quota::{bucket_from_used_pct, fetch_oauth_usage_json, parse_reset_rfc3339};
use crate::core::{
    AccountId, ActiveCredential, AppError, CredentialEnvelope, CredentialStore, ProviderKind,
    QuotaGroup, QuotaReport, QuotaWindow, RefreshError, TokenRefresher,
};
use crate::infra::fs as infra_fs;
use crate::infra::http::{HttpClient, validate_https_or_loopback_url};

/// macOS Keychain service name used by Claude Code.
pub const CLAUDE_KEYRING_SERVICE: &str = "Claude Code-credentials";
/// Standard Claude Code configuration directory environment variable.
pub const CLAUDE_CONFIG_DIR_ENV: &str = "CLAUDE_CONFIG_DIR";
/// Orca environment variable pointing directly to the active Claude Code profile directory.
pub const ORCA_CLAUDE_CONFIG_DIR_ENV: &str = "ORCA_CLAUDE_CONFIG_DIR";
/// Orca environment variable pointing to the file that records the active Claude profile directory.
pub const ORCA_CLAUDE_PROFILE_POINTER_ENV: &str = "ORCA_CLAUDE_PROFILE_POINTER";
/// Top-level JSON key inside `.credentials.json` holding OAuth tokens.
pub const CLAUDE_OAUTH_KEY: &str = "claudeAiOauth";
/// Top-level JSON key inside `~/.claude.json` holding active account metadata.
pub const CLAUDE_OAUTH_ACCOUNT_KEY: &str = "oauthAccount";
/// Internal vault metadata key holding the full per-account `oauthAccount` snapshot.
/// Never written into `.credentials.json`.
pub const CLAUDE_OAUTH_ACCOUNT_META_KEY: &str = "__tokshift_claude_oauth_account";
/// Legacy vault metadata key from `aisw` v3.1.0 (read fallback only; never written to `.credentials.json`).
pub const LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY: &str = "__aisw_claude_oauth_account";

const ACCESS_TOKEN_KEY: &str = "accessToken";
const REFRESH_TOKEN_KEY: &str = "refreshToken";
const EXPIRES_AT_KEY: &str = "expiresAt";
/// Millisecond timestamp after which the refresh token itself stops working.
pub(crate) const CLAUDE_REFRESH_EXPIRES_AT_KEY: &str = "refreshTokenExpiresAt";
const EMAIL_ADDRESS_KEY: &str = "emailAddress";
const ACCOUNT_UUID_KEY: &str = "accountUuid";
const ORGANIZATION_UUID_KEY: &str = "organizationUuid";

const ORCA_SELECTED_HOST_SEGMENTS: [&str; 3] = ["orca", "claude-profiles", "selected-host"];
/// Folder Claude Code creates in its config directory while refreshing tokens.
const CLAUDE_REFRESH_LOCK_NAME: &str = ".oauth_refresh.lock";
/// How long to wait for Claude Code to finish with a lock.
const CLAUDE_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// Claude Code keeps touching its config lock, so an older one was left by a crash.
const CLAUDE_CONFIG_LOCK_STALE: Duration = Duration::from_secs(15);
/// Well past any refresh, so only a lock left by a killed process is taken over.
const CLAUDE_REFRESH_LOCK_STALE: Duration = Duration::from_secs(60);

const MAX_ORCA_POINTER_BYTES: u64 = 16 * 1024;

/// Claude Code provider metadata and capability matrix.
#[derive(Debug, Default, Clone, Copy)]
pub struct ClaudeProvider;

impl AccountProvider for ClaudeProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Claude
    }

    fn display_name(&self) -> &'static str {
        "Claude Code"
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            quota: QuotaSupport::ExperimentalApi,
            oauth: OAuthSupport::Supported,
            ide_sync: IdeSyncSupport::Unsupported,
        }
    }
}

/// Result of attempting to fetch Claude Code quota from an experimental endpoint.
#[derive(Debug, Clone, PartialEq)]
pub enum ClaudeQuotaStatus {
    Available(QuotaReport),
    Unavailable { reason: String },
}

/// Safe fallback refresher when no external Claude token refresh endpoint is configured.
///
/// Allows [`crate::core::SessionManager`] to run Capture-Before-Switch cleanly so
/// rotating `refreshToken` values are preserved without fabricating refresh calls.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopClaudeRefresher;

impl TokenRefresher for NoopClaudeRefresher {
    fn refresh(
        &self,
        provider: ProviderKind,
        _account_id: &AccountId,
        _envelope: &CredentialEnvelope,
    ) -> Result<CredentialEnvelope, RefreshError> {
        if provider != ProviderKind::Claude {
            return Err(RefreshError::Unsupported(format!(
                "NoopClaudeRefresher does not support provider {provider}"
            )));
        }
        Err(RefreshError::Unsupported(
            "no external Claude token refresh endpoint configured".to_owned(),
        ))
    }
}

/// Storage backend for Claude Code OAuth credentials.
#[derive(Debug, Clone)]
enum CredentialBackend {
    File {
        creds_path: PathBuf,
    },
    #[cfg_attr(
        not(target_os = "macos"),
        allow(dead_code, reason = "used on macOS Keychain backend")
    )]
    Keychain {
        service: String,
        user: String,
    },
}

/// Lossless credential store for Claude Code.
///
/// - On Windows & Linux, reads/writes `~/.claude/.credentials.json` atomically.
/// - On macOS, reads/writes Keychain entry `Claude Code-credentials`.
/// - In tests, use [`ClaudeCredentialStore::with_paths`] to stay isolated in a tempdir.
#[derive(Debug, Clone)]
pub struct ClaudeCredentialStore {
    backend: CredentialBackend,
    claude_json_path: PathBuf,
    owns_tokens: bool,
}

/// Resolves Claude Code's `(.credentials.json, .claude.json)` paths.
///
/// When `config_dir` (e.g. `CLAUDE_CONFIG_DIR`) is present and non-empty after
/// trimming whitespace (handling non-UTF-8 values safely), both files resolve
/// inside `config_dir`. Otherwise falls back to `<home>/.claude/.credentials.json`
/// and `<home>/.claude.json`.
pub fn resolve_claude_paths(
    config_dir: Option<&OsStr>,
    home: Option<PathBuf>,
) -> Result<(PathBuf, PathBuf), AppError> {
    if let Some(val) =
        config_dir.filter(|v| v.to_str().map_or(!v.is_empty(), |s| !s.trim().is_empty()))
    {
        let base = PathBuf::from(val);
        return Ok((base.join(".credentials.json"), base.join(".claude.json")));
    }

    let home = home.ok_or_else(|| {
        AppError::NotFound("could not determine home directory for Claude Code".to_owned())
    })?;
    let creds_path = home.join(".claude").join(".credentials.json");
    let mut claude_json_path = home;
    claude_json_path.push(".claude.json");
    Ok((creds_path, claude_json_path))
}

/// Resolved Claude Code credential paths together with the effective config
/// directory override (if any) used to derive macOS Keychain service names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedClaudePaths {
    pub creds_path: PathBuf,
    pub claude_json_path: PathBuf,
    pub effective_config_dir: Option<PathBuf>,
}

/// Resolves the Orca Claude profile pointer file path.
///
/// Honors `ORCA_CLAUDE_PROFILE_POINTER` when non-empty after trimming whitespace;
/// otherwise falls back to `<config_dir>/orca/claude-profiles/selected-host`.
pub fn resolve_orca_pointer_path(
    pointer_env: Option<&OsStr>,
    config_dir: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(explicit) = non_empty_config_dir(pointer_env) {
        return Some(explicit);
    }
    let mut path = config_dir?;
    for segment in ORCA_SELECTED_HOST_SEGMENTS {
        path.push(segment);
    }
    Some(path)
}

/// Resolves Claude Code paths with Orca profile awareness.
///
/// Precedence:
/// The first two are skipped when they name an Orca-managed profile while a profile is
/// selected: Orca sets them once per terminal, so they go stale after a switch.
///
/// 1. `claude_config_dir` (`CLAUDE_CONFIG_DIR`, if non-empty after trim) — always wins.
/// 2. `orca_config_dir` (`ORCA_CLAUDE_CONFIG_DIR`, if non-empty after trim) — direct override.
/// 3. `orca_pointer_path` (e.g. `ORCA_CLAUDE_PROFILE_POINTER` or
///    `<config_dir>/orca/claude-profiles/selected-host`) — selected only when it points
///    to an existing absolute directory whose `.credentials.json` exists.
/// 4. Default `<home>/.claude/.credentials.json` and `<home>/.claude.json`.
pub fn resolve_claude_paths_with_orca(
    claude_config_dir: Option<&OsStr>,
    orca_config_dir: Option<&OsStr>,
    orca_pointer_path: Option<&Path>,
    home: Option<PathBuf>,
) -> Result<ResolvedClaudePaths, AppError> {
    let selected = orca_pointer_path
        .and_then(read_orca_profile_pointer)
        .filter(|dir| dir.join(".credentials.json").is_file());
    let is_outdated = |dir: &Path| {
        selected.is_some()
            && orca_pointer_path
                .and_then(Path::parent)
                .is_some_and(|root| is_orca_managed_home(root, dir))
    };

    for raw in [claude_config_dir, orca_config_dir] {
        if let Some(base) = non_empty_config_dir(raw)
            && !is_outdated(&base)
        {
            return Ok(paths_for_config_dir(base));
        }
    }

    // `~/.claude` keeps its `.claude.json` one level up, unlike other config directories.
    let is_default_dir = |dir: &Path| home.as_ref().is_some_and(|h| dir == h.join(".claude"));
    if let Some(dir) = selected
        && !is_default_dir(&dir)
    {
        return Ok(paths_for_config_dir(dir));
    }

    let Some(home) = home else {
        return Err(AppError::NotFound(
            "could not determine home directory for Claude Code".to_owned(),
        ));
    };

    let default_creds = home.join(".claude").join(".credentials.json");
    let mut default_claude_json = home;
    default_claude_json.push(".claude.json");

    Ok(ResolvedClaudePaths {
        creds_path: default_creds,
        claude_json_path: default_claude_json,
        effective_config_dir: None,
    })
}

pub(crate) fn non_empty_config_dir(raw: Option<&OsStr>) -> Option<PathBuf> {
    let val = raw?;
    match val.to_str() {
        Some(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
        }
        None => (!val.is_empty()).then(|| PathBuf::from(val)),
    }
}

fn paths_for_config_dir(base: PathBuf) -> ResolvedClaudePaths {
    ResolvedClaudePaths {
        creds_path: base.join(".credentials.json"),
        claude_json_path: base.join(".claude.json"),
        effective_config_dir: Some(base),
    }
}

fn read_bounded_utf8(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::Read;

    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if u64::try_from(buf.len()).ok()? > max_bytes {
        tracing::debug!(
            path = %path.display(),
            max_bytes,
            "ignoring oversized file during Orca Claude profile discovery"
        );
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Whether `dir` is a Claude config directory Orca created under its profiles `root`.
pub(crate) fn is_orca_managed_home(root: &Path, dir: &Path) -> bool {
    let Some(profile) = dir.parent().filter(|p| p.join("profile.json").is_file()) else {
        return false;
    };
    let canonical = |path: &Path| std::fs::canonicalize(path).ok();
    canonical(root).is_some_and(|root| {
        profile
            .parent()
            .and_then(canonical)
            .is_some_and(|parent| parent == root)
    })
}

pub(crate) fn read_orca_profile_pointer(pointer_path: &Path) -> Option<PathBuf> {
    let raw = read_bounded_utf8(pointer_path, MAX_ORCA_POINTER_BYTES)?;
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw).trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        tracing::debug!(
            path = %pointer_path.display(),
            "ignoring empty or malformed Orca Claude profile pointer"
        );
        return None;
    }
    let candidate = PathBuf::from(trimmed);
    if !candidate.is_absolute() || !candidate.is_dir() {
        tracing::debug!(
            path = %pointer_path.display(),
            "ignoring non-absolute or missing Orca Claude profile directory"
        );
        return None;
    }
    Some(candidate)
}

/// Derives the macOS Keychain service name used by Claude Code.
///
/// When `config_dir` (e.g. `CLAUDE_CONFIG_DIR`) is present and non-empty after
/// trimming whitespace, appends the first 8 lowercase hex chars of
/// `SHA-256(config_dir)` (`Claude Code-credentials-<hash>`).
pub fn claude_keychain_service(config_dir: Option<&OsStr>) -> String {
    let Some(val) =
        config_dir.filter(|v| v.to_str().map_or(!v.is_empty(), |s| !s.trim().is_empty()))
    else {
        return CLAUDE_KEYRING_SERVICE.to_owned();
    };
    let bytes = val
        .to_str()
        .map_or_else(|| val.as_encoded_bytes(), |s| s.trim().as_bytes());
    let digest = Sha256::digest(bytes);
    let hex_digest = hex::encode(digest);
    let short_hash = hex_digest.get(..8).unwrap_or(hex_digest.as_str());
    format!("{CLAUDE_KEYRING_SERVICE}-{short_hash}")
}

/// Resolves the Keychain account name by picking the first non-empty trimmed
/// candidate from `USER`, `LOGNAME`, or the OS username, falling back to `"claude"`.
pub fn resolve_claude_keychain_user(
    user_env: Option<&str>,
    logname_env: Option<&str>,
    os_user: Option<&str>,
) -> String {
    for candidate in [user_env, logname_env, os_user] {
        if let Some(trimmed) = candidate.map(str::trim).filter(|s| !s.is_empty()) {
            return trimmed.to_owned();
        }
    }
    "claude".to_owned()
}

#[cfg(target_os = "macos")]
fn resolve_macos_keychain_user() -> String {
    let user_env = std::env::var("USER").ok();
    let logname_env = std::env::var("LOGNAME").ok();
    let has_env = [user_env.as_deref(), logname_env.as_deref()]
        .into_iter()
        .flatten()
        .any(|s| !s.trim().is_empty());
    let os_user = if has_env {
        None
    } else {
        std::process::Command::new("/usr/bin/id")
            .arg("-un")
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                dirs::home_dir()
                    .and_then(|home| home.file_name().map(|n| n.to_string_lossy().into_owned()))
            })
    };
    resolve_claude_keychain_user(
        user_env.as_deref(),
        logname_env.as_deref(),
        os_user.as_deref(),
    )
}

fn encode_credentials_for_backend(
    backend: &CredentialBackend,
    root: &Map<String, Value>,
) -> Result<Vec<u8>, AppError> {
    match backend {
        CredentialBackend::File { .. } => Ok(serde_json::to_vec_pretty(root)?),
        CredentialBackend::Keychain { .. } => Ok(serde_json::to_vec(root)?),
    }
}

impl ClaudeCredentialStore {
    /// Constructs a store targeting the platform's default Claude Code locations,
    /// honoring `CLAUDE_CONFIG_DIR`, `ORCA_CLAUDE_CONFIG_DIR`, and Orca's active
    /// Claude profile pointer (`ORCA_CLAUDE_PROFILE_POINTER` or
    /// `<config_dir>/orca/claude-profiles/selected-host`).
    pub fn default_paths() -> Result<Self, AppError> {
        let claude_config_dir = std::env::var_os(CLAUDE_CONFIG_DIR_ENV);
        let orca_config_dir = std::env::var_os(ORCA_CLAUDE_CONFIG_DIR_ENV);
        let orca_pointer_env = std::env::var_os(ORCA_CLAUDE_PROFILE_POINTER_ENV);
        let orca_pointer_path =
            resolve_orca_pointer_path(orca_pointer_env.as_deref(), dirs::config_dir());

        let resolved = resolve_claude_paths_with_orca(
            claude_config_dir.as_deref(),
            orca_config_dir.as_deref(),
            orca_pointer_path.as_deref(),
            dirs::home_dir(),
        )?;

        #[cfg(target_os = "macos")]
        {
            let service = claude_keychain_service(
                resolved
                    .effective_config_dir
                    .as_deref()
                    .map(Path::as_os_str),
            );
            let user = resolve_macos_keychain_user();
            Ok(Self {
                backend: CredentialBackend::Keychain { service, user },
                claude_json_path: resolved.claude_json_path,
                owns_tokens: false,
            })
        }

        #[cfg(not(target_os = "macos"))]
        {
            Ok(Self {
                backend: CredentialBackend::File {
                    creds_path: resolved.creds_path,
                },
                claude_json_path: resolved.claude_json_path,
                owns_tokens: false,
            })
        }
    }

    /// Constructs a file-backed store with explicit paths (ideal for isolated tests).
    pub fn with_paths(creds_path: PathBuf, claude_json_path: PathBuf) -> Self {
        Self {
            backend: CredentialBackend::File { creds_path },
            claude_json_path,
            owns_tokens: false,
        }
    }

    /// Store for an Orca-managed Claude config directory, which owns its tokens.
    pub fn for_orca_home(home: &Path) -> Self {
        Self::with_paths(home.join(".credentials.json"), home.join(".claude.json")).owning_tokens()
    }

    /// Marks this store, rather than the vault, as the owner of its tokens.
    #[must_use]
    pub fn owning_tokens(mut self) -> Self {
        self.owns_tokens = true;
        self
    }

    /// Returns the `.credentials.json` path when using the file backend.
    pub fn creds_path(&self) -> Option<&Path> {
        match &self.backend {
            CredentialBackend::File { creds_path } => Some(creds_path.as_path()),
            CredentialBackend::Keychain { .. } => None,
        }
    }

    /// Returns the `~/.claude.json` metadata path.
    pub fn claude_json_path(&self) -> &Path {
        &self.claude_json_path
    }

    /// Reads the `oauthAccount` metadata object from `~/.claude.json`, if present.
    ///
    /// Returns `Ok(None)` if the file or key does not exist.
    /// Returns `Err` if `~/.claude.json` exists but is corrupt or not a JSON object.
    pub fn read_oauth_account(&self) -> Result<Option<Value>, AppError> {
        let Some(root) = read_json_object_if_exists(&self.claude_json_path)? else {
            return Ok(None);
        };
        Ok(root.get(CLAUDE_OAUTH_ACCOUNT_KEY).cloned())
    }

    /// Best-effort atomic sync of `oauthAccount` into `~/.claude.json`.
    ///
    /// - If `~/.claude.json` does not exist, returns `Ok(())` without creating it.
    /// - If `~/.claude.json` exists and is valid JSON object, updates only `oauthAccount`,
    ///   preserving all project and MCP settings untouched.
    /// - If `~/.claude.json` exists and is corrupt or not an object, returns `Err`
    ///   without overwriting the file.
    pub fn sync_oauth_account(&self, oauth_account: &Value) -> Result<(), AppError> {
        if !self.claude_json_path.exists() {
            tracing::debug!(
                path = %self.claude_json_path.display(),
                "skipping oauthAccount sync because .claude.json does not exist"
            );
            return Ok(());
        }

        let _cj_lock = acquire_sidecar_lock(&self.claude_json_path)?;
        let _native_lock = lock_claude_config(&self.claude_json_path)?;
        let Some(mut root) = read_json_object_if_exists(&self.claude_json_path)? else {
            tracing::debug!(
                path = %self.claude_json_path.display(),
                "skipping oauthAccount sync because .claude.json does not exist"
            );
            return Ok(());
        };

        root.insert(CLAUDE_OAUTH_ACCOUNT_KEY.to_owned(), oauth_account.clone());
        let encoded = serde_json::to_vec_pretty(&Value::Object(root))?;
        infra_fs::write_atomic(&self.claude_json_path, &encoded)
    }

    fn read_raw_credentials(&self) -> Result<Option<String>, AppError> {
        match &self.backend {
            CredentialBackend::File { creds_path } => match std::fs::read_to_string(creds_path) {
                Ok(text) => Ok(Some(text)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(source) => Err(AppError::ReadFile {
                    path: creds_path.clone(),
                    source,
                }),
            },
            CredentialBackend::Keychain { service, user } => {
                let entry = keyring::Entry::new(service, user).map_err(|err| {
                    AppError::Keyring(format!("failed to open Claude keyring entry: {err}"))
                })?;
                match entry.get_password() {
                    Ok(text) => Ok(Some(text)),
                    Err(keyring::Error::NoEntry) => Ok(None),
                    Err(err) => Err(AppError::Keyring(format!(
                        "failed to read Claude credential from keyring: {err}"
                    ))),
                }
            }
        }
    }

    fn write_raw_credentials(&self, encoded: &[u8]) -> Result<(), AppError> {
        match &self.backend {
            CredentialBackend::File { creds_path } => infra_fs::write_atomic(creds_path, encoded),
            CredentialBackend::Keychain { service, user } => {
                let text = std::str::from_utf8(encoded).map_err(|err| {
                    AppError::InvalidInput(format!("Claude credential is not valid UTF-8: {err}"))
                })?;
                let entry = keyring::Entry::new(service, user).map_err(|err| {
                    AppError::Keyring(format!("failed to open Claude keyring entry: {err}"))
                })?;
                entry.set_password(text).map_err(|err| {
                    AppError::Keyring(format!(
                        "failed to write Claude credential to keyring: {err}"
                    ))
                })
            }
        }
    }

    fn acquire_store_locks(
        &self,
    ) -> Result<(Option<infra_fs::FileLock>, infra_fs::FileLock), AppError> {
        let creds_lock = match &self.backend {
            CredentialBackend::File { creds_path } => Some(acquire_sidecar_lock(creds_path)?),
            CredentialBackend::Keychain { .. } => None,
        };
        let claude_json_lock = acquire_sidecar_lock(&self.claude_json_path)?;
        Ok((creds_lock, claude_json_lock))
    }

    fn resolve_account_id(
        oauth_account: Option<&Value>,
        oauth_obj: &Map<String, Value>,
    ) -> Result<Option<AccountId>, AppError> {
        if let Some(email) = oauth_account
            .and_then(|account| account.get(EMAIL_ADDRESS_KEY))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            return Ok(Some(AccountId::parse(email)?));
        }

        let fallback = oauth_obj
            .get(ACCOUNT_UUID_KEY)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|uuid| AccountId::parse(&format!("claude-{uuid}")).ok());
        Ok(fallback)
    }
}

impl CredentialStore for ClaudeCredentialStore {
    fn read_active(&self, provider: ProviderKind) -> Result<Option<ActiveCredential>, AppError> {
        ensure_claude_provider(provider)?;

        // Avoid creating `~/.claude/` on machines where neither credentials nor lock exist.
        if let CredentialBackend::File { creds_path } = &self.backend
            && !creds_path.exists()
            && !tokshift_lock_path(creds_path).exists()
        {
            return Ok(None);
        }

        // Acquire locks in the exact same deterministic order as `write_active()` so
        // concurrent readers never observe mismatched tokens and `oauthAccount`.
        let _locks = self.acquire_store_locks()?;

        let Some(raw) = self.read_raw_credentials()? else {
            return Ok(None);
        };
        let root = parse_json_object(&raw, "Claude credentials")?;
        let Some(oauth_value) = root.get(CLAUDE_OAUTH_KEY) else {
            return Ok(None);
        };
        let Some(oauth_obj) = oauth_value.as_object() else {
            return Err(AppError::InvalidInput(format!(
                "'{CLAUDE_OAUTH_KEY}' in Claude credentials must be a JSON object"
            )));
        };

        let mut envelope = oauth_object_to_envelope(oauth_obj)?;
        let oauth_account = self.read_oauth_account()?;
        if let Some(Value::Object(account_map)) = oauth_account.as_ref() {
            envelope.extra.insert(
                CLAUDE_OAUTH_ACCOUNT_META_KEY.to_owned(),
                Value::Object(account_map.clone()),
            );
        }
        let account_id = Self::resolve_account_id(oauth_account.as_ref(), oauth_obj)?;

        Ok(Some(ActiveCredential {
            account_id,
            envelope,
        }))
    }

    fn write_active(
        &self,
        provider: ProviderKind,
        account_id: &AccountId,
        envelope: &CredentialEnvelope,
    ) -> Result<(), AppError> {
        ensure_claude_provider(provider)?;

        // Acquire sidecar locks in deterministic order before reading to prevent
        // concurrent `watch` + `switch` from clobbering `mcpOAuth` or settings.
        let _locks = self.acquire_store_locks()?;
        let _native_lock = lock_claude_config(&self.claude_json_path)?;

        let mut root = match self.read_raw_credentials()? {
            Some(raw) => parse_json_object(&raw, "Claude credentials")?,
            None => Map::new(),
        };

        if let Some(val) = root.get(CLAUDE_OAUTH_KEY)
            && !val.is_object()
        {
            return Err(AppError::InvalidInput(format!(
                "'{CLAUDE_OAUTH_KEY}' in Claude credentials must be a JSON object"
            )));
        }

        let updated_oauth = envelope_to_oauth_object(envelope);
        root.insert(CLAUDE_OAUTH_KEY.to_owned(), Value::Object(updated_oauth));

        // Ensure `.claude.json` (if present) is valid before mutating `.credentials.json`.
        let claude_json_root = read_json_object_if_exists(&self.claude_json_path)?;

        let encoded = encode_credentials_for_backend(&self.backend, &root)?;
        self.write_raw_credentials(&encoded)?;

        if let Some(mut cj_root) = claude_json_root {
            let existing_account = cj_root.get(CLAUDE_OAUTH_ACCOUNT_KEY).cloned();
            let next_account =
                build_next_oauth_account(existing_account.clone(), account_id, envelope);
            let next_value = Value::Object(next_account);
            if existing_account.as_ref() != Some(&next_value) {
                cj_root.insert(CLAUDE_OAUTH_ACCOUNT_KEY.to_owned(), next_value);
                let cj_encoded = serde_json::to_vec_pretty(&Value::Object(cj_root))?;
                infra_fs::write_atomic(&self.claude_json_path, &cj_encoded)?;
            }
        }
        Ok(())
    }

    fn owns_tokens(&self) -> bool {
        self.owns_tokens
    }

    fn lock_for_refresh(&self) -> Result<Option<infra_fs::DirLock>, AppError> {
        let Some(config_dir) = self
            .creds_path()
            .and_then(Path::parent)
            .filter(|dir| dir.is_dir())
        else {
            return Ok(None);
        };
        infra_fs::DirLock::acquire(
            &config_dir.join(CLAUDE_REFRESH_LOCK_NAME),
            CLAUDE_LOCK_TIMEOUT,
            Some(CLAUDE_REFRESH_LOCK_STALE),
        )
        .map(Some)
        .map_err(claude_busy_error)
    }
}

/// tokshift's own lock file next to `target`.
///
/// Must not be `<target>.lock`: Claude Code creates a folder with that name as its lock.
fn tokshift_lock_path(target: &Path) -> PathBuf {
    let mut name = target.as_os_str().to_os_string();
    name.push(".tokshift.lock");
    PathBuf::from(name)
}

fn acquire_sidecar_lock(target: &Path) -> Result<infra_fs::FileLock, AppError> {
    remove_old_lock_file(target);
    infra_fs::FileLock::acquire(&tokshift_lock_path(target))
}

/// Deletes the empty `<target>.lock` file tokshift 3.4 and older left behind, which makes
/// Claude Code wait and then fail whenever it saves its settings.
fn remove_old_lock_file(target: &Path) {
    let path = infra_fs::sidecar_lock_path(target);
    let is_leftover =
        std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file() && meta.len() == 0);
    if is_leftover && let Err(err) = std::fs::remove_file(&path) {
        tracing::debug!(path = %path.display(), error = %err, "could not remove old lock file");
    }
}

/// Holds Claude Code's own lock on `.claude.json` while tokshift rewrites it.
fn lock_claude_config(claude_json_path: &Path) -> Result<Option<infra_fs::DirLock>, AppError> {
    if !claude_json_path.exists() {
        return Ok(None);
    }
    infra_fs::DirLock::acquire(
        &infra_fs::sidecar_lock_path(claude_json_path),
        CLAUDE_LOCK_TIMEOUT,
        Some(CLAUDE_CONFIG_LOCK_STALE),
    )
    .map(Some)
    .map_err(claude_busy_error)
}

fn claude_busy_error(err: AppError) -> AppError {
    match err {
        AppError::WriteFile { ref source, .. } if source.kind() == std::io::ErrorKind::TimedOut => {
            AppError::Transient(
                "Claude Code is updating this account right now; try again in a moment".to_owned(),
            )
        }
        other => other,
    }
}

pub(crate) fn claude_oauth_account_meta(
    envelope: &CredentialEnvelope,
) -> Option<&Map<String, Value>> {
    envelope
        .extra
        .get(CLAUDE_OAUTH_ACCOUNT_META_KEY)
        .and_then(Value::as_object)
        .or_else(|| {
            envelope
                .extra
                .get(LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY)
                .and_then(Value::as_object)
        })
}

fn build_next_oauth_account(
    existing: Option<Value>,
    account_id: &AccountId,
    envelope: &CredentialEnvelope,
) -> Map<String, Value> {
    if let Some(saved) = claude_oauth_account_meta(envelope) {
        let mut restored = saved.clone();
        let saved_email = restored
            .get(EMAIL_ADDRESS_KEY)
            .and_then(Value::as_str)
            .map(str::trim);
        if (saved_email.is_none_or(|email| {
            email.is_empty() || !email.eq_ignore_ascii_case(account_id.as_str())
        })) && (!account_id.as_str().starts_with("claude-") || account_id.as_str().contains('@'))
        {
            restored.insert(
                EMAIL_ADDRESS_KEY.to_owned(),
                Value::String(account_id.as_str().to_owned()),
            );
        }
        return restored;
    }

    let mut account_obj = match existing {
        Some(Value::Object(map))
            if map
                .get(EMAIL_ADDRESS_KEY)
                .and_then(Value::as_str)
                .map(str::trim)
                .is_some_and(|email| email.eq_ignore_ascii_case(account_id.as_str())) =>
        {
            map
        }
        Some(_) | None => Map::new(),
    };
    account_obj.insert(
        EMAIL_ADDRESS_KEY.to_owned(),
        Value::String(account_id.as_str().to_owned()),
    );
    if let Some(val) = envelope.extra.get(ACCOUNT_UUID_KEY) {
        account_obj.insert(ACCOUNT_UUID_KEY.to_owned(), val.clone());
    }
    if let Some(val) = envelope.extra.get(ORGANIZATION_UUID_KEY) {
        account_obj.insert(ORGANIZATION_UUID_KEY.to_owned(), val.clone());
    }
    account_obj
}

fn ensure_claude_provider(provider: ProviderKind) -> Result<(), AppError> {
    if provider != ProviderKind::Claude {
        return Err(AppError::Unsupported(format!(
            "ClaudeCredentialStore does not support provider {provider}"
        )));
    }
    Ok(())
}

fn read_json_object_if_exists(path: &Path) -> Result<Option<Map<String, Value>>, AppError> {
    let raw = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(AppError::ReadFile {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    parse_json_object(&raw, &path.display().to_string()).map(Some)
}

fn parse_json_object(raw: &str, label: &str) -> Result<Map<String, Value>, AppError> {
    let value: Value = serde_json::from_str(raw).map_err(|err| {
        AppError::VaultCorrupt(format!(
            "{label} is not valid JSON (line {}, column {})",
            err.line(),
            err.column()
        ))
    })?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(AppError::InvalidInput(format!(
            "{label} must be a JSON object"
        ))),
    }
}

fn oauth_object_to_envelope(obj: &Map<String, Value>) -> Result<CredentialEnvelope, AppError> {
    let access_token = extract_secret(obj, ACCESS_TOKEN_KEY);
    let refresh_token = extract_secret(obj, REFRESH_TOKEN_KEY);

    let expiry = match obj.get(EXPIRES_AT_KEY) {
        Some(Value::Number(num)) => {
            let millis = num.as_i64().ok_or_else(|| {
                AppError::InvalidInput(format!(
                    "'{EXPIRES_AT_KEY}' in '{CLAUDE_OAUTH_KEY}' must be an integer timestamp in milliseconds"
                ))
            })?;
            let dt = DateTime::from_timestamp_millis(millis).ok_or_else(|| {
                AppError::InvalidInput(format!(
                    "'{EXPIRES_AT_KEY}' timestamp {millis} is out of range"
                ))
            })?;
            Some(dt)
        }
        Some(Value::Null) | None => None,
        Some(_) => {
            return Err(AppError::InvalidInput(format!(
                "'{EXPIRES_AT_KEY}' in '{CLAUDE_OAUTH_KEY}' must be a numeric millisecond timestamp"
            )));
        }
    };

    let mut extra = Map::new();
    for (k, v) in obj {
        if k != ACCESS_TOKEN_KEY && k != REFRESH_TOKEN_KEY && k != EXPIRES_AT_KEY {
            extra.insert(k.clone(), v.clone());
        }
    }

    Ok(CredentialEnvelope {
        access_token,
        refresh_token,
        id_token: None,
        expiry,
        extra,
    })
}

fn envelope_to_oauth_object(envelope: &CredentialEnvelope) -> Map<String, Value> {
    let mut out = Map::new();

    for (k, v) in &envelope.extra {
        if k != ACCESS_TOKEN_KEY
            && k != REFRESH_TOKEN_KEY
            && k != EXPIRES_AT_KEY
            && !k.starts_with("__tokshift_")
            && k != LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY
        {
            out.insert(k.clone(), v.clone());
        }
    }

    match &envelope.access_token {
        Some(token) => {
            out.insert(
                ACCESS_TOKEN_KEY.to_owned(),
                Value::String(token.expose_secret().to_owned()),
            );
        }
        None => {
            out.remove(ACCESS_TOKEN_KEY);
        }
    }

    match &envelope.refresh_token {
        Some(token) => {
            out.insert(
                REFRESH_TOKEN_KEY.to_owned(),
                Value::String(token.expose_secret().to_owned()),
            );
        }
        None => {
            out.remove(REFRESH_TOKEN_KEY);
        }
    }

    match envelope.expiry {
        Some(dt) => {
            out.insert(
                EXPIRES_AT_KEY.to_owned(),
                Value::Number(serde_json::Number::from(dt.timestamp_millis())),
            );
        }
        None => {
            out.remove(EXPIRES_AT_KEY);
        }
    }

    out
}

fn extract_secret(obj: &Map<String, Value>, key: &str) -> Option<SecretString> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(SecretString::from)
}

/// Returns the `claude-<accountUuid>` placeholder [`AccountId`] for a Claude
/// credential envelope, checking both `claudeAiOauth.accountUuid` and the saved
/// `oauthAccount` metadata snapshot.
pub fn claude_placeholder_account_id(envelope: &CredentialEnvelope) -> Option<AccountId> {
    let from_oauth = envelope
        .extra
        .get(ACCOUNT_UUID_KEY)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let from_meta = claude_oauth_account_meta(envelope)
        .and_then(|obj| obj.get(ACCOUNT_UUID_KEY))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let uuid = from_oauth.or(from_meta)?;
    AccountId::parse(&format!("claude-{uuid}")).ok()
}

/// Default Claude Code OAuth API base URL.
pub const CLAUDE_API_BASE_URL: &str = "https://api.anthropic.com";

/// Default `User-Agent` reported to the Claude OAuth usage endpoint.
pub const CLAUDE_USAGE_USER_AGENT: &str = "claude-code/2.1.0";

const CLAUDE_USAGE_PATH: &str = "/api/oauth/usage";
const CLAUDE_OAUTH_BETA: &str = "oauth-2025-04-20";

/// Live quota fetcher for Claude Code OAuth accounts (undocumented `/api/oauth/usage`).
///
/// Uses the vaulted access token directly; never touches on-disk credentials.
#[derive(Debug, Clone)]
pub struct ClaudeOAuthQuotaFetcher {
    http: HttpClient,
    base_url: String,
    user_agent: String,
}

impl ClaudeOAuthQuotaFetcher {
    /// Builds a fetcher targeting the production endpoint.
    pub fn new() -> Result<Self, AppError> {
        Self::with_base_url(CLAUDE_API_BASE_URL)
    }

    /// Builds a fetcher targeting a custom base URL (used by mock-server tests).
    pub fn with_base_url(base_url: &str) -> Result<Self, AppError> {
        let validated = validate_https_or_loopback_url(base_url)?;
        if validated.query().is_some() || validated.fragment().is_some() {
            return Err(AppError::InvalidInput(
                "Claude API base URL must not contain query or fragment".to_owned(),
            ));
        }
        Ok(Self {
            http: HttpClient::new()?.with_max_retries(0),
            base_url: validated.as_str().trim_end_matches('/').to_owned(),
            user_agent: CLAUDE_USAGE_USER_AGENT.to_owned(),
        })
    }

    /// Overrides the reported Claude Code user agent.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = user_agent.into();
        self
    }

    /// Fetches live quota for `account_id` using the envelope's access token.
    pub async fn fetch_report(
        &self,
        account_id: &AccountId,
        envelope: &CredentialEnvelope,
        now: DateTime<Utc>,
    ) -> Result<QuotaReport, AppError> {
        let token = envelope
            .access_token
            .as_ref()
            .filter(|t| !t.expose_secret().trim().is_empty())
            .ok_or_else(|| {
                AppError::AuthRequired(format!(
                    "account {account_id} has no Claude access token; sign in again via the native 'claude' CLI"
                ))
            })?;
        let url = format!("{}{CLAUDE_USAGE_PATH}", self.base_url);
        let headers = [
            ("anthropic-beta", CLAUDE_OAUTH_BETA),
            ("User-Agent", self.user_agent.as_str()),
            ("Accept", "application/json"),
        ];
        let value = fetch_oauth_usage_json(&self.http, &url, token, &headers, "Claude").await?;
        parse_claude_usage(&value, account_id, now)
    }
}

/// Parses a Claude `/api/oauth/usage` payload into a [`QuotaReport`].
///
/// Every top-level object carrying a numeric `utilization` becomes a bucket; `null`
/// windows are skipped. Fails (so callers keep cached quota) when no window is found.
pub fn parse_claude_usage(
    value: &Value,
    account_id: &AccountId,
    now: DateTime<Utc>,
) -> Result<QuotaReport, AppError> {
    let obj = value.as_object().ok_or_else(|| {
        AppError::InvalidInput("Claude usage payload is not a JSON object".to_owned())
    })?;

    let mut buckets = Vec::new();
    for (key, win) in obj {
        // `extra_usage` reports pay-as-you-go overage billing, not a rate-limit window.
        if key == "extra_usage" {
            continue;
        }
        let Some(utilization) = win.get("utilization").and_then(Value::as_f64) else {
            continue;
        };
        let reset_at = win
            .get("resets_at")
            .and_then(Value::as_str)
            .and_then(parse_reset_rfc3339);
        let window = if key == "five_hour" {
            QuotaWindow::FiveHour
        } else if key.starts_with("seven_day") {
            QuotaWindow::Weekly
        } else {
            QuotaWindow::Custom(key.clone())
        };
        if let Some(bucket) =
            bucket_from_used_pct(key, &key.replace('_', " "), window, utilization, reset_at)
        {
            buckets.push(bucket);
        }
    }

    if buckets.is_empty() {
        return Err(AppError::InvalidInput(
            "Claude usage payload contained no quota windows".to_owned(),
        ));
    }

    Ok(QuotaReport {
        provider: ProviderKind::Claude,
        account_id: account_id.clone(),
        groups: vec![QuotaGroup {
            id: "claude".to_owned(),
            name: "Claude Code".to_owned(),
            description: None,
            buckets,
        }],
        fetched_at: now,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn encode_credentials_uses_compact_json_for_keychain_and_pretty_for_file() {
        let mut root = Map::new();
        root.insert(
            CLAUDE_OAUTH_KEY.to_owned(),
            json!({ "accessToken": "tok-a", "refreshToken": "rt-a" }),
        );

        let keychain_backend = CredentialBackend::Keychain {
            service: CLAUDE_KEYRING_SERVICE.to_owned(),
            user: "alice".to_owned(),
        };
        let compact = encode_credentials_for_backend(&keychain_backend, &root).expect("compact");
        let compact_str = std::str::from_utf8(&compact).expect("utf8");
        assert!(
            !compact_str.contains('\n'),
            "keychain JSON must be single-line compact"
        );
        assert_eq!(
            serde_json::from_str::<Value>(compact_str).expect("parse compact"),
            Value::Object(root.clone())
        );

        let file_backend = CredentialBackend::File {
            creds_path: PathBuf::from(".credentials.json"),
        };
        let pretty = encode_credentials_for_backend(&file_backend, &root).expect("pretty");
        let pretty_str = std::str::from_utf8(&pretty).expect("utf8");
        assert!(pretty_str.contains('\n'), "file JSON must remain pretty");
    }

    #[test]
    fn claude_keychain_service_hashes_non_empty_config_dir() {
        assert_eq!(claude_keychain_service(None), CLAUDE_KEYRING_SERVICE);
        assert_eq!(
            claude_keychain_service(Some(OsStr::new(""))),
            CLAUDE_KEYRING_SERVICE
        );
        assert_eq!(
            claude_keychain_service(Some(OsStr::new("   \t"))),
            CLAUDE_KEYRING_SERVICE
        );

        let dir = "/Users/alice/.claude-work";
        let expected_hash = hex::encode(Sha256::digest(dir.as_bytes()));
        assert_eq!(
            claude_keychain_service(Some(OsStr::new(dir))),
            format!("{CLAUDE_KEYRING_SERVICE}-{}", &expected_hash[..8])
        );
        assert_eq!(
            claude_keychain_service(Some(OsStr::new("  /Users/alice/.claude-work  "))),
            format!("{CLAUDE_KEYRING_SERVICE}-{}", &expected_hash[..8])
        );
    }

    #[test]
    fn resolve_claude_keychain_user_trims_and_falls_back() {
        assert_eq!(
            resolve_claude_keychain_user(Some("  alice  "), Some("bob"), Some("os")),
            "alice"
        );
        assert_eq!(
            resolve_claude_keychain_user(Some("   "), Some("  bob "), Some("os")),
            "bob"
        );
        assert_eq!(
            resolve_claude_keychain_user(None, Some(""), Some("  carol  ")),
            "carol"
        );
        assert_eq!(
            resolve_claude_keychain_user(Some(""), Some("   "), None),
            "claude"
        );
    }

    #[test]
    fn claude_oauth_account_meta_falls_back_when_current_is_null_or_non_object() {
        let legacy = json!({
            "emailAddress": "legacy@example.com",
            "accountUuid": "legacy-uuid"
        });
        let current = json!({
            "emailAddress": "current@example.com",
            "accountUuid": "current-uuid"
        });

        for bad in [
            Value::Null,
            json!("bad"),
            json!(42),
            json!(true),
            json!(["x"]),
        ] {
            let mut extra = Map::new();
            extra.insert(CLAUDE_OAUTH_ACCOUNT_META_KEY.to_owned(), bad.clone());
            extra.insert(
                LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY.to_owned(),
                legacy.clone(),
            );
            let envelope = CredentialEnvelope {
                extra,
                ..CredentialEnvelope::default()
            };
            assert_eq!(
                claude_oauth_account_meta(&envelope).cloned(),
                legacy.as_object().cloned(),
                "expected legacy fallback when current meta is {bad:?}"
            );
        }

        // Current valid object takes precedence over legacy object.
        let mut both_extra = Map::new();
        both_extra.insert(CLAUDE_OAUTH_ACCOUNT_META_KEY.to_owned(), current.clone());
        both_extra.insert(
            LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY.to_owned(),
            legacy.clone(),
        );
        let both_envelope = CredentialEnvelope {
            extra: both_extra,
            ..CredentialEnvelope::default()
        };
        assert_eq!(
            claude_oauth_account_meta(&both_envelope).cloned(),
            current.as_object().cloned()
        );

        // Both non-objects or absent return None.
        let mut neither_extra = Map::new();
        neither_extra.insert(CLAUDE_OAUTH_ACCOUNT_META_KEY.to_owned(), Value::Null);
        neither_extra.insert(
            LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY.to_owned(),
            json!("not-an-object"),
        );
        assert!(
            claude_oauth_account_meta(&CredentialEnvelope {
                extra: neither_extra,
                ..CredentialEnvelope::default()
            })
            .is_none()
        );
        assert!(claude_oauth_account_meta(&CredentialEnvelope::default()).is_none());
    }

    #[test]
    fn build_next_oauth_account_falls_back_to_legacy_meta_when_current_is_non_object() {
        let account_id = AccountId::parse("alice@example.com").expect("valid account id");
        let legacy = json!({
            "emailAddress": "alice@example.com",
            "accountUuid": "legacy-uuid",
            "organizationUuid": "legacy-org",
            "organizationRole": "admin"
        });
        let current = json!({
            "emailAddress": "alice@example.com",
            "accountUuid": "current-uuid",
            "organizationUuid": "current-org",
            "organizationRole": "owner"
        });

        for bad in [Value::Null, json!("bad"), json!(123), json!(["a"])] {
            let mut extra = Map::new();
            extra.insert(CLAUDE_OAUTH_ACCOUNT_META_KEY.to_owned(), bad.clone());
            extra.insert(
                LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY.to_owned(),
                legacy.clone(),
            );
            let envelope = CredentialEnvelope {
                extra,
                ..CredentialEnvelope::default()
            };
            let result = build_next_oauth_account(None, &account_id, &envelope);
            assert_eq!(
                Value::Object(result),
                legacy,
                "expected legacy oauthAccount when current meta is {bad:?}"
            );
        }

        let mut both_extra = Map::new();
        both_extra.insert(CLAUDE_OAUTH_ACCOUNT_META_KEY.to_owned(), current.clone());
        both_extra.insert(LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY.to_owned(), legacy);
        let both_envelope = CredentialEnvelope {
            extra: both_extra,
            ..CredentialEnvelope::default()
        };
        let result = build_next_oauth_account(None, &account_id, &both_envelope);
        assert_eq!(Value::Object(result), current);
    }

    #[test]
    fn read_orca_profile_pointer_rejects_oversized_and_non_utf8_files() {
        let dir = tempfile::tempdir().expect("tempdir");

        let oversized = dir.path().join("oversized-pointer");
        let limit = usize::try_from(MAX_ORCA_POINTER_BYTES).expect("fits usize");
        std::fs::write(&oversized, vec![b'a'; limit + 1]).expect("write oversized");
        assert!(read_orca_profile_pointer(&oversized).is_none());

        let invalid_utf8 = dir.path().join("non-utf8-pointer");
        std::fs::write(&invalid_utf8, [0xFF, 0xFE, 0x00]).expect("write invalid utf8");
        assert!(read_orca_profile_pointer(&invalid_utf8).is_none());
    }
}
