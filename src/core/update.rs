//! Pure update-check domain logic: strict `SemVer` comparison, npm/GitHub
//! release lookup with fallback, 24-hour atomic cache, and install-method hints.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::core::AppError;
use crate::infra::fs as infra_fs;
use crate::infra::http::HttpClient;

/// Default cache lifetime for release update checks (24 hours).
pub const UPDATE_CACHE_TTL_SECS: u64 = 86_400;

/// Primary npm registry endpoint for the latest published version.
pub const DEFAULT_NPM_LATEST_URL: &str = "https://registry.npmjs.org/agy-switch/latest";

/// Fallback GitHub Releases endpoint for the latest release metadata.
pub const DEFAULT_GITHUB_LATEST_URL: &str =
    "https://api.github.com/repos/ifnuu01/agy-switch/releases/latest";

/// Default GitHub Releases web page shown for standalone upgrades.
pub const DEFAULT_GITHUB_RELEASES_PAGE: &str =
    "https://github.com/ifnuu01/agy-switch/releases/latest";

/// Environment variable overriding detected installation method (`npm` or `standalone`).
pub const ENV_INSTALL_METHOD: &str = "AGY_SWITCH_INSTALL_METHOD";

/// Optional environment variable overriding the npm latest endpoint URL.
pub const ENV_UPDATE_NPM_URL: &str = "AGY_SWITCH_UPDATE_NPM_URL";

/// Optional environment variable overriding the GitHub Releases latest endpoint URL.
pub const ENV_UPDATE_GITHUB_URL: &str = "AGY_SWITCH_UPDATE_GITHUB_URL";

/// Upgrade command shown to users installed via npm.
pub const NPM_UPGRADE_COMMAND: &str = "npm install -g agy-switch@latest";

/// Strict numeric `major.minor.patch` semantic version (no pre-release drift).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for SemVer {
    type Err = AppError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        let without_v = trimmed.strip_prefix('v').unwrap_or(trimmed);
        let core = without_v
            .split_once('+')
            .map_or(without_v, |(base, _)| base);

        let mut parts = core.split('.');
        let (Some(maj), Some(min), Some(pat), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AppError::InvalidInput(format!(
                "invalid semantic version {raw:?}: expected X.Y.Z"
            )));
        };

        let parse_part = |part: &str, label: &str| -> Result<u64, AppError> {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AppError::InvalidInput(format!(
                    "invalid semantic version {raw:?}: {label} must be numeric"
                )));
            }
            part.parse::<u64>().map_err(|err| {
                AppError::InvalidInput(format!("invalid semantic version {raw:?}: {err}"))
            })
        };

        Ok(Self {
            major: parse_part(maj, "major")?,
            minor: parse_part(min, "minor")?,
            patch: parse_part(pat, "patch")?,
        })
    }
}

/// Source that provided the latest release information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateSource {
    Npm,
    Github,
}

impl UpdateSource {
    /// Stable lowercase identifier for text and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Github => "github",
        }
    }
}

impl fmt::Display for UpdateSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the running `agy-switch` binary was installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallMethod {
    Npm,
    Standalone,
}

impl InstallMethod {
    /// Stable lowercase identifier for text and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Standalone => "standalone",
        }
    }
}

impl fmt::Display for InstallMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configurable endpoints for update checks (overridable in local mock tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateEndpoints {
    pub npm_latest_url: String,
    pub github_latest_url: String,
}

impl Default for UpdateEndpoints {
    fn default() -> Self {
        Self {
            npm_latest_url: DEFAULT_NPM_LATEST_URL.to_owned(),
            github_latest_url: DEFAULT_GITHUB_LATEST_URL.to_owned(),
        }
    }
}

impl UpdateEndpoints {
    /// Builds endpoints using optional environment overrides, defaulting to
    /// the official npm registry and GitHub Releases API URLs.
    pub fn from_env_or_default() -> Self {
        let mut endpoints = Self::default();
        if let Some(url) = env_non_empty(ENV_UPDATE_NPM_URL) {
            endpoints.npm_latest_url = url;
        }
        if let Some(url) = env_non_empty(ENV_UPDATE_GITHUB_URL) {
            endpoints.github_latest_url = url;
        }
        endpoints
    }
}

/// Result of checking for a newer `agy-switch` release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub source: UpdateSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_url: Option<String>,
    pub install_method: InstallMethod,
    pub upgrade_hint: String,
    pub checked_at: DateTime<Utc>,
}

impl UpdateCheckResult {
    /// Returns `true` when `self.latest_version` is strictly newer than `running_version`.
    ///
    /// Prevents stale update hints after upgrading while the 24-hour cache is still fresh.
    pub fn is_update_available_for(&self, running_version: &str) -> bool {
        let (Ok(latest), Ok(running)) = (
            SemVer::from_str(&self.latest_version),
            SemVer::from_str(running_version),
        ) else {
            return false;
        };
        latest > running
    }
}

/// Local atomic cache (`update_check.json`) with a 24-hour default TTL.
#[derive(Debug, Clone)]
pub struct UpdateCache {
    path: PathBuf,
    ttl: Duration,
}

impl UpdateCache {
    /// Creates an update cache stored at `path` with lifetime `ttl`.
    pub fn new(path: PathBuf, ttl: Duration) -> Self {
        Self { path, ttl }
    }

    /// Creates an update cache stored at `path` with the default 24-hour TTL.
    pub fn with_default_ttl(path: PathBuf) -> Self {
        Self::new(path, Duration::from_secs(UPDATE_CACHE_TTL_SECS))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Reads the cached result if present and valid; logs a warning and returns
    /// `None` on corrupt or unreadable files.
    pub fn read(&self) -> Option<UpdateCheckResult> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return None,
            Err(err) => {
                tracing::warn!(
                    path = %self.path.display(),
                    error = %err,
                    "failed to read update check cache; ignoring"
                );
                return None;
            }
        };

        match serde_json::from_slice::<UpdateCheckResult>(&bytes) {
            Ok(result) => Some(result),
            Err(err) => {
                tracing::warn!(
                    path = %self.path.display(),
                    error = %err,
                    "corrupt update check cache; ignoring"
                );
                None
            }
        }
    }

    /// Reads the cached result only when it is still within `ttl` relative to `now`.
    pub fn read_fresh(&self, now: DateTime<Utc>) -> Option<UpdateCheckResult> {
        let cached = self.read()?;
        self.is_fresh(&cached, now).then_some(cached)
    }

    /// Writes `result` atomically to disk via [`infra_fs::write_atomic`].
    pub fn write(&self, result: &UpdateCheckResult) -> Result<(), AppError> {
        let encoded = serde_json::to_vec_pretty(result)?;
        infra_fs::write_atomic(&self.path, &encoded)
    }

    /// Returns `true` if `result` is within `self.ttl` relative to `now`.
    pub fn is_fresh(&self, result: &UpdateCheckResult, now: DateTime<Utc>) -> bool {
        let age = now.signed_duration_since(result.checked_at);
        let Ok(age_std) = age.to_std() else {
            // Clock skew (checked_at in the future) is treated as stale.
            return false;
        };
        age_std <= self.ttl
    }
}

/// Detects whether `agy-switch` was installed via npm or as a standalone binary.
pub fn detect_install_method(exe_path: Option<&Path>, env_override: Option<&str>) -> InstallMethod {
    if let Some(raw) = env_override {
        let normalized = raw.trim().to_ascii_lowercase();
        if normalized == "npm" {
            return InstallMethod::Npm;
        }
        if normalized == "standalone" {
            return InstallMethod::Standalone;
        }
    }

    if exe_path.is_some_and(|p| {
        p.to_string_lossy()
            .to_ascii_lowercase()
            .contains("node_modules")
    }) {
        return InstallMethod::Npm;
    }

    InstallMethod::Standalone
}

/// Detects the installation method of the currently running executable.
pub fn detect_current_install_method() -> InstallMethod {
    let exe_path = std::env::current_exe().ok();
    let env_override = std::env::var(ENV_INSTALL_METHOD).ok();
    detect_install_method(exe_path.as_deref(), env_override.as_deref())
}

/// Builds a human-friendly upgrade instruction matching `method`.
pub fn upgrade_hint(method: InstallMethod, release_url: Option<&str>) -> String {
    match method {
        InstallMethod::Npm => NPM_UPGRADE_COMMAND.to_owned(),
        InstallMethod::Standalone => {
            let safe_url = release_url.and_then(sanitize_release_url);
            let url = safe_url.as_deref().unwrap_or(DEFAULT_GITHUB_RELEASES_PAGE);
            format!("Download the latest release from {url}")
        }
    }
}

fn sanitize_release_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with("https://") || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Returns `true` when `AGY_SWITCH_NO_UPDATE_CHECK` requests disabling update hints.
pub fn is_update_check_disabled(env_value: Option<&str>) -> bool {
    env_value.is_some_and(|raw| matches!(raw.trim().to_ascii_lowercase().as_str(), "1" | "true"))
}

/// Checks npm first and falls back to GitHub Releases if npm fails.
///
/// Returns an explicit [`AppError::Transient`] if both endpoints fail.
pub async fn check_for_update(
    http: &HttpClient,
    endpoints: &UpdateEndpoints,
    current_version: &str,
    install_method: InstallMethod,
    now: DateTime<Utc>,
) -> Result<UpdateCheckResult, AppError> {
    let current = SemVer::from_str(current_version)?;

    let (latest, source, release_url) =
        match fetch_npm_latest(http, &endpoints.npm_latest_url).await {
            Ok(version) => (version, UpdateSource::Npm, None),
            Err(npm_err) => {
                tracing::warn!(
                    error = %npm_err,
                    "npm update check failed; falling back to GitHub Releases"
                );
                match fetch_github_latest(http, &endpoints.github_latest_url).await {
                    Ok((version, url)) => (version, UpdateSource::Github, url),
                    Err(github_err) => {
                        return Err(AppError::Transient(format!(
                            "failed to check for updates: npm ({npm_err}); github ({github_err})"
                        )));
                    }
                }
            }
        };

    let update_available = latest > current;
    let hint = upgrade_hint(install_method, release_url.as_deref());

    Ok(UpdateCheckResult {
        current_version: current.to_string(),
        latest_version: latest.to_string(),
        update_available,
        source,
        release_url,
        install_method,
        upgrade_hint: hint,
        checked_at: now,
    })
}

async fn fetch_npm_latest(http: &HttpClient, url: &str) -> Result<SemVer, AppError> {
    let resp = http.get(url).await?;
    if !resp.is_success() {
        return Err(AppError::Transient(format!(
            "npm registry returned HTTP {}",
            resp.status
        )));
    }

    let payload: serde_json::Value = serde_json::from_str(&resp.body)?;
    let raw_version = payload
        .get("version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AppError::Transient("npm response missing string \"version\" field".to_owned())
        })?;
    SemVer::from_str(raw_version)
}

async fn fetch_github_latest(
    http: &HttpClient,
    url: &str,
) -> Result<(SemVer, Option<String>), AppError> {
    let resp = http.get(url).await?;
    if !resp.is_success() {
        return Err(AppError::Transient(format!(
            "GitHub Releases API returned HTTP {}",
            resp.status
        )));
    }

    let payload: serde_json::Value = serde_json::from_str(&resp.body)?;
    let raw_tag = payload
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AppError::Transient("GitHub response missing string \"tag_name\" field".to_owned())
        })?;
    let version = SemVer::from_str(raw_tag)?;
    let html_url = payload
        .get("html_url")
        .and_then(serde_json::Value::as_str)
        .and_then(sanitize_release_url);

    Ok((version, html_url))
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}
