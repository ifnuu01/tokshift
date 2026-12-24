//! Pure update-check domain logic: strict `SemVer` comparison, GitHub release
//! lookup, 24-hour atomic cache, and upgrade hints.
//!
//! npm is deliberately not consulted: `tokshift` is not published there, so whoever
//! registers that name could otherwise steer users to their own package.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::core::AppError;
use crate::infra::fs as infra_fs;
use crate::infra::http::{HttpClient, validate_https_or_loopback_url};

/// Default cache lifetime for release update checks (24 hours).
pub const UPDATE_CACHE_TTL_SECS: u64 = 86_400;

/// GitHub Releases endpoint for the latest release metadata.
pub const DEFAULT_GITHUB_LATEST_URL: &str =
    "https://api.github.com/repos/ifnuu01/tokshift/releases/latest";

/// Default GitHub Releases web page shown for upgrades.
pub const DEFAULT_GITHUB_RELEASES_PAGE: &str =
    "https://github.com/ifnuu01/tokshift/releases/latest";

/// Environment variable overriding detected installation method (`npm` or `standalone`).
pub const ENV_INSTALL_METHOD: &str = "TOKSHIFT_INSTALL_METHOD";

/// Optional environment variable overriding the GitHub Releases latest endpoint URL.
pub const ENV_UPDATE_GITHUB_URL: &str = "TOKSHIFT_UPDATE_GITHUB_URL";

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
    Github,
}

impl UpdateSource {
    /// Stable lowercase identifier for text and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
        }
    }
}

impl fmt::Display for UpdateSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the running `tokshift` binary was installed.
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
    pub github_latest_url: String,
}

impl Default for UpdateEndpoints {
    fn default() -> Self {
        Self {
            github_latest_url: DEFAULT_GITHUB_LATEST_URL.to_owned(),
        }
    }
}

impl UpdateEndpoints {
    /// Builds endpoints using optional environment overrides, validating each
    /// override with [`validate_https_or_loopback_url`] and falling back to the
    /// safe HTTPS default (with a warning) if an override is invalid.
    pub fn from_env_or_default() -> Self {
        Self::from_overrides(env_non_empty(ENV_UPDATE_GITHUB_URL).as_deref())
    }

    /// Builds endpoints using optional environment overrides, returning an error
    /// if any non-empty override fails [`validate_https_or_loopback_url`].
    pub fn try_from_env_or_default() -> Result<Self, AppError> {
        Self::try_from_overrides(env_non_empty(ENV_UPDATE_GITHUB_URL).as_deref())
    }

    /// Validates explicit optional endpoint overrides strictly.
    pub fn try_from_overrides(github_override: Option<&str>) -> Result<Self, AppError> {
        let mut endpoints = Self::default();
        if let Some(raw) = github_override.map(str::trim).filter(|s| !s.is_empty()) {
            endpoints.github_latest_url = validate_https_or_loopback_url(raw)?.into();
        }
        Ok(endpoints)
    }

    fn from_overrides(github_override: Option<&str>) -> Self {
        let mut endpoints = Self::default();
        if let Some(raw) = github_override.map(str::trim).filter(|s| !s.is_empty()) {
            match validate_https_or_loopback_url(raw) {
                Ok(url) => endpoints.github_latest_url = url.into(),
                Err(err) => tracing::warn!(
                    env = ENV_UPDATE_GITHUB_URL,
                    error = %err,
                    "ignoring invalid update endpoint override; using default"
                ),
            }
        }
        endpoints
    }
}

/// Result of checking for a newer `tokshift` release.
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

/// Detects whether `tokshift` was installed via npm or as a standalone binary.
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
        path_contains_node_modules(p)
            || p.canonicalize()
                .ok()
                .as_deref()
                .is_some_and(path_contains_node_modules)
    }) {
        return InstallMethod::Npm;
    }

    InstallMethod::Standalone
}

fn path_contains_node_modules(path: &Path) -> bool {
    path.components().any(|component| {
        matches!(component, Component::Normal(seg) if seg.to_string_lossy().eq_ignore_ascii_case("node_modules"))
    })
}

/// Detects the installation method of the currently running executable.
pub fn detect_current_install_method() -> InstallMethod {
    let exe_path = std::env::current_exe().ok();
    let env_override = std::env::var(ENV_INSTALL_METHOD).ok();
    detect_install_method(exe_path.as_deref(), env_override.as_deref())
}

/// Builds a human-friendly upgrade instruction.
pub fn upgrade_hint(release_url: Option<&str>) -> String {
    let safe_url = release_url.and_then(sanitize_release_url);
    let url = safe_url.as_deref().unwrap_or(DEFAULT_GITHUB_RELEASES_PAGE);
    format!("Download the latest release from {url}")
}

fn sanitize_release_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    parsed.host()?;
    Some(parsed.into())
}

/// Returns `true` when `TOKSHIFT_NO_UPDATE_CHECK` requests disabling update hints.
pub fn is_update_check_disabled(env_value: Option<&str>) -> bool {
    env_value.is_some_and(|raw| matches!(raw.trim().to_ascii_lowercase().as_str(), "1" | "true"))
}

/// Checks GitHub Releases for a newer version.
pub async fn check_for_update(
    http: &HttpClient,
    endpoints: &UpdateEndpoints,
    current_version: &str,
    install_method: InstallMethod,
    now: DateTime<Utc>,
) -> Result<UpdateCheckResult, AppError> {
    let current = SemVer::from_str(current_version)?;

    let (latest, release_url) = fetch_github_latest(http, &endpoints.github_latest_url).await?;
    let update_available = latest > current;
    let hint = upgrade_hint(release_url.as_deref());

    Ok(UpdateCheckResult {
        current_version: current.to_string(),
        latest_version: latest.to_string(),
        update_available,
        source: UpdateSource::Github,
        release_url,
        install_method,
        upgrade_hint: hint,
        checked_at: now,
    })
}

async fn fetch_github_latest(
    http: &HttpClient,
    url: &str,
) -> Result<(SemVer, Option<String>), AppError> {
    let validated = validate_https_or_loopback_url(url)?;
    let resp = http.get(validated.as_str()).await?;
    if resp.status == 404 {
        return Err(AppError::NotFound(format!(
            "no public release on GitHub (the project may be private); check {DEFAULT_GITHUB_RELEASES_PAGE} while signed in"
        )));
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_endpoints_validates_overrides_strictly() {
        let ok = UpdateEndpoints::try_from_overrides(Some("http://127.0.0.1:9999/releases/latest"))
            .expect("valid overrides");
        assert_eq!(
            ok.github_latest_url,
            "http://127.0.0.1:9999/releases/latest"
        );

        for bad in [
            "http://evil.example.com/latest",
            "https://user:pass@registry.example.com/latest",
            "javascript:alert(1)",
            "https://registry.example.com/bad path",
        ] {
            assert!(
                UpdateEndpoints::try_from_overrides(Some(bad)).is_err(),
                "expected error for github override {bad:?}"
            );
            let fallback = UpdateEndpoints::from_overrides(Some(bad));
            assert_eq!(fallback, UpdateEndpoints::default());
        }
    }
}
