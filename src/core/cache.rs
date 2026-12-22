//! Atomic TTL quota cache with stale-while-revalidate support (`quota_cache.json`).

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::quota::window_from_raw;
use super::{AccountId, AppError, ProviderKind, QuotaBucket, QuotaGroup, QuotaReport};
use crate::infra::fs as infra_fs;

const CACHE_VERSION: u32 = 1;
const MAX_CACHE_BYTES: u64 = 16 * 1024 * 1024;

/// Returns the provider-namespaced cache key (`"<provider>:<account_id>"`).
pub fn cache_key(provider: ProviderKind, account_id: &AccountId) -> String {
    format!("{}:{}", provider.as_str(), account_id.as_str())
}

/// Single cached quota snapshot with write timestamp.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheEntry {
    pub cached_at: DateTime<Utc>,
    pub report: QuotaReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheFile {
    version: u32,
    #[serde(default)]
    entries: BTreeMap<String, CacheEntry>,
}

impl Default for CacheFile {
    fn default() -> Self {
        Self {
            version: CACHE_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

/// Point-in-time snapshot of the quota cache loaded from a single disk read.
#[derive(Debug, Clone)]
pub struct QuotaCacheSnapshot {
    entries: BTreeMap<String, CacheEntry>,
    ttl: Duration,
}

impl QuotaCacheSnapshot {
    /// Returns the cached report only if present and not older than `ttl` relative to `now`.
    pub fn get_fresh(
        &self,
        provider: ProviderKind,
        account_id: &AccountId,
        now: DateTime<Utc>,
    ) -> Option<QuotaReport> {
        let entry = self.get_entry(provider, account_id)?;
        is_entry_fresh(entry, self.ttl, now).then(|| entry.report.clone())
    }

    /// Returns the cached report regardless of age (stale-while-revalidate).
    pub fn get_stale(&self, provider: ProviderKind, account_id: &AccountId) -> Option<QuotaReport> {
        self.get_entry(provider, account_id)
            .map(|entry| entry.report.clone())
    }

    /// Returns the full cache entry including `cached_at`, if present.
    pub fn get_entry(&self, provider: ProviderKind, account_id: &AccountId) -> Option<&CacheEntry> {
        let key = cache_key(provider, account_id);
        if let Some(entry) = self.entries.get(&key) {
            return Some(entry);
        }
        if provider == ProviderKind::Agy
            && let Some(legacy) = self.entries.get(account_id.as_str())
            && legacy.report.provider == ProviderKind::Agy
        {
            return Some(legacy);
        }
        None
    }
}

/// On-disk TTL cache supporting instant stale reads and atomic writes.
#[derive(Debug, Clone)]
pub struct QuotaCache {
    path: PathBuf,
    legacy_fallbacks: Vec<PathBuf>,
    ttl: Duration,
}

impl QuotaCache {
    /// Creates a cache stored at `path` with entry lifetime `ttl`.
    pub fn new(path: PathBuf, ttl: Duration) -> Self {
        Self {
            path,
            legacy_fallbacks: Vec::new(),
            ttl,
        }
    }

    /// Configures a read-only fallback path checked when `self.path` does not exist yet.
    ///
    /// All future writes continue to target `self.path`.
    #[must_use]
    pub fn with_legacy_fallback(mut self, legacy_path: PathBuf) -> Self {
        self.legacy_fallbacks.push(legacy_path);
        self
    }

    /// Configures ordered read-only fallback paths checked when `self.path` does not exist yet.
    ///
    /// All future writes continue to target `self.path`.
    #[must_use]
    pub fn with_legacy_fallbacks(mut self, legacy_paths: Vec<PathBuf>) -> Self {
        self.legacy_fallbacks = legacy_paths;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Loads the entire cache from disk once for efficient batch lookups.
    pub fn snapshot(&self) -> QuotaCacheSnapshot {
        QuotaCacheSnapshot {
            entries: self.read_file().entries,
            ttl: self.ttl,
        }
    }

    /// Returns the cached report only if present and not older than `ttl` relative to `now`.
    pub fn get_fresh(
        &self,
        provider: ProviderKind,
        account_id: &AccountId,
        now: DateTime<Utc>,
    ) -> Option<QuotaReport> {
        let entry = self.get_entry(provider, account_id)?;
        self.is_fresh(&entry, now).then_some(entry.report)
    }

    /// Returns the cached report regardless of age (stale-while-revalidate).
    pub fn get_stale(&self, provider: ProviderKind, account_id: &AccountId) -> Option<QuotaReport> {
        self.get_entry(provider, account_id)
            .map(|entry| entry.report)
    }

    /// Returns the full cache entry including `cached_at`, if present.
    ///
    /// Falls back to legacy unprefixed keys strictly when reading `ProviderKind::Agy`
    /// and the stored report belongs to `ProviderKind::Agy`.
    pub fn get_entry(&self, provider: ProviderKind, account_id: &AccountId) -> Option<CacheEntry> {
        let mut data = self.read_file();
        let key = cache_key(provider, account_id);
        if let Some(entry) = data.entries.remove(&key) {
            return Some(entry);
        }
        if provider == ProviderKind::Agy
            && let Some(legacy) = data.entries.remove(account_id.as_str())
            && legacy.report.provider == ProviderKind::Agy
        {
            return Some(legacy);
        }
        None
    }

    /// Inserts or replaces an account's cached quota report atomically under
    /// `<provider>:<account_id>`.
    pub fn insert(&self, report: QuotaReport, now: DateTime<Utc>) -> Result<(), AppError> {
        let lock_path = infra_fs::sidecar_lock_path(&self.path);
        let _lock = infra_fs::FileLock::acquire(&lock_path)?;

        let mut data = self.read_file();
        let key = cache_key(report.provider, &report.account_id);
        if report.provider == ProviderKind::Agy {
            data.entries.remove(report.account_id.as_str());
        }
        data.entries.insert(
            key,
            CacheEntry {
                cached_at: now,
                report,
            },
        );
        self.write_file(&data)
    }

    /// Removes an account entry from the cache atomically.
    pub fn remove(&self, provider: ProviderKind, account_id: &AccountId) -> Result<(), AppError> {
        let lock_path = infra_fs::sidecar_lock_path(&self.path);
        let _lock = infra_fs::FileLock::acquire(&lock_path)?;

        let mut data = self.read_file();
        let key = cache_key(provider, account_id);
        let mut changed = data.entries.remove(&key).is_some();
        if provider == ProviderKind::Agy {
            changed |= data.entries.remove(account_id.as_str()).is_some();
        }
        if changed {
            self.write_file(&data)?;
        }
        Ok(())
    }

    /// Returns `true` if `entry` is within `self.ttl` relative to `now`.
    pub fn is_fresh(&self, entry: &CacheEntry, now: DateTime<Utc>) -> bool {
        is_entry_fresh(entry, self.ttl, now)
    }

    fn read_file(&self) -> CacheFile {
        self.read_file_with_limit(MAX_CACHE_BYTES)
    }

    fn read_file_with_limit(&self, max_bytes: u64) -> CacheFile {
        let (active_path, bytes) = match infra_fs::read_bounded(&self.path, max_bytes) {
            Ok(bytes) => (self.path.as_path(), bytes),
            Err(AppError::ReadFile { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                let mut found = None;
                for legacy_path in &self.legacy_fallbacks {
                    match infra_fs::read_bounded(legacy_path, max_bytes) {
                        Ok(bytes) => {
                            found = Some((legacy_path.as_path(), bytes));
                            break;
                        }
                        Err(AppError::ReadFile { source, .. })
                            if source.kind() == io::ErrorKind::NotFound => {}
                        Err(legacy_err) => {
                            tracing::warn!(
                                path = %legacy_path.display(),
                                error = %legacy_err,
                                "failed to read legacy quota cache; continuing to next fallback"
                            );
                        }
                    }
                }
                match found {
                    Some(pair) => pair,
                    None => return CacheFile::default(),
                }
            }
            Err(err) => {
                tracing::warn!(
                    path = %self.path.display(),
                    error = %err,
                    "failed to read quota cache; falling back to empty cache"
                );
                return CacheFile::default();
            }
        };

        parse_cache_bytes(&bytes, active_path)
    }

    fn write_file(&self, data: &CacheFile) -> Result<(), AppError> {
        let encoded = serde_json::to_vec_pretty(data)?;
        infra_fs::write_atomic(&self.path, &encoded)
    }
}

fn is_entry_fresh(entry: &CacheEntry, ttl: Duration, now: DateTime<Utc>) -> bool {
    let age = now.signed_duration_since(entry.cached_at);
    let Ok(age_std) = age.to_std() else {
        // Clock skew (cached_at in the future) is treated as stale to force refresh.
        return false;
    };
    age_std <= ttl
}

#[derive(Debug, Deserialize)]
struct LegacyCacheEntry {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    groups: Vec<LegacyCacheGroup>,
    #[serde(default)]
    last_checked: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LegacyCacheGroup {
    #[serde(default)]
    id: String,
    #[serde(default, alias = "displayName", alias = "display_name")]
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    buckets: Vec<LegacyCacheBucket>,
}

#[derive(Debug, Deserialize)]
struct LegacyCacheBucket {
    #[serde(default)]
    id: String,
    #[serde(
        default,
        alias = "displayName",
        alias = "display_name",
        alias = "label"
    )]
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    window: String,
    #[serde(default, alias = "remainingFraction")]
    remaining_fraction: Option<f64>,
    #[serde(default, alias = "remainingPercentage", alias = "percentage")]
    remaining_pct: Option<f64>,
    #[serde(default, alias = "resetTime", alias = "reset_at", alias = "resetAt")]
    reset_time: Option<String>,
}

fn parse_cache_bytes(bytes: &[u8], path: &Path) -> CacheFile {
    let value: Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "corrupt quota cache file; falling back to empty cache"
            );
            return CacheFile::default();
        }
    };

    let Some(obj) = value.as_object() else {
        tracing::warn!(
            path = %path.display(),
            "corrupt quota cache file (root is not an object); falling back to empty cache"
        );
        return CacheFile::default();
    };

    // 1. v3 format: { "version": 1, "entries": { ... } }
    if let Some(version_val) = obj.get("version") {
        let Some(version) = version_val.as_u64() else {
            tracing::warn!(
                path = %path.display(),
                "corrupt quota cache version; falling back to empty cache"
            );
            return CacheFile::default();
        };
        if version != u64::from(CACHE_VERSION) {
            tracing::warn!(
                path = %path.display(),
                found_version = version,
                expected_version = CACHE_VERSION,
                "unsupported quota cache version; falling back to empty cache"
            );
            return CacheFile::default();
        }
        let mut cache = match serde_json::from_value::<CacheFile>(value) {
            Ok(cache) => cache,
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "corrupt quota cache file; falling back to empty cache"
                );
                return CacheFile::default();
            }
        };
        sanitize_cache_file(&mut cache);
        return cache;
    }

    // 2. Legacy wrapper: { "entries": { "<email>": ... } } without version
    if let Some(entries_val) = obj.get("entries")
        && let Some(entries_map) = entries_val.as_object()
    {
        return parse_entries_map(entries_map, path);
    }

    // 3. Legacy v2.1 flat map: { "<email>": { "email", "groups": [...], "last_checked": "..." } }
    parse_entries_map(obj, path)
}

fn parse_entries_map(map: &serde_json::Map<String, Value>, path: &Path) -> CacheFile {
    let mut entries = BTreeMap::new();
    let mut saw_invalid = false;

    for (raw_key, raw_entry) in map {
        if let Ok(entry) = serde_json::from_value::<CacheEntry>(raw_entry.clone()) {
            entries.insert(raw_key.clone(), entry);
            continue;
        }
        if let Some((key, entry)) = convert_legacy_entry(raw_key, raw_entry) {
            entries.insert(key, entry);
            continue;
        }
        saw_invalid = true;
    }

    if entries.is_empty() && !map.is_empty() && saw_invalid {
        tracing::warn!(
            path = %path.display(),
            "corrupt quota cache file; falling back to empty cache"
        );
    }

    let mut cache = CacheFile {
        version: CACHE_VERSION,
        entries,
    };
    sanitize_cache_file(&mut cache);
    cache
}

fn sanitize_cache_file(cache: &mut CacheFile) {
    for entry in cache.entries.values_mut() {
        for group in &mut entry.report.groups {
            for bucket in &mut group.buckets {
                if bucket.reset_at.is_some_and(|dt| dt.timestamp() <= 0) {
                    bucket.reset_at = None;
                }
            }
        }
    }
}

fn convert_legacy_entry(raw_key: &str, raw_entry: &Value) -> Option<(String, CacheEntry)> {
    let legacy: LegacyCacheEntry = serde_json::from_value(raw_entry.clone()).ok()?;
    let email = legacy
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(raw_key);
    let account_id = AccountId::parse(email).ok()?;
    let fetched_at = legacy
        .last_checked
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
        .map_or(DateTime::<Utc>::UNIX_EPOCH, |dt| dt.with_timezone(&Utc));

    let groups = legacy
        .groups
        .into_iter()
        .map(|g| QuotaGroup {
            id: g.id,
            name: g.name,
            description: g
                .description
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            buckets: g
                .buckets
                .into_iter()
                .map(|b| {
                    let window = window_from_raw(&b.window, &b.id, &b.name);
                    let label = if !b.name.trim().is_empty() {
                        b.name.trim().to_owned()
                    } else if !b.id.trim().is_empty() {
                        b.id.trim().to_owned()
                    } else {
                        window.as_str().to_owned()
                    };
                    let remaining_fraction = b
                        .remaining_fraction
                        .or_else(|| b.remaining_pct.map(|pct| pct / 100.0))
                        .unwrap_or(0.0);
                    let reset_at = b.reset_time.as_deref().and_then(|raw| {
                        let trimmed = raw.trim();
                        if trimmed.is_empty() || trimmed == "0001-01-01T00:00:00Z" {
                            return None;
                        }
                        let dt = DateTime::parse_from_rfc3339(trimmed)
                            .ok()?
                            .with_timezone(&Utc);
                        (dt.timestamp() > 0).then_some(dt)
                    });
                    QuotaBucket::new(
                        b.id,
                        label,
                        window,
                        remaining_fraction,
                        reset_at,
                        b.description
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty()),
                    )
                })
                .collect(),
        })
        .collect();

    let key = cache_key(ProviderKind::Agy, &account_id);
    let report = QuotaReport {
        provider: ProviderKind::Agy,
        account_id,
        groups,
        fetched_at,
    };
    Some((
        key,
        CacheEntry {
            cached_at: fetched_at,
            report,
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;
    use crate::core::QuotaWindow;

    #[test]
    fn read_file_continues_past_unreadable_legacy_fallback() {
        let dir = TempDir::new().expect("tempdir");
        let active_path = dir.path().join("quota_cache.json");
        let bad_fallback = dir.path().join("unreadable_dir");
        fs::create_dir(&bad_fallback).expect("create dir as unreadable fallback");
        let good_fallback = dir.path().join("good_legacy_cache.json");

        let account_id = AccountId::parse("fallback@example.com").expect("valid account id");
        let now = Utc::now();
        let good_cache = CacheFile {
            version: CACHE_VERSION,
            entries: BTreeMap::from([(
                cache_key(ProviderKind::Agy, &account_id),
                CacheEntry {
                    cached_at: now,
                    report: QuotaReport {
                        provider: ProviderKind::Agy,
                        account_id: account_id.clone(),
                        groups: vec![QuotaGroup {
                            id: "g1".to_owned(),
                            name: "Group 1".to_owned(),
                            description: None,
                            buckets: vec![QuotaBucket::new(
                                "b1".to_owned(),
                                "5h".to_owned(),
                                QuotaWindow::FiveHour,
                                0.75,
                                None,
                                None,
                            )],
                        }],
                        fetched_at: now,
                    },
                },
            )]),
        };
        fs::write(
            &good_fallback,
            serde_json::to_vec(&good_cache).expect("serialize good cache"),
        )
        .expect("write good fallback");

        let cache = QuotaCache::new(active_path, Duration::from_secs(300))
            .with_legacy_fallbacks(vec![bad_fallback, good_fallback]);
        let entry = cache
            .get_entry(ProviderKind::Agy, &account_id)
            .expect("should fall through to second valid fallback");
        assert_eq!(entry.report.account_id, account_id);
        assert_eq!(entry.report.groups[0].buckets[0].remaining_fraction, 0.75);
    }

    #[test]
    fn parse_cache_bytes_sanitizes_zero_time_reset_at_in_v3_cache() {
        let raw = serde_json::json!({
            "version": 1,
            "entries": {
                "agy:user@example.com": {
                    "cached_at": "2026-01-01T00:00:00Z",
                    "report": {
                        "provider": "agy",
                        "account_id": "user@example.com",
                        "fetched_at": "2026-01-01T00:00:00Z",
                        "groups": [
                            {
                                "id": "default",
                                "name": "Default",
                                "buckets": [
                                    {
                                        "id": "zero",
                                        "label": "Zero",
                                        "window": "five_hour",
                                        "remaining_fraction": 1.0,
                                        "remaining_pct": 100.0,
                                        "reset_at": "0001-01-01T00:00:00Z"
                                    },
                                    {
                                        "id": "epoch",
                                        "label": "Epoch",
                                        "window": "weekly",
                                        "remaining_fraction": 0.5,
                                        "remaining_pct": 50.0,
                                        "reset_at": "1970-01-01T00:00:00Z"
                                    },
                                    {
                                        "id": "valid",
                                        "label": "Valid",
                                        "window": "five_hour",
                                        "remaining_fraction": 0.8,
                                        "remaining_pct": 80.0,
                                        "reset_at": "2026-01-02T00:00:00Z"
                                    }
                                ]
                            }
                        ]
                    }
                }
            }
        });
        let bytes = serde_json::to_vec(&raw).expect("serialize");
        let parsed = parse_cache_bytes(&bytes, Path::new("quota_cache.json"));
        let entry = parsed
            .entries
            .get("agy:user@example.com")
            .expect("entry present");
        let buckets = &entry.report.groups[0].buckets;
        assert_eq!(buckets[0].reset_at, None);
        assert_eq!(buckets[1].reset_at, None);
        assert!(buckets[2].reset_at.is_some());
    }

    #[test]
    fn convert_legacy_entry_defaults_missing_or_invalid_last_checked_to_unix_epoch() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("legacy_cache.json");
        let raw = serde_json::json!({
            "missing@example.com": {
                "email": "missing@example.com",
                "groups": []
            },
            "invalid@example.com": {
                "email": "invalid@example.com",
                "last_checked": "not-a-timestamp",
                "groups": []
            }
        });
        fs::write(&path, serde_json::to_vec(&raw).expect("serialize")).expect("write");

        let cache = QuotaCache::new(path, Duration::from_secs(300));
        let now = Utc::now();
        for email in ["missing@example.com", "invalid@example.com"] {
            let id = AccountId::parse(email).expect("valid id");
            let entry = cache
                .get_entry(ProviderKind::Agy, &id)
                .expect("stale entry present");
            assert_eq!(entry.cached_at, DateTime::<Utc>::UNIX_EPOCH);
            assert_eq!(entry.report.fetched_at, DateTime::<Utc>::UNIX_EPOCH);
            assert!(cache.get_fresh(ProviderKind::Agy, &id, now).is_none());
            assert!(cache.get_stale(ProviderKind::Agy, &id).is_some());
        }
    }

    #[test]
    fn read_file_with_limit_rejects_oversized_cache_file() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("quota_cache.json");
        let oversized = serde_json::json!({
            "version": 1,
            "entries": {
                "agy:big@example.com": {
                    "cached_at": "2026-01-01T00:00:00Z",
                    "report": {
                        "provider": "agy",
                        "account_id": "big@example.com",
                        "fetched_at": "2026-01-01T00:00:00Z",
                        "groups": []
                    }
                }
            }
        });
        let encoded = serde_json::to_vec(&oversized).expect("serialize");
        assert!(encoded.len() > 32);
        fs::write(&path, &encoded).expect("write");

        let cache = QuotaCache::new(path, Duration::from_secs(300));
        let loaded = cache.read_file_with_limit(32);
        assert!(loaded.entries.is_empty());
    }
}
