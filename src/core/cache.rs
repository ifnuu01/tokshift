//! Atomic TTL quota cache with stale-while-revalidate support (`quota_cache.json`).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{AccountId, AppError, ProviderKind, QuotaReport};
use crate::infra::fs as infra_fs;

const CACHE_VERSION: u32 = 1;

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

/// On-disk TTL cache supporting instant stale reads and atomic writes.
#[derive(Debug, Clone)]
pub struct QuotaCache {
    path: PathBuf,
    ttl: Duration,
}

impl QuotaCache {
    /// Creates a cache stored at `path` with entry lifetime `ttl`.
    pub fn new(path: PathBuf, ttl: Duration) -> Self {
        Self { path, ttl }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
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
        let age = now.signed_duration_since(entry.cached_at);
        let Ok(age_std) = age.to_std() else {
            // Clock skew (cached_at in the future) is treated as stale to force refresh.
            return false;
        };
        age_std <= self.ttl
    }

    fn read_file(&self) -> CacheFile {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return CacheFile::default(),
            Err(err) => {
                tracing::warn!(
                    path = %self.path.display(),
                    error = %err,
                    "failed to read quota cache; falling back to empty cache"
                );
                return CacheFile::default();
            }
        };

        match serde_json::from_slice::<CacheFile>(&bytes) {
            Ok(file) if file.version == CACHE_VERSION => file,
            Ok(file) => {
                tracing::warn!(
                    path = %self.path.display(),
                    found_version = file.version,
                    expected_version = CACHE_VERSION,
                    "unsupported quota cache version; falling back to empty cache"
                );
                CacheFile::default()
            }
            Err(err) => {
                tracing::warn!(
                    path = %self.path.display(),
                    error = %err,
                    "corrupt quota cache file; falling back to empty cache"
                );
                CacheFile::default()
            }
        }
    }

    fn write_file(&self, data: &CacheFile) -> Result<(), AppError> {
        let encoded = serde_json::to_vec_pretty(data)?;
        infra_fs::write_atomic(&self.path, &encoded)
    }
}
