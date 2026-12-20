//! Encrypted multi-provider Vault v3 storage, backup recovery, and legacy migration.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{AccountId, AppError, CredentialEnvelope, ProviderKind};
use crate::infra::crypto::{self, DetectedVaultFormat, KeyProvider, VAULT_FORMAT_VERSION};
use crate::infra::fs as infra_fs;

/// Origin of an account stored in the vault.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountSource {
    Cli,
    Ide,
    Oauth,
    Manual,
}

impl AccountSource {
    fn from_legacy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ide" => Self::Ide,
            "oauth" => Self::Oauth,
            "manual" => Self::Manual,
            _ => Self::Cli,
        }
    }
}

/// Single persisted account record within a provider namespace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    pub id: AccountId,
    pub provider: ProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub source: AccountSource,
    pub envelope: CredentialEnvelope,
    pub last_updated: DateTime<Utc>,
}

/// Decrypted logical vault structure supporting multi-provider namespaces.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultData {
    pub version: u32,
    #[serde(default)]
    pub providers: BTreeMap<ProviderKind, Vec<AccountRecord>>,
}

impl Default for VaultData {
    fn default() -> Self {
        Self {
            version: VAULT_FORMAT_VERSION,
            providers: BTreeMap::new(),
        }
    }
}

impl VaultData {
    /// Inserts or replaces an account record inside its provider namespace.
    pub fn upsert(&mut self, record: AccountRecord) {
        let entries = self.providers.entry(record.provider).or_default();
        if let Some(existing) = entries.iter_mut().find(|r| r.id == record.id) {
            *existing = record;
        } else {
            entries.push(record);
        }
    }

    /// Finds an account by provider and account ID.
    pub fn find(&self, provider: ProviderKind, id: &AccountId) -> Option<&AccountRecord> {
        self.providers
            .get(&provider)
            .and_then(|entries| entries.iter().find(|r| r.id == *id))
    }

    /// Finds a mutable account record by provider and account ID.
    pub fn find_mut(
        &mut self,
        provider: ProviderKind,
        id: &AccountId,
    ) -> Option<&mut AccountRecord> {
        self.providers
            .get_mut(&provider)
            .and_then(|entries| entries.iter_mut().find(|r| r.id == *id))
    }

    /// Finds the first account matching `id` across all provider namespaces.
    pub fn find_by_id(&self, id: &AccountId) -> Option<&AccountRecord> {
        self.providers
            .values()
            .flat_map(|entries| entries.iter())
            .find(|r| r.id == *id)
    }

    /// Removes an account from its provider namespace, returning it if found.
    pub fn remove(&mut self, provider: ProviderKind, id: &AccountId) -> Option<AccountRecord> {
        let entries = self.providers.get_mut(&provider)?;
        let pos = entries.iter().position(|r| r.id == *id)?;
        Some(entries.remove(pos))
    }

    /// Lists all accounts belonging to a provider namespace.
    pub fn list(&self, provider: ProviderKind) -> &[AccountRecord] {
        self.providers.get(&provider).map_or(&[], Vec::as_slice)
    }
}

/// Result of inspecting the on-disk vault and backup health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultIntegrity {
    NotInitialized,
    Healthy {
        account_count: usize,
    },
    RecoveredFromBackup {
        account_count: usize,
        reason: String,
    },
    Corrupt {
        reason: String,
    },
}

/// Cross-platform encrypted vault store backed by [`KeyProvider`] and atomic file I/O.
#[derive(Debug)]
pub struct VaultStore<K: KeyProvider> {
    path: PathBuf,
    key_provider: K,
}

impl<K: KeyProvider> VaultStore<K> {
    pub fn new(path: PathBuf, key_provider: K) -> Self {
        Self { path, key_provider }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn backup_path(&self) -> PathBuf {
        append_suffix(&self.path, ".bak")
    }

    pub fn legacy_backup_path(&self) -> PathBuf {
        append_suffix(&self.path, ".v2.bak")
    }

    pub fn lock_path(&self) -> PathBuf {
        infra_fs::sidecar_lock_path(&self.path)
    }

    /// Loads the vault from disk.
    ///
    /// - Missing primary file (`NotFound`) yields an empty [`VaultData`].
    /// - Legacy v1 plaintext or v2 DPAPI vaults are backed up to `<vault>.v2.bak`
    ///   and migrated one-way to Vault v3.
    /// - A corrupt primary file falls back to `<vault>.bak` only if `.bak` is valid;
    ///   otherwise returns `Err` (never an empty vault).
    pub fn load(&self) -> Result<VaultData, AppError> {
        let _lock = infra_fs::FileLock::acquire(&self.lock_path())?;
        self.load_unlocked()
    }

    /// Encrypts and writes `data` atomically under the sidecar file lock.
    ///
    /// If the existing primary file is a valid v3 vault, its raw bytes are copied
    /// atomically to `<vault>.bak` before overwriting. Corrupt primaries are never
    /// copied over a backup.
    pub fn save(&self, data: &VaultData) -> Result<(), AppError> {
        let _lock = infra_fs::FileLock::acquire(&self.lock_path())?;
        self.save_unlocked(data)
    }

    /// Atomically reads, mutates, and persists the vault under a single exclusive lock.
    pub fn mutate<F, R>(&self, f: F) -> Result<R, AppError>
    where
        F: FnOnce(&mut VaultData) -> Result<R, AppError>,
    {
        let _lock = infra_fs::FileLock::acquire(&self.lock_path())?;
        let mut data = self.load_unlocked()?;
        let outcome = f(&mut data)?;
        self.save_unlocked(&data)?;
        Ok(outcome)
    }

    /// Inserts or updates an account record atomically.
    pub fn upsert(&self, record: AccountRecord) -> Result<(), AppError> {
        self.mutate(|data| {
            data.upsert(record);
            Ok(())
        })
    }

    /// Finds an account by provider and account ID.
    pub fn find(
        &self,
        provider: ProviderKind,
        id: &AccountId,
    ) -> Result<Option<AccountRecord>, AppError> {
        Ok(self.load()?.find(provider, id).cloned())
    }

    /// Finds an account by ID across all provider namespaces.
    pub fn find_by_id(&self, id: &AccountId) -> Result<Option<AccountRecord>, AppError> {
        Ok(self.load()?.find_by_id(id).cloned())
    }

    /// Removes an account from its provider namespace atomically.
    pub fn remove(
        &self,
        provider: ProviderKind,
        id: &AccountId,
    ) -> Result<Option<AccountRecord>, AppError> {
        self.mutate(|data| Ok(data.remove(provider, id)))
    }

    /// Lists all accounts stored under `provider`.
    pub fn list(&self, provider: ProviderKind) -> Result<Vec<AccountRecord>, AppError> {
        Ok(self.load()?.list(provider).to_vec())
    }

    /// Checks integrity of the primary vault file and its `.bak` fallback.
    pub fn check_integrity(&self) -> VaultIntegrity {
        let raw = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return VaultIntegrity::NotInitialized;
            }
            Err(err) => {
                return VaultIntegrity::Corrupt {
                    reason: format!("failed to read primary vault: {err}"),
                };
            }
        };

        match self.decode_v3_bytes(&raw) {
            Ok(data) => VaultIntegrity::Healthy {
                account_count: count_accounts(&data),
            },
            Err(primary_err) => match self.load_backup_v3() {
                Ok(data) => VaultIntegrity::RecoveredFromBackup {
                    account_count: count_accounts(&data),
                    reason: primary_err.to_string(),
                },
                Err(backup_err) => VaultIntegrity::Corrupt {
                    reason: format!("primary: {primary_err}; backup: {backup_err}"),
                },
            },
        }
    }

    fn load_unlocked(&self) -> Result<VaultData, AppError> {
        let raw = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(VaultData::default());
            }
            Err(source) => {
                return Err(AppError::ReadFile {
                    path: self.path.clone(),
                    source,
                });
            }
        };

        match self.parse_and_migrate_unlocked(&raw) {
            Ok(data) => Ok(data),
            Err(primary_err) => {
                tracing::warn!(
                    path = %self.path.display(),
                    error = ?primary_err,
                    "primary vault is corrupt or unreadable; attempting recovery from backup"
                );
                match self.load_backup_v3() {
                    Ok(backup_data) => {
                        tracing::warn!(
                            backup = %self.backup_path().display(),
                            "recovered vault from valid backup file"
                        );
                        Ok(backup_data)
                    }
                    Err(backup_err) => Err(AppError::VaultCorrupt(format!(
                        "primary vault failed ({primary_err}) and backup recovery failed ({backup_err})"
                    ))),
                }
            }
        }
    }

    fn parse_and_migrate_unlocked(&self, raw: &[u8]) -> Result<VaultData, AppError> {
        match crypto::detect_vault_format(raw)? {
            DetectedVaultFormat::V3(envelope) => {
                let key = self.key_provider.load_key()?.ok_or_else(|| {
                    AppError::Keyring(
                        "vault v3 exists on disk but master key is missing from keyring".to_owned(),
                    )
                })?;
                let plaintext = crypto::decrypt(&key, &envelope)?;
                let data: VaultData = serde_json::from_slice(&plaintext)
                    .map_err(|err| AppError::VaultCorrupt(format!("invalid v3 payload: {err}")))?;
                Ok(data)
            }
            DetectedVaultFormat::V1Plaintext(value) => {
                infra_fs::write_atomic(&self.legacy_backup_path(), raw)?;
                let migrated = migrate_legacy_v1_json(&value)?;
                self.save_v3_raw(&migrated)?;
                tracing::info!(
                    legacy_backup = %self.legacy_backup_path().display(),
                    "migrated legacy v1 plaintext vault to encrypted v3"
                );
                Ok(migrated)
            }
            DetectedVaultFormat::V2Dpapi { protected } => {
                infra_fs::write_atomic(&self.legacy_backup_path(), raw)?;
                let plaintext = crypto::decrypt_legacy_dpapi(&protected)?;
                let value: Value = serde_json::from_slice(&plaintext).map_err(|err| {
                    AppError::VaultCorrupt(format!("invalid decrypted v2 payload: {err}"))
                })?;
                let migrated = migrate_legacy_v1_json(&value)?;
                self.save_v3_raw(&migrated)?;
                tracing::info!(
                    legacy_backup = %self.legacy_backup_path().display(),
                    "migrated legacy v2 DPAPI vault to encrypted v3"
                );
                Ok(migrated)
            }
        }
    }

    fn save_unlocked(&self, data: &VaultData) -> Result<(), AppError> {
        // Only back up an existing primary file if it is a valid v3 vault.
        if let Ok(existing_raw) = fs::read(&self.path) {
            if self.decode_v3_bytes(&existing_raw).is_ok() {
                infra_fs::write_atomic(&self.backup_path(), &existing_raw)?;
            } else {
                tracing::warn!(
                    path = %self.path.display(),
                    "skipping .bak update because existing primary vault is invalid"
                );
            }
        }
        self.save_v3_raw(data)
    }

    fn save_v3_raw(&self, data: &VaultData) -> Result<(), AppError> {
        let key = self.key_provider.get_or_create_key()?;
        let plaintext = serde_json::to_vec(data)?;
        let envelope = crypto::encrypt(&key, &plaintext)?;
        let encoded = serde_json::to_vec_pretty(&envelope)?;
        infra_fs::write_atomic(&self.path, &encoded)
    }

    fn decode_v3_bytes(&self, raw: &[u8]) -> Result<VaultData, AppError> {
        let DetectedVaultFormat::V3(envelope) = crypto::detect_vault_format(raw)? else {
            return Err(AppError::VaultCorrupt("vault is not v3 format".to_owned()));
        };
        let key = self
            .key_provider
            .load_key()?
            .ok_or_else(|| AppError::Keyring("master key missing from keyring".to_owned()))?;
        let plaintext = crypto::decrypt(&key, &envelope)?;
        serde_json::from_slice(&plaintext)
            .map_err(|err| AppError::VaultCorrupt(format!("invalid v3 payload: {err}")))
    }

    fn load_backup_v3(&self) -> Result<VaultData, AppError> {
        let backup = self.backup_path();
        let raw = fs::read(&backup).map_err(|source| AppError::ReadFile {
            path: backup,
            source,
        })?;
        self.decode_v3_bytes(&raw)
    }
}

#[derive(Debug, Deserialize)]
struct LegacyVault {
    #[serde(default)]
    accounts: Vec<LegacyAccount>,
}

#[derive(Debug, Deserialize)]
struct LegacyAccount {
    email: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    expiry: Option<DateTime<Utc>>,
    #[serde(default)]
    source: String,
    #[serde(default)]
    last_updated: Option<DateTime<Utc>>,
}

fn migrate_legacy_v1_json(value: &Value) -> Result<VaultData, AppError> {
    let legacy: LegacyVault = serde_json::from_value(value.clone())
        .map_err(|err| AppError::VaultCorrupt(format!("invalid legacy vault json: {err}")))?;

    let mut data = VaultData::default();
    let now = Utc::now();

    for acc in legacy.accounts {
        let id = AccountId::parse(&acc.email)?;
        let envelope = CredentialEnvelope {
            access_token: non_empty_secret(acc.access_token),
            refresh_token: non_empty_secret(acc.refresh_token),
            id_token: non_empty_secret(acc.id_token),
            expiry: acc.expiry,
            extra: serde_json::Map::new(),
        };
        data.upsert(AccountRecord {
            id,
            provider: ProviderKind::Agy,
            display_name: acc.name.filter(|n| !n.trim().is_empty()),
            source: AccountSource::from_legacy(&acc.source),
            envelope,
            last_updated: acc.last_updated.unwrap_or(now),
        });
    }

    Ok(data)
}

fn non_empty_secret(value: Option<String>) -> Option<SecretString> {
    value.filter(|s| !s.is_empty()).map(SecretString::from)
}

fn count_accounts(data: &VaultData) -> usize {
    data.providers.values().map(Vec::len).sum()
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}
