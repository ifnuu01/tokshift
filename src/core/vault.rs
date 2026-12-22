//! Encrypted multi-provider Vault v3 storage, backup recovery, and legacy migration.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use super::{AccountId, AppError, CredentialEnvelope, ProviderKind};
use crate::infra::crypto::{self, DetectedVaultFormat, KeyProvider, VAULT_FORMAT_VERSION};
use crate::infra::fs as infra_fs;

const MAX_VAULT_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB safety cap
const GO_ZERO_TIME_EPOCH_SECS: i64 = -62_135_596_800; // 0001-01-01T00:00:00Z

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

    pub fn encrypted_legacy_backup_path(&self) -> PathBuf {
        append_suffix(&self.path, ".v1-backup.enc")
    }

    pub fn lock_path(&self) -> PathBuf {
        infra_fs::sidecar_lock_path(&self.path)
    }

    /// Loads the vault from disk.
    ///
    /// - Missing primary file (`NotFound`) yields an empty [`VaultData`].
    /// - Legacy v1 plaintext vaults are backed up encrypted to `<vault>.v1-backup.enc`
    ///   and migrated one-way to Vault v3.
    /// - Legacy v2 DPAPI vaults are backed up to `<vault>.v2.bak` (still DPAPI-encrypted)
    ///   and migrated one-way to Vault v3.
    /// - A corrupt primary file falls back to `<vault>.bak` only if `.bak` is valid;
    ///   otherwise returns `Err` (never an empty vault).
    /// - Missing/unreadable keyring errors are preserved as [`AppError::Keyring`].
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

    /// Atomically reads and mutates the vault under a single exclusive lock,
    /// persisting changes only when `f` returns `Ok((true, outcome))`.
    ///
    /// When `f` returns `Ok((false, outcome))`, the vault file is not re-encrypted
    /// and `<vault>.bak` is not created or rotated.
    pub fn mutate_if<F, R>(&self, f: F) -> Result<R, AppError>
    where
        F: FnOnce(&mut VaultData) -> Result<(bool, R), AppError>,
    {
        let _lock = infra_fs::FileLock::acquire(&self.lock_path())?;
        let mut data = self.load_unlocked()?;
        let (changed, outcome) = f(&mut data)?;
        if changed {
            self.save_unlocked(&data)?;
        }
        Ok(outcome)
    }

    /// Atomically reads and mutates the vault under a single exclusive lock,
    /// persisting changes only when `f` returns `Ok(true)`.
    ///
    /// When `f` returns `Ok(false)`, the vault file is not re-encrypted and
    /// `<vault>.bak` is not created or rotated.
    pub fn mutate_if_changed<F>(&self, f: F) -> Result<bool, AppError>
    where
        F: FnOnce(&mut VaultData) -> Result<bool, AppError>,
    {
        self.mutate_if(|data| {
            let changed = f(data)?;
            Ok((changed, changed))
        })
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
    ///
    /// When no matching account exists, the vault file is not re-encrypted and
    /// `<vault>.bak` is not created or rotated.
    pub fn remove(
        &self,
        provider: ProviderKind,
        id: &AccountId,
    ) -> Result<Option<AccountRecord>, AppError> {
        self.mutate_if(|data| {
            let removed = data.remove(provider, id);
            Ok((removed.is_some(), removed))
        })
    }

    /// Lists all accounts stored under `provider`.
    pub fn list(&self, provider: ProviderKind) -> Result<Vec<AccountRecord>, AppError> {
        Ok(self.load()?.list(provider).to_vec())
    }

    /// Checks integrity of the primary vault file and its `.bak` fallback without mutating disk.
    ///
    /// Valid migratable legacy v1 plaintext and v2 DPAPI vaults are reported as [`VaultIntegrity::Healthy`].
    /// Keyring failures are preserved as `Err(AppError::Keyring(_))` without attempting `.bak` fallback.
    pub fn try_check_integrity(&self) -> Result<VaultIntegrity, AppError> {
        let raw = match infra_fs::read_bounded(&self.path, MAX_VAULT_BYTES) {
            Ok(bytes) => bytes,
            Err(err) if is_not_found(&err) => {
                return Ok(VaultIntegrity::NotInitialized);
            }
            Err(err) => {
                return Ok(VaultIntegrity::Corrupt {
                    reason: format!("failed to read primary vault: {err}"),
                });
            }
        };

        match self.inspect_vault_bytes(&raw) {
            Ok(data) => Ok(VaultIntegrity::Healthy {
                account_count: count_accounts(&data),
            }),
            Err(err @ AppError::Keyring(_)) => Err(err),
            Err(primary_err) => match self.load_backup_v3() {
                Ok(data) => Ok(VaultIntegrity::RecoveredFromBackup {
                    account_count: count_accounts(&data),
                    reason: primary_err.to_string(),
                }),
                Err(err @ AppError::Keyring(_)) => Err(err),
                Err(backup_err) => Ok(VaultIntegrity::Corrupt {
                    reason: format!("primary: {primary_err}; backup: {backup_err}"),
                }),
            },
        }
    }

    /// Checks integrity of the primary vault file and its `.bak` fallback without mutating disk.
    ///
    /// Valid migratable legacy v1 plaintext and v2 DPAPI vaults are reported as [`VaultIntegrity::Healthy`].
    pub fn check_integrity(&self) -> VaultIntegrity {
        self.try_check_integrity()
            .unwrap_or_else(|err| VaultIntegrity::Corrupt {
                reason: err.to_string(),
            })
    }

    fn load_unlocked(&self) -> Result<VaultData, AppError> {
        let raw = match infra_fs::read_bounded(&self.path, MAX_VAULT_BYTES) {
            Ok(bytes) => bytes,
            Err(err) if is_not_found(&err) => {
                return Ok(VaultData::default());
            }
            Err(err) => return Err(err),
        };

        match self.parse_and_migrate_unlocked(&raw) {
            Ok(data) => Ok(data),
            Err(err @ AppError::Keyring(_)) => Err(err),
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
                let plaintext = Zeroizing::new(crypto::decrypt(&key, &envelope)?);
                let data: VaultData = serde_json::from_slice(&plaintext)
                    .map_err(|err| redact_json_error("invalid v3 payload", &err))?;
                Ok(data)
            }
            DetectedVaultFormat::V1Plaintext(value) => {
                let backup_path = self.encrypted_legacy_backup_path();
                let key = self.key_provider.get_or_create_key()?;
                let backup_env = crypto::encrypt(&key, raw)?;
                let backup_encoded = serde_json::to_vec_pretty(&backup_env)?;
                if let Err(err) = infra_fs::write_atomic(&backup_path, &backup_encoded) {
                    tracing::warn!(
                        backup = %backup_path.display(),
                        error = %err,
                        "failed to write encrypted legacy v1 vault backup"
                    );
                    return Err(err);
                }

                let migrated = migrate_legacy_v1_json(&value)?;
                self.save_v3_raw(&migrated)?;

                // Verify the newly written v3 primary vault reads and decrypts cleanly.
                let written = infra_fs::read_bounded(&self.path, MAX_VAULT_BYTES)?;
                self.decode_v3_bytes(&written)?;

                tracing::info!(
                    encrypted_legacy_backup = %backup_path.display(),
                    "migrated legacy v1 plaintext vault to encrypted v3"
                );
                Ok(migrated)
            }
            DetectedVaultFormat::V2Dpapi { protected } => {
                let backup_path = self.legacy_backup_path();
                if let Err(err) = infra_fs::write_atomic(&backup_path, raw) {
                    tracing::warn!(
                        backup = %backup_path.display(),
                        error = %err,
                        "failed to write legacy v2 DPAPI vault backup"
                    );
                    return Err(err);
                }
                let plaintext = Zeroizing::new(crypto::decrypt_legacy_dpapi(&protected)?);
                let value: Value = serde_json::from_slice(&plaintext)
                    .map_err(|err| redact_json_error("invalid decrypted v2 payload", &err))?;
                let migrated = migrate_legacy_v1_json(&value)?;
                self.save_v3_raw(&migrated)?;
                tracing::info!(
                    legacy_backup = %backup_path.display(),
                    "migrated legacy v2 DPAPI vault to encrypted v3"
                );
                Ok(migrated)
            }
        }
    }

    fn save_unlocked(&self, data: &VaultData) -> Result<(), AppError> {
        // Only back up an existing primary file if it is a valid v3 vault.
        if let Ok(existing_raw) = infra_fs::read_bounded(&self.path, MAX_VAULT_BYTES) {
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
        let plaintext = Zeroizing::new(serde_json::to_vec(data)?);
        let envelope = crypto::encrypt(&key, &plaintext)?;
        let encoded = serde_json::to_vec_pretty(&envelope)?;
        infra_fs::write_atomic(&self.path, &encoded)
    }

    fn inspect_vault_bytes(&self, raw: &[u8]) -> Result<VaultData, AppError> {
        match crypto::detect_vault_format(raw)? {
            DetectedVaultFormat::V3(envelope) => self.decode_v3_envelope(&envelope),
            DetectedVaultFormat::V1Plaintext(value) => migrate_legacy_v1_json(&value),
            DetectedVaultFormat::V2Dpapi { protected } => decode_v2_dpapi_bytes(&protected),
        }
    }

    fn decode_v3_bytes(&self, raw: &[u8]) -> Result<VaultData, AppError> {
        let DetectedVaultFormat::V3(envelope) = crypto::detect_vault_format(raw)? else {
            return Err(AppError::VaultCorrupt("vault is not v3 format".to_owned()));
        };
        self.decode_v3_envelope(&envelope)
    }

    fn decode_v3_envelope(
        &self,
        envelope: &crypto::EncryptedVaultV3,
    ) -> Result<VaultData, AppError> {
        let key = self
            .key_provider
            .load_key()?
            .ok_or_else(|| AppError::Keyring("master key missing from keyring".to_owned()))?;
        let plaintext = Zeroizing::new(crypto::decrypt(&key, envelope)?);
        serde_json::from_slice(&plaintext)
            .map_err(|err| redact_json_error("invalid v3 payload", &err))
    }

    fn load_backup_v3(&self) -> Result<VaultData, AppError> {
        let backup = self.backup_path();
        let raw = infra_fs::read_bounded(&backup, MAX_VAULT_BYTES)?;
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
    refresh_token: Option<SecretString>,
    #[serde(default)]
    access_token: Option<SecretString>,
    #[serde(default)]
    id_token: Option<SecretString>,
    #[serde(default, deserialize_with = "deserialize_legacy_datetime")]
    expiry: Option<DateTime<Utc>>,
    #[serde(default)]
    source: String,
    #[serde(default, deserialize_with = "deserialize_legacy_datetime")]
    last_updated: Option<DateTime<Utc>>,
}

fn deserialize_legacy_datetime<'de, D>(deserializer: D) -> Result<Option<DateTime<Utc>>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed == "0001-01-01T00:00:00Z" {
        return Ok(None);
    }
    let dt = DateTime::parse_from_rfc3339(trimmed)
        .map_err(serde::de::Error::custom)?
        .with_timezone(&Utc);
    if dt.timestamp() <= GO_ZERO_TIME_EPOCH_SECS {
        return Ok(None);
    }
    Ok(Some(dt))
}

/// Decodes legacy v1 plaintext or v2 DPAPI vault bytes entirely in memory
/// without writing any temporary files to disk.
///
/// Rejects v3 encrypted envelopes with [`AppError::VaultCorrupt`].
pub fn decode_legacy_vault_bytes(raw: &[u8]) -> Result<VaultData, AppError> {
    match crypto::detect_vault_format(raw)? {
        DetectedVaultFormat::V1Plaintext(value) => migrate_legacy_v1_json(&value),
        DetectedVaultFormat::V2Dpapi { protected } => decode_v2_dpapi_bytes(&protected),
        DetectedVaultFormat::V3(_) => Err(AppError::VaultCorrupt(
            "expected legacy v1 or v2 vault payload, found v3 encrypted envelope".to_owned(),
        )),
    }
}

fn decode_v2_dpapi_bytes(protected: &str) -> Result<VaultData, AppError> {
    let plaintext = Zeroizing::new(crypto::decrypt_legacy_dpapi(protected)?);
    let value: Value = serde_json::from_slice(&plaintext)
        .map_err(|err| redact_json_error("invalid decrypted v2 payload", &err))?;
    migrate_legacy_v1_json(&value)
}

fn migrate_legacy_v1_json(value: &Value) -> Result<VaultData, AppError> {
    let legacy: LegacyVault = serde_json::from_value(value.clone())
        .map_err(|err| redact_json_error("invalid legacy vault json", &err))?;

    let mut data = VaultData::default();
    let now = Utc::now();

    for acc in legacy.accounts {
        let id = AccountId::parse(&acc.email)?;
        let mut extra = serde_json::Map::new();
        extra.insert(
            "auth_method".to_owned(),
            Value::String("consumer".to_owned()),
        );
        let envelope = CredentialEnvelope {
            access_token: non_empty_secret(acc.access_token),
            refresh_token: non_empty_secret(acc.refresh_token),
            id_token: non_empty_secret(acc.id_token),
            expiry: acc.expiry,
            extra,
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

fn non_empty_secret(value: Option<SecretString>) -> Option<SecretString> {
    value.filter(|s| !s.expose_secret().is_empty())
}

fn redact_json_error(context: &str, err: &serde_json::Error) -> AppError {
    AppError::VaultCorrupt(format!(
        "{context} at line {}, column {}",
        err.line(),
        err.column()
    ))
}

fn is_not_found(err: &AppError) -> bool {
    matches!(err, AppError::ReadFile { source, .. } if source.kind() == io::ErrorKind::NotFound)
}

fn count_accounts(data: &VaultData) -> usize {
    data.providers.values().map(Vec::len).sum()
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infra::crypto::{InMemoryKeyProvider, MasterKey};

    struct FailingKeyProvider;

    impl KeyProvider for FailingKeyProvider {
        fn load_key(&self) -> Result<Option<MasterKey>, AppError> {
            Err(AppError::Keyring("os keyring locked".to_owned()))
        }

        fn get_or_create_key(&self) -> Result<MasterKey, AppError> {
            Err(AppError::Keyring("os keyring locked".to_owned()))
        }
    }

    struct MissingKeyProvider;

    impl KeyProvider for MissingKeyProvider {
        fn load_key(&self) -> Result<Option<MasterKey>, AppError> {
            Ok(None)
        }

        fn get_or_create_key(&self) -> Result<MasterKey, AppError> {
            Err(AppError::Keyring("read-only".to_owned()))
        }
    }

    #[test]
    fn decode_legacy_vault_bytes_decodes_v1_in_memory_and_rejects_v3() {
        let v1_json = br#"{
            "accounts": [
                {
                    "email": "Alice@Example.COM",
                    "name": "Alice",
                    "refresh_token": "rt-secret-1",
                    "access_token": "at-secret-1",
                    "expiry": "0001-01-01T00:00:00Z",
                    "source": "ide"
                }
            ]
        }"#;
        let decoded = decode_legacy_vault_bytes(v1_json).expect("decode v1");
        let records = decoded.list(ProviderKind::Agy);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].id.as_str(), "alice@example.com");
        assert_eq!(records[0].source, AccountSource::Ide);
        assert!(records[0].envelope.expiry.is_none());
        assert_eq!(
            records[0].envelope.extra.get("auth_method"),
            Some(&Value::String("consumer".to_owned()))
        );

        let key = MasterKey::generate();
        let envelope = crypto::encrypt(&key, b"{}").expect("encrypt");
        let v3_bytes = serde_json::to_vec(&envelope).expect("serialize v3");
        let err = decode_legacy_vault_bytes(&v3_bytes).expect_err("v3 must be rejected");
        assert!(matches!(err, AppError::VaultCorrupt(_)));

        let bad_json = br#"{"accounts":[{"refresh_token":"NEVER-LEAK-TOKEN", broken"#;
        let err = decode_legacy_vault_bytes(bad_json).expect_err("corrupt json must fail");
        assert!(matches!(err, AppError::VaultCorrupt(_)));
        assert!(!err.to_string().contains("NEVER-LEAK-TOKEN"));
    }

    #[test]
    fn try_check_integrity_preserves_keyring_errors_without_backup_fallback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault_path = dir.path().join("vault.v3.enc");

        // Missing file -> NotInitialized even if keyring fails.
        let missing = VaultStore::new(vault_path.clone(), FailingKeyProvider);
        assert_eq!(
            missing.try_check_integrity().expect("not initialized"),
            VaultIntegrity::NotInitialized
        );

        // Write valid v3 vault.
        let key = MasterKey::generate();
        let writer = VaultStore::new(vault_path.clone(), InMemoryKeyProvider::new(key));
        writer
            .upsert(AccountRecord {
                id: AccountId::parse("alice@example.com").expect("id"),
                provider: ProviderKind::Agy,
                display_name: None,
                source: AccountSource::Cli,
                envelope: CredentialEnvelope::default(),
                last_updated: Utc::now(),
            })
            .expect("write v3");

        // Missing key -> Err(AppError::Keyring).
        let missing_key = VaultStore::new(vault_path.clone(), MissingKeyProvider);
        assert!(matches!(
            missing_key.try_check_integrity(),
            Err(AppError::Keyring(_))
        ));

        // Locked keyring -> Err(AppError::Keyring).
        let locked_key = VaultStore::new(vault_path.clone(), FailingKeyProvider);
        assert!(matches!(
            locked_key.try_check_integrity(),
            Err(AppError::Keyring(_))
        ));

        // Healthy vault -> Ok(Healthy).
        assert_eq!(
            writer.try_check_integrity().expect("healthy"),
            VaultIntegrity::Healthy { account_count: 1 }
        );
    }
}
