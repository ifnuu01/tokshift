//! Read-only Antigravity IDE `state.vscdb` reader using bundled `rusqlite`.
//!
//! Eliminates the v2.1 runtime dependency on `node.exe` (`node:sqlite`) and
//! merges discovered accounts non-destructively into the vault.

use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use chrono::{DateTime, TimeZone, Utc};
use rusqlite::{Connection, OpenFlags};
use secrecy::SecretString;
use serde::Deserialize;

use crate::core::model::secret_serde;
use crate::core::{
    AccountId, AccountRecord, AccountSource, AppError, CredentialEnvelope, ProviderKind, VaultData,
};

const IDE_FOLDER_CANDIDATES: [&str; 2] = ["Antigravity IDE", "Antigravity"];
const IDE_QUERY: &str = "SELECT key, value FROM ItemTable WHERE key LIKE 'secret://%ag.account%'";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const V10_PREFIX_LEN: usize = 3;
const MASTER_KEY_LEN: usize = 32;

/// Paths to the local Antigravity IDE SQLite database and Chromium `Local State`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdePaths {
    pub state_db: PathBuf,
    pub local_state: PathBuf,
}

/// Raw encrypted row read from `ItemTable` in `state.vscdb`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdeSecretRow {
    pub key: String,
    pub email: AccountId,
    pub encrypted_blob: Vec<u8>,
}

/// Outcome of merging a single IDE account into [`VaultData`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeOutcome {
    Added,
    Updated,
    PreservedExisting,
}

/// Summary returned after syncing from Antigravity IDE storage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IdeSyncReport {
    pub discovered: usize,
    pub added: usize,
    pub updated: usize,
    pub preserved: usize,
    pub skipped: usize,
}

impl IdeSyncReport {
    pub fn dirty(&self) -> bool {
        self.added > 0 || self.updated > 0
    }
}

/// Returns candidate Antigravity IDE root directories for the current OS.
///
/// - Windows: `%APPDATA%\Antigravity IDE` and `%APPDATA%\Antigravity`
/// - macOS: `~/Library/Application Support/Antigravity IDE` and `Antigravity`
/// - Linux: `$XDG_CONFIG_HOME` / `~/.config/Antigravity IDE` and `Antigravity`
pub fn candidate_ide_roots() -> Vec<PathBuf> {
    let Some(base) = dirs::config_dir() else {
        return Vec::new();
    };
    IDE_FOLDER_CANDIDATES
        .iter()
        .map(|folder| base.join(folder))
        .collect()
}

/// Locates `state.vscdb` and `Local State` across platform-standard IDE folders.
pub fn find_ide_paths() -> Result<IdePaths, AppError> {
    find_ide_paths_in(&candidate_ide_roots())
}

/// Locates `state.vscdb` and `Local State` inside the supplied candidate root folders.
pub fn find_ide_paths_in(roots: &[PathBuf]) -> Result<IdePaths, AppError> {
    for root in roots {
        let state_db = root.join("User").join("globalStorage").join("state.vscdb");
        let local_state = root.join("Local State");
        if state_db.is_file() && local_state.is_file() {
            return Ok(IdePaths {
                state_db,
                local_state,
            });
        }
    }
    Err(AppError::NotFound(
        "Antigravity IDE storage (state.vscdb / Local State) not found".to_owned(),
    ))
}

/// Async wrapper around [`read_encrypted_ide_items_sync`] running on `spawn_blocking`.
pub async fn read_encrypted_ide_items(state_db: PathBuf) -> Result<Vec<IdeSecretRow>, AppError> {
    tokio::task::spawn_blocking(move || read_encrypted_ide_items_sync(&state_db))
        .await
        .map_err(|err| AppError::Transient(format!("sqlite reader task failed: {err}")))?
}

/// Reads encrypted `ag.account.*` entries from `state.vscdb` strictly **read-only**.
pub fn read_encrypted_ide_items_sync(state_db: &Path) -> Result<Vec<IdeSecretRow>, AppError> {
    if !state_db.is_file() {
        return Err(AppError::NotFound(format!(
            "IDE database not found at {}",
            state_db.display()
        )));
    }

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(state_db, flags).map_err(|err| {
        AppError::Transient(format!(
            "failed to open IDE database read-only at {}: {err}",
            state_db.display()
        ))
    })?;

    let mut stmt = conn
        .prepare(IDE_QUERY)
        .map_err(|err| AppError::Transient(format!("failed to query ItemTable: {err}")))?;

    let rows = stmt
        .query_map([], |row| {
            let key: String = row.get(0)?;
            let value: String = row.get(1)?;
            Ok((key, value))
        })
        .map_err(|err| AppError::Transient(format!("failed to read ItemTable rows: {err}")))?;

    let mut items = Vec::new();
    for entry in rows {
        let Ok((key, raw_value)) = entry else {
            continue;
        };
        let Some(email) = extract_email_from_ide_key(&key) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<IdeValueEnvelope>(&raw_value) else {
            continue;
        };
        if let Some(data) = parsed.data
            && !data.is_empty()
        {
            items.push(IdeSecretRow {
                key,
                email,
                encrypted_blob: data,
            });
        }
    }

    Ok(items)
}

/// Parses and validates the email from `secret://{"extensionId":"...","key":"ag.account.<email>"}`.
///
/// Prefers `serde_json` parsing after the `secret://` prefix and falls back safely
/// to substring extraction for legacy/partial key formats.
pub fn extract_email_from_ide_key(raw_key: &str) -> Option<AccountId> {
    if let Some(json_part) = raw_key.strip_prefix("secret://")
        && let Ok(parsed) = serde_json::from_str::<IdeKeyEnvelope>(json_part)
        && let Some(candidate) = parsed.key.strip_prefix("ag.account.")
    {
        return AccountId::parse(candidate).ok();
    }

    let marker = "ag.account.";
    let idx = raw_key.find(marker)?;
    let tail = raw_key.get(idx + marker.len()..)?;
    let cleaned = tail.trim_end_matches(['"', '}', ' ', '\t', '\r', '\n']);
    AccountId::parse(cleaned).ok()
}

/// Decrypts the Chromium `Local State` AES-256 master key using OS keystore integration.
#[cfg(windows)]
pub fn decrypt_ide_master_key(local_state_path: &Path) -> Result<[u8; MASTER_KEY_LEN], AppError> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let raw = std::fs::read(local_state_path).map_err(|source| AppError::ReadFile {
        path: local_state_path.to_path_buf(),
        source,
    })?;
    let state: LocalState = serde_json::from_slice(&raw)
        .map_err(|err| AppError::Crypto(format!("invalid IDE Local State json: {err}")))?;
    let encrypted = BASE64
        .decode(state.os_crypt.encrypted_key.trim())
        .map_err(|err| AppError::Crypto(format!("invalid base64 IDE master key: {err}")))?;
    let Some(dpapi_payload) = encrypted.strip_prefix(b"DPAPI") else {
        return Err(AppError::Crypto(
            "IDE Local State key is missing DPAPI prefix".to_owned(),
        ));
    };

    let decrypted = crate::infra::crypto::unprotect_dpapi_bytes(dpapi_payload)?;
    decrypted.try_into().map_err(|v: Vec<u8>| {
        AppError::Crypto(format!(
            "IDE master key must be {MASTER_KEY_LEN} bytes, got {}",
            v.len()
        ))
    })
}

/// Non-Windows platforms do not yet have automated Chromium OS keystore decryption.
#[cfg(not(windows))]
pub fn decrypt_ide_master_key(_local_state_path: &Path) -> Result<[u8; MASTER_KEY_LEN], AppError> {
    Err(AppError::Unsupported(
        "automated Antigravity IDE keystore decryption is currently only supported on Windows; add accounts with `agy-switch add`".to_owned(),
    ))
}

/// Decrypts a Chromium `v10`/`v11` AES-256-GCM secret blob.
pub fn decrypt_ide_secret_blob(
    master_key: &[u8; MASTER_KEY_LEN],
    blob: &[u8],
) -> Result<Vec<u8>, AppError> {
    if blob.len() < V10_PREFIX_LEN + NONCE_LEN + TAG_LEN {
        return Err(AppError::Crypto("IDE secret blob is too short".to_owned()));
    }
    let has_valid_prefix = blob.starts_with(b"v10") || blob.starts_with(b"v11");
    if !has_valid_prefix {
        return Err(AppError::Crypto(
            "unsupported IDE secret blob prefix (expected v10/v11)".to_owned(),
        ));
    }

    let nonce_slice = blob
        .get(V10_PREFIX_LEN..V10_PREFIX_LEN + NONCE_LEN)
        .ok_or_else(|| AppError::Crypto("IDE secret nonce slice out of bounds".to_owned()))?;
    let ciphertext_and_tag = blob
        .get(V10_PREFIX_LEN + NONCE_LEN..)
        .ok_or_else(|| AppError::Crypto("IDE secret ciphertext slice out of bounds".to_owned()))?;

    let cipher = Aes256Gcm::new(master_key.into());
    cipher
        .decrypt(Nonce::from_slice(nonce_slice), ciphertext_and_tag)
        .map_err(|err| AppError::Crypto(format!("IDE secret aes-256-gcm decrypt failed: {err}")))
}

/// Converts a decrypted IDE secret JSON payload into a [`CredentialEnvelope`].
pub fn parse_ide_secret_payload(plaintext: &[u8]) -> Result<CredentialEnvelope, AppError> {
    let payload: IdeSecretPayload = serde_json::from_slice(plaintext)
        .map_err(|err| AppError::Crypto(format!("invalid IDE secret json payload: {err}")))?;

    let expiry = payload
        .expiry_timestamp
        .filter(|ms| *ms > 0)
        .and_then(|ms| Utc.timestamp_millis_opt(ms).single());

    Ok(CredentialEnvelope {
        access_token: payload
            .access_token
            .filter(|s| !s.is_empty())
            .map(SecretString::from),
        refresh_token: payload
            .refresh_token
            .filter(|s| !s.is_empty())
            .map(SecretString::from),
        id_token: payload.id_token,
        expiry,
        extra: serde_json::Map::new(),
    })
}

/// Non-destructive merge rule for IDE sync (v2.1 parity):
/// - Never removes existing accounts.
/// - Never overwrites `AccountSource::Cli`, `AccountSource::Oauth`, or `AccountSource::Manual`.
/// - Only adds new accounts (as `AccountSource::Ide`) or updates `AccountSource::Ide` tokens.
pub fn merge_ide_account(
    vault: &mut VaultData,
    provider: ProviderKind,
    account_id: AccountId,
    incoming: CredentialEnvelope,
    now: DateTime<Utc>,
) -> MergeOutcome {
    use secrecy::ExposeSecret;

    if let Some(existing) = vault.find_mut(provider, &account_id) {
        if existing.source != AccountSource::Ide {
            return MergeOutcome::PreservedExisting;
        }

        let mut changed = false;
        if let Some(new_rt) = incoming.refresh_token {
            let differs = existing
                .envelope
                .refresh_token
                .as_ref()
                .is_none_or(|old| old.expose_secret() != new_rt.expose_secret());
            if differs {
                existing.envelope.refresh_token = Some(new_rt);
                changed = true;
            }
        }
        if let Some(new_at) = incoming.access_token {
            let differs = existing
                .envelope
                .access_token
                .as_ref()
                .is_none_or(|old| old.expose_secret() != new_at.expose_secret());
            if differs {
                existing.envelope.access_token = Some(new_at);
                changed = true;
            }
        }
        if let Some(new_id) = incoming.id_token {
            let differs = existing
                .envelope
                .id_token
                .as_ref()
                .is_none_or(|old| old.expose_secret() != new_id.expose_secret());
            if differs {
                existing.envelope.id_token = Some(new_id);
                changed = true;
            }
        }
        if let Some(new_exp) = incoming.expiry
            && existing.envelope.expiry != Some(new_exp)
        {
            existing.envelope.expiry = Some(new_exp);
            changed = true;
        }
        if changed {
            existing.last_updated = now;
            return MergeOutcome::Updated;
        }
        return MergeOutcome::PreservedExisting;
    }

    vault.upsert(AccountRecord {
        id: account_id,
        provider,
        display_name: None,
        source: AccountSource::Ide,
        envelope: incoming,
        last_updated: now,
    });
    MergeOutcome::Added
}

/// Performs an end-to-end read-only IDE sync on a blocking thread pool.
pub async fn sync_from_ide(
    paths: IdePaths,
    vault: &mut VaultData,
    provider: ProviderKind,
    now: DateTime<Utc>,
) -> Result<IdeSyncReport, AppError> {
    let (master_key, rows) = tokio::task::spawn_blocking(move || {
        let key = decrypt_ide_master_key(&paths.local_state)?;
        let rows = read_encrypted_ide_items_sync(&paths.state_db)?;
        Ok::<_, AppError>((key, rows))
    })
    .await
    .map_err(|err| AppError::Transient(format!("ide sync task failed: {err}")))??;

    let mut report = IdeSyncReport {
        discovered: rows.len(),
        ..IdeSyncReport::default()
    };

    for row in rows {
        let Ok(plaintext) = decrypt_ide_secret_blob(&master_key, &row.encrypted_blob) else {
            report.skipped += 1;
            continue;
        };
        let Ok(envelope) = parse_ide_secret_payload(&plaintext) else {
            report.skipped += 1;
            continue;
        };
        match merge_ide_account(vault, provider, row.email, envelope, now) {
            MergeOutcome::Added => report.added += 1,
            MergeOutcome::Updated => report.updated += 1,
            MergeOutcome::PreservedExisting => report.preserved += 1,
        }
    }

    Ok(report)
}

#[derive(Debug, Deserialize)]
struct IdeKeyEnvelope {
    key: String,
}

#[derive(Debug, Deserialize)]
struct IdeValueEnvelope {
    data: Option<Vec<u8>>,
}

#[cfg(windows)]
#[derive(Debug, Deserialize)]
struct LocalState {
    os_crypt: OsCrypt,
}

#[cfg(windows)]
#[derive(Debug, Deserialize)]
struct OsCrypt {
    encrypted_key: String,
}

#[derive(Debug, Deserialize)]
struct IdeSecretPayload {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default, with = "secret_serde")]
    id_token: Option<SecretString>,
    #[serde(default)]
    expiry_timestamp: Option<i64>,
}
