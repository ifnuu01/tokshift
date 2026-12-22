//! `OpenAI` Codex (`codex`) provider implementation.
//!
//! Supports both `ChatGPT` OAuth (`auth_mode: "chatgpt"` + `tokens` envelope) and
//! API key (`OPENAI_API_KEY`) authentication modes with strict separation so
//! fields are never mixed across mode switches. Reads `~/.codex/config.toml`
//! read-only to detect `cli_auth_credentials_store` (`file`, `keyring`, or `auto`).

use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::{AccountProvider, IdeSyncSupport, OAuthSupport, ProviderCapabilities, QuotaSupport};
use crate::core::quota::{bucket_from_used_pct, fetch_oauth_usage_json, sanitize_reset};
use crate::core::{
    AccountId, ActiveCredential, AppError, CredentialEnvelope, CredentialStore, ProviderKind,
    QuotaGroup, QuotaReport, QuotaWindow,
};
use crate::infra::fs as infra_fs;
use crate::infra::http::{HttpClient, validate_https_or_loopback_url};

pub const CODEX_DIR_NAME: &str = ".codex";
pub const CODEX_AUTH_FILE_NAME: &str = "auth.json";
pub const CODEX_CONFIG_FILE_NAME: &str = "config.toml";
pub const CODEX_KEYRING_SERVICE: &str = "Codex Auth";

const KEY_AUTH_MODE: &str = "auth_mode";
const KEY_OPENAI_API_KEY: &str = "OPENAI_API_KEY";
const KEY_TOKENS: &str = "tokens";
const KEY_TOKENS_EXTRA: &str = "tokens_extra";
const KEY_ACCOUNT_ID: &str = "account_id";
const KEY_LAST_REFRESH: &str = "last_refresh";
const KEY_ID_TOKEN: &str = "id_token";
const KEY_ACCESS_TOKEN: &str = "access_token";
const KEY_REFRESH_TOKEN: &str = "refresh_token";

const AUTH_MODE_CHATGPT: &str = "chatgpt";
const AUTH_MODE_API_KEY: &str = "api_key";

/// Authentication mode for an `OpenAI` Codex account profile.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodexAuthMode {
    #[default]
    ChatGptOAuth,
    ApiKey,
}

impl CodexAuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChatGptOAuth => AUTH_MODE_CHATGPT,
            Self::ApiKey => AUTH_MODE_API_KEY,
        }
    }
}

impl fmt::Display for CodexAuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Credential storage backend configured via `cli_auth_credentials_store`
/// in `~/.codex/config.toml`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CodexStoreMode {
    #[default]
    File,
    Keyring,
    Auto,
}

impl CodexStoreMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Keyring => "keyring",
            Self::Auto => "auto",
        }
    }

    fn parse(raw: &str) -> Result<Self, AppError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "file" => Ok(Self::File),
            "keyring" => Ok(Self::Keyring),
            "auto" => Ok(Self::Auto),
            other => Err(AppError::InvalidConfig(format!(
                "unsupported cli_auth_credentials_store value: {other:?}"
            ))),
        }
    }
}

impl fmt::Display for CodexStoreMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `OpenAI` Codex provider metadata and capability matrix.
#[derive(Debug, Default, Clone, Copy)]
pub struct CodexProvider {
    auth_mode: CodexAuthMode,
}

impl CodexProvider {
    pub fn new(auth_mode: CodexAuthMode) -> Self {
        Self { auth_mode }
    }

    pub fn auth_mode(self) -> CodexAuthMode {
        self.auth_mode
    }

    /// Returns capabilities for a specific Codex auth mode.
    pub fn capabilities_for_mode(mode: CodexAuthMode) -> ProviderCapabilities {
        match mode {
            CodexAuthMode::ChatGptOAuth => ProviderCapabilities {
                quota: QuotaSupport::ExperimentalApi,
                oauth: OAuthSupport::Supported,
                ide_sync: IdeSyncSupport::Unsupported,
            },
            CodexAuthMode::ApiKey => ProviderCapabilities {
                quota: QuotaSupport::Unsupported,
                oauth: OAuthSupport::Unsupported,
                ide_sync: IdeSyncSupport::Unsupported,
            },
        }
    }
}

impl AccountProvider for CodexProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Codex
    }

    fn display_name(&self) -> &'static str {
        "OpenAI Codex"
    }

    fn capabilities(&self) -> ProviderCapabilities {
        Self::capabilities_for_mode(self.auth_mode)
    }
}

/// Builds a redacted [`CredentialEnvelope`] for a Codex API key profile.
///
/// The key is stored in `access_token` (a [`SecretString`]) rather than `extra`
/// so `Debug` output always prints `[REDACTED]`.
pub fn envelope_from_api_key(api_key: SecretString) -> CredentialEnvelope {
    let mut extra = Map::new();
    extra.insert(
        KEY_AUTH_MODE.to_owned(),
        Value::String(AUTH_MODE_API_KEY.to_owned()),
    );
    CredentialEnvelope {
        access_token: Some(api_key),
        refresh_token: None,
        id_token: None,
        expiry: None,
        extra,
    }
}

/// Detects the [`CodexAuthMode`] represented by a [`CredentialEnvelope`].
pub fn auth_mode_of(envelope: &CredentialEnvelope) -> CodexAuthMode {
    let is_api_key_mode = envelope
        .extra
        .get(KEY_AUTH_MODE)
        .and_then(Value::as_str)
        .is_some_and(is_api_key_mode_str);
    if is_api_key_mode {
        CodexAuthMode::ApiKey
    } else {
        CodexAuthMode::ChatGptOAuth
    }
}

fn is_api_key_mode_str(mode: &str) -> bool {
    let trimmed = mode.trim();
    trimmed.eq_ignore_ascii_case(AUTH_MODE_API_KEY) || trimmed.eq_ignore_ascii_case("apikey")
}

fn has_any_oauth_token(tokens_map: &Map<String, Value>) -> bool {
    [KEY_ACCESS_TOKEN, KEY_REFRESH_TOKEN, KEY_ID_TOKEN]
        .iter()
        .any(|key| {
            tokens_map
                .get(*key)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
        })
}

/// Derives a deterministic, non-secret [`AccountId`] for a Codex API key
/// (`codex-api-<12 lowercase hex chars of SHA-256(trimmed_key)>`).
pub fn api_key_account_id(api_key: &str) -> Result<AccountId, AppError> {
    let trimmed = api_key.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput(
            "codex API key must not be empty".to_owned(),
        ));
    }
    let digest = Sha256::digest(trimmed.as_bytes());
    let hex_digest = hex::encode(digest);
    let short_hash = hex_digest.get(..12).unwrap_or(hex_digest.as_str());
    AccountId::parse(&format!("codex-api-{short_hash}"))
}

/// Computes the OS keyring account key matching `OpenAI` Codex CLI (`codex-rs`):
/// `"cli|" + first 16 lowercase hex chars of SHA-256(canonical_codex_home)`.
pub fn compute_store_key(codex_home: &Path) -> String {
    let canonical = codex_home
        .canonicalize()
        .unwrap_or_else(|_| codex_home.to_path_buf());
    let digest = Sha256::digest(canonical.to_string_lossy().as_bytes());
    let hex_digest = hex::encode(digest);
    let short_hash = hex_digest.get(..16).unwrap_or(hex_digest.as_str());
    format!("cli|{short_hash}")
}

/// Reads `cli_auth_credentials_store` read-only from a Codex `config.toml` file,
/// returning `Ok(None)` if the file or key is omitted.
pub fn read_explicit_store_mode(config_path: &Path) -> Result<Option<CodexStoreMode>, AppError> {
    let raw = match fs::read_to_string(config_path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(AppError::ReadFile {
                path: config_path.to_path_buf(),
                source,
            });
        }
    };

    parse_explicit_store_mode_toml(&raw)
}

/// Reads `cli_auth_credentials_store` read-only from a Codex `config.toml` file.
///
/// Unknown TOML fields are ignored. A missing file or missing key defaults to
/// [`CodexStoreMode::File`].
pub fn read_store_mode(config_path: &Path) -> Result<CodexStoreMode, AppError> {
    Ok(read_explicit_store_mode(config_path)?.unwrap_or(CodexStoreMode::File))
}

fn parse_explicit_store_mode_toml(raw: &str) -> Result<Option<CodexStoreMode>, AppError> {
    let cfg: CodexConfigToml = toml::from_str(raw)?;
    cfg.cli_auth_credentials_store
        .as_deref()
        .map(CodexStoreMode::parse)
        .transpose()
}

#[cfg(test)]
fn parse_store_mode_toml(raw: &str) -> Result<CodexStoreMode, AppError> {
    Ok(parse_explicit_store_mode_toml(raw)?.unwrap_or(CodexStoreMode::File))
}

/// File/keyring credential store for `OpenAI` Codex CLI.
#[derive(Debug, Clone)]
pub struct CodexCredentialStore {
    auth_path: PathBuf,
    config_path: PathBuf,
    keyring_service: String,
    keyring_account: String,
}

/// Resolves `OpenAI` Codex's `(auth.json, config.toml)` paths.
///
/// When `codex_home` (e.g. `CODEX_HOME`) is present and non-empty after
/// trimming whitespace (handling non-UTF-8 values safely), both files resolve
/// inside `codex_home`. Otherwise falls back to `<home>/.codex/auth.json`
/// and `<home>/.codex/config.toml`.
pub fn resolve_codex_paths(
    codex_home: Option<&OsStr>,
    home: Option<PathBuf>,
) -> Result<(PathBuf, PathBuf), AppError> {
    let base = if let Some(val) =
        codex_home.filter(|v| v.to_str().map_or(!v.is_empty(), |s| !s.trim().is_empty()))
    {
        PathBuf::from(val)
    } else {
        home.ok_or_else(|| {
            AppError::NotFound("could not determine user home directory".to_owned())
        })?
        .join(CODEX_DIR_NAME)
    };
    let auth_path = base.join(CODEX_AUTH_FILE_NAME);
    let mut config_path = base;
    config_path.push(CODEX_CONFIG_FILE_NAME);
    Ok((auth_path, config_path))
}

impl CodexCredentialStore {
    /// Uses `CODEX_HOME` (if set and non-empty after trimming whitespace) or
    /// `~/.codex` for `auth.json` and `config.toml`.
    pub fn default_paths() -> Result<Self, AppError> {
        let (auth_path, config_path) =
            resolve_codex_paths(std::env::var_os("CODEX_HOME").as_deref(), dirs::home_dir())?;
        Ok(Self::with_paths(auth_path, config_path))
    }

    /// Creates a store targeting explicit `auth.json` and `config.toml` paths
    /// (for isolated testing or custom `CODEX_HOME` profiles).
    pub fn with_paths(auth_path: PathBuf, config_path: PathBuf) -> Self {
        let codex_home = auth_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let keyring_account = compute_store_key(codex_home);
        Self {
            auth_path,
            config_path,
            keyring_service: CODEX_KEYRING_SERVICE.to_owned(),
            keyring_account,
        }
    }

    /// Creates a store with explicit file paths and keyring target identifiers.
    pub fn with_paths_and_keyring(
        auth_path: PathBuf,
        config_path: PathBuf,
        keyring_service: impl Into<String>,
        keyring_account: impl Into<String>,
    ) -> Self {
        Self {
            auth_path,
            config_path,
            keyring_service: keyring_service.into(),
            keyring_account: keyring_account.into(),
        }
    }

    pub fn auth_path(&self) -> &Path {
        &self.auth_path
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn keyring_service(&self) -> &str {
        &self.keyring_service
    }

    pub fn keyring_account(&self) -> &str {
        &self.keyring_account
    }

    /// Detects the active storage mode from `config.toml` without modifying it.
    pub fn resolve_store_mode(&self) -> Result<CodexStoreMode, AppError> {
        read_store_mode(&self.config_path)
    }

    /// Detects an explicitly configured storage mode from `config.toml`, if any.
    pub fn resolve_explicit_store_mode(&self) -> Result<Option<CodexStoreMode>, AppError> {
        read_explicit_store_mode(&self.config_path)
    }

    fn keyring_entry(&self) -> Result<keyring::Entry, AppError> {
        keyring::Entry::new(&self.keyring_service, &self.keyring_account)
            .map_err(|err| AppError::Keyring(format!("failed to open codex keyring entry: {err}")))
    }

    fn read_from_file(&self) -> Result<Option<String>, AppError> {
        match fs::read_to_string(&self.auth_path) {
            Ok(raw) => Ok(Some(raw)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(AppError::ReadFile {
                path: self.auth_path.clone(),
                source,
            }),
        }
    }

    fn write_to_file(&self, encoded: &[u8]) -> Result<(), AppError> {
        infra_fs::write_atomic(&self.auth_path, encoded)
    }

    fn read_from_keyring(&self) -> Result<Option<String>, AppError> {
        let entry = self.keyring_entry()?;
        match entry.get_secret() {
            Ok(bytes) => crate::providers::agy::decode_keyring_secret_bytes(&bytes).map(Some),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(AppError::Keyring(format!(
                "failed to read codex credential from keyring: {err}"
            ))),
        }
    }

    fn has_keyring_entry(&self) -> Result<bool, AppError> {
        let entry = self.keyring_entry()?;
        match entry.get_secret() {
            Ok(_) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(err) => Err(AppError::Keyring(format!(
                "failed to inspect codex keyring entry: {err}"
            ))),
        }
    }

    fn delete_from_keyring(&self) -> Result<(), AppError> {
        let entry = self.keyring_entry()?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(AppError::Keyring(format!(
                "failed to delete stale codex keyring entry: {err}"
            ))),
        }
    }

    fn write_to_keyring(&self, encoded: &str) -> Result<(), AppError> {
        let entry = self.keyring_entry()?;
        entry.set_password(encoded).map_err(|err| {
            AppError::Keyring(format!(
                "failed to write codex credential to keyring: {err}"
            ))
        })
    }
}

fn write_auto_with_ops<W, E, D, F>(
    write_keyring: W,
    keyring_exists: E,
    delete_keyring: D,
    write_file: F,
) -> Result<(), AppError>
where
    W: FnOnce() -> Result<(), AppError>,
    E: FnOnce() -> Result<bool, AppError>,
    D: FnOnce() -> Result<(), AppError>,
    F: FnOnce() -> Result<(), AppError>,
{
    let write_err = match write_keyring() {
        Ok(()) => return Ok(()),
        Err(err) => err,
    };

    match keyring_exists() {
        Ok(true) => {
            if let Err(del_err) = delete_keyring() {
                return Err(AppError::Keyring(format!(
                    "codex keyring write failed ({write_err}) and failed to delete stale keyring entry before auth.json fallback: {del_err}"
                )));
            }
            tracing::warn!(
                error = %write_err,
                "codex keyring write failed in auto mode; deleted stale keyring entry before falling back to auth.json"
            );
            write_file()
        }
        Ok(false) => {
            tracing::warn!(
                error = %write_err,
                "codex keyring write failed in auto mode; falling back to auth.json"
            );
            write_file()
        }
        Err(probe_err) => {
            tracing::warn!(
                error = %write_err,
                probe_error = %probe_err,
                "codex keyring unavailable in auto mode; falling back to auth.json"
            );
            write_file()
        }
    }
}

impl CredentialStore for CodexCredentialStore {
    fn read_active(&self, provider: ProviderKind) -> Result<Option<ActiveCredential>, AppError> {
        ensure_codex_provider(provider)?;

        let raw_opt = match self.resolve_explicit_store_mode()? {
            Some(CodexStoreMode::File) => self.read_from_file()?,
            Some(CodexStoreMode::Keyring) => self.read_from_keyring()?,
            Some(CodexStoreMode::Auto) => match self.read_from_keyring() {
                Ok(Some(raw)) => Some(raw),
                Ok(None) => self.read_from_file()?,
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "codex keyring read failed in auto mode; falling back to auth.json"
                    );
                    self.read_from_file()?
                }
            },
            None => match self.read_from_file()? {
                Some(raw) => Some(raw),
                None => match self.read_from_keyring() {
                    Ok(raw) => raw,
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            "codex keyring fallback unavailable when auth.json is missing"
                        );
                        None
                    }
                },
            },
        };

        let Some(raw) = raw_opt else {
            return Ok(None);
        };

        let active = parse_codex_auth_json(&raw)?;
        Ok(Some(active))
    }

    fn write_active(
        &self,
        provider: ProviderKind,
        _account_id: &AccountId,
        envelope: &CredentialEnvelope,
    ) -> Result<(), AppError> {
        ensure_codex_provider(provider)?;

        match self.resolve_store_mode()? {
            CodexStoreMode::File => {
                let encoded = serialize_codex_auth_json(envelope)?;
                self.write_to_file(encoded.as_bytes())
            }
            CodexStoreMode::Keyring => {
                let compact = serialize_codex_keyring_json(envelope)?;
                self.write_to_keyring(&compact)
            }
            CodexStoreMode::Auto => {
                let compact = serialize_codex_keyring_json(envelope)?;
                write_auto_with_ops(
                    || self.write_to_keyring(&compact),
                    || self.has_keyring_entry(),
                    || self.delete_from_keyring(),
                    || {
                        let encoded = serialize_codex_auth_json(envelope)?;
                        self.write_to_file(encoded.as_bytes())
                    },
                )
            }
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct CodexConfigToml {
    #[serde(default)]
    cli_auth_credentials_store: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwtProfileClaims {
    #[serde(default)]
    email: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwtClaims {
    #[serde(default)]
    email: Option<String>,
    #[serde(default, rename = "https://api.openai.com/profile")]
    openai_profile: Option<JwtProfileClaims>,
    #[serde(default)]
    exp: Option<i64>,
}

impl JwtClaims {
    fn resolved_email(self) -> Option<String> {
        self.email.filter(|s| !s.trim().is_empty()).or_else(|| {
            self.openai_profile
                .and_then(|profile| profile.email)
                .filter(|s| !s.trim().is_empty())
        })
    }
}

fn ensure_codex_provider(provider: ProviderKind) -> Result<(), AppError> {
    if provider != ProviderKind::Codex {
        return Err(AppError::Unsupported(format!(
            "CodexCredentialStore does not support provider {provider}"
        )));
    }
    Ok(())
}

/// Parses a Codex `auth.json` payload into a redacted [`ActiveCredential`].
///
/// Error messages never echo raw JSON content to avoid leaking secrets.
pub fn parse_codex_auth_json(raw: &str) -> Result<ActiveCredential, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::VaultCorrupt(
            "codex auth payload is empty".to_owned(),
        ));
    }

    let root_value: Value = serde_json::from_str(trimmed).map_err(|err| {
        AppError::VaultCorrupt(format!(
            "codex auth.json is not valid JSON (line {}, column {})",
            err.line(),
            err.column()
        ))
    })?;

    let Value::Object(mut root) = root_value else {
        return Err(AppError::VaultCorrupt(
            "codex auth.json must be a JSON object".to_owned(),
        ));
    };

    let explicit_api_key_mode = root
        .get(KEY_AUTH_MODE)
        .and_then(Value::as_str)
        .is_some_and(is_api_key_mode_str);
    let has_non_empty_tokens = root
        .get(KEY_TOKENS)
        .and_then(Value::as_object)
        .is_some_and(has_any_oauth_token);
    let api_key_str = root
        .get(KEY_OPENAI_API_KEY)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if explicit_api_key_mode {
        if let Some(api_key) = api_key_str {
            return Ok(parse_api_key_object(&mut root, api_key));
        }
        return Err(AppError::VaultCorrupt(
            "codex auth.json specifies api_key mode without a non-empty OPENAI_API_KEY".to_owned(),
        ));
    }

    if has_non_empty_tokens {
        return parse_oauth_object(&mut root);
    }

    if let Some(api_key) = api_key_str {
        return Ok(parse_api_key_object(&mut root, api_key));
    }

    Err(AppError::VaultCorrupt(
        "codex auth.json contains neither OAuth tokens nor OPENAI_API_KEY".to_owned(),
    ))
}

fn parse_oauth_object(root: &mut Map<String, Value>) -> Result<ActiveCredential, AppError> {
    // Strip OPENAI_API_KEY so raw API keys never leak into unredacted `extra` maps.
    root.remove(KEY_OPENAI_API_KEY);

    let tokens_value = root.remove(KEY_TOKENS).ok_or_else(|| {
        AppError::VaultCorrupt("codex auth.json is missing tokens object".to_owned())
    })?;
    let Value::Object(mut tokens_map) = tokens_value else {
        return Err(AppError::VaultCorrupt(
            "codex auth.json tokens field must be a JSON object".to_owned(),
        ));
    };

    let access_token = take_non_empty_secret(&mut tokens_map, KEY_ACCESS_TOKEN);
    let refresh_token = take_non_empty_secret(&mut tokens_map, KEY_REFRESH_TOKEN);
    let id_token = take_non_empty_secret(&mut tokens_map, KEY_ID_TOKEN);
    let account_id_raw = tokens_map
        .remove(KEY_ACCOUNT_ID)
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .filter(|s| !s.trim().is_empty());

    let expiry = access_token
        .as_ref()
        .and_then(|t| decode_jwt_claims(t.expose_secret()))
        .and_then(|c| c.exp)
        .or_else(|| {
            id_token
                .as_ref()
                .and_then(|t| decode_jwt_claims(t.expose_secret()))
                .and_then(|c| c.exp)
        })
        .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0));

    let account_id = id_token
        .as_ref()
        .and_then(|t| decode_jwt_claims(t.expose_secret()))
        .and_then(JwtClaims::resolved_email)
        .and_then(|email| AccountId::parse(&email).ok())
        .or_else(|| {
            account_id_raw
                .as_deref()
                .and_then(|id| AccountId::parse(id).ok())
        });

    let mut extra = Map::new();
    let mode_value = root
        .remove(KEY_AUTH_MODE)
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| AUTH_MODE_CHATGPT.to_owned());
    extra.insert(KEY_AUTH_MODE.to_owned(), Value::String(mode_value));

    if let Some(acc) = account_id_raw {
        extra.insert(KEY_ACCOUNT_ID.to_owned(), Value::String(acc));
    }

    if !tokens_map.is_empty() {
        extra.insert(KEY_TOKENS_EXTRA.to_owned(), Value::Object(tokens_map));
    }

    // Preserve all remaining top-level fields (including `last_refresh`).
    for (k, v) in std::mem::take(root) {
        extra.insert(k, v);
    }

    Ok(ActiveCredential {
        account_id,
        envelope: CredentialEnvelope {
            access_token,
            refresh_token,
            id_token,
            expiry,
            extra,
        },
    })
}

fn parse_api_key_object(root: &mut Map<String, Value>, api_key: String) -> ActiveCredential {
    root.remove(KEY_OPENAI_API_KEY);
    root.remove(KEY_TOKENS);
    root.remove(KEY_LAST_REFRESH);
    root.remove(KEY_ACCOUNT_ID);
    root.remove(KEY_AUTH_MODE);

    let mut extra = Map::new();
    extra.insert(
        KEY_AUTH_MODE.to_owned(),
        Value::String(AUTH_MODE_API_KEY.to_owned()),
    );
    for (k, v) in std::mem::take(root) {
        extra.insert(k, v);
    }

    let account_id = api_key_account_id(&api_key).ok();

    ActiveCredential {
        account_id,
        envelope: CredentialEnvelope {
            access_token: Some(SecretString::from(api_key)),
            refresh_token: None,
            id_token: None,
            expiry: None,
            extra,
        },
    }
}

/// Serializes a [`CredentialEnvelope`] back into pretty Codex `auth.json` format,
/// strictly separating `ChatGPT` OAuth and API key envelopes.
pub fn serialize_codex_auth_json(envelope: &CredentialEnvelope) -> Result<String, AppError> {
    let out = build_codex_auth_object(envelope)?;
    serde_json::to_string_pretty(&Value::Object(out)).map_err(AppError::from)
}

/// Serializes a [`CredentialEnvelope`] as compact single-line JSON for OS keyring storage
/// (preventing Win32 2560-byte credential blob overflow).
pub fn serialize_codex_keyring_json(envelope: &CredentialEnvelope) -> Result<String, AppError> {
    let out = build_codex_auth_object(envelope)?;
    serde_json::to_string(&Value::Object(out)).map_err(AppError::from)
}

fn build_codex_auth_object(envelope: &CredentialEnvelope) -> Result<Map<String, Value>, AppError> {
    let mut out = Map::new();

    match auth_mode_of(envelope) {
        CodexAuthMode::ChatGptOAuth => {
            let mode_str = envelope
                .extra
                .get(KEY_AUTH_MODE)
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(AUTH_MODE_CHATGPT);
            out.insert(KEY_AUTH_MODE.to_owned(), Value::String(mode_str.to_owned()));

            let mut tokens = Map::new();
            if let Some(id_tok) = &envelope.id_token {
                tokens.insert(
                    KEY_ID_TOKEN.to_owned(),
                    Value::String(id_tok.expose_secret().to_owned()),
                );
            }
            if let Some(access_tok) = &envelope.access_token {
                tokens.insert(
                    KEY_ACCESS_TOKEN.to_owned(),
                    Value::String(access_tok.expose_secret().to_owned()),
                );
            }
            if let Some(refresh_tok) = &envelope.refresh_token {
                tokens.insert(
                    KEY_REFRESH_TOKEN.to_owned(),
                    Value::String(refresh_tok.expose_secret().to_owned()),
                );
            }
            if let Some(account_id) = envelope.extra.get(KEY_ACCOUNT_ID) {
                tokens.insert(KEY_ACCOUNT_ID.to_owned(), account_id.clone());
            }
            if let Some(Value::Object(extra_tokens)) = envelope.extra.get(KEY_TOKENS_EXTRA) {
                for (k, v) in extra_tokens {
                    tokens.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
            out.insert(KEY_TOKENS.to_owned(), Value::Object(tokens));

            for (k, v) in &envelope.extra {
                if matches!(
                    k.as_str(),
                    KEY_AUTH_MODE
                        | KEY_OPENAI_API_KEY
                        | KEY_TOKENS
                        | KEY_TOKENS_EXTRA
                        | KEY_ACCOUNT_ID
                ) {
                    continue;
                }
                out.insert(k.clone(), v.clone());
            }
        }
        CodexAuthMode::ApiKey => {
            let api_key = envelope.access_token.as_ref().ok_or_else(|| {
                AppError::InvalidInput("codex API key envelope is missing access_token".to_owned())
            })?;
            if api_key.expose_secret().trim().is_empty() {
                return Err(AppError::InvalidInput(
                    "codex API key must not be empty".to_owned(),
                ));
            }
            out.insert(
                KEY_OPENAI_API_KEY.to_owned(),
                Value::String(api_key.expose_secret().to_owned()),
            );

            for (k, v) in &envelope.extra {
                if matches!(
                    k.as_str(),
                    KEY_AUTH_MODE
                        | KEY_OPENAI_API_KEY
                        | KEY_TOKENS
                        | KEY_TOKENS_EXTRA
                        | KEY_ACCOUNT_ID
                        | KEY_LAST_REFRESH
                ) {
                    continue;
                }
                out.insert(k.clone(), v.clone());
            }
        }
    }

    Ok(out)
}

fn take_non_empty_secret(map: &mut Map<String, Value>, key: &str) -> Option<SecretString> {
    map.remove(key)
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .filter(|s| !s.trim().is_empty())
        .map(SecretString::from)
}

fn decode_jwt_claims(token: &str) -> Option<JwtClaims> {
    let mut parts = token.split('.');
    let header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _signature = parts.next()?;
    if parts.next().is_some() || header.is_empty() || payload_b64.is_empty() {
        return None;
    }

    let decoded = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .or_else(|_| URL_SAFE.decode(payload_b64))
        .ok()?;
    serde_json::from_slice(&decoded).ok()
}

/// Default `ChatGPT` backend base URL.
pub const CODEX_API_BASE_URL: &str = "https://chatgpt.com";

const CODEX_USAGE_PATH: &str = "/backend-api/wham/usage";

/// Live quota fetcher for Codex `ChatGPT` OAuth accounts (undocumented `wham/usage`).
///
/// Uses the vaulted access token directly; never touches on-disk credentials.
#[derive(Debug, Clone)]
pub struct CodexOAuthQuotaFetcher {
    http: HttpClient,
    base_url: String,
}

impl CodexOAuthQuotaFetcher {
    /// Builds a fetcher targeting the production endpoint.
    pub fn new() -> Result<Self, AppError> {
        Self::with_base_url(CODEX_API_BASE_URL)
    }

    /// Builds a fetcher targeting a custom base URL (used by mock-server tests).
    pub fn with_base_url(base_url: &str) -> Result<Self, AppError> {
        let validated = validate_https_or_loopback_url(base_url)?;
        if validated.query().is_some() || validated.fragment().is_some() {
            return Err(AppError::InvalidInput(
                "Codex API base URL must not contain query or fragment".to_owned(),
            ));
        }
        Ok(Self {
            http: HttpClient::new()?.with_max_retries(0),
            base_url: validated.as_str().trim_end_matches('/').to_owned(),
        })
    }

    /// Fetches live quota for a `ChatGPT` OAuth account.
    ///
    /// Returns [`AppError::Unsupported`] for API-key accounts (no subscription quota).
    pub async fn fetch_report(
        &self,
        account_id: &AccountId,
        envelope: &CredentialEnvelope,
        now: DateTime<Utc>,
    ) -> Result<QuotaReport, AppError> {
        if auth_mode_of(envelope) == CodexAuthMode::ApiKey {
            return Err(AppError::Unsupported(
                "N/A: Codex API-key accounts have no subscription quota".to_owned(),
            ));
        }
        let token = envelope
            .access_token
            .as_ref()
            .filter(|t| !t.expose_secret().trim().is_empty())
            .ok_or_else(|| {
                AppError::AuthRequired(format!(
                    "account {account_id} has no Codex access token; sign in again via the native 'codex' CLI"
                ))
            })?;
        let url = format!("{}{CODEX_USAGE_PATH}", self.base_url);
        let chatgpt_account = envelope
            .extra
            .get(KEY_ACCOUNT_ID)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut headers = vec![("Accept", "application/json")];
        if let Some(acc) = chatgpt_account {
            headers.push(("ChatGPT-Account-Id", acc));
        }
        let value = fetch_oauth_usage_json(&self.http, &url, token, &headers, "Codex").await?;
        parse_codex_usage(&value, account_id, now)
    }
}

/// Parses a Codex `wham/usage` payload into a [`QuotaReport`].
///
/// Reads `rate_limit` (and `code_review_rate_limit` / `additional_rate_limits[]` when
/// present). Fails when no window is found so callers keep cached quota.
pub fn parse_codex_usage(
    value: &Value,
    account_id: &AccountId,
    now: DateTime<Utc>,
) -> Result<QuotaReport, AppError> {
    let obj = value.as_object().ok_or_else(|| {
        AppError::InvalidInput("Codex usage payload is not a JSON object".to_owned())
    })?;

    let mut groups = Vec::new();
    if let Some(group) = codex_group("codex", "Codex", obj.get("rate_limit"), now) {
        groups.push(group);
    }
    if let Some(group) = codex_group(
        "code_review",
        "Code review",
        obj.get("code_review_rate_limit"),
        now,
    ) {
        groups.push(group);
    }
    if let Some(extra) = obj.get("additional_rate_limits").and_then(Value::as_array) {
        for (idx, item) in extra.iter().enumerate() {
            let name = item
                .get("limit_name")
                .or_else(|| item.get("metered_feature"))
                .and_then(Value::as_str)
                .map_or_else(|| format!("extra {idx}"), str::to_owned);
            let id = format!("extra_{idx}");
            if let Some(group) = codex_group(&id, &name, item.get("rate_limit"), now) {
                groups.push(group);
            }
        }
    }

    if groups.is_empty() {
        return Err(AppError::InvalidInput(
            "Codex usage payload contained no rate limit windows".to_owned(),
        ));
    }

    Ok(QuotaReport {
        provider: ProviderKind::Codex,
        account_id: account_id.clone(),
        groups,
        fetched_at: now,
    })
}

fn codex_bucket_from_window(
    group_id: &str,
    key: &str,
    win: &Value,
    fallback: QuotaWindow,
    now: DateTime<Utc>,
) -> Option<crate::core::QuotaBucket> {
    if !win.is_object() {
        return None;
    }
    let used = win.get("used_percent").and_then(Value::as_f64)?;
    let window_secs = win.get("limit_window_seconds").and_then(Value::as_i64);
    let window = match window_secs {
        Some(secs) if secs > 0 && secs <= 6 * 3_600 => QuotaWindow::FiveHour,
        Some(86_400) => QuotaWindow::Daily,
        Some(604_800) => QuotaWindow::Weekly,
        Some(secs) if secs > 0 => QuotaWindow::Custom(format!("{secs}s")),
        _ => fallback,
    };
    let reset_at = sanitize_reset(
        win.get("reset_at")
            .and_then(Value::as_i64)
            .and_then(|epoch| DateTime::from_timestamp(epoch, 0)),
    )
    .or_else(|| {
        win.get("reset_after_seconds")
            .and_then(Value::as_i64)
            .filter(|&secs| secs > 0)
            .and_then(|secs| now.checked_add_signed(chrono::Duration::seconds(secs)))
    });
    let bucket_id = format!("{group_id}_{key}");
    let label = key.replace('_', " ");
    bucket_from_used_pct(&bucket_id, &label, window, used, reset_at)
}

fn codex_group(
    id: &str,
    name: &str,
    rate_limit: Option<&Value>,
    now: DateTime<Utc>,
) -> Option<QuotaGroup> {
    let rate_limit = rate_limit?.as_object()?;
    let mut buckets = Vec::new();
    for (key, fallback) in [
        ("primary_window", QuotaWindow::FiveHour),
        ("secondary_window", QuotaWindow::Weekly),
    ] {
        let Some(win) = rate_limit.get(key) else {
            continue;
        };
        if let Some(bucket) = codex_bucket_from_window(id, key, win, fallback, now) {
            buckets.push(bucket);
        }
    }
    for (key, win) in rate_limit {
        if key == "primary_window" || key == "secondary_window" {
            continue;
        }
        if let Some(bucket) =
            codex_bucket_from_window(id, key, win, QuotaWindow::Custom(key.clone()), now)
        {
            buckets.push(bucket);
        }
    }
    if buckets.is_empty() {
        return None;
    }
    Some(QuotaGroup {
        id: id.to_owned(),
        name: name.to_owned(),
        description: None,
        buckets,
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_mode_defaults_to_file_and_ignores_unknown_toml_keys() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("config.toml");
        assert_eq!(read_store_mode(&missing).ok(), Some(CodexStoreMode::File));

        let parsed = parse_store_mode_toml(
            r#"
model = "gpt-5-codex"
approval_policy = "on-request"
[features]
experimental = true
"#,
        )
        .expect("parse without store key");
        assert_eq!(parsed, CodexStoreMode::File);

        let keyring_mode = parse_store_mode_toml(
            r#"
model = "gpt-5-codex"
cli_auth_credentials_store = "keyring"
"#,
        )
        .expect("parse keyring mode");
        assert_eq!(keyring_mode, CodexStoreMode::Keyring);

        let auto_mode =
            parse_store_mode_toml(r#"cli_auth_credentials_store = "AUTO""#).expect("parse auto");
        assert_eq!(auto_mode, CodexStoreMode::Auto);

        assert!(parse_store_mode_toml(r#"cli_auth_credentials_store = "unknown""#).is_err());
    }

    #[test]
    fn compute_store_key_uses_cli_prefix_and_16_hex_chars() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = compute_store_key(dir.path());
        assert!(key.starts_with("cli|"));
        let hash_part = key.strip_prefix("cli|").expect("prefix");
        assert_eq!(hash_part.len(), 16);
        assert!(hash_part.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(key, compute_store_key(dir.path()));
    }

    #[test]
    fn capabilities_differ_by_auth_mode() {
        let oauth = CodexProvider::new(CodexAuthMode::ChatGptOAuth);
        assert_eq!(oauth.kind(), ProviderKind::Codex);
        assert_eq!(oauth.display_name(), "OpenAI Codex");
        assert_eq!(oauth.capabilities().quota, QuotaSupport::ExperimentalApi);
        assert_eq!(oauth.capabilities().oauth, OAuthSupport::Supported);
        assert_eq!(oauth.capabilities().ide_sync, IdeSyncSupport::Unsupported);

        let api_key = CodexProvider::new(CodexAuthMode::ApiKey);
        assert_eq!(api_key.capabilities().quota, QuotaSupport::Unsupported);
        assert_eq!(api_key.capabilities().oauth, OAuthSupport::Unsupported);
        assert_eq!(api_key.capabilities().ide_sync, IdeSyncSupport::Unsupported);
    }

    #[test]
    fn corrupt_and_empty_auth_json_fail_without_leaking_secrets() {
        let empty_err = parse_codex_auth_json("   ").expect_err("empty must fail");
        assert_eq!(empty_err.kind(), "vaultCorrupt");

        let bad_json = r#"{"OPENAI_API_KEY": "sk-never-leak-this", broken"#;
        let err = parse_codex_auth_json(bad_json).expect_err("bad json must fail");
        assert_eq!(err.kind(), "vaultCorrupt");
        assert!(!err.to_string().contains("sk-never-leak-this"));

        let missing_creds = parse_codex_auth_json(r#"{"auth_mode": "chatgpt"}"#)
            .expect_err("missing creds must fail");
        assert_eq!(missing_creds.kind(), "vaultCorrupt");
    }

    #[test]
    fn api_key_envelope_redacts_secret_in_debug() {
        let env = envelope_from_api_key(SecretString::from("sk-super-secret-codex-key"));
        let debug = format!("{env:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("sk-super-secret-codex-key"));
        assert_eq!(auth_mode_of(&env), CodexAuthMode::ApiKey);
    }

    #[test]
    fn serialize_codex_keyring_json_is_compact() {
        let env = CredentialEnvelope {
            access_token: Some(SecretString::from("at-compact")),
            refresh_token: Some(SecretString::from("rt-compact")),
            id_token: Some(SecretString::from("id-compact")),
            ..CredentialEnvelope::default()
        };
        let compact = serialize_codex_keyring_json(&env).expect("compact");
        assert!(!compact.contains('\n'), "keyring JSON must stay compact");
        let parsed = parse_codex_auth_json(&compact).expect("round-trip");
        assert_eq!(
            parsed
                .envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("at-compact")
        );
    }

    #[test]
    fn write_auto_with_ops_handles_all_fallback_branches() {
        use std::cell::Cell;

        // 1. Keyring write succeeds -> no probe/delete/file write.
        let file_written = Cell::new(false);
        write_auto_with_ops(
            || Ok(()),
            || panic!("must not probe"),
            || panic!("must not delete"),
            || {
                file_written.set(true);
                Ok(())
            },
        )
        .expect("keyring ok");
        assert!(!file_written.get());

        // 2. Write fails, stale entry exists, delete succeeds -> falls back to file.
        let deleted = Cell::new(false);
        let file_written = Cell::new(false);
        write_auto_with_ops(
            || Err(AppError::Keyring("blob too large".to_owned())),
            || Ok(true),
            || {
                deleted.set(true);
                Ok(())
            },
            || {
                file_written.set(true);
                Ok(())
            },
        )
        .expect("delete then fallback");
        assert!(deleted.get());
        assert!(file_written.get());

        // 3. Write fails, stale entry exists, delete fails -> returns Keyring error without writing file.
        let file_written = Cell::new(false);
        let err = write_auto_with_ops(
            || Err(AppError::Keyring("blob too large".to_owned())),
            || Ok(true),
            || Err(AppError::Keyring("access denied".to_owned())),
            || {
                file_written.set(true);
                Ok(())
            },
        )
        .expect_err("must refuse split-brain fallback");
        assert!(matches!(err, AppError::Keyring(_)));
        assert!(!file_written.get());

        // 4. Write fails, no existing entry -> falls back to file without delete.
        let file_written = Cell::new(false);
        write_auto_with_ops(
            || Err(AppError::Keyring("too large".to_owned())),
            || Ok(false),
            || panic!("must not delete absent entry"),
            || {
                file_written.set(true);
                Ok(())
            },
        )
        .expect("absent entry fallback");
        assert!(file_written.get());

        // 5. Write fails, probe fails (keyring unavailable) -> falls back to file.
        let file_written = Cell::new(false);
        write_auto_with_ops(
            || Err(AppError::Keyring("daemon down".to_owned())),
            || Err(AppError::Keyring("daemon down".to_owned())),
            || panic!("must not delete when probe failed"),
            || {
                file_written.set(true);
                Ok(())
            },
        )
        .expect("unavailable keyring fallback");
        assert!(file_written.get());
    }

    #[test]
    fn parse_codex_auth_json_handles_empty_tokens_and_api_key_variants() {
        for mode in ["api_key", "apikey", "API_KEY", "ApiKey"] {
            let raw = format!(
                r#"{{"auth_mode":"{mode}","OPENAI_API_KEY":"sk-valid-key","tokens":{{}}}}"#
            );
            let parsed = parse_codex_auth_json(&raw).expect("api key with empty tokens");
            assert_eq!(auth_mode_of(&parsed.envelope), CodexAuthMode::ApiKey);
            assert_eq!(
                parsed
                    .envelope
                    .access_token
                    .as_ref()
                    .map(ExposeSecret::expose_secret),
                Some("sk-valid-key")
            );
        }

        let err_empty = parse_codex_auth_json(r#"{"auth_mode":"chatgpt","tokens":{}}"#)
            .expect_err("empty tokens without api key must fail");
        assert_eq!(err_empty.kind(), "vaultCorrupt");

        let err_ws = parse_codex_auth_json(
            r#"{"auth_mode":"chatgpt","tokens":{"access_token":"   ","refresh_token":""}}"#,
        )
        .expect_err("blank tokens without api key must fail");
        assert_eq!(err_ws.kind(), "vaultCorrupt");

        let err_mode_no_key = parse_codex_auth_json(r#"{"auth_mode":"api_key","tokens":{}}"#)
            .expect_err("api_key mode without key must fail");
        assert_eq!(err_mode_no_key.kind(), "vaultCorrupt");
    }
}
