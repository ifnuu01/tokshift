//! Antigravity (`agy`) provider implementation: OS keyring store, Google OAuth 2.0
//! PKCE S256 client, HTML-escaped local callback server, and JWT `id_token` decoder.

use std::time::Duration;

use aes_gcm::aead::OsRng;
use aes_gcm::aead::rand_core::RngCore;
use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use chrono::{DateTime, SecondsFormat, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use super::{AccountProvider, IdeSyncSupport, OAuthSupport, ProviderCapabilities, QuotaSupport};
use crate::core::model::secret_serde;
use crate::core::{
    AccountId, ActiveCredential, AppError, CredentialEnvelope, CredentialStore, ProviderKind,
    RefreshError, TokenRefresher,
};
use crate::infra::http::HttpClient;

pub const AGY_KEYRING_SERVICE: &str = "gemini:antigravity";
pub const AGY_KEYRING_USER: &str = "antigravity";
/// Newer `agy` builds prefer this "unified" entry over [`AGY_KEYRING_SERVICE`].
pub const AGY_UNIFIED_KEYRING_SERVICE: &str = "gemini:antigravity-unified";
pub const AGY_UNIFIED_KEYRING_USER: &str = "antigravity-unified";

pub const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";

pub const OAUTH_CALLBACK_PORT_START: u16 = 19876;
pub const OAUTH_CALLBACK_PORT_END: u16 = 19950;
pub const OAUTH_CALLBACK_TIMEOUT: Duration = Duration::from_secs(180);
pub const CALLBACK_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CALLBACK_REQUEST_BYTES: usize = 16 * 1024;
const DEFAULT_EXPIRES_IN_SECS: i64 = 3_600;

const KEY_TOKEN: &str = "token";
const KEY_TOKEN_EXTRA: &str = "token_extra";
const KEY_TOKEN_TYPE: &str = "token_type";
const KEY_ACCESS_TOKEN: &str = "access_token";
const KEY_REFRESH_TOKEN: &str = "refresh_token";
const KEY_ID_TOKEN: &str = "id_token";
const KEY_EXPIRY: &str = "expiry";
const KEY_AUTH_METHOD: &str = "auth_method";
const KEY_ID_TOKEN_EMAIL: &str = "id_token_email";
const KEY_UNIFIED: &str = "unified";
const DEFAULT_TOKEN_TYPE: &str = "Bearer";
pub const DEFAULT_AUTH_METHOD: &str = "consumer";

/// Controls whether interactive OAuth login launches the system browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserOpenMode {
    OpenDefault,
    PrintOnly,
}

/// v2.1 parity OAuth client credentials (XOR-masked with `0x5a`), overridable via
/// `AGY_CLIENT_ID` and `AGY_CLIENT_SECRET`.
const DEFAULT_CLIENT_ID_HEX: &str = "6b6a6d6b6a6a6c6a6c6a6f636b772e3732292933346832686b3639283f68696f2c2e35363530326e3d6e6a693f2a743b2a2a29743d35353d363f2f293f283935342e3f342e74393537";
const DEFAULT_CLIENT_SECRET_HEX: &str =
    "1d1519090a0277116f621c0d086e626c163e16106b371618622902196e206c2b1e1b3c";

const OAUTH_SCOPES: [&str; 5] = [
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/cclog",
    "https://www.googleapis.com/auth/experimentsandconfigs",
];

/// Antigravity provider metadata and capability matrix.
#[derive(Debug, Default, Clone, Copy)]
pub struct AgyProvider;

impl AccountProvider for AgyProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Agy
    }

    fn display_name(&self) -> &'static str {
        "Antigravity"
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            quota: QuotaSupport::NativeCli,
            oauth: OAuthSupport::Supported,
            ide_sync: IdeSyncSupport::Supported,
        }
    }
}

/// Lossless OS keyring store for Antigravity (`gemini:antigravity` / `antigravity`).
#[derive(Debug, Clone)]
pub struct AgyKeyringStore {
    service: String,
    user: String,
    unified: Option<(String, String)>,
}

impl Default for AgyKeyringStore {
    fn default() -> Self {
        Self {
            unified: Some((
                AGY_UNIFIED_KEYRING_SERVICE.to_owned(),
                AGY_UNIFIED_KEYRING_USER.to_owned(),
            )),
            ..Self::new(AGY_KEYRING_SERVICE, AGY_KEYRING_USER)
        }
    }
}

impl AgyKeyringStore {
    pub fn new(service: impl Into<String>, user: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            user: user.into(),
            unified: None,
        }
    }

    /// Enables the newer `gemini:antigravity-unified` entry that `agy` prefers when present.
    #[must_use]
    pub fn with_unified(mut self, service: impl Into<String>, user: impl Into<String>) -> Self {
        self.unified = Some((service.into(), user.into()));
        self
    }

    fn entry(&self) -> Result<keyring::Entry, AppError> {
        open_keyring_entry(&self.service, &self.user)
    }

    fn unified_entry(&self) -> Result<Option<keyring::Entry>, AppError> {
        self.unified
            .as_ref()
            .map(|(service, user)| open_keyring_entry(service, user))
            .transpose()
    }

    /// Reads the unified entry's raw JSON, or `None` when unsupported / not present.
    fn read_unified_raw(&self) -> Result<Option<String>, AppError> {
        let Some(entry) = self.unified_entry()? else {
            return Ok(None);
        };
        match entry.get_secret() {
            Ok(bytes) => decode_keyring_secret_bytes(&bytes).map(Some),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(AppError::Keyring(format!(
                "failed to read agy unified credential from keyring: {err}"
            ))),
        }
    }
}

fn open_keyring_entry(service: &str, user: &str) -> Result<keyring::Entry, AppError> {
    #[cfg(windows)]
    let result = keyring::Entry::new_with_target(service, service, user);
    #[cfg(not(windows))]
    let result = keyring::Entry::new(service, user);
    result.map_err(|err| AppError::Keyring(format!("failed to open agy keyring entry: {err}")))
}

impl CredentialStore for AgyKeyringStore {
    fn read_active(&self, provider: ProviderKind) -> Result<Option<ActiveCredential>, AppError> {
        if provider != ProviderKind::Agy {
            return Err(AppError::Unsupported(format!(
                "AgyKeyringStore does not support provider {provider}"
            )));
        }

        // Newer `agy` prefers the unified entry; it is the account actually in use.
        if let Some(raw) = self.read_unified_raw()? {
            let mut envelope = parse_agy_keyring_json(&raw)?;
            envelope.extra.remove(KEY_UNIFIED);
            let account_id = resolve_active_account_id(&envelope);
            return Ok(Some(ActiveCredential {
                account_id,
                envelope,
            }));
        }

        let entry = self.entry()?;
        let bytes = match entry.get_secret() {
            Ok(secret) => secret,
            Err(keyring::Error::NoEntry) => return Ok(None),
            Err(err) => {
                return Err(AppError::Keyring(format!(
                    "failed to read agy credential from keyring: {err}"
                )));
            }
        };

        let raw = decode_keyring_secret_bytes(&bytes)?;
        let envelope = parse_agy_keyring_json(&raw)?;

        let account_id = resolve_active_account_id(&envelope);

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
        if provider != ProviderKind::Agy {
            return Err(AppError::Unsupported(format!(
                "AgyKeyringStore does not support provider {provider}"
            )));
        }

        let encoded = serialize_agy_keyring_json(envelope)?;
        let entry = self.entry()?;
        entry.set_secret(encoded.as_bytes()).map_err(|err| {
            AppError::Keyring(format!("failed to write agy credential to keyring: {err}"))
        })?;

        // Keep the unified entry in sync, otherwise `agy` keeps using the previous account.
        if let Some(existing_raw) = self.read_unified_raw()?
            && let Some(unified_entry) = self.unified_entry()?
        {
            let merged = merge_unified_payload(&existing_raw, &encoded, account_id)?;
            unified_entry.set_secret(merged.as_bytes()).map_err(|err| {
                AppError::Keyring(format!(
                    "failed to write agy unified credential to keyring: {err}"
                ))
            })?;
        }
        Ok(())
    }
}

/// Builds the unified keyring payload for `account_id`: keeps the existing opaque fields
/// (`unified`, `auth_method`, ...) and swaps in the new `token` plus `id_token_email`.
fn merge_unified_payload(
    existing_raw: &str,
    legacy_encoded: &str,
    account_id: &AccountId,
) -> Result<String, AppError> {
    let Value::Object(mut unified) = serde_json::from_str::<Value>(existing_raw.trim())
        .map_err(|_| AppError::VaultCorrupt("invalid agy unified keyring json".to_owned()))?
    else {
        return Err(AppError::VaultCorrupt(
            "agy unified keyring credential must be a JSON object".to_owned(),
        ));
    };
    let Value::Object(mut legacy) = serde_json::from_str::<Value>(legacy_encoded)? else {
        return Err(AppError::VaultCorrupt(
            "agy keyring credential must be a JSON object".to_owned(),
        ));
    };
    let Some(token) = legacy.remove(KEY_TOKEN) else {
        return Err(AppError::VaultCorrupt(
            "agy keyring credential is missing 'token'".to_owned(),
        ));
    };
    unified.insert(KEY_TOKEN.to_owned(), token);
    unified.insert(
        KEY_ID_TOKEN_EMAIL.to_owned(),
        Value::String(account_id.as_str().to_owned()),
    );
    unified.remove(KEY_ID_TOKEN);
    serde_json::to_string(&Value::Object(unified)).map_err(AppError::from)
}

/// Decodes raw keyring bytes as UTF-8, falling back to UTF-16LE for legacy Windows entries.
pub fn decode_keyring_secret_bytes(bytes: &[u8]) -> Result<String, AppError> {
    if !bytes.contains(&0)
        && let Ok(text) = std::str::from_utf8(bytes)
    {
        return Ok(text.strip_prefix('\u{feff}').unwrap_or(text).to_owned());
    }

    if bytes.len().is_multiple_of(2) {
        let utf16: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        if let Ok(text) = String::from_utf16(&utf16) {
            return Ok(text.strip_prefix('\u{feff}').unwrap_or(&text).to_owned());
        }
    }

    Err(AppError::VaultCorrupt(
        "agy keyring credential payload is not valid UTF-8".to_owned(),
    ))
}

/// Parses either canonical nested `agy.exe` keyring JSON or flat legacy JSON into
/// a redacted [`CredentialEnvelope`]. Never stores `"token"` or raw secret strings
/// in `CredentialEnvelope.extra`.
pub fn parse_agy_keyring_json(raw: &str) -> Result<CredentialEnvelope, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::VaultCorrupt(
            "agy keyring credential payload is empty".to_owned(),
        ));
    }

    let parsed: Value = serde_json::from_str(trimmed).map_err(|err| {
        AppError::VaultCorrupt(format!(
            "invalid agy keyring credential json (line {}, column {})",
            err.line(),
            err.column()
        ))
    })?;

    let Value::Object(mut root) = parsed else {
        return Err(AppError::VaultCorrupt(
            "agy keyring credential must be a JSON object".to_owned(),
        ));
    };

    if root.get(KEY_TOKEN).is_some_and(Value::is_object) {
        return parse_nested_agy_object(&mut root);
    }

    if let Some(val) = root.get(KEY_TOKEN)
        && !val.is_null()
    {
        return Err(AppError::VaultCorrupt(
            "'token' field in agy keyring credential must be a JSON object".to_owned(),
        ));
    }

    parse_flat_legacy_agy_object(&mut root)
}

fn parse_nested_agy_object(root: &mut Map<String, Value>) -> Result<CredentialEnvelope, AppError> {
    let Some(Value::Object(mut token_obj)) = root.remove(KEY_TOKEN) else {
        return Err(AppError::VaultCorrupt(
            "'token' field in agy keyring credential must be a JSON object".to_owned(),
        ));
    };

    let access_token = take_non_empty_secret(&mut token_obj, KEY_ACCESS_TOKEN);
    let refresh_token = take_non_empty_secret(&mut token_obj, KEY_REFRESH_TOKEN);
    let expiry = parse_optional_rfc3339(token_obj.remove(KEY_EXPIRY))?;
    let nested_id_token = take_non_empty_secret(&mut token_obj, KEY_ID_TOKEN);

    // Strip flat secret keys from root so they never leak into `extra`.
    let root_id_token = take_non_empty_secret(root, KEY_ID_TOKEN);
    let id_token = root_id_token.or(nested_id_token);
    root.remove(KEY_ACCESS_TOKEN);
    root.remove(KEY_REFRESH_TOKEN);
    root.remove(KEY_EXPIRY);

    let mut extra = Map::new();
    for (k, v) in std::mem::take(root) {
        extra.insert(k, v);
    }
    if !token_obj.is_empty() {
        extra.insert(KEY_TOKEN_EXTRA.to_owned(), Value::Object(token_obj));
    }

    Ok(CredentialEnvelope {
        access_token,
        refresh_token,
        id_token,
        expiry,
        extra,
    })
}

fn parse_flat_legacy_agy_object(
    root: &mut Map<String, Value>,
) -> Result<CredentialEnvelope, AppError> {
    root.remove(KEY_TOKEN);

    let access_token = take_non_empty_secret(root, KEY_ACCESS_TOKEN);
    let refresh_token = take_non_empty_secret(root, KEY_REFRESH_TOKEN);
    let id_token = take_non_empty_secret(root, KEY_ID_TOKEN);
    let expiry = parse_optional_rfc3339(root.remove(KEY_EXPIRY))?;
    let token_type = root.remove(KEY_TOKEN_TYPE);

    let mut extra = Map::new();
    if let Some(tt) = token_type {
        let mut token_extra = Map::new();
        token_extra.insert(KEY_TOKEN_TYPE.to_owned(), tt);
        extra.insert(KEY_TOKEN_EXTRA.to_owned(), Value::Object(token_extra));
    }
    for (k, v) in std::mem::take(root) {
        extra.insert(k, v);
    }

    Ok(CredentialEnvelope {
        access_token,
        refresh_token,
        id_token,
        expiry,
        extra,
    })
}

/// Serializes a [`CredentialEnvelope`] as compact canonical nested `agy.exe` JSON.
pub fn serialize_agy_keyring_json(envelope: &CredentialEnvelope) -> Result<String, AppError> {
    let mut token = Map::new();
    if let Some(Value::Object(token_extra)) = envelope.extra.get(KEY_TOKEN_EXTRA) {
        for (k, v) in token_extra {
            if is_reserved_agy_secret_key(k) {
                continue;
            }
            token.insert(k.clone(), v.clone());
        }
    }

    if !token.contains_key(KEY_TOKEN_TYPE) {
        let token_type = envelope
            .extra
            .get(KEY_TOKEN_TYPE)
            .cloned()
            .unwrap_or_else(|| Value::String(DEFAULT_TOKEN_TYPE.to_owned()));
        token.insert(KEY_TOKEN_TYPE.to_owned(), token_type);
    }

    if let Some(access_token) = &envelope.access_token {
        token.insert(
            KEY_ACCESS_TOKEN.to_owned(),
            Value::String(access_token.expose_secret().to_owned()),
        );
    }
    if let Some(refresh_token) = &envelope.refresh_token {
        token.insert(
            KEY_REFRESH_TOKEN.to_owned(),
            Value::String(refresh_token.expose_secret().to_owned()),
        );
    }
    if let Some(expiry) = envelope.expiry {
        token.insert(
            KEY_EXPIRY.to_owned(),
            Value::String(expiry.to_rfc3339_opts(SecondsFormat::AutoSi, true)),
        );
    }

    let mut root = Map::new();
    root.insert(KEY_TOKEN.to_owned(), Value::Object(token));
    if let Some(id_token) = &envelope.id_token {
        root.insert(
            KEY_ID_TOKEN.to_owned(),
            Value::String(id_token.expose_secret().to_owned()),
        );
    }

    for (k, v) in &envelope.extra {
        if k == KEY_TOKEN
            || k == KEY_TOKEN_EXTRA
            || k == KEY_TOKEN_TYPE
            || is_reserved_agy_secret_key(k)
        {
            continue;
        }
        root.insert(k.clone(), v.clone());
    }

    let has_non_empty_auth_method = root
        .get(KEY_AUTH_METHOD)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if !has_non_empty_auth_method {
        root.insert(
            KEY_AUTH_METHOD.to_owned(),
            Value::String(DEFAULT_AUTH_METHOD.to_owned()),
        );
    }

    serde_json::to_string(&Value::Object(root)).map_err(AppError::from)
}

fn is_reserved_agy_secret_key(key: &str) -> bool {
    matches!(
        key,
        KEY_ACCESS_TOKEN | KEY_REFRESH_TOKEN | KEY_ID_TOKEN | KEY_EXPIRY
    )
}

fn take_non_empty_secret(map: &mut Map<String, Value>, key: &str) -> Option<SecretString> {
    map.remove(key)
        .and_then(|v| match v {
            Value::String(s) => Some(s),
            _ => None,
        })
        .filter(|s| !s.trim().is_empty())
        .map(SecretString::from)
}

fn parse_optional_rfc3339(value: Option<Value>) -> Result<Option<DateTime<Utc>>, AppError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            DateTime::parse_from_rfc3339(trimmed)
                .map(|dt| Some(dt.with_timezone(&Utc)))
                .map_err(|_| {
                    AppError::VaultCorrupt(
                        "invalid RFC3339 expiry timestamp in agy keyring credential".to_owned(),
                    )
                })
        }
        Some(_) => Err(AppError::VaultCorrupt(
            "'expiry' field in agy keyring credential must be a string".to_owned(),
        )),
    }
}

/// Resolves the active account ID from `id_token` JWT email claim, falling back
/// to `extra.id_token_email` when newer `agy.exe` omits the full `id_token`.
fn resolve_active_account_id(envelope: &CredentialEnvelope) -> Option<AccountId> {
    let from_jwt = envelope
        .id_token
        .as_ref()
        .and_then(|tok| decode_jwt_email(tok.expose_secret()));
    let from_extra = envelope
        .extra
        .get(KEY_ID_TOKEN_EMAIL)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    from_jwt
        .or(from_extra)
        .and_then(|email| AccountId::parse(&email).ok())
}

/// Ensures `auth_method: "consumer"` is populated when missing, null, or empty/whitespace.
pub fn ensure_default_auth_method(envelope: &mut CredentialEnvelope) {
    let has_non_empty = envelope
        .extra
        .get(KEY_AUTH_METHOD)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if !has_non_empty {
        envelope.extra.insert(
            KEY_AUTH_METHOD.to_owned(),
            Value::String(DEFAULT_AUTH_METHOD.to_owned()),
        );
    }
}

/// Safely extracts the `email` claim from a strictly 3-segment JWT `id_token`.
pub fn decode_jwt_email(id_token: &str) -> Option<String> {
    let mut parts = id_token.split('.');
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
    let claims: JwtEmailClaims = serde_json::from_slice(&decoded).ok()?;
    let email = claims.email?;
    let trimmed = email.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Validates that an OAuth URL uses `https://`, or `http://` strictly on loopback
/// hosts (`127.0.0.1`, `localhost`, `[::1]`) for local mock testing.
pub fn validate_oauth_url(raw: &str) -> Result<Url, AppError> {
    let url = Url::parse(raw)
        .map_err(|err| AppError::InvalidInput(format!("invalid oauth URL: {err}")))?;
    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            if matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")) {
                Ok(url)
            } else {
                Err(AppError::InvalidInput(
                    "insecure http:// OAuth URL rejected for non-loopback host".to_owned(),
                ))
            }
        }
        other => Err(AppError::InvalidInput(format!(
            "unsupported OAuth URL scheme: {other:?}"
        ))),
    }
}

/// Configurable OAuth endpoint URLs (allows tests to point at local mock listeners).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthEndpoints {
    pub auth_url: String,
    pub token_url: String,
    pub userinfo_url: String,
}

impl Default for OAuthEndpoints {
    fn default() -> Self {
        Self {
            auth_url: GOOGLE_AUTH_URL.to_owned(),
            token_url: GOOGLE_TOKEN_URL.to_owned(),
            userinfo_url: GOOGLE_USERINFO_URL.to_owned(),
        }
    }
}

/// OAuth client credentials with redacted `Debug` output.
#[derive(Debug, Clone)]
pub struct OAuthCredentials {
    pub client_id: String,
    pub client_secret: SecretString,
}

impl OAuthCredentials {
    pub fn new(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: SecretString::from(client_secret.into()),
        }
    }

    /// Reads `AGY_CLIENT_ID` and `AGY_CLIENT_SECRET` env overrides, falling back
    /// to v2.1 parity credentials.
    pub fn from_env_or_default() -> Self {
        let env_id = std::env::var("AGY_CLIENT_ID").ok();
        let env_secret = std::env::var("AGY_CLIENT_SECRET").ok();
        if let (Some(id), Some(secret)) = (env_id, env_secret)
            && !id.trim().is_empty()
            && !secret.trim().is_empty()
        {
            return Self::new(id, secret);
        }
        Self::new(
            demask_hex(DEFAULT_CLIENT_ID_HEX),
            demask_hex(DEFAULT_CLIENT_SECRET_HEX),
        )
    }
}

/// PKCE verifier/challenge pair (RFC 7636 S256).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
}

/// Generates a fresh PKCE S256 verifier/challenge pair using the OS CSPRNG.
pub fn generate_pkce() -> PkcePair {
    let mut raw = [0_u8; 32];
    OsRng.fill_bytes(&mut raw);
    let verifier = URL_SAFE_NO_PAD.encode(raw);
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest);
    PkcePair {
        verifier,
        challenge,
    }
}

/// Generates a 128-bit random CSRF `state` token (hex-encoded).
pub fn generate_csrf_state() -> String {
    let mut raw = [0_u8; 16];
    OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}

/// Constant-time string comparison to avoid timing leaks on CSRF `state` checks.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Google userinfo response subset.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GoogleUserInfo {
    #[serde(default)]
    pub id: Option<String>,
    pub email: String,
    #[serde(default)]
    pub name: Option<String>,
}

/// Google OAuth 2.0 client for Antigravity token refresh and PKCE browser login.
#[derive(Debug, Clone)]
pub struct AgyOAuthClient {
    http: HttpClient,
    endpoints: OAuthEndpoints,
    credentials: OAuthCredentials,
}

impl AgyOAuthClient {
    pub fn new(http: HttpClient, endpoints: OAuthEndpoints, credentials: OAuthCredentials) -> Self {
        Self {
            http,
            endpoints,
            credentials,
        }
    }

    pub fn from_defaults() -> Result<Self, AppError> {
        Ok(Self::new(
            HttpClient::new()?,
            OAuthEndpoints::default(),
            OAuthCredentials::from_env_or_default(),
        ))
    }

    /// Builds the Google OAuth authorization URL with PKCE S256 and CSRF `state`.
    pub fn build_auth_url(
        &self,
        redirect_uri: &str,
        state: &str,
        code_challenge: &str,
    ) -> Result<String, AppError> {
        let mut url = validate_oauth_url(&self.endpoints.auth_url)?;
        let scope = OAUTH_SCOPES.join(" ");
        url.query_pairs_mut()
            .append_pair("client_id", &self.credentials.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", &scope)
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent select_account")
            .append_pair("state", state)
            .append_pair("code_challenge", code_challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(url.to_string())
    }

    /// Refreshes an access token asynchronously with accurate error classification.
    pub async fn refresh_async(
        &self,
        envelope: &CredentialEnvelope,
    ) -> Result<CredentialEnvelope, RefreshError> {
        let Some(refresh_token) = envelope.refresh_token.as_ref() else {
            return Err(RefreshError::NeedsReauth {
                reason: "missing refresh token".to_owned(),
            });
        };

        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &self.credentials.client_id)
            .append_pair(
                "client_secret",
                self.credentials.client_secret.expose_secret(),
            )
            .append_pair("refresh_token", refresh_token.expose_secret())
            .append_pair("grant_type", "refresh_token")
            .finish();

        let response = self
            .http
            .post_form(&self.endpoints.token_url, &form_body)
            .await
            .map_err(|err| RefreshError::Transient {
                reason: err.to_string(),
            })?;

        if !response.is_success() {
            return Err(classify_refresh_error(response.status, &response.body));
        }

        let token: TokenResponse =
            serde_json::from_str(&response.body).map_err(|err| RefreshError::Transient {
                reason: format!(
                    "invalid token refresh response json (line {}, column {})",
                    err.line(),
                    err.column()
                ),
            })?;

        let expires_in = token.expires_in.unwrap_or(DEFAULT_EXPIRES_IN_SECS).max(0);
        let mut updated = envelope.clone();
        updated.access_token = token.access_token;
        if token.refresh_token.is_some() {
            updated.refresh_token = token.refresh_token;
        }
        if token.id_token.is_some() {
            updated.id_token = token.id_token;
        }
        updated.expiry = Some(Utc::now() + chrono::Duration::seconds(expires_in));
        Ok(updated)
    }

    /// Exchanges an OAuth authorization code for a full credential envelope.
    pub async fn exchange_code(
        &self,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> Result<CredentialEnvelope, AppError> {
        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &self.credentials.client_id)
            .append_pair(
                "client_secret",
                self.credentials.client_secret.expose_secret(),
            )
            .append_pair("code", code)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("grant_type", "authorization_code")
            .append_pair("code_verifier", code_verifier)
            .finish();

        let response = self
            .http
            .post_form(&self.endpoints.token_url, &form_body)
            .await?;

        if !response.is_success() {
            let classified = classify_refresh_error(response.status, &response.body);
            return Err(match classified {
                RefreshError::NeedsReauth { reason } => AppError::AuthRequired(reason),
                RefreshError::Transient { reason } => AppError::Transient(reason),
                RefreshError::Unsupported(reason) => AppError::Unsupported(reason),
            });
        }

        let token: TokenResponse = serde_json::from_str(&response.body).map_err(|err| {
            AppError::Transient(format!(
                "invalid token exchange json (line {}, column {})",
                err.line(),
                err.column()
            ))
        })?;
        let expires_in = token.expires_in.unwrap_or(DEFAULT_EXPIRES_IN_SECS).max(0);

        let mut envelope = CredentialEnvelope {
            access_token: token.access_token,
            refresh_token: token.refresh_token,
            id_token: token.id_token,
            expiry: Some(Utc::now() + chrono::Duration::seconds(expires_in)),
            extra: serde_json::Map::new(),
        };
        ensure_default_auth_method(&mut envelope);
        Ok(envelope)
    }

    /// Fetches Google userinfo using an access token (fallback when `id_token` lacks email).
    pub async fn fetch_userinfo(
        &self,
        access_token: &SecretString,
    ) -> Result<GoogleUserInfo, AppError> {
        let response = self
            .http
            .get_bearer(&self.endpoints.userinfo_url, access_token)
            .await?;
        if !response.is_success() {
            return Err(AppError::Transient(format!(
                "userinfo request failed with HTTP {}",
                response.status
            )));
        }
        serde_json::from_str(&response.body).map_err(|err| {
            AppError::Transient(format!(
                "invalid userinfo json (line {}, column {})",
                err.line(),
                err.column()
            ))
        })
    }

    /// Executes the interactive PKCE browser OAuth flow, opening the system browser.
    pub async fn browser_login(&self) -> Result<(AccountId, CredentialEnvelope), AppError> {
        self.browser_login_with_mode(BrowserOpenMode::OpenDefault)
            .await
    }

    /// Executes the interactive PKCE OAuth flow, always printing the login URL to
    /// stderr as fallback and optionally launching the system browser.
    pub async fn browser_login_with_mode(
        &self,
        mode: BrowserOpenMode,
    ) -> Result<(AccountId, CredentialEnvelope), AppError> {
        let listener = bind_callback_listener().await?;
        let port = listener.local_addr()?.port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");
        let pkce = generate_pkce();
        let state = generate_csrf_state();
        let auth_url = self.build_auth_url(&redirect_uri, &state, &pkce.challenge)?;

        eprintln!("Open this URL in your browser to sign in:\n{auth_url}");

        if mode == BrowserOpenMode::OpenDefault {
            let _ = validate_oauth_url(&auth_url)?;
            if let Err(err) = open::that(&auth_url) {
                tracing::warn!(error = %err, "failed to launch browser automatically");
            }
        }

        let code = await_oauth_callback(&listener, &state, OAUTH_CALLBACK_TIMEOUT).await?;
        let envelope = self
            .exchange_code(&code, &redirect_uri, &pkce.verifier)
            .await?;

        let email = if let Some(id_tok) = envelope.id_token.as_ref() {
            decode_jwt_email(id_tok.expose_secret())
        } else {
            None
        };
        let resolved_email = if let Some(found) = email {
            found
        } else {
            let access = envelope.access_token.as_ref().ok_or_else(|| {
                AppError::AuthRequired("oauth response missing access token".to_owned())
            })?;
            self.fetch_userinfo(access).await?.email
        };

        let account_id = AccountId::parse(&resolved_email)?;
        Ok((account_id, envelope))
    }
}

impl TokenRefresher for AgyOAuthClient {
    fn refresh(
        &self,
        provider: ProviderKind,
        _account_id: &AccountId,
        envelope: &CredentialEnvelope,
    ) -> Result<CredentialEnvelope, RefreshError> {
        if provider != ProviderKind::Agy {
            return Err(RefreshError::NeedsReauth {
                reason: format!("AgyOAuthClient does not support provider {provider}"),
            });
        }

        let client = self.clone();
        let env_clone = envelope.clone();

        // Run inside a dedicated short-lived OS thread with a `current_thread` runtime
        // so this sync trait method never panics when called from inside an existing
        // tokio runtime (nor depends on `rt-multi-thread` / `block_in_place`).
        let join = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| RefreshError::Transient {
                    reason: format!("failed to create refresh runtime: {err}"),
                })?;
            rt.block_on(client.refresh_async(&env_clone))
        });
        join.join().map_err(|_| RefreshError::Transient {
            reason: "token refresh worker thread panicked".to_owned(),
        })?
    }
}

/// Classifies an OAuth token HTTP failure into `NeedsReauth` vs `Transient`.
pub fn classify_refresh_error(status: u16, body: &str) -> RefreshError {
    let parsed = serde_json::from_str::<OAuthErrorBody>(body).ok();
    let code = parsed
        .as_ref()
        .and_then(|e| e.error.as_deref())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let body_lower = body.to_ascii_lowercase();

    let is_permanent_auth = code == "invalid_grant"
        || code == "invalid_client"
        || body_lower.contains("invalid_grant")
        || body_lower.contains("invalid_client")
        || body_lower.contains("revoked");

    if (status == 400 || status == 401 || status == 403) && is_permanent_auth {
        let label = if code.is_empty() { "revoked" } else { &code };
        return RefreshError::NeedsReauth {
            reason: format!("oauth rejected token ({status}: {label})"),
        };
    }

    if status == 401 || status == 403 {
        return RefreshError::NeedsReauth {
            reason: format!("oauth authentication failed (HTTP {status})"),
        };
    }

    RefreshError::Transient {
        reason: format!("oauth token endpoint returned HTTP {status}"),
    }
}

/// Binds a local OAuth callback listener on `127.0.0.1` (`19876..19950`, fallback `0`).
pub async fn bind_callback_listener() -> Result<TcpListener, AppError> {
    for port in OAUTH_CALLBACK_PORT_START..OAUTH_CALLBACK_PORT_END {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
            return Ok(listener);
        }
    }
    TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(AppError::Io)
}

/// Waits for a valid OAuth callback across multiple connections until `timeout`.
///
/// Rejects malformed requests, non-`GET` methods, non-`/callback` paths (such as
/// `/favicon.ico`), foreign `Host` headers, Slowloris stalls, and CSRF mismatches
/// while continuing to listen until the overall deadline expires.
pub async fn await_oauth_callback(
    listener: &TcpListener,
    expected_state: &str,
    timeout: Duration,
) -> Result<String, AppError> {
    await_oauth_callback_with_read_timeout(listener, expected_state, timeout, CALLBACK_READ_TIMEOUT)
        .await
}

/// Same as [`await_oauth_callback`] with an explicit per-connection read timeout.
pub async fn await_oauth_callback_with_read_timeout(
    listener: &TcpListener,
    expected_state: &str,
    timeout: Duration,
    read_timeout: Duration,
) -> Result<String, AppError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let local_addr = listener.local_addr()?;

    loop {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return Err(AppError::Transient("oauth callback timed out".to_owned()));
        };
        if remaining.is_zero() {
            return Err(AppError::Transient("oauth callback timed out".to_owned()));
        }

        let Ok(accept_res) = tokio::time::timeout(remaining, listener.accept()).await else {
            return Err(AppError::Transient("oauth callback timed out".to_owned()));
        };
        let (mut stream, _addr) = accept_res?;

        let Some(left) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return Err(AppError::Transient("oauth callback timed out".to_owned()));
        };
        let conn_timeout = read_timeout.min(left);

        match handle_callback_connection(&mut stream, local_addr, expected_state, conn_timeout)
            .await
        {
            CallbackOutcome::Accepted(code) => return Ok(code),
            CallbackOutcome::RejectedContinue => {}
            CallbackOutcome::ProviderError(err) => return Err(err),
        }
    }
}

/// Processes a single HTTP callback connection against `expected_state`.
pub async fn handle_callback_stream(
    stream: &mut TcpStream,
    expected_state: &str,
) -> Result<String, AppError> {
    let local_addr = stream.local_addr()?;
    match handle_callback_connection(stream, local_addr, expected_state, CALLBACK_READ_TIMEOUT)
        .await
    {
        CallbackOutcome::Accepted(code) => Ok(code),
        CallbackOutcome::ProviderError(err) => Err(err),
        CallbackOutcome::RejectedContinue => Err(AppError::AuthRequired(
            "oauth callback request rejected".to_owned(),
        )),
    }
}

enum CallbackOutcome {
    Accepted(String),
    RejectedContinue,
    ProviderError(AppError),
}

enum ReadRequestResult {
    Complete(Vec<u8>),
    TooLarge,
    TimedOutOrClosed,
}

async fn read_http_head(stream: &mut TcpStream, timeout: Duration) -> ReadRequestResult {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 1024];

    let read_fut = async {
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                buf.truncate(pos + 4);
                return ReadRequestResult::Complete(buf);
            }
            if buf.len() >= MAX_CALLBACK_REQUEST_BYTES {
                return ReadRequestResult::TooLarge;
            }
            let remaining_cap = MAX_CALLBACK_REQUEST_BYTES - buf.len();
            let slice_len = remaining_cap.min(chunk.len());
            match stream.read(&mut chunk[..slice_len]).await {
                Ok(0) | Err(_) => return ReadRequestResult::TimedOutOrClosed,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    };

    tokio::time::timeout(timeout, read_fut)
        .await
        .unwrap_or(ReadRequestResult::TimedOutOrClosed)
}

fn expected_host_header(local_addr: std::net::SocketAddr) -> String {
    let port = local_addr.port();
    if local_addr.is_ipv6() {
        format!("[::1]:{port}")
    } else {
        format!("127.0.0.1:{port}")
    }
}

fn extract_unique_host_header(raw_req: &str) -> Option<&str> {
    let mut found: Option<&str> = None;
    for line in raw_req.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("host") {
            if found.is_some() {
                return None;
            }
            found = Some(value.trim());
        }
    }
    found
}

fn is_valid_callback_target(target: &str) -> bool {
    target == "/callback" || target.starts_with("/callback?")
}

async fn try_send_html(stream: &mut TcpStream, status_line: &str, html: &str) {
    let _ = tokio::time::timeout(
        CALLBACK_READ_TIMEOUT,
        send_html_response(stream, status_line, html),
    )
    .await;
}

async fn handle_callback_connection(
    stream: &mut TcpStream,
    local_addr: std::net::SocketAddr,
    expected_state: &str,
    read_timeout: Duration,
) -> CallbackOutcome {
    let raw_bytes = match read_http_head(stream, read_timeout).await {
        ReadRequestResult::Complete(bytes) => bytes,
        ReadRequestResult::TooLarge => {
            let html = render_callback_html("Bad Request", "Callback request header too large.");
            try_send_html(stream, "400 Bad Request", &html).await;
            return CallbackOutcome::RejectedContinue;
        }
        ReadRequestResult::TimedOutOrClosed => return CallbackOutcome::RejectedContinue,
    };

    let raw_req = String::from_utf8_lossy(&raw_bytes);
    let Some(request_line) = raw_req.split("\r\n").next() else {
        return CallbackOutcome::RejectedContinue;
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        let html = render_callback_html("Bad Request", "Malformed HTTP request line.");
        try_send_html(stream, "400 Bad Request", &html).await;
        return CallbackOutcome::RejectedContinue;
    };

    if method != "GET" {
        let html = render_callback_html("Bad Request", "Only GET callbacks are accepted.");
        try_send_html(stream, "400 Bad Request", &html).await;
        return CallbackOutcome::RejectedContinue;
    }

    let expected_host = expected_host_header(local_addr);
    let Some(host_header) = extract_unique_host_header(&raw_req) else {
        let html = render_callback_html("Forbidden", "Invalid or missing Host header.");
        try_send_html(stream, "403 Forbidden", &html).await;
        return CallbackOutcome::RejectedContinue;
    };
    if !host_header.eq_ignore_ascii_case(&expected_host) {
        let html = render_callback_html("Forbidden", "Unexpected Host header.");
        try_send_html(stream, "403 Forbidden", &html).await;
        return CallbackOutcome::RejectedContinue;
    }

    if !is_valid_callback_target(target) {
        let html = render_callback_html("Not Found", "Expected /callback endpoint.");
        try_send_html(stream, "404 Not Found", &html).await;
        return CallbackOutcome::RejectedContinue;
    }

    let Ok(parsed) = Url::parse(&format!("http://{expected_host}{target}")) else {
        let html = render_callback_html("Bad Request", "Malformed callback URL.");
        try_send_html(stream, "400 Bad Request", &html).await;
        return CallbackOutcome::RejectedContinue;
    };

    let mut code = None;
    let mut state = None;
    let mut error = None;
    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "code" => code = Some(v.into_owned()),
            "state" => state = Some(v.into_owned()),
            "error" => error = Some(v.into_owned()),
            _ => {}
        }
    }

    let provided_state = state.as_deref().unwrap_or_default();
    if !constant_time_eq(expected_state, provided_state) {
        let html = render_callback_html(
            "Authentication Rejected",
            "CSRF state validation failed. Please retry login from tokshift.",
        );
        try_send_html(stream, "403 Forbidden", &html).await;
        return CallbackOutcome::RejectedContinue;
    }

    if let Some(err_param) = error {
        let html = render_callback_html(
            "Authentication Failed",
            &format!("Provider returned error: {err_param}"),
        );
        try_send_html(stream, "400 Bad Request", &html).await;
        return CallbackOutcome::ProviderError(AppError::AuthRequired(format!(
            "oauth provider returned error: {}",
            escape_html(&err_param)
        )));
    }

    let Some(auth_code) = code.filter(|c| !c.is_empty()) else {
        let html = render_callback_html(
            "Authentication Failed",
            "Authorization code is missing from callback.",
        );
        try_send_html(stream, "400 Bad Request", &html).await;
        return CallbackOutcome::ProviderError(AppError::AuthRequired(
            "oauth callback missing authorization code".to_owned(),
        ));
    };

    let html = render_callback_html(
        "Login Successful",
        "You may close this browser window and return to tokshift.",
    );
    try_send_html(stream, "200 OK", &html).await;
    CallbackOutcome::Accepted(auth_code)
}

/// Strictly escapes HTML special characters to prevent reflected XSS.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders the callback HTML page with strict HTML escaping on both title and message.
pub fn render_callback_html(title: &str, message: &str) -> String {
    let safe_title = escape_html(title);
    let safe_message = escape_html(message);
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{safe_title}</title></head><body><h1>{safe_title}</h1><p>{safe_message}</p></body></html>"
    )
}

async fn send_html_response(
    stream: &mut TcpStream,
    status_line: &str,
    html: &str,
) -> Result<(), AppError> {
    let response = format!(
        "HTTP/1.1 {status_line}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {html}",
        html.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

fn demask_hex(hex_str: &str) -> String {
    let Ok(mut bytes) = hex::decode(hex_str) else {
        return String::new();
    };
    for b in &mut bytes {
        *b ^= 0x5a;
    }
    String::from_utf8(bytes).unwrap_or_default()
}

#[derive(Debug, Deserialize)]
struct JwtEmailClaims {
    #[serde(default)]
    email: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OAuthErrorBody {
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    #[serde(default, with = "secret_serde")]
    access_token: Option<SecretString>,
    #[serde(default, with = "secret_serde")]
    refresh_token: Option<SecretString>,
    #[serde(default, with = "secret_serde")]
    id_token: Option<SecretString>,
    #[serde(default)]
    expires_in: Option<i64>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_keyring_entry_uses_exact_gemini_antigravity_target_name() {
        let store = AgyKeyringStore::default();
        let entry = store.entry().expect("open entry handle");
        let cred = entry
            .get_credential()
            .downcast_ref::<keyring::windows::WinCredential>()
            .expect("Windows WinCredential backend");
        assert_eq!(cred.target_name, AGY_KEYRING_SERVICE);
        assert_eq!(cred.username, AGY_KEYRING_USER);
    }

    #[test]
    fn decode_keyring_secret_bytes_supports_utf8_bom_and_utf16le() {
        let sample = r#"{"token":{"access_token":"tok"}}"#;
        assert_eq!(
            decode_keyring_secret_bytes(sample.as_bytes()).expect("utf8"),
            sample
        );

        let mut bom_utf8 = b"\xEF\xBB\xBF".to_vec();
        bom_utf8.extend_from_slice(sample.as_bytes());
        assert_eq!(
            decode_keyring_secret_bytes(&bom_utf8).expect("utf8 bom"),
            sample
        );

        let utf16_bytes: Vec<u8> = sample.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(
            decode_keyring_secret_bytes(&utf16_bytes).expect("utf16le"),
            sample
        );

        assert!(decode_keyring_secret_bytes(&[0xff, 0xfe, 0xfd]).is_err());
    }

    #[test]
    fn nested_agy_json_round_trips_and_never_leaks_token_into_extra() {
        let raw = json!({
            "token": {
                "access_token": "ya29.nested-access",
                "token_type": "Bearer",
                "refresh_token": "1//nested-refresh",
                "expiry": "2026-12-20T12:00:00Z",
                "custom_token_field": 7
            },
            "auth_method": "oauth",
            "id_token": "h.p.s",
            "custom_root_field": "kept"
        })
        .to_string();

        let env = parse_agy_keyring_json(&raw).expect("parse nested");
        assert_eq!(
            env.access_token.as_ref().map(ExposeSecret::expose_secret),
            Some("ya29.nested-access")
        );
        assert_eq!(
            env.refresh_token.as_ref().map(ExposeSecret::expose_secret),
            Some("1//nested-refresh")
        );
        assert_eq!(
            env.id_token.as_ref().map(ExposeSecret::expose_secret),
            Some("h.p.s")
        );
        assert!(!env.extra.contains_key("token"));
        assert!(!env.extra.contains_key("access_token"));
        assert!(!env.extra.contains_key("refresh_token"));
        assert!(!env.extra.contains_key("id_token"));
        assert_eq!(env.extra.get("auth_method"), Some(&json!("oauth")));
        assert_eq!(env.extra.get("custom_root_field"), Some(&json!("kept")));

        let dbg = format!("{env:?}");
        assert!(!dbg.contains("ya29.nested-access"));
        assert!(!dbg.contains("1//nested-refresh"));
        assert!(!dbg.contains("h.p.s"));

        let encoded = serialize_agy_keyring_json(&env).expect("serialize nested");
        assert!(
            !encoded.contains('\n'),
            "must stay compact for Win32 blob limit"
        );
        let reparsed: Value = serde_json::from_str(&encoded).expect("valid json");
        assert_eq!(
            reparsed["token"]["access_token"],
            json!("ya29.nested-access")
        );
        assert_eq!(reparsed["token"]["token_type"], json!("Bearer"));
        assert_eq!(
            reparsed["token"]["refresh_token"],
            json!("1//nested-refresh")
        );
        assert_eq!(reparsed["token"]["expiry"], json!("2026-12-20T12:00:00Z"));
        assert_eq!(reparsed["token"]["custom_token_field"], json!(7));
        assert_eq!(reparsed["auth_method"], json!("oauth"));
        assert_eq!(reparsed["id_token"], json!("h.p.s"));
        assert_eq!(reparsed["custom_root_field"], json!("kept"));
    }

    #[test]
    fn flat_legacy_agy_json_falls_back_and_serializes_nested() {
        let flat = json!({
            "access_token": "flat-access",
            "refresh_token": "flat-refresh",
            "expiry": "2026-12-20T12:30:00Z",
            "auth_method": "consumer"
        })
        .to_string();

        let env = parse_agy_keyring_json(&flat).expect("parse flat legacy");
        let encoded = serialize_agy_keyring_json(&env).expect("serialize canonical nested");
        let val: Value = serde_json::from_str(&encoded).expect("valid json");
        assert_eq!(val["token"]["access_token"], json!("flat-access"));
        assert_eq!(val["token"]["refresh_token"], json!("flat-refresh"));
        assert_eq!(val["token"]["token_type"], json!("Bearer"));
        assert_eq!(val["auth_method"], json!("consumer"));
        assert!(val.get("access_token").is_none());
    }

    #[test]
    fn parse_agy_keyring_json_redacts_invalid_type_errors() {
        let bad = r#"{"token": {"access_token": "sk-secret-must-not-leak"}, "broken"#;
        let err = parse_agy_keyring_json(bad).expect_err("must fail");
        assert!(!err.to_string().contains("sk-secret-must-not-leak"));
        assert!(err.to_string().contains("line"));
    }

    #[test]
    fn serialize_agy_defaults_missing_or_empty_auth_method_and_preserves_enterprise() {
        let base_env = CredentialEnvelope {
            access_token: Some(SecretString::from("ya29.tok")),
            refresh_token: Some(SecretString::from("1//ref")),
            id_token: None,
            expiry: None,
            extra: Map::new(),
        };

        // Missing -> "consumer"
        let out: Value = serde_json::from_str(&serialize_agy_keyring_json(&base_env).expect("ser"))
            .expect("json");
        assert_eq!(out["auth_method"], json!("consumer"));

        // Null -> "consumer"
        let mut null_env = base_env.clone();
        null_env.extra.insert("auth_method".to_owned(), Value::Null);
        let out: Value = serde_json::from_str(&serialize_agy_keyring_json(&null_env).expect("ser"))
            .expect("json");
        assert_eq!(out["auth_method"], json!("consumer"));

        // Empty / whitespace -> "consumer"
        let mut ws_env = base_env.clone();
        ws_env.extra.insert("auth_method".to_owned(), json!("   "));
        let out: Value =
            serde_json::from_str(&serialize_agy_keyring_json(&ws_env).expect("ser")).expect("json");
        assert_eq!(out["auth_method"], json!("consumer"));

        // Existing non-empty -> preserved verbatim
        let mut ent_env = base_env;
        ent_env
            .extra
            .insert("auth_method".to_owned(), json!("enterprise"));
        let out: Value = serde_json::from_str(&serialize_agy_keyring_json(&ent_env).expect("ser"))
            .expect("json");
        assert_eq!(out["auth_method"], json!("enterprise"));
    }

    #[test]
    fn resolve_active_account_id_falls_back_to_id_token_email() {
        let mut env = CredentialEnvelope {
            access_token: Some(SecretString::from("ya29.tok")),
            refresh_token: Some(SecretString::from("1//ref")),
            id_token: None,
            expiry: None,
            extra: Map::new(),
        };
        assert_eq!(resolve_active_account_id(&env), None);

        env.extra
            .insert("id_token_email".to_owned(), json!("fallback@example.com"));
        assert_eq!(
            resolve_active_account_id(&env).map(|id| id.as_str().to_owned()),
            Some("fallback@example.com".to_owned())
        );
    }

    #[test]
    fn merge_unified_payload_swaps_token_and_email_but_keeps_opaque_fields() {
        let existing = json!({
            "auth_method": "consumer",
            "id_token_email": "old@example.com",
            "unified": {"scope": "keep-me"},
            "token": {"access_token": "old-at", "refresh_token": "old-rt", "token_type": "Bearer"}
        })
        .to_string();
        let legacy = json!({
            "auth_method": "consumer",
            "id_token": "legacy-id-token",
            "token": {"access_token": "new-at", "refresh_token": "new-rt", "token_type": "Bearer"}
        })
        .to_string();
        let account = AccountId::parse("new@example.com").expect("account id");

        let merged = merge_unified_payload(&existing, &legacy, &account).expect("merge");
        let out: Value = serde_json::from_str(&merged).expect("json");

        assert_eq!(out["id_token_email"], "new@example.com");
        assert_eq!(out["token"]["access_token"], "new-at");
        assert_eq!(out["token"]["refresh_token"], "new-rt");
        assert_eq!(out["unified"], json!({"scope": "keep-me"}));
        assert_eq!(out["auth_method"], "consumer");
        assert!(out.get("id_token").is_none());
    }

    #[test]
    fn merge_unified_payload_rejects_non_object_and_missing_token() {
        let account = AccountId::parse("a@example.com").expect("account id");
        assert!(merge_unified_payload("[]", "{}", &account).is_err());
        assert!(merge_unified_payload("{}", "{\"auth_method\":\"consumer\"}", &account).is_err());
        assert!(merge_unified_payload("not-json", "{}", &account).is_err());
    }

    #[test]
    fn unified_payload_resolves_account_from_id_token_email() {
        let raw = json!({
            "auth_method": "consumer",
            "id_token_email": "unified@example.com",
            "unified": {"x": 1},
            "token": {"access_token": "at", "refresh_token": "rt", "token_type": "Bearer"}
        })
        .to_string();
        let mut env = parse_agy_keyring_json(&raw).expect("parse unified");
        env.extra.remove(KEY_UNIFIED);
        assert!(!env.extra.contains_key(KEY_UNIFIED));
        assert_eq!(
            resolve_active_account_id(&env).map(|id| id.as_str().to_owned()),
            Some("unified@example.com".to_owned())
        );
    }

    #[test]
    fn default_store_enables_unified_entry_and_new_does_not() {
        assert!(AgyKeyringStore::default().unified.is_some());
        assert!(AgyKeyringStore::new("svc", "usr").unified.is_none());
        assert!(
            AgyKeyringStore::new("svc", "usr")
                .with_unified("svc-u", "usr-u")
                .unified
                .is_some()
        );
    }

    #[test]
    fn validate_oauth_url_enforces_https_or_loopback_http() {
        assert!(validate_oauth_url("https://accounts.google.com/o/oauth2/v2/auth").is_ok());
        assert!(validate_oauth_url("http://127.0.0.1:8080/auth").is_ok());
        assert!(validate_oauth_url("http://localhost:8080/auth").is_ok());
        assert!(validate_oauth_url("http://[::1]:8080/auth").is_ok());
        assert!(validate_oauth_url("http://evil.example.com/auth").is_err());
        assert!(validate_oauth_url("javascript:alert(1)").is_err());
        assert!(validate_oauth_url("file:///etc/passwd").is_err());
    }
}
