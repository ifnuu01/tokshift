//! Antigravity (`agy`) provider implementation: OS keyring store, Google OAuth 2.0
//! PKCE S256 client, HTML-escaped local callback server, and JWT `id_token` decoder.

use std::time::Duration;

use aes_gcm::aead::OsRng;
use aes_gcm::aead::rand_core::RngCore;
use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use chrono::Utc;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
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

pub const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";

pub const OAUTH_CALLBACK_PORT_START: u16 = 19876;
pub const OAUTH_CALLBACK_PORT_END: u16 = 19950;
pub const OAUTH_CALLBACK_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_CALLBACK_REQUEST_BYTES: usize = 16 * 1024;
const DEFAULT_EXPIRES_IN_SECS: i64 = 3_600;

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
}

impl Default for AgyKeyringStore {
    fn default() -> Self {
        Self::new(AGY_KEYRING_SERVICE, AGY_KEYRING_USER)
    }
}

impl AgyKeyringStore {
    pub fn new(service: impl Into<String>, user: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            user: user.into(),
        }
    }

    fn entry(&self) -> Result<keyring::Entry, AppError> {
        keyring::Entry::new(&self.service, &self.user)
            .map_err(|err| AppError::Keyring(format!("failed to open agy keyring entry: {err}")))
    }
}

impl CredentialStore for AgyKeyringStore {
    fn read_active(&self, provider: ProviderKind) -> Result<Option<ActiveCredential>, AppError> {
        if provider != ProviderKind::Agy {
            return Err(AppError::Unsupported(format!(
                "AgyKeyringStore does not support provider {provider}"
            )));
        }

        let entry = self.entry()?;
        let raw = match entry.get_password() {
            Ok(text) => text,
            Err(keyring::Error::NoEntry) => return Ok(None),
            Err(err) => {
                return Err(AppError::Keyring(format!(
                    "failed to read agy credential from keyring: {err}"
                )));
            }
        };

        let envelope: CredentialEnvelope = serde_json::from_str(&raw).map_err(|err| {
            AppError::VaultCorrupt(format!("invalid agy keyring credential json: {err}"))
        })?;

        let account_id = envelope
            .id_token
            .as_ref()
            .and_then(|tok| decode_jwt_email(tok.expose_secret()))
            .and_then(|email| AccountId::parse(&email).ok());

        Ok(Some(ActiveCredential {
            account_id,
            envelope,
        }))
    }

    fn write_active(
        &self,
        provider: ProviderKind,
        _account_id: &AccountId,
        envelope: &CredentialEnvelope,
    ) -> Result<(), AppError> {
        if provider != ProviderKind::Agy {
            return Err(AppError::Unsupported(format!(
                "AgyKeyringStore does not support provider {provider}"
            )));
        }

        let encoded = serde_json::to_string(envelope)?;
        let entry = self.entry()?;
        entry.set_password(&encoded).map_err(|err| {
            AppError::Keyring(format!("failed to write agy credential to keyring: {err}"))
        })
    }
}

/// Ensures `auth_method: "consumer"` is populated ONLY when creating a new OAuth envelope.
pub fn ensure_default_auth_method(envelope: &mut CredentialEnvelope) {
    envelope
        .extra
        .entry("auth_method".to_owned())
        .or_insert_with(|| serde_json::Value::String("consumer".to_owned()));
}

/// Safely extracts the `email` claim from a JWT `id_token` without panics.
pub fn decode_jwt_email(id_token: &str) -> Option<String> {
    let mut parts = id_token.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _signature = parts.next()?;
    if payload_b64.is_empty() {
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
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    if a_bytes.len() != b_bytes.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a_bytes.iter().zip(b_bytes.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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
        let mut url = Url::parse(&self.endpoints.auth_url)
            .map_err(|err| AppError::InvalidInput(format!("invalid auth_url: {err}")))?;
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
                reason: format!("invalid token refresh response json: {err}"),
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
            });
        }

        let token: TokenResponse = serde_json::from_str(&response.body)
            .map_err(|err| AppError::Transient(format!("invalid token exchange json: {err}")))?;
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
        serde_json::from_str(&response.body)
            .map_err(|err| AppError::Transient(format!("invalid userinfo json: {err}")))
    }

    /// Executes the interactive PKCE browser OAuth flow with local callback server.
    pub async fn browser_login(&self) -> Result<(AccountId, CredentialEnvelope), AppError> {
        let listener = bind_callback_listener().await?;
        let port = listener.local_addr()?.port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");
        let pkce = generate_pkce();
        let state = generate_csrf_state();
        let auth_url = self.build_auth_url(&redirect_uri, &state, &pkce.challenge)?;

        if let Err(err) = open::that(&auth_url) {
            tracing::warn!(error = %err, "failed to launch browser automatically");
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

/// Waits for a single OAuth callback request with timeout, CSRF check, and XSS escaping.
pub async fn await_oauth_callback(
    listener: &TcpListener,
    expected_state: &str,
    timeout: Duration,
) -> Result<String, AppError> {
    let accept_result = tokio::time::timeout(timeout, listener.accept())
        .await
        .map_err(|_| AppError::Transient("oauth callback timed out".to_owned()))?;
    let (mut stream, _addr) = accept_result?;
    handle_callback_stream(&mut stream, expected_state).await
}

/// Processes a single HTTP callback connection against `expected_state`.
pub async fn handle_callback_stream(
    stream: &mut TcpStream,
    expected_state: &str,
) -> Result<String, AppError> {
    let mut buf = vec![0_u8; MAX_CALLBACK_REQUEST_BYTES];
    let n = stream.read(&mut buf).await?;
    let raw_req = String::from_utf8_lossy(buf.get(..n).unwrap_or_default());
    let target = raw_req
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");

    let parsed = Url::parse(&format!("http://127.0.0.1{target}"))
        .map_err(|err| AppError::InvalidInput(format!("malformed callback URL: {err}")))?;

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
            "CSRF state validation failed. Please retry login from agy-switch.",
        );
        send_html_response(stream, "403 Forbidden", &html).await?;
        return Err(AppError::AuthRequired(
            "oauth callback CSRF state mismatch".to_owned(),
        ));
    }

    if let Some(err_param) = error {
        let html = render_callback_html(
            "Authentication Failed",
            &format!("Provider returned error: {err_param}"),
        );
        send_html_response(stream, "400 Bad Request", &html).await?;
        return Err(AppError::AuthRequired(format!(
            "oauth provider returned error: {}",
            escape_html(&err_param)
        )));
    }

    let Some(auth_code) = code.filter(|c| !c.is_empty()) else {
        let html = render_callback_html(
            "Authentication Failed",
            "Authorization code is missing from callback.",
        );
        send_html_response(stream, "400 Bad Request", &html).await?;
        return Err(AppError::AuthRequired(
            "oauth callback missing authorization code".to_owned(),
        ));
    };

    let html = render_callback_html(
        "Login Successful",
        "You may close this browser window and return to agy-switch.",
    );
    send_html_response(stream, "200 OK", &html).await?;
    Ok(auth_code)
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
