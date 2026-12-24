//! Safe OAuth token auto-refresh for Claude Code (`claude`) and `OpenAI` Codex (`codex`).
//!
//! Both providers use single-use rotating refresh tokens: calling the token endpoint
//! invalidates the previous refresh token. This module strictly disables HTTP retries
//! (`with_max_retries(0)`), never logs raw tokens or response bodies, and preserves all
//! existing [`CredentialEnvelope`] metadata fields.

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::core::{AppError, CredentialEnvelope, ProviderKind, RefreshError};
use crate::infra::http::{HttpClient, is_blocked_by_network, validate_https_or_loopback_url};
use crate::providers::claude::CLAUDE_REFRESH_EXPIRES_AT_KEY;

/// Production Anthropic Claude OAuth token endpoint.
pub const CLAUDE_OAUTH_TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";
/// Production Anthropic Claude Code public OAuth client identifier.
pub const CLAUDE_OAUTH_CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
/// Production `OpenAI` Codex OAuth token endpoint.
pub const CODEX_OAUTH_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
/// Production `OpenAI` Codex public OAuth client identifier.
pub const CODEX_OAUTH_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";

/// Environment variable overriding the Claude OAuth token endpoint URL.
pub const ENV_CLAUDE_OAUTH_TOKEN_URL: &str = "TOKSHIFT_CLAUDE_OAUTH_TOKEN_URL";
/// Environment variable overriding the Claude OAuth client ID.
pub const ENV_CLAUDE_OAUTH_CLIENT_ID: &str = "TOKSHIFT_CLAUDE_OAUTH_CLIENT_ID";
/// Environment variable overriding the Codex OAuth token endpoint URL.
pub const ENV_CODEX_OAUTH_TOKEN_URL: &str = "TOKSHIFT_CODEX_OAUTH_TOKEN_URL";
/// Environment variable overriding the Codex OAuth client ID.
pub const ENV_CODEX_OAUTH_CLIENT_ID: &str = "TOKSHIFT_CODEX_OAUTH_CLIENT_ID";

const DEFAULT_EXPIRES_IN_SECS: i64 = 3_600;
const MAX_EXPIRES_IN_SECS: i64 = 365 * 24 * 3_600;

/// Zero-retry OAuth refresh client for Claude Code (JSON body) and Codex (form body).
#[derive(Debug, Clone)]
pub struct OAuthTokenRefresher {
    provider: ProviderKind,
    http: HttpClient,
    token_url: String,
    client_id: String,
}

impl OAuthTokenRefresher {
    /// Builds a validated, zero-retry refresher for `provider`.
    pub fn new(provider: ProviderKind, token_url: &str, client_id: &str) -> Result<Self, AppError> {
        match provider {
            ProviderKind::Claude | ProviderKind::Codex => {}
            ProviderKind::Agy => {
                return Err(AppError::Unsupported(
                    "OAuthTokenRefresher only supports claude and codex".to_owned(),
                ));
            }
        }

        let validated_url = validate_https_or_loopback_url(token_url)?;
        let trimmed_client_id = client_id.trim();
        if trimmed_client_id.is_empty() {
            return Err(AppError::InvalidInput(
                "OAuth client_id must not be empty".to_owned(),
            ));
        }

        // CRITICAL: single-use rotating refresh tokens must NEVER be retried blindly.
        let http = HttpClient::new()?.with_max_retries(0);

        Ok(Self {
            provider,
            http,
            token_url: validated_url.into(),
            client_id: trimmed_client_id.to_owned(),
        })
    }

    /// Builds a Claude refresher targeting the production Anthropic OAuth endpoint.
    pub fn claude() -> Result<Self, AppError> {
        Self::new(
            ProviderKind::Claude,
            CLAUDE_OAUTH_TOKEN_URL,
            CLAUDE_OAUTH_CLIENT_ID,
        )
    }

    /// Builds a Codex refresher targeting the production `OpenAI` OAuth endpoint.
    pub fn codex() -> Result<Self, AppError> {
        Self::new(
            ProviderKind::Codex,
            CODEX_OAUTH_TOKEN_URL,
            CODEX_OAUTH_CLIENT_ID,
        )
    }

    /// Resolves a refresher from environment overrides.
    ///
    /// In isolated mode (`isolated == true`), returns `Ok(None)` unless the provider's
    /// explicit `TOKSHIFT_*_OAUTH_TOKEN_URL` override is set so isolated tests never
    /// contact production OAuth servers.
    pub fn from_env(provider: ProviderKind, isolated: bool) -> Result<Option<Self>, AppError> {
        let (url_var, client_var) = match provider {
            ProviderKind::Claude => (ENV_CLAUDE_OAUTH_TOKEN_URL, ENV_CLAUDE_OAUTH_CLIENT_ID),
            ProviderKind::Codex => (ENV_CODEX_OAUTH_TOKEN_URL, ENV_CODEX_OAUTH_CLIENT_ID),
            ProviderKind::Agy => {
                return Err(AppError::Unsupported(
                    "OAuthTokenRefresher only supports claude and codex".to_owned(),
                ));
            }
        };
        let token_url_env = std::env::var(url_var).ok();
        let client_id_env = std::env::var(client_var).ok();
        Self::from_env_values(
            provider,
            isolated,
            token_url_env.as_deref(),
            client_id_env.as_deref(),
        )
    }

    /// Pure env-value resolver supporting deterministic tests without mutating process env.
    pub(crate) fn from_env_values(
        provider: ProviderKind,
        isolated: bool,
        token_url_env: Option<&str>,
        client_id_env: Option<&str>,
    ) -> Result<Option<Self>, AppError> {
        let (default_url, default_client_id) = match provider {
            ProviderKind::Claude => (CLAUDE_OAUTH_TOKEN_URL, CLAUDE_OAUTH_CLIENT_ID),
            ProviderKind::Codex => (CODEX_OAUTH_TOKEN_URL, CODEX_OAUTH_CLIENT_ID),
            ProviderKind::Agy => {
                return Err(AppError::Unsupported(
                    "OAuthTokenRefresher only supports claude and codex".to_owned(),
                ));
            }
        };

        let explicit_url = token_url_env.map(str::trim).filter(|v| !v.is_empty());
        let token_url = match explicit_url {
            Some(url) => url,
            None if isolated => return Ok(None),
            None => default_url,
        };

        let client_id = client_id_env
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or(default_client_id);

        Self::new(provider, token_url, client_id).map(Some)
    }

    pub fn provider(&self) -> ProviderKind {
        self.provider
    }

    pub fn token_url(&self) -> &str {
        &self.token_url
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Executes a single, non-retried OAuth refresh POST and returns an updated
    /// [`CredentialEnvelope`] with all existing `extra` fields preserved.
    pub async fn refresh_async(
        &self,
        envelope: &CredentialEnvelope,
        now: DateTime<Utc>,
    ) -> Result<CredentialEnvelope, RefreshError> {
        let Some(refresh_token) = envelope
            .refresh_token
            .as_ref()
            .map(ExposeSecret::expose_secret)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(RefreshError::NeedsReauth {
                reason: "missing refresh token".to_owned(),
            });
        };

        let response = match self.provider {
            ProviderKind::Claude => {
                let payload = ClaudeRefreshRequest {
                    grant_type: "refresh_token",
                    refresh_token,
                    client_id: &self.client_id,
                };
                let json_body = Zeroizing::new(serde_json::to_string(&payload).map_err(|err| {
                    RefreshError::Transient {
                        reason: format!("failed to serialize claude refresh request: {err}"),
                    }
                })?);
                self.http
                    .post_json(&self.token_url, &json_body)
                    .await
                    .map_err(|err| RefreshError::Transient {
                        reason: err.to_string(),
                    })?
            }
            ProviderKind::Codex => {
                let form_body = Zeroizing::new(
                    url::form_urlencoded::Serializer::new(String::new())
                        .append_pair("grant_type", "refresh_token")
                        .append_pair("refresh_token", refresh_token)
                        .append_pair("client_id", &self.client_id)
                        .finish(),
                );
                self.http
                    .post_form(&self.token_url, &form_body)
                    .await
                    .map_err(|err| RefreshError::Transient {
                        reason: err.to_string(),
                    })?
            }
            ProviderKind::Agy => {
                return Err(RefreshError::Unsupported(
                    "OAuthTokenRefresher does not support agy".to_owned(),
                ));
            }
        };

        if !response.is_success() {
            return Err(classify_oauth_refresh_error(
                response.status,
                &response.body,
            ));
        }

        let token: OAuthTokenResponse =
            serde_json::from_str(&response.body).map_err(|err| RefreshError::Transient {
                reason: format!(
                    "invalid oauth token refresh response json (line {}, column {})",
                    err.line(),
                    err.column()
                ),
            })?;

        let access_token =
            non_empty_secret(token.access_token).ok_or_else(|| RefreshError::Transient {
                reason: "oauth token refresh response missing non-empty access_token".to_owned(),
            })?;

        let expires_in = token
            .expires_in
            .unwrap_or(DEFAULT_EXPIRES_IN_SECS)
            .clamp(0, MAX_EXPIRES_IN_SECS);

        let mut updated = envelope.clone();
        updated.access_token = Some(access_token);
        if let Some(rotated_refresh) = non_empty_secret(token.refresh_token) {
            updated.refresh_token = Some(rotated_refresh);
        }
        if let Some(rotated_id) = non_empty_secret(token.id_token) {
            updated.id_token = Some(rotated_id);
        }
        updated.expiry = Some(now + ChronoDuration::seconds(expires_in));
        if self.provider == ProviderKind::Claude
            && let Some(secs) = token.refresh_token_expires_in
        {
            let expires_at = now + ChronoDuration::seconds(secs.clamp(0, MAX_EXPIRES_IN_SECS));
            updated.extra.insert(
                CLAUDE_REFRESH_EXPIRES_AT_KEY.to_owned(),
                expires_at.timestamp_millis().into(),
            );
        }
        Ok(updated)
    }
}

#[derive(Serialize)]
struct ClaudeRefreshRequest<'a> {
    grant_type: &'static str,
    refresh_token: &'a str,
    client_id: &'a str,
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
    #[serde(default)]
    refresh_token_expires_in: Option<i64>,
}

fn non_empty_secret(raw: Option<String>) -> Option<SecretString> {
    raw.filter(|s| !s.trim().is_empty()).map(SecretString::from)
}

/// Classifies an OAuth token refresh HTTP error response into `NeedsReauth` vs `Transient`.
///
/// Never echoes raw response bodies or token values into error messages.
pub fn classify_oauth_refresh_error(status: u16, body: &str) -> RefreshError {
    const PERMANENT_AUTH_CODES: [&str; 7] = [
        "invalid_grant",
        "invalid_token",
        "unauthorized_client",
        "expired_token",
        "access_denied",
        "invalid_client",
        "revoked",
    ];

    if is_blocked_by_network(status, body) {
        return RefreshError::Transient {
            reason:
                "the connection was blocked (HTTP 403); check your network or VPN and try again"
                    .to_owned(),
        };
    }

    let structured_code = extract_oauth_error_code(body);
    let body_lower = body.to_ascii_lowercase();
    let matched_permanent = structured_code
        .as_deref()
        .and_then(|code| PERMANENT_AUTH_CODES.iter().copied().find(|c| *c == code))
        .or_else(|| {
            PERMANENT_AUTH_CODES
                .iter()
                .copied()
                .find(|kw| body_lower.contains(kw))
        });

    if matches!(status, 400 | 401 | 403)
        && let Some(label) = matched_permanent
    {
        return RefreshError::NeedsReauth {
            reason: format!("oauth rejected token ({status}: {label})"),
        };
    }

    if status == 401 || status == 403 {
        return RefreshError::NeedsReauth {
            reason: format!("oauth authentication failed (HTTP {status})"),
        };
    }

    if status == 429 {
        return RefreshError::Transient {
            reason: "the sign-in server is rate limiting requests; try again in a few minutes"
                .to_owned(),
        };
    }

    RefreshError::Transient {
        reason: format!("oauth token endpoint returned HTTP {status}"),
    }
}

fn extract_oauth_error_code(body: &str) -> Option<String> {
    let parsed = serde_json::from_str::<Value>(body).ok()?;
    let error_field = parsed.get("error")?;
    match error_field {
        Value::String(code) => Some(code.trim().to_ascii_lowercase()),
        Value::Object(obj) => obj
            .get("code")
            .or_else(|| obj.get("type"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase()),
        _ => None,
    }
    .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use chrono::TimeZone;
    use serde_json::{Map, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    async fn mock_token_server(
        status: u16,
        body: &str,
    ) -> (String, Arc<Mutex<String>>, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let captured = Arc::new(Mutex::new(String::new()));
        let captured_srv = Arc::clone(&captured);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let body = body.to_owned();

        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0_u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                {
                    let mut guard = captured_srv.lock().expect("lock");
                    if guard.is_empty() {
                        *guard = String::from_utf8_lossy(&buf[..n]).into_owned();
                    }
                }
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });

        (format!("http://{addr}/oauth/token"), captured, hits)
    }

    fn sample_now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0)
            .single()
            .expect("now")
    }

    #[tokio::test]
    async fn claude_json_refresh_rotates_tokens_and_preserves_extra() {
        let resp_body = json!({
            "access_token": "sk-ant-oat01-NEW-ACCESS",
            "refresh_token": "sk-ant-ort01-NEW-REFRESH",
            "expires_in": 28_800
        })
        .to_string();
        let (url, captured, hits) = mock_token_server(200, &resp_body).await;

        let refresher =
            OAuthTokenRefresher::new(ProviderKind::Claude, &url, CLAUDE_OAUTH_CLIENT_ID)
                .expect("refresher");

        let mut extra = Map::new();
        extra.insert("subscriptionType".to_owned(), json!("max"));
        extra.insert(
            "scopes".to_owned(),
            json!(["user:inference", "user:profile"]),
        );
        let original = CredentialEnvelope {
            access_token: Some(SecretString::from("sk-ant-oat01-OLD-ACCESS")),
            refresh_token: Some(SecretString::from("sk-ant-ort01-OLD-REFRESH")),
            id_token: None,
            expiry: Some(sample_now() - ChronoDuration::hours(1)),
            extra,
        };

        let updated = refresher
            .refresh_async(&original, sample_now())
            .await
            .expect("refresh succeeds");

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            updated
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("sk-ant-oat01-NEW-ACCESS")
        );
        assert_eq!(
            updated
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("sk-ant-ort01-NEW-REFRESH")
        );
        assert_eq!(
            updated.expiry,
            Some(sample_now() + ChronoDuration::seconds(28_800))
        );
        assert_eq!(updated.extra.get("subscriptionType"), Some(&json!("max")));
        assert_eq!(
            updated.extra.get("scopes"),
            Some(&json!(["user:inference", "user:profile"]))
        );

        let raw_req = captured.lock().expect("lock").clone();
        let (headers, body) = raw_req.split_once("\r\n\r\n").expect("http split");
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("content-type: application/json")
        );
        let sent: Value = serde_json::from_str(body).expect("valid json body");
        assert_eq!(sent["grant_type"], "refresh_token");
        assert_eq!(sent["refresh_token"], "sk-ant-ort01-OLD-REFRESH");
        assert_eq!(sent["client_id"], CLAUDE_OAUTH_CLIENT_ID);
    }

    #[tokio::test]
    async fn claude_refresh_preserves_prior_refresh_token_and_defaults_expiry_when_omitted() {
        let resp_body = json!({
            "access_token": "sk-ant-oat01-ONLY-ACCESS"
        })
        .to_string();
        let (url, _, _) = mock_token_server(200, &resp_body).await;
        let refresher =
            OAuthTokenRefresher::new(ProviderKind::Claude, &url, CLAUDE_OAUTH_CLIENT_ID)
                .expect("refresher");

        let original = CredentialEnvelope {
            access_token: Some(SecretString::from("old-at")),
            refresh_token: Some(SecretString::from("keep-this-rt")),
            id_token: Some(SecretString::from("keep-this-id")),
            expiry: None,
            extra: Map::new(),
        };

        let updated = refresher
            .refresh_async(&original, sample_now())
            .await
            .expect("refresh succeeds");
        assert_eq!(
            updated
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("keep-this-rt")
        );
        assert_eq!(
            updated.id_token.as_ref().map(ExposeSecret::expose_secret),
            Some("keep-this-id")
        );
        assert_eq!(
            updated.expiry,
            Some(sample_now() + ChronoDuration::seconds(DEFAULT_EXPIRES_IN_SECS))
        );
    }

    #[tokio::test]
    async fn codex_form_refresh_rotates_access_refresh_and_id_token() {
        let resp_body = json!({
            "access_token": "ey-codex-new-access",
            "refresh_token": "rt-codex-new-refresh",
            "id_token": "ey-codex-new-id",
            "expires_in": 7_200
        })
        .to_string();
        let (url, captured, hits) = mock_token_server(200, &resp_body).await;

        let refresher = OAuthTokenRefresher::new(ProviderKind::Codex, &url, CODEX_OAUTH_CLIENT_ID)
            .expect("refresher");

        let mut extra = Map::new();
        extra.insert("auth_mode".to_owned(), json!("chatgpt"));
        extra.insert("account_id".to_owned(), json!("acct-codex-1"));
        let original = CredentialEnvelope {
            access_token: Some(SecretString::from("ey-codex-old-access")),
            refresh_token: Some(SecretString::from("rt-codex-old+slash/token=")),
            id_token: Some(SecretString::from("ey-codex-old-id")),
            expiry: Some(sample_now() - ChronoDuration::minutes(5)),
            extra,
        };

        let updated = refresher
            .refresh_async(&original, sample_now())
            .await
            .expect("refresh succeeds");

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            updated
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("ey-codex-new-access")
        );
        assert_eq!(
            updated
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("rt-codex-new-refresh")
        );
        assert_eq!(
            updated.id_token.as_ref().map(ExposeSecret::expose_secret),
            Some("ey-codex-new-id")
        );
        assert_eq!(
            updated.expiry,
            Some(sample_now() + ChronoDuration::seconds(7_200))
        );
        assert_eq!(
            updated.extra.get("account_id"),
            Some(&json!("acct-codex-1"))
        );

        let raw_req = captured.lock().expect("lock").clone();
        let (headers, body) = raw_req.split_once("\r\n\r\n").expect("http split");
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("content-type: application/x-www-form-urlencoded")
        );
        let parsed_form: std::collections::HashMap<String, String> =
            url::form_urlencoded::parse(body.as_bytes())
                .into_owned()
                .collect();
        assert_eq!(
            parsed_form.get("grant_type").map(String::as_str),
            Some("refresh_token")
        );
        assert_eq!(
            parsed_form.get("refresh_token").map(String::as_str),
            Some("rt-codex-old+slash/token=")
        );
        assert_eq!(
            parsed_form.get("client_id").map(String::as_str),
            Some(CODEX_OAUTH_CLIENT_ID)
        );
    }

    #[tokio::test]
    async fn refresh_performs_strictly_zero_retries_on_500_and_429() {
        for status in [500_u16, 429_u16] {
            let (url, _, hits) = mock_token_server(status, r#"{"error":"server_error"}"#).await;
            let refresher =
                OAuthTokenRefresher::new(ProviderKind::Claude, &url, CLAUDE_OAUTH_CLIENT_ID)
                    .expect("refresher");
            let env = CredentialEnvelope {
                refresh_token: Some(SecretString::from("rt-single-use-secret")),
                ..CredentialEnvelope::default()
            };

            let err = refresher
                .refresh_async(&env, sample_now())
                .await
                .expect_err("must fail transiently");
            assert!(
                matches!(err, RefreshError::Transient { .. }),
                "status {status}: got {err:?}"
            );
            assert_eq!(
                hits.load(Ordering::SeqCst),
                1,
                "rotating refresh token POST must NEVER retry on HTTP {status}"
            );
        }
    }

    #[tokio::test]
    async fn missing_or_blank_refresh_token_returns_needs_reauth_without_http() {
        let (url, _, hits) = mock_token_server(200, r#"{"access_token":"x"}"#).await;
        let refresher =
            OAuthTokenRefresher::new(ProviderKind::Claude, &url, CLAUDE_OAUTH_CLIENT_ID)
                .expect("refresher");

        for env in [
            CredentialEnvelope::default(),
            CredentialEnvelope {
                refresh_token: Some(SecretString::from("   \t\n ")),
                ..CredentialEnvelope::default()
            },
        ] {
            let err = refresher
                .refresh_async(&env, sample_now())
                .await
                .expect_err("missing refresh token must fail");
            assert!(matches!(err, RefreshError::NeedsReauth { .. }));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn invalid_json_or_missing_access_token_returns_transient_without_leaking_body() {
        let secret_marker = "SECRET_LEAK_GUARD_999";
        for body in [
            format!("not-json-{secret_marker}"),
            format!(r#"{{"refresh_token":"{secret_marker}"}}"#),
            r#"{"access_token":"   "}"#.to_owned(),
        ] {
            let (url, _, _) = mock_token_server(200, &body).await;
            let refresher =
                OAuthTokenRefresher::new(ProviderKind::Codex, &url, CODEX_OAUTH_CLIENT_ID)
                    .expect("refresher");
            let env = CredentialEnvelope {
                refresh_token: Some(SecretString::from("rt-secret")),
                ..CredentialEnvelope::default()
            };
            let err = refresher
                .refresh_async(&env, sample_now())
                .await
                .expect_err("must fail transiently");
            match err {
                RefreshError::Transient { reason } => {
                    assert!(!reason.contains(secret_marker));
                    assert!(!reason.contains("rt-secret"));
                }
                other => panic!("expected Transient, got {other:?}"),
            }
        }
    }

    #[test]
    fn classify_oauth_refresh_error_covers_permanent_and_transient_cases() {
        let secret_marker = "sk-ant-SUPER-SECRET";
        for (status, body, expected_code) in [
            (
                400_u16,
                format!(r#"{{"error":"invalid_grant","error_description":"{secret_marker}"}}"#),
                "invalid_grant",
            ),
            (
                400,
                r#"{"error":"invalid_token"}"#.to_owned(),
                "invalid_token",
            ),
            (
                401,
                r#"{"error":"unauthorized_client"}"#.to_owned(),
                "unauthorized_client",
            ),
            (
                400,
                r#"{"error":{"type":"authentication_error","code":"expired_token"}}"#.to_owned(),
                "expired_token",
            ),
            (
                403,
                r#"{"error":"access_denied"}"#.to_owned(),
                "access_denied",
            ),
        ] {
            let err = classify_oauth_refresh_error(status, &body);
            match err {
                RefreshError::NeedsReauth { reason } => {
                    assert!(reason.contains(expected_code), "{reason}");
                    assert!(!reason.contains(secret_marker));
                }
                other => panic!("expected NeedsReauth for {expected_code}, got {other:?}"),
            }
        }

        assert!(matches!(
            classify_oauth_refresh_error(401, "{}"),
            RefreshError::NeedsReauth { .. }
        ));
        assert!(matches!(
            classify_oauth_refresh_error(403, "{}"),
            RefreshError::NeedsReauth { .. }
        ));
        // A firewall page says nothing about the account, so it must not ask to sign in again.
        assert!(matches!(
            classify_oauth_refresh_error(403, "<!DOCTYPE html><title>access_denied</title>"),
            RefreshError::Transient { .. }
        ));
        assert!(matches!(
            classify_oauth_refresh_error(429, r#"{"error":"rate_limit"}"#),
            RefreshError::Transient { .. }
        ));
        assert!(matches!(
            classify_oauth_refresh_error(500, "internal server error"),
            RefreshError::Transient { .. }
        ));
        assert!(matches!(
            classify_oauth_refresh_error(503, "invalid_grant"),
            RefreshError::Transient { .. }
        ));
    }

    #[test]
    fn new_rejects_invalid_urls_empty_client_id_and_agy_provider() {
        assert!(
            OAuthTokenRefresher::new(ProviderKind::Claude, "http://evil.example.com/token", "cid")
                .is_err()
        );
        assert!(
            OAuthTokenRefresher::new(
                ProviderKind::Codex,
                "https://user:pass@auth.openai.com/oauth/token",
                "cid"
            )
            .is_err()
        );
        assert!(
            OAuthTokenRefresher::new(
                ProviderKind::Claude,
                "https://platform.claude.com/v1/oauth/token",
                "   "
            )
            .is_err()
        );
        assert!(
            OAuthTokenRefresher::new(
                ProviderKind::Agy,
                "https://platform.claude.com/v1/oauth/token",
                "cid"
            )
            .is_err()
        );
        assert!(OAuthTokenRefresher::claude().is_ok());
        assert!(OAuthTokenRefresher::codex().is_ok());
    }

    #[test]
    fn from_env_values_respects_isolated_mode() {
        assert!(
            OAuthTokenRefresher::from_env_values(ProviderKind::Claude, true, None, None)
                .expect("isolated ok")
                .is_none()
        );
        assert!(
            OAuthTokenRefresher::from_env_values(ProviderKind::Codex, true, Some("   "), None)
                .expect("isolated blank ok")
                .is_none()
        );
        let isolated_override = OAuthTokenRefresher::from_env_values(
            ProviderKind::Claude,
            true,
            Some("http://127.0.0.1:9999/token"),
            Some("custom-client"),
        )
        .expect("override ok")
        .expect("refresher constructed");
        assert_eq!(isolated_override.token_url(), "http://127.0.0.1:9999/token");
        assert_eq!(isolated_override.client_id(), "custom-client");

        let prod_default =
            OAuthTokenRefresher::from_env_values(ProviderKind::Codex, false, None, None)
                .expect("prod ok")
                .expect("prod refresher");
        assert_eq!(prod_default.token_url(), CODEX_OAUTH_TOKEN_URL);
        assert_eq!(prod_default.client_id(), CODEX_OAUTH_CLIENT_ID);
    }
}
