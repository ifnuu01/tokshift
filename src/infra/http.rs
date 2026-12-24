//! Pooled HTTP client with explicit timeouts and bounded retries for transient failures.
//!
//! Never retries HTTP 400/401/403 (such as `invalid_grant` or `invalid_client`)
//! and never logs tokens, `Authorization` headers, or `client_secret` values.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use reqwest::header::CONTENT_TYPE;
use secrecy::{ExposeSecret, SecretString};
use url::{Host, Url};

use crate::core::AppError;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
pub const MAX_RETRIES: u32 = 2;
pub const DEFAULT_RETRY_BASE_DELAY: Duration = Duration::from_millis(200);
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024; // 1 MiB safety cap

/// Minimal HTTP response snapshot returned by [`HttpClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

impl HttpResponse {
    /// Returns `true` for 2xx status codes.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Reusable async HTTP client backed by a single pooled `reqwest::Client`.
#[derive(Debug, Clone)]
pub struct HttpClient {
    inner: reqwest::Client,
    max_retries: u32,
    retry_base_delay: Duration,
}

impl HttpClient {
    /// Builds a new pooled client with the crate's standard timeouts and user agent.
    pub fn new() -> Result<Self, AppError> {
        let inner = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!(
                env!("CARGO_PKG_NAME"),
                "/",
                env!("CARGO_PKG_VERSION")
            ))
            .build()
            .map_err(|err| AppError::Transient(format!("failed to build http client: {err}")))?;

        Ok(Self {
            inner,
            max_retries: MAX_RETRIES,
            retry_base_delay: DEFAULT_RETRY_BASE_DELAY,
        })
    }

    /// Overrides the exponential backoff base delay (useful for fast mock tests).
    #[must_use]
    pub fn with_retry_base_delay(mut self, delay: Duration) -> Self {
        self.retry_base_delay = delay;
        self
    }

    /// Overrides the maximum retry count (capped to keep retries bounded).
    #[must_use]
    pub fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries.min(MAX_RETRIES);
        self
    }

    /// Returns the configured maximum retry count.
    pub fn max_retries(&self) -> u32 {
        self.max_retries
    }

    /// Returns the configured exponential backoff base delay.
    pub fn retry_base_delay(&self) -> Duration {
        self.retry_base_delay
    }

    /// Sends an `application/x-www-form-urlencoded` POST request with bounded retry
    /// strictly on transient network errors, HTTP 429, or HTTP 5xx.
    pub async fn post_form(&self, url: &str, form_body: &str) -> Result<HttpResponse, AppError> {
        self.execute_with_retry("POST", url, || {
            self.inner
                .post(url)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(form_body.to_owned())
        })
        .await
    }

    /// Sends an `application/json` POST request with bounded retry strictly on
    /// transient network errors, HTTP 429, or HTTP 5xx.
    pub async fn post_json(&self, url: &str, json_body: &str) -> Result<HttpResponse, AppError> {
        self.execute_with_retry("POST", url, || {
            self.inner
                .post(url)
                .header(CONTENT_TYPE, "application/json")
                .body(json_body.to_owned())
        })
        .await
    }

    /// Sends an unauthenticated GET request with bounded retry strictly on
    /// transient network errors, HTTP 429, or HTTP 5xx.
    pub async fn get(&self, url: &str) -> Result<HttpResponse, AppError> {
        self.execute_with_retry("GET", url, || self.inner.get(url))
            .await
    }

    /// Sends an authenticated GET request with a `Bearer` token header and bounded retry.
    pub async fn get_bearer(
        &self,
        url: &str,
        bearer_token: &SecretString,
    ) -> Result<HttpResponse, AppError> {
        self.execute_with_retry("GET", url, || {
            self.inner
                .get(url)
                .bearer_auth(bearer_token.expose_secret())
        })
        .await
    }

    /// Sends an authenticated GET with a `Bearer` token plus extra non-secret headers.
    ///
    /// Retries follow the client's configured bound (use `with_max_retries(0)` to disable).
    pub async fn get_bearer_with_headers(
        &self,
        url: &str,
        bearer_token: &SecretString,
        headers: &[(&str, &str)],
    ) -> Result<HttpResponse, AppError> {
        self.execute_with_retry("GET", url, || {
            let mut req = self
                .inner
                .get(url)
                .bearer_auth(bearer_token.expose_secret());
            for (name, value) in headers {
                req = req.header(*name, *value);
            }
            req
        })
        .await
    }

    async fn execute_with_retry<F>(
        &self,
        method: &str,
        url: &str,
        build_request: F,
    ) -> Result<HttpResponse, AppError>
    where
        F: Fn() -> reqwest::RequestBuilder,
    {
        let mut attempt = 0_u32;
        let log_target = strip_url_query(url);

        loop {
            let result = build_request().send().await;
            match result {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let body = read_bounded_text(resp).await?;

                    if is_retryable_status(status) && attempt < self.max_retries {
                        let delay = self.backoff_delay(attempt);
                        attempt += 1;
                        tracing::warn!(
                            method,
                            target = %log_target,
                            status,
                            attempt,
                            delay_ms = delay.as_millis(),
                            "transient http status, retrying"
                        );
                        tokio::time::sleep(delay).await;
                        continue;
                    }

                    return Ok(HttpResponse { status, body });
                }
                Err(err) => {
                    if is_retryable_error(&err) && attempt < self.max_retries {
                        let delay = self.backoff_delay(attempt);
                        attempt += 1;
                        tracing::warn!(
                            method,
                            target = %log_target,
                            attempt,
                            delay_ms = delay.as_millis(),
                            timeout = err.is_timeout(),
                            connect = err.is_connect(),
                            "transient http transport error, retrying"
                        );
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Err(AppError::Transient(format!(
                        "http {method} {log_target} failed: {}",
                        describe_reqwest_error(&err)
                    )));
                }
            }
        }
    }

    fn backoff_delay(&self, attempt: u32) -> Duration {
        let factor = 1_u32.checked_shl(attempt.min(4)).unwrap_or(16);
        self.retry_base_delay.saturating_mul(factor)
    }
}

/// Whether a refusal is a web page from a firewall or VPN block rather than the API's answer.
pub fn is_blocked_by_network(status: u16, body: &str) -> bool {
    status == 403 && body.trim_start().starts_with('<')
}

/// Only HTTP 429 and 5xx are retryable. 400/401/403 are never retried.
pub fn is_retryable_status(status: u16) -> bool {
    status == 429 || (500..600).contains(&status)
}

fn is_retryable_error(err: &reqwest::Error) -> bool {
    err.is_timeout() || err.is_connect() || err.is_request()
}

fn describe_reqwest_error(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "request timed out"
    } else if err.is_connect() {
        "connection failed"
    } else if err.is_request() {
        "request transport error"
    } else if err.is_body() {
        "response body error"
    } else {
        "unexpected http error"
    }
}

/// Validates that a URL uses `https://` for remote hosts, or `http://` strictly
/// on loopback hosts (`127.0.0.1`, `localhost`, `[::1]`) for local mock testing.
///
/// Rejects empty strings, whitespace/control characters, embedded userinfo,
/// missing hosts, non-loopback `http://` URLs, and unsupported schemes.
pub fn validate_https_or_loopback_url(raw: &str) -> Result<Url, AppError> {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AppError::InvalidInput(
            "URL must not be empty or contain whitespace/control characters".to_owned(),
        ));
    }

    let url =
        Url::parse(raw).map_err(|err| AppError::InvalidInput(format!("invalid URL: {err}")))?;

    if !url.username().is_empty() || url.password().is_some() {
        return Err(AppError::InvalidInput(
            "URL must not contain embedded userinfo credentials".to_owned(),
        ));
    }

    match url.scheme() {
        "https" => {
            if url.host().is_none() {
                return Err(AppError::InvalidInput(
                    "https:// URL must include a valid host".to_owned(),
                ));
            }
            Ok(url)
        }
        "http" => {
            let is_loopback = matches!(
                url.host(),
                Some(Host::Domain(host)) if host.eq_ignore_ascii_case("localhost")
            ) || matches!(
                url.host(),
                Some(Host::Ipv4(ip)) if ip == Ipv4Addr::LOCALHOST
            ) || matches!(
                url.host(),
                Some(Host::Ipv6(ip)) if ip == Ipv6Addr::LOCALHOST
            );
            if is_loopback {
                Ok(url)
            } else {
                Err(AppError::InvalidInput(
                    "insecure http:// URL rejected for non-loopback host".to_owned(),
                ))
            }
        }
        other => Err(AppError::InvalidInput(format!(
            "unsupported URL scheme: {other:?}"
        ))),
    }
}

/// Strips embedded userinfo (`user:pass@`), `?query`, and `#fragment` from a URL
/// so secrets never appear in logs or error messages.
pub fn strip_url_query(raw: &str) -> String {
    if let Ok(mut parsed) = Url::parse(raw) {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        parsed.set_query(None);
        parsed.set_fragment(None);
        return parsed.into();
    }

    let without_qf = raw.split(['?', '#']).next().unwrap_or(raw);
    if let Some((scheme, rest)) = without_qf.split_once("://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if let Some((_, host_port)) = authority.rsplit_once('@') {
            return format!("{scheme}://{host_port}{path}");
        }
    }
    without_qf.to_owned()
}

async fn read_bounded_text(mut resp: reqwest::Response) -> Result<String, AppError> {
    if let Some(len) = resp.content_length()
        && usize::try_from(len).is_ok_and(|n| n > MAX_RESPONSE_BYTES)
    {
        return Err(AppError::Transient(format!(
            "http response exceeded {MAX_RESPONSE_BYTES} bytes limit"
        )));
    }

    let initial_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(MAX_RESPONSE_BYTES));
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        AppError::Transient(format!(
            "failed to read response body: {}",
            describe_reqwest_error(&err)
        ))
    })? {
        if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(AppError::Transient(format!(
                "http response exceeded {MAX_RESPONSE_BYTES} bytes limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retryable_status_excludes_auth_client_errors() {
        assert!(!is_retryable_status(200));
        assert!(!is_retryable_status(400));
        assert!(!is_retryable_status(401));
        assert!(!is_retryable_status(403));
        assert!(!is_retryable_status(404));
        assert!(is_retryable_status(429));
        assert!(is_retryable_status(500));
        assert!(is_retryable_status(502));
        assert!(is_retryable_status(503));
        assert!(is_retryable_status(504));
    }

    #[test]
    fn strip_url_query_drops_sensitive_params() {
        assert_eq!(
            strip_url_query("https://oauth2.googleapis.com/token?code=secret&state=abc"),
            "https://oauth2.googleapis.com/token"
        );
        assert_eq!(
            strip_url_query("https://user:supersecret@api.example.com/v1/usage?tok=1#frag"),
            "https://api.example.com/v1/usage"
        );
        assert_eq!(
            strip_url_query("https://useronly@api.example.com/v1#access_token=abc"),
            "https://api.example.com/v1"
        );
        assert_eq!(
            strip_url_query("https://user:pass@bad host:9999/path?secret=1#frag"),
            "https://bad host:9999/path"
        );
        assert_eq!(
            strip_url_query("not a url/with/@email?token=secret#frag"),
            "not a url/with/@email"
        );
    }

    #[test]
    fn validate_https_or_loopback_url_enforces_strict_policy() {
        assert!(validate_https_or_loopback_url("https://api.anthropic.com").is_ok());
        assert!(validate_https_or_loopback_url("https://chatgpt.com/backend-api").is_ok());
        assert!(validate_https_or_loopback_url("http://127.0.0.1:8080/api").is_ok());
        assert!(validate_https_or_loopback_url("http://localhost:8080/api").is_ok());
        assert!(validate_https_or_loopback_url("http://LOCALHOST:8080/api").is_ok());
        assert!(validate_https_or_loopback_url("http://[::1]:8080/api").is_ok());

        for invalid in [
            "",
            "   ",
            "https://api.example.com\r\nX-Injected: 1",
            "https://api.example.com/path with space",
            "https://api.example.com/\tbad",
            "https://user:pass@api.example.com",
            "https://user@api.example.com",
            "http://evil.example.com/api",
            "http://0.0.0.0:8080/api",
            "http://169.254.169.254/latest/meta-data",
            "http://127.0.0.1.evil.com/api",
            "http://user:pass@127.0.0.1:8080/api",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "ftp://example.com/file",
            "https://",
        ] {
            assert!(
                validate_https_or_loopback_url(invalid).is_err(),
                "expected rejection for {invalid:?}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_chunked_oversized_response_without_content_length() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut req_buf = [0_u8; 1024];
                let _ = socket.read(&mut req_buf).await;
                let headers = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Type: text/plain\r\n",
                    "Transfer-Encoding: chunked\r\n",
                    "Connection: close\r\n\r\n"
                );
                if socket.write_all(headers.as_bytes()).await.is_err() {
                    return;
                }
                let chunk = vec![b'a'; 64 * 1024];
                let chunk_header = format!("{:x}\r\n", chunk.len());
                // Send 17 * 64 KiB = 1 MiB + 64 KiB > MAX_RESPONSE_BYTES.
                for _ in 0..17 {
                    if socket.write_all(chunk_header.as_bytes()).await.is_err()
                        || socket.write_all(&chunk).await.is_err()
                        || socket.write_all(b"\r\n").await.is_err()
                    {
                        return;
                    }
                }
                let _ = socket.write_all(b"0\r\n\r\n").await;
                let _ = socket.flush().await;
            }
        });

        let client = HttpClient::new().expect("client").with_max_retries(0);
        let err = client
            .get(&format!("http://{addr}/huge"))
            .await
            .expect_err("oversized chunked response must be rejected");
        assert!(matches!(err, AppError::Transient(_)));
        assert!(err.to_string().contains("exceeded"));
        assert!(err.to_string().contains("bytes limit"));
    }

    #[tokio::test]
    async fn does_not_follow_307_redirect_on_post_form() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let leaked_hit = Arc::new(AtomicBool::new(false));
        let leaked_hit_srv = Arc::clone(&leaked_hit);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0_u8; 2048];
                let n = socket.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if req.starts_with("POST /leaked") {
                    leaked_hit_srv.store(true, Ordering::SeqCst);
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.flush().await;
                    break;
                }
                let resp = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{addr}/leaked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });

        let client = HttpClient::new().expect("client").with_max_retries(0);
        let resp = client
            .post_form(&format!("http://{addr}/token"), "client_secret=supersecret")
            .await
            .expect("307 response returned directly");

        assert_eq!(resp.status, 307);
        assert!(!leaked_hit.load(Ordering::SeqCst));
        server.abort();
    }

    #[tokio::test]
    async fn post_json_sends_application_json_and_does_not_follow_redirects() {
        use std::sync::{Arc, Mutex};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let captured = Arc::new(Mutex::new(String::new()));
        let captured_srv = Arc::clone(&captured);

        let server = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut req_buf = [0_u8; 2048];
                let n = socket.read(&mut req_buf).await.unwrap_or(0);
                *captured_srv.lock().expect("lock") =
                    String::from_utf8_lossy(&req_buf[..n]).into_owned();
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });

        let client = HttpClient::new().expect("client").with_max_retries(0);
        let resp = client
            .post_json(
                &format!("http://{addr}/token"),
                r#"{"grant_type":"refresh_token"}"#,
            )
            .await
            .expect("200 response");

        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, r#"{"ok":true}"#);
        let raw_req = captured.lock().expect("lock").to_ascii_lowercase();
        assert!(raw_req.starts_with("post /token "));
        assert!(raw_req.contains("content-type: application/json"));
        assert!(raw_req.contains(r#"{"grant_type":"refresh_token"}"#));
        let _ = server.await;
    }
}
