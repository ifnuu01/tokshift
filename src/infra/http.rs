//! Pooled HTTP client with explicit timeouts and bounded retries for transient failures.
//!
//! Never retries HTTP 400/401/403 (such as `invalid_grant` or `invalid_client`)
//! and never logs tokens, `Authorization` headers, or `client_secret` values.

use std::time::Duration;

use reqwest::header::CONTENT_TYPE;
use secrecy::{ExposeSecret, SecretString};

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
                            target = log_target,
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
                            target = log_target,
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

fn strip_url_query(url: &str) -> &str {
    url.split('?').next().unwrap_or(url)
}

async fn read_bounded_text(resp: reqwest::Response) -> Result<String, AppError> {
    if let Some(len) = resp.content_length()
        && usize::try_from(len).is_ok_and(|n| n > MAX_RESPONSE_BYTES)
    {
        return Err(AppError::Transient(format!(
            "http response exceeded {MAX_RESPONSE_BYTES} bytes limit"
        )));
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(|err| AppError::Transient(format!("failed to read response body: {err}")))?;

    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(AppError::Transient(format!(
            "http response exceeded {MAX_RESPONSE_BYTES} bytes limit"
        )));
    }

    Ok(String::from_utf8_lossy(&bytes).into_owned())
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
    }
}
