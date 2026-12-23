#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test code"
)]

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use assert_cmd::Command;
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use secrecy::SecretString;
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use tokshift::core::AppError;
use tokshift::core::model::{AccountId, CredentialEnvelope, ProviderKind, QuotaWindow};
use tokshift::core::vault::{AccountRecord, AccountSource, VaultData, VaultStore};
use tokshift::infra::crypto::{InMemoryKeyProvider, MasterKey};
use tokshift::providers::claude::ClaudeOAuthQuotaFetcher;
use tokshift::providers::codex::{CodexOAuthQuotaFetcher, envelope_from_api_key};
use tokshift::providers::oauth_refresh::{
    CLAUDE_OAUTH_CLIENT_ID, CODEX_OAUTH_CLIENT_ID, OAuthTokenRefresher,
    classify_oauth_refresh_error,
};

const TOKEN: &str = "tok-SECRET-123";
const TEST_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Serves canned HTTP responses and captures the first raw request + total hit count.
async fn mock_server(status: u16, body: &str) -> (String, Arc<Mutex<String>>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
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
                let mut guard = captured_srv.lock().unwrap();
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
    (format!("http://{addr}"), captured, hits)
}

/// Blocking single-response mock server on `std::net::TcpListener` for `assert_cmd` CLI tests.
fn spawn_blocking_mock(
    status: u16,
    body: &str,
) -> (String, Arc<AtomicUsize>, std::thread::JoinHandle<()>) {
    use std::io::{ErrorKind, Read, Write};
    use std::time::{Duration, Instant};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let body = body.to_owned();
    let handle = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0_u8; 4096];
                    let _ = stream.read(&mut buf);
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                    break;
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (format!("http://{addr}"), hits, handle)
}

fn envelope(account: Option<&str>) -> CredentialEnvelope {
    let mut env = CredentialEnvelope {
        access_token: Some(SecretString::from(TOKEN.to_owned())),
        ..CredentialEnvelope::default()
    };
    if let Some(acc) = account {
        env.extra
            .insert("account_id".to_owned(), Value::String(acc.to_owned()));
    }
    env
}

fn id() -> AccountId {
    AccountId::parse("user@example.com").unwrap()
}

fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap()
}

fn cli_cmd(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("tokshift").unwrap();
    cmd.env("TOKSHIFT_VAULT_PATH", dir.join("vault.v3.enc"))
        .env("TOKSHIFT_CONFIG_PATH", dir.join("config.toml"))
        .env("TOKSHIFT_CACHE_PATH", dir.join("quota_cache.json"))
        .env("TOKSHIFT_EVENT_PATH", dir.join("active_switch.json"))
        .env("TOKSHIFT_KEY_HEX", TEST_KEY_HEX)
        .env_remove("TOKSHIFT_CLAUDE_API_BASE_URL")
        .env_remove("TOKSHIFT_CODEX_API_BASE_URL")
        .env_remove("TOKSHIFT_CLAUDE_OAUTH_TOKEN_URL")
        .env_remove("TOKSHIFT_CLAUDE_OAUTH_CLIENT_ID")
        .env_remove("TOKSHIFT_CODEX_OAUTH_TOKEN_URL")
        .env_remove("TOKSHIFT_CODEX_OAUTH_CLIENT_ID");
    cmd
}

fn seed_vault(dir: &Path, records: Vec<AccountRecord>) {
    let key_bytes: [u8; 32] = hex::decode(TEST_KEY_HEX).unwrap().try_into().unwrap();
    let vault = VaultStore::new(
        dir.join("vault.v3.enc"),
        InMemoryKeyProvider::new(MasterKey::from_bytes(key_bytes)),
    );
    let mut data = VaultData::default();
    for rec in records {
        data.upsert(rec);
    }
    vault.save(&data).unwrap();
}

#[tokio::test]
async fn claude_200_parses_windows_skips_extra_usage_and_sends_headers() {
    let body = json!({
        "five_hour": {"utilization": 25.0, "resets_at": "2026-12-20T15:00:00+00:00"},
        "seven_day": {"utilization": 60, "resets_at": "2026-12-25T00:00:00Z"},
        "seven_day_sonnet": {"utilization": 15.0, "resets_at": "2026-12-26T00:00:00Z"},
        "seven_day_cowork": null,
        "seven_day_opus": {"utilization": 120.0, "resets_at": "0001-01-01T00:00:00Z"},
        "seven_day_oauth_apps": {"utilization": -5.0, "resets_at": null},
        "extra_usage": {"is_enabled": true, "monthly_limit": 5000, "used_credits": 4250, "utilization": 85.0}
    })
    .to_string();
    let (base, captured, _) = mock_server(200, &body).await;

    let fetcher = ClaudeOAuthQuotaFetcher::with_base_url(&base).unwrap();
    let report = fetcher
        .fetch_report(&id(), &envelope(None), now())
        .await
        .unwrap();

    let buckets = &report.groups[0].buckets;
    assert_eq!(buckets.len(), 5);
    let five = buckets.iter().find(|b| b.id == "five_hour").unwrap();
    assert_eq!(five.window, QuotaWindow::FiveHour);
    assert!((five.remaining_pct - 75.0).abs() < 0.01);
    assert!(five.reset_at.is_some());

    let sonnet = buckets.iter().find(|b| b.id == "seven_day_sonnet").unwrap();
    assert_eq!(sonnet.window, QuotaWindow::Weekly);
    assert!((sonnet.remaining_pct - 85.0).abs() < 0.01);

    let opus = buckets.iter().find(|b| b.id == "seven_day_opus").unwrap();
    assert!(opus.remaining_pct.abs() < 0.01);
    assert!(opus.reset_at.is_none(), "zero-time reset must be dropped");

    let apps = buckets
        .iter()
        .find(|b| b.id == "seven_day_oauth_apps")
        .unwrap();
    assert!((apps.remaining_pct - 100.0).abs() < 0.01);

    assert!(buckets.iter().all(|b| b.id != "seven_day_cowork"));
    assert!(buckets.iter().all(|b| b.id != "extra_usage"));

    let req = captured.lock().unwrap().to_ascii_lowercase();
    assert!(req.starts_with("get /api/oauth/usage"));
    assert!(req.contains(&format!(
        "authorization: bearer {}",
        TOKEN.to_ascii_lowercase()
    )));
    assert!(req.contains("anthropic-beta: oauth-2025-04-20"));
    assert!(req.contains("user-agent: claude-code/2.1.0"));
    assert!(!req.contains("tokshift/"));
    assert!(req.contains("accept: application/json"));
}

#[tokio::test]
async fn claude_user_agent_override_is_sent() {
    let body = json!({
        "five_hour": {"utilization": 10.0, "resets_at": null}
    })
    .to_string();
    let (base, captured, _) = mock_server(200, &body).await;
    let fetcher = ClaudeOAuthQuotaFetcher::with_base_url(&base)
        .unwrap()
        .with_user_agent("claude-code/9.9.9");
    let _ = fetcher
        .fetch_report(&id(), &envelope(None), now())
        .await
        .unwrap();
    let req = captured.lock().unwrap().to_ascii_lowercase();
    assert!(req.contains("user-agent: claude-code/9.9.9"));
}

#[tokio::test]
async fn claude_error_statuses_do_not_panic_or_leak_token() {
    for (status, body) in [
        (401_u16, "{}"),
        (403, "{}"),
        (429, "{}"),
        (500, "oops"),
        (200, "not json"),
        (200, "{\"five_hour\":null}"),
    ] {
        let (base, _, _) = mock_server(status, body).await;
        let fetcher = ClaudeOAuthQuotaFetcher::with_base_url(&base).unwrap();
        let err = fetcher
            .fetch_report(&id(), &envelope(None), now())
            .await
            .expect_err("must fail");
        assert!(!err.to_string().contains(TOKEN));
        match status {
            401 | 403 => assert!(matches!(err, AppError::AuthRequired(_)), "{status}: {err}"),
            429 | 500 => assert!(matches!(err, AppError::Transient(_)), "{status}: {err}"),
            _ => assert!(matches!(err, AppError::InvalidInput(_)), "{status}: {err}"),
        }
    }
}

#[tokio::test]
async fn claude_missing_or_blank_token_requires_reauth() {
    let fetcher = ClaudeOAuthQuotaFetcher::with_base_url("http://127.0.0.1:1").unwrap();
    for env in [
        CredentialEnvelope::default(),
        CredentialEnvelope {
            access_token: Some(SecretString::from("   ".to_owned())),
            ..CredentialEnvelope::default()
        },
    ] {
        let err = fetcher
            .fetch_report(&id(), &env, now())
            .await
            .expect_err("no usable token");
        assert!(matches!(err, AppError::AuthRequired(_)));
    }
}

#[tokio::test]
async fn codex_200_parses_windows_dynamic_keys_and_account_header() {
    let body = json!({
        "plan_type": "plus",
        "rate_limit": {
            "allowed": true,
            "primary_window": {"used_percent": 40, "limit_window_seconds": 18000, "reset_at": 1_798_000_000_i64},
            "secondary_window": {"used_percent": 130.5, "limit_window_seconds": 604_800, "reset_at": 0, "reset_after_seconds": 3600},
            "burst_window": {"used_percent": 20.0, "limit_window_seconds": 3600}
        },
        "code_review_rate_limit": {
            "primary_window": {"used_percent": 5.0, "limit_window_seconds": 604_800}
        },
        "additional_rate_limits": [
            {"limit_name": "GPT-5-Codex-Spark", "rate_limit": {"primary_window": {"used_percent": 10.0}}}
        ]
    })
    .to_string();
    let (base, captured, _) = mock_server(200, &body).await;

    let fetcher = CodexOAuthQuotaFetcher::with_base_url(&base).unwrap();
    let report = fetcher
        .fetch_report(&id(), &envelope(Some("acct-42")), now())
        .await
        .unwrap();

    assert_eq!(report.groups.len(), 3);
    let main = &report.groups[0].buckets;
    assert_eq!(main.len(), 3);
    assert_eq!(main[0].window, QuotaWindow::FiveHour);
    assert!((main[0].remaining_pct - 60.0).abs() < 0.01);
    assert_eq!(main[0].reset_at.unwrap().timestamp(), 1_798_000_000);
    assert_eq!(main[1].window, QuotaWindow::Weekly);
    assert!(main[1].remaining_pct.abs() < 0.01);
    assert_eq!(
        main[1].reset_at.unwrap().timestamp(),
        now().timestamp() + 3600,
        "reset_at: 0 must fall back to reset_after_seconds"
    );
    assert!(
        main.iter()
            .any(|b| b.id == "codex_burst_window" && (b.remaining_pct - 80.0).abs() < 0.01)
    );

    let req = captured.lock().unwrap().to_ascii_lowercase();
    assert!(req.starts_with("get /backend-api/wham/usage"));
    assert!(req.contains("accept: application/json"));
    assert!(req.contains("chatgpt-account-id: acct-42"));
    assert!(req.contains(&format!(
        "authorization: bearer {}",
        TOKEN.to_ascii_lowercase()
    )));
}

#[tokio::test]
async fn codex_omits_account_header_when_missing() {
    let body = json!({
        "rate_limit": {
            "primary_window": {"used_percent": 10.0, "limit_window_seconds": 18000}
        }
    })
    .to_string();
    let (base, captured, _) = mock_server(200, &body).await;
    let fetcher = CodexOAuthQuotaFetcher::with_base_url(&base).unwrap();
    let _ = fetcher
        .fetch_report(&id(), &envelope(None), now())
        .await
        .unwrap();
    let req = captured.lock().unwrap().to_ascii_lowercase();
    assert!(!req.contains("chatgpt-account-id:"));
}

#[tokio::test]
async fn codex_error_statuses_do_not_panic_or_leak_token() {
    for (status, body) in [
        (401_u16, "{}"),
        (403, "{}"),
        (429, "{}"),
        (200, "<html>"),
        (200, "{\"rate_limit\":{}}"),
    ] {
        let (base, _, _) = mock_server(status, body).await;
        let fetcher = CodexOAuthQuotaFetcher::with_base_url(&base).unwrap();
        let err = fetcher
            .fetch_report(&id(), &envelope(None), now())
            .await
            .expect_err("must fail");
        assert!(!err.to_string().contains(TOKEN));
        match status {
            401 | 403 => assert!(matches!(err, AppError::AuthRequired(_)), "{status}: {err}"),
            429 => assert!(matches!(err, AppError::Transient(_)), "{status}: {err}"),
            _ => assert!(matches!(err, AppError::InvalidInput(_)), "{status}: {err}"),
        }
    }
}

#[tokio::test]
async fn codex_missing_or_blank_token_requires_reauth() {
    let fetcher = CodexOAuthQuotaFetcher::with_base_url("http://127.0.0.1:1").unwrap();
    for env in [
        CredentialEnvelope::default(),
        CredentialEnvelope {
            access_token: Some(SecretString::from("  \t ".to_owned())),
            ..CredentialEnvelope::default()
        },
    ] {
        let err = fetcher
            .fetch_report(&id(), &env, now())
            .await
            .expect_err("no usable token");
        assert!(matches!(err, AppError::AuthRequired(_)));
    }
}

#[tokio::test]
async fn codex_api_key_account_is_skipped_without_network() {
    let (base, _, hits) = mock_server(200, "{}").await;
    let env = envelope_from_api_key(SecretString::from("sk-test-key".to_owned()));
    let fetcher = CodexOAuthQuotaFetcher::with_base_url(&base).unwrap();
    let err = fetcher
        .fetch_report(&id(), &env, now())
        .await
        .expect_err("api key has no quota");
    assert!(matches!(err, AppError::Unsupported(_)));
    assert!(err.to_string().contains("N/A"));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[test]
fn cli_usage_claude_live_fetch_429_preserves_cache_and_isolated_skips_network() {
    let dir = TempDir::new().unwrap();
    let claude_secret = "sk-ant-cli-secret-999";
    seed_vault(
        dir.path(),
        vec![AccountRecord {
            id: AccountId::parse("claude@example.com").unwrap(),
            provider: ProviderKind::Claude,
            display_name: None,
            source: AccountSource::Oauth,
            envelope: CredentialEnvelope {
                access_token: Some(SecretString::from(claude_secret.to_owned())),
                expiry: Some(Utc::now() + ChronoDuration::hours(2)),
                ..CredentialEnvelope::default()
            },
            last_updated: Utc::now(),
        }],
    );

    let ok_body = json!({
        "five_hour": {"utilization": 22.0, "resets_at": "2026-12-21T16:00:00Z"},
        "seven_day": {"utilization": 40.0, "resets_at": "2026-12-27T00:00:00Z"},
        "extra_usage": {"is_enabled": true, "utilization": 99.0}
    })
    .to_string();
    let (ok_url, ok_hits, ok_handle) = spawn_blocking_mock(200, &ok_body);

    let out = cli_cmd(dir.path())
        .env("TOKSHIFT_CLAUDE_API_BASE_URL", &ok_url)
        .args(["--provider", "claude", "usage", "--all", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let _ = ok_handle.join();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!stdout.contains(claude_secret));
    assert!(!stderr.contains(claude_secret));
    assert_eq!(ok_hits.load(Ordering::SeqCst), 1);

    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["status"], "ok");
    let buckets = parsed["accounts"][0]["quota"]["groups"][0]["buckets"]
        .as_array()
        .unwrap();
    assert_eq!(buckets.len(), 2);
    assert!(
        (parsed["accounts"][0]["quota"]["lowest_limit"]
            .as_f64()
            .unwrap()
            - 60.0)
            .abs()
            < 0.1
    );

    // Backdate cache past default 300s TTL, then return HTTP 429 and confirm cached quota stays.
    let cache_path = dir.path().join("quota_cache.json");
    let mut cache_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&cache_path).unwrap()).unwrap();
    let old_ts = (Utc::now() - ChronoDuration::hours(1)).to_rfc3339();
    for entry in cache_json["entries"].as_object_mut().unwrap().values_mut() {
        entry["cached_at"] = Value::String(old_ts.clone());
        if let Some(report) = entry.get_mut("report").and_then(Value::as_object_mut) {
            report.insert("fetched_at".to_owned(), Value::String(old_ts.clone()));
        }
    }
    std::fs::write(&cache_path, serde_json::to_string(&cache_json).unwrap()).unwrap();

    let (rl_url, rl_hits, rl_handle) = spawn_blocking_mock(429, "{}");
    let rl_out = cli_cmd(dir.path())
        .env("TOKSHIFT_CLAUDE_API_BASE_URL", &rl_url)
        .args(["--provider", "claude", "usage", "--all", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let _ = rl_handle.join();
    let rl_stdout = String::from_utf8(rl_out.stdout).unwrap();
    let rl_stderr = String::from_utf8(rl_out.stderr).unwrap();
    assert!(!rl_stdout.contains(claude_secret));
    assert!(!rl_stderr.contains(claude_secret));
    assert_eq!(rl_hits.load(Ordering::SeqCst), 1);

    let rl_parsed: Value = serde_json::from_str(&rl_stdout).unwrap();
    assert!(
        (rl_parsed["accounts"][0]["quota"]["lowest_limit"]
            .as_f64()
            .unwrap()
            - 60.0)
            .abs()
            < 0.1
    );

    // Without base URL override in isolated mode, live fetch is skipped and cached quota remains.
    let iso_out = cli_cmd(dir.path())
        .args(["--provider", "claude", "usage", "--all", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let iso_parsed: Value = serde_json::from_slice(&iso_out.stdout).unwrap();
    assert!(
        (iso_parsed["accounts"][0]["quota"]["lowest_limit"]
            .as_f64()
            .unwrap()
            - 60.0)
            .abs()
            < 0.1
    );
}

#[test]
fn cli_usage_codex_live_fetch_skips_api_key_without_network() {
    let dir = TempDir::new().unwrap();
    let oauth_secret = "ey-codex-oauth-secret-888";
    let api_key_secret = "sk-codex-payg-secret-777";
    let mut extra = Map::new();
    extra.insert(
        "account_id".to_owned(),
        Value::String("acct-cli-9".to_owned()),
    );
    seed_vault(
        dir.path(),
        vec![
            AccountRecord {
                id: AccountId::parse("oauth@example.com").unwrap(),
                provider: ProviderKind::Codex,
                display_name: None,
                source: AccountSource::Oauth,
                envelope: CredentialEnvelope {
                    access_token: Some(SecretString::from(oauth_secret.to_owned())),
                    expiry: Some(Utc::now() + ChronoDuration::hours(2)),
                    extra,
                    ..CredentialEnvelope::default()
                },
                last_updated: Utc::now(),
            },
            AccountRecord {
                id: AccountId::parse("codex-api-111122223333").unwrap(),
                provider: ProviderKind::Codex,
                display_name: None,
                source: AccountSource::Manual,
                envelope: envelope_from_api_key(SecretString::from(api_key_secret.to_owned())),
                last_updated: Utc::now(),
            },
        ],
    );

    let body = json!({
        "rate_limit": {
            "primary_window": {"used_percent": 35.0, "limit_window_seconds": 18000, "reset_at": 1_798_000_000_i64},
            "secondary_window": {"used_percent": 50.0, "limit_window_seconds": 604_800, "reset_after_seconds": 7200}
        }
    })
    .to_string();
    let (url, hits, handle) = spawn_blocking_mock(200, &body);

    let out = cli_cmd(dir.path())
        .env("TOKSHIFT_CODEX_API_BASE_URL", &url)
        .args(["--provider", "codex", "usage", "--all", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let _ = handle.join();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!stdout.contains(oauth_secret));
    assert!(!stdout.contains(api_key_secret));
    assert!(!stderr.contains(oauth_secret));
    assert!(!stderr.contains(api_key_secret));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "API key account must not hit mock server"
    );

    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    let accounts = parsed["accounts"].as_array().unwrap();
    let oauth_entry = accounts
        .iter()
        .find(|e| e["email"] == "oauth@example.com")
        .unwrap();
    assert!(oauth_entry["quota"].is_object());
    assert!((oauth_entry["quota"]["lowest_limit"].as_f64().unwrap() - 50.0).abs() < 0.1);

    let api_entry = accounts
        .iter()
        .find(|e| e["email"] == "codex-api-111122223333")
        .unwrap();
    assert!(api_entry["quota"].is_null());
}

#[test]
fn quota_fetchers_validate_https_or_loopback_base_urls() {
    for valid in [
        "https://api.anthropic.com",
        "https://chatgpt.com",
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://[::1]:8080",
    ] {
        assert!(
            ClaudeOAuthQuotaFetcher::with_base_url(valid).is_ok(),
            "Claude should accept {valid}"
        );
        assert!(
            CodexOAuthQuotaFetcher::with_base_url(valid).is_ok(),
            "Codex should accept {valid}"
        );
    }

    for invalid in [
        "http://evil.example.com",
        "http://0.0.0.0:8080",
        "https://user:pass@api.anthropic.com",
        "https://api.anthropic.com?token=secret",
        "https://api.anthropic.com#frag",
        "https://api.anthropic.com/bad path",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "",
    ] {
        assert!(
            ClaudeOAuthQuotaFetcher::with_base_url(invalid).is_err(),
            "Claude should reject {invalid:?}"
        );
        assert!(
            CodexOAuthQuotaFetcher::with_base_url(invalid).is_err(),
            "Codex should reject {invalid:?}"
        );
    }
}

/// Blocking mock server serving up to `max_requests` requests with bearer-token matching.
fn spawn_blocking_bearer_usage_mock(
    expected_bearer: &str,
    ok_body: &str,
    max_requests: usize,
) -> (String, Arc<AtomicUsize>, std::thread::JoinHandle<()>) {
    use std::io::{ErrorKind, Read, Write};
    use std::time::{Duration, Instant};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let expected = format!(
        "authorization: bearer {}",
        expected_bearer.to_ascii_lowercase()
    );
    let ok_body = ok_body.to_owned();

    let handle = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline && hits_srv.load(Ordering::SeqCst) < max_requests {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0_u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    let (status, body) = if req.contains(&expected) {
                        (200_u16, ok_body.as_str())
                    } else {
                        (401_u16, r#"{"error":"unauthorized"}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    (format!("http://{addr}"), hits, handle)
}

fn read_vault_record(dir: &Path, provider: ProviderKind, account_id: &AccountId) -> AccountRecord {
    let key_bytes: [u8; 32] = hex::decode(TEST_KEY_HEX).unwrap().try_into().unwrap();
    let vault = VaultStore::new(
        dir.join("vault.v3.enc"),
        InMemoryKeyProvider::new(MasterKey::from_bytes(key_bytes)),
    );
    vault.find(provider, account_id).unwrap().unwrap()
}

#[test]
fn cli_usage_claude_expired_token_auto_refreshes_and_persists_rotated_vault() {
    use secrecy::ExposeSecret;

    let dir = TempDir::new().unwrap();
    let expired_access = "sk-ant-cli-expired-at-111";
    let prior_refresh = "sk-ant-cli-old-rt-222";
    let fresh_access = "sk-ant-cli-fresh-at-333";
    let rotated_refresh = "sk-ant-cli-rotated-rt-444";

    let account_id = AccountId::parse("claude-refresh@example.com").unwrap();
    seed_vault(
        dir.path(),
        vec![AccountRecord {
            id: account_id.clone(),
            provider: ProviderKind::Claude,
            display_name: None,
            source: AccountSource::Oauth,
            envelope: CredentialEnvelope {
                access_token: Some(SecretString::from(expired_access.to_owned())),
                refresh_token: Some(SecretString::from(prior_refresh.to_owned())),
                expiry: Some(Utc::now() - ChronoDuration::hours(2)),
                ..CredentialEnvelope::default()
            },
            last_updated: Utc::now() - ChronoDuration::hours(3),
        }],
    );

    let token_body = json!({
        "access_token": fresh_access,
        "refresh_token": rotated_refresh,
        "expires_in": 28_800
    })
    .to_string();
    let (token_url, token_hits, token_handle) = spawn_blocking_mock(200, &token_body);

    let usage_body = json!({
        "five_hour": {"utilization": 25.0, "resets_at": "2026-12-23T18:00:00Z"}
    })
    .to_string();
    let (usage_url, usage_hits, usage_handle) =
        spawn_blocking_bearer_usage_mock(fresh_access, &usage_body, 1);

    let out = cli_cmd(dir.path())
        .env("TOKSHIFT_CLAUDE_API_BASE_URL", &usage_url)
        .env("TOKSHIFT_CLAUDE_OAUTH_TOKEN_URL", &token_url)
        .args(["--provider", "claude", "usage", "--all", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let _ = token_handle.join();
    let _ = usage_handle.join();

    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    for secret in [expired_access, prior_refresh, fresh_access, rotated_refresh] {
        assert!(!stdout.contains(secret), "stdout leaked secret");
        assert!(!stderr.contains(secret), "stderr leaked secret");
    }
    assert_eq!(token_hits.load(Ordering::SeqCst), 1);
    assert_eq!(usage_hits.load(Ordering::SeqCst), 1);

    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        (parsed["accounts"][0]["quota"]["lowest_limit"]
            .as_f64()
            .unwrap()
            - 75.0)
            .abs()
            < 0.1
    );

    let saved = read_vault_record(dir.path(), ProviderKind::Claude, &account_id);
    assert_eq!(
        saved
            .envelope
            .access_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some(fresh_access)
    );
    assert_eq!(
        saved
            .envelope
            .refresh_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some(rotated_refresh)
    );
}

fn assert_secret_eq(actual: Option<&SecretString>, expected: &str) {
    use secrecy::ExposeSecret;
    assert_eq!(actual.map(ExposeSecret::expose_secret), Some(expected));
}

#[test]
fn cli_usage_codex_401_auto_refreshes_once_and_persists_rotated_vault() {
    let dir = TempDir::new().unwrap();
    let stale_access = "ey-codex-stale-at-111";
    let prior_refresh = "rt-codex-old-222";
    let fresh_access = "ey-codex-fresh-at-333";
    let rotated_refresh = "rt-codex-rotated-444";
    let rotated_id = "ey-codex-rotated-id-555";

    let account_id = AccountId::parse("codex-401@example.com").unwrap();
    let mut extra = Map::new();
    extra.insert(
        "account_id".to_owned(),
        Value::String("acct-401".to_owned()),
    );
    seed_vault(
        dir.path(),
        vec![AccountRecord {
            id: account_id.clone(),
            provider: ProviderKind::Codex,
            display_name: None,
            source: AccountSource::Oauth,
            envelope: CredentialEnvelope {
                access_token: Some(SecretString::from(stale_access.to_owned())),
                refresh_token: Some(SecretString::from(prior_refresh.to_owned())),
                id_token: Some(SecretString::from("ey-codex-old-id".to_owned())),
                expiry: Some(Utc::now() + ChronoDuration::hours(1)),
                extra,
            },
            last_updated: Utc::now(),
        }],
    );

    let token_body = json!({
        "access_token": fresh_access,
        "refresh_token": rotated_refresh,
        "id_token": rotated_id,
        "expires_in": 3_600
    })
    .to_string();
    let (token_url, token_hits, token_handle) = spawn_blocking_mock(200, &token_body);

    let usage_body = json!({
        "rate_limit": {
            "primary_window": {"used_percent": 30.0, "limit_window_seconds": 18000}
        }
    })
    .to_string();
    let (usage_url, usage_hits, usage_handle) =
        spawn_blocking_bearer_usage_mock(fresh_access, &usage_body, 2);

    let out = cli_cmd(dir.path())
        .env("TOKSHIFT_CODEX_API_BASE_URL", &usage_url)
        .env("TOKSHIFT_CODEX_OAUTH_TOKEN_URL", &token_url)
        .args(["--provider", "codex", "usage", "--all", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let _ = token_handle.join();
    let _ = usage_handle.join();

    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    for secret in [
        stale_access,
        prior_refresh,
        fresh_access,
        rotated_refresh,
        rotated_id,
    ] {
        assert!(!stdout.contains(secret));
        assert!(!stderr.contains(secret));
    }
    assert_eq!(token_hits.load(Ordering::SeqCst), 1);
    assert_eq!(usage_hits.load(Ordering::SeqCst), 2);

    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    let lowest = parsed["accounts"][0]["quota"]["lowest_limit"]
        .as_f64()
        .unwrap();
    assert!((lowest - 70.0).abs() < 0.1);

    let saved = read_vault_record(dir.path(), ProviderKind::Codex, &account_id);
    assert_secret_eq(saved.envelope.access_token.as_ref(), fresh_access);
    assert_secret_eq(saved.envelope.refresh_token.as_ref(), rotated_refresh);
    assert_secret_eq(saved.envelope.id_token.as_ref(), rotated_id);
}

#[tokio::test]
async fn oauth_refresh_public_api_enforces_url_policy_and_zero_retries() {
    assert!(
        OAuthTokenRefresher::new(
            ProviderKind::Claude,
            "http://evil.example.com/v1/oauth/token",
            CLAUDE_OAUTH_CLIENT_ID
        )
        .is_err()
    );
    assert!(
        OAuthTokenRefresher::new(
            ProviderKind::Codex,
            "http://evil.example.com/oauth/token",
            CODEX_OAUTH_CLIENT_ID
        )
        .is_err()
    );

    let (base, _, hits) = mock_server(500, r#"{"error":"server_error"}"#).await;
    let refresher = OAuthTokenRefresher::new(
        ProviderKind::Codex,
        &format!("{base}/oauth/token"),
        CODEX_OAUTH_CLIENT_ID,
    )
    .unwrap();
    let env = CredentialEnvelope {
        refresh_token: Some(SecretString::from("rt-no-retry".to_owned())),
        ..CredentialEnvelope::default()
    };
    let err = refresher.refresh_async(&env, now()).await.unwrap_err();
    assert!(matches!(
        err,
        tokshift::core::RefreshError::Transient { .. }
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let auth_err = classify_oauth_refresh_error(400, r#"{"error":"invalid_grant"}"#);
    assert!(matches!(
        auth_err,
        tokshift::core::RefreshError::NeedsReauth { .. }
    ));
}
