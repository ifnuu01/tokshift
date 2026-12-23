//! Integration tests for TKT-337-21: `AgyProvider`, `HttpClient`, `AgyOAuthClient`,
//! callback XSS/CSRF protection, JWT decoding, and bundled SQLite IDE sync.
//!
//! Uses only local mock `TcpListener` sockets and `tempdir` SQLite databases —
//! zero real network or OS keychain calls.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use rusqlite::Connection;
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use tokshift::core::{
    AccountId, AccountRecord, AccountSource, CredentialEnvelope, ProviderKind, RefreshError,
    VaultData,
};
use tokshift::infra::http::HttpClient;
use tokshift::infra::ide_sqlite::{
    MergeOutcome, decrypt_ide_secret_blob, extract_email_from_ide_key, merge_ide_account,
    parse_ide_secret_payload, read_encrypted_ide_items_sync,
};
use tokshift::providers::agy::{
    AgyOAuthClient, AgyProvider, OAuthCredentials, OAuthEndpoints, await_oauth_callback,
    await_oauth_callback_with_read_timeout, decode_jwt_email, ensure_default_auth_method,
    escape_html,
};
use tokshift::providers::{AccountProvider, IdeSyncSupport, OAuthSupport, QuotaSupport};

fn test_oauth_client(token_url: String) -> AgyOAuthClient {
    let http = HttpClient::new()
        .expect("build http client")
        .with_retry_base_delay(Duration::from_millis(5));
    let endpoints = OAuthEndpoints {
        auth_url: "http://127.0.0.1:1/auth".to_owned(),
        token_url,
        userinfo_url: "http://127.0.0.1:1/userinfo".to_owned(),
    };
    let credentials = OAuthCredentials::new("test-client-id", "super-secret-client-value");
    AgyOAuthClient::new(http, endpoints, credentials)
}

async fn spawn_mock_token_server(
    responses: Vec<(u16, &'static str)>,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock token server");
    let addr = listener.local_addr().expect("local addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    let handle = tokio::spawn(async move {
        for (status, body) in responses {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            hits_clone.fetch_add(1, Ordering::SeqCst);

            let mut buf = vec![0_u8; 4096];
            let _ = stream.read(&mut buf).await;

            let reason = match status {
                200 => "OK",
                400 => "Bad Request",
                503 => "Service Unavailable",
                _ => "Status",
            };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
        }
    });

    (format!("http://{addr}/token"), hits, handle)
}

#[test]
fn agy_provider_reports_expected_capabilities() {
    let provider = AgyProvider;
    assert_eq!(provider.kind(), ProviderKind::Agy);
    assert_eq!(provider.display_name(), "Antigravity");
    let caps = provider.capabilities();
    assert_eq!(caps.quota, QuotaSupport::NativeCli);
    assert_eq!(caps.oauth, OAuthSupport::Supported);
    assert_eq!(caps.ide_sync, IdeSyncSupport::Supported);
}

#[test]
fn oauth_credentials_debug_redacts_client_secret() {
    let creds = OAuthCredentials::new("client-abc", "my-very-secret-value");
    let dbg = format!("{creds:?}");
    assert!(dbg.contains("client-abc"));
    assert!(!dbg.contains("my-very-secret-value"));
}

#[tokio::test]
async fn oauth_callback_escapes_xss_in_error_query_and_sets_security_headers() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind callback");
    let addr = listener.local_addr().expect("addr");
    let port = addr.port();
    let expected_state = "valid-state-123".to_owned();

    let server_state = expected_state.clone();
    let server = tokio::spawn(async move {
        await_oauth_callback(&listener, &server_state, Duration::from_secs(5)).await
    });

    let mut client = TcpStream::connect(addr).await.expect("connect");
    let req = format!(
        "GET /callback?state=valid-state-123&error=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await.expect("write");

    let mut response = String::new();
    client
        .read_to_string(&mut response)
        .await
        .expect("read response");

    assert!(response.starts_with("HTTP/1.1 400 Bad Request"));
    assert!(response.contains("Cache-Control: no-store"));
    assert!(response.contains("X-Content-Type-Options: nosniff"));
    assert!(
        response.contains("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'")
    );
    assert!(response.contains("X-Frame-Options: DENY"));
    assert!(response.contains("Referrer-Policy: no-referrer"));
    assert!(response.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!response.contains("<script>alert(1)</script>"));

    let outcome = server.await.expect("join");
    assert!(outcome.is_err());
}

#[tokio::test]
async fn oauth_callback_rejects_noise_and_continues_until_valid_callback() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind callback");
    let addr = listener.local_addr().expect("addr");
    let port = addr.port();

    let server = tokio::spawn(async move {
        await_oauth_callback(&listener, "expected-state", Duration::from_secs(5)).await
    });

    // 1. /favicon.ico -> 404, keeps waiting
    let mut fav = TcpStream::connect(addr).await.expect("connect fav");
    fav.write_all(
        format!("GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
    )
    .await
    .expect("write fav");
    let mut fav_resp = String::new();
    fav.read_to_string(&mut fav_resp).await.expect("read fav");
    assert!(fav_resp.starts_with("HTTP/1.1 404 Not Found"));

    // 2. Foreign Host (DNS rebinding) -> 403, keeps waiting
    let mut rebind = TcpStream::connect(addr).await.expect("connect rebind");
    rebind
        .write_all(b"GET /callback?state=expected-state&code=evil HTTP/1.1\r\nHost: attacker.evil:1234\r\n\r\n")
        .await
        .expect("write rebind");
    let mut rebind_resp = String::new();
    rebind
        .read_to_string(&mut rebind_resp)
        .await
        .expect("read rebind");
    assert!(rebind_resp.starts_with("HTTP/1.1 403 Forbidden"));

    // 3. POST method -> 400, keeps waiting
    let mut post_conn = TcpStream::connect(addr).await.expect("connect post");
    post_conn
        .write_all(
            format!(
                "POST /callback?state=expected-state&code=abc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write post");
    let mut post_reply = String::new();
    post_conn
        .read_to_string(&mut post_reply)
        .await
        .expect("read post");
    assert!(post_reply.starts_with("HTTP/1.1 400 Bad Request"));

    // 4. CSRF state mismatch -> 403, keeps waiting
    let mut bad_state = TcpStream::connect(addr).await.expect("connect bad state");
    bad_state
        .write_all(
            format!(
                "GET /callback?state=wrong-state&code=abc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write bad state");
    let mut bad_resp = String::new();
    bad_state
        .read_to_string(&mut bad_resp)
        .await
        .expect("read bad state");
    assert!(bad_resp.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(bad_resp.contains("Cache-Control: no-store"));

    // 5. Valid callback -> 200 OK
    let mut ok = TcpStream::connect(addr).await.expect("connect valid");
    ok.write_all(
        format!(
            "GET /callback?state=expected-state&code=good-code-42 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .expect("write valid");
    let mut ok_resp = String::new();
    ok.read_to_string(&mut ok_resp).await.expect("read valid");
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(
        ok_resp.contains("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'")
    );

    let outcome = server.await.expect("join").expect("accepted code");
    assert_eq!(outcome, "good-code-42");
}

#[tokio::test]
async fn oauth_callback_times_out_slowloris_connection_and_accepts_next() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind callback");
    let addr = listener.local_addr().expect("addr");
    let port = addr.port();

    let server = tokio::spawn(async move {
        await_oauth_callback_with_read_timeout(
            &listener,
            "state-ok",
            Duration::from_secs(3),
            Duration::from_millis(120),
        )
        .await
    });

    // Slowloris client sends partial headers and stalls.
    let mut slow = TcpStream::connect(addr).await.expect("connect slow");
    slow.write_all(b"GET /callback?state=state-ok&code=stall HTTP/1.1\r\n")
        .await
        .expect("write partial");
    tokio::time::sleep(Duration::from_millis(250)).await;
    drop(slow);

    let mut good = TcpStream::connect(addr).await.expect("connect good");
    good.write_all(
        format!(
            "GET /callback?state=state-ok&code=after-slowloris HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .expect("write good");
    let mut resp = String::new();
    good.read_to_string(&mut resp).await.expect("read good");
    assert!(resp.starts_with("HTTP/1.1 200 OK"));

    let code = server.await.expect("join").expect("valid code");
    assert_eq!(code, "after-slowloris");
}

#[tokio::test]
async fn refresh_400_invalid_grant_returns_needs_reauth_with_zero_retries() {
    let (token_url, hits, server) =
        spawn_mock_token_server(vec![(400, r#"{"error":"invalid_grant"}"#)]).await;
    let client = test_oauth_client(token_url);
    let env = CredentialEnvelope {
        refresh_token: Some(SecretString::from("refresh-tok")),
        ..CredentialEnvelope::default()
    };

    let err = client
        .refresh_async(&env)
        .await
        .expect_err("expected NeedsReauth");
    assert!(matches!(err, RefreshError::NeedsReauth { .. }));
    assert_eq!(hits.load(Ordering::SeqCst), 1, "400 must never be retried");

    server.await.expect("server join");
}

#[tokio::test]
async fn refresh_503_then_200_succeeds_after_retry() {
    let (token_url, hits, server) = spawn_mock_token_server(vec![
        (503, r#"{"error":"temporarily_unavailable"}"#),
        (
            200,
            r#"{"access_token":"fresh-access","expires_in":3600,"token_type":"Bearer"}"#,
        ),
    ])
    .await;
    let client = test_oauth_client(token_url);
    let env = CredentialEnvelope {
        refresh_token: Some(SecretString::from("refresh-tok")),
        ..CredentialEnvelope::default()
    };

    let refreshed = client
        .refresh_async(&env)
        .await
        .expect("should succeed on retry");
    assert_eq!(
        refreshed
            .access_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("fresh-access")
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    server.await.expect("server join");
}

#[test]
fn decode_jwt_email_handles_valid_and_malformed_tokens() {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
    let payload = URL_SAFE_NO_PAD.encode(br#"{"email":"alice@example.com"}"#);
    let valid = format!("{header}.{payload}.sig");
    assert_eq!(
        decode_jwt_email(&valid).as_deref(),
        Some("alice@example.com")
    );

    let no_email_payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"12345"}"#);
    let no_email = format!("{header}.{no_email_payload}.sig");
    assert_eq!(decode_jwt_email(&no_email), None);

    assert_eq!(decode_jwt_email("not-a-jwt"), None);
    assert_eq!(decode_jwt_email(&format!("{header}.{payload}")), None);
    assert_eq!(
        decode_jwt_email(&format!("{header}.{payload}.sig.extra")),
        None
    );
    assert_eq!(decode_jwt_email(&format!(".{payload}.sig")), None);
    assert_eq!(decode_jwt_email("a.!!!not-base64!!!.c"), None);
    assert_eq!(decode_jwt_email(""), None);
}

#[test]
fn lossless_credential_envelope_preserves_existing_auth_method_and_extra() {
    let raw = json!({
        "access_token": "tok-a",
        "refresh_token": "tok-r",
        "auth_method": "enterprise",
        "custom_flag": true
    });
    let mut env: CredentialEnvelope = serde_json::from_value(raw).expect("parse");
    ensure_default_auth_method(&mut env);

    assert_eq!(env.extra.get("auth_method"), Some(&json!("enterprise")));
    assert_eq!(env.extra.get("custom_flag"), Some(&json!(true)));

    let mut fresh = CredentialEnvelope::default();
    ensure_default_auth_method(&mut fresh);
    assert_eq!(fresh.extra.get("auth_method"), Some(&json!("consumer")));
}

fn create_test_ide_db(db_path: &std::path::Path, key: &[u8; 32], payload_json: &[u8]) {
    let nonce_bytes = [3_u8; 12];
    let cipher = Aes256Gcm::new(key.into());
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), payload_json)
        .expect("encrypt");
    let mut blob = b"v10".to_vec();
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);

    let key_str =
        r#"secret://{"extensionId":"google.antigravity","key":"ag.account.Ide.User@Example.COM"}"#;
    let val_str = json!({ "data": blob }).to_string();

    let conn = Connection::open(db_path).expect("create db");
    conn.execute(
        "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)",
        [],
    )
    .expect("create table");
    conn.execute(
        "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
        [key_str, &val_str],
    )
    .expect("insert row");
}

#[test]
fn ide_sqlite_reads_readonly_and_merges_non_destructively() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("state.vscdb");
    let key = [7_u8; 32];
    let payload_json = br#"{"access_token":"ide-access","refresh_token":"ide-refresh","expiry_timestamp":1766230000000}"#;
    create_test_ide_db(&db_path, &key, payload_json);

    // Read-only SQLite read.
    let rows = read_encrypted_ide_items_sync(&db_path).expect("read rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].email.as_str(), "ide.user@example.com");

    // Decrypt + parse.
    let plaintext = decrypt_ide_secret_blob(&key, &rows[0].encrypted_blob).expect("decrypt");
    let incoming = parse_ide_secret_payload(&plaintext).expect("parse payload");

    let now = Utc::now();
    let mut vault = VaultData::default();
    let cli_id = AccountId::parse("cli@example.com").expect("cli id");
    vault.upsert(AccountRecord {
        id: cli_id.clone(),
        provider: ProviderKind::Agy,
        display_name: None,
        source: AccountSource::Cli,
        envelope: CredentialEnvelope {
            refresh_token: Some(SecretString::from("cli-refresh")),
            ..CredentialEnvelope::default()
        },
        last_updated: now,
    });

    // Adding a brand-new IDE account succeeds without deleting CLI accounts.
    assert_eq!(
        merge_ide_account(
            &mut vault,
            ProviderKind::Agy,
            rows[0].email.clone(),
            incoming,
            now
        ),
        MergeOutcome::Added
    );
    assert_eq!(vault.list(ProviderKind::Agy).len(), 2);

    // Attempting to overwrite a CLI account is ignored.
    let cli_override = CredentialEnvelope {
        refresh_token: Some(SecretString::from("ide-should-not-win")),
        ..CredentialEnvelope::default()
    };
    assert_eq!(
        merge_ide_account(
            &mut vault,
            ProviderKind::Agy,
            cli_id.clone(),
            cli_override,
            now
        ),
        MergeOutcome::PreservedExisting
    );
    assert_eq!(
        vault
            .find(ProviderKind::Agy, &cli_id)
            .and_then(|r| r.envelope.refresh_token.as_ref())
            .map(ExposeSecret::expose_secret),
        Some("cli-refresh")
    );

    // Updating an existing IDE account with a fresher expiry refreshes tokens.
    let fresher_expiry = vault
        .find(ProviderKind::Agy, &rows[0].email)
        .and_then(|r| r.envelope.expiry)
        .expect("existing IDE expiry")
        + chrono::Duration::hours(1);
    let ide_update = CredentialEnvelope {
        refresh_token: Some(SecretString::from("ide-refresh-v2")),
        expiry: Some(fresher_expiry),
        ..CredentialEnvelope::default()
    };
    assert_eq!(
        merge_ide_account(
            &mut vault,
            ProviderKind::Agy,
            rows[0].email.clone(),
            ide_update,
            now
        ),
        MergeOutcome::Updated
    );
    let rec = vault
        .find(ProviderKind::Agy, &rows[0].email)
        .expect("IDE record");
    assert_eq!(
        secret_opt(rec.envelope.refresh_token.as_ref()),
        Some("ide-refresh-v2")
    );
    assert_eq!(rec.envelope.expiry, Some(fresher_expiry));
}

fn secret_opt(s: Option<&SecretString>) -> Option<&str> {
    s.map(ExposeSecret::expose_secret)
}

#[test]
fn ide_sqlite_undated_incoming_does_not_overwrite_dated_refresh_token() {
    let now = Utc::now();
    let dated_expiry = now + chrono::Duration::hours(2);
    let prior_updated = now - chrono::Duration::minutes(15);
    let id = AccountId::parse("ide.undated@example.com").expect("valid id");
    let env_of = |at: &str, rt: &str, id_tok: Option<&str>, expiry| CredentialEnvelope {
        access_token: Some(SecretString::from(at.to_owned())),
        refresh_token: Some(SecretString::from(rt.to_owned())),
        id_token: id_tok.map(|s| SecretString::from(s.to_owned())),
        expiry,
        extra: serde_json::Map::new(),
    };

    let mut vault = VaultData::default();
    vault.upsert(AccountRecord {
        id: id.clone(),
        provider: ProviderKind::Agy,
        display_name: None,
        source: AccountSource::Ide,
        envelope: env_of("dated-at", "dated-rt", Some("dated-id"), Some(dated_expiry)),
        last_updated: prior_updated,
    });

    // 1. Undated incoming must NOT overwrite a dated vaulted IDE record's tokens.
    let undated = env_of("undated-at", "undated-rt", Some("undated-id"), None);
    assert_eq!(
        merge_ide_account(&mut vault, ProviderKind::Agy, id.clone(), undated, now),
        MergeOutcome::PreservedExisting
    );
    let preserved = vault.find(ProviderKind::Agy, &id).expect("record exists");
    assert_eq!(
        secret_opt(preserved.envelope.refresh_token.as_ref()),
        Some("dated-rt")
    );
    assert_eq!(
        secret_opt(preserved.envelope.access_token.as_ref()),
        Some("dated-at")
    );
    assert_eq!(
        secret_opt(preserved.envelope.id_token.as_ref()),
        Some("dated-id")
    );
    assert_eq!(preserved.last_updated, prior_updated);

    // 2. Missing refresh_token on a dated record IS backfilled without clobbering dated access_token.
    if let Some(rec) = vault.find_mut(ProviderKind::Agy, &id) {
        rec.envelope.refresh_token = None;
    }
    let backfill = env_of("undated-at-2", "backfilled-rt", None, None);
    assert_eq!(
        merge_ide_account(&mut vault, ProviderKind::Agy, id.clone(), backfill, now),
        MergeOutcome::Updated
    );
    let backfilled = vault.find(ProviderKind::Agy, &id).expect("record exists");
    assert_eq!(
        secret_opt(backfilled.envelope.refresh_token.as_ref()),
        Some("backfilled-rt")
    );
    assert_eq!(
        secret_opt(backfilled.envelope.access_token.as_ref()),
        Some("dated-at")
    );

    // 3. Undated vaulted record IS updated by an undated incoming record.
    let undated_id = AccountId::parse("ide.both-undated@example.com").expect("valid id");
    vault.upsert(AccountRecord {
        id: undated_id.clone(),
        provider: ProviderKind::Agy,
        display_name: None,
        source: AccountSource::Ide,
        envelope: env_of("old-at", "old-rt", None, None),
        last_updated: prior_updated,
    });
    let update = env_of("new-at", "new-rt", None, None);
    assert_eq!(
        merge_ide_account(
            &mut vault,
            ProviderKind::Agy,
            undated_id.clone(),
            update,
            now
        ),
        MergeOutcome::Updated
    );
    let merged_rec = vault
        .find(ProviderKind::Agy, &undated_id)
        .expect("record exists");
    assert_eq!(
        secret_opt(merged_rec.envelope.refresh_token.as_ref()),
        Some("new-rt")
    );
    assert_eq!(
        secret_opt(merged_rec.envelope.access_token.as_ref()),
        Some("new-at")
    );
    assert_eq!(merged_rec.last_updated, now);
}

#[test]
fn extract_email_handles_json_and_legacy_fallback_keys() {
    let json_key = r#"secret://{"extensionId":"x","key":"ag.account.dev@example.com"}"#;
    assert_eq!(
        extract_email_from_ide_key(json_key).map(|e| e.to_string()),
        Some("dev@example.com".to_owned())
    );

    let legacy_key = r#"secret://partial ag.account.legacy@example.com"}"#;
    assert_eq!(
        extract_email_from_ide_key(legacy_key).map(|e| e.to_string()),
        Some("legacy@example.com".to_owned())
    );
}

#[test]
fn escape_html_escapes_all_special_chars() {
    assert_eq!(
        escape_html(r#"<script>alert("x" & 'y')</script>"#),
        "&lt;script&gt;alert(&quot;x&quot; &amp; &#x27;y&#x27;)&lt;/script&gt;"
    );
}

#[test]
fn ide_sqlite_handles_blob_values_rejects_bad_types_and_redacts_json_errors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("blob_state.vscdb");

    let key_str =
        r#"secret://{"extensionId":"google.antigravity","key":"ag.account.blob@example.com"}"#;
    let blob_val = json!({ "data": [1, 2, 3, 4] }).to_string();
    let null_key =
        r#"secret://{"extensionId":"google.antigravity","key":"ag.account.null@example.com"}"#;

    let conn = Connection::open(&db_path).expect("create db");
    conn.execute(
        "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB)",
        [],
    )
    .expect("create table");
    conn.execute(
        "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
        rusqlite::params![key_str, blob_val.as_bytes()],
    )
    .expect("insert blob row");
    conn.execute(
        "INSERT INTO ItemTable (key, value) VALUES (?1, NULL)",
        rusqlite::params![null_key],
    )
    .expect("insert null row");
    drop(conn);

    let rows = read_encrypted_ide_items_sync(&db_path).expect("read blob rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].email.as_str(), "blob@example.com");
    assert_eq!(rows[0].encrypted_blob, vec![1, 2, 3, 4]);

    // Non-text/non-blob SQLite value must NOT be silently swallowed.
    let bad_db_path = dir.path().join("bad_type.vscdb");
    let bad_conn = Connection::open(&bad_db_path).expect("create bad db");
    bad_conn
        .execute(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value ANY)",
            [],
        )
        .expect("create bad table");
    bad_conn
        .execute(
            "INSERT INTO ItemTable (key, value) VALUES (?1, 12345)",
            rusqlite::params![key_str],
        )
        .expect("insert int row");
    drop(bad_conn);
    assert!(read_encrypted_ide_items_sync(&bad_db_path).is_err());

    // Malformed IDE secret JSON must report line/column only without echoing secrets.
    let secret_payload = br#"{"access_token":"SUPER_SECRET_IDE_TOK","broken"#;
    let err = parse_ide_secret_payload(secret_payload).expect_err("must fail");
    let msg = err.to_string();
    assert!(!msg.contains("SUPER_SECRET_IDE_TOK"));
    assert!(msg.contains("line"));
    assert!(msg.contains("column"));
}

#[test]
fn constant_time_eq_handles_equal_and_unequal_strings() {
    use tokshift::providers::agy::constant_time_eq;
    assert!(constant_time_eq("abc-123", "abc-123"));
    assert!(!constant_time_eq("abc-123", "abc-124"));
    assert!(!constant_time_eq("abc-123", "abc-1234"));
}

#[tokio::test]
async fn refresh_async_rejects_empty_access_token_and_preserves_existing_tokens() {
    for body in [
        "{}",
        r#"{"access_token":"","expires_in":3600}"#,
        r#"{"access_token":"   \t ","expires_in":3600}"#,
    ] {
        let (token_url, _hits, server) = spawn_mock_token_server(vec![(200, body)]).await;
        let client = test_oauth_client(token_url);
        let env = CredentialEnvelope {
            refresh_token: Some(SecretString::from("1//keep-refresh")),
            ..CredentialEnvelope::default()
        };
        let err = client
            .refresh_async(&env)
            .await
            .expect_err("empty access_token must fail");
        assert!(
            matches!(err, RefreshError::Transient { .. }),
            "expected Transient for {body}, got {err:?}"
        );
        server.await.expect("server join");
    }

    let (token_url, _hits, server) = spawn_mock_token_server(vec![(
        200,
        r#"{"access_token":"ya29.fresh","refresh_token":"   ","id_token":"","expires_in":3600}"#,
    )])
    .await;
    let client = test_oauth_client(token_url);
    let env = CredentialEnvelope {
        refresh_token: Some(SecretString::from("1//keep-refresh")),
        id_token: Some(SecretString::from("h.p.keep")),
        ..CredentialEnvelope::default()
    };
    let updated = client.refresh_async(&env).await.expect("refresh ok");
    assert_eq!(
        updated
            .access_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("ya29.fresh")
    );
    assert_eq!(
        updated
            .refresh_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("1//keep-refresh")
    );
    assert_eq!(
        updated.id_token.as_ref().map(ExposeSecret::expose_secret),
        Some("h.p.keep")
    );
    server.await.expect("server join");
}

#[tokio::test]
async fn exchange_code_rejects_empty_access_token_and_filters_blank_optional_tokens() {
    for body in ["{}", r#"{"access_token":"","expires_in":3600}"#] {
        let (token_url, _hits, server) = spawn_mock_token_server(vec![(200, body)]).await;
        let client = test_oauth_client(token_url);
        let err = client
            .exchange_code("code-1", "http://127.0.0.1:1/cb", "verifier-1")
            .await
            .expect_err("empty access_token must fail");
        assert!(matches!(err, tokshift::core::AppError::Transient(_)));
        server.await.expect("server join");
    }

    let (token_url, _hits, server) = spawn_mock_token_server(vec![(
        200,
        r#"{"access_token":"ya29.exchanged","refresh_token":"  ","id_token":"","expires_in":3600}"#,
    )])
    .await;
    let client = test_oauth_client(token_url);
    let env = client
        .exchange_code("code-1", "http://127.0.0.1:1/cb", "verifier-1")
        .await
        .expect("exchange ok");
    assert_eq!(
        env.access_token.as_ref().map(ExposeSecret::expose_secret),
        Some("ya29.exchanged")
    );
    assert!(env.refresh_token.is_none());
    assert!(env.id_token.is_none());
    server.await.expect("server join");
}

#[tokio::test]
async fn token_refresher_trait_succeeds_repeatedly_inside_async_runtime() {
    use tokshift::core::TokenRefresher;

    let (token_url, hits, server) = spawn_mock_token_server(vec![
        (200, r#"{"access_token":"fresh-1","expires_in":3600}"#),
        (200, r#"{"access_token":"fresh-2","expires_in":3600}"#),
    ])
    .await;
    let client = test_oauth_client(token_url);
    let id = AccountId::parse("refresh@example.com").expect("id");
    let env = CredentialEnvelope {
        refresh_token: Some(SecretString::from("1//rt")),
        ..CredentialEnvelope::default()
    };

    let client_for_first = client.clone();
    let id_for_first = id.clone();
    let env_for_first = env.clone();
    let first = tokio::task::spawn_blocking(move || {
        client_for_first.refresh(ProviderKind::Agy, &id_for_first, &env_for_first)
    })
    .await
    .expect("spawn_blocking join")
    .expect("first refresh");
    assert_eq!(
        first.access_token.as_ref().map(ExposeSecret::expose_secret),
        Some("fresh-1")
    );

    let second = tokio::task::spawn_blocking(move || client.refresh(ProviderKind::Agy, &id, &env))
        .await
        .expect("spawn_blocking join")
        .expect("second refresh");
    assert_eq!(
        second
            .access_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("fresh-2")
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    server.await.expect("server join");
}

#[tokio::test]
async fn oauth_callback_handles_idle_preconnect_sockets_concurrently() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind callback");
    let addr = listener.local_addr().expect("addr");
    let port = addr.port();

    let server = tokio::spawn(async move {
        await_oauth_callback_with_read_timeout(
            &listener,
            "state-concurrent",
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
    });

    // Open 3 speculative idle preconnect sockets that send nothing.
    let mut idle_sockets = Vec::new();
    for _ in 0..3 {
        idle_sockets.push(TcpStream::connect(addr).await.expect("preconnect"));
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let started = std::time::Instant::now();
    let mut real = TcpStream::connect(addr).await.expect("real callback");
    real.write_all(
        format!(
            "GET /callback?state=state-concurrent&code=fast-code HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .expect("write callback");

    let mut resp = String::new();
    real.read_to_string(&mut resp).await.expect("read resp");
    assert!(resp.starts_with("HTTP/1.1 200 OK"));

    let code = server.await.expect("join").expect("callback code");
    assert_eq!(code, "fast-code");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "idle preconnect sockets must not block callback (took {:?})",
        started.elapsed()
    );
    drop(idle_sockets);
}

#[test]
fn is_unified_credential_requires_the_explicit_marker() {
    use tokshift::providers::agy::is_unified_credential;

    let mut explicit = CredentialEnvelope::default();
    explicit.extra.insert("unified".to_owned(), json!(true));
    assert!(is_unified_credential(&explicit));

    let mut email_only = CredentialEnvelope::default();
    email_only
        .extra
        .insert("id_token_email".to_owned(), json!("unified@example.com"));
    assert!(!is_unified_credential(&email_only));

    let legacy = CredentialEnvelope {
        id_token: Some(SecretString::from("h.p.s")),
        ..CredentialEnvelope::default()
    };
    assert!(!is_unified_credential(&legacy));

    let manual = CredentialEnvelope {
        refresh_token: Some(SecretString::from("1//manual")),
        ..CredentialEnvelope::default()
    };
    assert!(!is_unified_credential(&manual));
}

#[cfg(windows)]
fn write_mock_login_script(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
    let path = dir.join(format!("{name}.cmd"));
    std::fs::write(&path, format!("@echo off\r\n{body}\r\n")).expect("write cmd script");
    path
}

#[cfg(unix)]
fn write_mock_login_script(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write sh script");
    let mut perms = std::fs::metadata(&path).expect("metadata").permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).expect("chmod");
    path
}

#[tokio::test]
async fn run_native_agy_login_background_silent_handles_success_and_sanitizes_stderr() {
    use tokshift::core::AppError;
    use tokshift::providers::agy::{AgyNativeLoginMode, run_native_agy_login};

    let dir = tempfile::tempdir().expect("tempdir");

    #[cfg(windows)]
    let ok_script = write_mock_login_script(
        dir.path(),
        "agy-ok",
        "if \"%1\"==\"login\" exit /b 0\r\nexit /b 2",
    );
    #[cfg(unix)]
    let ok_script = write_mock_login_script(
        dir.path(),
        "agy-ok",
        "if [ \"$1\" = \"login\" ]; then exit 0; fi\nexit 2",
    );
    run_native_agy_login(&ok_script, AgyNativeLoginMode::BackgroundSilent)
        .await
        .expect("mock login exit 0 should succeed");

    #[cfg(windows)]
    let fail_script = write_mock_login_script(
        dir.path(),
        "agy-fail",
        "echo Authorization: Bearer ya29.super_secret_token_999 1>&2\r\nexit /b 1",
    );
    #[cfg(unix)]
    let fail_script = write_mock_login_script(
        dir.path(),
        "agy-fail",
        "echo 'Authorization: Bearer ya29.super_secret_token_999' >&2\nexit 1",
    );
    let err = run_native_agy_login(&fail_script, AgyNativeLoginMode::BackgroundSilent)
        .await
        .expect_err("mock login exit 1 should fail");
    match err {
        AppError::Transient(msg) => {
            assert!(msg.contains("native agy login exited"), "got: {msg}");
            assert!(
                !msg.contains("ya29.super_secret_token_999"),
                "stderr secret leaked: {msg}"
            );
        }
        other => panic!("expected AppError::Transient, got {other:?}"),
    }

    let missing = dir.path().join("does-not-exist-agy");
    let err = run_native_agy_login(&missing, AgyNativeLoginMode::BackgroundSilent)
        .await
        .expect_err("missing binary must fail");
    assert!(matches!(err, AppError::Transient(_)));
}
