#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use std::ffi::OsStr;
use std::fs;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use tokshift::core::{
    AccountId, AccountRecord, AccountSource, AppError, CredentialEnvelope, CredentialStore,
    ProviderKind, RefreshError, SessionManager, SwitchOptions, TokenRefresher, VaultStore,
};
use tokshift::infra::crypto::{InMemoryKeyProvider, MasterKey};
use tokshift::providers::codex::{
    CodexAuthMode, CodexCredentialStore, CodexProvider, CodexStoreMode, api_key_account_id,
    auth_mode_of, envelope_from_api_key, parse_codex_auth_json, resolve_codex_paths,
    serialize_codex_keyring_json,
};
use tokshift::providers::{AccountProvider, IdeSyncSupport, OAuthSupport, QuotaSupport};

struct FailingRefresher;

impl TokenRefresher for FailingRefresher {
    fn refresh(
        &self,
        _provider: ProviderKind,
        _account_id: &AccountId,
        _envelope: &CredentialEnvelope,
    ) -> Result<CredentialEnvelope, RefreshError> {
        Err(RefreshError::Transient {
            reason: "refresh should not be called in this test".to_owned(),
        })
    }
}

fn make_jwt(email: &str, exp_secs: i64) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let payload_json = json!({
        "email": email,
        "exp": exp_secs,
    });
    let payload = URL_SAFE_NO_PAD.encode(payload_json.to_string().as_bytes());
    format!("{header}.{payload}.sig")
}

struct OAuthFixture<'a> {
    email: &'a str,
    account_id: &'a str,
    access: &'a str,
    refresh: &'a str,
    last_refresh: &'a str,
    exp_secs: i64,
    extra_top: (&'a str, Value),
    extra_token: (&'a str, Value),
}

fn make_codex_oauth_json(fixture: &OAuthFixture<'_>) -> Value {
    let id_token = make_jwt(fixture.email, fixture.exp_secs);
    let mut tokens = json!({
        "id_token": id_token,
        "access_token": fixture.access,
        "refresh_token": fixture.refresh,
        "account_id": fixture.account_id,
    });
    tokens.as_object_mut().unwrap().insert(
        fixture.extra_token.0.to_owned(),
        fixture.extra_token.1.clone(),
    );

    let mut root = json!({
        "auth_mode": "chatgpt",
        "OPENAI_API_KEY": Value::Null,
        "tokens": tokens,
        "last_refresh": fixture.last_refresh,
    });
    root.as_object_mut()
        .unwrap()
        .insert(fixture.extra_top.0.to_owned(), fixture.extra_top.1.clone());
    root
}

fn read_json_file(path: &std::path::Path) -> Value {
    let raw = fs::read_to_string(path).expect("read json file");
    serde_json::from_str(&raw).expect("parse json file")
}

#[test]
fn oauth_switch_a_b_a_preserves_metadata_extra_fields_and_rotated_refresh_token() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join("auth.json");
    let config_path = dir.path().join("config.toml");
    let vault_path = dir.path().join("vault.json");
    let switch_event_path = dir.path().join("active_switch.json");

    let now = Utc::now();
    let exp = (now + Duration::hours(2)).timestamp();

    let id_a = AccountId::parse("alice@example.com").expect("id a");
    let id_b = AccountId::parse("bob@example.com").expect("id b");

    let raw_a = make_codex_oauth_json(&OAuthFixture {
        email: "alice@example.com",
        account_id: "org-alice-123",
        access: "at-alice-1",
        refresh: "rt-alice-1",
        last_refresh: "2026-12-20T10:00:00Z",
        exp_secs: exp,
        extra_top: ("future_top_a", json!({"nested": true})),
        extra_token: ("token_meta_a", json!("keep-me")),
    });
    let raw_b = make_codex_oauth_json(&OAuthFixture {
        email: "bob@example.com",
        account_id: "org-bob-456",
        access: "at-bob-1",
        refresh: "rt-bob-1",
        last_refresh: "2026-12-20T10:05:00Z",
        exp_secs: exp,
        extra_top: ("future_top_b", json!([1, 2, 3])),
        extra_token: ("token_meta_b", json!("keep-bob")),
    });

    let env_a = parse_codex_auth_json(&raw_a.to_string())
        .expect("parse a")
        .envelope;
    let env_b = parse_codex_auth_json(&raw_b.to_string())
        .expect("parse b")
        .envelope;

    let vault = VaultStore::new(vault_path, InMemoryKeyProvider::new(MasterKey::generate()));
    vault
        .upsert(AccountRecord {
            id: id_a.clone(),
            provider: ProviderKind::Codex,
            display_name: Some("Alice".to_owned()),
            source: AccountSource::Oauth,
            envelope: env_a,
            last_updated: now,
        })
        .expect("upsert a");
    vault
        .upsert(AccountRecord {
            id: id_b.clone(),
            provider: ProviderKind::Codex,
            display_name: Some("Bob".to_owned()),
            source: AccountSource::Oauth,
            envelope: env_b,
            last_updated: now,
        })
        .expect("upsert b");

    // Simulate Codex having rotated Alice's refresh_token and last_refresh on disk.
    let rotated_a = make_codex_oauth_json(&OAuthFixture {
        email: "alice@example.com",
        account_id: "org-alice-123",
        access: "at-alice-rotated",
        refresh: "rt-alice-rotated",
        last_refresh: "2026-12-20T11:30:00Z",
        exp_secs: exp + 3_600,
        extra_top: ("future_top_a", json!({"nested": true})),
        extra_token: ("token_meta_a", json!("keep-me")),
    });
    fs::write(
        &auth_path,
        serde_json::to_string_pretty(&rotated_a).unwrap(),
    )
    .unwrap();

    let store = CodexCredentialStore::with_paths(auth_path.clone(), config_path);
    let refresher = FailingRefresher;
    let manager = SessionManager::new(&vault, &store, &refresher, switch_event_path);

    // Switch A -> B: should capture rotated refresh token for A before writing B.
    let out_b = manager
        .switch_to(ProviderKind::Codex, &id_b, now, SwitchOptions::default())
        .expect("switch to b");
    assert_eq!(out_b.captured_previous.as_ref(), Some(&id_a));

    let disk_b = read_json_file(&auth_path);
    assert_eq!(disk_b["auth_mode"], json!("chatgpt"));
    assert_eq!(disk_b["tokens"]["account_id"], json!("org-bob-456"));
    assert_eq!(disk_b["tokens"]["refresh_token"], json!("rt-bob-1"));
    assert_eq!(disk_b["tokens"]["token_meta_b"], json!("keep-bob"));
    assert_eq!(disk_b["last_refresh"], json!("2026-12-20T10:05:00Z"));
    assert_eq!(disk_b["future_top_b"], json!([1, 2, 3]));
    assert!(disk_b.get("OPENAI_API_KEY").is_none());

    // Switch B -> A: Alice must come back with the rotated refresh token & all extra fields.
    let out_a = manager
        .switch_to(ProviderKind::Codex, &id_a, now, SwitchOptions::default())
        .expect("switch back to a");
    assert_eq!(out_a.account_id, id_a);

    let disk_a = read_json_file(&auth_path);
    assert_eq!(disk_a["auth_mode"], json!("chatgpt"));
    assert_eq!(disk_a["tokens"]["account_id"], json!("org-alice-123"));
    assert_eq!(disk_a["tokens"]["access_token"], json!("at-alice-rotated"));
    assert_eq!(disk_a["tokens"]["refresh_token"], json!("rt-alice-rotated"));
    assert_eq!(disk_a["tokens"]["token_meta_a"], json!("keep-me"));
    assert_eq!(disk_a["last_refresh"], json!("2026-12-20T11:30:00Z"));
    assert_eq!(disk_a["future_top_a"], json!({"nested": true}));
    assert!(disk_a.get("OPENAI_API_KEY").is_none());
}

#[test]
fn switch_oauth_to_api_key_and_back_separates_fields_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join("auth.json");
    let config_path = dir.path().join("config.toml");

    let store = CodexCredentialStore::with_paths(auth_path.clone(), config_path);
    let exp = (Utc::now() + Duration::hours(1)).timestamp();
    let oauth_json = make_codex_oauth_json(&OAuthFixture {
        email: "oauth@example.com",
        account_id: "org-oauth-9",
        access: "at-oauth",
        refresh: "rt-oauth",
        last_refresh: "2026-12-20T09:00:00Z",
        exp_secs: exp,
        extra_top: ("custom_oauth", json!("yes")),
        extra_token: ("token_extra", json!(42)),
    });
    let oauth_env = parse_codex_auth_json(&oauth_json.to_string())
        .expect("parse oauth")
        .envelope;
    let api_env = envelope_from_api_key(SecretString::from("sk-codex-test-api-key-999"));

    let oauth_id = AccountId::parse("oauth@example.com").unwrap();
    let api_id = AccountId::parse("api-profile").unwrap();

    // Write OAuth first.
    store
        .write_active(ProviderKind::Codex, &oauth_id, &oauth_env)
        .expect("write oauth");
    let after_oauth = read_json_file(&auth_path);
    assert!(after_oauth.get("tokens").is_some());
    assert!(after_oauth.get("OPENAI_API_KEY").is_none());

    // Switch to API Key: stale `tokens`, `account_id`, `last_refresh`, `auth_mode` must be gone.
    store
        .write_active(ProviderKind::Codex, &api_id, &api_env)
        .expect("write api key");
    let after_api = read_json_file(&auth_path);
    assert_eq!(
        after_api["OPENAI_API_KEY"],
        json!("sk-codex-test-api-key-999")
    );
    assert!(after_api.get("tokens").is_none());
    assert!(after_api.get("account_id").is_none());
    assert!(after_api.get("last_refresh").is_none());
    assert!(after_api.get("auth_mode").is_none());

    // Reading back API key keeps secret redacted in Debug and detects ApiKey mode.
    let read_api = store
        .read_active(ProviderKind::Codex)
        .expect("read api")
        .expect("present");
    assert_eq!(auth_mode_of(&read_api.envelope), CodexAuthMode::ApiKey);
    assert_eq!(
        read_api
            .envelope
            .access_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("sk-codex-test-api-key-999")
    );
    let debug_api = format!("{read_api:?}");
    assert!(debug_api.contains("REDACTED"));
    assert!(!debug_api.contains("sk-codex-test-api-key-999"));

    // Switch back to OAuth: stale `OPENAI_API_KEY` must be gone.
    store
        .write_active(ProviderKind::Codex, &oauth_id, &oauth_env)
        .expect("write oauth again");
    let after_oauth_again = read_json_file(&auth_path);
    assert_eq!(after_oauth_again["auth_mode"], json!("chatgpt"));
    assert_eq!(
        after_oauth_again["tokens"]["account_id"],
        json!("org-oauth-9")
    );
    assert_eq!(after_oauth_again["tokens"]["token_extra"], json!(42));
    assert_eq!(after_oauth_again["custom_oauth"], json!("yes"));
    assert!(after_oauth_again.get("OPENAI_API_KEY").is_none());
}

#[test]
fn config_toml_parses_store_mode_read_only_with_unknown_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join("auth.json");
    let config_path = dir.path().join("config.toml");
    let store = CodexCredentialStore::with_paths(auth_path, config_path.clone());

    // Missing config.toml defaults to File.
    assert_eq!(store.resolve_store_mode().unwrap(), CodexStoreMode::File);

    for (raw_mode, expected) in [
        ("file", CodexStoreMode::File),
        ("keyring", CodexStoreMode::Keyring),
        ("auto", CodexStoreMode::Auto),
    ] {
        let content = format!(
            "model = \"gpt-5-codex\"\n\
             cli_auth_credentials_store = \"{raw_mode}\"\n\
             [profiles.work]\n\
             sandbox = \"workspace-write\"\n"
        );
        fs::write(&config_path, &content).unwrap();
        assert_eq!(store.resolve_store_mode().unwrap(), expected);
        // config.toml must never be modified.
        assert_eq!(fs::read_to_string(&config_path).unwrap(), content);
    }
}

#[test]
fn corrupt_auth_json_returns_err_without_overwriting_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join("auth.json");
    let config_path = dir.path().join("config.toml");

    let corrupt_content = r#"{"OPENAI_API_KEY": "sk-secret-must-not-appear", broken"#;
    fs::write(&auth_path, corrupt_content).unwrap();

    let store = CodexCredentialStore::with_paths(auth_path.clone(), config_path);
    let err = store
        .read_active(ProviderKind::Codex)
        .expect_err("corrupt auth.json must error");
    assert_eq!(err.kind(), "vaultCorrupt");
    assert!(!err.to_string().contains("sk-secret-must-not-appear"));
    assert_eq!(fs::read_to_string(&auth_path).unwrap(), corrupt_content);
}

#[test]
fn secret_redaction_and_provider_namespace_isolation() {
    let exp = (Utc::now() + Duration::hours(1)).timestamp();
    let oauth_json = make_codex_oauth_json(&OAuthFixture {
        email: "secret@example.com",
        account_id: "org-secret",
        access: "super-secret-access-token",
        refresh: "super-secret-refresh-token",
        last_refresh: "2026-12-20T12:00:00Z",
        exp_secs: exp,
        extra_top: ("meta", json!("ok")),
        extra_token: ("tmeta", json!("ok")),
    });
    let active = parse_codex_auth_json(&oauth_json.to_string()).expect("parse");
    let debug_out = format!("{active:?}");
    assert!(debug_out.contains("REDACTED"));
    assert!(!debug_out.contains("super-secret-access-token"));
    assert!(!debug_out.contains("super-secret-refresh-token"));

    // Verify wrong provider is rejected by CodexCredentialStore.
    let dir = tempfile::tempdir().expect("tempdir");
    let store = CodexCredentialStore::with_paths(
        dir.path().join("auth.json"),
        dir.path().join("config.toml"),
    );
    let err = store
        .read_active(ProviderKind::Agy)
        .expect_err("agy must be rejected");
    assert_eq!(err.kind(), "unsupported");

    // Verify CodexProvider capability matrix.
    let oauth_provider = CodexProvider::new(CodexAuthMode::ChatGptOAuth);
    assert_eq!(oauth_provider.kind(), ProviderKind::Codex);
    assert_eq!(oauth_provider.display_name(), "OpenAI Codex");
    assert_eq!(
        oauth_provider.capabilities().quota,
        QuotaSupport::ExperimentalApi
    );
    assert_eq!(oauth_provider.capabilities().oauth, OAuthSupport::Supported);
    assert_eq!(
        oauth_provider.capabilities().ide_sync,
        IdeSyncSupport::Unsupported
    );

    let key_provider = CodexProvider::new(CodexAuthMode::ApiKey);
    assert_eq!(key_provider.capabilities().quota, QuotaSupport::Unsupported);
    assert_eq!(key_provider.capabilities().oauth, OAuthSupport::Unsupported);
    assert_eq!(
        key_provider.capabilities().ide_sync,
        IdeSyncSupport::Unsupported
    );

    // Verify vault namespace isolation for ProviderKind::Codex.
    let vault = VaultStore::new(
        dir.path().join("vault.json"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let shared_id = AccountId::parse("shared@example.com").unwrap();
    vault
        .upsert(AccountRecord {
            id: shared_id.clone(),
            provider: ProviderKind::Codex,
            display_name: None,
            source: AccountSource::Oauth,
            envelope: active.envelope,
            last_updated: Utc::now(),
        })
        .unwrap();
    assert!(
        vault
            .find(ProviderKind::Codex, &shared_id)
            .unwrap()
            .is_some()
    );
    assert!(vault.find(ProviderKind::Agy, &shared_id).unwrap().is_none());
    assert!(
        vault
            .find(ProviderKind::Claude, &shared_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn multiple_codex_api_keys_have_distinct_deterministic_non_secret_ids() {
    let key1 = "sk-codex-alpha-secret-value-111";
    let key2 = "sk-codex-beta-secret-value-222";
    let id1 = api_key_account_id(key1).expect("id1");
    let id2 = api_key_account_id(key2).expect("id2");

    assert_ne!(id1, id2);
    assert_eq!(id1, api_key_account_id(key1).expect("deterministic"));
    assert!(id1.as_str().starts_with("codex-api-"));
    assert!(!id1.as_str().contains("alpha"));
    assert!(!id1.as_str().contains("secret"));

    let raw = json!({ "OPENAI_API_KEY": key1 }).to_string();
    let active = parse_codex_auth_json(&raw).expect("parse api key");
    assert_eq!(active.account_id, Some(id1));
}

#[test]
fn parse_oauth_prefers_access_token_exp_over_id_token_exp() {
    let id_exp = 1_900_000_000_i64;
    let access_exp = 1_800_000_000_i64;
    let id_token = make_jwt("user@example.com", id_exp);
    let access_token = make_jwt("user@example.com", access_exp);

    let raw = json!({
        "auth_mode": "chatgpt",
        "tokens": {
            "id_token": id_token,
            "access_token": access_token,
            "refresh_token": "rt-1"
        }
    })
    .to_string();

    let active = parse_codex_auth_json(&raw).expect("parse oauth");
    assert_eq!(
        active.envelope.expiry.map(|dt| dt.timestamp()),
        Some(access_exp)
    );
}

#[test]
fn parse_oauth_reads_nested_openai_profile_email_claim() {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let payload_json = json!({
        "https://api.openai.com/profile": {
            "email": "nested.user@example.com"
        },
        "exp": 1_900_000_000_i64
    });
    let payload = URL_SAFE_NO_PAD.encode(payload_json.to_string().as_bytes());
    let id_token = format!("{header}.{payload}.sig");

    let raw = json!({
        "auth_mode": "chatgpt",
        "tokens": {
            "id_token": id_token,
            "access_token": "at-nested",
            "refresh_token": "rt-nested",
            "account_id": "acct-fallback-id"
        }
    })
    .to_string();

    let active = parse_codex_auth_json(&raw).expect("parse nested email jwt");
    assert_eq!(
        active.account_id.as_ref().map(AccountId::as_str),
        Some("nested.user@example.com")
    );

    // Fallback to tokens.account_id when neither top-level nor nested email is present.
    let no_email_payload = URL_SAFE_NO_PAD.encode(r#"{"exp":1900000000}"#.as_bytes());
    let no_email_token = format!("{header}.{no_email_payload}.sig");
    let raw_fallback = json!({
        "auth_mode": "chatgpt",
        "tokens": {
            "id_token": no_email_token,
            "access_token": "at-fallback",
            "account_id": "acct-fallback-id"
        }
    })
    .to_string();
    let fallback = parse_codex_auth_json(&raw_fallback).expect("parse fallback account_id");
    assert_eq!(
        fallback.account_id.as_ref().map(AccountId::as_str),
        Some("acct-fallback-id")
    );
}

#[test]
fn explicit_store_mode_distinguishes_omitted_default_from_explicit_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join("auth.json");
    let config_path = dir.path().join("config.toml");
    let store = CodexCredentialStore::with_paths(auth_path, config_path.clone());

    assert_eq!(store.resolve_explicit_store_mode().unwrap(), None);
    assert_eq!(store.resolve_store_mode().unwrap(), CodexStoreMode::File);

    fs::write(&config_path, "model = \"gpt-5-codex\"\n").unwrap();
    assert_eq!(store.resolve_explicit_store_mode().unwrap(), None);
    assert_eq!(store.resolve_store_mode().unwrap(), CodexStoreMode::File);

    fs::write(&config_path, "cli_auth_credentials_store = \"file\"\n").unwrap();
    assert_eq!(
        store.resolve_explicit_store_mode().unwrap(),
        Some(CodexStoreMode::File)
    );
    assert_eq!(store.resolve_store_mode().unwrap(), CodexStoreMode::File);

    fs::write(&config_path, "cli_auth_credentials_store = \"keyring\"\n").unwrap();
    assert_eq!(
        store.resolve_explicit_store_mode().unwrap(),
        Some(CodexStoreMode::Keyring)
    );
}

#[test]
fn resolve_codex_paths_uses_codex_home_when_set() {
    let codex_home = OsStr::new("/custom/codex-profile");
    let expected_auth = PathBuf::from(codex_home).join("auth.json");
    let expected_config = PathBuf::from(codex_home).join("config.toml");

    let with_home = resolve_codex_paths(Some(codex_home), Some(PathBuf::from("/home/user")))
        .expect("should resolve with home present");
    assert_eq!(with_home, (expected_auth.clone(), expected_config.clone()));

    let without_home = resolve_codex_paths(Some(codex_home), None)
        .expect("should resolve even when home is unavailable");
    assert_eq!(without_home, (expected_auth, expected_config));
}

#[test]
fn resolve_codex_paths_falls_back_to_home_when_codex_home_is_blank_or_whitespace() {
    let home = PathBuf::from("/home/alice");
    let expected = (
        home.join(".codex").join("auth.json"),
        home.join(".codex").join("config.toml"),
    );

    for raw in ["", "   ", "\t\n "] {
        let resolved = resolve_codex_paths(Some(OsStr::new(raw)), Some(home.clone()))
            .expect("blank CODEX_HOME should fall back to home");
        assert_eq!(resolved, expected, "raw value: {raw:?}");
    }
}

#[test]
fn resolve_codex_paths_falls_back_to_home_when_codex_home_is_none() {
    let home = PathBuf::from("/home/bob");
    let resolved = resolve_codex_paths(None, Some(home.clone())).expect("should fall back");
    assert_eq!(
        resolved,
        (
            home.join(".codex").join("auth.json"),
            home.join(".codex").join("config.toml"),
        )
    );
}

#[test]
fn resolve_codex_paths_returns_not_found_when_codex_home_and_home_missing() {
    let err_none =
        resolve_codex_paths(None, None).expect_err("missing codex_home and home must fail");
    assert!(matches!(err_none, AppError::NotFound(_)));

    let err_blank = resolve_codex_paths(Some(OsStr::new("   ")), None)
        .expect_err("blank codex_home with missing home must fail");
    assert!(matches!(err_blank, AppError::NotFound(_)));
}

#[cfg(windows)]
#[test]
fn resolve_codex_paths_preserves_non_utf8_codex_home() {
    use std::os::windows::ffi::OsStringExt;

    let raw = std::ffi::OsString::from_wide(&[0x0043, 0x003A, 0x005C, 0xD800]);
    assert!(raw.to_str().is_none(), "test fixture must be non-UTF-8");

    let resolved = resolve_codex_paths(Some(raw.as_os_str()), None)
        .expect("non-UTF-8 CODEX_HOME should be preserved");
    let base = PathBuf::from(&raw);
    assert_eq!(resolved, (base.join("auth.json"), base.join("config.toml")));
}

#[cfg(unix)]
#[test]
fn resolve_codex_paths_preserves_non_utf8_codex_home() {
    use std::os::unix::ffi::OsStrExt;

    let raw = OsStr::from_bytes(b"/tmp/codex-\xff");
    assert!(raw.to_str().is_none(), "test fixture must be non-UTF-8");

    let resolved =
        resolve_codex_paths(Some(raw), None).expect("non-UTF-8 CODEX_HOME should be preserved");
    let base = PathBuf::from(raw);
    assert_eq!(resolved, (base.join("auth.json"), base.join("config.toml")));
}

#[test]
fn parse_codex_auth_json_routes_api_key_even_with_empty_or_stale_tokens() {
    for payload in [
        json!({
            "auth_mode": "api_key",
            "OPENAI_API_KEY": "sk-key-with-empty-tokens",
            "tokens": {}
        }),
        json!({
            "auth_mode": "apikey",
            "OPENAI_API_KEY": "sk-key-with-empty-tokens",
            "tokens": {}
        }),
        json!({
            "auth_mode": "api_key",
            "OPENAI_API_KEY": "sk-key-with-empty-tokens",
            "tokens": { "access_token": "stale-oauth-token" }
        }),
    ] {
        let active = parse_codex_auth_json(&payload.to_string()).expect("parse api key");
        assert_eq!(auth_mode_of(&active.envelope), CodexAuthMode::ApiKey);
        assert_eq!(
            active
                .envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("sk-key-with-empty-tokens")
        );
        assert!(!active.envelope.extra.contains_key("tokens"));
    }

    let empty_tokens = json!({ "auth_mode": "chatgpt", "tokens": {} }).to_string();
    let err = parse_codex_auth_json(&empty_tokens).expect_err("empty tokens must fail");
    assert!(matches!(err, AppError::VaultCorrupt(_)));

    let ws_tokens = json!({
        "auth_mode": "chatgpt",
        "tokens": { "access_token": "  ", "refresh_token": "\t" }
    })
    .to_string();
    let err_ws = parse_codex_auth_json(&ws_tokens).expect_err("whitespace tokens must fail");
    assert!(matches!(err_ws, AppError::VaultCorrupt(_)));
}

#[test]
fn serialize_codex_keyring_json_outputs_compact_round_trippable_json() {
    let exp = (Utc::now() + Duration::hours(1)).timestamp();
    let oauth_json = make_codex_oauth_json(&OAuthFixture {
        email: "compact@example.com",
        account_id: "org-compact",
        access: "at-compact-value",
        refresh: "rt-compact-value",
        last_refresh: "2026-12-20T12:00:00Z",
        exp_secs: exp,
        extra_top: ("meta", json!("ok")),
        extra_token: ("tmeta", json!(1)),
    });
    let active = parse_codex_auth_json(&oauth_json.to_string()).expect("parse oauth");
    let compact = serialize_codex_keyring_json(&active.envelope).expect("serialize compact");
    assert!(
        !compact.contains('\n'),
        "compact keyring JSON has no newlines"
    );
    let reparsed = parse_codex_auth_json(&compact).expect("reparse compact");
    assert_eq!(
        reparsed.account_id.as_ref().map(AccountId::as_str),
        Some("compact@example.com")
    );
}
