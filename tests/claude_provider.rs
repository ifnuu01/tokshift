//! Isolated integration tests for the Claude Code provider (`src/providers/claude.rs`).
//!
//! Every test runs inside a dedicated `tempfile::tempdir()` and never touches the
//! user's real `~/.claude` or `~/.claude.json` files.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value, json};

use tokshift::core::vault::{AccountRecord, AccountSource, VaultStore};
use tokshift::core::{
    AccountId, AppError, CredentialEnvelope, CredentialStore, ProviderKind, RefreshError,
    SessionManager, SwitchOptions,
};
use tokshift::infra::crypto::{InMemoryKeyProvider, MASTER_KEY_LEN, MasterKey};
use tokshift::providers::claude::{
    CLAUDE_KEYRING_SERVICE, CLAUDE_OAUTH_ACCOUNT_META_KEY, CLAUDE_OAUTH_KEY, ClaudeCredentialStore,
    ClaudeProvider, LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY, NoopClaudeRefresher,
    ResolvedClaudePaths, claude_keychain_service, claude_placeholder_account_id,
    resolve_claude_keychain_user, resolve_claude_paths, resolve_claude_paths_with_orca,
    resolve_orca_pointer_path,
};
use tokshift::providers::{AccountProvider, IdeSyncSupport, OAuthSupport, QuotaSupport};

struct TestEnv {
    _dir: tempfile::TempDir,
    creds_path: PathBuf,
    claude_json_path: PathBuf,
    event_path: PathBuf,
    vault: VaultStore<InMemoryKeyProvider>,
}

impl TestEnv {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let creds_path = dir.path().join(".claude").join(".credentials.json");
        let claude_json_path = dir.path().join(".claude.json");
        let vault_path = dir.path().join("vault.json");
        let event_path = dir.path().join("active_switch.json");
        fs::create_dir_all(creds_path.parent().expect("parent")).expect("mkdir .claude");
        Self {
            _dir: dir,
            creds_path,
            claude_json_path,
            event_path,
            vault: VaultStore::new(vault_path, memory_key_provider()),
        }
    }

    fn write_json(path: &Path, value: &Value) {
        fs::write(path, serde_json::to_vec_pretty(value).expect("serialize")).expect("write");
    }

    fn read_json(path: &Path) -> Value {
        serde_json::from_slice(&fs::read(path).expect("read")).expect("parse")
    }

    fn store(&self) -> ClaudeCredentialStore {
        ClaudeCredentialStore::with_paths(self.creds_path.clone(), self.claude_json_path.clone())
    }
}

fn memory_key_provider() -> InMemoryKeyProvider {
    InMemoryKeyProvider::new(MasterKey::from_bytes([0x42; MASTER_KEY_LEN]))
}

fn make_record(
    provider: ProviderKind,
    email: &str,
    access: &str,
    refresh: &str,
    expiry: DateTime<Utc>,
    extra: Map<String, Value>,
) -> AccountRecord {
    AccountRecord {
        id: AccountId::parse(email).expect("valid email"),
        provider,
        display_name: None,
        source: AccountSource::Oauth,
        envelope: CredentialEnvelope {
            access_token: Some(SecretString::from(access.to_owned())),
            refresh_token: Some(SecretString::from(refresh.to_owned())),
            id_token: None,
            expiry: Some(expiry),
            extra,
        },
        last_updated: Utc::now(),
    }
}

fn extra_with(pairs: &[(&str, Value)]) -> Map<String, Value> {
    let mut map = Map::new();
    for (k, v) in pairs {
        map.insert((*k).to_owned(), v.clone());
    }
    map
}

#[test]
fn provider_metadata_and_capabilities_match_contract() {
    let provider = ClaudeProvider;
    assert_eq!(provider.kind(), ProviderKind::Claude);
    assert_eq!(provider.display_name(), "Claude Code");

    let caps = provider.capabilities();
    assert_eq!(caps.quota, QuotaSupport::ExperimentalApi);
    assert_eq!(caps.oauth, OAuthSupport::Supported);
    assert_eq!(caps.ide_sync, IdeSyncSupport::Unsupported);
    assert!(caps.supports_quota());
    assert!(caps.supports_oauth());
    assert!(!caps.supports_ide_sync());
}

#[test]
fn switch_a_to_b_to_a_preserves_mcp_oauth_and_unknown_sibling_keys() {
    let env = TestEnv::new();
    let now = Utc::now();
    let future = now + Duration::hours(2);

    let initial_creds = json!({
        "mcpOAuth": { "linear": { "serverUrl": "https://mcp.linear.app", "token": "mcp-1" } },
        "futureTopLevelKey": { "enabled": true, "version": 42 },
        "claudeAiOauth": {
            "accessToken": "sk-ant-oat01-a",
            "refreshToken": "sk-ant-ort01-a",
            "expiresAt": future.timestamp_millis(),
            "scopes": ["user:inference", "user:profile"],
            "subscriptionType": "max",
            "rateLimitTier": "default_claude_max_5x"
        }
    });
    let initial_claude_json = json!({
        "oauthAccount": { "emailAddress": "alice@example.com", "accountUuid": "uuid-a" },
        "projects": { "/repo": { "allowedTools": ["Read"] } },
        "mcpServers": { "custom": { "command": "node" } }
    });
    TestEnv::write_json(&env.creds_path, &initial_creds);
    TestEnv::write_json(&env.claude_json_path, &initial_claude_json);

    let extra_a = extra_with(&[
        ("scopes", json!(["user:inference", "user:profile"])),
        ("subscriptionType", json!("max")),
        ("rateLimitTier", json!("default_claude_max_5x")),
    ]);
    let extra_b = extra_with(&[
        ("scopes", json!(["user:inference"])),
        ("subscriptionType", json!("pro")),
    ]);
    env.vault
        .upsert(make_record(
            ProviderKind::Claude,
            "alice@example.com",
            "sk-ant-oat01-a",
            "sk-ant-ort01-a",
            future,
            extra_a,
        ))
        .expect("upsert alice");
    env.vault
        .upsert(make_record(
            ProviderKind::Claude,
            "bob@example.com",
            "sk-ant-oat01-b",
            "sk-ant-ort01-b",
            future,
            extra_b,
        ))
        .expect("upsert bob");

    let store = env.store();
    let refresher = NoopClaudeRefresher;
    let manager = SessionManager::new(&env.vault, &store, &refresher, env.event_path.clone());
    let alice_id = AccountId::parse("alice@example.com").expect("alice");
    let bob_id = AccountId::parse("bob@example.com").expect("bob");

    // Switch A -> B: top-level keys preserved, A's rateLimitTier must not leak into B.
    manager
        .switch_to(ProviderKind::Claude, &bob_id, now, SwitchOptions::default())
        .expect("switch to bob");
    let after_bob = TestEnv::read_json(&env.creds_path);
    assert_eq!(after_bob["mcpOAuth"], initial_creds["mcpOAuth"]);
    assert_eq!(
        after_bob["futureTopLevelKey"],
        initial_creds["futureTopLevelKey"]
    );
    assert_eq!(
        after_bob[CLAUDE_OAUTH_KEY]["accessToken"],
        json!("sk-ant-oat01-b")
    );
    assert_eq!(
        after_bob[CLAUDE_OAUTH_KEY]["subscriptionType"],
        json!("pro")
    );
    assert!(after_bob[CLAUDE_OAUTH_KEY].get("rateLimitTier").is_none());

    // Switch B -> A: all of A's fields and sibling keys remain intact.
    manager
        .switch_to(
            ProviderKind::Claude,
            &alice_id,
            now,
            SwitchOptions::default(),
        )
        .expect("switch back to alice");
    let after_alice = TestEnv::read_json(&env.creds_path);
    assert_eq!(after_alice["mcpOAuth"], initial_creds["mcpOAuth"]);
    assert_eq!(
        after_alice["futureTopLevelKey"],
        initial_creds["futureTopLevelKey"]
    );
    assert_eq!(
        after_alice[CLAUDE_OAUTH_KEY]["accessToken"],
        json!("sk-ant-oat01-a")
    );
    assert_eq!(
        after_alice[CLAUDE_OAUTH_KEY]["refreshToken"],
        json!("sk-ant-ort01-a")
    );
    assert_eq!(
        after_alice[CLAUDE_OAUTH_KEY]["rateLimitTier"],
        json!("default_claude_max_5x")
    );
}

#[test]
fn sync_oauth_account_preserves_projects_and_mcp_servers() {
    let env = TestEnv::new();
    let initial_claude_json = json!({
        "oauthAccount": { "emailAddress": "alice@example.com", "accountUuid": "uuid-a" },
        "projects": { "/repo": { "allowedTools": ["Read"] } },
        "mcpServers": { "custom": { "command": "node" } }
    });
    TestEnv::write_json(&env.claude_json_path, &initial_claude_json);

    env.store()
        .sync_oauth_account(&json!({ "emailAddress": "bob@example.com", "accountUuid": "uuid-b" }))
        .expect("sync bob");

    let cj_after = TestEnv::read_json(&env.claude_json_path);
    assert_eq!(cj_after["projects"], initial_claude_json["projects"]);
    assert_eq!(cj_after["mcpServers"], initial_claude_json["mcpServers"]);
    assert_eq!(
        cj_after["oauthAccount"]["emailAddress"],
        json!("bob@example.com")
    );
}

#[test]
fn capture_before_switch_preserves_rotated_refresh_token_and_newer_expiry() {
    let env = TestEnv::new();
    let now = Utc::now();
    let old_expiry = now + Duration::hours(1);
    let rotated_expiry = now + Duration::hours(6);

    env.vault
        .upsert(make_record(
            ProviderKind::Claude,
            "alice@example.com",
            "old-a",
            "old-rt-a",
            old_expiry,
            Map::new(),
        ))
        .expect("upsert alice");
    env.vault
        .upsert(make_record(
            ProviderKind::Claude,
            "bob@example.com",
            "acc-b",
            "rt-b",
            old_expiry,
            Map::new(),
        ))
        .expect("upsert bob");

    TestEnv::write_json(
        &env.creds_path,
        &json!({
            "mcpOAuth": { "github": { "enabled": true } },
            "claudeAiOauth": {
                "accessToken": "rotated-a",
                "refreshToken": "rotated-rt-a",
                "expiresAt": rotated_expiry.timestamp_millis(),
                "rateLimitTier": "default_claude_max_5x"
            }
        }),
    );
    TestEnv::write_json(
        &env.claude_json_path,
        &json!({ "oauthAccount": { "emailAddress": "alice@example.com" } }),
    );

    let store = env.store();
    let refresher = NoopClaudeRefresher;
    let manager = SessionManager::new(&env.vault, &store, &refresher, env.event_path.clone());
    let alice_id = AccountId::parse("alice@example.com").expect("alice");
    let bob_id = AccountId::parse("bob@example.com").expect("bob");

    let outcome = manager
        .switch_to(ProviderKind::Claude, &bob_id, now, SwitchOptions::default())
        .expect("switch to bob");
    assert_eq!(outcome.captured_previous, Some(alice_id.clone()));

    let stored = env
        .vault
        .find(ProviderKind::Claude, &alice_id)
        .expect("find")
        .expect("exists");
    assert_eq!(
        stored
            .envelope
            .refresh_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("rotated-rt-a")
    );
    assert_eq!(
        stored
            .envelope
            .access_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("rotated-a")
    );
    assert_eq!(
        stored.envelope.expiry.map(|dt| dt.timestamp_millis()),
        Some(rotated_expiry.timestamp_millis())
    );
    assert_eq!(
        stored.envelope.extra.get("rateLimitTier"),
        Some(&json!("default_claude_max_5x"))
    );

    manager
        .switch_to(
            ProviderKind::Claude,
            &alice_id,
            now,
            SwitchOptions::default(),
        )
        .expect("switch back to alice");
    let restored = TestEnv::read_json(&env.creds_path);
    assert_eq!(
        restored[CLAUDE_OAUTH_KEY]["refreshToken"],
        json!("rotated-rt-a")
    );
    assert_eq!(
        restored["mcpOAuth"],
        json!({ "github": { "enabled": true } })
    );
}

#[test]
fn corrupt_credentials_and_claude_json_return_err_without_overwriting() {
    let env = TestEnv::new();
    let corrupt_creds = b"{not valid json!!!";
    let corrupt_claude_json = b"{\"broken\": [1, 2";
    fs::write(&env.creds_path, corrupt_creds).expect("write corrupt creds");
    fs::write(&env.claude_json_path, corrupt_claude_json).expect("write corrupt claude.json");

    let store = env.store();
    let id = AccountId::parse("alice@example.com").expect("id");
    let envelope = CredentialEnvelope::default();

    assert!(store.read_active(ProviderKind::Claude).is_err());
    assert!(
        store
            .write_active(ProviderKind::Claude, &id, &envelope)
            .is_err()
    );
    assert!(store.read_oauth_account().is_err());
    assert!(
        store
            .sync_oauth_account(&json!({ "emailAddress": "alice@example.com" }))
            .is_err()
    );

    assert_eq!(
        fs::read(&env.creds_path).expect("read creds"),
        corrupt_creds
    );
    assert_eq!(
        fs::read(&env.claude_json_path).expect("read claude.json"),
        corrupt_claude_json
    );
}

#[test]
fn sync_oauth_account_is_noop_when_claude_json_is_missing() {
    let env = TestEnv::new();
    let store = env.store();
    store
        .sync_oauth_account(&json!({ "emailAddress": "alice@example.com" }))
        .expect("missing file should be ok");
    assert!(!env.claude_json_path.exists());
}

#[test]
fn vault_isolates_claude_accounts_from_agy_accounts() {
    let env = TestEnv::new();
    let future = Utc::now() + Duration::hours(1);

    env.vault
        .upsert(make_record(
            ProviderKind::Claude,
            "same@example.com",
            "claude-access",
            "claude-refresh",
            future,
            Map::new(),
        ))
        .expect("upsert claude");
    env.vault
        .upsert(make_record(
            ProviderKind::Agy,
            "same@example.com",
            "agy-access",
            "agy-refresh",
            future,
            Map::new(),
        ))
        .expect("upsert agy");

    assert_eq!(
        env.vault
            .list(ProviderKind::Claude)
            .expect("list claude")
            .len(),
        1
    );
    assert_eq!(
        env.vault.list(ProviderKind::Agy).expect("list agy").len(),
        1
    );
    assert_eq!(
        env.vault
            .list(ProviderKind::Codex)
            .expect("list codex")
            .len(),
        0
    );

    let id = AccountId::parse("same@example.com").expect("id");
    let claude_acc = env
        .vault
        .find(ProviderKind::Claude, &id)
        .expect("find")
        .expect("exists");
    let agy_acc = env
        .vault
        .find(ProviderKind::Agy, &id)
        .expect("find")
        .expect("exists");
    assert_eq!(
        claude_acc
            .envelope
            .access_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("claude-access")
    );
    assert_eq!(
        agy_acc
            .envelope
            .access_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("agy-access")
    );
}

#[test]
fn debug_output_redacts_claude_tokens() {
    let env = TestEnv::new();
    let secret_access = "sk-ant-oat01-VERY-SECRET-ACCESS";
    let secret_refresh = "sk-ant-ort01-VERY-SECRET-REFRESH";
    TestEnv::write_json(
        &env.creds_path,
        &json!({
            "claudeAiOauth": {
                "accessToken": secret_access,
                "refreshToken": secret_refresh,
                "expiresAt": (Utc::now() + Duration::hours(1)).timestamp_millis()
            }
        }),
    );

    let active = env
        .store()
        .read_active(ProviderKind::Claude)
        .expect("read")
        .expect("some");
    let debug = format!("{active:?}");
    assert!(debug.contains("REDACTED"));
    assert!(!debug.contains(secret_access));
    assert!(!debug.contains(secret_refresh));
}

#[test]
fn store_and_refresher_reject_other_providers() {
    let env = TestEnv::new();
    let store = env.store();
    let id = AccountId::parse("user@example.com").expect("id");
    let envelope = CredentialEnvelope::default();

    assert!(matches!(
        store.read_active(ProviderKind::Agy),
        Err(AppError::Unsupported(_))
    ));
    assert!(matches!(
        store.write_active(ProviderKind::Codex, &id, &envelope),
        Err(AppError::Unsupported(_))
    ));

    let refresher = NoopClaudeRefresher;
    assert!(matches!(
        tokshift::core::TokenRefresher::refresh(&refresher, ProviderKind::Agy, &id, &envelope),
        Err(RefreshError::Unsupported(_))
    ));
    assert!(matches!(
        tokshift::core::TokenRefresher::refresh(&refresher, ProviderKind::Claude, &id, &envelope),
        Err(RefreshError::Unsupported(_))
    ));
}

#[test]
fn write_active_builds_fresh_oauth_account_without_leaking_previous_fields() {
    let env = TestEnv::new();
    let now = Utc::now();
    let initial_claude_json = json!({
        "oauthAccount": {
            "emailAddress": "alice@example.com",
            "accountUuid": "uuid-123",
            "organizationUuid": "org-456",
            "organizationRole": "admin",
            "workspaceRole": "owner",
            "customMeta": { "plan": "max" }
        },
        "projects": { "/repo": { "allowedTools": ["Read"] } }
    });
    TestEnv::write_json(&env.claude_json_path, &initial_claude_json);

    let bob_id = AccountId::parse("bob@example.com").expect("bob");
    let envelope = CredentialEnvelope {
        access_token: Some(SecretString::from("sk-ant-oat-bob")),
        refresh_token: Some(SecretString::from("sk-ant-ort-bob")),
        id_token: None,
        expiry: Some(now + Duration::hours(1)),
        extra: Map::new(),
    };
    env.store()
        .write_active(ProviderKind::Claude, &bob_id, &envelope)
        .expect("write bob");

    let cj = TestEnv::read_json(&env.claude_json_path);
    assert_eq!(
        cj["oauthAccount"],
        json!({ "emailAddress": "bob@example.com" })
    );
    assert!(cj["oauthAccount"].get("accountUuid").is_none());
    assert!(cj["oauthAccount"].get("organizationUuid").is_none());
    assert!(cj["oauthAccount"].get("organizationRole").is_none());
    assert!(cj["oauthAccount"].get("workspaceRole").is_none());
    assert!(cj["oauthAccount"].get("customMeta").is_none());
    assert_eq!(cj["projects"], initial_claude_json["projects"]);

    // When oauthAccount is missing or non-object, creates a fresh object cleanly.
    TestEnv::write_json(
        &env.claude_json_path,
        &json!({ "oauthAccount": "not-an-object", "keep": true }),
    );
    env.store()
        .write_active(ProviderKind::Claude, &bob_id, &envelope)
        .expect("replace non-object oauthAccount");
    let replaced = TestEnv::read_json(&env.claude_json_path);
    assert_eq!(
        replaced["oauthAccount"],
        json!({ "emailAddress": "bob@example.com" })
    );
    assert_eq!(replaced["keep"], json!(true));
}

#[test]
fn write_active_matches_oauth_account_email_case_insensitively() {
    let env = TestEnv::new();
    let now = Utc::now();
    let initial_claude_json = json!({
        "oauthAccount": {
            "emailAddress": "Alice@Example.COM",
            "accountUuid": "uuid-alice",
            "customMeta": { "plan": "max" }
        },
        "projects": { "/repo": { "allowedTools": ["Read"] } }
    });
    TestEnv::write_json(&env.claude_json_path, &initial_claude_json);

    let alice_id = AccountId::parse("alice@example.com").expect("alice");
    let envelope = CredentialEnvelope {
        access_token: Some(SecretString::from("sk-ant-oat-alice")),
        refresh_token: Some(SecretString::from("sk-ant-ort-alice")),
        id_token: None,
        expiry: Some(now + Duration::hours(1)),
        extra: Map::new(),
    };
    env.store()
        .write_active(ProviderKind::Claude, &alice_id, &envelope)
        .expect("write alice");

    let cj = TestEnv::read_json(&env.claude_json_path);
    assert_eq!(
        cj["oauthAccount"]["emailAddress"],
        json!("alice@example.com")
    );
    assert_eq!(cj["oauthAccount"]["accountUuid"], json!("uuid-alice"));
    assert_eq!(cj["oauthAccount"]["customMeta"], json!({ "plan": "max" }));
}

#[test]
fn concurrent_read_active_and_write_active_never_mix_accounts() {
    let env = TestEnv::new();
    let alice = AccountId::parse("alice@example.com").expect("alice");
    let bob = AccountId::parse("bob@example.com").expect("bob");

    let make_env = |tag: &str| CredentialEnvelope {
        access_token: Some(SecretString::from(format!("tok-{tag}"))),
        refresh_token: Some(SecretString::from(format!("rt-{tag}"))),
        id_token: None,
        expiry: Some(Utc::now() + Duration::hours(1)),
        extra: Map::new(),
    };

    TestEnv::write_json(
        &env.claude_json_path,
        &json!({ "oauthAccount": { "emailAddress": "alice@example.com" } }),
    );
    env.store()
        .write_active(ProviderKind::Claude, &alice, &make_env("alice@example.com"))
        .expect("seed alice");

    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut writers = Vec::new();
    for (id, tag) in [
        (alice.clone(), "alice@example.com"),
        (bob.clone(), "bob@example.com"),
    ] {
        let store = env.store();
        let envelope = make_env(tag);
        writers.push(std::thread::spawn(move || {
            for _ in 0..25 {
                store
                    .write_active(ProviderKind::Claude, &id, &envelope)
                    .expect("concurrent write");
            }
        }));
    }

    let reader_store = env.store();
    let reader_done = std::sync::Arc::clone(&done);
    let reader = std::thread::spawn(move || {
        while !reader_done.load(std::sync::atomic::Ordering::Acquire) {
            if let Some(active) = reader_store
                .read_active(ProviderKind::Claude)
                .expect("concurrent read")
            {
                let email = active
                    .account_id
                    .as_ref()
                    .map(AccountId::as_str)
                    .expect("account id");
                let token = active
                    .envelope
                    .access_token
                    .as_ref()
                    .map(ExposeSecret::expose_secret)
                    .expect("access token");
                assert_eq!(
                    token,
                    format!("tok-{email}"),
                    "detected torn read mixing token {token} with account {email}"
                );
            }
        }
    });

    for w in writers {
        w.join().expect("writer join");
    }
    done.store(true, std::sync::atomic::Ordering::Release);
    reader.join().expect("reader join");
}

#[test]
fn keychain_service_and_user_helpers_follow_contract() {
    assert_eq!(claude_keychain_service(None), CLAUDE_KEYRING_SERVICE);
    let custom = claude_keychain_service(Some(OsStr::new("/custom/claude-dir")));
    assert!(custom.starts_with(&format!("{CLAUDE_KEYRING_SERVICE}-")));
    let suffix = custom
        .strip_prefix(&format!("{CLAUDE_KEYRING_SERVICE}-"))
        .expect("suffix");
    assert_eq!(suffix.len(), 8);
    assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));

    assert_eq!(
        resolve_claude_keychain_user(Some("  dev  "), Some("log"), Some("os")),
        "dev"
    );
    assert_eq!(
        resolve_claude_keychain_user(Some(" "), Some(" log "), Some("os")),
        "log"
    );
    assert_eq!(resolve_claude_keychain_user(None, None, None), "claude");
}

#[test]
fn switch_a_b_a_restores_full_oauth_account_without_leaking_meta_key() {
    let env = TestEnv::new();
    let now = Utc::now();
    let future = now + Duration::hours(2);

    let oauth_account_a = json!({
        "emailAddress": "alice@example.com",
        "accountUuid": "uuid-A",
        "organizationUuid": "org-A",
        "organizationRole": "admin",
        "workspaceRole": "owner",
        "displayName": "Alice"
    });
    let oauth_account_b = json!({
        "emailAddress": "bob@example.com",
        "accountUuid": "uuid-B",
        "organizationUuid": "org-B",
        "organizationRole": "member",
        "displayName": "Bob"
    });
    let projects = json!({ "/repo": { "allowedTools": ["Read"] } });
    let mcp_servers = json!({ "custom": { "command": "node" } });

    TestEnv::write_json(
        &env.creds_path,
        &json!({
            "mcpOAuth": { "linear": { "enabled": true } },
            "claudeAiOauth": {
                "accessToken": "sk-ant-oat-a",
                "refreshToken": "sk-ant-ort-a",
                "expiresAt": future.timestamp_millis()
            }
        }),
    );
    TestEnv::write_json(
        &env.claude_json_path,
        &json!({
            "oauthAccount": oauth_account_a,
            "projects": projects,
            "mcpServers": mcp_servers
        }),
    );

    let store = env.store();
    let active_a = store
        .read_active(ProviderKind::Claude)
        .expect("read a")
        .expect("some a");
    assert_eq!(
        active_a.envelope.extra.get(CLAUDE_OAUTH_ACCOUNT_META_KEY),
        Some(&oauth_account_a)
    );

    let alice_id = AccountId::parse("alice@example.com").expect("alice");
    let bob_id = AccountId::parse("bob@example.com").expect("bob");

    env.vault
        .upsert(AccountRecord {
            id: alice_id.clone(),
            provider: ProviderKind::Claude,
            display_name: Some("Alice".to_owned()),
            source: AccountSource::Cli,
            envelope: active_a.envelope,
            last_updated: now,
        })
        .expect("upsert a");
    env.vault
        .upsert(make_record(
            ProviderKind::Claude,
            "bob@example.com",
            "sk-ant-oat-b",
            "sk-ant-ort-b",
            future,
            extra_with(&[(CLAUDE_OAUTH_ACCOUNT_META_KEY, oauth_account_b.clone())]),
        ))
        .expect("upsert b");

    let refresher = NoopClaudeRefresher;
    let manager = SessionManager::new(&env.vault, &store, &refresher, env.event_path.clone());
    let check_switch = |target: &AccountId, expected_account: &Value| {
        manager
            .switch_to(ProviderKind::Claude, target, now, SwitchOptions::default())
            .expect("switch");
        let cj = TestEnv::read_json(&env.claude_json_path);
        assert_eq!(&cj["oauthAccount"], expected_account);
        assert_eq!(cj["projects"], projects);
        assert_eq!(cj["mcpServers"], mcp_servers);
        let creds = TestEnv::read_json(&env.creds_path);
        assert!(
            creds[CLAUDE_OAUTH_KEY]
                .get(CLAUDE_OAUTH_ACCOUNT_META_KEY)
                .is_none()
        );
    };

    check_switch(&bob_id, &oauth_account_b);
    check_switch(&alice_id, &oauth_account_a);
}

#[test]
fn read_active_falls_back_to_claude_account_uuid_when_claude_json_missing() {
    let env = TestEnv::new();
    let future = Utc::now() + Duration::hours(1);

    TestEnv::write_json(
        &env.creds_path,
        &json!({
            "claudeAiOauth": {
                "accessToken": "sk-ant-oat-uuid",
                "refreshToken": "sk-ant-ort-uuid",
                "expiresAt": future.timestamp_millis(),
                "accountUuid": "123e4567-e89b-12d3-a456-426614174000"
            }
        }),
    );
    assert!(!env.claude_json_path.exists());

    let active = env
        .store()
        .read_active(ProviderKind::Claude)
        .expect("read active")
        .expect("some active");
    assert_eq!(
        active.account_id.as_ref().map(AccountId::as_str),
        Some("claude-123e4567-e89b-12d3-a456-426614174000")
    );
}

#[test]
fn corrupt_claude_json_error_does_not_leak_secrets() {
    let env = TestEnv::new();
    let secret = "sk-ant-oat01-NEVER-LEAK-IN-ERROR";
    fs::write(
        &env.creds_path,
        format!(r#"{{"claudeAiOauth":{{"accessToken":"{secret}","broken"#),
    )
    .expect("write corrupt creds");

    let err = env
        .store()
        .read_active(ProviderKind::Claude)
        .expect_err("corrupt creds must fail");
    assert_eq!(err.kind(), "vaultCorrupt");
    assert!(!err.to_string().contains(secret));
}

#[test]
fn concurrent_claude_writes_preserve_mcp_oauth_with_file_lock() {
    let env = TestEnv::new();
    TestEnv::write_json(
        &env.creds_path,
        &json!({
            "mcpOAuth": { "linear": { "enabled": true } },
            "claudeAiOauth": { "accessToken": "init" }
        }),
    );
    TestEnv::write_json(
        &env.claude_json_path,
        &json!({
            "oauthAccount": { "emailAddress": "init@example.com", "accountUuid": "keep-uuid" },
            "projects": { "/app": { "ok": true } }
        }),
    );

    let store = env.store();
    let handles: Vec<_> = (0..4)
        .map(|i| {
            let s = store.clone();
            std::thread::spawn(move || {
                let id = AccountId::parse(&format!("user{i}@example.com")).expect("id");
                let env = CredentialEnvelope {
                    access_token: Some(SecretString::from(format!("tok-{i}"))),
                    ..CredentialEnvelope::default()
                };
                s.write_active(ProviderKind::Claude, &id, &env)
                    .expect("concurrent write");
            })
        })
        .collect();
    for h in handles {
        h.join().expect("thread join");
    }

    let final_creds = TestEnv::read_json(&env.creds_path);
    assert_eq!(
        final_creds["mcpOAuth"],
        json!({ "linear": { "enabled": true } })
    );
    let final_cj = TestEnv::read_json(&env.claude_json_path);
    assert!(final_cj["oauthAccount"].get("accountUuid").is_none());
    assert_eq!(final_cj["projects"], json!({ "/app": { "ok": true } }));
}

#[test]
fn resolve_claude_paths_uses_config_dir_when_set() {
    let config_dir = OsStr::new("/custom/claude-profile");
    let expected_creds = PathBuf::from(config_dir).join(".credentials.json");
    let expected_cj = PathBuf::from(config_dir).join(".claude.json");

    let with_home = resolve_claude_paths(Some(config_dir), Some(PathBuf::from("/home/user")))
        .expect("should resolve with home present");
    assert_eq!(with_home, (expected_creds.clone(), expected_cj.clone()));

    let without_home = resolve_claude_paths(Some(config_dir), None)
        .expect("should resolve even when home is unavailable");
    assert_eq!(without_home, (expected_creds, expected_cj));
}

#[test]
fn resolve_claude_paths_falls_back_to_home_when_config_dir_is_blank_or_whitespace() {
    let home = PathBuf::from("/home/alice");
    let expected = (
        home.join(".claude").join(".credentials.json"),
        home.join(".claude.json"),
    );

    for raw in ["", "   ", "\t\n "] {
        let resolved = resolve_claude_paths(Some(OsStr::new(raw)), Some(home.clone()))
            .expect("blank CLAUDE_CONFIG_DIR should fall back to home");
        assert_eq!(resolved, expected, "raw value: {raw:?}");
    }
}

#[test]
fn resolve_claude_paths_falls_back_to_home_when_config_dir_is_none() {
    let home = PathBuf::from("/home/bob");
    let resolved =
        resolve_claude_paths(None, Some(home.clone())).expect("should fall back to home");
    assert_eq!(
        resolved,
        (
            home.join(".claude").join(".credentials.json"),
            home.join(".claude.json"),
        )
    );
}

#[test]
fn resolve_claude_paths_returns_not_found_when_config_dir_and_home_missing() {
    let err_none =
        resolve_claude_paths(None, None).expect_err("missing config_dir and home must fail");
    assert!(matches!(err_none, AppError::NotFound(_)));

    let err_blank = resolve_claude_paths(Some(OsStr::new("   ")), None)
        .expect_err("blank config_dir with missing home must fail");
    assert!(matches!(err_blank, AppError::NotFound(_)));
}

#[cfg(windows)]
#[test]
fn resolve_claude_paths_preserves_non_utf8_config_dir() {
    use std::os::windows::ffi::OsStringExt;

    let raw = std::ffi::OsString::from_wide(&[0x0043, 0x003A, 0x005C, 0xD800]);
    assert!(raw.to_str().is_none(), "test fixture must be non-UTF-8");

    let resolved = resolve_claude_paths(Some(raw.as_os_str()), None)
        .expect("non-UTF-8 CLAUDE_CONFIG_DIR should be preserved");
    let base = PathBuf::from(&raw);
    assert_eq!(
        resolved,
        (base.join(".credentials.json"), base.join(".claude.json"))
    );
}

#[cfg(unix)]
#[test]
fn resolve_claude_paths_preserves_non_utf8_config_dir() {
    use std::os::unix::ffi::OsStrExt;

    let raw = OsStr::from_bytes(b"/tmp/claude-\xff");
    assert!(raw.to_str().is_none(), "test fixture must be non-UTF-8");

    let resolved = resolve_claude_paths(Some(raw), None)
        .expect("non-UTF-8 CLAUDE_CONFIG_DIR should be preserved");
    let base = PathBuf::from(raw);
    assert_eq!(
        resolved,
        (base.join(".credentials.json"), base.join(".claude.json"))
    );
}

#[test]
fn write_active_falls_back_to_legacy_meta_when_current_meta_is_null_or_non_object() {
    let env = TestEnv::new();
    let now = Utc::now();
    let projects = json!({ "/repo": { "allowedTools": ["Read"] } });
    TestEnv::write_json(
        &env.claude_json_path,
        &json!({
            "oauthAccount": { "emailAddress": "seed@example.com" },
            "projects": projects
        }),
    );

    let alice_id = AccountId::parse("alice@example.com").expect("alice");
    let legacy_account = json!({
        "emailAddress": "alice@example.com",
        "accountUuid": "legacy-uuid-alice",
        "organizationUuid": "legacy-org-alice",
        "organizationRole": "admin"
    });

    for bad in [
        Value::Null,
        json!("not-an-object"),
        json!(123),
        json!(["a"]),
    ] {
        let envelope = CredentialEnvelope {
            access_token: Some(SecretString::from("sk-ant-oat-alice")),
            refresh_token: Some(SecretString::from("sk-ant-ort-alice")),
            id_token: None,
            expiry: Some(now + Duration::hours(1)),
            extra: extra_with(&[
                (CLAUDE_OAUTH_ACCOUNT_META_KEY, bad.clone()),
                (
                    LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY,
                    legacy_account.clone(),
                ),
            ]),
        };

        env.store()
            .write_active(ProviderKind::Claude, &alice_id, &envelope)
            .expect("write_active should fall back to legacy meta");

        let cj = TestEnv::read_json(&env.claude_json_path);
        assert_eq!(
            cj["oauthAccount"], legacy_account,
            "current meta {bad:?} must fall back to legacy oauthAccount"
        );
        assert_eq!(cj["projects"], projects);

        let creds = TestEnv::read_json(&env.creds_path);
        assert!(
            creds[CLAUDE_OAUTH_KEY]
                .get(CLAUDE_OAUTH_ACCOUNT_META_KEY)
                .is_none()
        );
        assert!(
            creds[CLAUDE_OAUTH_KEY]
                .get(LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY)
                .is_none()
        );
    }
}

#[test]
fn claude_placeholder_account_id_falls_back_to_legacy_meta_when_current_meta_is_null_or_non_object()
{
    let legacy = json!({ "accountUuid": "legacy-uuid-123" });
    for bad in [Value::Null, json!("corrupt"), json!(99), json!([1, 2])] {
        let envelope = CredentialEnvelope {
            extra: extra_with(&[
                (CLAUDE_OAUTH_ACCOUNT_META_KEY, bad.clone()),
                (LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY, legacy.clone()),
            ]),
            ..CredentialEnvelope::default()
        };
        assert_eq!(
            claude_placeholder_account_id(&envelope)
                .as_ref()
                .map(AccountId::as_str),
            Some("claude-legacy-uuid-123"),
            "current meta {bad:?} must fall back to legacy accountUuid"
        );
    }

    // Current valid object takes precedence over legacy object.
    let both = CredentialEnvelope {
        extra: extra_with(&[
            (
                CLAUDE_OAUTH_ACCOUNT_META_KEY,
                json!({ "accountUuid": "current-uuid" }),
            ),
            (LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY, legacy),
        ]),
        ..CredentialEnvelope::default()
    };
    assert_eq!(
        claude_placeholder_account_id(&both)
            .as_ref()
            .map(AccountId::as_str),
        Some("claude-current-uuid")
    );

    // Non-object in both keys with no top-level accountUuid returns None.
    let neither = CredentialEnvelope {
        extra: extra_with(&[
            (CLAUDE_OAUTH_ACCOUNT_META_KEY, Value::Null),
            (LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY, json!(42)),
        ]),
        ..CredentialEnvelope::default()
    };
    assert!(claude_placeholder_account_id(&neither).is_none());
}

fn write_claude_creds_with_expiry(dir: &Path, expires_at: Option<i64>) -> PathBuf {
    fs::create_dir_all(dir).expect("create creds dir");
    let creds_path = dir.join(".credentials.json");
    let oauth = match expires_at {
        Some(ms) => json!({
            "accessToken": "sk-ant-oat-test",
            "refreshToken": "sk-ant-ort-test",
            "expiresAt": ms
        }),
        None => json!({
            "accessToken": "sk-ant-oat-test",
            "refreshToken": "sk-ant-ort-test"
        }),
    };
    TestEnv::write_json(&creds_path, &json!({ "claudeAiOauth": oauth }));
    creds_path
}

fn set_file_mtime_offset(path: &Path, secs_ago: u64) {
    let ts = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(secs_ago))
        .expect("valid system time");
    let file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open file for set_modified");
    file.set_modified(ts).expect("set_modified");
}

#[test]
fn resolve_orca_pointer_path_prefers_env_over_config_dir() {
    let config_dir = PathBuf::from("/fake/config");
    let explicit = OsStr::new("/explicit/orca/pointer");

    assert_eq!(
        resolve_orca_pointer_path(Some(explicit), Some(config_dir.clone())),
        Some(PathBuf::from(explicit))
    );
    assert_eq!(
        resolve_orca_pointer_path(
            Some(OsStr::new("  /trimmed/pointer  ")),
            Some(config_dir.clone())
        ),
        Some(PathBuf::from("/trimmed/pointer"))
    );
    assert_eq!(
        resolve_orca_pointer_path(Some(OsStr::new("   ")), Some(config_dir.clone())),
        Some(
            config_dir
                .join("orca")
                .join("claude-profiles")
                .join("selected-host")
        )
    );
    assert_eq!(
        resolve_orca_pointer_path(None, Some(config_dir.clone())),
        Some(
            config_dir
                .join("orca")
                .join("claude-profiles")
                .join("selected-host")
        )
    );
    assert_eq!(resolve_orca_pointer_path(None, None), None);
}

#[test]
fn resolve_claude_paths_with_orca_claude_config_dir_beats_orca_env_and_fresher_pointer() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let explicit_claude = tmp.path().join("explicit-claude");
    let orca_env_dir = tmp.path().join("orca-env");
    let orca_pointer_dir = tmp.path().join("orca-pointer");
    let pointer_file = tmp.path().join("selected-host");

    write_claude_creds_with_expiry(&home.join(".claude"), Some(1_000));
    write_claude_creds_with_expiry(&orca_pointer_dir, Some(9_999_999));
    fs::write(&pointer_file, orca_pointer_dir.to_string_lossy().as_bytes()).expect("write pointer");

    let resolved = resolve_claude_paths_with_orca(
        Some(explicit_claude.as_os_str()),
        Some(orca_env_dir.as_os_str()),
        Some(&pointer_file),
        Some(home),
    )
    .expect("resolve with explicit CLAUDE_CONFIG_DIR");

    assert_eq!(
        resolved,
        ResolvedClaudePaths {
            creds_path: explicit_claude.join(".credentials.json"),
            claude_json_path: explicit_claude.join(".claude.json"),
            effective_config_dir: Some(explicit_claude.clone()),
        }
    );
    assert_eq!(
        claude_keychain_service(
            resolved
                .effective_config_dir
                .as_deref()
                .map(Path::as_os_str)
        ),
        claude_keychain_service(Some(explicit_claude.as_os_str()))
    );
}

#[test]
fn resolve_claude_paths_with_orca_uses_orca_config_dir_when_claude_config_dir_unset_or_blank() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let orca_env_dir = tmp.path().join("orca-env");
    let orca_pointer_dir = tmp.path().join("orca-pointer");
    let pointer_file = tmp.path().join("selected-host");

    // Even when default ~/.claude is fresher and orca_env_dir has no files yet,
    // ORCA_CLAUDE_CONFIG_DIR wins directly when CLAUDE_CONFIG_DIR is unset/blank.
    write_claude_creds_with_expiry(&home.join(".claude"), Some(9_999_999));
    write_claude_creds_with_expiry(&orca_pointer_dir, Some(9_999_999));
    fs::write(&pointer_file, orca_pointer_dir.to_string_lossy().as_bytes()).expect("write pointer");

    for claude_env in [None, Some(OsStr::new("")), Some(OsStr::new("  \t\n "))] {
        let resolved = resolve_claude_paths_with_orca(
            claude_env,
            Some(orca_env_dir.as_os_str()),
            Some(&pointer_file),
            Some(home.clone()),
        )
        .expect("resolve with ORCA_CLAUDE_CONFIG_DIR");

        assert_eq!(
            resolved,
            ResolvedClaudePaths {
                creds_path: orca_env_dir.join(".credentials.json"),
                claude_json_path: orca_env_dir.join(".claude.json"),
                effective_config_dir: Some(orca_env_dir.clone()),
            }
        );
        assert_eq!(
            claude_keychain_service(
                resolved
                    .effective_config_dir
                    .as_deref()
                    .map(Path::as_os_str)
            ),
            claude_keychain_service(Some(orca_env_dir.as_os_str()))
        );
    }
}

#[test]
fn resolve_claude_paths_with_orca_pointer_selects_strictly_fresher_orca_profile() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let orca_dir = tmp.path().join("orca-profile");
    let pointer_file = tmp.path().join("selected-host");

    write_claude_creds_with_expiry(&home.join(".claude"), Some(1_700_000_000_000));
    write_claude_creds_with_expiry(&orca_dir, Some(1_700_003_600_000));
    fs::write(&pointer_file, orca_dir.to_string_lossy().as_bytes()).expect("write pointer");

    let resolved = resolve_claude_paths_with_orca(None, None, Some(&pointer_file), Some(home))
        .expect("resolve fresher Orca profile");

    assert_eq!(
        resolved,
        ResolvedClaudePaths {
            creds_path: orca_dir.join(".credentials.json"),
            claude_json_path: orca_dir.join(".claude.json"),
            effective_config_dir: Some(orca_dir.clone()),
        }
    );
    assert_eq!(
        claude_keychain_service(
            resolved
                .effective_config_dir
                .as_deref()
                .map(Path::as_os_str)
        ),
        claude_keychain_service(Some(orca_dir.as_os_str()))
    );
}

#[test]
fn resolve_claude_paths_with_orca_pointer_keeps_default_when_older_or_tied() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let orca_dir = tmp.path().join("orca-profile");
    let pointer_file = tmp.path().join("selected-host");
    let expected_default = ResolvedClaudePaths {
        creds_path: home.join(".claude").join(".credentials.json"),
        claude_json_path: home.join(".claude.json"),
        effective_config_dir: None,
    };

    fs::write(&pointer_file, orca_dir.to_string_lossy().as_bytes()).expect("write pointer");

    // Strictly older Orca expiresAt -> keeps ~/.claude.
    write_claude_creds_with_expiry(&home.join(".claude"), Some(2_000_000_000_000));
    write_claude_creds_with_expiry(&orca_dir, Some(1_000_000_000_000));
    let older = resolve_claude_paths_with_orca(None, None, Some(&pointer_file), Some(home.clone()))
        .expect("older Orca profile falls back to default");
    assert_eq!(older, expected_default);
    assert_eq!(
        claude_keychain_service(older.effective_config_dir.as_deref().map(Path::as_os_str)),
        CLAUDE_KEYRING_SERVICE
    );

    // Tied expiresAt -> keeps ~/.claude.
    write_claude_creds_with_expiry(&orca_dir, Some(2_000_000_000_000));
    let tied = resolve_claude_paths_with_orca(None, None, Some(&pointer_file), Some(home))
        .expect("tied Orca profile keeps default");
    assert_eq!(tied, expected_default);
}

#[test]
fn resolve_claude_paths_with_orca_pointer_selects_orca_when_default_missing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let orca_dir = tmp.path().join("orca-profile");
    let pointer_file = tmp.path().join("selected-host");

    write_claude_creds_with_expiry(&orca_dir, Some(1_700_000_000_000));
    fs::write(&pointer_file, orca_dir.to_string_lossy().as_bytes()).expect("write pointer");

    let resolved_with_home =
        resolve_claude_paths_with_orca(None, None, Some(&pointer_file), Some(home.clone()))
            .expect("select Orca when ~/.claude/.credentials.json is absent");
    assert_eq!(
        resolved_with_home,
        ResolvedClaudePaths {
            creds_path: orca_dir.join(".credentials.json"),
            claude_json_path: orca_dir.join(".claude.json"),
            effective_config_dir: Some(orca_dir.clone()),
        }
    );

    // Also works when home cannot be determined, as long as Orca profile has credentials.
    let resolved_without_home =
        resolve_claude_paths_with_orca(None, None, Some(&pointer_file), None)
            .expect("select Orca even when home is unavailable");
    assert_eq!(resolved_without_home, resolved_with_home);

    // When neither default nor Orca has .credentials.json, fall back to ~/.claude.
    fs::remove_file(orca_dir.join(".credentials.json")).expect("remove orca creds");
    let fallback =
        resolve_claude_paths_with_orca(None, None, Some(&pointer_file), Some(home.clone()))
            .expect("fall back to default when neither creds file exists");
    assert_eq!(
        fallback,
        ResolvedClaudePaths {
            creds_path: home.join(".claude").join(".credentials.json"),
            claude_json_path: home.join(".claude.json"),
            effective_config_dir: None,
        }
    );

    // When home is also missing and Orca has no .credentials.json, return NotFound.
    let err = resolve_claude_paths_with_orca(None, None, Some(&pointer_file), None)
        .expect_err("missing home and missing Orca creds must fail");
    assert!(matches!(err, AppError::NotFound(_)));
}

#[test]
fn resolve_claude_paths_with_orca_handles_bom_whitespace_and_invalid_pointer_files() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let orca_dir = tmp.path().join("orca-profile");
    let pointer_file = tmp.path().join("selected-host");
    let regular_file = tmp.path().join("not-a-dir.txt");
    fs::write(&regular_file, b"hello").expect("write regular file");

    write_claude_creds_with_expiry(&orca_dir, Some(1_700_000_000_000));

    let expected_default = ResolvedClaudePaths {
        creds_path: home.join(".claude").join(".credentials.json"),
        claude_json_path: home.join(".claude.json"),
        effective_config_dir: None,
    };

    // Valid path wrapped in UTF-8 BOM + whitespace + CRLF is trimmed cleanly.
    let bom_payload = format!("\u{feff}   {}  \r\n", orca_dir.display());
    fs::write(&pointer_file, bom_payload.as_bytes()).expect("write BOM pointer");
    let resolved_bom =
        resolve_claude_paths_with_orca(None, None, Some(&pointer_file), Some(home.clone()))
            .expect("BOM + whitespace pointer should succeed");
    assert_eq!(
        resolved_bom,
        ResolvedClaudePaths {
            creds_path: orca_dir.join(".credentials.json"),
            claude_json_path: orca_dir.join(".claude.json"),
            effective_config_dir: Some(orca_dir.clone()),
        }
    );

    // Missing pointer file -> falls back cleanly.
    let missing_pointer = tmp.path().join("does-not-exist");
    assert_eq!(
        resolve_claude_paths_with_orca(None, None, Some(&missing_pointer), Some(home.clone()))
            .expect("missing pointer falls back"),
        expected_default
    );

    // Invalid pointer payloads -> all fall back cleanly without errors.
    let non_existent_abs = tmp.path().join("no-such-dir");
    let orca_str = orca_dir.to_string_lossy().into_owned();
    let invalid_cases: Vec<(&str, String)> = vec![
        ("empty", String::new()),
        ("whitespace-only", "   \r\n\t ".to_owned()),
        ("bom-only", "\u{feff} \r\n".to_owned()),
        ("relative-path", "relative/orca/profile".to_owned()),
        (
            "non-existent-dir",
            non_existent_abs.to_string_lossy().into_owned(),
        ),
        (
            "regular-file-not-dir",
            regular_file.to_string_lossy().into_owned(),
        ),
        ("embedded-nul", format!("{orca_str}\0extra")),
        ("embedded-lf", format!("{orca_str}\n{orca_str}")),
        ("embedded-cr", format!("{orca_str}\r{orca_str}")),
        ("embedded-tab", format!("{orca_str}\textra")),
    ];

    for (label, content) in invalid_cases {
        fs::write(&pointer_file, content.as_bytes()).expect("write invalid pointer");
        let resolved =
            resolve_claude_paths_with_orca(None, None, Some(&pointer_file), Some(home.clone()))
                .expect("invalid pointer must fall back without error");
        assert_eq!(
            resolved, expected_default,
            "invalid pointer case '{label}' must fall back to ~/.claude"
        );
    }
}

#[test]
fn resolve_claude_paths_with_orca_falls_back_to_mtime_when_expires_at_missing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let orca_dir = tmp.path().join("orca-profile");
    let pointer_file = tmp.path().join("selected-host");

    let default_creds = write_claude_creds_with_expiry(&home.join(".claude"), None);
    let orca_creds = write_claude_creds_with_expiry(&orca_dir, None);
    fs::write(&pointer_file, orca_dir.to_string_lossy().as_bytes()).expect("write pointer");

    // Orca file strictly newer mtime -> selects Orca dir.
    set_file_mtime_offset(&default_creds, 120);
    set_file_mtime_offset(&orca_creds, 10);
    let newer = resolve_claude_paths_with_orca(None, None, Some(&pointer_file), Some(home.clone()))
        .expect("newer mtime selects Orca");
    assert_eq!(newer.effective_config_dir, Some(orca_dir.clone()));
    assert_eq!(newer.creds_path, orca_creds);

    // Orca file strictly older mtime -> keeps ~/.claude.
    set_file_mtime_offset(&default_creds, 10);
    set_file_mtime_offset(&orca_creds, 120);
    let older = resolve_claude_paths_with_orca(None, None, Some(&pointer_file), Some(home.clone()))
        .expect("older mtime keeps default");
    assert_eq!(older.effective_config_dir, None);
    assert_eq!(older.creds_path, default_creds);

    // Mixed: one file has expiresAt and the other lacks it -> falls back to mtime.
    write_claude_creds_with_expiry(&orca_dir, Some(1_700_000_000_000));
    set_file_mtime_offset(&default_creds, 120);
    set_file_mtime_offset(&orca_creds, 10);
    let mixed = resolve_claude_paths_with_orca(None, None, Some(&pointer_file), Some(home))
        .expect("mixed expiresAt falls back to mtime");
    assert_eq!(mixed.effective_config_dir, Some(orca_dir));
}
