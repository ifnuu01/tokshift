#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};
use std::thread;

use chrono::{DateTime, Duration, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value, json};
use tokshift::core::session::{SwitchSource, provider_switch_event_path};
use tokshift::core::{
    AccountId, AccountRecord, AccountSource, ActiveCredential, AppError, CredentialEnvelope,
    CredentialStore, ProviderKind, RefreshError, SessionManager, SwitchEvent, SwitchOptions,
    TokenHealth, TokenRefresher, VaultIntegrity, VaultStore,
};
use tokshift::infra::crypto::{self, InMemoryKeyProvider, MasterKey};

#[derive(Default)]
struct MockCredentialStore {
    active: Mutex<HashMap<ProviderKind, ActiveCredential>>,
}

impl MockCredentialStore {
    fn set(&self, provider: ProviderKind, account_id: AccountId, envelope: CredentialEnvelope) {
        self.active.lock().unwrap().insert(
            provider,
            ActiveCredential {
                account_id: Some(account_id),
                envelope,
            },
        );
    }

    fn get(&self, provider: ProviderKind) -> Option<ActiveCredential> {
        self.active.lock().unwrap().get(&provider).cloned()
    }
}

impl CredentialStore for MockCredentialStore {
    fn read_active(&self, provider: ProviderKind) -> Result<Option<ActiveCredential>, AppError> {
        Ok(self.active.lock().unwrap().get(&provider).cloned())
    }

    fn write_active(
        &self,
        provider: ProviderKind,
        account_id: &AccountId,
        envelope: &CredentialEnvelope,
    ) -> Result<(), AppError> {
        self.active.lock().unwrap().insert(
            provider,
            ActiveCredential {
                account_id: Some(account_id.clone()),
                envelope: envelope.clone(),
            },
        );
        Ok(())
    }
}

enum MockRefreshBehavior {
    Succeed(CredentialEnvelope),
    NeedsReauth(String),
    Transient(String),
    Unsupported(String),
}

struct MockRefresher {
    behavior: HashMap<AccountId, MockRefreshBehavior>,
    calls: Mutex<Vec<AccountId>>,
}

impl MockRefresher {
    fn new() -> Self {
        Self {
            behavior: HashMap::new(),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn with_behavior(mut self, id: AccountId, behavior: MockRefreshBehavior) -> Self {
        self.behavior.insert(id, behavior);
        self
    }

    fn call_count(&self, id: &AccountId) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| *c == id)
            .count()
    }
}

impl TokenRefresher for MockRefresher {
    fn refresh(
        &self,
        _provider: ProviderKind,
        account_id: &AccountId,
        _envelope: &CredentialEnvelope,
    ) -> Result<CredentialEnvelope, RefreshError> {
        self.calls.lock().unwrap().push(account_id.clone());
        match self.behavior.get(account_id) {
            Some(MockRefreshBehavior::Succeed(env)) => Ok(env.clone()),
            Some(MockRefreshBehavior::NeedsReauth(reason)) => Err(RefreshError::NeedsReauth {
                reason: reason.clone(),
            }),
            Some(MockRefreshBehavior::Transient(reason)) => Err(RefreshError::Transient {
                reason: reason.clone(),
            }),
            Some(MockRefreshBehavior::Unsupported(reason)) => {
                Err(RefreshError::Unsupported(reason.clone()))
            }
            None => Err(RefreshError::Transient {
                reason: "unconfigured mock refresher".to_owned(),
            }),
        }
    }
}

fn make_envelope(
    access: &str,
    refresh: &str,
    expiry: DateTime<Utc>,
    extra: Vec<(&str, Value)>,
) -> CredentialEnvelope {
    // Current agy sign-ins carry this marker; tests for the old format remove it.
    let mut map = Map::from_iter([("unified".to_owned(), json!(true))]);
    for (k, v) in extra {
        map.insert(k.to_owned(), v);
    }
    CredentialEnvelope {
        access_token: Some(SecretString::from(access.to_owned())),
        refresh_token: Some(SecretString::from(refresh.to_owned())),
        id_token: None,
        expiry: Some(expiry),
        extra: map,
    }
}

/// Old-format envelope, as produced by the IDE.
fn make_legacy_envelope(access: &str, refresh: &str, expiry: DateTime<Utc>) -> CredentialEnvelope {
    let mut envelope = make_envelope(access, refresh, expiry, vec![]);
    envelope.extra.remove("unified");
    envelope
}

fn make_record(
    id: &str,
    provider: ProviderKind,
    source: AccountSource,
    envelope: CredentialEnvelope,
    now: DateTime<Utc>,
) -> AccountRecord {
    AccountRecord {
        id: AccountId::parse(id).expect("valid id"),
        provider,
        display_name: None,
        source,
        envelope,
        last_updated: now,
    }
}

fn secret_str(secret: Option<&SecretString>) -> Option<&str> {
    secret.map(ExposeSecret::expose_secret)
}

#[test]
fn switch_a_to_b_to_a_preserves_rotated_refresh_token_and_extra_fields() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.json"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let id_a = AccountId::parse("alice@example.com").unwrap();
    let id_b = AccountId::parse("bob@example.com").unwrap();

    vault
        .upsert(make_record(
            "alice@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope(
                "at_old",
                "rt_old",
                now + Duration::hours(1),
                vec![("auth_method", json!("consumer"))],
            ),
            now,
        ))
        .unwrap();
    vault
        .upsert(make_record(
            "bob@example.com",
            ProviderKind::Agy,
            AccountSource::Ide,
            make_envelope(
                "at_b",
                "rt_b",
                now + Duration::hours(1),
                vec![("custom_b", json!(42))],
            ),
            now,
        ))
        .unwrap();

    // Simulate active CLI silently rotating A's refresh token and adding a new extra field.
    let store = MockCredentialStore::default();
    store.set(
        ProviderKind::Agy,
        id_a.clone(),
        make_envelope(
            "at_rotated",
            "rt_new",
            now + Duration::hours(2),
            vec![
                ("auth_method", json!("consumer")),
                ("cli_feature_flag", json!(true)),
            ],
        ),
    );
    let refresher = MockRefresher::new();
    let event_path = dir.path().join("active_switch.json");
    let mgr = SessionManager::new(&vault, &store, &refresher, event_path.clone());

    // Switch A -> B: must capture A's rotated token & extra fields first.
    let outcome_b = mgr
        .switch_to(ProviderKind::Agy, &id_b, now, SwitchOptions::default())
        .expect("A->B succeeds");
    assert_eq!(outcome_b.captured_previous.as_ref(), Some(&id_a));
    let active_b = store.get(ProviderKind::Agy).unwrap();
    assert_eq!(active_b.account_id.as_ref(), Some(&id_b));
    assert_eq!(active_b.envelope.extra.get("custom_b"), Some(&json!(42)));

    // Verify active_switch.json schema (numeric Unix epoch timestamp + trigger source).
    let event_raw = fs::read_to_string(&event_path).expect("read active_switch.json");
    let event: SwitchEvent = serde_json::from_str(&event_raw).expect("parse SwitchEvent");
    assert_eq!(event.email, id_b);
    assert_eq!(event.provider, ProviderKind::Agy);
    assert_eq!(event.source, SwitchSource::Cli);
    assert_eq!(event.timestamp, now.timestamp());
    assert_eq!(event.timestamp_rfc3339, Some(now));

    let event_json: Value = serde_json::from_str(&event_raw).expect("parse raw json");
    assert!(event_json["timestamp"].is_i64());
    assert_eq!(event_json["source"], json!("cli"));

    // Switch B -> A: must restore rt_new and cli_feature_flag (NOT rt_old).
    mgr.switch_to(ProviderKind::Agy, &id_a, now, SwitchOptions::default())
        .expect("B->A succeeds");
    let active_a = store.get(ProviderKind::Agy).unwrap();
    assert_eq!(active_a.account_id.as_ref(), Some(&id_a));
    assert_eq!(
        secret_str(active_a.envelope.refresh_token.as_ref()),
        Some("rt_new")
    );
    assert_eq!(
        secret_str(active_a.envelope.access_token.as_ref()),
        Some("at_rotated")
    );
    assert_eq!(
        active_a.envelope.extra.get("cli_feature_flag"),
        Some(&json!(true))
    );
    assert_eq!(
        active_a.envelope.extra.get("auth_method"),
        Some(&json!("consumer"))
    );
}

#[test]
fn switch_event_matches_agy_ide_switch_extension_contract() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.json"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let id = AccountId::parse("ext@example.com").unwrap();
    vault
        .upsert(make_record(
            "ext@example.com",
            ProviderKind::Agy,
            AccountSource::Ide,
            make_envelope("at_ext", "rt_ext", now + Duration::hours(1), vec![]),
            now,
        ))
        .unwrap();

    let store = MockCredentialStore::default();
    let refresher = MockRefresher::new();
    let event_path = dir.path().join("active_switch.json");
    let mgr = SessionManager::new(&vault, &store, &refresher, event_path.clone());

    mgr.switch_to(
        ProviderKind::Agy,
        &id,
        now,
        SwitchOptions {
            source: SwitchSource::Ide,
            ..SwitchOptions::default()
        },
    )
    .expect("ide switch succeeds");

    let raw = fs::read_to_string(&event_path).expect("read active_switch.json");
    let json_val: Value = serde_json::from_str(&raw).expect("parse json");
    assert_eq!(json_val["email"], json!("ext@example.com"));
    assert_eq!(json_val["source"], json!("ide"));
    assert_eq!(json_val["timestamp"], json!(now.timestamp()));
    assert!(json_val["timestamp"].is_number());
    assert!(json_val["timestamp_rfc3339"].is_string());
    assert_eq!(json_val["provider"], json!("agy"));
}

#[test]
fn needs_reauth_aborts_switch_and_leaves_account_a_active() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.json"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let id_a = AccountId::parse("alice@example.com").unwrap();
    let id_b = AccountId::parse("bob@example.com").unwrap();

    let env_a = make_envelope("at_a", "rt_a", now + Duration::hours(1), vec![]);
    let env_b = make_envelope(
        "at_b_dead",
        "rt_b_revoked",
        now - Duration::minutes(5),
        vec![],
    );
    vault
        .upsert(make_record(
            "alice@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            env_a.clone(),
            now,
        ))
        .unwrap();
    vault
        .upsert(make_record(
            "bob@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            env_b,
            now,
        ))
        .unwrap();

    let store = MockCredentialStore::default();
    store.set(ProviderKind::Agy, id_a.clone(), env_a);
    let refresher = MockRefresher::new().with_behavior(
        id_b.clone(),
        MockRefreshBehavior::NeedsReauth("invalid_grant".to_owned()),
    );
    let event_path = dir.path().join("active_switch.json");
    let mgr = SessionManager::new(&vault, &store, &refresher, event_path.clone());

    let err = mgr
        .switch_to(ProviderKind::Agy, &id_b, now, SwitchOptions::default())
        .expect_err("must abort on NeedsReauth");
    assert!(matches!(err, AppError::AuthRequired(_)));
    assert_eq!(refresher.call_count(&id_b), 1);

    // Account A must remain untouched in OS store and no switch event emitted.
    let active = store.get(ProviderKind::Agy).unwrap();
    assert_eq!(active.account_id.as_ref(), Some(&id_a));
    assert_eq!(
        secret_str(active.envelope.access_token.as_ref()),
        Some("at_a")
    );
    assert!(!event_path.exists());
}

#[test]
fn force_option_overrides_needs_reauth_abort() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.json"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let id_b = AccountId::parse("bob@example.com").unwrap();

    vault
        .upsert(make_record(
            "bob@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope("at_b", "rt_b", now - Duration::minutes(10), vec![]),
            now,
        ))
        .unwrap();

    let store = MockCredentialStore::default();
    let refresher = MockRefresher::new().with_behavior(
        id_b.clone(),
        MockRefreshBehavior::NeedsReauth("revoked".to_owned()),
    );
    let mgr = SessionManager::new(
        &vault,
        &store,
        &refresher,
        dir.path().join("active_switch.json"),
    );

    let outcome = mgr
        .switch_to(
            ProviderKind::Agy,
            &id_b,
            now,
            SwitchOptions {
                force: true,
                ..SwitchOptions::default()
            },
        )
        .expect("force should proceed");
    assert!(outcome.forced);
    assert!(outcome.health.needs_reauth());
    assert!(!outcome.warnings.is_empty(), "expected warning");
    assert_eq!(
        store.get(ProviderKind::Agy).unwrap().account_id.as_ref(),
        Some(&id_b)
    );
}

#[test]
fn transient_error_aborts_when_expired_and_warns_when_unexpired() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.json"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let id_expired = AccountId::parse("expired@example.com").unwrap();
    let id_expiring = AccountId::parse("expiring@example.com").unwrap();

    vault
        .upsert(make_record(
            "expired@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope("at_exp", "rt_exp", now - Duration::minutes(1), vec![]),
            now,
        ))
        .unwrap();
    vault
        .upsert(make_record(
            "expiring@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope("at_soon", "rt_soon", now + Duration::seconds(120), vec![]),
            now,
        ))
        .unwrap();

    let store = MockCredentialStore::default();
    let refresher = MockRefresher::new()
        .with_behavior(
            id_expired.clone(),
            MockRefreshBehavior::Transient("timeout".to_owned()),
        )
        .with_behavior(
            id_expiring.clone(),
            MockRefreshBehavior::Transient("503 unavailable".to_owned()),
        );
    let mgr = SessionManager::new(
        &vault,
        &store,
        &refresher,
        dir.path().join("active_switch.json"),
    );

    // Expired token + transient error -> ABORT.
    let err = mgr
        .switch_to(
            ProviderKind::Agy,
            &id_expired,
            now,
            SwitchOptions::default(),
        )
        .expect_err("expired transient must abort");
    assert!(matches!(err, AppError::Transient(_)));
    assert!(store.get(ProviderKind::Agy).is_none());

    // Still-valid token (ExpiringSoon) + transient error -> proceed with warning.
    let outcome = mgr
        .switch_to(
            ProviderKind::Agy,
            &id_expiring,
            now,
            SwitchOptions::default(),
        )
        .expect("expiring transient should proceed with warning");
    assert!(matches!(outcome.health, TokenHealth::TransientError { .. }));
    assert!(!outcome.warnings.is_empty(), "expected warning");
    assert_eq!(
        store.get(ProviderKind::Agy).unwrap().account_id.as_ref(),
        Some(&id_expiring)
    );
}

#[test]
fn corrupt_primary_recovers_from_valid_bak_and_errors_without_valid_bak() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.json");
    let vault = VaultStore::new(
        vault_path.clone(),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();

    // First write creates primary; second write rotates first valid primary into .bak.
    vault
        .upsert(make_record(
            "alice@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope("at1", "rt1", now + Duration::hours(1), vec![]),
            now,
        ))
        .unwrap();
    vault
        .upsert(make_record(
            "bob@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope("at2", "rt2", now + Duration::hours(1), vec![]),
            now,
        ))
        .unwrap();
    assert!(vault.backup_path().exists());

    // Corrupt primary file.
    fs::write(&vault_path, b"{not valid json!!!").unwrap();

    assert!(matches!(
        vault.check_integrity(),
        VaultIntegrity::RecoveredFromBackup {
            account_count: 1,
            ..
        }
    ));
    let recovered = vault.load().expect("should recover from .bak");
    assert_eq!(recovered.list(ProviderKind::Agy).len(), 1);
    assert_eq!(
        recovered.list(ProviderKind::Agy)[0].id.as_str(),
        "alice@example.com"
    );

    // Corrupt .bak as well -> load must return Err (NEVER empty vault).
    fs::write(vault.backup_path(), b"also garbage").unwrap();
    assert!(matches!(
        vault.check_integrity(),
        VaultIntegrity::Corrupt { .. }
    ));
    let err = vault
        .load()
        .expect_err("must return Err when both primary and .bak are corrupt");
    assert!(matches!(err, AppError::VaultCorrupt(_)));
}

#[test]
fn v1_plaintext_migration_writes_encrypted_backup_and_converts_to_v3() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.json");
    let legacy_json = br#"{
        "accounts": [
            {
                "email": "LegacyUser@Example.com",
                "name": "Legacy User",
                "refresh_token": "rt_legacy",
                "access_token": "at_legacy",
                "source": "ide"
            }
        ]
    }"#;
    fs::write(&vault_path, legacy_json).unwrap();

    let key = MasterKey::generate();
    let vault = VaultStore::new(vault_path.clone(), InMemoryKeyProvider::new(key.clone()));
    let loaded = vault.load().expect("v1 migration succeeds");

    // No unencrypted .v2.bak is left behind; encrypted .v1-backup.enc holds original bytes.
    assert!(!vault.legacy_backup_path().exists());
    let encrypted_backup_raw = fs::read_to_string(vault.encrypted_legacy_backup_path()).unwrap();
    assert!(!encrypted_backup_raw.contains("rt_legacy"));
    assert!(!encrypted_backup_raw.contains("at_legacy"));
    let backup_env: crypto::EncryptedVaultV3 = serde_json::from_str(&encrypted_backup_raw).unwrap();
    assert_eq!(crypto::decrypt(&key, &backup_env).unwrap(), legacy_json);

    // Migrated account exists under ProviderKind::Agy.
    let agy_accounts = loaded.list(ProviderKind::Agy);
    assert_eq!(agy_accounts.len(), 1);
    assert_eq!(agy_accounts[0].id.as_str(), "legacyuser@example.com");
    assert_eq!(agy_accounts[0].source, AccountSource::Ide);
    assert_eq!(
        secret_str(agy_accounts[0].envelope.refresh_token.as_ref()),
        Some("rt_legacy")
    );
    assert_eq!(
        agy_accounts[0].envelope.extra.get("auth_method"),
        Some(&json!("consumer"))
    );

    // Primary file on disk is now encrypted v3 JSON.
    let on_disk = fs::read_to_string(&vault_path).unwrap();
    let parsed: Value = serde_json::from_str(&on_disk).unwrap();
    assert_eq!(parsed.get("version"), Some(&json!(3)));
    assert_eq!(parsed.get("alg"), Some(&json!("aes-256-gcm")));
    assert!(!on_disk.contains("rt_legacy"));
}

#[test]
fn v1_migration_treats_go_zero_time_and_empty_string_as_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.json");
    let legacy_json = br#"{
        "accounts": [
            {
                "email": "zero@example.com",
                "refresh_token": "rt_zero",
                "expiry": "0001-01-01T00:00:00Z",
                "last_updated": "",
                "source": "cli"
            }
        ]
    }"#;
    fs::write(&vault_path, legacy_json).unwrap();

    let vault = VaultStore::new(vault_path, InMemoryKeyProvider::new(MasterKey::generate()));
    let loaded = vault.load().expect("zero-time migration succeeds");
    let account = &loaded.list(ProviderKind::Agy)[0];
    assert!(account.envelope.expiry.is_none());
    assert!(account.last_updated.timestamp() > 0);
}

#[test]
fn check_integrity_reports_valid_legacy_v1_as_healthy_without_mutating_disk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.json");
    let legacy_json = br#"{
        "accounts": [
            {
                "email": "legacy@example.com",
                "refresh_token": "rt_legacy",
                "source": "cli"
            }
        ]
    }"#;
    fs::write(&vault_path, legacy_json).unwrap();

    let vault = VaultStore::new(
        vault_path.clone(),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    assert_eq!(
        vault.check_integrity(),
        VaultIntegrity::Healthy { account_count: 1 }
    );
    // Must not migrate or write backups during read-only check.
    assert_eq!(fs::read(&vault_path).unwrap(), legacy_json);
    assert!(!vault.encrypted_legacy_backup_path().exists());
    assert!(!vault.legacy_backup_path().exists());
}

#[test]
fn load_preserves_keyring_error_when_master_key_is_missing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.json");
    let now = Utc::now();

    let writer = VaultStore::new(
        vault_path.clone(),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    writer
        .upsert(make_record(
            "alice@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope("at", "rt", now + Duration::hours(1), vec![]),
            now,
        ))
        .unwrap();

    let missing_key_vault = VaultStore::new(vault_path, InMemoryKeyProvider::empty());
    let err = missing_key_vault
        .load()
        .expect_err("missing keyring key must error");
    assert!(matches!(err, AppError::Keyring(_)));
}

#[test]
fn corrupt_vault_json_error_does_not_echo_secret_values() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.json");
    fs::write(
        &vault_path,
        br#"{"accounts":[{"email":"a@b.com","refresh_token":"SUPER_SECRET_LEAK_TOKEN""#,
    )
    .unwrap();

    let vault = VaultStore::new(vault_path, InMemoryKeyProvider::new(MasterKey::generate()));
    let err = vault.load().expect_err("malformed json must error");
    assert!(!err.to_string().contains("SUPER_SECRET_LEAK_TOKEN"));
    assert!(err.to_string().contains("line"));
    assert!(err.to_string().contains("column"));
}

#[test]
fn nonce_uniqueness_for_identical_plaintext() {
    let key = MasterKey::generate();
    let plaintext = br#"{"same":"payload"}"#;
    let c1 = crypto::encrypt(&key, plaintext).unwrap();
    let c2 = crypto::encrypt(&key, plaintext).unwrap();
    assert_ne!(c1.nonce, c2.nonce);
    assert_ne!(c1.ciphertext, c2.ciphertext);
}

#[test]
fn concurrent_writers_preserve_all_accounts_via_file_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = Arc::new(VaultStore::new(
        dir.path().join("vault.json"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    ));
    let now = Utc::now();

    let handles: Vec<_> = (0..4)
        .map(|worker_idx| {
            let v = Arc::clone(&vault);
            thread::spawn(move || {
                for item in 0..5 {
                    let email = format!("user-{worker_idx}-{item}@example.com");
                    v.upsert(make_record(
                        &email,
                        ProviderKind::Agy,
                        AccountSource::Cli,
                        make_envelope("at", "rt", now + Duration::hours(1), vec![]),
                        now,
                    ))
                    .expect("concurrent upsert succeeds");
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("worker panicked");
    }

    let final_accounts = vault.list(ProviderKind::Agy).unwrap();
    assert_eq!(final_accounts.len(), 20);
}

#[test]
fn multi_provider_namespaces_are_isolated() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.json"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();

    vault
        .upsert(make_record(
            "dev@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope("at_agy", "rt_agy", now + Duration::hours(1), vec![]),
            now,
        ))
        .unwrap();
    vault
        .upsert(make_record(
            "dev@example.com",
            ProviderKind::Claude,
            AccountSource::Oauth,
            make_envelope("at_claude", "rt_claude", now + Duration::hours(1), vec![]),
            now,
        ))
        .unwrap();

    assert_eq!(vault.list(ProviderKind::Agy).unwrap().len(), 1);
    assert_eq!(vault.list(ProviderKind::Claude).unwrap().len(), 1);
    assert_eq!(vault.list(ProviderKind::Codex).unwrap().len(), 0);
}

#[test]
fn successful_refresh_persists_rotated_token_and_preserves_extra() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.json"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let id = AccountId::parse("refresh@example.com").unwrap();

    vault
        .upsert(make_record(
            "refresh@example.com",
            ProviderKind::Agy,
            AccountSource::Oauth,
            make_envelope(
                "at_old",
                "rt_old",
                now - Duration::minutes(2),
                vec![("kept_key", json!("kept_value"))],
            ),
            now,
        ))
        .unwrap();

    let store = MockCredentialStore::default();
    let refresher = MockRefresher::new().with_behavior(
        id.clone(),
        MockRefreshBehavior::Succeed(make_envelope(
            "at_fresh",
            "rt_fresh",
            now + Duration::hours(1),
            vec![("new_key", json!(true))],
        )),
    );
    let mgr = SessionManager::new(
        &vault,
        &store,
        &refresher,
        dir.path().join("active_switch.json"),
    );

    let outcome = mgr
        .switch_to(ProviderKind::Agy, &id, now, SwitchOptions::default())
        .expect("refresh should succeed");
    assert!(outcome.refreshed);
    assert!(matches!(outcome.health, TokenHealth::Healthy { .. }));

    let active = store.get(ProviderKind::Agy).unwrap();
    assert_eq!(
        secret_str(active.envelope.access_token.as_ref()),
        Some("at_fresh")
    );
    assert_eq!(
        secret_str(active.envelope.refresh_token.as_ref()),
        Some("rt_fresh")
    );
    assert_eq!(
        active.envelope.extra.get("kept_key"),
        Some(&json!("kept_value"))
    );
    assert_eq!(active.envelope.extra.get("new_key"), Some(&json!(true)));

    let persisted = vault.find(ProviderKind::Agy, &id).unwrap().unwrap();
    assert_eq!(
        secret_str(persisted.envelope.refresh_token.as_ref()),
        Some("rt_fresh")
    );
}

#[test]
fn needs_reauth_without_refresh_token_blocks_unless_forced() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.json"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let id_a = AccountId::parse("healthy@example.com").unwrap();
    let id_b = AccountId::parse("dead@example.com").unwrap();

    let env_a = make_envelope("at_a", "rt_a", now + Duration::hours(1), vec![]);
    let env_b = CredentialEnvelope {
        access_token: Some(SecretString::from("expired_only")),
        refresh_token: None,
        id_token: None,
        expiry: Some(now - Duration::minutes(5)),
        extra: Map::new(),
    };
    vault
        .upsert(make_record(
            "healthy@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            env_a.clone(),
            now,
        ))
        .unwrap();
    vault
        .upsert(make_record(
            "dead@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            env_b,
            now,
        ))
        .unwrap();

    let store = MockCredentialStore::default();
    store.set(ProviderKind::Agy, id_a.clone(), env_a);
    let refresher = MockRefresher::new();
    let mgr = SessionManager::new(
        &vault,
        &store,
        &refresher,
        dir.path().join("active_switch.json"),
    );

    let err = mgr
        .switch_to(ProviderKind::Agy, &id_b, now, SwitchOptions::default())
        .expect_err("NeedsReauth must block without --force");
    assert!(matches!(err, AppError::AuthRequired(_)));
    assert_eq!(refresher.call_count(&id_b), 0);
    assert_eq!(
        store.get(ProviderKind::Agy).unwrap().account_id.as_ref(),
        Some(&id_a)
    );

    let outcome = mgr
        .switch_to(
            ProviderKind::Agy,
            &id_b,
            now,
            SwitchOptions {
                force: true,
                ..SwitchOptions::default()
            },
        )
        .expect("force overrides NeedsReauth");
    assert!(outcome.forced);
    assert!(outcome.health.needs_reauth());
    assert_ne!(outcome.warnings, Vec::<String>::new(), "expected warning");
    assert_eq!(refresher.call_count(&id_b), 0);
    assert_eq!(
        store.get(ProviderKind::Agy).unwrap().account_id.as_ref(),
        Some(&id_b)
    );
}

#[test]
fn expiring_soon_without_refresh_token_skips_refresher_and_warns() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.json"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let id = AccountId::parse("soon@example.com").unwrap();
    vault
        .upsert(make_record(
            "soon@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            CredentialEnvelope {
                access_token: Some(SecretString::from("still-valid")),
                refresh_token: None,
                id_token: None,
                expiry: Some(now + Duration::seconds(120)),
                extra: Map::from_iter([("unified".to_owned(), json!(true))]),
            },
            now,
        ))
        .unwrap();

    let store = MockCredentialStore::default();
    let refresher = MockRefresher::new();
    let mgr = SessionManager::new(
        &vault,
        &store,
        &refresher,
        dir.path().join("active_switch.json"),
    );

    let outcome = mgr
        .switch_to(ProviderKind::Agy, &id, now, SwitchOptions::default())
        .expect("expiring soon without refresh_token should succeed");
    assert_eq!(refresher.call_count(&id), 0);
    assert_ne!(outcome.warnings, Vec::<String>::new(), "expected warning");
    assert_eq!(
        store.get(ProviderKind::Agy).unwrap().account_id.as_ref(),
        Some(&id)
    );
}

#[test]
fn unsupported_refresh_allows_switch_with_refresh_token_and_blocks_without() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.json"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let id_with_rt = AccountId::parse("claude-rt@example.com").unwrap();
    let id_no_rt = AccountId::parse("claude-nort@example.com").unwrap();

    vault
        .upsert(make_record(
            "claude-rt@example.com",
            ProviderKind::Claude,
            AccountSource::Oauth,
            make_envelope(
                "expired_at",
                "valid_rt",
                now - Duration::minutes(10),
                vec![],
            ),
            now,
        ))
        .unwrap();
    vault
        .upsert(make_record(
            "claude-nort@example.com",
            ProviderKind::Claude,
            AccountSource::Oauth,
            CredentialEnvelope {
                access_token: Some(SecretString::from("expired_at")),
                refresh_token: None,
                id_token: None,
                expiry: Some(now - Duration::minutes(10)),
                extra: Map::new(),
            },
            now,
        ))
        .unwrap();

    let store = MockCredentialStore::default();
    let refresher = MockRefresher::new()
        .with_behavior(
            id_with_rt.clone(),
            MockRefreshBehavior::Unsupported("native CLI refreshes on launch".to_owned()),
        )
        .with_behavior(
            id_no_rt.clone(),
            MockRefreshBehavior::Unsupported("native CLI refreshes on launch".to_owned()),
        );
    let mgr = SessionManager::new(
        &vault,
        &store,
        &refresher,
        dir.path().join("active_switch.json"),
    );

    let outcome = mgr
        .switch_to(
            ProviderKind::Claude,
            &id_with_rt,
            now,
            SwitchOptions::default(),
        )
        .expect("Unsupported with refresh_token must proceed with warning");
    assert_eq!(refresher.call_count(&id_with_rt), 1);
    assert!(!outcome.forced);
    assert_ne!(outcome.warnings, Vec::<String>::new(), "expected warning");

    let err = mgr
        .switch_to(
            ProviderKind::Claude,
            &id_no_rt,
            now,
            SwitchOptions::default(),
        )
        .expect_err("NeedsReauth without refresh_token must fail");
    assert!(matches!(err, AppError::AuthRequired(_)));
}

#[test]
fn capture_before_switch_upgrades_legacy_agy_but_never_downgrades_unified() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.json"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let id_a = AccountId::parse("alice@example.com").unwrap();
    let id_b = AccountId::parse("bob@example.com").unwrap();

    let mut legacy_env = make_envelope(
        "at_legacy_1",
        "rt_legacy_1",
        now + Duration::minutes(30),
        vec![],
    );
    legacy_env.extra.remove("unified");
    legacy_env.id_token = Some(SecretString::from("legacy-jwt-1"));
    vault
        .upsert(make_record(
            "alice@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            legacy_env,
            now,
        ))
        .unwrap();
    vault
        .upsert(make_record(
            "bob@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope("at_b", "rt_b", now + Duration::hours(4), vec![]),
            now,
        ))
        .unwrap();

    let store = MockCredentialStore::default();
    let refresher = MockRefresher::new();
    let mgr = SessionManager::new(
        &vault,
        &store,
        &refresher,
        dir.path().join("active_switch.json"),
    );

    // 1. Legacy -> unified re-login on Account A must clear stale id_token and set unified: true.
    let unified_active = make_envelope(
        "at_unified",
        "rt_unified",
        now + Duration::hours(2),
        vec![("unified", json!(true))],
    );
    store.set(ProviderKind::Agy, id_a.clone(), unified_active);

    let outcome_to_b = mgr
        .switch_to(ProviderKind::Agy, &id_b, now, SwitchOptions::default())
        .expect("switch A->B captures unified A");
    assert_eq!(outcome_to_b.captured_previous.as_ref(), Some(&id_a));
    let vaulted_unified = vault.find(ProviderKind::Agy, &id_a).unwrap().unwrap();
    assert!(vaulted_unified.envelope.id_token.is_none());
    assert_eq!(
        vaulted_unified.envelope.extra.get("unified"),
        Some(&json!(true))
    );
    assert_eq!(
        secret_str(vaulted_unified.envelope.refresh_token.as_ref()),
        Some("rt_unified")
    );

    // 2. Reactivate A, then simulate a fresher legacy session; the unified sign-in must survive.
    mgr.switch_to(ProviderKind::Agy, &id_a, now, SwitchOptions::default())
        .expect("switch B->A activates unified A");
    let mut legacy_active_2 = make_envelope(
        "at_legacy_2",
        "rt_legacy_2",
        now + Duration::hours(3),
        vec![],
    );
    legacy_active_2.extra.remove("unified");
    legacy_active_2.id_token = Some(SecretString::from("legacy-jwt-2"));
    store.set(ProviderKind::Agy, id_a.clone(), legacy_active_2);

    let outcome_to_b_again = mgr
        .switch_to(ProviderKind::Agy, &id_b, now, SwitchOptions::default())
        .expect("switch A->B ignores legacy A");
    assert_eq!(outcome_to_b_again.captured_previous, None);
    let kept = vault.find(ProviderKind::Agy, &id_a).unwrap().unwrap();
    assert_eq!(kept.envelope.extra.get("unified"), Some(&json!(true)));
    assert!(kept.envelope.id_token.is_none());
    assert_eq!(
        secret_str(kept.envelope.refresh_token.as_ref()),
        Some("rt_unified")
    );
}

#[test]
fn mutate_if_changed_skips_rewrite_and_backup_when_unchanged() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.v3.enc");
    let vault = VaultStore::new(
        vault_path.clone(),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();

    // 1. Missing vault + Ok(false) must not create primary or .bak.
    assert!(!vault.mutate_if_changed(|_| Ok(false)).unwrap());
    assert!(!vault_path.exists());
    assert!(!vault.backup_path().exists());

    // 2. Seed initial record (creates primary, no .bak yet).
    vault
        .upsert(make_record(
            "alice@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope("at_1", "rt_1", now + Duration::hours(1), vec![]),
            now,
        ))
        .unwrap();
    let raw_v1 = fs::read(&vault_path).unwrap();
    assert!(!vault.backup_path().exists());

    // 3. Existing vault + Ok(false) must neither rewrite primary nor create .bak.
    let changed = vault
        .mutate_if_changed(|data| {
            assert_eq!(data.list(ProviderKind::Agy).len(), 1);
            Ok(false)
        })
        .unwrap();
    assert!(!changed);
    assert_eq!(fs::read(&vault_path).unwrap(), raw_v1);
    assert!(!vault.backup_path().exists());

    // 4. Ok(true) persists update and rotates previous primary into .bak.
    let changed = vault
        .mutate_if_changed(|data| {
            data.upsert(make_record(
                "bob@example.com",
                ProviderKind::Agy,
                AccountSource::Cli,
                make_envelope("at_2", "rt_2", now + Duration::hours(2), vec![]),
                now,
            ));
            Ok(true)
        })
        .unwrap();
    assert!(changed);
    let raw_v2 = fs::read(&vault_path).unwrap();
    let bak_v2 = fs::read(vault.backup_path()).unwrap();
    assert_ne!(raw_v2, raw_v1);
    assert_eq!(bak_v2, raw_v1);
    assert_eq!(vault.list(ProviderKind::Agy).unwrap().len(), 2);

    // 5. Ok(false) with existing .bak must not rewrite primary or rotate .bak.
    assert!(!vault.mutate_if_changed(|_| Ok(false)).unwrap());
    assert_eq!(fs::read(&vault_path).unwrap(), raw_v2);
    assert_eq!(fs::read(vault.backup_path()).unwrap(), bak_v2);

    // 6. Err from closure must leave primary and .bak untouched.
    let err = vault
        .mutate_if_changed(|_| Err(AppError::InvalidInput("abort".to_owned())))
        .expect_err("closure error must propagate");
    assert!(matches!(err, AppError::InvalidInput(_)));
    assert_eq!(fs::read(&vault_path).unwrap(), raw_v2);
    assert_eq!(fs::read(vault.backup_path()).unwrap(), bak_v2);
}

#[test]
fn mutate_if_returns_custom_value_and_only_persists_when_changed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.v3.enc");
    let vault = VaultStore::new(
        vault_path.clone(),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();

    // 1. Missing vault + Ok((false, outcome)) returns outcome without creating files.
    let outcome = vault
        .mutate_if(|data| Ok((false, ("empty", data.list(ProviderKind::Agy).len()))))
        .unwrap();
    assert_eq!(outcome, ("empty", 0));
    assert!(!vault_path.exists());
    assert!(!vault.backup_path().exists());

    // 2. Seed initial record (creates primary, no .bak yet).
    vault
        .upsert(make_record(
            "alice@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope("at_1", "rt_1", now + Duration::hours(1), vec![]),
            now,
        ))
        .unwrap();
    let raw_v1 = fs::read(&vault_path).unwrap();
    assert!(!vault.backup_path().exists());

    // 3. Existing vault + Ok((false, outcome)) returns custom value without rewrite or .bak.
    let outcome = vault
        .mutate_if(|data| Ok((false, ("unchanged", data.list(ProviderKind::Agy).len()))))
        .unwrap();
    assert_eq!(outcome, ("unchanged", 1));
    assert_eq!(fs::read(&vault_path).unwrap(), raw_v1);
    assert!(!vault.backup_path().exists());

    // 4. Existing vault + Ok((true, outcome)) persists update and rotates .bak.
    let outcome = vault
        .mutate_if(|data| {
            data.upsert(make_record(
                "bob@example.com",
                ProviderKind::Agy,
                AccountSource::Cli,
                make_envelope("at_2", "rt_2", now + Duration::hours(2), vec![]),
                now,
            ));
            Ok((true, ("updated", data.list(ProviderKind::Agy).len())))
        })
        .unwrap();
    assert_eq!(outcome, ("updated", 2));
    let raw_v2 = fs::read(&vault_path).unwrap();
    let bak_v2 = fs::read(vault.backup_path()).unwrap();
    assert_ne!(raw_v2, raw_v1);
    assert_eq!(bak_v2, raw_v1);
    assert_eq!(vault.list(ProviderKind::Agy).unwrap().len(), 2);

    // 5. Existing vault with existing .bak + Ok((false, outcome)) leaves both untouched.
    let outcome = vault
        .mutate_if(|data| Ok((false, ("noop", data.list(ProviderKind::Agy).len()))))
        .unwrap();
    assert_eq!(outcome, ("noop", 2));
    assert_eq!(fs::read(&vault_path).unwrap(), raw_v2);
    assert_eq!(fs::read(vault.backup_path()).unwrap(), bak_v2);

    // 6. Closure error propagates without modifying primary or .bak.
    let err = vault
        .mutate_if(|_| -> Result<(bool, &str), AppError> {
            Err(AppError::InvalidInput("abort".to_owned()))
        })
        .expect_err("closure error must propagate");
    assert!(matches!(err, AppError::InvalidInput(_)));
    assert_eq!(fs::read(&vault_path).unwrap(), raw_v2);
    assert_eq!(fs::read(vault.backup_path()).unwrap(), bak_v2);
}

#[test]
fn ide_sync_mutate_if_skips_rewrite_when_no_accounts_added_or_updated() {
    use tokshift::infra::ide_sqlite::{DecryptedIdeAccounts, merge_ide_accounts_into_vault};

    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.v3.enc");
    let vault = VaultStore::new(
        vault_path.clone(),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let expiry = now + Duration::hours(1);

    let ide_id = AccountId::parse("ide@example.com").unwrap();
    let cli_id = AccountId::parse("cli@example.com").unwrap();

    vault
        .upsert(make_record(
            "ide@example.com",
            ProviderKind::Agy,
            AccountSource::Ide,
            make_legacy_envelope("at_ide_1", "rt_ide_1", expiry),
            now,
        ))
        .unwrap();
    vault
        .upsert(make_record(
            "cli@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope("at_cli_1", "rt_cli_1", expiry, vec![]),
            now,
        ))
        .unwrap();
    let raw_v1 = fs::read(&vault_path).unwrap();
    let bak_v1 = fs::read(vault.backup_path()).unwrap();

    // No-op sync: identical IDE tokens + CLI-owned account must not rewrite or rotate .bak.
    let noop_batch = DecryptedIdeAccounts {
        discovered: 2,
        skipped: 0,
        accounts: vec![
            (
                ide_id.clone(),
                make_legacy_envelope("at_ide_1", "rt_ide_1", expiry),
            ),
            (
                cli_id.clone(),
                make_envelope("at_cli_new", "rt_cli_new", expiry, vec![]),
            ),
        ],
    };
    let report = vault
        .mutate_if(|data| {
            let report = merge_ide_accounts_into_vault(noop_batch, data, ProviderKind::Agy, now);
            Ok((report.added > 0 || report.updated > 0, report))
        })
        .unwrap();
    assert_eq!(report.added, 0);
    assert_eq!(report.updated, 0);
    assert_eq!(report.preserved, 2);
    assert_eq!(fs::read(&vault_path).unwrap(), raw_v1);
    assert_eq!(fs::read(vault.backup_path()).unwrap(), bak_v1);

    // Real update: rotated IDE access token must persist and rotate .bak to raw_v1.
    let update_batch = DecryptedIdeAccounts {
        discovered: 2,
        skipped: 0,
        accounts: vec![
            (
                ide_id.clone(),
                make_legacy_envelope("at_ide_2", "rt_ide_1", expiry),
            ),
            (
                cli_id,
                make_envelope("at_cli_new", "rt_cli_new", expiry, vec![]),
            ),
        ],
    };
    let report = vault
        .mutate_if(|data| {
            let report = merge_ide_accounts_into_vault(update_batch, data, ProviderKind::Agy, now);
            Ok((report.added > 0 || report.updated > 0, report))
        })
        .unwrap();
    assert_eq!(report.added, 0);
    assert_eq!(report.updated, 1);
    assert_eq!(report.preserved, 1);
    assert_ne!(fs::read(&vault_path).unwrap(), raw_v1);
    assert_eq!(fs::read(vault.backup_path()).unwrap(), raw_v1);

    let updated = vault.find(ProviderKind::Agy, &ide_id).unwrap().unwrap();
    assert_eq!(
        secret_str(updated.envelope.access_token.as_ref()),
        Some("at_ide_2")
    );
}

#[test]
fn remove_skips_rewrite_and_backup_when_missing_and_persists_when_found() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.v3.enc");
    let vault = VaultStore::new(
        vault_path.clone(),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let alice_id = AccountId::parse("alice@example.com").unwrap();
    let bob_id = AccountId::parse("bob@example.com").unwrap();
    let missing_id = AccountId::parse("missing@example.com").unwrap();

    // 1. Missing vault file: remove returns Ok(None) and creates no files.
    assert!(
        vault
            .remove(ProviderKind::Agy, &missing_id)
            .unwrap()
            .is_none()
    );
    assert!(!vault_path.exists());
    assert!(!vault.backup_path().exists());

    // 2. Seed initial record (creates primary, no .bak yet).
    vault
        .upsert(make_record(
            "alice@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope("at_1", "rt_1", now + Duration::hours(1), vec![]),
            now,
        ))
        .unwrap();
    let raw_v1 = fs::read(&vault_path).unwrap();
    assert!(!vault.backup_path().exists());

    // 3. Missing account ID and wrong provider namespace must not rewrite primary or create .bak.
    assert!(
        vault
            .remove(ProviderKind::Agy, &missing_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(fs::read(&vault_path).unwrap(), raw_v1);
    assert!(!vault.backup_path().exists());

    assert!(
        vault
            .remove(ProviderKind::Claude, &alice_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(fs::read(&vault_path).unwrap(), raw_v1);
    assert!(!vault.backup_path().exists());

    // 4. Seed second record (rotates raw_v1 into .bak).
    vault
        .upsert(make_record(
            "bob@example.com",
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope("at_2", "rt_2", now + Duration::hours(2), vec![]),
            now,
        ))
        .unwrap();
    let raw_v2 = fs::read(&vault_path).unwrap();
    let bak_v2 = fs::read(vault.backup_path()).unwrap();
    assert_eq!(bak_v2, raw_v1);

    // 5. Missing account with existing .bak must leave both primary and .bak untouched.
    assert!(
        vault
            .remove(ProviderKind::Agy, &missing_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(fs::read(&vault_path).unwrap(), raw_v2);
    assert_eq!(fs::read(vault.backup_path()).unwrap(), bak_v2);

    // 6. Removing an existing account returns Ok(Some(..)), persists, and rotates .bak to raw_v2.
    let removed = vault
        .remove(ProviderKind::Agy, &alice_id)
        .unwrap()
        .expect("existing account removed");
    assert_eq!(removed.id, alice_id);
    assert_eq!(removed.provider, ProviderKind::Agy);
    let raw_v3 = fs::read(&vault_path).unwrap();
    assert_ne!(raw_v3, raw_v2);
    assert_eq!(fs::read(vault.backup_path()).unwrap(), raw_v2);
    assert!(vault.find(ProviderKind::Agy, &alice_id).unwrap().is_none());
    let remaining = vault.list(ProviderKind::Agy).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, bob_id);

    // 7. Second remove of the already-removed account is a no-op with no rewrite or .bak rotation.
    assert!(
        vault
            .remove(ProviderKind::Agy, &alice_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(fs::read(&vault_path).unwrap(), raw_v3);
    assert_eq!(fs::read(vault.backup_path()).unwrap(), raw_v2);
}

#[test]
fn switch_to_upserts_unknown_active_account_without_discarding_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.v3.enc"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let unknown_id = AccountId::parse("unvaulted@example.com").unwrap();
    let target_id = AccountId::parse("target@example.com").unwrap();

    vault
        .upsert(make_record(
            "target@example.com",
            ProviderKind::Agy,
            AccountSource::Oauth,
            make_envelope("at_target", "rt_target", now + Duration::hours(1), vec![]),
            now,
        ))
        .unwrap();

    let store = MockCredentialStore::default();
    store.set(
        ProviderKind::Agy,
        unknown_id.clone(),
        make_envelope(
            "at_unknown",
            "rt_unknown",
            now + Duration::hours(2),
            vec![("auth_method", json!("enterprise"))],
        ),
    );
    let refresher = MockRefresher::new();
    let mgr = SessionManager::new(
        &vault,
        &store,
        &refresher,
        dir.path().join("active_switch.json"),
    );

    let outcome = mgr
        .switch_to(ProviderKind::Agy, &target_id, now, SwitchOptions::default())
        .expect("switch succeeds");
    assert_eq!(outcome.captured_previous.as_ref(), Some(&unknown_id));

    let captured = vault
        .find(ProviderKind::Agy, &unknown_id)
        .unwrap()
        .expect("unknown active account must be persisted in vault");
    assert_eq!(captured.source, AccountSource::Cli);
    assert_eq!(
        secret_str(captured.envelope.refresh_token.as_ref()),
        Some("rt_unknown")
    );
    assert_eq!(
        captured.envelope.extra.get("auth_method"),
        Some(&json!("enterprise"))
    );
}

#[test]
fn switch_to_reconciles_claude_placeholder_account_during_capture() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.v3.enc"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let uuid = "11223344-5566-7788-99aa-bbccddeeff00";
    let placeholder_id = AccountId::parse(&format!("claude-{uuid}")).unwrap();
    let real_id = AccountId::parse("claude.real@example.com").unwrap();
    let target_id = AccountId::parse("claude.target@example.com").unwrap();

    vault
        .upsert(make_record(
            placeholder_id.as_str(),
            ProviderKind::Claude,
            AccountSource::Oauth,
            make_envelope("old_at", "old_rt", now + Duration::minutes(30), vec![]),
            now,
        ))
        .unwrap();
    vault
        .upsert(make_record(
            target_id.as_str(),
            ProviderKind::Claude,
            AccountSource::Oauth,
            make_envelope("target_at", "target_rt", now + Duration::hours(2), vec![]),
            now,
        ))
        .unwrap();

    let store = MockCredentialStore::default();
    store.set(
        ProviderKind::Claude,
        real_id.clone(),
        make_envelope(
            "fresh_at",
            "fresh_rt",
            now + Duration::hours(3),
            vec![(
                "__tokshift_claude_oauth_account",
                json!({
                    "accountUuid": uuid,
                    "displayName": "Real Claude"
                }),
            )],
        ),
    );
    let refresher = MockRefresher::new();
    let mgr = SessionManager::new(
        &vault,
        &store,
        &refresher,
        dir.path().join("active_switch.json"),
    );

    let outcome = mgr
        .switch_to(
            ProviderKind::Claude,
            &target_id,
            now,
            SwitchOptions::default(),
        )
        .expect("claude switch succeeds");
    assert_eq!(outcome.captured_previous.as_ref(), Some(&real_id));

    assert!(
        vault
            .find(ProviderKind::Claude, &placeholder_id)
            .unwrap()
            .is_none()
    );
    let migrated = vault
        .find(ProviderKind::Claude, &real_id)
        .unwrap()
        .expect("migrated email account present");
    assert_eq!(migrated.display_name.as_deref(), Some("Real Claude"));
    assert_eq!(migrated.source, AccountSource::Oauth);
    assert_eq!(
        secret_str(migrated.envelope.refresh_token.as_ref()),
        Some("fresh_rt")
    );
}

#[test]
fn switch_to_ignores_blank_tokens_returned_by_refresher() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.v3.enc"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let id = AccountId::parse("blank-refresh@example.com").unwrap();

    vault
        .upsert(make_record(
            id.as_str(),
            ProviderKind::Agy,
            AccountSource::Oauth,
            make_envelope("at_orig", "rt_orig", now - Duration::minutes(1), vec![]),
            now,
        ))
        .unwrap();

    let store = MockCredentialStore::default();
    let refresher = MockRefresher::new().with_behavior(
        id.clone(),
        MockRefreshBehavior::Succeed(CredentialEnvelope {
            access_token: Some(SecretString::from("   ")),
            refresh_token: Some(SecretString::from("")),
            id_token: Some(SecretString::from("\t")),
            expiry: Some(now + Duration::hours(1)),
            extra: Map::new(),
        }),
    );
    let mgr = SessionManager::new(
        &vault,
        &store,
        &refresher,
        dir.path().join("active_switch.json"),
    );

    mgr.switch_to(ProviderKind::Agy, &id, now, SwitchOptions::default())
        .expect("switch succeeds");
    let active = store.get(ProviderKind::Agy).unwrap();
    assert_eq!(
        secret_str(active.envelope.access_token.as_ref()),
        Some("at_orig")
    );
    assert_eq!(
        secret_str(active.envelope.refresh_token.as_ref()),
        Some("rt_orig")
    );
}

#[test]
fn ide_sync_mutate_if_does_not_regress_older_incoming_expiry() {
    use tokshift::infra::ide_sqlite::{DecryptedIdeAccounts, merge_ide_accounts_into_vault};

    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.v3.enc");
    let vault = VaultStore::new(
        vault_path.clone(),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let fresh_expiry = now + Duration::hours(3);
    let stale_expiry = now + Duration::minutes(15);
    let ide_id = AccountId::parse("ide.fresh@example.com").unwrap();

    vault
        .upsert(make_record(
            ide_id.as_str(),
            ProviderKind::Agy,
            AccountSource::Ide,
            make_envelope("at_fresh", "rt_fresh", fresh_expiry, vec![]),
            now,
        ))
        .unwrap();
    let raw_before = fs::read(&vault_path).unwrap();

    let older_batch = DecryptedIdeAccounts {
        discovered: 1,
        skipped: 0,
        accounts: vec![(
            ide_id.clone(),
            make_envelope("at_stale", "rt_stale", stale_expiry, vec![]),
        )],
    };
    let report = vault
        .mutate_if(|data| {
            let report = merge_ide_accounts_into_vault(older_batch, data, ProviderKind::Agy, now);
            Ok((report.added > 0 || report.updated > 0, report))
        })
        .unwrap();
    assert_eq!(report.updated, 0);
    assert_eq!(report.preserved, 1);
    assert_eq!(fs::read(&vault_path).unwrap(), raw_before);

    let saved = vault.find(ProviderKind::Agy, &ide_id).unwrap().unwrap();
    assert_eq!(
        secret_str(saved.envelope.refresh_token.as_ref()),
        Some("rt_fresh")
    );
    assert_eq!(saved.envelope.expiry, Some(fresh_expiry));
}

#[test]
fn provider_switch_event_path_scopes_non_agy_and_handles_extensionless() {
    use std::path::Path;

    assert_eq!(
        provider_switch_event_path(Path::new("/tmp/active_switch.json"), ProviderKind::Agy),
        Path::new("/tmp/active_switch.json")
    );
    assert_eq!(
        provider_switch_event_path(Path::new("/tmp/active_switch.json"), ProviderKind::Claude),
        Path::new("/tmp/active_switch_claude.json")
    );
    assert_eq!(
        provider_switch_event_path(Path::new("/tmp/active_switch.json"), ProviderKind::Codex),
        Path::new("/tmp/active_switch_codex.json")
    );
    assert_eq!(
        provider_switch_event_path(Path::new("/tmp/active_switch"), ProviderKind::Agy),
        Path::new("/tmp/active_switch")
    );
    assert_eq!(
        provider_switch_event_path(Path::new("/tmp/active_switch"), ProviderKind::Claude),
        Path::new("/tmp/active_switch_claude")
    );
    assert_eq!(
        provider_switch_event_path(Path::new("/tmp/active_switch"), ProviderKind::Codex),
        Path::new("/tmp/active_switch_codex")
    );
}

#[test]
fn claude_switch_writes_provider_scoped_event_without_overwriting_agy_event() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = VaultStore::new(
        dir.path().join("vault.v3.enc"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    );
    let now = Utc::now();
    let agy_id = AccountId::parse("agy@example.com").unwrap();
    let claude_id = AccountId::parse("claude@example.com").unwrap();
    let codex_id = AccountId::parse("codex@example.com").unwrap();

    vault
        .upsert(make_record(
            agy_id.as_str(),
            ProviderKind::Agy,
            AccountSource::Cli,
            make_envelope("at_agy", "rt_agy", now + Duration::hours(1), vec![]),
            now,
        ))
        .unwrap();
    vault
        .upsert(make_record(
            claude_id.as_str(),
            ProviderKind::Claude,
            AccountSource::Oauth,
            make_envelope("at_claude", "rt_claude", now + Duration::hours(1), vec![]),
            now,
        ))
        .unwrap();
    vault
        .upsert(make_record(
            codex_id.as_str(),
            ProviderKind::Codex,
            AccountSource::Oauth,
            make_envelope("at_codex", "rt_codex", now + Duration::hours(1), vec![]),
            now,
        ))
        .unwrap();

    let store = MockCredentialStore::default();
    let refresher = MockRefresher::new();
    let base_event_path = dir.path().join("active_switch.json");
    let mgr = SessionManager::new(&vault, &store, &refresher, base_event_path.clone());

    mgr.switch_to(ProviderKind::Agy, &agy_id, now, SwitchOptions::default())
        .expect("agy switch succeeds");
    let agy_raw = fs::read(&base_event_path).expect("read agy active_switch.json");
    let agy_event: SwitchEvent = serde_json::from_slice(&agy_raw).expect("parse agy event");
    assert_eq!(agy_event.email, agy_id);
    assert_eq!(agy_event.provider, ProviderKind::Agy);

    let claude_time = now + Duration::seconds(5);
    mgr.switch_to(
        ProviderKind::Claude,
        &claude_id,
        claude_time,
        SwitchOptions::default(),
    )
    .expect("claude switch succeeds");

    // Agy's active_switch.json must remain byte-for-byte untouched.
    assert_eq!(
        fs::read(&base_event_path).expect("re-read agy active_switch.json"),
        agy_raw
    );
    let claude_event_path = dir.path().join("active_switch_claude.json");
    let claude_event: SwitchEvent =
        serde_json::from_slice(&fs::read(&claude_event_path).expect("read claude event"))
            .expect("parse claude event");
    assert_eq!(claude_event.email, claude_id);
    assert_eq!(claude_event.provider, ProviderKind::Claude);
    assert_eq!(claude_event.timestamp, claude_time.timestamp());

    let codex_time = now + Duration::seconds(10);
    mgr.switch_to(
        ProviderKind::Codex,
        &codex_id,
        codex_time,
        SwitchOptions::default(),
    )
    .expect("codex switch succeeds");
    assert_eq!(
        fs::read(&base_event_path).expect("re-read agy active_switch.json after codex"),
        agy_raw
    );
    let codex_event_path = dir.path().join("active_switch_codex.json");
    let codex_event: SwitchEvent =
        serde_json::from_slice(&fs::read(&codex_event_path).expect("read codex event"))
            .expect("parse codex event");
    assert_eq!(codex_event.email, codex_id);
    assert_eq!(codex_event.provider, ProviderKind::Codex);
    assert_eq!(codex_event.timestamp, codex_time.timestamp());
}
