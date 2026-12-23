//! Regression tests: old-format (`gemini:antigravity`) agy sign-ins must never log a
//! working agy session out, nor overwrite a newer unified sign-in.
//!
//! These tests only use in-memory credential stores. Never drive a successful agy
//! `switch` through the CLI binary here: it writes to the real OS keyring.
#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use assert_cmd::Command;
use chrono::{DateTime, Duration, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokshift::core::cache::QuotaCache;
use tokshift::core::guard::{
    AllowSwap, InspectSwapCoordinator, InspectSwapDeps, inspect_inactive_accounts,
};
use tokshift::core::quota::QuotaFetcher;
use tokshift::core::{
    AccountId, AccountRecord, AccountSource, ActiveCredential, AppError, CredentialEnvelope,
    CredentialStore, ProviderKind, QuotaReport, RefreshError, SessionManager, SwitchOptions,
    TokenRefresher, VaultStore,
};
use tokshift::infra::crypto::{InMemoryKeyProvider, MasterKey};
use tokshift::infra::ide_sqlite::{MergeOutcome, merge_ide_account};
use tokshift::providers::agy::{is_unified_envelope, parse_agy_keyring_json};

const TEST_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Default)]
struct MemoryStore {
    active: Mutex<Option<ActiveCredential>>,
    writes: Mutex<Vec<AccountId>>,
}

impl MemoryStore {
    fn with_active(account_id: &AccountId, envelope: CredentialEnvelope) -> Self {
        Self {
            active: Mutex::new(Some(ActiveCredential {
                account_id: Some(account_id.clone()),
                envelope,
            })),
            writes: Mutex::new(Vec::new()),
        }
    }

    fn active_id(&self) -> Option<AccountId> {
        self.active
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|active| active.account_id.clone())
    }

    fn writes(&self) -> Vec<AccountId> {
        self.writes.lock().unwrap().clone()
    }
}

impl CredentialStore for MemoryStore {
    fn read_active(&self, _provider: ProviderKind) -> Result<Option<ActiveCredential>, AppError> {
        Ok(self.active.lock().unwrap().clone())
    }

    fn write_active(
        &self,
        _provider: ProviderKind,
        account_id: &AccountId,
        envelope: &CredentialEnvelope,
    ) -> Result<(), AppError> {
        self.writes.lock().unwrap().push(account_id.clone());
        *self.active.lock().unwrap() = Some(ActiveCredential {
            account_id: Some(account_id.clone()),
            envelope: envelope.clone(),
        });
        Ok(())
    }
}

struct NoRefresh;

impl TokenRefresher for NoRefresh {
    fn refresh(
        &self,
        _provider: ProviderKind,
        _account_id: &AccountId,
        _envelope: &CredentialEnvelope,
    ) -> Result<CredentialEnvelope, RefreshError> {
        Err(RefreshError::Unsupported("not used".to_owned()))
    }
}

fn id(raw: &str) -> AccountId {
    AccountId::parse(raw).unwrap()
}

fn legacy(tag: &str, expiry: DateTime<Utc>) -> CredentialEnvelope {
    CredentialEnvelope {
        access_token: Some(SecretString::from(format!("legacy-at-{tag}"))),
        refresh_token: Some(SecretString::from(format!("legacy-rt-{tag}"))),
        id_token: Some(SecretString::from("h.p.s")),
        expiry: Some(expiry),
        extra: Map::new(),
    }
}

fn unified(tag: &str, email: &str, expiry: DateTime<Utc>) -> CredentialEnvelope {
    let mut extra = Map::new();
    extra.insert("unified".to_owned(), json!(true));
    extra.insert("id_token_email".to_owned(), json!(email));
    CredentialEnvelope {
        access_token: Some(SecretString::from(format!("unified-at-{tag}"))),
        refresh_token: Some(SecretString::from(format!("unified-rt-{tag}"))),
        id_token: None,
        expiry: Some(expiry),
        extra,
    }
}

fn record(
    account_id: &AccountId,
    source: AccountSource,
    envelope: CredentialEnvelope,
) -> AccountRecord {
    AccountRecord {
        id: account_id.clone(),
        provider: ProviderKind::Agy,
        display_name: None,
        source,
        envelope,
        last_updated: Utc::now(),
    }
}

fn vault_in(dir: &TempDir) -> VaultStore<InMemoryKeyProvider> {
    VaultStore::new(
        dir.path().join("vault.v3.enc"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    )
}

fn refresh_token(envelope: &CredentialEnvelope) -> &str {
    envelope.refresh_token.as_ref().unwrap().expose_secret()
}

#[test]
fn only_the_official_marker_identifies_a_unified_sign_in() {
    let legacy_without_id_token = parse_agy_keyring_json(
        r#"{"token":{"access_token":"at","refresh_token":"rt"},"id_token_email":"a@example.com"}"#,
    )
    .unwrap();
    assert!(!is_unified_envelope(&legacy_without_id_token));

    let marked = parse_agy_keyring_json(
        r#"{"token":{"access_token":"at","refresh_token":"rt"},"id_token_email":"a@example.com","unified":true}"#,
    )
    .unwrap();
    assert!(is_unified_envelope(&marked));
}

#[test]
fn switching_to_a_legacy_account_stops_before_touching_the_active_session() {
    let dir = TempDir::new().unwrap();
    let vault = vault_in(&dir);
    let now = Utc::now();
    let (good, old) = (id("good@example.com"), id("old@example.com"));
    let good_env = unified("good", "good@example.com", now + Duration::hours(1));
    vault
        .upsert(record(&good, AccountSource::Cli, good_env.clone()))
        .unwrap();
    vault
        .upsert(record(
            &old,
            AccountSource::Oauth,
            legacy("old", now + Duration::hours(1)),
        ))
        .unwrap();
    let store = MemoryStore::with_active(&good, good_env);
    let event = dir.path().join("active_switch.json");
    let session = SessionManager::new(&vault, &store, &NoRefresh, event.clone());

    let err = session
        .switch_to(ProviderKind::Agy, &old, now, SwitchOptions::default())
        .expect_err("legacy target must be refused");

    assert!(matches!(err, AppError::AuthRequired(_)), "got {err:?}");
    assert_eq!(store.active_id(), Some(good));
    assert_eq!(store.writes(), Vec::<AccountId>::new());
    assert!(!event.exists());
}

#[test]
fn force_still_allows_a_legacy_account_with_a_warning() {
    let dir = TempDir::new().unwrap();
    let vault = vault_in(&dir);
    let now = Utc::now();
    let old = id("old@example.com");
    vault
        .upsert(record(
            &old,
            AccountSource::Oauth,
            legacy("old", now + Duration::hours(1)),
        ))
        .unwrap();
    let store = MemoryStore::default();
    let session = SessionManager::new(
        &vault,
        &store,
        &NoRefresh,
        dir.path().join("active_switch.json"),
    );

    let outcome = session
        .switch_to(
            ProviderKind::Agy,
            &old,
            now,
            SwitchOptions {
                force: true,
                ..SwitchOptions::default()
            },
        )
        .expect("force allows older agy versions");

    assert!(outcome.forced);
    assert_ne!(outcome.warnings, Vec::<String>::new());
    assert_eq!(store.active_id(), Some(old));
}

#[test]
fn a_fresher_legacy_session_never_overwrites_a_unified_vault_account() {
    let dir = TempDir::new().unwrap();
    let vault = vault_in(&dir);
    let now = Utc::now();
    let (shared, other) = (id("shared@example.com"), id("other@example.com"));
    vault
        .upsert(record(
            &shared,
            AccountSource::Cli,
            unified("shared", "shared@example.com", now + Duration::minutes(20)),
        ))
        .unwrap();
    vault
        .upsert(record(
            &other,
            AccountSource::Cli,
            unified("other", "other@example.com", now + Duration::hours(1)),
        ))
        .unwrap();
    let store = MemoryStore::with_active(&shared, legacy("shared", now + Duration::hours(5)));
    let session = SessionManager::new(
        &vault,
        &store,
        &NoRefresh,
        dir.path().join("active_switch.json"),
    );

    session
        .switch_to(ProviderKind::Agy, &other, now, SwitchOptions::default())
        .unwrap();

    let kept = vault.find(ProviderKind::Agy, &shared).unwrap().unwrap();
    assert!(is_unified_envelope(&kept.envelope));
    assert_eq!(refresh_token(&kept.envelope), "unified-rt-shared");
}

#[test]
fn a_unified_session_replaces_a_legacy_vault_account_even_when_it_expires_sooner() {
    let dir = TempDir::new().unwrap();
    let vault = vault_in(&dir);
    let now = Utc::now();
    let (shared, other) = (id("shared@example.com"), id("other@example.com"));
    vault
        .upsert(record(
            &shared,
            AccountSource::Ide,
            legacy("shared", now + Duration::hours(5)),
        ))
        .unwrap();
    vault
        .upsert(record(
            &other,
            AccountSource::Cli,
            unified("other", "other@example.com", now + Duration::hours(1)),
        ))
        .unwrap();
    let store = MemoryStore::with_active(
        &shared,
        unified("shared", "shared@example.com", now + Duration::minutes(20)),
    );
    let session = SessionManager::new(
        &vault,
        &store,
        &NoRefresh,
        dir.path().join("active_switch.json"),
    );

    session
        .switch_to(ProviderKind::Agy, &other, now, SwitchOptions::default())
        .unwrap();

    let upgraded = vault.find(ProviderKind::Agy, &shared).unwrap().unwrap();
    assert!(is_unified_envelope(&upgraded.envelope));
    assert_eq!(refresh_token(&upgraded.envelope), "unified-rt-shared");
    assert!(upgraded.envelope.id_token.is_none());
    assert_eq!(
        upgraded.envelope.expiry,
        Some(now + Duration::minutes(20)),
        "expiry must describe the unified token, not the discarded legacy one"
    );
}

#[test]
fn ide_sync_never_overwrites_a_unified_account_even_when_it_came_from_the_ide() {
    let dir = TempDir::new().unwrap();
    let vault = vault_in(&dir);
    let now = Utc::now();
    let account = id("ide@example.com");
    vault
        .upsert(record(
            &account,
            AccountSource::Ide,
            unified("ide", "ide@example.com", now + Duration::minutes(20)),
        ))
        .unwrap();
    let mut data = vault.load().unwrap();

    let outcome = merge_ide_account(
        &mut data,
        ProviderKind::Agy,
        account.clone(),
        legacy("ide", now + Duration::hours(5)),
        now,
    );

    assert_eq!(outcome, MergeOutcome::PreservedExisting);
    let kept = data.find(ProviderKind::Agy, &account).unwrap();
    assert_eq!(refresh_token(&kept.envelope), "unified-rt-ide");
}

struct UnreachableFetcher;

impl QuotaFetcher for UnreachableFetcher {
    fn fetch_quota(
        &self,
        account_id: &AccountId,
        _now: DateTime<Utc>,
    ) -> impl std::future::Future<Output = Result<QuotaReport, AppError>> + Send {
        std::future::ready(Err(AppError::NotFound(account_id.to_string())))
    }
}

#[tokio::test]
async fn refresh_all_never_activates_a_legacy_account() {
    let dir = TempDir::new().unwrap();
    let vault = Arc::new(vault_in(&dir));
    let now = Utc::now();
    let (good, old) = (id("good@example.com"), id("old@example.com"));
    let good_env = unified("good", "good@example.com", now + Duration::hours(1));
    let old_record = record(
        &old,
        AccountSource::Oauth,
        legacy("old", now + Duration::hours(1)),
    );
    vault
        .upsert(record(&good, AccountSource::Cli, good_env.clone()))
        .unwrap();
    vault.upsert(old_record.clone()).unwrap();
    let store = Arc::new(MemoryStore::with_active(&good, good_env));

    let summary = inspect_inactive_accounts(
        InspectSwapDeps {
            coordinator: Arc::new(InspectSwapCoordinator::new(
                dir.path().join("inspect_swap.json"),
            )),
            vault,
            store: Arc::clone(&store),
            cache: Arc::new(QuotaCache::new(
                dir.path().join("quota_cache.json"),
                StdDuration::from_secs(60),
            )),
            fetcher: &UnreachableFetcher,
            provider: ProviderKind::Agy,
            original_active: good.clone(),
            allow: AllowSwap::Force,
            switch_lock_path: dir.path().join("switch-agy.lock"),
        },
        &[old_record],
    )
    .await
    .unwrap();

    assert_eq!(summary.skipped_unhealthy, vec![old]);
    assert_eq!(store.writes(), Vec::<AccountId>::new());
}

fn cli(dir: &TempDir) -> Command {
    let mut cmd = Command::cargo_bin("tokshift").unwrap();
    cmd.env("TOKSHIFT_VAULT_PATH", dir.path().join("vault.v3.enc"))
        .env("TOKSHIFT_CONFIG_PATH", dir.path().join("config.toml"))
        .env("TOKSHIFT_CACHE_PATH", dir.path().join("quota_cache.json"))
        .env("TOKSHIFT_EVENT_PATH", dir.path().join("active_switch.json"))
        .env("TOKSHIFT_KEY_HEX", TEST_KEY_HEX)
        // A regression must fail on this dead proxy instead of reaching Google.
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env_remove("AGY_CLIENT_ID")
        .env_remove("AGY_CLIENT_SECRET")
        .env_remove("TOKSHIFT_OAUTH_CLIENT_ID")
        .env_remove("TOKSHIFT_OAUTH_CLIENT_SECRET");
    cmd
}

#[test]
fn status_reports_a_legacy_account_as_needing_sign_in() {
    let dir = TempDir::new().unwrap();
    let key: [u8; 32] = hex::decode(TEST_KEY_HEX).unwrap().try_into().unwrap();
    let vault = VaultStore::new(
        dir.path().join("vault.v3.enc"),
        InMemoryKeyProvider::new(MasterKey::from_bytes(key)),
    );
    vault
        .upsert(record(
            &id("old@example.com"),
            AccountSource::Oauth,
            legacy("old", Utc::now() + Duration::hours(1)),
        ))
        .unwrap();

    let output = cli(&dir).args(["status", "--json"]).output().unwrap();

    assert!(output.status.success());
    let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        payload["accounts"][0]["token_health"]["state"], "needs_reauth",
        "{payload}"
    );
}

#[test]
fn adding_an_agy_account_by_token_is_refused_and_points_to_native_sign_in() {
    let dir = TempDir::new().unwrap();

    let output = cli(&dir)
        .args(["add", "--token-stdin"])
        .write_stdin("1//fake-refresh-token")
        .output()
        .unwrap();

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("agy login"), "{stderr}");
    assert!(!stderr.contains("fake-refresh-token"));
    assert!(!dir.path().join("vault.v3.enc").exists());
}
