//! Claude accounts managed by Orca: tokshift selects them in Orca and never copies tokens.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use tokshift::core::{
    AccountId, AccountRecord, AccountSource, AppError, CredentialEnvelope, CredentialStore,
    ProviderKind, SessionManager, SwitchOptions, TokenHealth, VaultStore, classify_account_health,
};
use tokshift::infra::crypto::{InMemoryKeyProvider, MasterKey};
use tokshift::infra::orca::OrcaAccountSelector;
use tokshift::providers::claude::{
    ClaudeCredentialStore, NoopClaudeRefresher, resolve_claude_paths_with_orca,
};
use tokshift::providers::orca_claude::{OrcaClaudeAccounts, OrcaClaudeStore};

struct Orca {
    dir: tempfile::TempDir,
}

impl Orca {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("profiles")).unwrap();
        Self { dir }
    }

    fn pointer(&self) -> PathBuf {
        self.dir.path().join("profiles").join("selected-host")
    }

    fn user_home(&self) -> PathBuf {
        self.dir.path().join("user")
    }

    fn profile(&self, id: &str, runtime: &str, email: &str, expiry: DateTime<Utc>) -> PathBuf {
        let profile = self.dir.path().join("profiles").join(id);
        let home = profile.join("home");
        fs::create_dir_all(&home).unwrap();
        fs::write(
            profile.join("profile.json"),
            json!({ "version": 1, "accountId": id, "runtime": runtime }).to_string(),
        )
        .unwrap();
        sign_in(&home, &home.join(".claude.json"), id, email, expiry);
        home
    }

    fn system_sign_in(&self, email: &str, expiry: DateTime<Utc>) {
        let claude_dir = self.user_home().join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();
        sign_in(
            &claude_dir,
            &self.user_home().join(".claude.json"),
            "system",
            email,
            expiry,
        );
    }

    fn select(&self, home: &Path) {
        fs::write(self.pointer(), home.to_str().unwrap()).unwrap();
    }

    fn accounts(&self) -> OrcaClaudeAccounts {
        OrcaClaudeAccounts::from_pointer(&self.pointer(), Some(self.user_home())).expect("accounts")
    }

    fn vault(&self) -> VaultStore<InMemoryKeyProvider> {
        VaultStore::new(
            self.dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        )
    }
}

fn sign_in(dir: &Path, claude_json: &Path, tag: &str, email: &str, expiry: DateTime<Utc>) {
    let credentials = json!({ "claudeAiOauth": {
        "accessToken": format!("at-{tag}"),
        "refreshToken": format!("rt-{tag}"),
        "expiresAt": expiry.timestamp_millis(),
    }});
    fs::write(dir.join(".credentials.json"), credentials.to_string()).unwrap();
    fs::write(
        claude_json,
        json!({ "oauthAccount": { "emailAddress": email } }).to_string(),
    )
    .unwrap();
}

fn id(email: &str) -> AccountId {
    AccountId::parse(email).unwrap()
}

fn record(email: &str, refresh: &str, expiry: DateTime<Utc>) -> AccountRecord {
    AccountRecord {
        id: id(email),
        provider: ProviderKind::Claude,
        display_name: None,
        source: AccountSource::Cli,
        envelope: CredentialEnvelope {
            access_token: Some(SecretString::from("at-vault")),
            refresh_token: Some(SecretString::from(refresh)),
            id_token: None,
            expiry: Some(expiry),
            extra: serde_json::Map::new(),
        },
        last_updated: Utc::now(),
    }
}

#[derive(Default)]
struct RecordingSelector(Mutex<Vec<String>>);

impl OrcaAccountSelector for RecordingSelector {
    fn select_claude_account(&self, orca_id: &str) -> Result<(), AppError> {
        self.0.lock().unwrap().push(orca_id.to_owned());
        Ok(())
    }
}

#[test]
fn lists_host_accounts_with_the_selected_one_first() {
    let orca = Orca::new();
    let soon = Utc::now() + Duration::hours(1);
    orca.profile("aaa", "host", "a@example.com", soon);
    let selected = orca.profile("bbb", "host", "b@example.com", soon);
    orca.profile("ccc", "wsl", "c@example.com", soon);
    // Same email as a managed profile: the managed one wins, so tokens are never mixed.
    orca.system_sign_in("a@example.com", soon + Duration::hours(9));
    orca.select(&selected);

    let accounts = orca.accounts();
    let found: Vec<_> = accounts
        .signed_in()
        .into_iter()
        .map(|(id, account)| (id.to_string(), account.orca_id.clone()))
        .collect();

    assert_eq!(
        found,
        vec![
            ("b@example.com".to_owned(), "bbb".to_owned()),
            ("a@example.com".to_owned(), "aaa".to_owned()),
        ]
    );
}

#[test]
fn switching_selects_the_account_in_orca_and_leaves_every_token_in_place() {
    let orca = Orca::new();
    let now = Utc::now();
    let first = orca.profile("aaa", "host", "a@example.com", now + Duration::hours(5));
    let second = orca.profile("bbb", "host", "b@example.com", now - Duration::hours(1));
    orca.select(&first);
    let before = [&first, &second].map(|home| fs::read(home.join(".credentials.json")).unwrap());

    let vault = orca.vault();
    vault
        .upsert(record("b@example.com", "rt-bbb", now - Duration::hours(1)))
        .unwrap();
    let accounts = orca.accounts();
    let selector = RecordingSelector::default();
    let store = OrcaClaudeStore::new(&accounts, &selector);
    SessionManager::new(
        &vault,
        &store,
        &NoopClaudeRefresher,
        orca.dir.path().join("active_switch.json"),
    )
    .switch_to(
        ProviderKind::Claude,
        &id("b@example.com"),
        now,
        SwitchOptions::default(),
    )
    .expect("switch");

    assert_eq!(*selector.0.lock().unwrap(), vec!["bbb"]);
    let after = [&first, &second].map(|home| fs::read(home.join(".credentials.json")).unwrap());
    assert_eq!(before, after);
}

#[test]
fn switching_to_an_account_orca_does_not_have_says_how_to_add_it() {
    let orca = Orca::new();
    let later = Utc::now() + Duration::hours(1);
    let home = orca.profile("aaa", "host", "a@example.com", later);
    orca.select(&home);
    let accounts = orca.accounts();
    let selector = RecordingSelector::default();

    let err = OrcaClaudeStore::new(&accounts, &selector)
        .write_active(
            ProviderKind::Claude,
            &id("gone@example.com"),
            &CredentialEnvelope::default(),
        )
        .expect_err("unknown account");

    assert!(err.to_string().contains("orca account add --agent claude"));
    assert_eq!(*selector.0.lock().unwrap(), Vec::<String>::new());
}

#[test]
fn the_selected_profile_wins_over_a_fresher_default_and_an_outdated_environment() {
    let orca = Orca::new();
    let now = Utc::now();
    let previous = orca.profile("aaa", "host", "a@example.com", now + Duration::hours(8));
    let selected = orca.profile("bbb", "host", "b@example.com", now - Duration::hours(8));
    orca.system_sign_in("c@example.com", now + Duration::hours(8));
    orca.select(&selected);

    // Terminals keep the profile they were opened with in CLAUDE_CONFIG_DIR.
    for env in [None, Some(previous.as_os_str())] {
        let resolved =
            resolve_claude_paths_with_orca(env, env, Some(&orca.pointer()), Some(orca.user_home()))
                .unwrap();
        assert_eq!(resolved.creds_path, selected.join(".credentials.json"));
    }

    // A directory the user chose themselves still wins.
    let own = orca.dir.path().join("own");
    let resolved = resolve_claude_paths_with_orca(
        Some(own.as_os_str()),
        None,
        Some(&orca.pointer()),
        Some(orca.user_home()),
    )
    .unwrap();
    assert_eq!(resolved.creds_path, own.join(".credentials.json"));

    // Orca pointing at Claude's own directory means the normal default layout.
    orca.select(&orca.user_home().join(".claude"));
    let resolved =
        resolve_claude_paths_with_orca(None, None, Some(&orca.pointer()), Some(orca.user_home()))
            .unwrap();
    assert_eq!(
        resolved.claude_json_path,
        orca.user_home().join(".claude.json")
    );
}

#[test]
fn claude_started_by_tokshift_uses_the_selected_account() {
    let orca = Orca::new();
    let later = Utc::now() + Duration::hours(1);
    let home = orca.profile("aaa", "host", "a@example.com", later);
    orca.system_sign_in("b@example.com", later);
    let config_dir = || {
        let mut cmd = std::process::Command::new("claude");
        cmd.env("CLAUDE_CONFIG_DIR", "outdated");
        orca.accounts().use_selected_account(&mut cmd);
        cmd.get_envs()
            .find(|(key, _)| *key == "CLAUDE_CONFIG_DIR")
            .and_then(|(_, value)| value.map(PathBuf::from))
    };

    orca.select(&home);
    assert_eq!(config_dir(), Some(home));

    orca.select(&orca.user_home().join(".claude"));
    assert_eq!(config_dir(), None);
}

#[test]
fn the_vault_follows_the_profile_instead_of_an_older_copy() {
    let orca = Orca::new();
    let now = Utc::now();
    let home = orca.profile("aaa", "host", "a@example.com", now + Duration::hours(1));
    orca.select(&home);
    let vault = orca.vault();
    // Looks fresher, but it came from a different sign-in of the same account.
    vault
        .upsert(record(
            "a@example.com",
            "rt-other",
            now + Duration::hours(7),
        ))
        .unwrap();
    let accounts = orca.accounts();
    let selector = RecordingSelector::default();
    let store = OrcaClaudeStore::new(&accounts, &selector);

    SessionManager::new(
        &vault,
        &store,
        &NoopClaudeRefresher,
        orca.dir.path().join("active_switch.json"),
    )
    .switch_to(
        ProviderKind::Claude,
        &id("a@example.com"),
        now,
        SwitchOptions::default(),
    )
    .expect("switch");

    let saved = vault
        .find(ProviderKind::Claude, &id("a@example.com"))
        .unwrap()
        .unwrap();
    assert_eq!(
        saved
            .envelope
            .refresh_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("rt-aaa")
    );
}

#[test]
fn tokshift_never_occupies_the_lock_claude_code_uses_for_its_settings() {
    let orca = Orca::new();
    let home = orca.profile("aaa", "host", "a@example.com", Utc::now());
    let native_lock = home.join(".claude.json.lock");
    // Left behind by tokshift 3.4; Claude Code cannot save its settings while it exists.
    fs::write(&native_lock, "").unwrap();
    let store = ClaudeCredentialStore::for_orca_home(&home);

    let active = store.read_active(ProviderKind::Claude).unwrap().unwrap();
    assert!(!native_lock.exists(), "leftover file must be removed");

    store
        .write_active(ProviderKind::Claude, &id("a@example.com"), &active.envelope)
        .unwrap();
    assert!(!native_lock.exists(), "lock must be released after a write");
}

#[test]
fn writing_waits_for_claude_code_and_keeps_its_lock() {
    let orca = Orca::new();
    let home = orca.profile("aaa", "host", "a@example.com", Utc::now());
    let native_lock = home.join(".claude.json.lock");
    fs::create_dir(&native_lock).unwrap();
    let before = fs::read(home.join(".credentials.json")).unwrap();

    let err = ClaudeCredentialStore::for_orca_home(&home)
        .write_active(
            ProviderKind::Claude,
            &id("a@example.com"),
            &CredentialEnvelope::default(),
        )
        .expect_err("Claude Code holds the lock");

    assert!(matches!(err, AppError::Transient(_)), "{err:?}");
    assert!(native_lock.is_dir());
    assert_eq!(before, fs::read(home.join(".credentials.json")).unwrap());
}

#[test]
fn an_expired_claude_sign_in_asks_to_sign_in_again() {
    let now = Utc::now();
    let mut envelope = record("a@example.com", "rt", now - Duration::hours(1)).envelope;
    let health =
        |env: &CredentialEnvelope| classify_account_health(ProviderKind::Claude, env, now, 0);
    assert_eq!(health(&envelope), TokenHealth::ExpiredRefreshable);

    let ended = (now - Duration::minutes(1)).timestamp_millis();
    envelope
        .extra
        .insert("refreshTokenExpiresAt".to_owned(), json!(ended));
    assert!(health(&envelope).needs_reauth());
}
