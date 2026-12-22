#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use std::path::Path;

use assert_cmd::Command;
use chrono::{Duration as ChronoDuration, Utc};
use predicates::str::{contains, is_empty};
use secrecy::SecretString;
use serde_json::Value;
use tempfile::TempDir;
use tokshift::core::cache::QuotaCache;
use tokshift::core::vault::{AccountRecord, AccountSource, VaultData, VaultStore};
use tokshift::core::{
    AccountId, CredentialEnvelope, ProviderKind, QuotaBucket, QuotaGroup, QuotaReport, QuotaWindow,
};
use tokshift::infra::crypto::{InMemoryKeyProvider, MasterKey};

const TEST_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn cli_cmd(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("tokshift").unwrap();
    cmd.env("TOKSHIFT_VAULT_PATH", dir.join("vault.v3.enc"))
        .env("TOKSHIFT_CONFIG_PATH", dir.join("config.toml"))
        .env("TOKSHIFT_CACHE_PATH", dir.join("quota_cache.json"))
        .env("TOKSHIFT_EVENT_PATH", dir.join("active_switch.json"))
        .env("TOKSHIFT_KEY_HEX", TEST_KEY_HEX);
    cmd
}

fn seed_vault_and_cache(dir: &Path) {
    let key_bytes: [u8; 32] = hex::decode(TEST_KEY_HEX).unwrap().try_into().unwrap();
    let vault = VaultStore::new(
        dir.join("vault.v3.enc"),
        InMemoryKeyProvider::new(MasterKey::from_bytes(key_bytes)),
    );

    let now = Utc::now();
    let alice = AccountId::parse("alice@example.com").unwrap();
    let mut data = VaultData::default();
    data.upsert(AccountRecord {
        id: alice.clone(),
        provider: ProviderKind::Agy,
        display_name: Some("Alice".to_owned()),
        source: AccountSource::Oauth,
        envelope: CredentialEnvelope {
            access_token: Some(SecretString::from(
                "ya29.super-secret-access-token".to_owned(),
            )),
            refresh_token: Some(SecretString::from(
                "1//super-secret-refresh-token".to_owned(),
            )),
            id_token: Some(SecretString::from("eyJ.super-secret-id-token".to_owned())),
            expiry: Some(now + ChronoDuration::hours(1)),
            extra: serde_json::Map::new(),
        },
        last_updated: now,
    });
    vault.save(&data).unwrap();

    let cache = QuotaCache::new(
        dir.join("quota_cache.json"),
        std::time::Duration::from_secs(300),
    );
    cache
        .insert(
            QuotaReport {
                provider: ProviderKind::Agy,
                account_id: alice,
                groups: vec![QuotaGroup {
                    id: "gemini".to_owned(),
                    name: "Gemini Models".to_owned(),
                    description: None,
                    buckets: vec![
                        QuotaBucket::new(
                            "gemini-5h",
                            "Gemini 5h",
                            QuotaWindow::FiveHour,
                            0.62,
                            None,
                            None,
                        ),
                        QuotaBucket::new(
                            "gemini-weekly",
                            "Gemini Weekly",
                            QuotaWindow::Weekly,
                            0.84,
                            None,
                            None,
                        ),
                    ],
                }],
                fetched_at: now,
            },
            now,
        )
        .unwrap();
}

#[test]
fn help_and_version_succeed() {
    let dir = TempDir::new().unwrap();
    cli_cmd(dir.path())
        .arg("--help")
        .assert()
        .success()
        .stdout(contains("switch"))
        .stdout(contains("usage"))
        .stdout(contains("--provider"))
        .stdout(contains("--format"));

    cli_cmd(dir.path())
        .arg("--version")
        .assert()
        .success()
        .stdout(contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn to_zero_and_out_of_range_fail_cleanly_in_text_mode() {
    let dir = TempDir::new().unwrap();
    seed_vault_and_cache(dir.path());

    cli_cmd(dir.path())
        .args(["to", "0"])
        .assert()
        .failure()
        .stdout(is_empty())
        .stderr(contains("no account #0"));

    cli_cmd(dir.path())
        .args(["to", "99"])
        .assert()
        .failure()
        .stdout(is_empty())
        .stderr(contains("no account #99"));
}

#[test]
fn json_error_schema_returned_on_failure() {
    let dir = TempDir::new().unwrap();
    seed_vault_and_cache(dir.path());

    let output = cli_cmd(dir.path())
        .args(["to", "99", "--json"])
        .assert()
        .failure()
        .get_output()
        .clone();

    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["status"], "error");
    assert_eq!(parsed["kind"], "notFound");
    assert!(
        parsed["message"]
            .as_str()
            .unwrap()
            .contains("no account #99")
    );
}

#[test]
fn multi_provider_status_works_and_unsupported_sync_fails_cleanly() {
    let dir = TempDir::new().unwrap();

    let claude_out = cli_cmd(dir.path())
        .args(["--provider", "claude", "status", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let claude_json: Value = serde_json::from_slice(&claude_out.stdout).unwrap();
    assert_eq!(claude_json["status"], "ok");
    assert_eq!(claude_json["provider"], "claude");

    let codex_out = cli_cmd(dir.path())
        .args(["--provider", "codex", "status", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let codex_json: Value = serde_json::from_slice(&codex_out.stdout).unwrap();
    assert_eq!(codex_json["status"], "ok");
    assert_eq!(codex_json["provider"], "codex");

    cli_cmd(dir.path())
        .args(["--provider", "claude", "sync"])
        .assert()
        .failure()
        .stdout(is_empty())
        .stderr(contains("IDE sync is not supported for provider 'claude'"));

    let codex_sync = cli_cmd(dir.path())
        .args(["--provider", "codex", "sync", "--json"])
        .assert()
        .failure()
        .get_output()
        .clone();
    let parsed: Value = serde_json::from_slice(&codex_sync.stdout).unwrap();
    assert_eq!(parsed["status"], "error");
    assert_eq!(parsed["kind"], "unsupported");
}

#[test]
fn numeric_shorthand_rewrites_to_switch() {
    let dir = TempDir::new().unwrap();

    cli_cmd(dir.path())
        .arg("1")
        .assert()
        .failure()
        .stdout(is_empty())
        .stderr(contains("no account #1"));

    cli_cmd(dir.path())
        .args(["0", "--json"])
        .assert()
        .failure()
        .stdout(contains("\"status\": \"error\""))
        .stdout(contains("no account #0"));
}

#[test]
fn status_and_usage_json_contract_has_no_secrets_and_no_static_argon() {
    let dir = TempDir::new().unwrap();
    seed_vault_and_cache(dir.path());

    let status_out = cli_cmd(dir.path())
        .args(["status", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let status_raw = String::from_utf8(status_out.stdout).unwrap();
    assert!(!status_raw.contains("super-secret-access-token"));
    assert!(!status_raw.contains("super-secret-refresh-token"));
    assert!(!status_raw.contains("super-secret-id-token"));
    assert!(!status_raw.contains("argon_weekly"));

    let status_json: Value = serde_json::from_str(&status_raw).unwrap();
    assert_eq!(status_json["status"], "ok");
    assert_eq!(status_json["total"], 1);
    let acc = &status_json["accounts"][0];
    assert_eq!(acc["index"], 1);
    assert_eq!(acc["email"], "alice@example.com");
    assert_eq!(acc["name"], "Alice");
    assert_eq!(acc["source"], "oauth");
    assert_eq!(acc["active"], false);
    assert!(acc["token_health"].is_object());
    assert!(acc["quota"]["groups"].is_array());

    let usage_out = cli_cmd(dir.path())
        .args(["usage", "--all", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let usage_raw = String::from_utf8(usage_out.stdout).unwrap();
    assert!(!usage_raw.contains("super-secret-access-token"));
    assert!(!usage_raw.contains("super-secret-refresh-token"));
    assert!(!usage_raw.contains("super-secret-id-token"));
    assert!(!usage_raw.contains("argon_weekly"));

    let usage_json: Value = serde_json::from_str(&usage_raw).unwrap();
    assert_eq!(usage_json["status"], "ok");
    assert_eq!(usage_json["email"], "alice@example.com");
    assert!(usage_json["groups"].is_array());
    assert!(usage_json["lowest_limit"].is_number());
    assert!(usage_json["weighted_pct"].is_number());
    assert!(usage_json["last_checked"].is_string());
    assert_eq!(usage_json["accounts"][0]["email"], "alice@example.com");
}

#[test]
fn no_color_and_non_tty_suppress_ansi_sequences() {
    let dir = TempDir::new().unwrap();
    seed_vault_and_cache(dir.path());

    let output = cli_cmd(dir.path())
        .env("NO_COLOR", "1")
        .arg("status")
        .assert()
        .success()
        .get_output()
        .clone();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("alice@example.com"));
    assert!(!text.contains("\x1b["));
}

#[test]
fn vault_check_handles_empty_and_populated_vaults() {
    let dir = TempDir::new().unwrap();

    let empty_out = cli_cmd(dir.path())
        .args(["vault", "check", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let empty_json: Value = serde_json::from_slice(&empty_out.stdout).unwrap();
    assert_eq!(empty_json["status"], "ok");
    assert_eq!(empty_json["integrity"], "not_initialized");
    assert_eq!(empty_json["account_count"], 0);

    seed_vault_and_cache(dir.path());

    let ok_out = cli_cmd(dir.path())
        .args(["vault", "check", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["status"], "ok");
    assert_eq!(ok_json["integrity"], "healthy");
    assert_eq!(ok_json["account_count"], 1);
}

#[test]
fn config_show_and_config_path_work_without_vault() {
    let dir = TempDir::new().unwrap();

    let show_out = cli_cmd(dir.path())
        .args(["config", "show", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let show_json: Value = serde_json::from_slice(&show_out.stdout).unwrap();
    assert!(show_json["guard"]["threshold_pct"].is_number());
    assert!(show_json["quota"]["cache_ttl_secs"].is_number());

    let path_out = cli_cmd(dir.path())
        .args(["config", "path", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let path_json: Value = serde_json::from_slice(&path_out.stdout).unwrap();
    assert_eq!(path_json["status"], "ok");
    assert!(
        path_json["vault"]
            .as_str()
            .unwrap()
            .contains("vault.v3.enc")
    );
}

#[test]
fn default_invocation_behaves_per_output_format() {
    let dir = TempDir::new().unwrap();
    seed_vault_and_cache(dir.path());

    cli_cmd(dir.path())
        .assert()
        .success()
        .stdout(contains("alice@example.com"));

    let json_out = cli_cmd(dir.path())
        .arg("--json")
        .assert()
        .success()
        .get_output()
        .clone();
    let parsed: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["status"], "ok");
    assert_eq!(parsed["total"], 1);
}

#[test]
fn codex_add_multiple_api_keys_do_not_overwrite_each_other() {
    let dir = TempDir::new().unwrap();
    let key1 = "sk-codex-first-secret-key-aaa";
    let key2 = "sk-codex-second-secret-key-bbb";

    let out1 = cli_cmd(dir.path())
        .args(["--provider", "codex", "add", "--token", key1, "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let raw1 = String::from_utf8(out1.stdout).unwrap();
    assert!(!raw1.contains(key1));
    let json1: Value = serde_json::from_str(&raw1).unwrap();
    let id1 = json1["email"].as_str().unwrap().to_owned();
    assert!(id1.starts_with("codex-api-"));

    let out2 = cli_cmd(dir.path())
        .args(["--provider", "codex", "add", "--token", key2, "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let raw2 = String::from_utf8(out2.stdout).unwrap();
    assert!(!raw2.contains(key2));
    let json2: Value = serde_json::from_str(&raw2).unwrap();
    let id2 = json2["email"].as_str().unwrap().to_owned();
    assert_ne!(id1, id2);

    let status_out = cli_cmd(dir.path())
        .args(["--provider", "codex", "status", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["total"], 2);
}

#[test]
fn codex_add_without_token_imports_active_session_from_codex_home() {
    let dir = TempDir::new().unwrap();
    let codex_home = dir.path().join("codex-home");
    std::fs::create_dir_all(&codex_home).unwrap();
    std::fs::write(
        codex_home.join("auth.json"),
        serde_json::json!({ "OPENAI_API_KEY": "sk-codex-imported-secret-999" }).to_string(),
    )
    .unwrap();

    let out = cli_cmd(dir.path())
        .env("CODEX_HOME", &codex_home)
        .args(["--provider", "codex", "add", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let raw = String::from_utf8(out.stdout).unwrap();
    assert!(!raw.contains("sk-codex-imported-secret-999"));
    let parsed: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed["status"], "ok");
    assert_eq!(parsed["source"], "cli");
    assert!(parsed["email"].as_str().unwrap().starts_with("codex-api-"));
}

#[test]
fn next_short_circuits_cleanly_for_single_account_vault() {
    let dir = TempDir::new().unwrap();
    seed_vault_and_cache(dir.path());

    let out = cli_cmd(dir.path())
        .args(["next", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["status"], "ok");
    assert_eq!(parsed["email"], "alice@example.com");
    assert_eq!(parsed["unchanged"], true);
}

#[test]
fn switch_accepts_source_flag_and_rejects_invalid_source() {
    let dir = TempDir::new().unwrap();
    seed_vault_and_cache(dir.path());

    // Valid `--source ide` is parsed cleanly by clap (reaches account lookup).
    cli_cmd(dir.path())
        .args(["switch", "99", "--source", "ide"])
        .assert()
        .failure()
        .stderr(contains("no account #99"));

    // Invalid `--source` value is rejected by clap.
    cli_cmd(dir.path())
        .args(["switch", "1", "--source", "invalid"])
        .assert()
        .failure()
        .stderr(contains("invalid value 'invalid'"));
}

#[test]
fn add_token_stdin_succeeds_without_warning_and_token_argv_warns() {
    let dir = TempDir::new().unwrap();
    let stdin_secret = "sk-codex-stdin-secret-value-111";
    let argv_secret = "sk-codex-argv-secret-value-222";

    let stdin_out = cli_cmd(dir.path())
        .args(["--provider", "codex", "add", "--token-stdin", "--json"])
        .write_stdin(format!("{stdin_secret}\n"))
        .assert()
        .success()
        .get_output()
        .clone();
    let stdin_stdout = String::from_utf8(stdin_out.stdout).unwrap();
    let stdin_stderr = String::from_utf8(stdin_out.stderr).unwrap();
    assert!(!stdin_stdout.contains(stdin_secret));
    assert!(!stdin_stderr.contains("prefer --token-stdin"));

    let argv_out = cli_cmd(dir.path())
        .args([
            "--provider",
            "codex",
            "add",
            "--token",
            argv_secret,
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .clone();
    let argv_stdout = String::from_utf8(argv_out.stdout).unwrap();
    let argv_stderr = String::from_utf8(argv_out.stderr).unwrap();
    assert!(!argv_stdout.contains(argv_secret));
    assert!(argv_stderr.contains("prefer --token-stdin"));

    // --token and --token-stdin must conflict.
    cli_cmd(dir.path())
        .args([
            "--provider",
            "codex",
            "add",
            "--token",
            argv_secret,
            "--token-stdin",
        ])
        .assert()
        .failure()
        .stderr(contains("cannot be used with"));
}

#[test]
fn legacy_v1_migration_does_not_create_temp_plaintext_files() {
    let dir = TempDir::new().unwrap();
    let legacy_dir = dir.path().join("legacy");
    std::fs::create_dir_all(&legacy_dir).unwrap();
    let legacy_path = legacy_dir.join("accounts.json");
    std::fs::write(
        &legacy_path,
        br#"{"accounts":[{"email":"mig@example.com","refresh_token":"rt-mig","source":"cli"}]}"#,
    )
    .unwrap();

    let resolved = tokshift::cli::RuntimePaths::resolve_from(
        dir.path(),
        dir.path(),
        dir.path(),
        tokshift::cli::PathOverrides {
            vault: Some(dir.path().join("vault.v3.enc")),
            ..tokshift::cli::PathOverrides::default()
        },
    );
    let mut paths = resolved;
    paths.legacy_vault = Some(legacy_path);
    let kp = InMemoryKeyProvider::new(MasterKey::generate());
    assert!(paths.migrate_legacy_vault_if_needed(&kp).unwrap());

    let entries: Vec<_> = std::fs::read_dir(&legacy_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !entries.iter().any(|name| name.starts_with(".agy-migrate-")),
        "unexpected temp migration file in {entries:?}"
    );
}

#[test]
fn update_check_rejects_invalid_npm_url_override() {
    let dir = TempDir::new().unwrap();

    cli_cmd(dir.path())
        .env_remove("TOKSHIFT_UPDATE_NPM_URL")
        .env_remove("TOKSHIFT_UPDATE_GITHUB_URL")
        .env(
            "TOKSHIFT_UPDATE_NPM_URL",
            "http://registry.example.com/tokshift/latest",
        )
        .args(["update", "--check"])
        .assert()
        .failure()
        .stdout(is_empty())
        .stderr(contains(
            "insecure http:// URL rejected for non-loopback host",
        ));

    let json_out = cli_cmd(dir.path())
        .env_remove("TOKSHIFT_UPDATE_NPM_URL")
        .env_remove("TOKSHIFT_UPDATE_GITHUB_URL")
        .env(
            "TOKSHIFT_UPDATE_NPM_URL",
            "http://registry.example.com/tokshift/latest",
        )
        .args(["update", "--check", "--json"])
        .assert()
        .failure()
        .get_output()
        .clone();
    let parsed: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["status"], "error");
    assert_eq!(parsed["kind"], "invalidInput");
    assert!(
        parsed["message"]
            .as_str()
            .unwrap()
            .contains("insecure http:// URL rejected for non-loopback host")
    );
}

#[test]
fn update_check_rejects_invalid_github_url_override() {
    let dir = TempDir::new().unwrap();

    cli_cmd(dir.path())
        .env_remove("TOKSHIFT_UPDATE_NPM_URL")
        .env_remove("TOKSHIFT_UPDATE_GITHUB_URL")
        .env(
            "TOKSHIFT_UPDATE_GITHUB_URL",
            "http://api.example.com/repos/latest",
        )
        .args(["update", "--check"])
        .assert()
        .failure()
        .stdout(is_empty())
        .stderr(contains(
            "insecure http:// URL rejected for non-loopback host",
        ));

    let json_out = cli_cmd(dir.path())
        .env_remove("TOKSHIFT_UPDATE_NPM_URL")
        .env_remove("TOKSHIFT_UPDATE_GITHUB_URL")
        .env(
            "TOKSHIFT_UPDATE_GITHUB_URL",
            "http://api.example.com/repos/latest",
        )
        .args(["update", "--check", "--json"])
        .assert()
        .failure()
        .get_output()
        .clone();
    let parsed: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["status"], "error");
    assert_eq!(parsed["kind"], "invalidInput");
    assert!(
        parsed["message"]
            .as_str()
            .unwrap()
            .contains("insecure http:// URL rejected for non-loopback host")
    );

    let scheme_out = cli_cmd(dir.path())
        .env_remove("TOKSHIFT_UPDATE_NPM_URL")
        .env_remove("TOKSHIFT_UPDATE_GITHUB_URL")
        .env(
            "TOKSHIFT_UPDATE_GITHUB_URL",
            "ftp://api.example.com/repos/latest",
        )
        .args(["update", "--check", "--json"])
        .assert()
        .failure()
        .get_output()
        .clone();
    let scheme_parsed: Value = serde_json::from_slice(&scheme_out.stdout).unwrap();
    assert_eq!(scheme_parsed["status"], "error");
    assert_eq!(scheme_parsed["kind"], "invalidInput");
    assert!(
        scheme_parsed["message"]
            .as_str()
            .unwrap()
            .contains("unsupported URL scheme")
    );
}
