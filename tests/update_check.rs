#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use assert_cmd::Command;
use chrono::{Duration as ChronoDuration, Utc};
use predicates::str::contains;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokshift::core::update::{
    DEFAULT_GITHUB_RELEASES_PAGE, InstallMethod, NPM_UPGRADE_COMMAND, SemVer,
    UPDATE_CACHE_TTL_SECS, UpdateCache, UpdateCheckResult, UpdateEndpoints, UpdateSource,
    check_for_update, detect_install_method, is_update_check_disabled, upgrade_hint,
};
use tokshift::infra::http::HttpClient;

const TEST_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

async fn spawn_mock_http(status_line: &'static str, body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0_u8; 2048];
            let _ = socket.read(&mut buf).await;
            let response = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.flush().await;
        }
    });

    format!("http://{addr}/latest")
}

fn fast_http_client() -> HttpClient {
    HttpClient::new()
        .unwrap()
        .with_max_retries(0)
        .with_retry_base_delay(Duration::from_millis(1))
}

fn cli_cmd(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("tokshift").unwrap();
    cmd.env("TOKSHIFT_VAULT_PATH", dir.join("vault.v3.enc"))
        .env("TOKSHIFT_CONFIG_PATH", dir.join("config.toml"))
        .env("TOKSHIFT_CACHE_PATH", dir.join("quota_cache.json"))
        .env("TOKSHIFT_EVENT_PATH", dir.join("active_switch.json"))
        .env("TOKSHIFT_UPDATE_CACHE_PATH", dir.join("update_check.json"))
        .env("TOKSHIFT_KEY_HEX", TEST_KEY_HEX);
    cmd
}

#[test]
fn semver_parsing_and_numeric_ordering() {
    let minor_two = SemVer::from_str("3.2.0").unwrap();
    let minor_ten = SemVer::from_str("3.10.0").unwrap();
    let patch_one = SemVer::from_str("v3.0.1").unwrap();
    let patch_one_build = SemVer::from_str("3.0.1+build.42").unwrap();
    let base = SemVer::from_str("3.0.0").unwrap();

    assert!(minor_ten > minor_two);
    assert!(patch_one > base);
    assert_eq!(patch_one, patch_one_build);
    assert_eq!(patch_one.to_string(), "3.0.1");

    for invalid in [
        "",
        "abc",
        "3.0",
        "3.0.0.1",
        "3.0.0-alpha.1",
        "v3.a.0",
        "3..0",
        "vv3.0.0",
    ] {
        assert!(
            SemVer::from_str(invalid).is_err(),
            "expected error for {invalid:?}"
        );
    }
}

#[test]
fn install_method_detection_and_hints() {
    assert_eq!(detect_install_method(None, Some("npm")), InstallMethod::Npm);
    assert_eq!(
        detect_install_method(
            Some(Path::new(
                "/usr/local/lib/node_modules/tokshift/bin/tokshift"
            )),
            None
        ),
        InstallMethod::Npm
    );
    assert_eq!(
        detect_install_method(
            Some(Path::new(
                "/usr/local/lib/node_modules/tokshift/bin/tokshift"
            )),
            Some("standalone")
        ),
        InstallMethod::Standalone
    );
    assert_eq!(
        detect_install_method(Some(Path::new("/usr/local/bin/tokshift")), None),
        InstallMethod::Standalone
    );

    assert_eq!(upgrade_hint(InstallMethod::Npm, None), NPM_UPGRADE_COMMAND);
    let url = "https://github.com/ifnuu01/tokshift/releases/tag/v3.2.0";
    assert!(upgrade_hint(InstallMethod::Standalone, Some(url)).contains(url));

    assert!(is_update_check_disabled(Some("1")));
    assert!(is_update_check_disabled(Some("true")));
    assert!(is_update_check_disabled(Some(" TRUE ")));
    assert!(!is_update_check_disabled(Some("0")));
    assert!(!is_update_check_disabled(None));
}

#[test]
fn update_cache_respects_24h_ttl_and_recovers_from_corruption() {
    let dir = TempDir::new().unwrap();
    let cache_path = dir.path().join("update_check.json");
    let cache = UpdateCache::with_default_ttl(cache_path.clone());
    assert_eq!(cache.ttl(), Duration::from_secs(UPDATE_CACHE_TTL_SECS));

    // Missing file returns None.
    let now = Utc::now();
    assert!(cache.read_fresh(now).is_none());

    // Corrupt file recovers gracefully with None.
    std::fs::write(&cache_path, b"{not-valid-json").unwrap();
    assert!(cache.read().is_none());
    assert!(cache.read_fresh(now).is_none());

    // Valid write is fresh within 24h and stale after 24h.
    let result = UpdateCheckResult {
        current_version: "3.0.0".to_owned(),
        latest_version: "3.1.0".to_owned(),
        update_available: true,
        source: UpdateSource::Npm,
        release_url: None,
        install_method: InstallMethod::Npm,
        upgrade_hint: NPM_UPGRADE_COMMAND.to_owned(),
        checked_at: now,
    };
    cache.write(&result).unwrap();

    assert_eq!(
        cache.read_fresh(now + ChronoDuration::hours(23)),
        Some(result.clone())
    );
    assert!(cache.read_fresh(now + ChronoDuration::hours(25)).is_none());
    // Future clock skew is treated as stale.
    assert!(cache.read_fresh(now - ChronoDuration::minutes(5)).is_none());
}

#[tokio::test]
async fn check_for_update_prefers_npm_when_available() {
    let npm_url = spawn_mock_http("200 OK", r#"{"version":"3.10.0"}"#).await;
    let github_url = spawn_mock_http("500 Internal Server Error", "{}").await;

    let endpoints = UpdateEndpoints {
        npm_latest_url: npm_url,
        github_latest_url: github_url,
    };
    let now = Utc::now();
    let res = check_for_update(
        &fast_http_client(),
        &endpoints,
        "3.2.0",
        InstallMethod::Npm,
        now,
    )
    .await
    .unwrap();

    assert_eq!(res.current_version, "3.2.0");
    assert_eq!(res.latest_version, "3.10.0");
    assert!(res.update_available);
    assert_eq!(res.source, UpdateSource::Npm);
    assert_eq!(res.release_url, None);
    assert_eq!(res.install_method, InstallMethod::Npm);
    assert_eq!(res.upgrade_hint, NPM_UPGRADE_COMMAND);
    assert_eq!(res.checked_at, now);
}

#[tokio::test]
async fn check_for_update_falls_back_to_github_on_npm_404_and_503() {
    for status in ["404 Not Found", "503 Service Unavailable"] {
        let npm_url = spawn_mock_http(status, r#"{"error":"unavailable"}"#).await;
        let github_url = spawn_mock_http(
            "200 OK",
            r#"{"tag_name":"v3.4.0","html_url":"https://github.com/ifnuu01/tokshift/releases/tag/v3.4.0"}"#,
        )
        .await;

        let endpoints = UpdateEndpoints {
            npm_latest_url: npm_url,
            github_latest_url: github_url,
        };
        let res = check_for_update(
            &fast_http_client(),
            &endpoints,
            "3.0.0",
            InstallMethod::Standalone,
            Utc::now(),
        )
        .await
        .unwrap();

        assert_eq!(res.source, UpdateSource::Github);
        assert_eq!(res.latest_version, "3.4.0");
        assert!(res.update_available);
        assert_eq!(
            res.release_url.as_deref(),
            Some("https://github.com/ifnuu01/tokshift/releases/tag/v3.4.0")
        );
        assert!(
            res.upgrade_hint
                .contains("https://github.com/ifnuu01/tokshift/releases/tag/v3.4.0")
        );
    }
}

#[tokio::test]
async fn check_for_update_returns_error_when_both_endpoints_fail() {
    let npm_url = spawn_mock_http("503 Service Unavailable", "{}").await;
    let github_url = spawn_mock_http("404 Not Found", "{}").await;

    let endpoints = UpdateEndpoints {
        npm_latest_url: npm_url,
        github_latest_url: github_url,
    };
    let err = check_for_update(
        &fast_http_client(),
        &endpoints,
        "3.0.0",
        InstallMethod::Standalone,
        Utc::now(),
    )
    .await
    .unwrap_err();

    let msg = err.to_string();
    assert!(msg.contains("npm"));
    assert!(msg.contains("github"));
}

#[tokio::test]
async fn cli_update_check_json_writes_cache_and_matches_contract() {
    let dir = TempDir::new().unwrap();
    let npm_url = spawn_mock_http("200 OK", r#"{"version":"9.9.9"}"#).await;
    let github_url = spawn_mock_http("500 Internal Server Error", "{}").await;

    let dir_path = dir.path().to_path_buf();
    let output = tokio::task::spawn_blocking(move || {
        cli_cmd(&dir_path)
            .env("TOKSHIFT_UPDATE_NPM_URL", npm_url)
            .env("TOKSHIFT_UPDATE_GITHUB_URL", github_url)
            .env("TOKSHIFT_INSTALL_METHOD", "npm")
            .args(["update", "--check", "--json"])
            .assert()
            .success()
            .get_output()
            .clone()
    })
    .await
    .unwrap();

    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["status"], "ok");
    assert_eq!(parsed["current_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(parsed["latest_version"], "9.9.9");
    assert_eq!(parsed["update_available"], true);
    assert_eq!(parsed["source"], "npm");
    assert_eq!(parsed["install_method"], "npm");
    assert_eq!(parsed["upgrade_hint"], NPM_UPGRADE_COMMAND);

    assert!(dir.path().join("update_check.json").exists());
}

#[test]
fn passive_hint_respects_silent_json_and_env_disable() {
    let dir = TempDir::new().unwrap();
    let cache = UpdateCache::with_default_ttl(dir.path().join("update_check.json"));
    cache
        .write(&UpdateCheckResult {
            current_version: "3.0.0".to_owned(),
            latest_version: "3.9.0".to_owned(),
            update_available: true,
            source: UpdateSource::Npm,
            release_url: None,
            install_method: InstallMethod::Npm,
            upgrade_hint: NPM_UPGRADE_COMMAND.to_owned(),
            checked_at: Utc::now(),
        })
        .unwrap();

    // Non-silent text mode emits subtle hint on stderr while keeping stdout clean.
    let text_out = cli_cmd(dir.path())
        .args(["config", "path"])
        .assert()
        .success()
        .stderr(contains("hint: update available"))
        .get_output()
        .clone();
    assert!(
        !String::from_utf8(text_out.stdout)
            .unwrap()
            .contains("hint:")
    );

    // --silent suppresses hint completely.
    let silent_out = cli_cmd(dir.path())
        .args(["--silent", "config", "path"])
        .assert()
        .success()
        .get_output()
        .clone();
    assert!(
        !String::from_utf8(silent_out.stdout)
            .unwrap()
            .contains("hint:")
    );
    assert!(
        !String::from_utf8(silent_out.stderr)
            .unwrap()
            .contains("hint:")
    );

    // --json suppresses hint completely.
    let json_out = cli_cmd(dir.path())
        .args(["config", "path", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    assert!(
        !String::from_utf8(json_out.stdout)
            .unwrap()
            .contains("hint:")
    );
    assert!(
        !String::from_utf8(json_out.stderr)
            .unwrap()
            .contains("hint:")
    );

    // TOKSHIFT_NO_UPDATE_CHECK=1 suppresses hint completely.
    let env_out = cli_cmd(dir.path())
        .env("TOKSHIFT_NO_UPDATE_CHECK", "1")
        .args(["config", "path"])
        .assert()
        .success()
        .get_output()
        .clone();
    assert!(!String::from_utf8(env_out.stdout).unwrap().contains("hint:"));
    assert!(!String::from_utf8(env_out.stderr).unwrap().contains("hint:"));
}

#[tokio::test]
async fn github_release_url_validation_rejects_non_https_and_control_chars() {
    let invalid_bodies = [
        r#"{"tag_name":"v3.4.0","html_url":"http://github.com/ifnuu01/tokshift/releases/tag/v3.4.0"}"#,
        r#"{"tag_name":"v3.4.0","html_url":"javascript:alert(1)"}"#,
        "{\"tag_name\":\"v3.4.0\",\"html_url\":\"https://github.com/ok\\u001b[31m\"}",
        "{\"tag_name\":\"v3.4.0\",\"html_url\":\"https://github.com/ok\\r\\ninjected\"}",
    ];

    for body in invalid_bodies {
        let npm_url = spawn_mock_http("503 Service Unavailable", "{}").await;
        let github_url = spawn_mock_http("200 OK", body).await;

        let endpoints = UpdateEndpoints {
            npm_latest_url: npm_url,
            github_latest_url: github_url,
        };
        let res = check_for_update(
            &fast_http_client(),
            &endpoints,
            "3.0.0",
            InstallMethod::Standalone,
            Utc::now(),
        )
        .await
        .unwrap();

        assert_eq!(res.release_url, None, "expected None for {body}");
        assert!(
            res.upgrade_hint.contains(DEFAULT_GITHUB_RELEASES_PAGE),
            "expected fallback releases page for {body}, got {}",
            res.upgrade_hint
        );
    }
}

#[test]
fn is_update_available_for_compares_against_running_version() {
    let cached = UpdateCheckResult {
        current_version: "3.0.0".to_owned(),
        latest_version: "3.4.0".to_owned(),
        update_available: true,
        source: UpdateSource::Npm,
        release_url: None,
        install_method: InstallMethod::Npm,
        upgrade_hint: NPM_UPGRADE_COMMAND.to_owned(),
        checked_at: Utc::now(),
    };

    assert!(cached.is_update_available_for("3.0.0"));
    assert!(cached.is_update_available_for("3.3.9"));
    assert!(!cached.is_update_available_for("3.4.0"));
    assert!(!cached.is_update_available_for("3.5.0"));
    assert!(!cached.is_update_available_for("not-a-semver"));
}

#[test]
fn passive_hint_suppressed_when_cached_latest_matches_running_version() {
    let dir = TempDir::new().unwrap();
    let cache = UpdateCache::with_default_ttl(dir.path().join("update_check.json"));
    cache
        .write(&UpdateCheckResult {
            current_version: "2.0.0".to_owned(),
            latest_version: env!("CARGO_PKG_VERSION").to_owned(),
            update_available: true,
            source: UpdateSource::Npm,
            release_url: None,
            install_method: InstallMethod::Npm,
            upgrade_hint: NPM_UPGRADE_COMMAND.to_owned(),
            checked_at: Utc::now(),
        })
        .unwrap();

    let out = cli_cmd(dir.path())
        .args(["config", "path"])
        .assert()
        .success()
        .get_output()
        .clone();
    assert!(!String::from_utf8(out.stdout).unwrap().contains("hint:"));
    assert!(!String::from_utf8(out.stderr).unwrap().contains("hint:"));
}

#[tokio::test]
async fn github_release_url_validation_rejects_userinfo_spaces_and_empty_host() {
    let invalid_bodies = [
        r#"{"tag_name":"v3.4.0","html_url":"https://user:pass@github.com/ifnuu01/tokshift/releases/tag/v3.4.0"}"#,
        r#"{"tag_name":"v3.4.0","html_url":"https://github.com/ifnuu01/bad path"}"#,
        r#"{"tag_name":"v3.4.0","html_url":"https://"}"#,
    ];

    for body in invalid_bodies {
        let npm_url = spawn_mock_http("503 Service Unavailable", "{}").await;
        let github_url = spawn_mock_http("200 OK", body).await;

        let endpoints = UpdateEndpoints {
            npm_latest_url: npm_url,
            github_latest_url: github_url,
        };
        let res = check_for_update(
            &fast_http_client(),
            &endpoints,
            "3.0.0",
            InstallMethod::Standalone,
            Utc::now(),
        )
        .await
        .unwrap();

        assert_eq!(res.release_url, None, "expected None for {body}");
        assert!(
            res.upgrade_hint.contains(DEFAULT_GITHUB_RELEASES_PAGE),
            "expected fallback releases page for {body}, got {}",
            res.upgrade_hint
        );
    }
}

#[tokio::test]
async fn check_for_update_rejects_non_loopback_http_endpoints() {
    let endpoints = UpdateEndpoints {
        npm_latest_url: "http://evil.example.com/latest".to_owned(),
        github_latest_url: "http://evil.example.com/releases/latest".to_owned(),
    };
    let err = check_for_update(
        &fast_http_client(),
        &endpoints,
        "3.0.0",
        InstallMethod::Standalone,
        Utc::now(),
    )
    .await
    .expect_err("non-loopback http endpoints must be rejected");
    let msg = err.to_string();
    assert!(msg.contains("insecure http://"));
}

#[test]
fn detect_install_method_matches_exact_component_and_follows_symlink() {
    // Substring match like `my_node_modules_backup` must stay Standalone.
    assert_eq!(
        detect_install_method(
            Some(Path::new("/opt/my_node_modules_backup/tokshift")),
            None
        ),
        InstallMethod::Standalone
    );

    let dir = TempDir::new().unwrap();
    let real_bin = dir
        .path()
        .join("node_modules")
        .join("tokshift")
        .join("bin")
        .join("tokshift");
    std::fs::create_dir_all(real_bin.parent().unwrap()).unwrap();
    std::fs::write(&real_bin, b"binary").unwrap();

    let link_path = dir.path().join("bin-tokshift");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real_bin, &link_path).unwrap();
    #[cfg(windows)]
    if let Err(err) = std::os::windows::fs::symlink_file(&real_bin, &link_path) {
        // ERROR_PRIVILEGE_NOT_HELD (1314) when Developer Mode / admin is absent.
        if err.raw_os_error() == Some(1314) {
            return;
        }
        panic!("unexpected symlink error: {err}");
    }

    assert_eq!(
        detect_install_method(Some(&link_path), None),
        InstallMethod::Npm
    );
}
