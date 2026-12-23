#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test code"
)]

use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use secrecy::{ExposeSecret, SecretString};

use tokshift::core::cache::{QuotaCache, cache_key};
use tokshift::core::guard::{
    AllowSwap, GuardContext, GuardDecision, GuardMode, InspectSwapCoordinator, InspectSwapDeps,
    InspectSwapMarker, SwapAcquireOutcome, SwapReleaseOutcome, WatchConfig, evaluate_guard,
    inspect_inactive_accounts,
};
use tokshift::core::model::{
    AccountId, CredentialEnvelope, ProviderKind, QuotaBucket, QuotaGroup, QuotaReport, QuotaWindow,
    TokenHealth, clamp_fraction, fraction_to_pct,
};
use tokshift::core::quota::{QuotaFetcher, format_countdown, parse_agy_quota_json};
use tokshift::core::scoring::{
    AccountCandidate, find_best_account, normalized_bucket_weights, score_report,
};
use tokshift::core::session::{ActiveCredential, CredentialStore};
use tokshift::core::vault::{AccountRecord, AccountSource, VaultStore};
use tokshift::core::{AppError, GuardConfig, ScoringConfig};
use tokshift::infra::crypto::{InMemoryKeyProvider, MasterKey};

fn fixed_now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap()
}

fn account(raw: &str) -> AccountId {
    AccountId::parse(raw).expect("valid account id")
}

fn healthy() -> TokenHealth {
    TokenHealth::Healthy {
        remaining_secs: 3_600,
    }
}

fn make_report(id: &AccountId, groups: Vec<QuotaGroup>, now: DateTime<Utc>) -> QuotaReport {
    QuotaReport {
        provider: ProviderKind::Agy,
        account_id: id.clone(),
        groups,
        fetched_at: now,
    }
}

/// Real live 2-group `agy -p "/quota" --output-format json` shape (2026-12-20, NO Argon).
const LIVE_TWO_GROUP_FIXTURE: &[u8] = br#"{
  "command": {
    "data": {
      "groups": [
        {
          "id": "gemini",
          "name": "Gemini Models",
          "description": "Gemini Neon, Carbon, Helium, Hydrogen, Orchestrator",
          "buckets": [
            {
              "id": "gemini-weekly",
              "name": "Weekly",
              "window": "weekly",
              "remaining_fraction": 0.80,
              "reset_at": "2026-12-25T12:00:00Z"
            },
            {
              "id": "gemini-5h",
              "name": "5-Hour",
              "window": "5h",
              "remaining_fraction": 0.60,
              "reset_at": "2026-12-20T16:59:00Z"
            }
          ]
        },
        {
          "id": "3p",
          "name": "Claude and GPT models",
          "description": "Claude Opus 5.5, Claude Sonnet 5.5",
          "buckets": [
            {
              "id": "3p-weekly",
              "name": "Weekly",
              "window": "weekly",
              "remaining_fraction": 0.90,
              "reset_at": "2026-12-27T00:00:00Z"
            },
            {
              "id": "3p-5h",
              "name": "5-Hour",
              "window": "5h",
              "remaining_fraction": 0.50,
              "reset_at": "2026-12-20T15:30:00Z"
            }
          ]
        }
      ]
    }
  }
}"#;

#[test]
fn parses_live_two_group_fixture_with_no_ghost_argon_and_normalized_weights() {
    let now = fixed_now();
    let acc = account("dev@example.com");

    let report = parse_agy_quota_json(LIVE_TWO_GROUP_FIXTURE, &acc, now).expect("valid fixture");

    assert_eq!(report.provider, ProviderKind::Agy);
    assert_eq!(report.groups.len(), 2);
    assert!(
        report
            .groups
            .iter()
            .all(|g| !g.name.to_ascii_lowercase().contains("argon")
                && !g.id.to_ascii_lowercase().contains("argon"))
    );

    let weights = normalized_bucket_weights(&report, &ScoringConfig::default());
    assert_eq!(weights.len(), 4);
    let weight_sum: f64 = weights.iter().sum();
    assert!((weight_sum - 100.0).abs() < 1e-9);

    let summary = score_report(&report, &ScoringConfig::default());
    // Default weights: weekly=1.5, 5h=3.0 -> total 9.0
    // (80*1.5 + 60*3.0 + 90*1.5 + 50*3.0) / 9.0 = 585.0 / 9.0 = 65.0
    assert!((summary.composite_pct - 65.0).abs() < 1e-9);
    assert!((summary.lowest_pct - 50.0).abs() < 1e-9);
    assert_eq!(summary.primary_5h_pct, Some(50.0));
}

#[test]
fn parses_and_scores_synthetic_three_group_future_model_fixture() {
    let now = fixed_now();
    let acc = account("future@example.com");
    let fixture = br#"{
      "command": {
        "data": {
          "groups": [
            {
              "id": "gemini",
              "name": "Gemini Models",
              "buckets": [
                { "id": "g-5h", "name": "Five Hour", "window": "five hour", "remaining_fraction": 0.70, "reset_at": "2026-12-20T14:00:00Z" }
              ]
            },
            {
              "id": "3p",
              "name": "Claude and GPT models",
              "buckets": [
                { "id": "c-weekly", "name": "Weekly", "window": "weekly", "remaining_fraction": 0.50, "reset_at": "2026-12-26T00:00:00Z" }
              ]
            },
            {
              "id": "quantum",
              "name": "Quantum Models",
              "buckets": [
                { "id": "q-daily", "name": "Daily", "window": "daily", "remaining_fraction": 0.40, "reset_at": "2026-12-21T00:00:00Z" },
                { "id": "q-monthly", "name": "Monthly", "window": "monthly", "remaining_fraction": 0.90, "reset_at": "" }
              ]
            }
          ]
        }
      }
    }"#;

    let report = parse_agy_quota_json(fixture, &acc, now).expect("valid future fixture");
    assert_eq!(report.groups.len(), 3);
    assert_eq!(report.groups[2].name, "Quantum Models");
    assert_eq!(report.groups[2].buckets[0].window, QuotaWindow::Daily);
    assert_eq!(
        report.groups[2].buckets[1].window,
        QuotaWindow::Custom("monthly".to_owned())
    );
    assert_eq!(report.groups[2].buckets[1].reset_at, None);

    let weights = normalized_bucket_weights(&report, &ScoringConfig::default());
    let total_weight: f64 = weights.iter().sum();
    assert!((total_weight - 100.0).abs() < 1e-9);

    let summary = score_report(&report, &ScoringConfig::default());
    assert!((summary.lowest_pct - 40.0).abs() < 1e-9);
    assert_eq!(summary.primary_5h_pct, Some(70.0));
}

#[test]
fn guard_switches_when_target_group_is_exact_zero_percent() {
    let now = fixed_now();
    let active_id = account("active@example.com");
    let backup_id = account("backup@example.com");

    // Target group "gemini" is EXACTLY 0.0%, while other group "3p" is 100.0%.
    let active_report = make_report(
        &active_id,
        vec![
            QuotaGroup {
                id: "gemini".to_owned(),
                name: "Gemini Models".to_owned(),
                description: None,
                buckets: vec![QuotaBucket::new(
                    "g-5h",
                    "5h",
                    QuotaWindow::FiveHour,
                    0.0,
                    Some(now + chrono::Duration::hours(2)),
                    None,
                )],
            },
            QuotaGroup {
                id: "3p".to_owned(),
                name: "Claude and GPT models".to_owned(),
                description: None,
                buckets: vec![QuotaBucket::new(
                    "c-5h",
                    "5h",
                    QuotaWindow::FiveHour,
                    1.0,
                    None,
                    None,
                )],
            },
        ],
        now,
    );

    let backup_report = make_report(
        &backup_id,
        vec![QuotaGroup {
            id: "gemini".to_owned(),
            name: "Gemini Models".to_owned(),
            description: None,
            buckets: vec![QuotaBucket::new(
                "g-5h",
                "5h",
                QuotaWindow::FiveHour,
                0.85,
                None,
                None,
            )],
        }],
        now,
    );

    let h = healthy();
    let candidates = [AccountCandidate {
        account_id: &backup_id,
        health: &h,
        report: &backup_report,
        excluded: false,
    }];
    let guard = GuardConfig {
        threshold_pct: 15.0,
        target_group: Some("gemini".to_owned()),
    };
    let scoring = ScoringConfig::default();

    let decision = evaluate_guard(&GuardContext {
        active_id: &active_id,
        active_report: &active_report,
        candidates: &candidates,
        guard: &guard,
        scoring: &scoring,
        mode: GuardMode::Apply,
        now,
    });

    match decision {
        GuardDecision::Switch { target, reason, .. } => {
            assert_eq!(target, backup_id);
            assert!(reason.contains("0.0%"));
        }
        other => panic!("expected Switch decision for 0.0% target group, got {other:?}"),
    }
}

#[test]
fn guard_falls_back_gracefully_when_configured_target_group_was_removed() {
    let now = fixed_now();
    let active_id = account("active@example.com");
    let backup_id = account("backup@example.com");

    let active_report = make_report(
        &active_id,
        vec![QuotaGroup {
            id: "gemini".to_owned(),
            name: "Gemini Models".to_owned(),
            description: None,
            buckets: vec![QuotaBucket::new(
                "g-5h",
                "5h",
                QuotaWindow::FiveHour,
                0.05,
                None,
                None,
            )],
        }],
        now,
    );
    let backup_report = make_report(
        &backup_id,
        vec![QuotaGroup {
            id: "gemini".to_owned(),
            name: "Gemini Models".to_owned(),
            description: None,
            buckets: vec![QuotaBucket::new(
                "g-5h",
                "5h",
                QuotaWindow::FiveHour,
                0.95,
                None,
                None,
            )],
        }],
        now,
    );

    let h = healthy();
    let candidates = [AccountCandidate {
        account_id: &backup_id,
        health: &h,
        report: &backup_report,
        excluded: false,
    }];
    // "argon" was removed by upstream provider; must gracefully fall back instead of erroring.
    let guard = GuardConfig {
        threshold_pct: 15.0,
        target_group: Some("argon".to_owned()),
    };
    let scoring = ScoringConfig::default();

    let decision = evaluate_guard(&GuardContext {
        active_id: &active_id,
        active_report: &active_report,
        candidates: &candidates,
        guard: &guard,
        scoring: &scoring,
        mode: GuardMode::DryRun,
        now,
    });

    match decision {
        GuardDecision::DryRun { target, .. } => assert_eq!(target, backup_id),
        other => panic!("expected DryRun decision on missing target_group fallback, got {other:?}"),
    }
}

#[test]
fn guard_reports_exhausted_with_nearest_future_reset() {
    let now = fixed_now();
    let active_id = account("a@example.com");
    let sooner = now + chrono::Duration::minutes(45);
    let later = now + chrono::Duration::hours(3);

    let active_report = make_report(
        &active_id,
        vec![QuotaGroup {
            id: "gemini".to_owned(),
            name: "Gemini Models".to_owned(),
            description: None,
            buckets: vec![
                QuotaBucket::new("g-5h", "5h", QuotaWindow::FiveHour, 0.0, Some(later), None),
                QuotaBucket::new("g-wk", "wk", QuotaWindow::Weekly, 0.0, Some(sooner), None),
            ],
        }],
        now,
    );

    let decision = evaluate_guard(&GuardContext {
        active_id: &active_id,
        active_report: &active_report,
        candidates: &[],
        guard: &GuardConfig::default(),
        scoring: &ScoringConfig::default(),
        mode: GuardMode::Apply,
        now,
    });

    assert_eq!(
        decision,
        GuardDecision::Exhausted {
            nearest_reset: Some(sooner),
        }
    );
}

fn cand<'a>(
    account_id: &'a AccountId,
    health: &'a TokenHealth,
    report: &'a QuotaReport,
    excluded: bool,
) -> AccountCandidate<'a> {
    AccountCandidate {
        account_id,
        health,
        report,
        excluded,
    }
}

fn single_5h_report(id: &AccountId, frac: f64, now: DateTime<Utc>) -> QuotaReport {
    make_report(
        id,
        vec![QuotaGroup {
            id: "gemini".to_owned(),
            name: "Gemini Models".to_owned(),
            description: None,
            buckets: vec![QuotaBucket::new(
                "g-5h",
                "5h",
                QuotaWindow::FiveHour,
                frac,
                None,
                None,
            )],
        }],
        now,
    )
}

#[test]
fn find_best_account_allows_refreshable_and_unknown_and_ignores_reauth_transient_and_exhausted() {
    let now = fixed_now();
    let reauth_id = account("reauth@example.com");
    let transient_id = account("transient@example.com");
    let zero_id = account("zero@example.com");
    let excluded_id = account("excluded@example.com");
    let expired_id = account("expired@example.com");
    let unknown_id = account("unknown@example.com");
    let chosen_id = account("chosen@example.com");

    let reauth_report = single_5h_report(&reauth_id, 1.0, now);
    let transient_report = single_5h_report(&transient_id, 1.0, now);
    let zero_report = single_5h_report(&zero_id, 0.0, now);
    let excluded_report = single_5h_report(&excluded_id, 0.99, now);
    let expired_report = single_5h_report(&expired_id, 0.80, now);
    let unknown_report = single_5h_report(&unknown_id, 0.70, now);
    let chosen_report = single_5h_report(&chosen_id, 0.60, now);

    let reauth_h = TokenHealth::NeedsReauth {
        reason: "invalid_grant".to_owned(),
    };
    let transient_h = TokenHealth::TransientError {
        reason: "timeout".to_owned(),
    };
    let expired_h = TokenHealth::ExpiredRefreshable;
    let unknown_h = TokenHealth::Unknown;
    let ok_h = healthy();

    // ExpiredRefreshable must be eligible (refreshed on switch) and beats lower-scored Healthy.
    let candidates = [
        cand(&reauth_id, &reauth_h, &reauth_report, false),
        cand(&transient_id, &transient_h, &transient_report, false),
        cand(&zero_id, &ok_h, &zero_report, false),
        cand(&excluded_id, &ok_h, &excluded_report, true),
        cand(&expired_id, &expired_h, &expired_report, false),
        cand(&unknown_id, &unknown_h, &unknown_report, false),
        cand(&chosen_id, &ok_h, &chosen_report, false),
    ];
    let best = find_best_account(&candidates, &ScoringConfig::default()).expect("best account");
    assert_eq!(best.account_id, expired_id);

    // Without ExpiredRefreshable, Unknown is eligible and beats lower-scored Healthy.
    let without_expired = [
        cand(&reauth_id, &reauth_h, &reauth_report, false),
        cand(&transient_id, &transient_h, &transient_report, false),
        cand(&excluded_id, &ok_h, &excluded_report, true),
        cand(&unknown_id, &unknown_h, &unknown_report, false),
        cand(&chosen_id, &ok_h, &chosen_report, false),
    ];
    let best_unknown =
        find_best_account(&without_expired, &ScoringConfig::default()).expect("best unknown");
    assert_eq!(best_unknown.account_id, unknown_id);

    // Only NeedsReauth and TransientError left -> None.
    let blocked_only = [
        cand(&reauth_id, &reauth_h, &reauth_report, false),
        cand(&transient_id, &transient_h, &transient_report, false),
    ];
    assert!(find_best_account(&blocked_only, &ScoringConfig::default()).is_none());
}

#[test]
fn clamps_nan_infinity_over_one_and_negative_fractions() {
    assert!((clamp_fraction(f64::NAN) - 0.0).abs() < f64::EPSILON);
    assert!((clamp_fraction(f64::INFINITY) - 1.0).abs() < f64::EPSILON);
    assert!((clamp_fraction(f64::NEG_INFINITY) - 0.0).abs() < f64::EPSILON);
    assert!((clamp_fraction(1.42) - 1.0).abs() < f64::EPSILON);
    assert!((clamp_fraction(-0.15) - 0.0).abs() < f64::EPSILON);

    assert!((fraction_to_pct(f64::NAN) - 0.0).abs() < f64::EPSILON);
    assert!((fraction_to_pct(f64::INFINITY) - 100.0).abs() < f64::EPSILON);
    assert!((fraction_to_pct(f64::NEG_INFINITY) - 0.0).abs() < f64::EPSILON);
    assert!((fraction_to_pct(1.42) - 100.0).abs() < f64::EPSILON);
    assert!((fraction_to_pct(-0.15) - 0.0).abs() < f64::EPSILON);
}

#[test]
fn quota_cache_recovers_from_corrupt_file_and_enforces_ttl() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache_path = dir.path().join("quota_cache.json");
    let acc = account("cache@example.com");
    let now = fixed_now();

    // Corrupt JSON on disk must gracefully fall back to empty cache.
    fs::write(&cache_path, b"{not-valid-json").expect("write corrupt cache");

    let cache = QuotaCache::new(cache_path, Duration::from_secs(60));
    assert!(cache.get_fresh(ProviderKind::Agy, &acc, now).is_none());
    assert!(cache.get_stale(ProviderKind::Agy, &acc).is_none());

    let report = parse_agy_quota_json(LIVE_TWO_GROUP_FIXTURE, &acc, now).expect("valid report");
    cache.insert(report.clone(), now).expect("insert cache");

    assert_eq!(
        cache.get_fresh(ProviderKind::Agy, &acc, now),
        Some(report.clone())
    );
    assert_eq!(
        cache.get_fresh(ProviderKind::Agy, &acc, now + chrono::Duration::seconds(60)),
        Some(report.clone())
    );
    // Past TTL: get_fresh returns None, while get_stale still returns snapshot.
    assert!(
        cache
            .get_fresh(ProviderKind::Agy, &acc, now + chrono::Duration::seconds(61))
            .is_none()
    );
    assert_eq!(cache.get_stale(ProviderKind::Agy, &acc), Some(report));
}

#[test]
fn quota_cache_isolates_providers_and_only_agy_falls_back_to_legacy_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache_path = dir.path().join("quota_cache.json");
    let now = fixed_now();
    let email = account("shared@example.com");

    assert_eq!(
        cache_key(ProviderKind::Agy, &email),
        "agy:shared@example.com"
    );
    assert_eq!(
        cache_key(ProviderKind::Claude, &email),
        "claude:shared@example.com"
    );

    let agy_report = parse_agy_quota_json(LIVE_TWO_GROUP_FIXTURE, &email, now).expect("agy");
    let mut claude_report = agy_report.clone();
    claude_report.provider = ProviderKind::Claude;
    claude_report.account_id = email.clone();
    claude_report.groups[0].buckets[0] =
        QuotaBucket::new("c-5h", "5h", QuotaWindow::FiveHour, 0.25, None, None);

    // Seed a legacy unprefixed entry belonging to agy.
    let legacy_json = serde_json::json!({
        "version": 1,
        "entries": {
            "shared@example.com": {
                "cached_at": now,
                "report": agy_report
            }
        }
    });
    fs::write(&cache_path, serde_json::to_vec(&legacy_json).unwrap()).expect("write legacy");

    let cache = QuotaCache::new(cache_path, Duration::from_secs(300));
    assert_eq!(
        cache.get_stale(ProviderKind::Agy, &email),
        Some(agy_report.clone())
    );
    assert_eq!(cache.get_stale(ProviderKind::Claude, &email), None);
    assert_eq!(cache.get_stale(ProviderKind::Codex, &email), None);

    // Inserting claude and agy keeps both isolated.
    cache
        .insert(claude_report.clone(), now)
        .expect("insert claude");
    cache.insert(agy_report.clone(), now).expect("insert agy");

    assert_eq!(cache.get_stale(ProviderKind::Agy, &email), Some(agy_report));
    assert_eq!(
        cache.get_stale(ProviderKind::Claude, &email),
        Some(claude_report)
    );
    assert_eq!(cache.get_stale(ProviderKind::Codex, &email), None);
}

#[derive(Default)]
struct MockInspectStore {
    active: Mutex<Option<ActiveCredential>>,
}

impl CredentialStore for MockInspectStore {
    fn read_active(&self, _provider: ProviderKind) -> Result<Option<ActiveCredential>, AppError> {
        Ok(self.active.lock().unwrap().clone())
    }

    fn write_active(
        &self,
        _provider: ProviderKind,
        account_id: &AccountId,
        envelope: &CredentialEnvelope,
    ) -> Result<(), AppError> {
        *self.active.lock().unwrap() = Some(ActiveCredential {
            account_id: Some(account_id.clone()),
            envelope: envelope.clone(),
        });
        Ok(())
    }
}

struct MockInspectFetcher {
    results: HashMap<AccountId, Result<QuotaReport, String>>,
}

impl QuotaFetcher for MockInspectFetcher {
    fn fetch_quota(
        &self,
        account_id: &AccountId,
        _now: DateTime<Utc>,
    ) -> impl std::future::Future<Output = Result<QuotaReport, AppError>> + Send {
        let out = match self.results.get(account_id) {
            Some(Ok(report)) => Ok(report.clone()),
            Some(Err(msg)) => Err(AppError::Transient(msg.clone())),
            None => Err(AppError::NotFound(account_id.to_string())),
        };
        std::future::ready(out)
    }
}

fn make_account_rec(id: &AccountId, at: &str, rt: &str, now: DateTime<Utc>) -> AccountRecord {
    AccountRecord {
        id: id.clone(),
        provider: ProviderKind::Agy,
        display_name: None,
        source: AccountSource::Oauth,
        envelope: CredentialEnvelope {
            access_token: Some(SecretString::from(at.to_owned())),
            refresh_token: Some(SecretString::from(rt.to_owned())),
            id_token: None,
            expiry: Some(now + chrono::Duration::hours(2)),
            extra: serde_json::Map::from_iter([("unified".to_owned(), true.into())]),
        },
        last_updated: now,
    }
}

#[tokio::test]
async fn inspect_inactive_accounts_captures_caches_and_restores_even_on_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now = Utc::now();
    let active_id = account("active@example.com");
    let ok_inactive = account("ok@example.com");
    let err_inactive = account("err@example.com");

    let vault = Arc::new(VaultStore::new(
        dir.path().join("vault.v3.enc"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    ));
    let active_rec = make_account_rec(&active_id, "at-old", "rt-old", now);
    let ok_rec = make_account_rec(&ok_inactive, "at-ok", "rt-ok", now);
    let err_rec = make_account_rec(&err_inactive, "at-err", "rt-err", now);
    vault.upsert(active_rec.clone()).unwrap();
    vault.upsert(ok_rec.clone()).unwrap();
    vault.upsert(err_rec.clone()).unwrap();

    // Active keyring has a rotated refresh token that must be captured before swapping.
    let rotated = make_account_rec(&active_id, "at-rotated", "rt-rotated", now).envelope;
    let store = Arc::new(MockInspectStore {
        active: Mutex::new(Some(ActiveCredential {
            account_id: Some(active_id.clone()),
            envelope: rotated,
        })),
    });
    let cache = Arc::new(QuotaCache::new(
        dir.path().join("cache.json"),
        Duration::from_secs(300),
    ));
    let coord = Arc::new(
        InspectSwapCoordinator::new(dir.path().join("inspect_swap.json"))
            .with_process_name("__TOKSHIFT_nonexistent_test_proc__"),
    );

    let ok_report = make_report(
        &ok_inactive,
        vec![QuotaGroup {
            id: "gemini".to_owned(),
            name: "Gemini".to_owned(),
            description: None,
            buckets: vec![QuotaBucket::new(
                "g-5h",
                "5h",
                QuotaWindow::FiveHour,
                0.75,
                None,
                None,
            )],
        }],
        now,
    );
    let mut results = HashMap::new();
    results.insert(ok_inactive.clone(), Ok(ok_report.clone()));
    results.insert(err_inactive.clone(), Err("transient failure".to_owned()));
    let fetcher = MockInspectFetcher { results };

    let summary = inspect_inactive_accounts(
        InspectSwapDeps {
            coordinator: Arc::clone(&coord),
            vault: Arc::clone(&vault),
            store: Arc::clone(&store),
            cache: Arc::clone(&cache),
            fetcher: &fetcher,
            provider: ProviderKind::Agy,
            original_active: active_id.clone(),
            allow: AllowSwap::OnlyIfIdle,
            switch_lock_path: dir.path().join("switch-agy.lock"),
        },
        &[active_rec, ok_rec, err_rec],
    )
    .await
    .expect("inspect succeeds");

    assert_eq!(summary.reports.len(), 1);
    assert_eq!(summary.errors.len(), 1);
    assert_eq!(
        cache.get_stale(ProviderKind::Agy, &ok_inactive),
        Some(ok_report)
    );

    // Active credential must be restored with rotated refresh token preserved.
    let restored = store.read_active(ProviderKind::Agy).unwrap().unwrap();
    assert_eq!(restored.account_id, Some(active_id));
    assert_eq!(
        restored
            .envelope
            .refresh_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("rt-rotated")
    );
    assert!(!coord.path().exists());
}

#[test]
fn inspect_swap_recovers_stale_pid_and_respects_user_switch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker_path = dir.path().join("inspect_swap.json");
    let orig = account("orig@example.com");
    let inspecting = account("other@example.com");
    let user_target = account("user@example.com");
    let now = fixed_now();

    // Seed a stale marker belonging to a non-existent PID (u32::MAX / 999_999_999).
    let stale_marker = InspectSwapMarker {
        owner_pid: 999_999_999,
        original_account: orig.clone(),
        inspecting_account: inspecting.clone(),
        started_at: now - chrono::Duration::minutes(10),
        user_switched_to: None,
    };
    fs::write(
        &marker_path,
        serde_json::to_vec(&stale_marker).expect("serialize stale marker"),
    )
    .expect("write stale marker");

    // Use a process name guaranteed not to exist so test is deterministic on every host.
    let coord = InspectSwapCoordinator::new(marker_path)
        .with_process_name("__TOKSHIFT_nonexistent_test_proc__");

    let acquire = coord
        .try_acquire(&orig, &inspecting, AllowSwap::OnlyIfIdle, now)
        .expect("acquire");
    match acquire {
        SwapAcquireOutcome::Acquired {
            marker,
            recovered_original,
        } => {
            assert_eq!(marker.owner_pid, std::process::id());
            assert_eq!(recovered_original, Some(orig.clone()));
        }
        other => panic!("expected Acquired with stale recovery, got {other:?}"),
    }

    // User switches account mid-inspection: release MUST NOT revert to `orig`.
    assert!(coord.note_user_switch(&user_target).expect("note switch"));
    let release = coord.release(std::process::id()).expect("release");
    assert_eq!(
        release,
        SwapReleaseOutcome::SkipRestoreUserSwitched(user_target)
    );
    assert_eq!(
        coord.release(std::process::id()).expect("second release"),
        SwapReleaseOutcome::NoMarker
    );
}

#[test]
fn format_countdown_handles_boundaries() {
    let now = fixed_now();

    assert_eq!(format_countdown(None, now), "N/A");
    assert_eq!(format_countdown(Some(now), now), "now");
    assert_eq!(
        format_countdown(Some(now - chrono::Duration::seconds(10)), now),
        "now"
    );
    assert_eq!(
        format_countdown(Some(now + chrono::Duration::seconds(45)), now),
        "45s"
    );
    assert_eq!(
        format_countdown(Some(now + chrono::Duration::minutes(12)), now),
        "12m"
    );
    assert_eq!(
        format_countdown(Some(now + chrono::Duration::hours(4)), now),
        "4h"
    );
    assert_eq!(
        format_countdown(
            Some(now + chrono::Duration::hours(4) + chrono::Duration::minutes(59)),
            now
        ),
        "4h 59m"
    );
    assert_eq!(
        format_countdown(Some(now + chrono::Duration::days(2)), now),
        "2d"
    );
    assert_eq!(
        format_countdown(
            Some(now + chrono::Duration::days(2) + chrono::Duration::hours(5)),
            now
        ),
        "2d 5h"
    );
}

#[test]
fn watch_config_validates_interval_and_threshold() {
    let valid = WatchConfig {
        interval: Duration::from_secs(30),
        guard: GuardConfig::default(),
        mode: GuardMode::Apply,
    };
    assert!(valid.validate().is_ok());

    let zero_interval = WatchConfig {
        interval: Duration::ZERO,
        guard: GuardConfig::default(),
        mode: GuardMode::Apply,
    };
    assert!(zero_interval.validate().is_err());

    let bad_threshold = WatchConfig {
        interval: Duration::from_secs(30),
        guard: GuardConfig {
            threshold_pct: 0.0,
            target_group: None,
        },
        mode: GuardMode::Apply,
    };
    assert!(bad_threshold.validate().is_err());
}

#[test]
fn quota_cache_parses_legacy_v2_flat_map_and_wrapper_with_fallback_and_snapshot() {
    let dir = tempfile::tempdir().expect("tempdir");
    let primary_path = dir.path().join("tokshift").join("quota_cache.json");
    let legacy_path = dir.path().join("legacy").join("quota_cache.json");
    fs::create_dir_all(legacy_path.parent().expect("legacy parent")).expect("mkdir legacy");

    let legacy_v2_flat = r#"{
        "alice@example.com": {
            "email": "alice@example.com",
            "last_checked": "2026-12-20T12:00:00Z",
            "groups": [
                {
                    "id": "gemini",
                    "name": "Gemini Models",
                    "description": "Google Gemini",
                    "buckets": [
                        {
                            "id": "g-5h",
                            "name": "5-Hour Limit",
                            "description": "Rolling 5h",
                            "window": "5h",
                            "remaining_fraction": 0.75,
                            "reset_time": "2026-12-20T17:00:00Z"
                        },
                        {
                            "id": "g-zero-reset",
                            "name": "Weekly Limit",
                            "description": "Zero-time sentinel",
                            "window": "7d",
                            "remaining_fraction": 0.50,
                            "reset_time": "0001-01-01T00:00:00Z"
                        }
                    ]
                }
            ]
        }
    }"#;
    fs::write(&legacy_path, legacy_v2_flat).expect("write legacy flat map");

    let cache = QuotaCache::new(primary_path.clone(), Duration::from_secs(600))
        .with_legacy_fallback(legacy_path);
    let alice = AccountId::parse("alice@example.com").expect("valid account");
    let now = DateTime::parse_from_rfc3339("2026-12-20T12:05:00Z")
        .expect("now")
        .with_timezone(&Utc);

    // Primary does not exist yet -> transparent fallback read works via snapshot()
    assert!(!primary_path.exists());
    let snap = cache.snapshot();
    let fresh = snap
        .get_fresh(ProviderKind::Agy, &alice, now)
        .expect("legacy flat map parsed as fresh");
    assert_eq!(fresh.provider, ProviderKind::Agy);
    assert_eq!(fresh.account_id, alice);
    assert_eq!(fresh.groups.len(), 1);
    assert_eq!(fresh.groups[0].buckets.len(), 2);
    assert_eq!(fresh.groups[0].buckets[0].window, QuotaWindow::FiveHour);
    assert!((fresh.groups[0].buckets[0].remaining_pct - 75.0).abs() < 1e-9);
    assert!(fresh.groups[0].buckets[0].reset_at.is_some());
    assert_eq!(fresh.groups[0].buckets[1].window, QuotaWindow::Weekly);
    assert_eq!(fresh.groups[0].buckets[1].reset_at, None);

    // Wrapper without version field also parses cleanly
    let wrapper_path = dir.path().join("wrapper.json");
    let wrapper_json = format!(r#"{{"entries":{legacy_v2_flat}}}"#);
    fs::write(&wrapper_path, wrapper_json).expect("write wrapper");
    let wrapper_cache = QuotaCache::new(wrapper_path, Duration::from_secs(600));
    let wrapper_stale = wrapper_cache
        .get_stale(ProviderKind::Agy, &alice)
        .expect("wrapper without version parses");
    assert!((wrapper_stale.groups[0].buckets[0].remaining_pct - 75.0).abs() < 1e-9);
}

#[test]
fn guard_switches_to_expired_refreshable_and_tracks_its_nearest_reset() {
    let now = fixed_now();
    let active_id = account("active@example.com");
    let refreshable_id = account("refreshable@example.com");
    let sooner = now + chrono::Duration::minutes(20);

    let active_report = make_report(
        &active_id,
        vec![QuotaGroup {
            id: "gemini".to_owned(),
            name: "Gemini".to_owned(),
            description: None,
            buckets: vec![QuotaBucket::new(
                "g-5h",
                "5h",
                QuotaWindow::FiveHour,
                0.0,
                Some(now + chrono::Duration::hours(4)),
                None,
            )],
        }],
        now,
    );
    let refreshable_report = make_report(
        &refreshable_id,
        vec![QuotaGroup {
            id: "gemini".to_owned(),
            name: "Gemini".to_owned(),
            description: None,
            buckets: vec![QuotaBucket::new(
                "g-5h",
                "5h",
                QuotaWindow::FiveHour,
                0.85,
                Some(sooner),
                None,
            )],
        }],
        now,
    );

    let expired_health = TokenHealth::ExpiredRefreshable;
    let candidates = [AccountCandidate {
        account_id: &refreshable_id,
        health: &expired_health,
        report: &refreshable_report,
        excluded: false,
    }];
    let decision = evaluate_guard(&GuardContext {
        active_id: &active_id,
        active_report: &active_report,
        candidates: &candidates,
        guard: &GuardConfig::default(),
        scoring: &ScoringConfig::default(),
        mode: GuardMode::Apply,
        now,
    });
    assert!(matches!(decision, GuardDecision::Switch { target, .. } if target == refreshable_id));

    // When all candidates are 0.0%, ExpiredRefreshable reset times still contribute to nearest_reset.
    let zero_refreshable = make_report(
        &refreshable_id,
        vec![QuotaGroup {
            id: "gemini".to_owned(),
            name: "Gemini".to_owned(),
            description: None,
            buckets: vec![QuotaBucket::new(
                "g-5h",
                "5h",
                QuotaWindow::FiveHour,
                0.0,
                Some(sooner),
                None,
            )],
        }],
        now,
    );
    let zero_candidates = [AccountCandidate {
        account_id: &refreshable_id,
        health: &expired_health,
        report: &zero_refreshable,
        excluded: false,
    }];
    let exhausted = evaluate_guard(&GuardContext {
        active_id: &active_id,
        active_report: &active_report,
        candidates: &zero_candidates,
        guard: &GuardConfig::default(),
        scoring: &ScoringConfig::default(),
        mode: GuardMode::Apply,
        now,
    });
    assert_eq!(
        exhausted,
        GuardDecision::Exhausted {
            nearest_reset: Some(sooner),
        }
    );
}

#[test]
fn scoring_and_guard_handle_nan_and_non_finite_remaining_pct() {
    let now = fixed_now();
    let nan_id = account("nan@example.com");
    let ok_id = account("ok@example.com");

    let mut nan_bucket = QuotaBucket::new("g-5h", "5h", QuotaWindow::FiveHour, 0.5, None, None);
    nan_bucket.remaining_pct = f64::NAN;
    let nan_report = make_report(
        &nan_id,
        vec![QuotaGroup {
            id: "gemini".to_owned(),
            name: "Gemini".to_owned(),
            description: None,
            buckets: vec![nan_bucket],
        }],
        now,
    );

    let summary = score_report(&nan_report, &ScoringConfig::default());
    assert_eq!(summary.composite_pct, 0.0);
    assert_eq!(summary.lowest_pct, 0.0);
    assert_eq!(summary.primary_5h_pct, Some(0.0));

    let ok_report = make_report(
        &ok_id,
        vec![QuotaGroup {
            id: "gemini".to_owned(),
            name: "Gemini".to_owned(),
            description: None,
            buckets: vec![QuotaBucket::new(
                "g-5h",
                "5h",
                QuotaWindow::FiveHour,
                0.7,
                None,
                None,
            )],
        }],
        now,
    );
    let h = healthy();
    let candidates = [
        AccountCandidate {
            account_id: &nan_id,
            health: &h,
            report: &nan_report,
            excluded: false,
        },
        AccountCandidate {
            account_id: &ok_id,
            health: &h,
            report: &ok_report,
            excluded: false,
        },
    ];
    let best = find_best_account(&candidates, &ScoringConfig::default()).expect("ok wins over NaN");
    assert_eq!(best.account_id, ok_id);

    // Target-group guard with NaN bucket treats it as 0.0% and fails over cleanly.
    let guard = GuardConfig {
        threshold_pct: 15.0,
        target_group: Some("gemini".to_owned()),
    };
    let decision = evaluate_guard(&GuardContext {
        active_id: &nan_id,
        active_report: &nan_report,
        candidates: &candidates,
        guard: &guard,
        scoring: &ScoringConfig::default(),
        mode: GuardMode::Apply,
        now,
    });
    assert!(matches!(decision, GuardDecision::Switch { target, .. } if target == ok_id));
}

struct RotatingInspectStore {
    active: Mutex<Option<ActiveCredential>>,
    target_to_rotate: AccountId,
    rotated_rt: String,
}

impl CredentialStore for RotatingInspectStore {
    fn read_active(&self, _provider: ProviderKind) -> Result<Option<ActiveCredential>, AppError> {
        Ok(self.active.lock().unwrap().clone())
    }

    fn write_active(
        &self,
        _provider: ProviderKind,
        account_id: &AccountId,
        envelope: &CredentialEnvelope,
    ) -> Result<(), AppError> {
        let mut env = envelope.clone();
        if *account_id == self.target_to_rotate {
            env.refresh_token = Some(SecretString::from(self.rotated_rt.clone()));
            env.expiry = env.expiry.map(|dt| dt + chrono::Duration::hours(1));
        }
        *self.active.lock().unwrap() = Some(ActiveCredential {
            account_id: Some(account_id.clone()),
            envelope: env,
        });
        Ok(())
    }
}

#[tokio::test]
async fn inspect_inactive_accounts_recovers_stale_original_and_captures_refreshed_inspected_token()
{
    let dir = tempfile::tempdir().expect("tempdir");
    let now = Utc::now();
    let real_orig = account("real-orig@example.com");
    let crashed = account("crashed@example.com");
    let other = account("other@example.com");

    let vault = Arc::new(VaultStore::new(
        dir.path().join("vault.v3.enc"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    ));
    let orig_rec = make_account_rec(&real_orig, "at-orig", "rt-orig", now);
    let crashed_rec = make_account_rec(&crashed, "at-crashed", "rt-crashed", now);
    let other_rec = make_account_rec(&other, "at-other", "rt-other-old", now);
    vault.upsert(orig_rec.clone()).unwrap();
    vault.upsert(crashed_rec.clone()).unwrap();
    vault.upsert(other_rec.clone()).unwrap();

    // Seed stale marker from a crashed previous inspect that left `crashed` active.
    let marker_path = dir.path().join("inspect_swap.json");
    let stale_marker = InspectSwapMarker {
        owner_pid: 999_999_999,
        original_account: real_orig.clone(),
        inspecting_account: crashed.clone(),
        started_at: now - chrono::Duration::minutes(10),
        user_switched_to: None,
    };
    fs::write(
        &marker_path,
        serde_json::to_vec(&stale_marker).expect("serialize stale marker"),
    )
    .expect("write stale marker");

    // Caller observed `crashed` as active before recovery!
    let store = Arc::new(RotatingInspectStore {
        active: Mutex::new(Some(ActiveCredential {
            account_id: Some(crashed.clone()),
            envelope: crashed_rec.envelope.clone(),
        })),
        target_to_rotate: other.clone(),
        rotated_rt: "rt-other-refreshed".to_owned(),
    });
    let cache = Arc::new(QuotaCache::new(
        dir.path().join("cache.json"),
        Duration::from_secs(300),
    ));
    let coord = Arc::new(
        InspectSwapCoordinator::new(marker_path)
            .with_process_name("__TOKSHIFT_nonexistent_test_proc__"),
    );

    let mut results = HashMap::new();
    results.insert(other.clone(), Ok(single_5h_report(&other, 0.5, now)));
    let fetcher = MockInspectFetcher { results };

    let summary = inspect_inactive_accounts(
        InspectSwapDeps {
            coordinator: Arc::clone(&coord),
            vault: Arc::clone(&vault),
            store: Arc::clone(&store),
            cache: Arc::clone(&cache),
            fetcher: &fetcher,
            provider: ProviderKind::Agy,
            original_active: crashed.clone(),
            allow: AllowSwap::OnlyIfIdle,
            switch_lock_path: dir.path().join("switch-agy.lock"),
        },
        &[orig_rec, other_rec],
    )
    .await
    .expect("inspect recovers stale original");

    assert_eq!(summary.recovered_stale_original, Some(real_orig.clone()));
    assert_eq!(summary.reports.len(), 1);
    assert_eq!(summary.reports[0].0, other);

    // Real original must remain active (NOT overwritten by crashed account).
    let final_active = store.read_active(ProviderKind::Agy).unwrap().unwrap();
    assert_eq!(final_active.account_id, Some(real_orig));

    // Refreshed token of the inspected account must be captured into the vault before restore.
    let saved_other = vault.find(ProviderKind::Agy, &other).unwrap().unwrap();
    assert_eq!(
        saved_other
            .envelope
            .refresh_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("rt-other-refreshed")
    );
    assert!(!coord.path().exists());
}

/// Simulates a login or switch finishing right after an inspected account is restored.
struct LoginAfterRestoreStore {
    active: Mutex<Option<ActiveCredential>>,
    original: AccountId,
    newcomer: AccountRecord,
}

impl CredentialStore for LoginAfterRestoreStore {
    fn read_active(&self, _provider: ProviderKind) -> Result<Option<ActiveCredential>, AppError> {
        Ok(self.active.lock().unwrap().clone())
    }

    fn write_active(
        &self,
        _provider: ProviderKind,
        account_id: &AccountId,
        envelope: &CredentialEnvelope,
    ) -> Result<(), AppError> {
        let (id, envelope) = if *account_id == self.original {
            (&self.newcomer.id, &self.newcomer.envelope)
        } else {
            (account_id, envelope)
        };
        *self.active.lock().unwrap() = Some(ActiveCredential {
            account_id: Some(id.clone()),
            envelope: envelope.clone(),
        });
        Ok(())
    }
}

#[tokio::test]
async fn inspect_inactive_accounts_stops_when_another_account_signs_in_between_checks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now = Utc::now();
    let original = make_account_rec(&account("orig@example.com"), "at-o", "rt-o", now);
    let first = make_account_rec(&account("first@example.com"), "at-1", "rt-1", now);
    let second = make_account_rec(&account("second@example.com"), "at-2", "rt-2", now);
    let newcomer = make_account_rec(&account("new@example.com"), "at-n", "rt-n", now);
    let vault = Arc::new(VaultStore::new(
        dir.path().join("vault.v3.enc"),
        InMemoryKeyProvider::new(MasterKey::generate()),
    ));
    for record in [&original, &first, &second, &newcomer] {
        vault.upsert(record.clone()).unwrap();
    }
    let store = Arc::new(LoginAfterRestoreStore {
        active: Mutex::new(Some(ActiveCredential {
            account_id: Some(original.id.clone()),
            envelope: original.envelope.clone(),
        })),
        original: original.id.clone(),
        newcomer: newcomer.clone(),
    });
    let coord = Arc::new(
        InspectSwapCoordinator::new(dir.path().join("inspect_swap.json"))
            .with_process_name("__TOKSHIFT_nonexistent_test_proc__"),
    );
    let results = [&first, &second]
        .map(|rec| (rec.id.clone(), Ok(single_5h_report(&rec.id, 0.5, now))))
        .into_iter()
        .collect();

    let summary = inspect_inactive_accounts(
        InspectSwapDeps {
            coordinator: Arc::clone(&coord),
            vault,
            store: Arc::clone(&store),
            cache: Arc::new(QuotaCache::new(
                dir.path().join("cache.json"),
                Duration::from_secs(300),
            )),
            fetcher: &MockInspectFetcher { results },
            provider: ProviderKind::Agy,
            original_active: original.id,
            allow: AllowSwap::OnlyIfIdle,
            switch_lock_path: dir.path().join("switch-agy.lock"),
        },
        &[first.clone(), second],
    )
    .await
    .expect("inspect");

    assert!(summary.user_switched, "the new sign-in must end the check");
    let checked: Vec<_> = summary.reports.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(checked, vec![first.id]);
    let active = store.read_active(ProviderKind::Agy).unwrap().unwrap();
    assert_eq!(active.account_id, Some(newcomer.id));
    assert!(!coord.path().exists());
}
