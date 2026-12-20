#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test code"
)]

use std::fs;
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};

use agy_switch::core::cache::QuotaCache;
use agy_switch::core::guard::{
    AllowSwap, GuardContext, GuardDecision, GuardMode, InspectSwapCoordinator, InspectSwapMarker,
    SwapAcquireOutcome, SwapReleaseOutcome, WatchConfig, evaluate_guard,
};
use agy_switch::core::model::{
    AccountId, ProviderKind, QuotaBucket, QuotaGroup, QuotaReport, QuotaWindow, TokenHealth,
    clamp_fraction, fraction_to_pct,
};
use agy_switch::core::quota::{format_countdown, parse_agy_quota_json};
use agy_switch::core::scoring::{
    AccountCandidate, find_best_account, normalized_bucket_weights, score_report,
};
use agy_switch::core::{GuardConfig, ScoringConfig};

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

#[test]
fn find_best_account_ignores_unusable_and_exhausted_and_prefers_non_excluded() {
    let now = fixed_now();
    let expired_id = account("expired@example.com");
    let zero_id = account("zero@example.com");
    let excluded_id = account("excluded@example.com");
    let chosen_id = account("chosen@example.com");

    let make_single = |id: &AccountId, frac: f64| {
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
    };

    let expired_report = make_single(&expired_id, 1.0);
    let zero_report = make_single(&zero_id, 0.0);
    let excluded_report = make_single(&excluded_id, 0.99);
    let chosen_report = make_single(&chosen_id, 0.60);

    let expired_health = TokenHealth::ExpiredRefreshable;
    let ok_health = healthy();

    let candidates = [
        AccountCandidate {
            account_id: &expired_id,
            health: &expired_health,
            report: &expired_report,
            excluded: false,
        },
        AccountCandidate {
            account_id: &zero_id,
            health: &ok_health,
            report: &zero_report,
            excluded: false,
        },
        AccountCandidate {
            account_id: &excluded_id,
            health: &ok_health,
            report: &excluded_report,
            excluded: true,
        },
        AccountCandidate {
            account_id: &chosen_id,
            health: &ok_health,
            report: &chosen_report,
            excluded: false,
        },
    ];

    let best = find_best_account(&candidates, &ScoringConfig::default()).expect("best account");
    assert_eq!(best.account_id, chosen_id);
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
    assert!(cache.get_fresh(&acc, now).is_none());
    assert!(cache.get_stale(&acc).is_none());

    let report = parse_agy_quota_json(LIVE_TWO_GROUP_FIXTURE, &acc, now).expect("valid report");
    cache.insert(report.clone(), now).expect("insert cache");

    assert_eq!(cache.get_fresh(&acc, now), Some(report.clone()));
    assert_eq!(
        cache.get_fresh(&acc, now + chrono::Duration::seconds(60)),
        Some(report.clone())
    );
    // Past TTL: get_fresh returns None, while get_stale still returns snapshot.
    assert!(
        cache
            .get_fresh(&acc, now + chrono::Duration::seconds(61))
            .is_none()
    );
    assert_eq!(cache.get_stale(&acc), Some(report));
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
        .with_process_name("__agy_switch_nonexistent_test_proc__");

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
