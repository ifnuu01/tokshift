#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use std::time::{Duration, Instant};

use agy_switch::core::scoring::score_report;
use agy_switch::core::{
    AccountId, AccountSource, ProviderKind, QuotaBucket, QuotaGroup, QuotaReport, QuotaWindow,
    ScoringConfig, TokenHealth,
};
use agy_switch::tui::App;
use agy_switch::tui::app::{
    AccountView, Action, BANNER_DURATION, BannerSeverity, BgCommand, BgEvent, InputMode, TuiOptions,
};
use agy_switch::tui::events::map_key_event;
use agy_switch::tui::ui::render_buffer_snapshot;
use chrono::{TimeZone, Utc};
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

fn fixed_now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap()
}

fn buffer_to_text(buffer: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn make_account(
    id: &str,
    is_active: bool,
    health: TokenHealth,
    groups: Vec<QuotaGroup>,
    is_stale: bool,
) -> AccountView {
    let now = fixed_now();
    let account_id = AccountId::parse(id).expect("valid id");
    let config = ScoringConfig::default();
    let quota = if groups.is_empty() {
        None
    } else {
        Some(QuotaReport {
            provider: ProviderKind::Agy,
            account_id: account_id.clone(),
            groups,
            fetched_at: now,
        })
    };
    let score = quota.as_ref().map(|report| score_report(report, &config));

    AccountView {
        id: account_id,
        display_name: None,
        source: AccountSource::Ide,
        is_active,
        token_health: health,
        quota,
        score,
        is_stale,
        is_refreshing: false,
    }
}

fn two_group_sample() -> Vec<QuotaGroup> {
    let reset = fixed_now() + chrono::Duration::hours(2) + chrono::Duration::minutes(15);
    vec![
        QuotaGroup {
            id: "gemini".to_owned(),
            name: "Gemini".to_owned(),
            description: None,
            buckets: vec![
                QuotaBucket::new(
                    "g-5h",
                    "5h Window",
                    QuotaWindow::FiveHour,
                    0.80,
                    Some(reset),
                    None,
                ),
                QuotaBucket::new("g-wk", "Weekly", QuotaWindow::Weekly, 0.65, None, None),
            ],
        },
        QuotaGroup {
            id: "claude".to_owned(),
            name: "Claude".to_owned(),
            description: None,
            buckets: vec![QuotaBucket::new(
                "c-5h",
                "5h Window",
                QuotaWindow::FiveHour,
                0.42,
                Some(reset),
                None,
            )],
        },
    ]
}

fn three_group_future_sample() -> Vec<QuotaGroup> {
    let mut groups = two_group_sample();
    groups.push(QuotaGroup {
        id: "quantum".to_owned(),
        name: "Quantum Models".to_owned(),
        description: None,
        buckets: vec![QuotaBucket::new(
            "q-daily",
            "Daily Burst",
            QuotaWindow::Daily,
            0.91,
            None,
            None,
        )],
    });
    groups
}

fn key_event(code: KeyCode, kind: KeyEventKind) -> KeyEvent {
    KeyEvent::new_with_kind(code, KeyModifiers::NONE, kind)
}

#[test]
fn renders_wide_narrow_and_tiny_without_panic() {
    let accounts = vec![
        make_account(
            "alice@example.com",
            true,
            TokenHealth::Healthy {
                remaining_secs: 48 * 60,
            },
            two_group_sample(),
            true,
        ),
        make_account(
            "bob@example.com",
            false,
            TokenHealth::ExpiringSoon {
                remaining_secs: 4 * 60,
            },
            vec![],
            false,
        ),
    ];

    let mut app = App::new(
        accounts,
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );

    let wide = buffer_to_text(&render_buffer_snapshot(&mut app, 120, 34));
    assert!(wide.contains("alice@example.com"));
    assert!(wide.contains("TOKEN 48m"));
    assert!(wide.contains("EXPIRING 4m"));
    assert!(wide.contains("STALE"));
    assert!(wide.contains("2h 15m"));

    let narrow = buffer_to_text(&render_buffer_snapshot(&mut app, 60, 20));
    assert!(narrow.contains("alice@example.com"));
    assert!(narrow.contains("Quota Inspector"));

    let tiny = buffer_to_text(&render_buffer_snapshot(&mut app, 60, 18));
    assert!(tiny.contains("Accounts"));
}

#[test]
fn empty_vault_shows_honest_actionable_message() {
    let mut app = App::new(
        vec![],
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );
    let text = buffer_to_text(&render_buffer_snapshot(&mut app, 100, 24));
    assert!(text.contains("No accounts in vault yet."));
    assert!(text.contains("Press [s] to sync from IDE"));
    assert!(text.contains("agy-switch add"));
}

#[test]
fn missing_quota_shows_honest_refresh_prompt() {
    let accounts = vec![make_account(
        "empty-quota@example.com",
        true,
        TokenHealth::Unknown,
        vec![],
        false,
    )];
    let mut app = App::new(
        accounts,
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );
    let text = buffer_to_text(&render_buffer_snapshot(&mut app, 100, 24));
    assert!(text.contains("UNKNOWN"));
    assert!(text.contains("No quota data yet - press [r] to refresh"));
}

#[test]
fn dynamic_inspector_renders_two_groups_without_argon_and_three_with_quantum() {
    let accounts = vec![make_account(
        "dynamic@example.com",
        true,
        TokenHealth::Healthy {
            remaining_secs: 3600,
        },
        two_group_sample(),
        false,
    )];
    let mut app = App::new(
        accounts,
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );
    let two_text = buffer_to_text(&render_buffer_snapshot(&mut app, 110, 28));
    assert!(two_text.contains("Gemini"));
    assert!(two_text.contains("Claude"));
    assert!(!two_text.contains("Argon"));
    assert!(!two_text.contains("Gemini 5-Hour"));
    assert!(!two_text.contains("Claude 5h"));

    let account_id = AccountId::parse("dynamic@example.com").unwrap();
    app.apply_event(BgEvent::QuotaUpdated {
        account_id: account_id.clone(),
        report: QuotaReport {
            provider: ProviderKind::Agy,
            account_id,
            groups: three_group_future_sample(),
            fetched_at: fixed_now(),
        },
        is_stale: false,
    });
    let three_text = buffer_to_text(&render_buffer_snapshot(&mut app, 110, 28));
    assert!(three_text.contains("Quantum Models"));
    assert!(three_text.contains("Daily Burst"));
    assert!(three_text.contains("91.0%"));
}

#[test]
fn filter_narrows_accounts_and_escape_clears_filter() {
    let accounts = vec![
        make_account(
            "alpha@example.com",
            true,
            TokenHealth::Unknown,
            vec![],
            false,
        ),
        make_account(
            "beta@example.com",
            false,
            TokenHealth::Unknown,
            vec![],
            false,
        ),
    ];
    let mut app = App::new(
        accounts,
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );

    app.handle_action(Action::OpenFilter);
    assert!(matches!(app.mode, InputMode::Filter { .. }));
    app.handle_action(Action::FilterChar('b'));
    app.handle_action(Action::FilterChar('e'));

    assert_eq!(app.filtered_indices(), vec![1]);
    assert_eq!(
        app.selected_account().map(|a| a.id.as_str()),
        Some("beta@example.com")
    );

    let esc =
        map_key_event(key_event(KeyCode::Esc, KeyEventKind::Press), &app.mode).expect("esc action");
    app.handle_action(esc);
    assert_eq!(app.mode, InputMode::Normal);
    assert_eq!(app.filtered_indices(), vec![0, 1]);
}

#[test]
fn delete_confirmation_flow_handles_cancel_and_confirm() {
    let accounts = vec![make_account(
        "victim@example.com",
        true,
        TokenHealth::Unknown,
        vec![],
        false,
    )];
    let mut app = App::new(
        accounts,
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );

    assert_eq!(app.handle_action(Action::RequestDelete), None);
    assert!(matches!(app.mode, InputMode::ConfirmDelete { .. }));
    let prompt_text = buffer_to_text(&render_buffer_snapshot(&mut app, 100, 24));
    assert!(prompt_text.contains("Delete victim@example.com? [y/N]"));

    assert_eq!(app.handle_action(Action::ConfirmNo), None);
    assert_eq!(app.mode, InputMode::Normal);

    assert_eq!(app.handle_action(Action::RequestDelete), None);
    let cmd = app.handle_action(Action::ConfirmYes);
    assert_eq!(
        cmd,
        Some(BgCommand::DeleteAccount(
            AccountId::parse("victim@example.com").unwrap()
        ))
    );
    assert_eq!(app.mode, InputMode::Normal);
}

#[test]
fn global_refresh_requires_confirmation_when_agy_pids_running() {
    let accounts = vec![make_account(
        "dev@example.com",
        true,
        TokenHealth::Healthy {
            remaining_secs: 1800,
        },
        vec![],
        false,
    )];
    let mut app = App::new(
        accounts,
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );
    app.running_agy_pids = vec![1234, 5678];

    assert_eq!(app.handle_action(Action::RefreshAll), None);
    assert_eq!(
        app.mode,
        InputMode::ConfirmGlobalRefresh {
            running_pids: vec![1234, 5678]
        }
    );

    let modal_text = buffer_to_text(&render_buffer_snapshot(&mut app, 100, 24));
    assert!(modal_text.contains("Active agy process(es) detected"));
    assert!(modal_text.contains("1234, 5678"));

    assert_eq!(
        app.handle_action(Action::ConfirmYes),
        Some(BgCommand::RefreshAll { force_swap: true })
    );
    assert_eq!(app.mode, InputMode::Normal);
}

#[test]
fn help_overlay_toggles_cleanly() {
    let mut app = App::new(
        vec![],
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );
    app.handle_action(Action::ToggleHelp);
    assert_eq!(app.mode, InputMode::Help);

    let help_text = buffer_to_text(&render_buffer_snapshot(&mut app, 100, 24));
    assert!(help_text.contains("Keyboard Shortcuts"));
    assert!(help_text.contains("Refresh all accounts"));

    app.handle_action(Action::ToggleHelp);
    assert_eq!(app.mode, InputMode::Normal);
}

#[test]
fn windows_key_release_events_are_strictly_ignored() {
    let mode = InputMode::Normal;
    for code in [KeyCode::Enter, KeyCode::Char('j'), KeyCode::Char('d')] {
        assert_eq!(
            map_key_event(key_event(code, KeyEventKind::Release), &mode),
            None
        );
        assert_eq!(
            map_key_event(key_event(code, KeyEventKind::Repeat), &mode),
            None
        );
        assert!(map_key_event(key_event(code, KeyEventKind::Press), &mode).is_some());
    }
}

#[test]
fn switching_to_needs_reauth_account_shows_actionable_banner() {
    let accounts = vec![make_account(
        "expired@example.com",
        false,
        TokenHealth::NeedsReauth {
            reason: "invalid_grant".to_owned(),
        },
        vec![],
        false,
    )];
    let mut app = App::new(
        accounts,
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );

    assert_eq!(app.handle_action(Action::Select), None);
    let banner = app.banner.as_ref().expect("banner should be set");
    assert_eq!(banner.severity, BannerSeverity::Error);
    assert!(
        banner
            .message
            .contains("re-login required: run 'agy-switch add'")
    );

    let text = buffer_to_text(&render_buffer_snapshot(&mut app, 100, 24));
    assert!(text.contains("NEEDS RE-AUTH"));
    assert!(text.contains("re-login required"));
}

#[test]
fn ascii_no_color_mode_and_banner_expiry_work() {
    let accounts = vec![make_account(
        "cli@example.com",
        true,
        TokenHealth::Healthy {
            remaining_secs: 3000,
        },
        two_group_sample(),
        false,
    )];
    let options = TuiOptions {
        ascii: true,
        no_color: true,
        active_provider: ProviderKind::Agy,
    };
    let mut app = App::new(accounts, options, ScoringConfig::default(), fixed_now());
    let start = Instant::now();
    app.set_banner_at(BannerSeverity::Success, "Switched account", start);

    let text = buffer_to_text(&render_buffer_snapshot(&mut app, 100, 24));
    assert!(text.contains("* cli@example.com"));
    assert!(text.contains("Switched account"));

    app.tick(
        (start + BANNER_DURATION)
            .checked_sub(Duration::from_millis(10))
            .expect("valid instant"),
    );
    assert!(app.banner.is_some());
    app.tick(start + BANNER_DURATION);
    assert!(app.banner.is_none());
}

#[test]
fn filter_submit_preserves_exact_highlighted_account_index() {
    let accounts = vec![
        make_account(
            "alpha@example.com",
            true,
            TokenHealth::Unknown,
            vec![],
            false,
        ),
        make_account(
            "beta@example.com",
            false,
            TokenHealth::Unknown,
            vec![],
            false,
        ),
        make_account(
            "gamma@example.com",
            false,
            TokenHealth::Unknown,
            vec![],
            false,
        ),
    ];
    let mut app = App::new(
        accounts,
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );

    app.handle_action(Action::OpenFilter);
    app.handle_action(Action::FilterChar('g'));
    app.handle_action(Action::FilterChar('a'));
    assert_eq!(app.filtered_indices(), vec![2]);
    assert_eq!(
        app.selected_account().map(|a| a.id.as_str()),
        Some("gamma@example.com")
    );

    app.handle_action(Action::FilterSubmit);
    assert_eq!(app.mode, InputMode::Normal);
    assert_eq!(app.list_state.selected(), Some(2));
    assert_eq!(
        app.selected_account().map(|a| a.id.as_str()),
        Some("gamma@example.com")
    );
}

#[test]
fn action_error_clears_refreshing_and_state_reloaded_updates_health_and_pids() {
    let accounts = vec![
        make_account(
            "alice@example.com",
            true,
            TokenHealth::Healthy {
                remaining_secs: 3600,
            },
            vec![],
            false,
        ),
        make_account(
            "bob@example.com",
            false,
            TokenHealth::Unknown,
            vec![],
            false,
        ),
    ];
    let mut app = App::new(
        accounts,
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );

    // Move selection to bob, then start active refresh on alice.
    app.handle_action(Action::Down);
    assert_eq!(
        app.selected_account().map(|a| a.id.as_str()),
        Some("bob@example.com")
    );
    app.handle_action(Action::RefreshActive);
    assert!(app.accounts[0].is_refreshing);

    // ActionError must clear is_refreshing so the spinner never sticks.
    app.apply_event(BgEvent::ActionError {
        account_id: Some(AccountId::parse("alice@example.com").unwrap()),
        error: "refresh timed out".to_owned(),
    });
    assert!(!app.accounts[0].is_refreshing);
    assert_eq!(app.last_error.as_deref(), Some("refresh timed out"));

    // Global refresh sets all refreshing; ActionError(None) clears all.
    app.handle_action(Action::RefreshAll);
    assert!(app.accounts.iter().all(|a| a.is_refreshing));
    app.apply_event(BgEvent::ActionError {
        account_id: None,
        error: "unsupported provider".to_owned(),
    });
    assert!(app.accounts.iter().all(|a| !a.is_refreshing));

    // StateReloaded updates token_health & running_agy_pids while keeping bob selected.
    let updated_views = vec![
        make_account(
            "alice@example.com",
            true,
            TokenHealth::ExpiringSoon {
                remaining_secs: 120,
            },
            vec![],
            false,
        ),
        make_account(
            "bob@example.com",
            false,
            TokenHealth::Healthy {
                remaining_secs: 7200,
            },
            vec![],
            false,
        ),
    ];
    app.apply_event(BgEvent::StateReloaded {
        accounts: updated_views,
        running_agy_pids: vec![4242],
        message: Some((BannerSeverity::Success, "Reloaded.".to_owned())),
    });
    assert_eq!(app.running_agy_pids, vec![4242]);
    assert_eq!(
        app.accounts[0].token_health,
        TokenHealth::ExpiringSoon {
            remaining_secs: 120
        }
    );
    assert_eq!(
        app.selected_account().map(|a| a.id.as_str()),
        Some("bob@example.com")
    );
}
