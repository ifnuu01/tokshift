#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use std::time::{Duration, Instant};

use chrono::{TimeZone, Utc};
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::style::{Color, Modifier};
use tokshift::core::scoring::score_report;
use tokshift::core::{
    AccountId, AccountSource, ProviderKind, QuotaBucket, QuotaGroup, QuotaReport, QuotaWindow,
    ScoringConfig, TokenHealth,
};
use tokshift::tui::App;
use tokshift::tui::app::{
    AccountView, Action, BANNER_DURATION, BannerSeverity, BgCommand, BgEvent, InputMode,
    OrcaPaneCandidate, PROBLEM_BANNER_DURATION, TuiOptions,
};
use tokshift::tui::events::map_key_event;
use tokshift::tui::ui::{render_buffer_snapshot, status_bar_height};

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
    assert!(text.contains("tokshift add"));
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
    app.running_pids = vec![1234, 5678];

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
fn switching_to_needs_reauth_account_offers_sign_in() {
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

    let detail = buffer_to_text(&render_buffer_snapshot(&mut app, 120, 24));
    assert!(detail.contains("SIGN IN AGAIN"));
    assert!(detail.contains("press [Enter] to sign in again"));

    assert_eq!(app.handle_action(Action::Select), None);
    let banner = app.banner.as_ref().expect("banner should be set");
    assert_eq!(banner.severity, BannerSeverity::Warning);
    assert!(banner.message.contains("needs to sign in again"));
    assert_eq!(
        app.mode,
        InputMode::ConfirmAdd {
            provider: ProviderKind::Agy
        }
    );

    let text = buffer_to_text(&render_buffer_snapshot(&mut app, 100, 24));
    assert!(text.contains("agy login"));
    assert_eq!(
        app.handle_action(Action::ConfirmYes),
        Some(BgCommand::AddAccount)
    );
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
        force: false,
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

    // StateReloaded updates token_health & running_pids while keeping bob selected.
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
        running_pids: vec![4242],
        message: Some((BannerSeverity::Success, "Reloaded.".to_owned())),
    });
    assert_eq!(app.running_pids, vec![4242]);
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

fn provider_app(provider: ProviderKind, opts: TuiOptions) -> App {
    let accounts = vec![make_account(
        "alice@example.com",
        true,
        TokenHealth::Healthy {
            remaining_secs: 3600,
        },
        vec![],
        false,
    )];
    let options = TuiOptions {
        active_provider: provider,
        ..opts
    };
    App::new(accounts, options, ScoringConfig::default(), fixed_now())
}

#[test]
fn tab_and_backtab_cycle_providers_and_emit_switch_command() {
    let mode = InputMode::Normal;
    assert_eq!(
        map_key_event(key_event(KeyCode::Tab, KeyEventKind::Press), &mode),
        Some(Action::NextProvider)
    );
    assert_eq!(
        map_key_event(key_event(KeyCode::BackTab, KeyEventKind::Press), &mode),
        Some(Action::PrevProvider)
    );
    assert_eq!(
        map_key_event(key_event(KeyCode::Tab, KeyEventKind::Release), &mode),
        None
    );
    assert_eq!(
        map_key_event(key_event(KeyCode::BackTab, KeyEventKind::Release), &mode),
        None
    );

    let non_normal_modes = [
        InputMode::Filter {
            query: "a".to_owned(),
        },
        InputMode::Help,
        InputMode::ConfirmDelete {
            account_id: AccountId::parse("alice@example.com").unwrap(),
        },
    ];
    for non_normal in &non_normal_modes {
        assert_eq!(
            map_key_event(key_event(KeyCode::Tab, KeyEventKind::Press), non_normal),
            None
        );
        assert_eq!(
            map_key_event(key_event(KeyCode::BackTab, KeyEventKind::Press), non_normal),
            None
        );
    }

    let mut app = provider_app(ProviderKind::Agy, TuiOptions::default());
    let forward = [ProviderKind::Claude, ProviderKind::Codex, ProviderKind::Agy];
    for expected in forward {
        assert_eq!(
            app.handle_action(Action::NextProvider),
            Some(BgCommand::SwitchProvider(expected))
        );
        assert_eq!(app.options.active_provider, expected);
        assert!(app.accounts.is_empty());
        assert_eq!(app.running_pids, [] as [u32; 0]);
    }
    let backward = [ProviderKind::Codex, ProviderKind::Claude, ProviderKind::Agy];
    for expected in backward {
        assert_eq!(
            app.handle_action(Action::PrevProvider),
            Some(BgCommand::SwitchProvider(expected))
        );
        assert_eq!(app.options.active_provider, expected);
    }
}

#[test]
fn provider_switch_ignores_stale_events_and_selects_active_account() {
    let mut app = provider_app(ProviderKind::Agy, TuiOptions::default());
    assert_eq!(
        app.handle_action(Action::NextProvider),
        Some(BgCommand::SwitchProvider(ProviderKind::Claude))
    );

    // Stale event from previous provider must be ignored while switching.
    let stale_views = vec![make_account(
        "stale-agy@example.com",
        true,
        TokenHealth::Healthy {
            remaining_secs: 3600,
        },
        vec![],
        false,
    )];
    app.apply_event(BgEvent::StateReloaded {
        accounts: stale_views,
        running_pids: vec![123],
        message: Some((BannerSeverity::Success, "stale".to_owned())),
    });
    assert!(app.accounts.is_empty());
    assert_eq!(app.running_pids, [] as [u32; 0]);

    // Final switch event loads Claude accounts and selects the active one.
    let claude_views = vec![
        make_account(
            "bob@example.com",
            false,
            TokenHealth::Healthy {
                remaining_secs: 3600,
            },
            vec![],
            false,
        ),
        make_account(
            "alice@example.com",
            true,
            TokenHealth::Healthy {
                remaining_secs: 3600,
            },
            vec![],
            false,
        ),
    ];
    app.apply_event(BgEvent::ProviderSwitched {
        provider: ProviderKind::Claude,
        accounts: claude_views,
        running_pids: vec![99],
        message: Some((
            BannerSeverity::Info,
            "Switched to claude accounts.".to_owned(),
        )),
    });
    assert_eq!(app.accounts.len(), 2);
    assert_eq!(app.running_pids, vec![99]);
    assert_eq!(
        app.selected_account().map(|a| a.id.as_str()),
        Some("alice@example.com")
    );

    // Rapid double-Tab: Claude -> Codex -> Agy ignores intermediate Codex response.
    assert_eq!(
        app.handle_action(Action::NextProvider),
        Some(BgCommand::SwitchProvider(ProviderKind::Codex))
    );
    assert_eq!(
        app.handle_action(Action::NextProvider),
        Some(BgCommand::SwitchProvider(ProviderKind::Agy))
    );
    app.apply_event(BgEvent::ProviderSwitched {
        provider: ProviderKind::Codex,
        accounts: vec![make_account(
            "codex@example.com",
            true,
            TokenHealth::Unknown,
            vec![],
            false,
        )],
        running_pids: vec![200],
        message: None,
    });
    assert!(app.accounts.is_empty());
    assert_eq!(app.running_pids, [] as [u32; 0]);

    app.apply_event(BgEvent::ProviderSwitched {
        provider: ProviderKind::Agy,
        accounts: vec![make_account(
            "agy@example.com",
            true,
            TokenHealth::Unknown,
            vec![],
            false,
        )],
        running_pids: vec![300],
        message: None,
    });
    assert_eq!(app.accounts.len(), 1);
    assert_eq!(app.running_pids, vec![300]);
    assert_eq!(
        app.selected_account().map(|a| a.id.as_str()),
        Some("agy@example.com")
    );
}

#[test]
fn provider_switch_resets_filter_mode() {
    let mut app = provider_app(ProviderKind::Agy, TuiOptions::default());
    app.handle_action(Action::OpenFilter);
    app.handle_action(Action::FilterChar('a'));
    app.handle_action(Action::FilterSubmit);
    app.handle_action(Action::NextProvider);
    assert_eq!(app.mode, InputMode::Normal);
    assert_eq!(app.list_state.selected(), None);
}

#[test]
fn header_renders_provider_tabs_in_all_visual_modes() {
    for (ascii, no_color) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut app = provider_app(
            ProviderKind::Claude,
            TuiOptions {
                ascii,
                no_color,
                ..TuiOptions::default()
            },
        );
        let buf = render_buffer_snapshot(&mut app, 120, 20);
        let text = buffer_to_text(&buf);
        let header_row = text.lines().next().unwrap_or("");
        for tab in ["[agy]", "[claude]", "[codex]"] {
            assert!(
                header_row.contains(tab),
                "missing {tab} in header (ascii={ascii}, no_color={no_color})"
            );
        }
        assert!(
            text.contains("Tab provider"),
            "wide footer must hint Tab provider (ascii={ascii}, no_color={no_color})"
        );

        let claude_start = header_row.find("[claude]").unwrap();
        let claude_cell = &buf[(u16::try_from(claude_start).unwrap(), 0)];
        assert!(
            claude_cell.modifier.contains(Modifier::BOLD),
            "active [claude] tab must be BOLD (ascii={ascii}, no_color={no_color})"
        );
        if no_color {
            assert!(
                claude_cell.modifier.contains(Modifier::REVERSED),
                "active [claude] tab must be REVERSED in no_color mode"
            );
            assert_eq!(claude_cell.fg, Color::Reset);
        }

        for inactive in ["[agy]", "[codex]"] {
            let start = header_row.find(inactive).unwrap();
            let cell = &buf[(u16::try_from(start).unwrap(), 0)];
            assert!(
                !cell.modifier.contains(Modifier::BOLD),
                "inactive {inactive} tab must not be BOLD"
            );
            assert!(
                !cell.modifier.contains(Modifier::REVERSED),
                "inactive {inactive} tab must not be REVERSED"
            );
        }

        app.handle_action(Action::ToggleHelp);
        let help_text = buffer_to_text(&render_buffer_snapshot(&mut app, 120, 24));
        assert!(
            help_text.contains("Tab / Shift+Tab"),
            "help overlay must document Tab / Shift+Tab"
        );
    }
}

#[test]
fn header_process_badge_uses_active_provider_label() {
    for provider in [ProviderKind::Agy, ProviderKind::Claude, ProviderKind::Codex] {
        let mut app = provider_app(provider, TuiOptions::default());
        app.running_pids = vec![42];
        let text = buffer_to_text(&render_buffer_snapshot(&mut app, 120, 12));
        assert!(
            text.contains(&format!("{provider} running (1)")),
            "badge for {provider}"
        );
    }
}

#[test]
fn global_refresh_confirmation_only_for_agy() {
    for provider in [ProviderKind::Claude, ProviderKind::Codex] {
        let mut app = provider_app(provider, TuiOptions::default());
        app.running_pids = vec![7];
        assert_eq!(
            app.handle_action(Action::RefreshAll),
            Some(BgCommand::RefreshAll { force_swap: false })
        );
        assert_eq!(app.mode, InputMode::Normal);
    }
    let mut agy = provider_app(ProviderKind::Agy, TuiOptions::default());
    agy.running_pids = vec![7];
    assert_eq!(agy.handle_action(Action::RefreshAll), None);
    assert!(matches!(agy.mode, InputMode::ConfirmGlobalRefresh { .. }));
}

#[test]
fn countdown_is_not_clipped_on_standard_widths_and_tiny_is_safe() {
    let reset_long = fixed_now() + chrono::Duration::days(5) + chrono::Duration::hours(22);
    let reset_short = fixed_now() + chrono::Duration::hours(1) + chrono::Duration::minutes(6);
    let groups = vec![QuotaGroup {
        id: "gemini".to_owned(),
        name: "Gemini".to_owned(),
        description: None,
        buckets: vec![
            QuotaBucket::new(
                "wk",
                "Weekly Window",
                QuotaWindow::Weekly,
                1.0,
                Some(reset_long),
                None,
            ),
            QuotaBucket::new(
                "5h",
                "5h Window",
                QuotaWindow::FiveHour,
                0.5,
                Some(reset_short),
                None,
            ),
        ],
    }];
    for width in [90_u16, 100, 120] {
        let mut app = App::new(
            vec![make_account(
                "alice@example.com",
                true,
                TokenHealth::Healthy {
                    remaining_secs: 3600,
                },
                groups.clone(),
                false,
            )],
            TuiOptions::default(),
            ScoringConfig::default(),
            fixed_now(),
        );
        let text = buffer_to_text(&render_buffer_snapshot(&mut app, width, 24));
        assert!(
            text.lines()
                .any(|line| line.contains("Weekly Window") && line.contains("(5d 22h)")),
            "clipped or wrapped weekly countdown at width {width}:\n{text}"
        );
        assert!(
            text.lines()
                .any(|line| line.contains("5h Window") && line.contains("(1h 6m)")),
            "clipped or wrapped 5h countdown at width {width}:\n{text}"
        );
    }
    for (width, height) in [(0_u16, 0_u16), (1, 1), (5, 5), (20, 10), (40, 10)] {
        let mut app = App::new(
            vec![make_account(
                "alice@example.com",
                true,
                TokenHealth::Healthy {
                    remaining_secs: 3600,
                },
                groups.clone(),
                false,
            )],
            TuiOptions::default(),
            ScoringConfig::default(),
            fixed_now(),
        );
        let _ = render_buffer_snapshot(&mut app, width, height);
    }
}

fn render_header_row(provider: ProviderKind, email: &str, pids: Vec<u32>, width: u16) -> String {
    let accounts = vec![make_account(
        email,
        true,
        TokenHealth::Healthy {
            remaining_secs: 3600,
        },
        vec![],
        false,
    )];
    let options = TuiOptions {
        active_provider: provider,
        ..TuiOptions::default()
    };
    let mut app = App::new(accounts, options, ScoringConfig::default(), fixed_now());
    app.running_pids = pids;
    let text = buffer_to_text(&render_buffer_snapshot(&mut app, width, 24));
    text.lines().next().unwrap_or("").to_owned()
}

#[test]
fn header_truncates_long_active_email_to_keep_running_badge_visible() {
    let long_email = "very.long.developer.account.name@enterprise-organization.example.com";
    for provider in [ProviderKind::Agy, ProviderKind::Claude, ProviderKind::Codex] {
        for width in [90_u16, 100] {
            let header_row = render_header_row(provider, long_email, vec![101, 202], width);
            let expected_badge = format!("{provider} running (2)");
            assert!(
                header_row.contains(&expected_badge),
                "missing '{expected_badge}' at width {width}: {header_row:?}"
            );
            assert!(
                header_row.contains("active: "),
                "missing 'active: ' at width {width}: {header_row:?}"
            );
            assert!(
                header_row.contains('~'),
                "expected truncated email marker '~' at width {width}: {header_row:?}"
            );
            for tab in ["[agy]", "[claude]", "[codex]"] {
                assert!(
                    header_row.contains(tab),
                    "missing tab {tab} at width {width}: {header_row:?}"
                );
            }
        }

        // Short email at 90 cols fits untruncated alongside the badge.
        let short_header = render_header_row(provider, "a@b.co", vec![101], 90);
        assert!(
            short_header.contains("a@b.co"),
            "short email should fit untruncated: {short_header:?}"
        );
        assert!(
            !short_header.contains('~'),
            "short email must not be truncated: {short_header:?}"
        );
        assert!(
            short_header.contains(&format!("{provider} running (1)")),
            "missing badge with short email: {short_header:?}"
        );

        // Narrow 70-col terminal omits active tag when needed while keeping badge visible.
        let narrow_header = render_header_row(provider, long_email, vec![101], 70);
        assert!(
            narrow_header.contains(&format!("{provider} running (1)")),
            "missing badge at width 70: {narrow_header:?}"
        );
    }
}

#[test]
fn dispatch_action_rolls_back_on_full_channel_and_shows_busy_banner() {
    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel(1);
    cmd_tx
        .try_send(BgCommand::SwitchBest)
        .expect("fill channel");

    let accounts = vec![make_account(
        "alice@example.com",
        true,
        TokenHealth::Healthy {
            remaining_secs: 3600,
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

    // RefreshActive rollback clears is_refreshing.
    assert!(tokshift::tui::dispatch_action(
        &mut app,
        Action::RefreshActive,
        &cmd_tx
    ));
    assert!(!app.accounts[0].is_refreshing);
    assert_eq!(
        app.banner.as_ref().map(|b| b.severity),
        Some(BannerSeverity::Warning)
    );
    assert!(
        app.banner
            .as_ref()
            .is_some_and(|b| b.message.contains("busy"))
    );

    // NextProvider rollback restores active_provider, accounts, and selection.
    assert!(tokshift::tui::dispatch_action(
        &mut app,
        Action::NextProvider,
        &cmd_tx
    ));
    assert_eq!(app.options.active_provider, ProviderKind::Agy);
    assert_eq!(app.accounts.len(), 1);
    assert_eq!(
        app.selected_account().map(|a| a.id.as_str()),
        Some("alice@example.com")
    );

    // Once space frees up, actions succeed normally.
    let _ = cmd_rx.try_recv();
    assert!(tokshift::tui::dispatch_action(
        &mut app,
        Action::NextProvider,
        &cmd_tx
    ));
    assert_eq!(app.options.active_provider, ProviderKind::Claude);
}

#[test]
fn mid_provider_switch_ignores_account_action_keys() {
    let mut app = provider_app(ProviderKind::Agy, TuiOptions::default());
    assert_eq!(
        app.handle_action(Action::NextProvider),
        Some(BgCommand::SwitchProvider(ProviderKind::Claude))
    );

    for action in [
        Action::SwitchBest,
        Action::RefreshActive,
        Action::RefreshAll,
        Action::SyncIde,
        Action::RequestOrcaReload,
        Action::RequestAdd,
    ] {
        assert_eq!(
            app.handle_action(action),
            None,
            "{action:?} must be ignored while switching providers"
        );
        assert_eq!(app.mode, InputMode::Normal);
    }
}

#[test]
fn active_refresh_error_with_any_account_id_clears_all_refreshing_flags() {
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
            TokenHealth::Healthy {
                remaining_secs: 3600,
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
    app.accounts[0].is_refreshing = true;
    app.accounts[1].is_refreshing = true;

    app.apply_event(BgEvent::ActionError {
        account_id: Some(AccountId::parse("other@example.com").unwrap()),
        error: "quota fetch failed".to_owned(),
    });
    assert!(app.accounts.iter().all(|a| !a.is_refreshing));
}

#[test]
fn force_option_and_provider_aware_reauth_hint() {
    let make_expired = |provider: ProviderKind, force: bool| {
        let accounts = vec![make_account(
            "expired@example.com",
            false,
            TokenHealth::NeedsReauth {
                reason: "revoked".to_owned(),
            },
            vec![],
            false,
        )];
        App::new(
            accounts,
            TuiOptions {
                active_provider: provider,
                force,
                ..TuiOptions::default()
            },
            ScoringConfig::default(),
            fixed_now(),
        )
    };

    for provider in [ProviderKind::Claude, ProviderKind::Codex] {
        let mut app = make_expired(provider, false);
        assert_eq!(app.handle_action(Action::Select), None);
        assert_eq!(app.mode, InputMode::ConfirmAdd { provider });
        let modal = buffer_to_text(&render_buffer_snapshot(&mut app, 100, 24));
        assert!(
            modal.contains(&format!("sign in with `{provider}`")),
            "{modal}"
        );
    }

    let mut forced = make_expired(ProviderKind::Claude, true);
    assert_eq!(
        forced.handle_action(Action::Select),
        Some(BgCommand::SwitchAccount(
            AccountId::parse("expired@example.com").unwrap()
        ))
    );
}

#[test]
fn ctrl_and_alt_modifiers_on_char_keys_are_ignored_except_ctrl_c() {
    let mode = InputMode::Normal;
    assert_eq!(
        map_key_event(
            KeyEvent::new_with_kind(
                KeyCode::Char('c'),
                KeyModifiers::CONTROL,
                KeyEventKind::Press
            ),
            &mode
        ),
        Some(Action::Quit)
    );
    for ch in ['q', 'd', 'r', 'a', 'b', 's', 'l'] {
        assert_eq!(
            map_key_event(
                KeyEvent::new_with_kind(
                    KeyCode::Char(ch),
                    KeyModifiers::CONTROL,
                    KeyEventKind::Press
                ),
                &mode
            ),
            None,
            "Ctrl+{ch} must be ignored"
        );
        assert_eq!(
            map_key_event(
                KeyEvent::new_with_kind(KeyCode::Char(ch), KeyModifiers::ALT, KeyEventKind::Press),
                &mode
            ),
            None,
            "Alt+{ch} must be ignored"
        );
    }
    assert_eq!(
        map_key_event(
            KeyEvent::new_with_kind(KeyCode::Char('R'), KeyModifiers::SHIFT, KeyEventKind::Press),
            &mode
        ),
        Some(Action::RefreshAll)
    );
}

#[test]
fn ui_truncate_is_display_width_aware_for_cjk_and_emoji() {
    let cjk = "日本語テスト";
    let truncated_cjk = tokshift::tui::ui::truncate(cjk, 7);
    assert!(truncated_cjk.ends_with('~'));
    assert!(ratatui::text::Span::raw(truncated_cjk.as_str()).width() <= 7);

    let emoji = "🚀🔥🌟🎯";
    let truncated_emoji = tokshift::tui::ui::truncate(emoji, 5);
    assert!(truncated_emoji.ends_with('~'));
    assert!(ratatui::text::Span::raw(truncated_emoji.as_str()).width() <= 5);
}

#[test]
fn add_account_modal_flow_and_rendering_for_all_providers() {
    for (provider, expected_snippet) in [
        (ProviderKind::Agy, "agy login"),
        (ProviderKind::Claude, "active CLI session"),
        (ProviderKind::Codex, "active CLI session"),
    ] {
        let mut app = App::new(
            vec![],
            TuiOptions {
                active_provider: provider,
                ..TuiOptions::default()
            },
            ScoringConfig::default(),
            fixed_now(),
        );

        let empty = buffer_to_text(&render_buffer_snapshot(&mut app, 120, 24));
        assert!(empty.contains("Press [a] to add an account"));
        assert!(empty.contains("a add"));
        assert!(empty.contains("Tab provider"));

        let add_action = map_key_event(
            key_event(KeyCode::Char('a'), KeyEventKind::Press),
            &app.mode,
        )
        .expect("a action");
        assert_eq!(add_action, Action::RequestAdd);
        assert_eq!(app.handle_action(add_action), None);
        assert_eq!(app.mode, InputMode::ConfirmAdd { provider });

        let modal = buffer_to_text(&render_buffer_snapshot(&mut app, 100, 24));
        assert!(modal.contains("Confirm Add Account"));
        assert!(modal.contains(expected_snippet));
        if provider == ProviderKind::Agy {
            assert!(modal.contains("Backs up"));
        }
        assert!(modal.contains("[y/N]"));

        // Cancel with n
        let cancel = map_key_event(
            key_event(KeyCode::Char('n'), KeyEventKind::Press),
            &app.mode,
        )
        .expect("n action");
        assert_eq!(app.handle_action(cancel), None);
        assert_eq!(app.mode, InputMode::Normal);

        // Cancel with Esc
        app.handle_action(Action::RequestAdd);
        let esc = map_key_event(key_event(KeyCode::Esc, KeyEventKind::Press), &app.mode)
            .expect("esc action");
        assert_eq!(app.handle_action(esc), None);
        assert_eq!(app.mode, InputMode::Normal);

        // Confirm with y
        app.handle_action(Action::RequestAdd);
        let yes = map_key_event(
            key_event(KeyCode::Char('y'), KeyEventKind::Press),
            &app.mode,
        )
        .expect("y action");
        assert_eq!(app.handle_action(yes), Some(BgCommand::AddAccount));
        assert_eq!(app.mode, InputMode::Normal);
        let expected_banner = if provider == ProviderKind::Agy {
            "Finish signing in to agy in your browser...".to_owned()
        } else {
            format!("Importing active {provider} session...")
        };
        let banner = app.banner.as_ref().expect("banner should be set");
        assert_eq!(banner.severity, BannerSeverity::Info);
        assert_eq!(banner.message, expected_banner);

        // Help modal documents direct add
        app.handle_action(Action::ToggleHelp);
        let help = buffer_to_text(&render_buffer_snapshot(&mut app, 100, 24));
        assert!(help.contains("Add account [y/N]"));
    }
}

#[test]
fn orca_reload_modal_renders_clear_scope_folder_basename_and_safety_at_80x24() {
    let mut app = App::new(
        vec![],
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );
    app.apply_event(BgEvent::OrcaReloadCandidate {
        handle: "term_65488770-3b09-47a7-aa9a-e636cf15ed57".to_owned(),
        title: r"C:\Program Files\PowerShell\7\pwsh.exe".to_owned(),
        workspace_path: Some(r"C:\Users\dev\projects\tokshift".to_owned()),
        agent_identity: Some("antigravity".to_owned()),
        resume_command: "agy -c".to_owned(),
    });

    let rendered = buffer_to_text(&render_buffer_snapshot(&mut app, 80, 24));
    assert!(rendered.contains("Confirm Orca Reload"), "{rendered}");
    assert!(rendered.contains("1 pane ONLY"), "{rendered}");
    assert!(rendered.contains("antigravity"), "{rendered}");
    assert!(
        rendered.contains(r"C:\Users\dev\projects\tokshift"),
        "{rendered}"
    );
    assert!(rendered.contains("pwsh.exe"), "{rendered}");
    assert!(
        !rendered.contains(r"C:\Program Files\PowerShell\7\pwsh.exe"),
        "expected executable basename only:\n{rendered}"
    );
    assert!(
        rendered.contains("exit -> wait for shell -> run 'agy -c'"),
        "{rendered}"
    );
    assert!(rendered.contains("NOT be touched"), "{rendered}");
    assert!(rendered.contains("Proceed? [y/N]"), "{rendered}");

    // cmd.exe title reduces to basename cleanly and long folder keeps its tail.
    app.mode = InputMode::Normal;
    app.apply_event(BgEvent::OrcaReloadCandidate {
        handle: "term_cmd_1".to_owned(),
        title: r"C:\Windows\System32\cmd.exe".to_owned(),
        workspace_path: Some(
            r"C:\Users\very-long-user-name\workspaces\organization\repositories\tokshift-main-branch"
                .to_owned(),
        ),
        agent_identity: Some("antigravity".to_owned()),
        resume_command: "agy -c".to_owned(),
    });
    let cmd_rendered = buffer_to_text(&render_buffer_snapshot(&mut app, 80, 24));
    assert!(cmd_rendered.contains("cmd.exe"), "{cmd_rendered}");
    assert!(
        cmd_rendered.contains("tokshift-main-branch"),
        "{cmd_rendered}"
    );

    // Narrow viewports render without panicking.
    for (width, height) in [(40_u16, 16_u16), (20, 10)] {
        let _ = render_buffer_snapshot(&mut app, width, height);
    }
}

#[test]
fn switch_warning_banner_surfaces_via_state_reloaded_and_switch_completed() {
    let accounts = vec![
        make_account(
            "active@example.com",
            true,
            TokenHealth::Healthy {
                remaining_secs: 3600,
            },
            vec![],
            false,
        ),
        make_account(
            "legacy@example.com",
            false,
            TokenHealth::Healthy {
                remaining_secs: 3600,
            },
            vec![],
            false,
        ),
    ];
    let mut app = App::new(
        accounts.clone(),
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );

    let warn_msg = "Switched to legacy@example.com (warning: legacy non-unified agy credential; re-add via 'tokshift add')".to_owned();
    app.apply_event(BgEvent::StateReloaded {
        accounts,
        running_pids: vec![],
        message: Some((BannerSeverity::Warning, warn_msg.clone())),
    });
    let banner = app.banner.as_ref().expect("warning banner");
    assert_eq!(banner.severity, BannerSeverity::Warning);
    assert_eq!(banner.message, warn_msg);
    assert_eq!(app.last_error, None);
    let rendered = buffer_to_text(&render_buffer_snapshot(&mut app, 140, 24));
    assert!(
        rendered.contains("legacy non-unified agy credential"),
        "expected warning text in rendered status bar:\n{rendered}"
    );

    let legacy_id = AccountId::parse("legacy@example.com").unwrap();
    let fallback_msg =
        "Switched to legacy@example.com (warning: legacy non-unified agy credential)".to_owned();
    app.apply_event(BgEvent::SwitchCompleted {
        account_id: legacy_id.clone(),
        severity: BannerSeverity::Warning,
        message: fallback_msg.clone(),
    });
    assert!(
        app.accounts
            .iter()
            .find(|a| a.id == legacy_id)
            .expect("legacy account")
            .is_active
    );
    let banner = app.banner.as_ref().expect("switch completed banner");
    assert_eq!(banner.severity, BannerSeverity::Warning);
    assert_eq!(banner.message, fallback_msg);
    let rendered = buffer_to_text(&render_buffer_snapshot(&mut app, 140, 24));
    assert!(
        rendered.contains("legacy non-unified agy credential"),
        "expected warning text after SwitchCompleted:\n{rendered}"
    );
}

#[test]
fn long_warning_banner_wraps_cleanly_at_80x24_and_caps_on_tiny_heights() {
    let accounts = vec![make_account(
        "legacy.developer@example.com",
        true,
        TokenHealth::Healthy {
            remaining_secs: 3600,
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

    // No banner, filter, or confirm-delete -> 0 rows.
    assert_eq!(status_bar_height(&app, 80, 24), 0);

    // Filter and ConfirmDelete modes -> 1 row.
    app.mode = InputMode::Filter {
        query: "legacy".to_owned(),
    };
    assert_eq!(status_bar_height(&app, 80, 24), 1);
    app.mode = InputMode::ConfirmDelete {
        account_id: AccountId::parse("legacy.developer@example.com").unwrap(),
    };
    assert_eq!(status_bar_height(&app, 80, 24), 1);
    app.mode = InputMode::Normal;

    // Short banner -> 1 row.
    app.set_banner_at(BannerSeverity::Info, "Short notice", Instant::now());
    assert_eq!(status_bar_height(&app, 80, 24), 1);

    // Long warning banner (>100 chars) wraps cleanly at 80x24 without clipping.
    let warn_msg = "Switched to legacy.developer@example.com (warning: legacy non-unified agy credential; re-add via 'tokshift add')";
    assert!(warn_msg.len() > 100);
    app.set_banner_at(BannerSeverity::Warning, warn_msg, Instant::now());
    assert_eq!(status_bar_height(&app, 80, 24), 2);
    assert_eq!(status_bar_height(&app, 80, 6), 1);
    assert_eq!(status_bar_height(&app, 40, 5), 1);
    assert_eq!(status_bar_height(&app, 0, 24), 1);

    let rendered = buffer_to_text(&render_buffer_snapshot(&mut app, 80, 24));
    let normalized = rendered.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        normalized.contains("legacy non-unified agy credential"),
        "expected warning text at 80x24:\n{rendered}"
    );
    assert!(
        rendered.contains("tokshift add"),
        "expected trailing actionable text 'tokshift add' at 80x24:\n{rendered}"
    );

    // Extra-long banner (>160 chars) wraps up to 3 rows and keeps trailing action visible.
    let extra_long = "Switched to legacy.developer@example.com (warning: legacy non-unified agy credential stored in deprecated keyring entry; please migrate this account soon by running 'tokshift add')";
    assert!(extra_long.len() > 160);
    app.set_banner_at(BannerSeverity::Warning, extra_long, Instant::now());
    assert_eq!(status_bar_height(&app, 80, 24), 3);
    let rendered_long = buffer_to_text(&render_buffer_snapshot(&mut app, 80, 24));
    let normalized_long = rendered_long
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        normalized_long.contains("legacy non-unified agy credential"),
        "expected warning text in 3-row banner:\n{rendered_long}"
    );
    assert!(
        rendered_long.contains("tokshift add"),
        "expected trailing actionable text 'tokshift add' in 3-row banner:\n{rendered_long}"
    );

    // Tiny viewports render without panicking.
    app.set_banner_at(BannerSeverity::Warning, warn_msg, Instant::now());
    for (width, height) in [(80_u16, 6_u16), (40, 5), (20, 4), (10, 3), (0, 0)] {
        let _ = render_buffer_snapshot(&mut app, width, height);
    }
}

#[test]
fn narrow_normal_footer_fits_within_80_columns_without_clipping() {
    let accounts = vec![make_account(
        "footer-fit@example.com",
        true,
        TokenHealth::Healthy {
            remaining_secs: 3600,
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
    assert_eq!(app.mode, InputMode::Normal);

    let buffer = render_buffer_snapshot(&mut app, 80, 24);
    let last_row = buffer.area.height - 1;
    let footer_row: String = (0..buffer.area.width)
        .map(|x| buffer[(x, last_row)].symbol())
        .collect();

    for expected in ["Enter switch", "a add", "Tab", "? help", "q quit"] {
        assert!(
            footer_row.contains(expected),
            "expected narrow 80-col footer to contain {expected:?} without clipping, got: {footer_row:?}"
        );
    }
    assert!(
        footer_row.trim_end().ends_with("q quit"),
        "expected narrow 80-col footer to end cleanly with q quit, got: {footer_row:?}"
    );

    // Wide 120-col footer also fits completely without clipping.
    let wide_buffer = render_buffer_snapshot(&mut app, 120, 24);
    let wide_last_row = wide_buffer.area.height - 1;
    let wide_footer: String = (0..wide_buffer.area.width)
        .map(|x| wide_buffer[(x, wide_last_row)].symbol())
        .collect();
    assert!(
        wide_footer.contains("Tab provider") && wide_footer.trim_end().ends_with("q quit"),
        "expected wide 120-col footer to fit completely, got: {wide_footer:?}"
    );
}

fn sample_orca_candidates() -> Vec<OrcaPaneCandidate> {
    vec![
        OrcaPaneCandidate {
            handle: "term_07081234-aaaa-4bbb-8ccc-111111111111".to_owned(),
            title: r"C:\Program Files\WindowsApps\Microsoft.PowerShell_7.5.2.0_x64__8wekyb3d8bbwe\pwsh.exe"
                .to_owned(),
            workspace_path: Some(r"C:\Users\dev\orca\workspaces\Script".to_owned()),
            branch: Some("refs/heads/main".to_owned()),
            agent_identity: Some("antigravity".to_owned()),
        },
        OrcaPaneCandidate {
            handle: "term_7007abcd-dddd-4eee-8fff-222222222222".to_owned(),
            title: "Groople Project Context Introduction".to_owned(),
            workspace_path: Some(r"C:\Users\dev\projects\Groople-Brain".to_owned()),
            branch: Some("refs/heads/main".to_owned()),
            agent_identity: Some("antigravity".to_owned()),
        },
    ]
}

#[test]
fn orca_reload_candidates_empty_warns_and_single_opens_confirm_directly() {
    let mut app = App::new(
        vec![],
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );

    // 0 candidates -> warning banner, stays in Normal.
    app.apply_event(BgEvent::OrcaReloadCandidates {
        candidates: vec![],
        resume_command: "agy -c".to_owned(),
    });
    assert_eq!(app.mode, InputMode::Normal);
    let banner = app.banner.as_ref().expect("warning banner");
    assert_eq!(banner.severity, BannerSeverity::Warning);
    assert_eq!(banner.message, "No live agy agent pane found in Orca.");

    // 1 candidate -> goes straight to ConfirmOrcaReload (fast 1-key confirmation).
    let single = sample_orca_candidates().remove(0);
    let expected_handle = single.handle.clone();
    app.apply_event(BgEvent::OrcaReloadCandidates {
        candidates: vec![single],
        resume_command: "agy -c".to_owned(),
    });
    assert!(app.banner.is_none());
    match &app.mode {
        InputMode::ConfirmOrcaReload {
            handle,
            resume_command,
            ..
        } => {
            assert_eq!(handle, &expected_handle);
            assert_eq!(resume_command, "agy -c");
        }
        other => panic!("expected ConfirmOrcaReload for single candidate, got {other:?}"),
    }
}

#[test]
fn orca_pane_picker_navigation_selection_confirm_and_cancel_flow() {
    let mut app = App::new(
        vec![],
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );
    let candidates = sample_orca_candidates();
    let groople_handle = candidates[1].handle.clone();

    app.apply_event(BgEvent::OrcaReloadCandidates {
        candidates: candidates.clone(),
        resume_command: "agy -c".to_owned(),
    });
    assert!(matches!(
        app.mode,
        InputMode::SelectOrcaPane { selected: 0, .. }
    ));

    // Up at top clamps to 0.
    let up = map_key_event(
        key_event(KeyCode::Char('k'), KeyEventKind::Press),
        &app.mode,
    )
    .expect("k maps to Up");
    assert_eq!(up, Action::Up);
    assert_eq!(app.handle_action(up), None);
    assert!(matches!(
        app.mode,
        InputMode::SelectOrcaPane { selected: 0, .. }
    ));

    // Down moves to index 1 (Groople-Brain) and clamps on extra Down.
    let down = map_key_event(
        key_event(KeyCode::Char('j'), KeyEventKind::Press),
        &app.mode,
    )
    .expect("j maps to Down");
    assert_eq!(down, Action::Down);
    assert_eq!(app.handle_action(down), None);
    assert!(matches!(
        app.mode,
        InputMode::SelectOrcaPane { selected: 1, .. }
    ));
    let arrow_down = map_key_event(key_event(KeyCode::Down, KeyEventKind::Press), &app.mode)
        .expect("Down arrow");
    assert_eq!(app.handle_action(arrow_down), None);
    assert!(matches!(
        app.mode,
        InputMode::SelectOrcaPane { selected: 1, .. }
    ));

    // Enter transitions to ConfirmOrcaReload for Groople-Brain.
    let enter = map_key_event(key_event(KeyCode::Enter, KeyEventKind::Press), &app.mode)
        .expect("Enter maps to Select");
    assert_eq!(enter, Action::Select);
    assert_eq!(app.handle_action(enter), None);
    match &app.mode {
        InputMode::ConfirmOrcaReload {
            handle,
            title,
            workspace_path,
            resume_command,
            ..
        } => {
            assert_eq!(handle, &groople_handle);
            assert_eq!(title, "Groople Project Context Introduction");
            assert_eq!(
                workspace_path.as_deref(),
                Some(r"C:\Users\dev\projects\Groople-Brain")
            );
            assert_eq!(resume_command, "agy -c");
        }
        other => panic!("expected ConfirmOrcaReload, got {other:?}"),
    }

    // Pressing y emits ConfirmOrcaReload with that exact handle.
    let yes = map_key_event(
        key_event(KeyCode::Char('y'), KeyEventKind::Press),
        &app.mode,
    )
    .expect("y maps to ConfirmYes");
    assert_eq!(
        app.handle_action(yes),
        Some(BgCommand::ConfirmOrcaReload {
            handle: groople_handle,
        })
    );
    assert_eq!(app.mode, InputMode::Normal);

    // Re-open picker and cancel with Esc and q.
    for cancel_key in [KeyCode::Esc, KeyCode::Char('q')] {
        app.apply_event(BgEvent::OrcaReloadCandidates {
            candidates: candidates.clone(),
            resume_command: "agy -c".to_owned(),
        });
        assert!(matches!(app.mode, InputMode::SelectOrcaPane { .. }));
        let cancel_action =
            map_key_event(key_event(cancel_key, KeyEventKind::Press), &app.mode).expect("cancel");
        assert_eq!(cancel_action, Action::ConfirmNo);
        assert_eq!(app.handle_action(cancel_action), None);
        assert_eq!(app.mode, InputMode::Normal);
        let banner = app.banner.as_ref().expect("cancel banner");
        assert_eq!(banner.severity, BannerSeverity::Info);
        assert_eq!(banner.message, "Orca pane reload cancelled.");
    }
}

#[test]
fn orca_pane_picker_snapshots_render_cleanly_at_80x24_120x24_and_tiny_40x12() {
    let mut app = App::new(
        vec![],
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );
    app.apply_event(BgEvent::OrcaReloadCandidates {
        candidates: sample_orca_candidates(),
        resume_command: "agy -c".to_owned(),
    });

    for (width, height) in [(80_u16, 24_u16), (120, 24)] {
        let buffer = render_buffer_snapshot(&mut app, width, height);
        let rendered = buffer_to_text(&buffer);
        assert!(
            rendered.contains("Select Orca Pane to Reload"),
            "missing modal title at {width}x{height}:\n{rendered}"
        );
        assert!(
            rendered.contains("Choose 1 live pane ONLY"),
            "missing subtitle at {width}x{height}:\n{rendered}"
        );
        assert!(
            rendered.contains("▶") && rendered.contains("Script") && rendered.contains("[main]"),
            "missing Script row at {width}x{height}:\n{rendered}"
        );
        assert!(
            rendered.contains("Groople-Brain"),
            "missing Groople-Brain row at {width}x{height}:\n{rendered}"
        );
        assert!(
            rendered.contains("Groople Project"),
            "missing descriptive title for Groople-Brain at {width}x{height}:\n{rendered}"
        );
        assert!(
            !rendered.contains(r"C:\Program Files\WindowsApps"),
            "must never leak raw WindowsApps exe path at {width}x{height}:\n{rendered}"
        );
        let last_row = buffer.area.height - 1;
        let footer_row: String = (0..buffer.area.width)
            .map(|x| buffer[(x, last_row)].symbol())
            .collect();
        assert!(
            footer_row.contains("j/k move  Enter select  Esc cancel"),
            "unexpected footer at {width}x{height}: {footer_row:?}"
        );
    }

    // ASCII mode uses '>' selection marker instead of '▶'.
    app.options.ascii = true;
    let ascii_rendered = buffer_to_text(&render_buffer_snapshot(&mut app, 80, 24));
    assert!(ascii_rendered.contains("> Script"), "{ascii_rendered}");
    assert!(!ascii_rendered.contains('▶'), "{ascii_rendered}");
    app.options.ascii = false;

    // Tiny 40x12 viewport renders cleanly without panic or leaking raw paths.
    let tiny_rendered = buffer_to_text(&render_buffer_snapshot(&mut app, 40, 12));
    assert!(tiny_rendered.contains("Script"), "{tiny_rendered}");
    assert!(tiny_rendered.contains("Groople-Brain"), "{tiny_rendered}");
    assert!(
        !tiny_rendered.contains(r"C:\Program Files\WindowsApps"),
        "{tiny_rendered}"
    );
    let tiny_buf = render_buffer_snapshot(&mut app, 40, 12);
    let tiny_footer: String = (0..tiny_buf.area.width)
        .map(|x| tiny_buf[(x, tiny_buf.area.height - 1)].symbol())
        .collect();
    assert!(
        tiny_footer.contains("j/k move  Enter select  Esc cancel"),
        "unexpected tiny footer: {tiny_footer:?}"
    );

    // Extreme tiny viewports never panic.
    for (w, h) in [(20_u16, 8_u16), (10, 4), (0, 0)] {
        let _ = render_buffer_snapshot(&mut app, w, h);
    }

    // Many candidates (>10) scroll cleanly when navigating to the bottom.
    let many: Vec<OrcaPaneCandidate> = (0..14)
        .map(|i| OrcaPaneCandidate {
            handle: format!("term_pane_{i:02}"),
            title: format!("Session {i:02}"),
            workspace_path: Some(format!(r"C:\work\Proj-{i:02}")),
            branch: Some("refs/heads/dev".to_owned()),
            agent_identity: Some("antigravity".to_owned()),
        })
        .collect();
    app.mode = InputMode::Normal;
    app.apply_event(BgEvent::OrcaReloadCandidates {
        candidates: many,
        resume_command: "agy -c".to_owned(),
    });
    for _ in 0..13 {
        app.handle_action(Action::Down);
    }
    let scrolled = buffer_to_text(&render_buffer_snapshot(&mut app, 80, 24));
    assert!(
        scrolled.contains("Proj-13") && scrolled.contains("14/14"),
        "expected scrolled window to display last pane:\n{scrolled}"
    );
}

fn two_healthy_accounts() -> Vec<AccountView> {
    ["first@example.com", "second@example.com"]
        .map(|id| {
            make_account(
                id,
                id.starts_with("first"),
                TokenHealth::Healthy {
                    remaining_secs: 3000,
                },
                two_group_sample(),
                false,
            )
        })
        .into()
}

#[test]
fn switching_shows_progress_until_the_result_arrives() {
    let mut app = App::new(
        two_healthy_accounts(),
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );
    app.handle_action(Action::Down);
    assert!(matches!(
        app.handle_action(Action::Select),
        Some(BgCommand::SwitchAccount(_))
    ));

    app.tick(Instant::now() + BANNER_DURATION * 3);
    let progress = app.banner.as_ref().expect("progress stays visible");
    assert_eq!(progress.message, "Switching to second@example.com...");

    app.apply_event(BgEvent::StateReloaded {
        accounts: two_healthy_accounts(),
        running_pids: Vec::new(),
        message: None,
    });
    assert_eq!(app.banner, None);
}

#[test]
fn problems_stay_on_screen_longer_than_successes() {
    let mut app = App::new(
        Vec::new(),
        TuiOptions::default(),
        ScoringConfig::default(),
        fixed_now(),
    );
    let start = Instant::now();
    app.set_banner_at(BannerSeverity::Error, "Switch failed", start);
    app.tick(start + BANNER_DURATION);
    assert!(app.banner.is_some());
    app.tick(start + PROBLEM_BANNER_DURATION);
    assert!(app.banner.is_none());
}

#[test]
fn account_list_shows_the_numbers_used_on_the_command_line() {
    let options = TuiOptions {
        ascii: true,
        ..TuiOptions::default()
    };
    let mut app = App::new(
        two_healthy_accounts(),
        options,
        ScoringConfig::default(),
        fixed_now(),
    );
    app.mode = InputMode::Filter {
        query: "second".to_owned(),
    };

    let text = buffer_to_text(&render_buffer_snapshot(&mut app, 120, 24));
    assert!(text.contains("2 o second@example.com"), "{text}");
}

#[test]
fn claude_in_orca_explains_where_to_sign_in_and_skips_ide_sync() {
    let mut app = App::new(
        Vec::new(),
        TuiOptions {
            active_provider: ProviderKind::Claude,
            ..TuiOptions::default()
        },
        ScoringConfig::default(),
        fixed_now(),
    );
    app.claude_managed_by_orca = true;

    assert_eq!(app.handle_action(Action::SyncIde), None);
    app.handle_action(Action::RequestAdd);
    let text = buffer_to_text(&render_buffer_snapshot(&mut app, 100, 24));
    assert!(text.contains("orca account add --agent claude"), "{text}");
}
