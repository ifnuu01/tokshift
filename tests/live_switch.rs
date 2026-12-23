#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use assert_cmd::Command;
use chrono::{TimeZone, Utc};
use predicates::str::contains;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use serde_json::json;
use tempfile::TempDir;
use tokshift::core::live_switch::{
    DEFAULT_ORCA_RELOAD_DELAY, LiveSwitchOptions, OrcaReloadOptions, OrcaReloadOutcome,
    ServerReloadOutcome, ServerReloader, ServerRestartMode, ServerStatus, build_resume_command,
    coordinate_live_switch, format_provider_resume_shell_command, is_safe_interactive_target,
    list_orca_candidates_for_provider, parse_server_status, reload_orca_pane, select_orca_target,
    select_orca_target_for_provider, validate_conversation_id,
};
use tokshift::core::{AppError, ProviderKind, ScoringConfig};
use tokshift::infra::orca::{OrcaClient, OrcaTerminal, parse_terminal_list_json};
use tokshift::tui::App;
use tokshift::tui::app::{Action, BgCommand, BgEvent, InputMode, TuiOptions};
use tokshift::tui::events::map_key_event;
use tokshift::tui::ui::render_buffer_snapshot;

const TEST_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct MockServerReloader {
    status_result: Result<ServerStatus, String>,
    restart_error: Option<String>,
    status_calls: Mutex<usize>,
    restart_calls: Mutex<Vec<ServerRestartMode>>,
}

impl MockServerReloader {
    fn inactive() -> Self {
        Self {
            status_result: Ok(ServerStatus::Inactive),
            restart_error: None,
            status_calls: Mutex::new(0),
            restart_calls: Mutex::new(Vec::new()),
        }
    }

    fn active(active_turns: Option<usize>) -> Self {
        Self {
            status_result: Ok(ServerStatus::Active { active_turns }),
            restart_error: None,
            status_calls: Mutex::new(0),
            restart_calls: Mutex::new(Vec::new()),
        }
    }

    fn active_failing_restart(msg: &str) -> Self {
        Self {
            status_result: Ok(ServerStatus::Active {
                active_turns: Some(1),
            }),
            restart_error: Some(msg.to_owned()),
            status_calls: Mutex::new(0),
            restart_calls: Mutex::new(Vec::new()),
        }
    }

    fn status_error(msg: &str) -> Self {
        Self {
            status_result: Err(msg.to_owned()),
            restart_error: None,
            status_calls: Mutex::new(0),
            restart_calls: Mutex::new(Vec::new()),
        }
    }
}

impl ServerReloader for MockServerReloader {
    fn status(&self) -> Result<ServerStatus, AppError> {
        *self.status_calls.lock().unwrap() += 1;
        self.status_result.clone().map_err(AppError::Transient)
    }

    fn restart(&self, mode: ServerRestartMode) -> Result<(), AppError> {
        self.restart_calls.lock().unwrap().push(mode);
        match &self.restart_error {
            Some(msg) => Err(AppError::Transient(msg.clone())),
            None => Ok(()),
        }
    }
}

struct MockOrcaClient {
    terminals: Vec<OrcaTerminal>,
    list_calls: Mutex<usize>,
    sent: Mutex<Vec<(String, String)>>,
}

impl MockOrcaClient {
    fn with_terminals(terminals: Vec<OrcaTerminal>) -> Self {
        Self {
            terminals,
            list_calls: Mutex::new(0),
            sent: Mutex::new(Vec::new()),
        }
    }
}

impl OrcaClient for MockOrcaClient {
    fn list_terminals(&self) -> Result<Vec<OrcaTerminal>, AppError> {
        *self.list_calls.lock().unwrap() += 1;
        Ok(self.terminals.clone())
    }

    fn send_command(&self, handle: &str, text: &str) -> Result<(), AppError> {
        self.sent
            .lock()
            .unwrap()
            .push((handle.to_owned(), text.to_owned()));
        Ok(())
    }
}

fn interactive_terminal(handle: &str, title: &str, workspace: &str) -> OrcaTerminal {
    OrcaTerminal {
        handle: handle.to_owned(),
        title: title.to_owned(),
        role: None,
        workspace_path: Some(workspace.to_owned()),
        branch: Some("refs/heads/main".to_owned()),
        agent_identity: Some("antigravity".to_owned()),
        verdict: Some("live".to_owned()),
        connected: Some(true),
        writable: Some(true),
        orphaned: false,
        preview: None,
        metadata: None,
    }
}

fn cli_cmd(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("tokshift").unwrap();
    cmd.env("TOKSHIFT_VAULT_PATH", dir.join("vault.v3.enc"))
        .env("TOKSHIFT_CONFIG_PATH", dir.join("config.toml"))
        .env("TOKSHIFT_CACHE_PATH", dir.join("quota_cache.json"))
        .env("TOKSHIFT_EVENT_PATH", dir.join("active_switch.json"))
        .env("TOKSHIFT_KEY_HEX", TEST_KEY_HEX);
    cmd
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

fn press_key(code: KeyCode) -> KeyEvent {
    KeyEvent::new_with_kind(code, KeyModifiers::NONE, KeyEventKind::Press)
}

#[test]
fn mode1_inactive_server_is_skipped_cleanly() {
    let server = MockServerReloader::inactive();
    let orca = MockOrcaClient::with_terminals(vec![]);
    let opts = LiveSwitchOptions {
        orca_delay: Duration::ZERO,
        ..LiveSwitchOptions::default()
    };

    let report = coordinate_live_switch(ProviderKind::Agy, &opts, &server, &orca).unwrap();
    assert_eq!(
        report.server_reload,
        Some(ServerReloadOutcome::SkippedInactive)
    );
    assert_eq!(*server.status_calls.lock().unwrap(), 1);
    assert!(server.restart_calls.lock().unwrap().is_empty());
}

#[test]
fn mode1_active_server_uses_wait_default_and_force_when_requested() {
    let orca = MockOrcaClient::with_terminals(vec![]);

    let wait_server = MockServerReloader::active(Some(2));
    let wait_opts = LiveSwitchOptions {
        force_server_restart: false,
        orca_delay: Duration::ZERO,
        ..LiveSwitchOptions::default()
    };
    let wait_report =
        coordinate_live_switch(ProviderKind::Agy, &wait_opts, &wait_server, &orca).unwrap();
    assert_eq!(
        wait_report.server_reload,
        Some(ServerReloadOutcome::Reloaded { forced: false })
    );
    assert_eq!(
        *wait_server.restart_calls.lock().unwrap(),
        vec![ServerRestartMode::Wait]
    );

    let force_server = MockServerReloader::active(Some(1));
    let force_opts = LiveSwitchOptions {
        force_server_restart: true,
        orca_delay: Duration::ZERO,
        ..LiveSwitchOptions::default()
    };
    let force_report =
        coordinate_live_switch(ProviderKind::Agy, &force_opts, &force_server, &orca).unwrap();
    assert_eq!(
        force_report.server_reload,
        Some(ServerReloadOutcome::Reloaded { forced: true })
    );
    assert_eq!(
        *force_server.restart_calls.lock().unwrap(),
        vec![ServerRestartMode::Force]
    );
}

#[test]
fn mode1_no_reload_server_skips_status_and_restart() {
    let server = MockServerReloader::active(None);
    let orca = MockOrcaClient::with_terminals(vec![]);
    let opts = LiveSwitchOptions {
        no_reload_server: true,
        orca_delay: Duration::ZERO,
        ..LiveSwitchOptions::default()
    };

    let report = coordinate_live_switch(ProviderKind::Agy, &opts, &server, &orca).unwrap();
    assert_eq!(
        report.server_reload,
        Some(ServerReloadOutcome::SkippedDisabled)
    );
    assert_eq!(*server.status_calls.lock().unwrap(), 0);
    assert!(server.restart_calls.lock().unwrap().is_empty());
}

#[test]
fn mode1_server_failure_never_fails_coordinate_live_switch() {
    let orca = MockOrcaClient::with_terminals(vec![]);
    let opts = LiveSwitchOptions {
        orca_delay: Duration::ZERO,
        ..LiveSwitchOptions::default()
    };

    let restart_fail = MockServerReloader::active_failing_restart("restart timed out");
    let report = coordinate_live_switch(ProviderKind::Agy, &opts, &restart_fail, &orca).unwrap();
    assert!(matches!(
        report.server_reload,
        Some(ServerReloadOutcome::Failed(ref msg)) if msg.contains("restart timed out")
    ));

    let status_fail = MockServerReloader::status_error("ipc unavailable");
    let status_report =
        coordinate_live_switch(ProviderKind::Agy, &opts, &status_fail, &orca).unwrap();
    assert!(matches!(
        status_report.server_reload,
        Some(ServerReloadOutcome::Failed(ref msg)) if msg.contains("ipc unavailable")
    ));
}

#[test]
fn mode1_parse_server_status_variants() {
    assert_eq!(
        parse_server_status("Status: inactive\n", ""),
        ServerStatus::Inactive
    );
    assert_eq!(
        parse_server_status("\u{FEFF}Status: active\nActive turns: 3\n", ""),
        ServerStatus::Active {
            active_turns: Some(3)
        }
    );
    assert_eq!(
        parse_server_status("Status: running", ""),
        ServerStatus::Active { active_turns: None }
    );
    assert_eq!(
        parse_server_status("weird banner", ""),
        ServerStatus::Unknown("weird banner".to_owned())
    );
}

#[test]
fn mode2_build_resume_command_for_all_providers() {
    assert_eq!(
        build_resume_command(ProviderKind::Agy, None).unwrap(),
        vec!["-c"]
    );
    assert_eq!(
        build_resume_command(ProviderKind::Agy, Some("conv-123")).unwrap(),
        vec!["--conversation", "conv-123"]
    );
    assert_eq!(
        build_resume_command(ProviderKind::Claude, None).unwrap(),
        vec!["--continue"]
    );
    assert_eq!(
        build_resume_command(ProviderKind::Claude, Some("sess-456")).unwrap(),
        vec!["--resume", "sess-456"]
    );
    assert_eq!(
        build_resume_command(ProviderKind::Codex, None).unwrap(),
        vec!["resume", "--last"]
    );
    assert_eq!(
        build_resume_command(ProviderKind::Codex, Some("thr-789")).unwrap(),
        vec!["resume", "thr-789"]
    );
}

#[test]
fn mode2_conversation_id_rejects_empty_and_control_chars() {
    for bad in [
        "",
        "   \t  ",
        "abc\ndef",
        "abc\rdef",
        "abc\0def",
        "abc\x1bdef",
    ] {
        assert!(
            validate_conversation_id(bad).is_err(),
            "expected invalid conversation id for {bad:?}"
        );
        assert!(
            build_resume_command(ProviderKind::Agy, Some(bad)).is_err(),
            "expected build_resume_command to reject {bad:?}"
        );
    }

    assert!(format_provider_resume_shell_command(ProviderKind::Agy, Some("id;whoami")).is_err());
    assert_eq!(
        format_provider_resume_shell_command(ProviderKind::Agy, Some("conv_123-abc")).unwrap(),
        "agy --conversation conv_123-abc"
    );
}

#[test]
fn mode3_orca_json_strips_utf8_bom() {
    let payload = format!(
        "\u{FEFF}{}",
        json!({
            "id": "req-1",
            "ok": true,
            "result": {
                "terminals": [{
                    "handle": "term_abc-123",
                    "title": "Main shell",
                    "worktreePath": "C:/repo/app",
                    "branch": "refs/heads/main",
                    "connected": true,
                    "writable": true,
                    "orphaned": false,
                    "verdict": "live"
                }]
            }
        })
    );

    let parsed = parse_terminal_list_json(&payload).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].handle, "term_abc-123");
    assert_eq!(parsed[0].workspace_path.as_deref(), Some("C:/repo/app"));

    let flat = format!(
        "\u{FEFF}{}",
        json!({
            "terminals": [{ "handle": "term_flat", "title": "Dev" }]
        })
    );
    let parsed_flat = parse_terminal_list_json(&flat).unwrap();
    assert_eq!(parsed_flat[0].handle, "term_flat");
}

#[test]
fn mode3_is_safe_interactive_target_excludes_caller_and_agents_and_prefers_workspace() {
    let caller = interactive_terminal("term_caller", "Interactive Shell", "C:/repo/main");
    let worker = interactive_terminal("term_worker", "Worker Pane", "C:/repo/main");
    let orchestrator = interactive_terminal("term_orch", "Orchestrator", "C:/repo/main");
    let ticket_ws = interactive_terminal(
        "term_tkt",
        "Dev",
        "C:/Users/dev/orca/workspaces/Script/ticket-32-live",
    );
    let mut role_subagent = interactive_terminal("term_sub", "Shell", "C:/repo/main");
    role_subagent.role = Some("subagent".to_owned());
    let mut meta_dispatch = interactive_terminal("term_disp", "Shell", "C:/repo/main");
    meta_dispatch.metadata = Some(json!({ "kind": "dispatch-pane" }));
    let other_ws = interactive_terminal("term_other", "Shell", "C:/repo/other");
    let matching_ws = interactive_terminal("term_target", "Interactive CLI", "C:/repo/main");

    assert!(!is_safe_interactive_target(&caller, Some("term_caller")));
    assert!(!is_safe_interactive_target(&worker, Some("term_caller")));
    assert!(!is_safe_interactive_target(
        &orchestrator,
        Some("term_caller")
    ));
    assert!(!is_safe_interactive_target(&ticket_ws, Some("term_caller")));
    assert!(!is_safe_interactive_target(
        &role_subagent,
        Some("term_caller")
    ));
    assert!(!is_safe_interactive_target(
        &meta_dispatch,
        Some("term_caller")
    ));
    assert!(is_safe_interactive_target(&other_ws, Some("term_caller")));
    assert!(is_safe_interactive_target(
        &matching_ws,
        Some("term_caller")
    ));

    let all = vec![
        caller,
        worker,
        orchestrator,
        ticket_ws,
        role_subagent,
        meta_dispatch,
        other_ws,
        matching_ws,
    ];
    let selected =
        select_orca_target(&all, Some("term_caller"), Some(Path::new("C:/repo/main"))).unwrap();
    assert_eq!(selected.handle, "term_target");
}

#[test]
fn mode3_ambiguous_panes_error_listing_handles_without_sending() {
    let client = MockOrcaClient::with_terminals(vec![
        interactive_terminal("term_one", "First CLI", "C:/repo/main"),
        interactive_terminal("term_two", "Second CLI", "C:/repo/main"),
    ]);

    let err = reload_orca_pane(
        &client,
        &OrcaReloadOptions {
            provider: ProviderKind::Agy,
            conversation_id: None,
            explicit_handle: None,
            caller_handle: Some("term_caller"),
            current_workspace: Some(Path::new("C:/repo/main")),
            delay: Duration::ZERO,
        },
    )
    .unwrap_err();

    let message = err.to_string();
    assert!(matches!(err, AppError::InvalidInput(_)));
    assert!(message.contains("term_one"));
    assert!(message.contains("term_two"));
    assert!(client.sent.lock().unwrap().is_empty());
}

#[test]
fn mode3_confirmed_reload_sends_exact_exit_then_resume_sequence() {
    let cases = [
        (ProviderKind::Agy, None, "agy -c"),
        (
            ProviderKind::Agy,
            Some("conv-42"),
            "agy --conversation conv-42",
        ),
        (ProviderKind::Claude, None, "claude --continue"),
        (
            ProviderKind::Codex,
            Some("thread-9"),
            "codex resume thread-9",
        ),
    ];

    for (provider, conv_id, expected_resume) in cases {
        let client = MockOrcaClient::with_terminals(vec![interactive_terminal(
            "term_live_1",
            "User Shell",
            "C:/repo/main",
        )]);
        let outcome = reload_orca_pane(
            &client,
            &OrcaReloadOptions {
                provider,
                conversation_id: conv_id,
                explicit_handle: Some("term_live_1"),
                caller_handle: None,
                current_workspace: None,
                delay: Duration::ZERO,
            },
        )
        .unwrap();

        assert_eq!(
            outcome,
            OrcaReloadOutcome::Reloaded {
                handle: "term_live_1".to_owned(),
                resume_command: expected_resume.to_owned(),
            }
        );
        assert_eq!(
            *client.sent.lock().unwrap(),
            vec![
                ("term_live_1".to_owned(), "/exit".to_owned()),
                ("term_live_1".to_owned(), expected_resume.to_owned()),
            ]
        );
    }
}

#[test]
fn mode3_invalid_orca_terminal_handle_rejected_before_client_call() {
    for bad in ["", "term;rm -rf /", "../bad", "term with space", "term\n1"] {
        let client = MockOrcaClient::with_terminals(vec![]);
        let err = reload_orca_pane(
            &client,
            &OrcaReloadOptions {
                provider: ProviderKind::Agy,
                conversation_id: None,
                explicit_handle: Some(bad),
                caller_handle: None,
                current_workspace: None,
                delay: Duration::ZERO,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, AppError::InvalidInput(_)),
            "expected InvalidInput for handle {bad:?}, got {err:?}"
        );
        assert_eq!(*client.list_calls.lock().unwrap(), 0);
        assert!(client.sent.lock().unwrap().is_empty());
    }
}

#[test]
fn cli_exposes_live_switch_flags_and_rejects_invalid_inputs() {
    let dir = TempDir::new().unwrap();

    cli_cmd(dir.path())
        .arg("--help")
        .assert()
        .success()
        .stdout(contains("run"));

    cli_cmd(dir.path())
        .args(["switch", "--help"])
        .assert()
        .success()
        .stdout(contains("--no-reload-server"))
        .stdout(contains("--resume"))
        .stdout(contains("--conversation"))
        .stdout(contains("--reload-orca"))
        .stdout(contains("--orca-terminal"));

    cli_cmd(dir.path())
        .args(["switch", "1", "--conversation", "bad\nid"])
        .assert()
        .failure()
        .stderr(contains("control characters"));

    cli_cmd(dir.path())
        .args([
            "switch",
            "1",
            "--reload-orca",
            "--orca-terminal",
            "bad;handle",
        ])
        .assert()
        .failure()
        .stderr(contains("invalid orca terminal handle"));
}

#[test]
fn tui_l_shortcut_probes_and_requires_confirmation_before_reload() {
    let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
    let mut app = App::new(vec![], TuiOptions::default(), ScoringConfig::default(), now);

    let action = map_key_event(press_key(KeyCode::Char('l')), &app.mode).expect("l action");
    assert_eq!(action, Action::RequestOrcaReload);
    assert_eq!(app.handle_action(action), Some(BgCommand::ProbeOrcaReload));
    assert_eq!(app.mode, InputMode::Normal);

    app.apply_event(BgEvent::OrcaReloadCandidate {
        handle: "term_user_1".to_owned(),
        title: "Interactive Dev".to_owned(),
        workspace_path: Some("C:/repo/main".to_owned()),
        agent_identity: Some("antigravity".to_owned()),
        resume_command: "agy -c".to_owned(),
    });
    assert!(matches!(app.mode, InputMode::ConfirmOrcaReload { .. }));

    let modal_text = buffer_to_text(&render_buffer_snapshot(&mut app, 100, 24));
    assert!(modal_text.contains("Confirm Orca Reload"));
    assert!(modal_text.contains("term_user_1"));
    assert!(modal_text.contains("agy -c"));
    assert!(modal_text.contains("[y/N]"));

    let cancel = map_key_event(press_key(KeyCode::Char('n')), &app.mode).expect("cancel");
    assert_eq!(app.handle_action(cancel), None);
    assert_eq!(app.mode, InputMode::Normal);

    app.apply_event(BgEvent::OrcaReloadCandidate {
        handle: "term_user_1".to_owned(),
        title: "Interactive Dev".to_owned(),
        workspace_path: Some("C:/repo/main".to_owned()),
        agent_identity: Some("antigravity".to_owned()),
        resume_command: "agy -c".to_owned(),
    });
    let confirm = map_key_event(press_key(KeyCode::Char('y')), &app.mode).expect("confirm");
    assert_eq!(
        app.handle_action(confirm),
        Some(BgCommand::ConfirmOrcaReload {
            handle: "term_user_1".to_owned(),
        })
    );
    assert_eq!(app.mode, InputMode::Normal);
}

#[test]
fn mode2_conversation_id_rejects_leading_dash_and_at() {
    for bad in ["-c", "--help", "-123", "@file", "@@token"] {
        assert!(
            validate_conversation_id(bad).is_err(),
            "expected validate_conversation_id to reject {bad:?}"
        );
        assert!(
            format_provider_resume_shell_command(ProviderKind::Agy, Some(bad)).is_err(),
            "expected format_provider_resume_shell_command to reject {bad:?}"
        );
    }
}

#[test]
fn mode3_is_safe_interactive_target_rejects_forbidden_agent_identity() {
    let mut worker_agent = interactive_terminal("term_w", "Dev Shell", "C:/repo/main");
    worker_agent.agent_identity = Some("worker-claude".to_owned());
    assert!(!is_safe_interactive_target(&worker_agent, None));

    let mut orch_agent = interactive_terminal("term_o", "Dev Shell", "C:/repo/main");
    orch_agent.agent_identity = Some("orchestrator".to_owned());
    assert!(!is_safe_interactive_target(&orch_agent, None));
}

#[test]
fn mode3_select_orca_target_for_provider_narrows_by_agent_identity() {
    let mut agy = interactive_terminal("term_agy", "Agy CLI", "C:/repo/main");
    agy.agent_identity = Some("antigravity".to_owned());
    let mut claude = interactive_terminal("term_claude", "Claude CLI", "C:/repo/main");
    claude.agent_identity = Some("claude-code".to_owned());
    let mut codex = interactive_terminal("term_codex", "Codex CLI", "C:/repo/main");
    codex.agent_identity = Some("codex".to_owned());
    let terminals = vec![agy, claude, codex];

    assert_eq!(
        select_orca_target_for_provider(
            &terminals,
            Some(ProviderKind::Agy),
            None,
            Some(Path::new("C:/repo/main"))
        )
        .unwrap()
        .handle,
        "term_agy"
    );
    assert_eq!(
        select_orca_target_for_provider(
            &terminals,
            Some(ProviderKind::Claude),
            None,
            Some(Path::new("C:/repo/main"))
        )
        .unwrap()
        .handle,
        "term_claude"
    );
    assert_eq!(
        select_orca_target_for_provider(
            &terminals,
            Some(ProviderKind::Codex),
            None,
            Some(Path::new("C:/repo/main"))
        )
        .unwrap()
        .handle,
        "term_codex"
    );

    // Strictly refuse when no pane matches requested provider identity.
    let mut plain = interactive_terminal("term_plain", "Shell", "C:/repo/main");
    plain.agent_identity = None;
    let err = select_orca_target_for_provider(
        &[plain],
        Some(ProviderKind::Claude),
        None,
        Some(Path::new("C:/repo/main")),
    )
    .unwrap_err();
    assert!(matches!(err, AppError::NotFound(_)));
    assert!(err.to_string().contains("no live claude agent pane found"));
}

#[test]
fn mode3_select_orca_target_for_provider_strictly_refuses_non_matching_panes() {
    let mut plain = interactive_terminal("term_pwsh", "pwsh.exe", "C:/repo/main");
    plain.agent_identity = None;
    let mut claude = interactive_terminal("term_claude", "Claude Code", "C:/repo/main");
    claude.agent_identity = Some("claude-code".to_owned());

    for panes in [
        vec![plain.clone()],
        vec![claude.clone()],
        vec![plain.clone(), claude.clone()],
    ] {
        let err = select_orca_target_for_provider(
            &panes,
            Some(ProviderKind::Agy),
            None,
            Some(Path::new("C:/repo/main")),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, AppError::NotFound(_)));
        assert!(msg.contains("no live agy agent pane found in Orca"));
        assert!(msg.contains("plain shells and other agents are never touched"));
    }

    // Provider filtering happens before workspace narrowing so a plain shell
    // in the current workspace never hides a matching agent in another workspace.
    let mut agy_other_ws = interactive_terminal("term_agy_other", "Agy CLI", "C:/repo/other");
    agy_other_ws.agent_identity = Some("antigravity".to_owned());
    let mixed = [plain, agy_other_ws];
    let selected = select_orca_target_for_provider(
        &mixed,
        Some(ProviderKind::Agy),
        None,
        Some(Path::new("C:/repo/main")),
    )
    .unwrap();
    assert_eq!(selected.handle, "term_agy_other");
}

#[test]
fn mode3_reload_orca_pane_aborts_without_sending_resume_when_agent_never_exits() {
    struct StuckAgentOrcaClient {
        exit_calls: Mutex<usize>,
        enter_calls: Mutex<usize>,
        sent_commands: Mutex<Vec<(String, String)>>,
    }
    impl OrcaClient for StuckAgentOrcaClient {
        fn list_terminals(&self) -> Result<Vec<OrcaTerminal>, AppError> {
            let mut term = interactive_terminal("term_stuck", "Agy", "C:/repo/main");
            term.agent_identity = Some("antigravity".to_owned());
            Ok(vec![term])
        }
        fn send_command(&self, handle: &str, text: &str) -> Result<(), AppError> {
            self.sent_commands
                .lock()
                .unwrap()
                .push((handle.to_owned(), text.to_owned()));
            Ok(())
        }
        fn send_exit(&self, _handle: &str) -> Result<(), AppError> {
            *self.exit_calls.lock().unwrap() += 1;
            Ok(())
        }
        fn send_enter(&self, _handle: &str) -> Result<(), AppError> {
            *self.enter_calls.lock().unwrap() += 1;
            Ok(())
        }
    }

    let client = StuckAgentOrcaClient {
        exit_calls: Mutex::new(0),
        enter_calls: Mutex::new(0),
        sent_commands: Mutex::new(Vec::new()),
    };
    let err = reload_orca_pane(
        &client,
        &OrcaReloadOptions {
            provider: ProviderKind::Agy,
            conversation_id: None,
            explicit_handle: Some("term_stuck"),
            caller_handle: None,
            current_workspace: None,
            delay: Duration::from_millis(100),
        },
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, AppError::Transient(_)));
    assert!(msg.contains("did not exit after /exit"));
    assert!(msg.contains("aborted sending `agy -c`"));
    assert_eq!(*client.exit_calls.lock().unwrap(), 1);
    assert_eq!(*client.enter_calls.lock().unwrap(), 1);
    assert!(client.sent_commands.lock().unwrap().is_empty());
}

#[test]
fn mode3_reload_orca_pane_succeeds_once_agent_identity_clears() {
    struct ClearingAgentOrcaClient {
        list_calls: Mutex<usize>,
        exit_calls: Mutex<usize>,
        enter_calls: Mutex<usize>,
        sent_commands: Mutex<Vec<(String, String)>>,
    }
    impl OrcaClient for ClearingAgentOrcaClient {
        fn list_terminals(&self) -> Result<Vec<OrcaTerminal>, AppError> {
            let mut count = self.list_calls.lock().unwrap();
            *count += 1;
            let mut term = interactive_terminal("term_clear", "Agy", "C:/repo/main");
            // Initial selection (1) and first poll (2) still running; poll (3) cleared to shell.
            term.agent_identity = if *count <= 2 {
                Some("antigravity".to_owned())
            } else {
                None
            };
            Ok(vec![term])
        }
        fn send_command(&self, handle: &str, text: &str) -> Result<(), AppError> {
            self.sent_commands
                .lock()
                .unwrap()
                .push((handle.to_owned(), text.to_owned()));
            Ok(())
        }
        fn send_exit(&self, _handle: &str) -> Result<(), AppError> {
            *self.exit_calls.lock().unwrap() += 1;
            Ok(())
        }
        fn send_enter(&self, _handle: &str) -> Result<(), AppError> {
            *self.enter_calls.lock().unwrap() += 1;
            Ok(())
        }
    }

    let client = ClearingAgentOrcaClient {
        list_calls: Mutex::new(0),
        exit_calls: Mutex::new(0),
        enter_calls: Mutex::new(0),
        sent_commands: Mutex::new(Vec::new()),
    };
    let outcome = reload_orca_pane(
        &client,
        &OrcaReloadOptions {
            provider: ProviderKind::Agy,
            conversation_id: None,
            explicit_handle: None,
            caller_handle: None,
            current_workspace: Some(Path::new("C:/repo/main")),
            delay: Duration::from_millis(100),
        },
    )
    .unwrap();
    assert_eq!(
        outcome,
        OrcaReloadOutcome::Reloaded {
            handle: "term_clear".to_owned(),
            resume_command: "agy -c".to_owned(),
        }
    );
    assert_eq!(*client.exit_calls.lock().unwrap(), 1);
    assert_eq!(*client.enter_calls.lock().unwrap(), 0);
    assert_eq!(
        *client.sent_commands.lock().unwrap(),
        vec![("term_clear".to_owned(), "agy -c".to_owned())]
    );
}

#[test]
fn mode3_default_orca_reload_delay_is_2000ms_and_polls_agent_identity() {
    struct PollingOrcaClient {
        calls: Mutex<usize>,
        sent: Mutex<Vec<(String, String)>>,
    }
    impl OrcaClient for PollingOrcaClient {
        fn list_terminals(&self) -> Result<Vec<OrcaTerminal>, AppError> {
            let mut count = self.calls.lock().unwrap();
            *count += 1;
            let mut term = interactive_terminal("term_poll", "Agy", "C:/repo/main");
            // Initial check (1) and first poll after /exit (2) still running agent; poll (3) cleared.
            term.agent_identity = if *count <= 2 {
                Some("antigravity".to_owned())
            } else {
                None
            };
            Ok(vec![term])
        }
        fn send_command(&self, handle: &str, text: &str) -> Result<(), AppError> {
            self.sent
                .lock()
                .unwrap()
                .push((handle.to_owned(), text.to_owned()));
            Ok(())
        }
    }

    assert_eq!(DEFAULT_ORCA_RELOAD_DELAY, Duration::from_millis(2000));

    let client = PollingOrcaClient {
        calls: Mutex::new(0),
        sent: Mutex::new(Vec::new()),
    };
    let outcome = reload_orca_pane(
        &client,
        &OrcaReloadOptions {
            provider: ProviderKind::Agy,
            conversation_id: None,
            explicit_handle: Some("term_poll"),
            caller_handle: None,
            current_workspace: None,
            delay: Duration::from_millis(100),
        },
    )
    .unwrap();
    assert!(matches!(outcome, OrcaReloadOutcome::Reloaded { .. }));
    assert!(*client.calls.lock().unwrap() >= 3);
    assert_eq!(
        *client.sent.lock().unwrap(),
        vec![
            ("term_poll".to_owned(), "/exit".to_owned()),
            ("term_poll".to_owned(), "agy -c".to_owned()),
        ]
    );
}

#[test]
fn mode3_list_orca_candidates_for_provider_filters_strictly_and_orders_current_workspace_first() {
    let mut plain_shell = interactive_terminal("term_plain", "pwsh.exe", "C:/work/Script");
    plain_shell.agent_identity = None;

    let caller = interactive_terminal("term_caller", "Caller Agy", "C:/work/Script");
    let worker = interactive_terminal("term_worker", "Worker Agy", "C:/work/Script");
    let ticket_ws = interactive_terminal(
        "term_ticket",
        "Ticket Agy",
        "C:/Users/dev/orca/workspaces/Script/ticket-66-tui-orca-pane-picker",
    );

    let mut claude_pane = interactive_terminal("term_claude", "Claude CLI", "C:/work/Script");
    claude_pane.agent_identity = Some("claude-code".to_owned());

    let other_ws_1 = interactive_terminal(
        "term_groople",
        "Groople Project Context Introduction",
        "C:/work/Groople-Brain",
    );
    let current_ws_1 = interactive_terminal(
        "term_script_1",
        r"C:\Program Files\WindowsApps\Microsoft.PowerShell_7.5.2.0_x64__8wekyb3d8bbwe\pwsh.exe",
        "C:/work/Script",
    );
    let other_ws_2 = interactive_terminal("term_other_2", "Other Project", "C:/work/Other");
    let current_ws_2 = interactive_terminal("term_script_2", "Script Followup", "C:/work/Script");

    let terminals = vec![
        plain_shell,
        caller,
        worker,
        ticket_ws,
        claude_pane,
        other_ws_1,
        current_ws_1,
        other_ws_2,
        current_ws_2,
    ];

    let candidates = list_orca_candidates_for_provider(
        &terminals,
        ProviderKind::Agy,
        Some("term_caller"),
        Some(Path::new("C:/work/Script")),
    );
    let handles: Vec<&str> = candidates.iter().map(|t| t.handle.as_str()).collect();
    assert_eq!(
        handles,
        vec![
            "term_script_1",
            "term_script_2",
            "term_groople",
            "term_other_2"
        ]
    );

    // Provider filtering is strict: Claude returns only the Claude pane.
    let claude_candidates = list_orca_candidates_for_provider(
        &terminals,
        ProviderKind::Claude,
        Some("term_caller"),
        Some(Path::new("C:/work/Script")),
    );
    let claude_handles: Vec<&str> = claude_candidates
        .iter()
        .map(|t| t.handle.as_str())
        .collect();
    assert_eq!(claude_handles, vec!["term_claude"]);

    // Codex has no matching live panes -> empty list.
    let codex_candidates = list_orca_candidates_for_provider(
        &terminals,
        ProviderKind::Codex,
        Some("term_caller"),
        Some(Path::new("C:/work/Script")),
    );
    assert_eq!(codex_candidates, [] as [&OrcaTerminal; 0]);
}

#[test]
fn mode3_select_orca_target_multi_candidate_error_shortens_raw_windows_exe_paths() {
    let pane_a = interactive_terminal(
        "term_0708aaaa",
        r"C:\Program Files\WindowsApps\Microsoft.PowerShell_7.5.2.0_x64__8wekyb3d8bbwe\pwsh.exe",
        r"C:\Users\dev\orca\workspaces\Script",
    );
    let pane_b = interactive_terminal(
        "term_7007bbbb",
        "Groople Project Context Introduction",
        r"C:\Users\dev\projects\Groople-Brain",
    );
    let err = select_orca_target_for_provider(
        &[pane_a, pane_b],
        Some(ProviderKind::Agy),
        None,
        Some(Path::new(r"C:\Users\dev\other")),
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, AppError::InvalidInput(_)));
    assert!(msg.contains("term_0708aaaa"), "{msg}");
    assert!(msg.contains("Script: pwsh.exe"), "{msg}");
    assert!(msg.contains("term_7007bbbb"), "{msg}");
    assert!(
        msg.contains("Groople-Brain: Groople Project Context Introduction"),
        "{msg}"
    );
    assert!(
        !msg.contains(r"C:\Program Files\WindowsApps"),
        "raw Windows executable path must be shortened: {msg}"
    );
}
