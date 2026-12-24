#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use assert_cmd::Command;
use predicates::str::contains;
use serde_json::json;
use tempfile::TempDir;
use tokshift::core::live_switch::{
    DEFAULT_ORCA_RELOAD_DELAY, LiveSwitchOptions, OrcaReloadOptions, OrcaReloadOutcome,
    ServerReloadOutcome, ServerReloader, ServerRestartMode, ServerStatus, build_resume_command,
    coordinate_live_switch, format_provider_resume_shell_command, is_safe_interactive_target,
    list_orca_candidates_for_provider, parse_server_status, reload_orca_pane, reload_orca_panes,
    select_orca_target, select_orca_target_for_provider, validate_conversation_id,
};
use tokshift::core::{AppError, ProviderKind};
use tokshift::infra::orca::{OrcaClient, OrcaTerminal, parse_terminal_list_json};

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
            via_tokshift: false,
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
                via_tokshift: false,
            },
        )
        .unwrap();

        assert_eq!(
            outcome,
            OrcaReloadOutcome::Reloaded {
                handle: "term_live_1".to_owned(),
                resume_command: expected_resume.to_owned(),
                continued: true,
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
                via_tokshift: false,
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

/// Panes whose agent prints a resume command when it exits, like the real CLIs do.
struct TalkingOrcaClient {
    /// Handle, agent, and what the agent prints on exit.
    panes: Vec<(&'static str, &'static str, &'static str)>,
    exited: Mutex<Vec<String>>,
    sent: Mutex<Vec<(String, String)>>,
}

impl TalkingOrcaClient {
    fn new(panes: Vec<(&'static str, &'static str, &'static str)>) -> Self {
        Self {
            panes,
            exited: Mutex::default(),
            sent: Mutex::default(),
        }
    }

    fn sent_to(&self, handle: &str) -> Vec<String> {
        let sent = self.sent.lock().unwrap();
        sent.iter()
            .filter(|(target, _)| target == handle)
            .map(|(_, text)| text.clone())
            .collect()
    }
}

impl OrcaClient for TalkingOrcaClient {
    fn list_terminals(&self) -> Result<Vec<OrcaTerminal>, AppError> {
        let exited = self.exited.lock().unwrap();
        let panes = self.panes.iter().map(|(handle, agent, _)| {
            // Same folder everywhere, where "the latest conversation" would be ambiguous.
            let mut term = interactive_terminal(handle, "Shell", "C:/repo/main");
            term.agent_identity =
                (!exited.iter().any(|done| done == handle)).then(|| (*agent).to_owned());
            term
        });
        Ok(panes.collect())
    }

    fn send_command(&self, handle: &str, text: &str) -> Result<(), AppError> {
        self.sent
            .lock()
            .unwrap()
            .push((handle.to_owned(), text.to_owned()));
        Ok(())
    }

    fn send_exit(&self, handle: &str) -> Result<(), AppError> {
        self.exited.lock().unwrap().push(handle.to_owned());
        Ok(())
    }

    fn agent_args(&self, agent: &str, handle: &str) -> Vec<String> {
        let gone = self
            .exited
            .lock()
            .unwrap()
            .iter()
            .any(|done| done == handle);
        assert!(!gone, "the options must be read before the agent exits");
        if (agent, handle) == ("agy", "term_b") {
            vec!["--dangerously-skip-permissions".to_owned()]
        } else {
            Vec::new()
        }
    }

    fn output_cursor(&self, handle: &str) -> Result<Option<String>, AppError> {
        assert!(
            !self
                .exited
                .lock()
                .unwrap()
                .iter()
                .any(|done| done == handle),
            "the cursor must be taken before the agent exits"
        );
        Ok(Some("41".to_owned()))
    }

    fn output_since(&self, handle: &str, cursor: &str) -> Result<String, AppError> {
        assert_eq!(cursor, "41");
        let pane = self.panes.iter().find(|(name, _, _)| *name == handle);
        match pane.unwrap().2 {
            "unreadable" => Err(AppError::Transient("orca went away".to_owned())),
            printed => Ok(printed.to_owned()),
        }
    }
}

const FIRST_ID: &str = "b8e5cde8-b574-4424-955f-33624ddffb09";
const SECOND_ID: &str = "48ac712e-185c-402a-b9df-aca95660839f";

#[test]
fn bulk_reload_continues_each_pane_in_its_own_conversation() {
    let client = TalkingOrcaClient::new(vec![
        (
            "term_a",
            "antigravity",
            "Resume with -c (or command below):\nagy --conversation=b8e5cde8-b574-4424-955f-33624ddffb09\n~/repo",
        ),
        // Wrapped by a narrow pane, after an older ID quoted in the chat.
        (
            "term_b",
            "antigravity",
            "agy --conversation=b8e5cde8-b574-4424-955f-33624ddffb09\nagy --conversa\ntion=48ac712e-185c-402a-b9\ndf-aca95660839f\n~/repo",
        ),
        ("term_empty", "antigravity", "~/repo"),
        ("term_lost", "antigravity", "unreadable"),
        ("term_other", "claude", ""),
    ]);
    let handles = [
        "term_a",
        "term_b",
        "term_empty",
        "term_lost",
        "term_other",
        "term_gone",
    ];

    let results = reload_orca_panes(
        &client,
        ProviderKind::Agy,
        &handles,
        false,
        Duration::from_millis(100),
    )
    .unwrap();

    let succeeded: Vec<bool> = results.iter().map(Result::is_ok).collect();
    assert_eq!(succeeded, [true, true, true, false, false, false]);
    assert_eq!(
        client.sent_to("term_a"),
        [format!("agy --conversation {FIRST_ID}")]
    );
    assert_eq!(
        client.sent_to("term_b"),
        [format!(
            "agy --dangerously-skip-permissions --conversation {SECOND_ID}"
        )]
    );
    // Never "latest": that would be the conversation of one of the panes above.
    assert_eq!(client.sent_to("term_empty"), ["agy"]);
    assert!(matches!(
        results[2],
        Ok(OrcaReloadOutcome::Reloaded {
            continued: false,
            ..
        })
    ));
    for untouched in ["term_lost", "term_other", "term_gone"] {
        assert!(client.sent_to(untouched).is_empty(), "{untouched}");
    }
    assert!(
        !client
            .exited
            .lock()
            .unwrap()
            .contains(&"term_other".to_owned())
    );
}

#[test]
fn claude_and_codex_panes_also_continue_their_own_conversation() {
    let cases = [
        (
            ProviderKind::Claude,
            "claude",
            "Resume this session with:\nclaude --resume 48ac712e-185c-402a-b9df-aca95660839f\n",
            true,
            format!("tokshift --provider claude run -- --resume {SECOND_ID}"),
        ),
        (
            ProviderKind::Claude,
            "claude",
            "",
            true,
            "tokshift --provider claude run".to_owned(),
        ),
        (
            ProviderKind::Codex,
            "codex",
            "To continue this session, run codex resume 48ac712e-185c-402a-b9df-aca95660839f",
            false,
            format!("codex resume {SECOND_ID}"),
        ),
    ];
    for (provider, agent, printed, via_tokshift, expected) in cases {
        let client = TalkingOrcaClient::new(vec![("term_a", agent, printed)]);
        let results = reload_orca_panes(
            &client,
            provider,
            &["term_a"],
            via_tokshift,
            Duration::from_millis(100),
        )
        .unwrap();
        assert!(results[0].is_ok());
        assert_eq!(client.sent_to("term_a"), [expected]);
    }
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
            delay: Duration::from_millis(200),
            via_tokshift: false,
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
            via_tokshift: false,
        },
    )
    .unwrap();
    assert_eq!(
        outcome,
        OrcaReloadOutcome::Reloaded {
            handle: "term_clear".to_owned(),
            resume_command: "agy -c".to_owned(),
            continued: true,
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
            via_tokshift: false,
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
        "term_webshop",
        "Webshop Project Context Introduction",
        "C:/work/Webshop-Brain",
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
            "term_webshop",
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
        "Webshop Project Context Introduction",
        r"C:\Users\dev\projects\Webshop-Brain",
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
        msg.contains("Webshop-Brain: Webshop Project Context Introduction"),
        "{msg}"
    );
    assert!(
        !msg.contains(r"C:\Program Files\WindowsApps"),
        "raw Windows executable path must be shortened: {msg}"
    );
}
