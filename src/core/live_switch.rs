//! Live conversation switching across three official, sanctioned mechanisms:
//!
//! 1. **Mode 1 (`agy server` shared-server reload):** queries `agy server status`
//!    and restarts the shared server when active so conversations stay alive.
//! 2. **Mode 2 (seamless auto-resume & wrapper):** builds and spawns provider-native
//!    resume commands (`agy -c`, `claude --continue`, `codex resume --last`) with
//!    safe `PATH` resolution and scrubbed environment variables.
//! 3. **Mode 3 (opt-in Orca-aware live pane reload):** selects a safe interactive
//!    Orca terminal pane (strictly excluding caller and worker/orchestrator panes)
//!    and sends `/exit`, a brief delay, and the resume command.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::core::quota::sanitize_stderr;
use crate::core::{AppError, ProviderKind};
use crate::infra::fs::{resolve_binary_with_fallbacks, scrub_sensitive_env};
use crate::infra::orca::{
    OrcaClient, OrcaTerminal, run_command_with_timeout, validate_orca_terminal_handle,
};
use crate::providers::orca_claude::OrcaClaudeAccounts;

/// Default timeout when querying `agy server status`.
pub const DEFAULT_SERVER_STATUS_TIMEOUT: Duration = Duration::from_secs(10);

/// Default timeout when running `agy server restart --wait`.
pub const DEFAULT_SERVER_RESTART_WAIT_TIMEOUT: Duration = Duration::from_secs(120);

/// Default timeout when running `agy server restart --force`.
pub const DEFAULT_SERVER_RESTART_FORCE_TIMEOUT: Duration = Duration::from_secs(20);

/// Default delay between sending `/exit` and the resume command to an Orca pane.
pub const DEFAULT_ORCA_RELOAD_DELAY: Duration = Duration::from_millis(2000);

/// Poll interval while waiting for an Orca pane's `agent_identity` to clear after `/exit`.
const ORCA_EXIT_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// How many reload delays an agent gets to exit after `/exit` (30 s by default); a busy one
/// may first have to stop its own commands.
const ORCA_EXIT_WAIT_DELAYS: u32 = 15;

/// Elapsed time after `/exit` before retrying one carriage return if still running.
const ORCA_EXIT_ENTER_RETRY_AFTER: Duration = Duration::from_millis(1500);

/// Extra settle delay after `agent_identity` clears so the shell prompt is ready.
const ORCA_PROMPT_SETTLE_DELAY: Duration = Duration::from_millis(400);

#[derive(Debug, Clone, Copy)]
enum ExitWaitMode {
    PollAgentIdentity,
    FixedDelay,
}

/// Maximum allowed length (in bytes) for a conversation or session ID.
pub const MAX_CONVERSATION_ID_LEN: usize = 256;

/// How long to wait for an agent that has exited to print its conversation ID.
const CONVERSATION_ID_MAX_WAIT: Duration = Duration::from_secs(2);

/// Length of the conversation IDs printed by agy, Claude and Codex.
const UUID_LEN: usize = 36;

/// Panes reloaded at the same time.
const MAX_PARALLEL_RELOADS: usize = 4;

/// Substrings disqualifying an Orca pane from automatic interactive reload.
const FORBIDDEN_ORCA_KEYWORDS: &[&str] = &[
    "worker",
    "orchestrat",
    "subagent",
    "dispatch",
    "ticket-",
    "coordinator",
    "multi-agent",
];

/// Non-interactive role labels disqualified from automatic reload.
const NON_INTERACTIVE_ROLES: &[&str] = &[
    "non-interactive",
    "noninteractive",
    "background",
    "daemon",
    "setup",
    "headless",
    "ci",
];

/// Allowed terminal verdict strings for automatic interactive pane selection.
const ALLOWED_VERDICTS: &[&str] = &["live", "interactive", "idle", "active", "ready"];

/// Status of the shared local `agy server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ServerStatus {
    Inactive,
    Active { active_turns: Option<usize> },
    Unknown(String),
}

/// Restart strategy passed to `agy server restart`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerRestartMode {
    Wait,
    Force,
}

/// Outcome of the Mode 1 `agy server` reload step after an account switch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ServerReloadOutcome {
    SkippedDisabled,
    SkippedUnsupportedProvider,
    SkippedInactive,
    Reloaded { forced: bool },
    Failed(String),
}

/// Mockable boundary for querying and restarting `agy server`.
pub trait ServerReloader: Send + Sync {
    /// Queries whether the shared `agy server` is active.
    fn status(&self) -> Result<ServerStatus, AppError>;

    /// Restarts the running `agy server` using the requested mode.
    fn restart(&self, mode: ServerRestartMode) -> Result<(), AppError>;
}

/// Production [`ServerReloader`] invoking the resolved `agy` binary directly.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_field_names,
    reason = "explicit _timeout suffix clarifies each Duration field"
)]
pub struct AgyServerReloader {
    status_timeout: Duration,
    restart_wait_timeout: Duration,
    restart_force_timeout: Duration,
}

impl Default for AgyServerReloader {
    fn default() -> Self {
        Self {
            status_timeout: DEFAULT_SERVER_STATUS_TIMEOUT,
            restart_wait_timeout: DEFAULT_SERVER_RESTART_WAIT_TIMEOUT,
            restart_force_timeout: DEFAULT_SERVER_RESTART_FORCE_TIMEOUT,
        }
    }
}

impl AgyServerReloader {
    /// Creates a reloader with explicit per-operation subprocess timeouts.
    pub fn new(
        status_timeout: Duration,
        restart_wait_timeout: Duration,
        restart_force_timeout: Duration,
    ) -> Self {
        Self {
            status_timeout,
            restart_wait_timeout,
            restart_force_timeout,
        }
    }
}

impl ServerReloader for AgyServerReloader {
    fn status(&self) -> Result<ServerStatus, AppError> {
        let binary = match resolve_provider_binary(ProviderKind::Agy) {
            Ok(path) => path,
            Err(AppError::NotFound(_)) => {
                tracing::debug!("agy binary not found; treating shared server as inactive");
                return Ok(ServerStatus::Inactive);
            }
            Err(err) => return Err(err),
        };

        let mut cmd = Command::new(binary);
        cmd.args(["server", "status"]);
        scrub_sensitive_env(&mut cmd);

        let output = run_command_with_timeout(&mut cmd, self.status_timeout)?;
        interpret_server_status_output(output.status, &output.stdout, &output.stderr)
    }

    fn restart(&self, mode: ServerRestartMode) -> Result<(), AppError> {
        let binary = resolve_provider_binary(ProviderKind::Agy)?;
        let (flag, timeout) = match mode {
            ServerRestartMode::Wait => ("--wait", self.restart_wait_timeout),
            ServerRestartMode::Force => ("--force", self.restart_force_timeout),
        };

        let mut cmd = Command::new(binary);
        cmd.args(["server", "restart", flag]);
        scrub_sensitive_env(&mut cmd);

        let output = run_command_with_timeout(&mut cmd, timeout)?;
        if !output.status.success() {
            let clean_detail = sanitize_primary_or_fallback(&output.stderr, &output.stdout);
            return Err(AppError::Transient(format!(
                "agy server restart {flag} exited with {}: {clean_detail}",
                output.status
            )));
        }

        Ok(())
    }
}

fn interpret_server_status_output(
    status: ExitStatus,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<ServerStatus, AppError> {
    let stdout_str = String::from_utf8_lossy(stdout);
    let stderr_str = String::from_utf8_lossy(stderr);
    let parsed = parse_server_status(&stdout_str, &stderr_str);

    if !status.success() {
        if matches!(parsed, ServerStatus::Inactive) {
            return Ok(ServerStatus::Inactive);
        }
        let clean_detail = sanitize_primary_or_fallback(stderr, stdout);
        return Err(AppError::Transient(format!(
            "agy server status exited with {status}: {clean_detail}"
        )));
    }

    Ok(parsed)
}

fn sanitize_primary_or_fallback(primary: &[u8], fallback: &[u8]) -> String {
    let cleaned = sanitize_stderr(primary);
    if cleaned.is_empty() {
        sanitize_stderr(fallback)
    } else {
        cleaned
    }
}

/// Parses output of `agy server status` into a typed [`ServerStatus`].
pub fn parse_server_status(stdout: &str, stderr: &str) -> ServerStatus {
    let raw = first_non_empty(stdout, stderr);
    if raw.is_empty() {
        return ServerStatus::Unknown("empty output".to_owned());
    }

    let lower = raw.to_ascii_lowercase();
    let status_line = lower
        .lines()
        .find(|line| line.trim_start().starts_with("status:"))
        .map(str::trim);

    let probe = status_line.unwrap_or(&lower);
    if probe.contains("inactive") || probe.contains("stopped") || probe.contains("not running") {
        return ServerStatus::Inactive;
    }
    if probe.contains("active") || probe.contains("running") {
        let active_turns = parse_active_turns(&lower);
        return ServerStatus::Active { active_turns };
    }

    ServerStatus::Unknown(raw.to_owned())
}

fn parse_active_turns(lower: &str) -> Option<usize> {
    for line in lower.lines() {
        if !line.contains("turn") {
            continue;
        }
        let after_colon = line.split_once(':').map_or(line, |(_, rest)| rest);
        if let Some(token) = after_colon
            .split(|c: char| !c.is_ascii_digit())
            .find(|s| !s.is_empty())
            && let Ok(count) = token.parse::<usize>()
        {
            return Some(count);
        }
    }
    None
}

fn first_non_empty<'a>(primary: &'a str, fallback: &'a str) -> &'a str {
    let p = primary.trim_start_matches('\u{FEFF}').trim();
    if p.is_empty() {
        fallback.trim_start_matches('\u{FEFF}').trim()
    } else {
        p
    }
}

/// Returns known absolute installation fallback directories for `provider`.
pub fn provider_fallback_dirs(provider: ProviderKind) -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    #[cfg(target_os = "windows")]
    {
        if matches!(provider, ProviderKind::Agy)
            && let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(dirs::data_local_dir)
        {
            dirs.push(local_app_data.join("agy").join("bin"));
            dirs.push(
                local_app_data
                    .join("Programs")
                    .join("Antigravity")
                    .join("bin"),
            );
            dirs.push(local_app_data.join("Antigravity").join("bin"));
        }
        if let Some(profile) = std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(dirs::home_dir)
        {
            dirs.push(profile.join(".local").join("bin"));
        }
        if let Some(app_data) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            dirs.push(PathBuf::from(app_data).join("npm"));
        }
    }

    #[cfg(target_os = "macos")]
    {
        if matches!(provider, ProviderKind::Agy) {
            dirs.push(PathBuf::from(
                "/Applications/Antigravity.app/Contents/Resources/app/bin",
            ));
        }
        if let Some(home) = dirs::home_dir() {
            dirs.push(home.join(".local").join("bin"));
        }
        dirs.push(PathBuf::from("/opt/homebrew/bin"));
        dirs.push(PathBuf::from("/usr/local/bin"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = provider;
        if let Some(home) = dirs::home_dir() {
            dirs.push(home.join(".local").join("bin"));
        }
        dirs.push(PathBuf::from("/usr/local/bin"));
    }

    dirs
}

/// Resolves the executable path for `provider` strictly from absolute `PATH`
/// entries and absolute platform fallback directories.
pub fn resolve_provider_binary(provider: ProviderKind) -> Result<PathBuf, AppError> {
    let fallbacks = provider_fallback_dirs(provider);
    resolve_binary_with_fallbacks(provider.as_str(), &fallbacks)
}

/// Validates a conversation/session identifier passed via `--conversation`.
///
/// Rejects empty/whitespace values, ASCII control characters, and values longer
/// than [`MAX_CONVERSATION_ID_LEN`] bytes.
pub fn validate_conversation_id(raw: &str) -> Result<String, AppError> {
    if raw.chars().any(char::is_control) {
        return Err(AppError::InvalidInput(
            "conversation id must not contain control characters".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput(
            "conversation id must not be empty or whitespace".to_owned(),
        ));
    }
    if trimmed.len() > MAX_CONVERSATION_ID_LEN {
        return Err(AppError::InvalidInput(format!(
            "conversation id exceeds maximum length of {MAX_CONVERSATION_ID_LEN} bytes"
        )));
    }
    if trimmed.starts_with('-') || trimmed.starts_with('@') {
        return Err(AppError::InvalidInput(
            "conversation id must not start with '-' or '@'".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Builds the provider-native CLI arguments to resume the latest or specified conversation.
pub fn build_resume_command(
    provider: ProviderKind,
    conversation_id: Option<&str>,
) -> Result<Vec<String>, AppError> {
    let validated_id = match conversation_id {
        Some(raw) => Some(validate_conversation_id(raw)?),
        None => None,
    };

    let args = match (provider, validated_id) {
        (ProviderKind::Agy, None) => vec!["-c".to_owned()],
        (ProviderKind::Agy, Some(id)) => vec!["--conversation".to_owned(), id],
        (ProviderKind::Claude, None) => vec!["--continue".to_owned()],
        (ProviderKind::Claude, Some(id)) => vec!["--resume".to_owned(), id],
        (ProviderKind::Codex, None) => vec!["resume".to_owned(), "--last".to_owned()],
        (ProviderKind::Codex, Some(id)) => vec!["resume".to_owned(), id],
    };

    Ok(args)
}

/// Formats a shell-safe single-line command for sending to a live Orca terminal pane.
///
/// Rejects conversation IDs containing characters outside `[A-Za-z0-9._:@/-]`
/// so sending the line to a shell cannot inject additional commands.
pub fn format_provider_resume_shell_command(
    provider: ProviderKind,
    conversation_id: Option<&str>,
) -> Result<String, AppError> {
    let args = build_resume_command(provider, conversation_id)?;
    if let Some(raw_id) = conversation_id {
        let trimmed = raw_id.trim();
        if !trimmed.bytes().all(is_shell_safe_id_byte) {
            return Err(AppError::InvalidInput(format!(
                "conversation id {trimmed:?} contains characters unsafe for shell reload (allowed: A-Z, a-z, 0-9, '.', '_', ':', '@', '/', '-')"
            )));
        }
    }
    Ok(format!("{} {}", provider.as_str(), args.join(" ")))
}

fn is_shell_safe_id_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'@' | b'/' | b'-')
}

/// Launches `provider`'s CLI binary with scrubbed environment and inherited stdio,
/// propagating the child process exit code cleanly.
pub fn launch_provider_command(
    provider: ProviderKind,
    args: &[String],
) -> Result<ExitCode, AppError> {
    let binary = resolve_provider_binary(provider)?;
    let mut cmd = Command::new(binary);
    cmd.args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    scrub_sensitive_env(&mut cmd);
    if provider == ProviderKind::Claude
        && let Some(orca) = OrcaClaudeAccounts::detect()
    {
        orca.use_selected_account(&mut cmd);
    }

    let status = cmd.status()?;
    Ok(exit_status_to_exit_code(status))
}

fn exit_status_to_exit_code(status: ExitStatus) -> ExitCode {
    if status.success() {
        return ExitCode::SUCCESS;
    }
    match status.code().and_then(|code| u8::try_from(code).ok()) {
        Some(byte) if byte != 0 => ExitCode::from(byte),
        _ => ExitCode::FAILURE,
    }
}

/// Outcome of an opt-in Orca pane reload operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OrcaReloadOutcome {
    Reloaded {
        handle: String,
        resume_command: String,
        /// `false` when the pane had no conversation yet, so the agent started empty.
        continued: bool,
    },
}

/// Returns `true` only when `terminal` is a safe interactive target for automatic reload.
///
/// Strictly excludes:
/// - Invalid handles and the caller's own terminal (`caller_handle`).
/// - Orphaned, disconnected, non-writable, or non-interactive panes.
/// - Any pane whose title, role, branch, workspace, or metadata indicates a
///   worker, orchestrator, coordinator, subagent, dispatch, or ticket workspace.
pub fn is_safe_interactive_target(terminal: &OrcaTerminal, caller_handle: Option<&str>) -> bool {
    if validate_orca_terminal_handle(&terminal.handle).is_err() {
        return false;
    }
    if caller_handle.is_some_and(|caller| !caller.is_empty() && caller == terminal.handle) {
        return false;
    }
    if terminal.orphaned || terminal.connected == Some(false) || terminal.writable == Some(false) {
        return false;
    }
    if let Some(verdict) = terminal.verdict.as_deref() {
        let normalized = verdict.trim().to_ascii_lowercase();
        if !normalized.is_empty() && !ALLOWED_VERDICTS.contains(&normalized.as_str()) {
            return false;
        }
    }
    if terminal.title.trim().eq_ignore_ascii_case("setup") {
        return false;
    }
    if let Some(role) = terminal.role.as_deref() {
        let role_lower = role.trim().to_ascii_lowercase();
        if NON_INTERACTIVE_ROLES
            .iter()
            .any(|label| role_lower.contains(label))
        {
            return false;
        }
    }

    let metadata_text = terminal.metadata.as_ref().map(serde_json::Value::to_string);
    let fields = [
        Some(terminal.title.as_str()),
        terminal.role.as_deref(),
        terminal.branch.as_deref(),
        terminal.workspace_path.as_deref(),
        terminal.agent_identity.as_deref(),
        metadata_text.as_deref(),
    ];

    for value in fields.into_iter().flatten() {
        let lower = value.to_ascii_lowercase();
        if FORBIDDEN_ORCA_KEYWORDS
            .iter()
            .any(|keyword| lower.contains(keyword))
        {
            return false;
        }
    }

    true
}

/// Lists all safe, interactive Orca terminal panes actively running `provider`.
///
/// Applies the exact same safety and strict provider filters as
/// [`select_orca_target_for_provider`] (plain shells, other agents, caller,
/// worker, orchestrator, and ticket panes are never included). Candidates
/// matching `current_workspace` are ordered first while preserving original
/// relative order within each group.
pub fn list_orca_candidates_for_provider<'a>(
    terminals: &'a [OrcaTerminal],
    provider: ProviderKind,
    caller_handle: Option<&str>,
    current_workspace: Option<&Path>,
) -> Vec<&'a OrcaTerminal> {
    let eligible: Vec<&'a OrcaTerminal> = terminals
        .iter()
        .filter(|term| {
            is_safe_interactive_target(term, caller_handle)
                && terminal_matches_provider(term, provider)
        })
        .collect();

    let Some(workspace) = current_workspace else {
        return eligible;
    };

    let (mut matching, others): (Vec<&'a OrcaTerminal>, Vec<&'a OrcaTerminal>) =
        eligible.into_iter().partition(|term| {
            term.workspace_path
                .as_deref()
                .is_some_and(|path| workspace_matches(path, workspace))
        });
    matching.extend(others);
    matching
}

/// Extracts a concise display title from a raw Orca terminal title.
///
/// Shortens Windows or POSIX executable paths (such as
/// `C:\Program Files\WindowsApps\...\pwsh.exe` or `/usr/bin/zsh`) to their
/// basename while leaving descriptive conversation titles untouched.
pub fn short_terminal_title(title: &str) -> &str {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return "";
    }
    let bytes = trimmed.as_bytes();
    let is_windows_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let looks_like_exe_path = trimmed.contains('\\')
        || trimmed.starts_with('/')
        || is_windows_drive
        || (trimmed.contains('/') && trimmed.to_ascii_lowercase().ends_with(".exe"));
    if !looks_like_exe_path {
        return trimmed;
    }
    trimmed
        .rsplit(['\\', '/'])
        .find(|seg| !seg.is_empty())
        .unwrap_or(trimmed)
}

/// Extracts the final folder name from a workspace path, if non-empty.
pub fn workspace_folder_name(workspace_path: Option<&str>) -> Option<&str> {
    let raw = workspace_path?.trim().trim_end_matches(['\\', '/']);
    if raw.is_empty() {
        return None;
    }
    raw.rsplit(['\\', '/']).find(|seg| !seg.is_empty())
}

fn format_orca_candidate_label(term: &OrcaTerminal) -> String {
    let folder = workspace_folder_name(term.workspace_path.as_deref());
    let short_title = short_terminal_title(&term.title);
    match (folder, short_title.is_empty()) {
        (Some(dir), true) => format!("{} ({dir})", term.handle),
        (Some(dir), false) if short_title.eq_ignore_ascii_case(dir) => {
            format!("{} ({dir})", term.handle)
        }
        (Some(dir), false) => format!("{} ({dir}: {short_title})", term.handle),
        (None, false) => format!("{} ({short_title})", term.handle),
        (None, true) => term.handle.clone(),
    }
}

/// Selects a single unambiguous interactive Orca pane, preferring panes matching
/// `current_workspace`.
///
/// When multiple safe panes remain, returns [`AppError::InvalidInput`] listing
/// every candidate handle so the caller can pass `--orca-terminal <HANDLE>`.
pub fn select_orca_target<'a>(
    terminals: &'a [OrcaTerminal],
    caller_handle: Option<&str>,
    current_workspace: Option<&Path>,
) -> Result<&'a OrcaTerminal, AppError> {
    select_orca_target_for_provider(terminals, None, caller_handle, current_workspace)
}

/// Selects a single unambiguous interactive Orca pane, strictly filtering to
/// panes matching `provider`'s `agent_identity` when `provider` is `Some(...)`
/// and then preferring panes matching `current_workspace`.
///
/// When `provider` is `Some(...)`, plain shells and other agents are never
/// selected as a fallback.
pub fn select_orca_target_for_provider<'a>(
    terminals: &'a [OrcaTerminal],
    provider: Option<ProviderKind>,
    caller_handle: Option<&str>,
    current_workspace: Option<&Path>,
) -> Result<&'a OrcaTerminal, AppError> {
    let safe_candidates: Vec<&'a OrcaTerminal> = terminals
        .iter()
        .filter(|term| is_safe_interactive_target(term, caller_handle))
        .collect();

    let eligible_candidates: Vec<&'a OrcaTerminal> = if let Some(target_provider) = provider {
        let matches: Vec<&'a OrcaTerminal> = safe_candidates
            .into_iter()
            .filter(|term| terminal_matches_provider(term, target_provider))
            .collect();
        if matches.is_empty() {
            return Err(AppError::NotFound(format!(
                "no live {target_provider} agent pane found in Orca (only panes actively running {target_provider} are eligible; plain shells and other agents are never touched)"
            )));
        }
        matches
    } else {
        if safe_candidates.is_empty() {
            return Err(AppError::NotFound(
                "no safe interactive Orca terminal pane found; pass `--orca-terminal <HANDLE>` to target a pane explicitly".to_owned(),
            ));
        }
        safe_candidates
    };

    let preferred: Vec<&'a OrcaTerminal> = if let Some(workspace) = current_workspace {
        let matches: Vec<&'a OrcaTerminal> = eligible_candidates
            .iter()
            .copied()
            .filter(|term| {
                term.workspace_path
                    .as_deref()
                    .is_some_and(|path| workspace_matches(path, workspace))
            })
            .collect();
        if matches.is_empty() {
            eligible_candidates
        } else {
            matches
        }
    } else {
        eligible_candidates
    };

    if let [single] = preferred.as_slice() {
        return Ok(single);
    }

    let listing: Vec<String> = preferred
        .iter()
        .map(|term| format_orca_candidate_label(term))
        .collect();

    Err(AppError::InvalidInput(format!(
        "multiple candidate Orca terminal panes found; re-run with `--orca-terminal <HANDLE>`: {}",
        listing.join(", ")
    )))
}

fn terminal_matches_provider(terminal: &OrcaTerminal, provider: ProviderKind) -> bool {
    let Some(identity) = terminal
        .agent_identity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let lower = identity.to_ascii_lowercase();
    match provider {
        ProviderKind::Agy => lower.contains("antigravity") || lower.contains("agy"),
        ProviderKind::Claude => lower.contains("claude"),
        ProviderKind::Codex => lower.contains("codex"),
    }
}

fn has_non_empty_agent_identity(terminal: &OrcaTerminal) -> bool {
    terminal
        .agent_identity
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
}

fn workspace_matches(terminal_path: &str, current_workspace: &Path) -> bool {
    let term_norm = normalize_path_for_compare(terminal_path);
    let curr_norm = normalize_path_for_compare(&current_workspace.to_string_lossy());
    if term_norm.is_empty() || curr_norm.is_empty() {
        return false;
    }
    term_norm == curr_norm
        || curr_norm
            .strip_prefix(&term_norm)
            .is_some_and(|rest| rest.starts_with('/'))
        || term_norm
            .strip_prefix(&curr_norm)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn normalize_path_for_compare(raw: &str) -> String {
    let normalized = raw.trim().replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_owned()
    }
}

/// Parameters controlling an opt-in Orca terminal reload.
#[derive(Debug, Clone)]
pub struct OrcaReloadOptions<'a> {
    pub provider: ProviderKind,
    pub conversation_id: Option<&'a str>,
    pub explicit_handle: Option<&'a str>,
    pub caller_handle: Option<&'a str>,
    pub current_workspace: Option<&'a Path>,
    pub delay: Duration,
    /// Start the agent with `tokshift run`, so it uses the account selected now instead of
    /// the one the terminal was opened with.
    pub via_tokshift: bool,
}

/// Executes the opt-in Orca live pane reload sequence: `/exit` -> delay -> resume command.
pub fn reload_orca_pane<O: OrcaClient>(
    client: &O,
    opts: &OrcaReloadOptions<'_>,
) -> Result<OrcaReloadOutcome, AppError> {
    let requested = format_provider_resume_shell_command(opts.provider, opts.conversation_id)?;

    let (target_handle, had_agent_identity) = if let Some(raw_handle) = opts.explicit_handle {
        let validated = validate_orca_terminal_handle(raw_handle)?.to_owned();
        let has_identity = if opts.delay.is_zero() {
            false
        } else {
            client
                .list_terminals()
                .ok()
                .and_then(|list| list.into_iter().find(|t| t.handle == validated))
                .is_some_and(|t| has_non_empty_agent_identity(&t))
        };
        (validated, has_identity)
    } else {
        let terminals = client.list_terminals()?;
        let selected = select_orca_target_for_provider(
            &terminals,
            Some(opts.provider),
            opts.caller_handle,
            opts.current_workspace,
        )?;
        (
            selected.handle.clone(),
            has_non_empty_agent_identity(selected),
        )
    };

    // Read before `/exit`, so an ID printed by an earlier session is never picked up.
    let cursor = if opts.conversation_id.is_none() {
        client.output_cursor(&target_handle)?
    } else {
        None
    };
    // The process, and with it how it was started, is gone after `/exit`.
    let options = launch_options(
        opts.provider,
        &client.agent_args(opts.provider.as_str(), &target_handle),
    );
    client.send_exit(&target_handle)?;
    if !opts.delay.is_zero() {
        let wait_mode = if had_agent_identity {
            ExitWaitMode::PollAgentIdentity
        } else {
            ExitWaitMode::FixedDelay
        };
        wait_for_orca_exit_ready(client, &target_handle, wait_mode, opts.delay, &requested)?;
    }

    let conversation = cursor
        .map(|cursor| wait_for_printed_conversation(client, opts.provider, &target_handle, &cursor))
        .transpose()?;
    let continued = !matches!(conversation, Some(None));
    let command = match conversation {
        Some(Some(id)) => format_provider_resume_shell_command(opts.provider, Some(&id))?,
        // Resuming "the latest" here could open the conversation of another pane.
        Some(None) => opts.provider.as_str().to_owned(),
        None => requested,
    };
    let command = with_launch_options(&command, &options);
    let resume_command = if opts.via_tokshift {
        run_through_tokshift(opts.provider, &command)
    } else {
        command
    };
    client.send_command(&target_handle, &resume_command)?;

    Ok(OrcaReloadOutcome::Reloaded {
        handle: target_handle,
        resume_command,
        continued,
    })
}

/// Reloads several panes at once, returning one result per handle in the same order.
///
/// A pane that no longer runs `provider` is left alone, and one failure never stops the rest.
pub fn reload_orca_panes<O: OrcaClient>(
    client: &O,
    provider: ProviderKind,
    handles: &[&str],
    via_tokshift: bool,
    delay: Duration,
) -> Result<Vec<Result<OrcaReloadOutcome, AppError>>, AppError> {
    let terminals = client.list_terminals()?;
    let reload = |handle: &str| {
        if !terminals
            .iter()
            .any(|term| term.handle == handle && terminal_matches_provider(term, provider))
        {
            return Err(AppError::Transient(format!(
                "{provider} is no longer running there"
            )));
        }
        reload_orca_pane(
            client,
            &OrcaReloadOptions {
                provider,
                conversation_id: None,
                explicit_handle: Some(handle),
                caller_handle: None,
                current_workspace: None,
                delay,
                via_tokshift,
            },
        )
    };
    let reload = &reload;

    let mut results = Vec::with_capacity(handles.len());
    for group in handles.chunks(MAX_PARALLEL_RELOADS) {
        thread::scope(|scope| {
            let jobs: Vec<_> = group
                .iter()
                .map(|handle| scope.spawn(move || reload(handle)))
                .collect();
            results.extend(jobs.into_iter().map(|job| {
                job.join().unwrap_or_else(|_| {
                    Err(AppError::Transient(
                        "the reload stopped unexpectedly".to_owned(),
                    ))
                })
            }));
        });
    }
    Ok(results)
}

/// Options a reloaded agent is started with again, as `(name, takes a value)`.
///
/// Losing these would change what the agent may do on its own, or which model answers.
fn kept_options(provider: ProviderKind) -> &'static [(&'static str, bool)] {
    match provider {
        ProviderKind::Agy => &[
            ("--dangerously-skip-permissions", false),
            ("--sandbox", false),
            ("--mode", true),
            ("--model", true),
        ],
        ProviderKind::Claude => &[
            ("--dangerously-skip-permissions", false),
            ("--allow-dangerously-skip-permissions", false),
            ("--permission-mode", true),
            ("--model", true),
            ("--effort", true),
        ],
        ProviderKind::Codex => &[
            ("--dangerously-bypass-approvals-and-sandbox", false),
            ("--yolo", false),
            ("--full-auto", false),
            ("--sandbox", true),
            ("-s", true),
            ("--ask-for-approval", true),
            ("-a", true),
            ("--model", true),
            ("-m", true),
            ("--profile", true),
            ("-p", true),
        ],
    }
}

/// Picks the [`kept_options`] out of the arguments an agent was started with.
fn launch_options(provider: ProviderKind, args: &[String]) -> Vec<String> {
    let mut options = Vec::new();
    let mut args = args.iter().take_while(|arg| *arg != "--");
    while let Some(arg) = args.next() {
        let (name, inline_value) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (arg.as_str(), None),
        };
        let Some((_, takes_value)) = kept_options(provider)
            .iter()
            .find(|(kept, _)| *kept == name)
        else {
            continue;
        };
        if !takes_value {
            if inline_value.is_none_or(|value| value == "true") {
                options.push(name.to_owned());
            }
            continue;
        }
        let value = inline_value.or_else(|| args.next().map(String::as_str));
        if let Some(value) = value.and_then(shell_safe_value) {
            options.push(name.to_owned());
            options.push(value);
        }
    }
    options
}

/// Quotes `value` for PowerShell, cmd and POSIX shells alike, refusing what they could expand.
fn shell_safe_value(value: &str) -> Option<String> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-');
    if value.is_empty() || value.starts_with('-') {
        None
    } else if value.bytes().all(plain) {
        Some(value.to_owned())
    } else if value
        .bytes()
        .all(|b| plain(b) || matches!(b, b' ' | b'(' | b')' | b'[' | b']'))
    {
        Some(format!("\"{value}\""))
    } else {
        None
    }
}

/// Turns `agy --conversation=<id>` into `agy <options> --conversation=<id>`.
fn with_launch_options(command: &str, options: &[String]) -> String {
    let (binary, rest) = command.split_once(' ').unwrap_or((command, ""));
    std::iter::once(binary)
        .chain(options.iter().map(String::as_str))
        .chain((!rest.is_empty()).then_some(rest))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Turns `claude --resume <id>` into `tokshift --provider claude run -- --resume <id>`.
fn run_through_tokshift(provider: ProviderKind, command: &str) -> String {
    let run = format!("tokshift --provider {provider} run");
    match command.split_once(' ') {
        Some((_, args)) => format!("{run} -- {args}"),
        None => run,
    }
}

/// Waits for the agent to print which conversation it just closed.
///
/// Returns `None` when it prints none, which happens when nothing was said yet.
fn wait_for_printed_conversation<O: OrcaClient>(
    client: &O,
    provider: ProviderKind,
    handle: &str,
    cursor: &str,
) -> Result<Option<String>, AppError> {
    let started = Instant::now();
    loop {
        let output = client.output_since(handle, cursor).map_err(|err| {
            AppError::Transient(format!(
                "{provider} was closed but its conversation could not be read ({err}); continue it in that pane with the command it printed"
            ))
        })?;
        if let Some(id) = printed_conversation_id(provider, &output) {
            return Ok(Some(id));
        }
        if started.elapsed() >= CONVERSATION_ID_MAX_WAIT {
            return Ok(None);
        }
        thread::sleep(ORCA_EXIT_POLL_INTERVAL);
    }
}

/// Finds the conversation ID in the resume command an agent prints when it exits.
fn printed_conversation_id(provider: ProviderKind, output: &str) -> Option<String> {
    let marker = match provider {
        ProviderKind::Agy => "--conversation=",
        ProviderKind::Claude => "claude--resume",
        ProviderKind::Codex => "codexresume",
    };
    // A narrow pane can wrap the command anywhere, so whitespace is ignored.
    let compact: String = output.chars().filter(|c| !c.is_whitespace()).collect();
    compact
        .rmatch_indices(marker)
        .filter_map(|(start, _)| {
            let start = start + marker.len();
            compact.get(start..start + UUID_LEN)
        })
        .find(|id| is_uuid(id))
        .map(str::to_owned)
}

fn is_uuid(text: &str) -> bool {
    text.len() == UUID_LEN
        && text.bytes().enumerate().all(|(idx, byte)| match idx {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

fn wait_for_orca_exit_ready<O: OrcaClient>(
    client: &O,
    target_handle: &str,
    wait_mode: ExitWaitMode,
    fallback_delay: Duration,
    resume_command: &str,
) -> Result<(), AppError> {
    if matches!(wait_mode, ExitWaitMode::FixedDelay) {
        thread::sleep(fallback_delay);
        return Ok(());
    }

    let started = Instant::now();
    let max_wait = fallback_delay * ORCA_EXIT_WAIT_DELAYS;
    let mut retried_enter = false;
    let mut cleared = false;

    while started.elapsed() < max_wait {
        thread::sleep(ORCA_EXIT_POLL_INTERVAL);
        let Ok(terminals) = client.list_terminals() else {
            continue;
        };
        match terminals.iter().find(|t| t.handle == target_handle) {
            Some(term) if has_non_empty_agent_identity(term) => {
                if !retried_enter && started.elapsed() >= ORCA_EXIT_ENTER_RETRY_AFTER {
                    retried_enter = true;
                    if let Err(err) = client.send_enter(target_handle) {
                        tracing::debug!(
                            handle = target_handle,
                            error = %err,
                            "retry send_enter after /exit failed"
                        );
                    }
                }
            }
            Some(_) => {
                cleared = true;
                break;
            }
            None => {
                return Err(AppError::Transient(format!(
                    "target Orca pane {target_handle} disappeared after /exit; aborted sending `{resume_command}`"
                )));
            }
        }
    }

    if !cleared {
        return Err(AppError::Transient(format!(
            "target agent in {target_handle} did not exit after /exit; aborted sending `{resume_command}` to avoid typing into active chat"
        )));
    }

    thread::sleep(ORCA_PROMPT_SETTLE_DELAY);
    Ok(())
}

/// User-requested live switching options bundled across all three modes.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "mirrors CLI flags (--no-reload-server, --force, --resume, --reload-orca)"
)]
pub struct LiveSwitchOptions {
    pub no_reload_server: bool,
    pub force_server_restart: bool,
    pub resume: bool,
    pub conversation_id: Option<String>,
    pub reload_orca: bool,
    pub orca_terminal: Option<String>,
    pub caller_handle: Option<String>,
    pub current_workspace: Option<PathBuf>,
    pub orca_delay: Duration,
    /// See [`OrcaReloadOptions::via_tokshift`].
    pub orca_via_tokshift: bool,
}

impl Default for LiveSwitchOptions {
    fn default() -> Self {
        Self {
            no_reload_server: false,
            force_server_restart: false,
            resume: false,
            conversation_id: None,
            reload_orca: false,
            orca_terminal: None,
            caller_handle: None,
            current_workspace: None,
            orca_delay: DEFAULT_ORCA_RELOAD_DELAY,
            orca_via_tokshift: false,
        }
    }
}

impl LiveSwitchOptions {
    /// Validates user-supplied options before mutating any credentials or calling subprocesses.
    pub fn validate(&self) -> Result<(), AppError> {
        if let Some(conv_id) = self.conversation_id.as_deref() {
            let _ = validate_conversation_id(conv_id)?;
            if self.reload_orca {
                let trimmed = conv_id.trim();
                if !trimmed.bytes().all(is_shell_safe_id_byte) {
                    return Err(AppError::InvalidInput(format!(
                        "conversation id {trimmed:?} contains characters unsafe for shell reload (allowed: A-Z, a-z, 0-9, '.', '_', ':', '@', '/', '-')"
                    )));
                }
            }
        }
        if let Some(handle) = self.orca_terminal.as_deref() {
            let _ = validate_orca_terminal_handle(handle)?;
        }
        Ok(())
    }
}

/// Structured report emitted in CLI JSON output after live switching runs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LiveSwitchReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_reload: Option<ServerReloadOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orca_reload: Option<OrcaReloadOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_command: Option<Vec<String>>,
}

/// Coordinates Mode 1 (`agy server`), Mode 3 (opt-in Orca reload), and Mode 2 command
/// preparation after a credential switch has already succeeded.
///
/// Server reload failures never fail the credential switch — they are recorded
/// in [`LiveSwitchReport::server_reload`] as [`ServerReloadOutcome::Failed`].
pub fn coordinate_live_switch<S: ServerReloader, O: OrcaClient>(
    provider: ProviderKind,
    opts: &LiveSwitchOptions,
    server_reloader: &S,
    orca_client: &O,
) -> Result<LiveSwitchReport, AppError> {
    opts.validate()?;

    let server_reload = run_server_reload(provider, opts, server_reloader);

    let orca_reload = if opts.reload_orca {
        Some(reload_orca_pane(
            orca_client,
            &OrcaReloadOptions {
                provider,
                conversation_id: opts.conversation_id.as_deref(),
                explicit_handle: opts.orca_terminal.as_deref(),
                caller_handle: opts.caller_handle.as_deref(),
                current_workspace: opts.current_workspace.as_deref(),
                delay: opts.orca_delay,
                via_tokshift: opts.orca_via_tokshift,
            },
        )?)
    } else {
        None
    };

    let resume_command = if opts.resume {
        Some(build_resume_command(
            provider,
            opts.conversation_id.as_deref(),
        )?)
    } else {
        None
    };

    Ok(LiveSwitchReport {
        server_reload: Some(server_reload),
        orca_reload,
        resume_command,
    })
}

/// Runs only Mode 1 (`agy server` status/restart), returning a non-failing outcome.
pub fn run_server_reload<S: ServerReloader>(
    provider: ProviderKind,
    opts: &LiveSwitchOptions,
    server_reloader: &S,
) -> ServerReloadOutcome {
    if provider != ProviderKind::Agy {
        return ServerReloadOutcome::SkippedUnsupportedProvider;
    }
    if opts.no_reload_server {
        return ServerReloadOutcome::SkippedDisabled;
    }

    match server_reloader.status() {
        Ok(ServerStatus::Inactive) => ServerReloadOutcome::SkippedInactive,
        Ok(ServerStatus::Active { .. }) => {
            let mode = if opts.force_server_restart {
                ServerRestartMode::Force
            } else {
                ServerRestartMode::Wait
            };
            match server_reloader.restart(mode) {
                Ok(()) => ServerReloadOutcome::Reloaded {
                    forced: opts.force_server_restart,
                },
                Err(err) => ServerReloadOutcome::Failed(err.to_string()),
            }
        }
        Ok(ServerStatus::Unknown(detail)) => {
            ServerReloadOutcome::Failed(format!("unrecognized agy server status: {detail}"))
        }
        Err(err) => ServerReloadOutcome::Failed(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    fn exit_code(code: i32) -> ExitStatus {
        use std::os::windows::process::ExitStatusExt;
        ExitStatus::from_raw(u32::from_ne_bytes(code.to_ne_bytes()))
    }

    #[cfg(unix)]
    fn exit_code(code: i32) -> ExitStatus {
        use std::os::unix::process::ExitStatusExt;
        ExitStatus::from_raw(code << 8)
    }

    #[test]
    fn a_reloaded_agent_keeps_its_permission_sandbox_and_model_options() {
        let reopened = |provider, args: &[&str], command| {
            let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
            with_launch_options(command, &launch_options(provider, &args))
        };

        assert_eq!(
            reopened(
                ProviderKind::Agy,
                &[
                    "--dangerously-skip-permissions",
                    "--sandbox=true",
                    "--conversation=old",
                    "--model",
                    "Gemini 4 (High)",
                    "--mode=plan",
                ],
                "agy --conversation new",
            ),
            "agy --dangerously-skip-permissions --sandbox --model \"Gemini 4 (High)\" --mode plan --conversation new"
        );
        assert_eq!(
            reopened(
                ProviderKind::Claude,
                &[
                    "--resume",
                    "old",
                    "--permission-mode",
                    "plan",
                    "--plugin-dir",
                    "x"
                ],
                "claude --resume new",
            ),
            "claude --permission-mode plan --resume new"
        );
        assert_eq!(
            reopened(
                ProviderKind::Codex,
                &["-s", "read-only", "resume", "old"],
                "codex"
            ),
            "codex -s read-only"
        );
        // Switched off, part of the prompt, or something a shell would act on.
        assert_eq!(
            reopened(
                ProviderKind::Agy,
                &[
                    "--sandbox=false",
                    "--model",
                    "x\"; calc; $(id)",
                    "--mode",
                    "%PATH%",
                    "--",
                    "--dangerously-skip-permissions",
                ],
                "agy",
            ),
            "agy"
        );
    }

    #[test]
    fn interpret_server_status_output_accepts_inactive_on_nonzero_and_sanitizes_errors() {
        let inactive = interpret_server_status_output(exit_code(1), b"Status: inactive\n", b"")
            .expect("inactive must parse cleanly even on non-zero exit");
        assert_eq!(inactive, ServerStatus::Inactive);

        let err = interpret_server_status_output(
            exit_code(2),
            b"",
            b"failed with refresh_token=1//very-secret",
        )
        .expect_err("real error must fail");
        let msg = err.to_string();
        assert!(!msg.contains("1//very-secret"));
        assert!(msg.contains("refresh_token=[REDACTED]"));
    }
}
