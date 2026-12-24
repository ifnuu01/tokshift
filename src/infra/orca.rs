//! Orca CLI integration for listing live terminal panes and sending commands.
//!
//! All subprocess execution resolves `orca` strictly from absolute `PATH`
//! entries, scrubs sensitive environment variables, enforces bounded timeouts,
//! and strips leading UTF-8 BOMs emitted by Windows shells before JSON parsing.

use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::AppError;
use crate::core::quota::sanitize_stderr;
use crate::infra::fs::{resolve_binary_in_path, scrub_sensitive_env};
use crate::infra::process::args_of_process_with_env;

/// Default timeout applied to `orca` CLI subprocess invocations.
pub const DEFAULT_ORCA_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum allowed length (in bytes) for an Orca terminal handle.
pub const MAX_ORCA_HANDLE_LEN: usize = 128;

/// Maximum captured stdout/stderr bytes for Orca and live-switch subprocesses (2 MiB).
pub const MAX_ORCA_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum wait for pipe reader threads after the child exits or is killed.
const PIPE_JOIN_TIMEOUT: Duration = Duration::from_millis(500);

/// Chunk size used when draining subprocess pipes.
const PIPE_READ_CHUNK_BYTES: usize = 8 * 1024;

/// Poll interval while waiting for a child process with timeout.
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(15);

/// Delay between sending raw `/exit` and raw `\r` to an Orca terminal pane.
const ORCA_EXIT_ENTER_DELAY: Duration = Duration::from_millis(150);

/// Time an agent needs to stop its current turn before it accepts `/exit`.
const ORCA_INTERRUPT_DELAY: Duration = Duration::from_millis(400);

/// Most output lines requested from Orca per read.
const ORCA_READ_LINES: &str = "1000";

/// Most reads made to catch up with a pane's output.
const ORCA_MAX_READS: usize = 20;

/// Hardcoded raw control sequences permitted without `--enter`.
#[derive(Debug, Clone, Copy)]
enum RawControlSequence {
    Interrupt,
    ClearLine,
    ExitCommand,
    CarriageReturn,
}

impl RawControlSequence {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Interrupt => "\u{3}",
            Self::ClearLine => "\u{15}",
            Self::ExitCommand => "/exit",
            Self::CarriageReturn => "\r",
        }
    }
}

/// Controls whether `orca terminal send` appends `--enter`.
#[derive(Debug, Clone, Copy)]
enum SendEnterMode {
    WithEnter,
    Raw,
}

/// Windows process creation flag preventing a flashing console window.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Metadata for a live Orca-managed terminal pane.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OrcaTerminal {
    pub handle: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default, alias = "worktreePath", alias = "workspacePath")]
    pub workspace_path: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default, alias = "agentIdentity")]
    pub agent_identity: Option<String>,
    #[serde(default)]
    pub verdict: Option<String>,
    #[serde(default)]
    pub connected: Option<bool>,
    #[serde(default)]
    pub writable: Option<bool>,
    #[serde(default)]
    pub orphaned: bool,
    #[serde(default)]
    pub preview: Option<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
}

/// Validates that an Orca terminal handle contains only safe characters (`[A-Za-z0-9_-]`).
pub fn validate_orca_terminal_handle(handle: &str) -> Result<&str, AppError> {
    if handle.is_empty() {
        return Err(AppError::InvalidInput(
            "orca terminal handle must not be empty".to_owned(),
        ));
    }
    if handle.len() > MAX_ORCA_HANDLE_LEN {
        return Err(AppError::InvalidInput(format!(
            "orca terminal handle exceeds maximum length of {MAX_ORCA_HANDLE_LEN} bytes"
        )));
    }
    if !handle
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(AppError::InvalidInput(format!(
            "invalid orca terminal handle {handle:?}: only ASCII letters, digits, '_', and '-' are allowed"
        )));
    }
    Ok(handle)
}

/// Validates command text sent to a live Orca terminal pane.
fn validate_send_text(text: &str) -> Result<&str, AppError> {
    if text.is_empty() {
        return Err(AppError::InvalidInput(
            "orca command text must not be empty".to_owned(),
        ));
    }
    if text.chars().any(char::is_control) {
        return Err(AppError::InvalidInput(
            "orca command text must not contain control characters".to_owned(),
        ));
    }
    Ok(text)
}

/// Parses `orca terminal list --json` output after stripping any leading UTF-8 BOM.
///
/// Accepts the standard Orca envelope (`{ "ok": true, "result": { "terminals": [...] } }`),
/// a simplified object (`{ "terminals": [...] }`), or a bare JSON array of terminals.
pub fn parse_terminal_list_json(raw: &str) -> Result<Vec<OrcaTerminal>, AppError> {
    let cleaned = raw.trim_start_matches('\u{FEFF}').trim();
    if cleaned.is_empty() {
        return Err(AppError::Transient(
            "orca terminal list returned empty output".to_owned(),
        ));
    }

    let value: Value = serde_json::from_str(cleaned)?;
    check_orca_ok_envelope(&value, "terminal list")?;

    let terminals_value = value
        .get("result")
        .and_then(|res| res.get("terminals"))
        .or_else(|| value.get("terminals"))
        .or_else(|| value.is_array().then_some(&value))
        .ok_or_else(|| {
            AppError::Transient("orca terminal list JSON missing 'terminals' array".to_owned())
        })?;

    Ok(serde_json::from_value(terminals_value.clone())?)
}

fn check_orca_ok_envelope(value: &Value, op: &str) -> Result<(), AppError> {
    if value.get("ok").and_then(Value::as_bool) == Some(false) {
        let raw_detail = value
            .get("error")
            .and_then(|err| {
                err.as_str()
                    .or_else(|| err.get("message").and_then(Value::as_str))
            })
            .unwrap_or("unknown error");
        let detail = sanitize_stderr(raw_detail.as_bytes());
        return Err(AppError::Transient(format!("orca {op} failed: {detail}")));
    }
    Ok(())
}

/// Mockable boundary for interacting with live Orca terminal panes.
pub trait OrcaClient: Send + Sync {
    /// Lists live Orca-managed terminals.
    fn list_terminals(&self) -> Result<Vec<OrcaTerminal>, AppError>;

    /// Sends `text` followed by Enter to the specified Orca terminal handle.
    fn send_command(&self, handle: &str, text: &str) -> Result<(), AppError>;

    /// Sends `/exit` to terminate an interactive CLI agent in the target pane.
    fn send_exit(&self, handle: &str) -> Result<(), AppError> {
        self.send_command(handle, "/exit")
    }

    /// Sends a raw carriage return (`\r`) to the target pane.
    fn send_enter(&self, _handle: &str) -> Result<(), AppError> {
        Ok(())
    }

    /// Arguments the `agent` running in the pane was started with; empty when unknown.
    fn agent_args(&self, _agent: &str, _handle: &str) -> Vec<String> {
        Vec::new()
    }

    /// Marks the current end of the pane's output, or `None` when it cannot be read.
    fn output_cursor(&self, _handle: &str) -> Result<Option<String>, AppError> {
        Ok(None)
    }

    /// Returns what the pane printed after `cursor`.
    fn output_since(&self, _handle: &str, _cursor: &str) -> Result<String, AppError> {
        Ok(String::new())
    }
}

/// The part of `orca terminal read --json` used to follow a pane's output.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TerminalOutput {
    #[serde(default)]
    tail: Vec<String>,
    #[serde(default)]
    next_cursor: Option<String>,
    #[serde(default)]
    latest_cursor: Option<String>,
}

/// Mockable boundary for choosing which managed account Orca starts agents with.
pub trait OrcaAccountSelector: Send + Sync {
    /// Selects a Claude account by its Orca id (or `system`).
    fn select_claude_account(&self, orca_id: &str) -> Result<(), AppError>;
}

/// Production [`OrcaClient`] backed by the `orca` CLI executable in `PATH`.
#[derive(Debug, Clone)]
pub struct CliOrcaClient {
    timeout: Duration,
}

impl Default for CliOrcaClient {
    fn default() -> Self {
        Self::new(DEFAULT_ORCA_TIMEOUT)
    }
}

impl CliOrcaClient {
    /// Creates a CLI client enforcing `timeout` on every `orca` subprocess call.
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }

    fn send_raw_sequence(&self, handle: &str, seq: RawControlSequence) -> Result<(), AppError> {
        let safe_handle = validate_orca_terminal_handle(handle)?;
        self.exec_terminal_send(safe_handle, seq.as_str(), SendEnterMode::Raw)
    }

    fn read_output(&self, handle: &str, cursor: Option<&str>) -> Result<TerminalOutput, AppError> {
        let safe_handle = validate_orca_terminal_handle(handle)?;
        let mut cmd = Command::new(resolve_binary_in_path("orca")?);
        cmd.args(["terminal", "read", "--terminal", safe_handle])
            .args(["--limit", ORCA_READ_LINES, "--json"]);
        if let Some(cursor) = cursor {
            cmd.args(["--cursor", cursor]);
        }
        scrub_sensitive_env(&mut cmd);

        let output = run_command_with_timeout(&mut cmd, self.timeout)?;
        if !output.status.success() {
            let clean_err = sanitize_stderr(&output.stderr);
            return Err(AppError::Transient(format!(
                "orca terminal read exited with {}: {clean_err}",
                output.status
            )));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let value: Value = serde_json::from_str(stdout.trim_start_matches('\u{FEFF}').trim())?;
        check_orca_ok_envelope(&value, "terminal read")?;
        Ok(serde_json::from_value(value["result"]["terminal"].clone())?)
    }

    fn exec_terminal_send(
        &self,
        safe_handle: &str,
        text: &str,
        mode: SendEnterMode,
    ) -> Result<(), AppError> {
        let binary = resolve_binary_in_path("orca")?;
        let mut cmd = Command::new(binary);
        cmd.args([
            "terminal",
            "send",
            "--terminal",
            safe_handle,
            "--text",
            text,
        ]);
        if matches!(mode, SendEnterMode::WithEnter) {
            cmd.arg("--enter");
        }
        cmd.arg("--json");
        scrub_sensitive_env(&mut cmd);

        let output = run_command_with_timeout(&mut cmd, self.timeout)?;
        if !output.status.success() {
            let clean_err = sanitize_stderr(&output.stderr);
            return Err(AppError::Transient(format!(
                "orca terminal send exited with {}: {clean_err}",
                output.status
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let cleaned = stdout.trim_start_matches('\u{FEFF}').trim();
        if !cleaned.is_empty() {
            let value: Value = serde_json::from_str(cleaned)?;
            check_orca_ok_envelope(&value, "terminal send")?;
        }

        Ok(())
    }
}

impl OrcaAccountSelector for CliOrcaClient {
    fn select_claude_account(&self, orca_id: &str) -> Result<(), AppError> {
        let safe_id = validate_orca_terminal_handle(orca_id)?;
        let binary = resolve_binary_in_path("orca")?;
        let mut cmd = Command::new(binary);
        cmd.args([
            "account",
            "select",
            "--agent",
            "claude",
            "--account",
            safe_id,
            "--json",
        ]);
        scrub_sensitive_env(&mut cmd);

        let output = run_command_with_timeout(&mut cmd, self.timeout)?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let cleaned = stdout.trim_start_matches('\u{FEFF}').trim();
        if let Ok(value) = serde_json::from_str::<Value>(cleaned) {
            check_orca_ok_envelope(&value, "account select")?;
        }
        if !output.status.success() {
            let clean_err = sanitize_stderr(&output.stderr);
            return Err(AppError::Transient(format!(
                "Orca could not switch the Claude account; check that Orca is open and try again: {clean_err}"
            )));
        }
        Ok(())
    }
}

impl OrcaClient for CliOrcaClient {
    fn agent_args(&self, agent: &str, handle: &str) -> Vec<String> {
        // Orca gives everything started in a pane that pane's handle.
        args_of_process_with_env(agent, "ORCA_TERMINAL_HANDLE", handle).unwrap_or_default()
    }

    fn list_terminals(&self) -> Result<Vec<OrcaTerminal>, AppError> {
        let binary = resolve_binary_in_path("orca")?;
        let mut cmd = Command::new(binary);
        cmd.args(["terminal", "list", "--json"]);
        scrub_sensitive_env(&mut cmd);

        let output = run_command_with_timeout(&mut cmd, self.timeout)?;
        if !output.status.success() {
            let clean_err = sanitize_stderr(&output.stderr);
            return Err(AppError::Transient(format!(
                "orca terminal list exited with {}: {clean_err}",
                output.status
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_terminal_list_json(&stdout)
    }

    fn send_command(&self, handle: &str, text: &str) -> Result<(), AppError> {
        let safe_handle = validate_orca_terminal_handle(handle)?;
        let safe_text = validate_send_text(text)?;
        self.exec_terminal_send(safe_handle, safe_text, SendEnterMode::WithEnter)
    }

    fn send_exit(&self, handle: &str) -> Result<(), AppError> {
        // Stop the current turn and drop an unsent draft, or `/exit` would be added to it.
        self.send_raw_sequence(handle, RawControlSequence::Interrupt)?;
        thread::sleep(ORCA_INTERRUPT_DELAY);
        self.send_raw_sequence(handle, RawControlSequence::ClearLine)?;
        self.send_raw_sequence(handle, RawControlSequence::ExitCommand)?;
        thread::sleep(ORCA_EXIT_ENTER_DELAY);
        self.send_enter(handle)
    }

    fn send_enter(&self, handle: &str) -> Result<(), AppError> {
        self.send_raw_sequence(handle, RawControlSequence::CarriageReturn)
    }

    fn output_cursor(&self, handle: &str) -> Result<Option<String>, AppError> {
        Ok(self.read_output(handle, None)?.latest_cursor)
    }

    fn output_since(&self, handle: &str, cursor: &str) -> Result<String, AppError> {
        let mut cursor = cursor.to_owned();
        let mut lines = Vec::new();
        for _ in 0..ORCA_MAX_READS {
            let page = self.read_output(handle, Some(&cursor))?;
            lines.extend(page.tail);
            match page.next_cursor {
                Some(next) if next != cursor && page.latest_cursor.as_ref() != Some(&next) => {
                    cursor = next;
                }
                _ => break,
            }
        }
        Ok(lines.join("\n"))
    }
}

/// Runs a `std::process::Command` with piped stdout/stderr and a bounded timeout.
///
/// Drains stdout and stderr on dedicated reader threads to prevent pipe buffer
/// deadlocks, kills and reaps the child if `timeout` elapses, and suppresses
/// console window flashing on Windows.
pub(crate) fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
) -> Result<Output, AppError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let (stdout_tx, stdout_rx) = mpsc::sync_channel::<Vec<u8>>(1);
    let (stderr_tx, stderr_rx) = mpsc::sync_channel::<Vec<u8>>(1);

    let _stdout_handle = thread::spawn(move || {
        let _ = stdout_tx.send(read_pipe_bounded(stdout_pipe, MAX_ORCA_OUTPUT_BYTES));
    });
    let _stderr_handle = thread::spawn(move || {
        let _ = stderr_tx.send(read_pipe_bounded(stderr_pipe, MAX_ORCA_OUTPUT_BYTES));
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(exit_status) => break exit_status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let join_deadline = Instant::now() + PIPE_JOIN_TIMEOUT;
                let _ = recv_until(&stdout_rx, join_deadline);
                let _ = recv_until(&stderr_rx, join_deadline);
                return Err(AppError::Transient(format!(
                    "subprocess timed out after {} ms",
                    timeout.as_millis()
                )));
            }
            None => thread::sleep(WAIT_POLL_INTERVAL),
        }
    };

    let join_deadline = Instant::now() + PIPE_JOIN_TIMEOUT;
    let stdout = recv_until(&stdout_rx, join_deadline);
    let stderr = recv_until(&stderr_rx, join_deadline);

    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn recv_until(rx: &mpsc::Receiver<Vec<u8>>, deadline: Instant) -> Vec<u8> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return rx.try_recv().unwrap_or_default();
    }
    rx.recv_timeout(remaining).unwrap_or_default()
}

fn read_pipe_bounded<R: Read>(pipe: Option<R>, limit: usize) -> Vec<u8> {
    let Some(mut reader) = pipe else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    let mut scratch = vec![0_u8; PIPE_READ_CHUNK_BYTES];

    loop {
        match reader.read(&mut scratch) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = limit.saturating_sub(buf.len());
                if remaining > 0 {
                    buf.extend_from_slice(&scratch[..n.min(remaining)]);
                }
            }
        }
    }

    buf
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn read_pipe_bounded_caps_output_at_limit() {
        let payload = vec![b'a'; 64 * 1024];
        let captured = read_pipe_bounded(Some(Cursor::new(payload)), 1024);
        assert_eq!(captured.len(), 1024);

        let big = vec![b'b'; MAX_ORCA_OUTPUT_BYTES + 4096];
        let capped = read_pipe_bounded(Some(Cursor::new(big)), MAX_ORCA_OUTPUT_BYTES);
        assert_eq!(capped.len(), MAX_ORCA_OUTPUT_BYTES);
    }

    #[test]
    fn check_orca_ok_envelope_sanitizes_secret_error_detail() {
        let val = serde_json::json!({
            "ok": false,
            "error": "access_token=ya29.leak-secret failed"
        });
        let err = check_orca_ok_envelope(&val, "terminal send").expect_err("must fail");
        let msg = err.to_string();
        assert!(!msg.contains("ya29.leak-secret"));
        assert!(msg.contains("access_token=[REDACTED]"));
    }

    #[test]
    fn run_command_with_timeout_returns_cleanly_on_timeout() {
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "ping -n 6 127.0.0.1 >NUL"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sh");
            c.args(["-c", "sleep 5"]);
            c
        };

        let start = Instant::now();
        let err = run_command_with_timeout(&mut cmd, Duration::from_millis(120))
            .expect_err("command must time out");
        assert!(matches!(err, AppError::Transient(_)));
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn raw_control_sequences_are_hardcoded() {
        assert_eq!(RawControlSequence::ExitCommand.as_str(), "/exit");
        assert_eq!(RawControlSequence::CarriageReturn.as_str(), "\r");
    }

    #[test]
    fn send_exit_and_send_enter_validate_handle_immediately() {
        let client = CliOrcaClient::default();
        let exit_err = client
            .send_exit("bad;handle")
            .expect_err("invalid handle must fail");
        assert!(matches!(exit_err, AppError::InvalidInput(_)));

        let enter_err = client
            .send_enter("bad;handle")
            .expect_err("invalid handle must fail");
        assert!(matches!(enter_err, AppError::InvalidInput(_)));
    }
}
