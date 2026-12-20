//! Orca CLI integration for listing live terminal panes and sending commands.
//!
//! All subprocess execution resolves `orca` strictly from absolute `PATH`
//! entries, scrubs sensitive environment variables, enforces bounded timeouts,
//! and strips leading UTF-8 BOMs emitted by Windows shells before JSON parsing.

use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::AppError;
use crate::infra::fs::{resolve_binary_in_path, scrub_sensitive_env};

/// Default timeout applied to `orca` CLI subprocess invocations.
pub const DEFAULT_ORCA_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum allowed length (in bytes) for an Orca terminal handle.
pub const MAX_ORCA_HANDLE_LEN: usize = 128;

/// Poll interval while waiting for a child process with timeout.
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(15);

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
        let detail = value
            .get("error")
            .and_then(|err| {
                err.as_str()
                    .or_else(|| err.get("message").and_then(Value::as_str))
            })
            .unwrap_or("unknown error");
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
}

impl OrcaClient for CliOrcaClient {
    fn list_terminals(&self) -> Result<Vec<OrcaTerminal>, AppError> {
        let binary = resolve_binary_in_path("orca")?;
        let mut cmd = Command::new(binary);
        cmd.args(["terminal", "list", "--json"]);
        scrub_sensitive_env(&mut cmd);

        let output = run_command_with_timeout(&mut cmd, self.timeout)?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AppError::Transient(format!(
                "orca terminal list exited with {}: {}",
                output.status,
                stderr.trim()
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_terminal_list_json(&stdout)
    }

    fn send_command(&self, handle: &str, text: &str) -> Result<(), AppError> {
        let safe_handle = validate_orca_terminal_handle(handle)?;
        let safe_text = validate_send_text(text)?;

        let binary = resolve_binary_in_path("orca")?;
        let mut cmd = Command::new(binary);
        cmd.args([
            "terminal",
            "send",
            "--terminal",
            safe_handle,
            "--text",
            safe_text,
            "--enter",
            "--json",
        ]);
        scrub_sensitive_env(&mut cmd);

        let output = run_command_with_timeout(&mut cmd, self.timeout)?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AppError::Transient(format!(
                "orca terminal send exited with {}: {}",
                output.status,
                stderr.trim()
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

    let stdout_handle = thread::spawn(move || read_pipe(stdout_pipe));
    let stderr_handle = thread::spawn(move || read_pipe(stderr_pipe));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(exit_status) => break exit_status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(AppError::Transient(format!(
                    "subprocess timed out after {} ms",
                    timeout.as_millis()
                )));
            }
            None => thread::sleep(WAIT_POLL_INTERVAL),
        }
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();

    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn read_pipe<R: Read>(pipe: Option<R>) -> Vec<u8> {
    let Some(mut reader) = pipe else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    let _ = reader.read_to_end(&mut buf);
    buf
}
