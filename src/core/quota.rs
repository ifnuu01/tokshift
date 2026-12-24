//! 100% dynamic quota parsing, countdown formatting, and CLI fetcher.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use super::{AccountId, AppError, ProviderKind, QuotaBucket, QuotaGroup, QuotaReport, QuotaWindow};
use crate::infra::fs as infra_fs;
use crate::infra::http::{HttpClient, is_blocked_by_network};

/// Default timeout for running `agy usage --json` (or legacy `agy -p "/quota"`).
pub const DEFAULT_QUOTA_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum captured stdout/stderr size for quota subprocesses (2 MiB).
pub const MAX_SUBPROCESS_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum sanitized stderr length returned in [`AppError::Transient`] (512 bytes).
pub const MAX_SANITIZED_STDERR_BYTES: usize = 512;

/// Windows process creation flag preventing a flashing console window.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";
const READ_CHUNK_BYTES: usize = 8 * 1024;

#[derive(Debug, Deserialize)]
struct RawQuotaGroup {
    #[serde(default)]
    id: String,
    #[serde(default, alias = "displayName", alias = "display_name")]
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    buckets: Vec<RawQuotaBucket>,
}

#[derive(Debug, Deserialize)]
struct RawQuotaBucket {
    #[serde(default)]
    id: String,
    #[serde(
        default,
        alias = "displayName",
        alias = "display_name",
        alias = "label"
    )]
    name: String,
    #[serde(default)]
    window: String,
    #[serde(default, alias = "remainingFraction")]
    remaining_fraction: Option<f64>,
    #[serde(default, alias = "remainingPercentage", alias = "percentage")]
    remaining_pct: Option<f64>,
    #[serde(default, alias = "resetTime", alias = "reset_time", alias = "resetAt")]
    reset_at: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

/// Parses either `agy usage --json` or legacy `agy -p "/quota" --output-format json`
/// dynamically into a [`QuotaReport`] without any hardcoded model names.
pub fn parse_agy_quota_json(
    bytes: &[u8],
    account_id: &AccountId,
    now: DateTime<Utc>,
) -> Result<QuotaReport, AppError> {
    let trimmed = bytes.strip_prefix(UTF8_BOM).unwrap_or(bytes);
    let value: serde_json::Value = serde_json::from_slice(trimmed)?;
    let groups_val = extract_groups_value(&value).ok_or_else(|| {
        AppError::InvalidInput("quota JSON payload missing 'groups' array".to_owned())
    })?;
    let raw_groups: Vec<RawQuotaGroup> = serde_json::from_value(groups_val.clone())?;
    let groups = raw_groups.into_iter().map(convert_group).collect();

    Ok(QuotaReport {
        provider: ProviderKind::Agy,
        account_id: account_id.clone(),
        groups,
        fetched_at: now,
    })
}

fn extract_groups_value(root: &serde_json::Value) -> Option<&serde_json::Value> {
    let candidates = [
        root.get("command")
            .and_then(|v| v.get("data"))
            .and_then(|v| v.get("groups")),
        root.get("data").and_then(|v| v.get("groups")),
        root.get("quota").and_then(|v| v.get("groups")),
        root.get("usage").and_then(|v| v.get("groups")),
        root.get("groups"),
    ];
    candidates
        .into_iter()
        .flatten()
        .find(|value| value.is_array())
}

fn convert_group(raw: RawQuotaGroup) -> QuotaGroup {
    let buckets = raw.buckets.into_iter().map(convert_bucket).collect();
    QuotaGroup {
        id: raw.id,
        name: raw.name,
        description: non_empty_trimmed(raw.description),
        buckets,
    }
}

fn convert_bucket(raw: RawQuotaBucket) -> QuotaBucket {
    let window = window_from_raw(&raw.window, &raw.id, &raw.name);
    let label = if !raw.name.trim().is_empty() {
        raw.name.trim().to_owned()
    } else if !raw.id.trim().is_empty() {
        raw.id.trim().to_owned()
    } else {
        window.as_str().to_owned()
    };
    let reset_at = raw.reset_at.as_deref().and_then(parse_reset_rfc3339);
    let remaining_fraction = raw
        .remaining_fraction
        .or_else(|| raw.remaining_pct.map(|pct| pct / 100.0))
        .unwrap_or(0.0);

    QuotaBucket::new(
        raw.id,
        label,
        window,
        remaining_fraction,
        reset_at,
        non_empty_trimmed(raw.description),
    )
}

/// Maps raw provider window metadata (`window`, `id`, `name`) into a [`QuotaWindow`].
///
/// Recognizes `"5h"` / `"five hour"` / `"5-hour"` -> [`QuotaWindow::FiveHour`],
/// `"daily"` -> [`QuotaWindow::Daily`], `"weekly"` -> [`QuotaWindow::Weekly`],
/// and preserves anything else as [`QuotaWindow::Custom`].
pub fn window_from_raw(window: &str, id: &str, name: &str) -> QuotaWindow {
    for candidate in [window, id, name] {
        if let Some(known) = classify_known_window(candidate) {
            return known;
        }
    }

    let label = [window, name, id]
        .into_iter()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or("custom")
        .to_owned();

    QuotaWindow::Custom(label)
}

fn classify_known_window(raw: &str) -> Option<QuotaWindow> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }

    if normalized.contains("5h")
        || normalized.contains("five hour")
        || normalized.contains("five-hour")
        || normalized.contains("five_hour")
        || normalized.contains("5-hour")
        || normalized.contains("5_hour")
    {
        return Some(QuotaWindow::FiveHour);
    }
    if normalized.contains("daily") {
        return Some(QuotaWindow::Daily);
    }
    if normalized.contains("weekly") {
        return Some(QuotaWindow::Weekly);
    }
    None
}

fn parse_reset_at(raw: Option<&str>) -> Option<DateTime<Utc>> {
    let text = raw?.trim();
    if text.is_empty() {
        return None;
    }

    match DateTime::parse_from_rfc3339(text) {
        Ok(dt) => Some(dt.with_timezone(&Utc)),
        Err(err) => {
            tracing::warn!(reset_at = text, error = %err, "ignoring invalid quota reset_at timestamp");
            None
        }
    }
}

fn non_empty_trimmed(value: Option<String>) -> Option<String> {
    value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

/// Formats the time remaining until `reset_at` relative to `now`.
///
/// Pure helper shared across CLI and TUI layers.
pub fn format_countdown(reset_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> String {
    let Some(target) = reset_at else {
        return "N/A".to_owned();
    };

    let delta = target.signed_duration_since(now);
    let total_secs = delta.num_seconds();
    if total_secs <= 0 {
        return "now".to_owned();
    }

    let days = total_secs / 86_400;
    let hours = (total_secs % 86_400) / 3_600;
    let minutes = (total_secs % 3_600) / 60;

    if days > 0 {
        if hours > 0 {
            format!("{days}d {hours}h")
        } else {
            format!("{days}d")
        }
    } else if hours > 0 {
        if minutes > 0 {
            format!("{hours}h {minutes}m")
        } else {
            format!("{hours}h")
        }
    } else if minutes > 0 {
        format!("{minutes}m")
    } else {
        format!("{total_secs}s")
    }
}

/// Async boundary for fetching an account's dynamic quota report.
pub trait QuotaFetcher: Send + Sync {
    fn fetch_quota(
        &self,
        account_id: &AccountId,
        now: DateTime<Utc>,
    ) -> impl Future<Output = Result<QuotaReport, AppError>> + Send;
}

/// Hard timeout for a single OAuth usage endpoint request.
pub const OAUTH_USAGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Performs an authenticated GET against an undocumented OAuth usage endpoint and
/// returns the parsed JSON body.
///
/// Never logs the token. Maps 401/403 to [`AppError::AuthRequired`], 429 and other
/// non-success statuses to [`AppError::Transient`], and malformed JSON to
/// [`AppError::InvalidInput`] so callers can keep the cached quota.
pub async fn fetch_oauth_usage_json(
    http: &HttpClient,
    url: &str,
    token: &SecretString,
    headers: &[(&str, &str)],
    label: &str,
) -> Result<serde_json::Value, AppError> {
    let resp = tokio::time::timeout(
        OAUTH_USAGE_TIMEOUT,
        http.get_bearer_with_headers(url, token, headers),
    )
    .await
    .map_err(|_| AppError::Transient(format!("{label} usage request timed out")))??;

    match resp.status {
        status if is_blocked_by_network(status, &resp.body) => Err(AppError::Transient(format!(
            "{label} usage request failed: the connection was blocked (HTTP 403); check your network or VPN and try again"
        ))),
        401 | 403 => Err(AppError::AuthRequired(format!(
            "{label} usage endpoint rejected the access token (HTTP {}); sign in again via the native CLI",
            resp.status
        ))),
        429 => Err(AppError::Transient(format!(
            "{label} usage endpoint rate-limited the request (HTTP 429); keeping cached quota"
        ))),
        status if !(200..300).contains(&status) => Err(AppError::Transient(format!(
            "{label} usage endpoint returned HTTP {status}"
        ))),
        _ => serde_json::from_str(resp.body.trim_start_matches('\u{feff}')).map_err(|_| {
            AppError::InvalidInput(format!("{label} usage endpoint returned malformed JSON"))
        }),
    }
}

/// Builds a bucket from a provider-reported *used* percentage.
///
/// `remaining_pct = (100 - used).clamp(0, 100)`; returns `None` for non-finite input.
pub fn bucket_from_used_pct(
    id: &str,
    label: &str,
    window: QuotaWindow,
    used_pct: f64,
    reset_at: Option<DateTime<Utc>>,
) -> Option<QuotaBucket> {
    if !used_pct.is_finite() {
        return None;
    }
    let remaining = (100.0 - used_pct).clamp(0.0, 100.0);
    Some(QuotaBucket::new(
        id,
        label,
        window,
        remaining / 100.0,
        sanitize_reset(reset_at),
        None,
    ))
}

/// Drops Go zero-time and otherwise implausible (pre-2000) reset timestamps.
pub fn sanitize_reset(reset_at: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    reset_at.filter(|dt| dt.timestamp() >= 946_684_800)
}

/// Parses an RFC3339 reset timestamp, sanitizing zero-time and invalid values.
pub fn parse_reset_rfc3339(raw: &str) -> Option<DateTime<Utc>> {
    sanitize_reset(parse_reset_at(Some(raw)))
}

/// Returns explicit platform fallback directories checked after absolute `PATH`
/// entries when resolving `agy`.
pub fn agy_fallback_dirs() -> Vec<PathBuf> {
    super::live_switch::provider_fallback_dirs(ProviderKind::Agy)
}

/// Resolves `binary` safely: returns absolute paths directly, and resolves bare
/// executable names strictly from absolute `PATH` entries plus [`agy_fallback_dirs`].
pub fn resolve_agy_binary(binary: &Path) -> Result<PathBuf, AppError> {
    if binary.is_absolute() {
        return Ok(binary.to_path_buf());
    }
    let name = binary
        .to_str()
        .ok_or_else(|| AppError::InvalidInput("binary name must be valid UTF-8".to_owned()))?;
    infra_fs::resolve_binary_with_fallbacks(name, &agy_fallback_dirs())
}

/// Strips ANSI escapes and control characters, redacts `Bearer <token>` values,
/// and truncates `stderr` strictly to `<= MAX_SANITIZED_STDERR_BYTES` bytes.
pub fn sanitize_stderr(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let stripped = strip_ansi_and_control(&text);
    let redacted_bearer = redact_bearer_tokens(&stripped);
    let redacted = redact_secret_kv_pairs(&redacted_bearer);
    let collapsed = collapse_whitespace(&redacted);
    truncate_utf8_bytes(&collapsed, MAX_SANITIZED_STDERR_BYTES)
}

fn strip_ansi_and_control(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for esc in chars.by_ref() {
                        if ('@'..='~').contains(&esc) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(esc) = chars.next() {
                        if esc == '\x07' {
                            break;
                        }
                        if esc == '\x1b' && chars.peek().copied() == Some('\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }

        if matches!(ch, '\r' | '\n' | '\t') {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }

    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;

    while idx < bytes.len() {
        if let Some(rest) = bytes.get(idx..idx + 6)
            && rest.eq_ignore_ascii_case(b"bearer")
            && bytes.get(idx + 6).is_some_and(u8::is_ascii_whitespace)
            && (idx == 0 || !bytes.get(idx - 1).is_some_and(u8::is_ascii_alphanumeric))
        {
            out.push_str("Bearer ");
            idx += 6;
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            let token_start = idx;
            while idx < bytes.len() && !is_bearer_delimiter(bytes[idx]) {
                idx += 1;
            }
            if idx > token_start {
                out.push_str("[REDACTED]");
            }
            continue;
        }

        let Some(ch) = input[idx..].chars().next() else {
            break;
        };
        out.push(ch);
        idx += ch.len_utf8();
    }

    out
}

fn is_bearer_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}')
}

fn is_kv_delimiter(b: u8) -> bool {
    is_bearer_delimiter(b) || b == b'&'
}

fn redact_secret_kv_pairs(input: &str) -> String {
    const SECRET_KEYS: [&str; 3] = ["access_token", "refresh_token", "client_secret"];

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;

    while idx < bytes.len() {
        if let Some((after_sep, prefix_end)) = match_secret_kv_prefix(bytes, idx, &SECRET_KEYS) {
            out.push_str(&input[idx..prefix_end]);
            let mut cursor = after_sep;
            while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t') {
                out.push(char::from(bytes[cursor]));
                cursor += 1;
            }
            if let Some(&quote @ (b'"' | b'\'')) = bytes.get(cursor) {
                out.push(char::from(quote));
                cursor += 1;
                let val_start = cursor;
                while cursor < bytes.len() && bytes[cursor] != quote {
                    if bytes[cursor] == b'\\' && cursor + 1 < bytes.len() {
                        cursor += 2;
                    } else {
                        cursor += 1;
                    }
                }
                if cursor > val_start {
                    out.push_str("[REDACTED]");
                }
                if cursor < bytes.len() && bytes[cursor] == quote {
                    out.push(char::from(quote));
                    cursor += 1;
                }
                idx = cursor;
                continue;
            }
            let val_start = cursor;
            while cursor < bytes.len() && !is_kv_delimiter(bytes[cursor]) {
                cursor += 1;
            }
            if cursor > val_start {
                out.push_str("[REDACTED]");
                idx = cursor;
                continue;
            }
            idx = cursor;
            continue;
        }

        let Some(ch) = input[idx..].chars().next() else {
            break;
        };
        out.push(ch);
        idx += ch.len_utf8();
    }

    out
}

fn match_secret_kv_prefix(bytes: &[u8], idx: usize, keys: &[&str]) -> Option<(usize, usize)> {
    if idx > 0 {
        let prev = bytes[idx - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' {
            return None;
        }
    }
    for key in keys {
        let key_bytes = key.as_bytes();
        let Some(candidate) = bytes.get(idx..idx + key_bytes.len()) else {
            continue;
        };
        if !candidate.eq_ignore_ascii_case(key_bytes) {
            continue;
        }
        let mut pos = idx + key_bytes.len();
        if matches!(bytes.get(pos), Some(b'"' | b'\'')) {
            pos += 1;
        }
        while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
            pos += 1;
        }
        if matches!(bytes.get(pos), Some(b'=' | b':')) {
            pos += 1;
            return Some((pos, pos));
        }
    }
    None
}

fn collapse_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
            }
            prev_space = true;
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> String {
    const SUFFIX: &str = "...";
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    if max_bytes <= SUFFIX.len() {
        return SUFFIX[..max_bytes].to_owned();
    }
    let limit = max_bytes - SUFFIX.len();
    let mut end = limit;
    while !input.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + SUFFIX.len());
    out.push_str(&input[..end]);
    out.push_str(SUFFIX);
    out
}

/// Returns `true` when `agy usage --json` failed because the installed `agy`
/// version does not support the `usage` subcommand.
pub fn is_unsupported_usage_subcommand(stderr: &[u8], stdout: &[u8]) -> bool {
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(stderr),
        String::from_utf8_lossy(stdout)
    )
    .to_ascii_lowercase();

    [
        "unknown command",
        "unrecognized subcommand",
        "invalid subcommand",
        "unknown subcommand",
        "no such subcommand",
        "unexpected argument",
        "unknown option",
        "not a valid subcommand",
        "unsupported",
    ]
    .iter()
    .any(|needle| combined.contains(needle))
}

struct BoundedOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
}

async fn read_bounded_pipe<R: AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut scratch = vec![0_u8; READ_CHUNK_BYTES];
    let mut truncated = false;

    loop {
        let n = reader.read(&mut scratch).await?;
        if n == 0 {
            break;
        }
        let remaining = limit.saturating_sub(buf.len());
        if remaining > 0 {
            let take = n.min(remaining);
            buf.extend_from_slice(&scratch[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }

    Ok((buf, truncated))
}

async fn run_bounded_command(
    binary: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<BoundedOutput, AppError> {
    let mut cmd = Command::new(binary);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    infra_fs::scrub_sensitive_env_tokio(&mut cmd);

    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn()?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| AppError::Transient("failed to capture subprocess stdout".to_owned()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| AppError::Transient("failed to capture subprocess stderr".to_owned()))?;

    let run = async {
        let (stdout_res, stderr_res, status_res) = tokio::join!(
            read_bounded_pipe(stdout_pipe, MAX_SUBPROCESS_OUTPUT_BYTES),
            read_bounded_pipe(stderr_pipe, MAX_SUBPROCESS_OUTPUT_BYTES),
            child.wait()
        );
        let (stdout, stdout_truncated) = stdout_res?;
        let (stderr, _stderr_truncated) = stderr_res?;
        let status = status_res?;
        Ok::<_, std::io::Error>(BoundedOutput {
            status,
            stdout,
            stderr,
            stdout_truncated,
        })
    };

    tokio::time::timeout(timeout, run)
        .await
        .map_err(|_| {
            AppError::Transient(format!(
                "quota command timed out after {}s",
                timeout.as_secs()
            ))
        })?
        .map_err(AppError::from)
}

/// Fetches quota by running `agy usage --json` (falling back to
/// `agy -p "/quota" --output-format json` when `usage` is unsupported)
/// using safe binary resolution, scrubbed env, bounded pipes, and sanitized stderr.
#[derive(Debug, Clone)]
pub struct AgyCliQuotaFetcher {
    binary: PathBuf,
    timeout: Duration,
}

impl Default for AgyCliQuotaFetcher {
    fn default() -> Self {
        Self::new("agy", DEFAULT_QUOTA_TIMEOUT)
    }
}

impl AgyCliQuotaFetcher {
    /// Creates a fetcher executing `binary` with the specified subprocess `timeout`.
    pub fn new(binary: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            binary: binary.into(),
            timeout,
        }
    }
}

impl QuotaFetcher for AgyCliQuotaFetcher {
    async fn fetch_quota(
        &self,
        account_id: &AccountId,
        now: DateTime<Utc>,
    ) -> Result<QuotaReport, AppError> {
        let resolved_bin = resolve_agy_binary(&self.binary)?;
        let primary =
            run_bounded_command(&resolved_bin, &["usage", "--json"], self.timeout).await?;

        let selected = if primary.status.success() {
            primary
        } else if is_unsupported_usage_subcommand(&primary.stderr, &primary.stdout) {
            tracing::debug!(
                binary = %resolved_bin.display(),
                "agy usage subcommand unsupported; falling back to -p /quota --output-format json"
            );
            run_bounded_command(
                &resolved_bin,
                &["-p", "/quota", "--output-format", "json"],
                self.timeout,
            )
            .await?
        } else {
            let clean_err = sanitize_stderr(&primary.stderr);
            return Err(AppError::Transient(format!(
                "quota command exited with {}: {clean_err}",
                primary.status
            )));
        };

        if !selected.status.success() {
            let clean_err = sanitize_stderr(&selected.stderr);
            return Err(AppError::Transient(format!(
                "quota command exited with {}: {clean_err}",
                selected.status
            )));
        }
        if selected.stdout_truncated {
            return Err(AppError::Transient(
                "quota command stdout exceeded 2 MiB limit".to_owned(),
            ));
        }

        parse_agy_quota_json(&selected.stdout, account_id, now)
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn window_from_raw_maps_known_and_custom_windows() {
        assert_eq!(window_from_raw("5h", "", ""), QuotaWindow::FiveHour);
        assert_eq!(
            window_from_raw("", "gemini-5-hour", "Rolling"),
            QuotaWindow::FiveHour
        );
        assert_eq!(
            window_from_raw("Five Hour Window", "", ""),
            QuotaWindow::FiveHour
        );
        assert_eq!(window_from_raw("daily", "", ""), QuotaWindow::Daily);
        assert_eq!(
            window_from_raw("", "slot-weekly", "Reset"),
            QuotaWindow::Weekly
        );
        assert_eq!(
            window_from_raw("monthly", "q-monthly", "Monthly"),
            QuotaWindow::Custom("monthly".to_owned())
        );
        assert_eq!(
            window_from_raw("", "", ""),
            QuotaWindow::Custom("custom".to_owned())
        );
    }

    #[test]
    fn parse_agy_quota_json_handles_empty_and_invalid_reset_at() {
        let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let account = AccountId::parse("dev@example.com").expect("valid account");
        let payload = br#"{
            "command": {
                "data": {
                    "groups": [{
                        "id": "alpha",
                        "name": "Alpha Models",
                        "buckets": [
                            { "id": "b1", "name": "Empty Reset", "window": "daily", "remaining_fraction": 0.5, "reset_at": "   " },
                            { "id": "b2", "name": "Bad Reset", "window": "weekly", "remaining_fraction": 0.8, "reset_at": "not-a-date" }
                        ]
                    }]
                }
            }
        }"#;

        let report = parse_agy_quota_json(payload, &account, now).expect("valid payload");
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].buckets[0].reset_at, None);
        assert_eq!(report.groups[0].buckets[1].reset_at, None);
    }

    #[test]
    fn parse_agy_quota_json_supports_usage_flat_and_percentage_fields() {
        let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let account = AccountId::parse("usage@example.com").expect("valid account");
        let bom_flat = b"\xEF\xBB\xBF{
            \"groups\": [{
                \"id\": \"gemini\",
                \"displayName\": \"Gemini Models\",
                \"buckets\": [
                    { \"id\": \"g-5h\", \"label\": \"5-Hour\", \"window\": \"5h\", \"percentage\": 72.5, \"resetAt\": \"2026-12-20T15:00:00Z\" }
                ]
            }]
        }";
        let report = parse_agy_quota_json(bom_flat, &account, now).expect("parse flat usage json");
        assert_eq!(report.groups.len(), 1);
        assert!((report.groups[0].buckets[0].remaining_pct - 72.5).abs() < 1e-9);
        assert!(report.groups[0].buckets[0].reset_at.is_some());

        let data_wrapped = br#"{
            "data": {
                "groups": [{
                    "id": "3p",
                    "name": "3P Models",
                    "buckets": [
                        { "id": "p-wk", "name": "Weekly", "window": "weekly", "remainingFraction": 0.4 }
                    ]
                }]
            }
        }"#;
        let report2 =
            parse_agy_quota_json(data_wrapped, &account, now).expect("parse data.groups json");
        assert!((report2.groups[0].buckets[0].remaining_pct - 40.0).abs() < 1e-9);

        assert!(parse_agy_quota_json(br#"{"ok":true}"#, &account, now).is_err());
    }

    #[test]
    fn sanitize_stderr_strips_ansi_control_redacts_bearer_and_truncates() {
        let raw = format!(
            "\x1b[31mError:\x1b[0m\tAuthorization: Bearer ya29.super-secret-token-value\r\n\x07\x1b]0;title\x07{}",
            "x".repeat(700)
        );
        let clean = sanitize_stderr(raw.as_bytes());
        assert!(clean.len() <= MAX_SANITIZED_STDERR_BYTES);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains("ya29.super-secret-token-value"));
        assert!(clean.contains("Bearer [REDACTED]"));
        assert!(clean.ends_with("..."));
    }

    #[test]
    fn resolve_agy_binary_returns_absolute_or_uses_fallback_resolver() {
        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(windows)]
        let bin_path = dir.path().join("agy.exe");
        #[cfg(not(windows))]
        let bin_path = dir.path().join("agy");
        std::fs::write(&bin_path, b"bin").expect("write bin");

        assert_eq!(
            resolve_agy_binary(&bin_path).expect("absolute path"),
            bin_path
        );
        assert!(resolve_agy_binary(Path::new("..\\evil-agy")).is_err());
    }

    #[tokio::test]
    async fn agy_cli_fetcher_scrubs_env_and_falls_back_on_unknown_usage_subcommand() {
        let dir = tempfile::tempdir().expect("tempdir");
        let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let account = AccountId::parse("subproc@example.com").expect("valid account");

        #[cfg(windows)]
        let (primary_script, fallback_script, err_script) = {
            let p = dir.path().join("agy_primary.cmd");
            std::fs::write(
                &p,
                "@echo off\r\nif defined AGY_SWITCH_KEY_HEX exit /b 9\r\nif \"%1\"==\"usage\" if \"%2\"==\"--json\" (\r\n  echo {\"groups\":[{\"id\":\"g\",\"name\":\"Gemini\",\"buckets\":[{\"id\":\"g-5h\",\"name\":\"5h\",\"window\":\"5h\",\"remaining_fraction\":0.85}]}]}\r\n  exit /b 0\r\n)\r\nexit /b 2\r\n",
            )
            .expect("write primary cmd");

            let f = dir.path().join("agy_fallback.cmd");
            std::fs::write(
                &f,
                "@echo off\r\nif \"%1\"==\"usage\" (\r\n  echo error: unknown command usage 1>&2\r\n  exit /b 2\r\n)\r\nif \"%1\"==\"-p\" (\r\n  echo {\"command\":{\"data\":{\"groups\":[{\"id\":\"g\",\"name\":\"Gemini\",\"buckets\":[{\"id\":\"g-5h\",\"name\":\"5h\",\"window\":\"5h\",\"remaining_fraction\":0.55}]}]}}}\r\n  exit /b 0\r\n)\r\nexit /b 1\r\n",
            )
            .expect("write fallback cmd");

            let e = dir.path().join("agy_err.cmd");
            std::fs::write(
                &e,
                "@echo off\r\necho Authorization: Bearer secret-cli-tok-12345 1>&2\r\nexit /b 1\r\n",
            )
            .expect("write err cmd");
            (p, f, e)
        };

        #[cfg(not(windows))]
        let (primary_script, fallback_script, err_script) = {
            use std::os::unix::fs::PermissionsExt;
            let write_sh = |name: &str, body: &str| {
                let path = dir.path().join(name);
                std::fs::write(&path, body).expect("write sh");
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                    .expect("chmod");
                path
            };
            let p = write_sh(
                "agy_primary.sh",
                "#!/bin/sh\nif [ -n \"$AGY_SWITCH_KEY_HEX\" ]; then exit 9; fi\nif [ \"$1\" = \"usage\" ] && [ \"$2\" = \"--json\" ]; then\n  printf '{\"groups\":[{\"id\":\"g\",\"name\":\"Gemini\",\"buckets\":[{\"id\":\"g-5h\",\"name\":\"5h\",\"window\":\"5h\",\"remaining_fraction\":0.85}]}]}'\n  exit 0\nfi\nexit 2\n",
            );
            let f = write_sh(
                "agy_fallback.sh",
                "#!/bin/sh\nif [ \"$1\" = \"usage\" ]; then\n  echo 'error: unknown command usage' >&2\n  exit 2\nfi\nif [ \"$1\" = \"-p\" ]; then\n  printf '{\"command\":{\"data\":{\"groups\":[{\"id\":\"g\",\"name\":\"Gemini\",\"buckets\":[{\"id\":\"g-5h\",\"name\":\"5h\",\"window\":\"5h\",\"remaining_fraction\":0.55}]}]}}}'\n  exit 0\nfi\nexit 1\n",
            );
            let e = write_sh(
                "agy_err.sh",
                "#!/bin/sh\necho 'Authorization: Bearer secret-cli-tok-12345' >&2\nexit 1\n",
            );
            (p, f, e)
        };

        let primary_report = AgyCliQuotaFetcher::new(&primary_script, Duration::from_secs(5))
            .fetch_quota(&account, now)
            .await
            .expect("primary usage --json succeeds");
        assert!((primary_report.groups[0].buckets[0].remaining_pct - 85.0).abs() < 1e-9);

        let fallback_report = AgyCliQuotaFetcher::new(&fallback_script, Duration::from_secs(5))
            .fetch_quota(&account, now)
            .await
            .expect("fallback -p /quota succeeds");
        assert!((fallback_report.groups[0].buckets[0].remaining_pct - 55.0).abs() < 1e-9);

        let err = AgyCliQuotaFetcher::new(&err_script, Duration::from_secs(5))
            .fetch_quota(&account, now)
            .await
            .expect_err("nonzero exit must error");
        let msg = err.to_string();
        assert!(!msg.contains("secret-cli-tok-12345"));
        assert!(msg.contains("Bearer [REDACTED]"));
    }

    #[test]
    fn parse_agy_quota_json_sanitizes_go_zero_time() {
        let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let account = AccountId::parse("zero@example.com").expect("valid account");
        let payload = br#"{
            "groups": [{
                "id": "gemini",
                "name": "Gemini",
                "buckets": [
                    { "id": "b1", "name": "Zero", "window": "5h", "remaining_fraction": 0.5, "reset_at": "0001-01-01T00:00:00Z" },
                    { "id": "b2", "name": "Old", "window": "daily", "remaining_fraction": 0.5, "reset_at": "1970-01-01T00:00:00Z" },
                    { "id": "b3", "name": "Valid", "window": "weekly", "remaining_fraction": 0.5, "reset_at": "2026-12-20T15:00:00Z" }
                ]
            }]
        }"#;
        let report = parse_agy_quota_json(payload, &account, now).expect("valid payload");
        assert_eq!(report.groups[0].buckets[0].reset_at, None);
        assert_eq!(report.groups[0].buckets[1].reset_at, None);
        assert!(report.groups[0].buckets[2].reset_at.is_some());
    }

    #[test]
    fn sanitize_stderr_redacts_secret_kv_pairs_without_corrupting_prose() {
        let raw = br#"missing access_token in response; access_token=ya29.abc&refresh_token="1//def" "client_secret": "shh-xyz" client_secret: plain_sec"#;
        let clean = sanitize_stderr(raw);
        assert!(clean.contains("missing access_token in response;"));
        assert!(!clean.contains("ya29.abc"));
        assert!(!clean.contains("1//def"));
        assert!(!clean.contains("shh-xyz"));
        assert!(!clean.contains("plain_sec"));
        assert!(clean.contains("access_token=[REDACTED]"));
        assert!(clean.contains("refresh_token=\"[REDACTED]\""));
        assert!(clean.contains("\"client_secret\": \"[REDACTED]\""));
        assert!(clean.contains("client_secret: [REDACTED]"));
    }

    #[test]
    fn agy_fallback_dirs_delegates_to_provider_fallback_dirs() {
        assert_eq!(
            agy_fallback_dirs(),
            super::super::live_switch::provider_fallback_dirs(ProviderKind::Agy)
        );
    }
}
