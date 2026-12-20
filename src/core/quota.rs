//! 100% dynamic quota parsing, countdown formatting, and CLI fetcher.

use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use tokio::process::Command;

use super::{AccountId, AppError, ProviderKind, QuotaBucket, QuotaGroup, QuotaReport, QuotaWindow};

/// Default timeout for running `agy -p "/quota" --output-format json`.
pub const DEFAULT_QUOTA_TIMEOUT: Duration = Duration::from_secs(30);

/// Windows process creation flag preventing a flashing console window.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Raw envelope returned by `agy -p "/quota" --output-format json`.
#[derive(Debug, Deserialize)]
struct RawQuotaResponse {
    command: RawQuotaCommand,
}

#[derive(Debug, Deserialize)]
struct RawQuotaCommand {
    data: RawQuotaData,
}

#[derive(Debug, Deserialize)]
struct RawQuotaData {
    #[serde(default)]
    groups: Vec<RawQuotaGroup>,
}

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
    remaining_fraction: f64,
    #[serde(default, alias = "resetTime", alias = "reset_time")]
    reset_at: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

/// Parses a live `agy -p "/quota" --output-format json` payload dynamically
/// into a [`QuotaReport`] without any hardcoded model names.
pub fn parse_agy_quota_json(
    bytes: &[u8],
    account_id: &AccountId,
    now: DateTime<Utc>,
) -> Result<QuotaReport, AppError> {
    let raw: RawQuotaResponse = serde_json::from_slice(bytes)?;
    let groups = raw
        .command
        .data
        .groups
        .into_iter()
        .map(convert_group)
        .collect();

    Ok(QuotaReport {
        provider: ProviderKind::Agy,
        account_id: account_id.clone(),
        groups,
        fetched_at: now,
    })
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
    let reset_at = parse_reset_at(raw.reset_at.as_deref());

    QuotaBucket::new(
        raw.id,
        label,
        window,
        raw.remaining_fraction,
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

/// Fetches quota by running `agy -p "/quota" --output-format json` without spawning
/// a visible console window on Windows.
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
        let mut cmd = Command::new(&self.binary);
        cmd.args(["-p", "/quota", "--output-format", "json"])
            .kill_on_drop(true);

        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let output = tokio::time::timeout(self.timeout, cmd.output())
            .await
            .map_err(|_| {
                AppError::Transient(format!(
                    "quota command timed out after {}s",
                    self.timeout.as_secs()
                ))
            })??;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AppError::Transient(format!(
                "quota command exited with {}: {}",
                output.status,
                stderr.trim()
            )));
        }

        parse_agy_quota_json(&output.stdout, account_id, now)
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
}
