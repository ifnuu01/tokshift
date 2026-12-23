//! Locked stdout/stderr writers, ANSI color helpers, and backward-compatible JSON schemas.
//!
//! Never emits raw `access_token`, `refresh_token`, or `id_token` in JSON output,
//! and never fabricates static model quota fields such as `argon_weekly: 100.0`.

use std::io::{self, Write};

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;

use super::{Cli, OutputFormat, RuntimePaths, error_kind, format_error_message};
use crate::core::guard::GuardDecision;
use crate::core::live_switch::{LiveSwitchReport, OrcaReloadOutcome, ServerReloadOutcome};
use crate::core::scoring::score_report;
use crate::core::update::{InstallMethod, UpdateCheckResult, UpdateSource};
use crate::core::{
    AccountId, AccountSource, AppConfig, ProviderKind, QuotaGroup, QuotaReport, ScoringConfig,
    SwitchOutcome, TokenHealth, VaultIntegrity,
};

/// Single account row rendered by `status`.
#[derive(Debug, Clone, Serialize)]
pub struct AccountStatusView {
    pub index: usize,
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub source: AccountSource,
    pub active: bool,
    pub token_health: TokenHealth,
    pub quota: Option<QuotaJson>,
}

/// Top-level `status --json` payload compatible with `agy-ide-switch`.
#[derive(Debug, Clone, Serialize)]
pub struct StatusPayload {
    pub status: &'static str,
    pub provider: ProviderKind,
    pub active: Option<String>,
    pub total: usize,
    pub accounts: Vec<AccountStatusView>,
}

/// Dynamic quota JSON snapshot with `groups[]` as source of truth.
#[derive(Debug, Clone, Serialize)]
pub struct QuotaJson {
    pub email: String,
    pub groups: Vec<QuotaGroup>,
    pub lowest_limit: f64,
    pub weighted_pct: f64,
    pub last_checked: DateTime<Utc>,
}

impl QuotaJson {
    /// Builds a dynamic JSON quota object strictly from live/cached [`QuotaReport`].
    pub fn from_report(report: &QuotaReport, scoring: &ScoringConfig) -> Self {
        let summary = score_report(report, scoring);
        Self {
            email: report.account_id.as_str().to_owned(),
            groups: report.groups.clone(),
            lowest_limit: summary.lowest_pct,
            weighted_pct: summary.composite_pct,
            last_checked: report.fetched_at,
        }
    }
}

/// Entry inside `usage --json` `accounts[]`.
#[derive(Debug, Clone, Serialize)]
pub struct UsageAccountEntry {
    pub email: String,
    pub active: bool,
    pub quota: Option<QuotaJson>,
}

/// `usage --json` payload for either a single target or all accounts.
#[derive(Debug, Clone, Serialize)]
pub struct UsagePayload {
    pub status: &'static str,
    pub provider: ProviderKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<QuotaGroup>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lowest_limit: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weighted_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_checked: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota: Option<QuotaJson>,
    pub accounts: Vec<UsageAccountEntry>,
}

/// Error JSON payload emitted when `--format json` / `--json` is active.
#[derive(Debug, Serialize)]
struct ErrorPayload<'a> {
    status: &'static str,
    kind: &'static str,
    message: &'a str,
}

/// Safe switch response payload (redacts raw OAuth tokens).
#[derive(Debug, Serialize)]
struct SwitchPayload<'a> {
    status: &'static str,
    provider: ProviderKind,
    email: &'a str,
    token_health: &'a TokenHealth,
    refreshed: bool,
    forced: bool,
    captured_previous: Option<&'a str>,
    warnings: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    live_switch: Option<&'a LiveSwitchReport>,
}

/// Guard evaluation response payload.
#[derive(Debug, Serialize)]
struct GuardPayload {
    status: &'static str,
    action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_lowest_limit: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nearest_reset: Option<DateTime<Utc>>,
}

/// Vault integrity payload.
#[derive(Debug, Serialize)]
struct VaultCheckPayload {
    status: &'static str,
    integrity: &'static str,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

/// Update check JSON response payload.
#[derive(Debug, Serialize)]
struct UpdatePayload<'a> {
    status: &'static str,
    current_version: &'a str,
    latest_version: &'a str,
    update_available: bool,
    source: UpdateSource,
    release_url: Option<&'a str>,
    install_method: InstallMethod,
    upgrade_hint: &'a str,
}

/// Writes an error according to the CLI output format.
///
/// - JSON mode: structured JSON `{ status: "error", kind, message }` to stdout.
/// - Text mode: concise single line (or full chain with `--verbose`) to stderr.
pub fn write_error(cli: &Cli, err: &anyhow::Error) {
    let message = format_error_message(err, cli.verbose);
    match cli.effective_format() {
        OutputFormat::Json => {
            let payload = ErrorPayload {
                status: "error",
                kind: error_kind(err),
                message: &message,
            };
            let mut out = io::stdout().lock();
            if let Ok(encoded) = serde_json::to_string_pretty(&payload) {
                let _ = writeln!(out, "{encoded}");
            }
        }
        OutputFormat::Text => {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "error: {message}");
        }
    }
}

/// Writes a serialized JSON value to locked stdout followed by a trailing newline.
pub fn write_json<T: Serialize>(value: &T) -> Result<()> {
    let encoded = serde_json::to_string_pretty(value)?;
    write_stdout_line(&encoded)
}

/// Writes a single line to locked stdout without panicking on broken pipe.
pub fn write_stdout_line(line: &str) -> Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{line}")?;
    Ok(())
}

/// Writes one line to stderr, leaving stdout clean for scripts.
pub fn write_stderr_line(line: &str) -> Result<()> {
    writeln!(io::stderr().lock(), "{line}")?;
    Ok(())
}

/// Renders `status` in either JSON or text mode.
pub fn render_status(cli: &Cli, payload: &StatusPayload) -> Result<()> {
    if cli.effective_format() == OutputFormat::Json {
        return write_json(payload);
    }

    let mut out = io::stdout().lock();
    if payload.accounts.is_empty() {
        writeln!(
            out,
            "No accounts in {} vault (run `tokshift add` or `tokshift sync`).",
            payload.provider
        )?;
        return Ok(());
    }

    let use_color = cli.use_color();
    for acc in &payload.accounts {
        let marker = if acc.active {
            if cli.ascii { "*" } else { "●" }
        } else {
            " "
        };
        let marker = style_active(marker, acc.active, use_color);
        let quota_label = match &acc.quota {
            Some(q) => format!(
                "lowest {:>5.1}% | avg {:>5.1}%",
                q.lowest_limit, q.weighted_pct
            ),
            None => "no cached quota".to_owned(),
        };
        let health = health_label(&acc.token_health);
        writeln!(
            out,
            "{marker} {:>2}. {:<32} {:<7} {:<16} {quota_label}",
            acc.index,
            acc.email,
            source_label(&acc.source),
            health
        )?;
    }
    Ok(())
}

/// Renders `usage` in either JSON or text mode.
pub fn render_usage(cli: &Cli, payload: &UsagePayload) -> Result<()> {
    if cli.effective_format() == OutputFormat::Json {
        return write_json(payload);
    }

    let mut out = io::stdout().lock();
    if payload.accounts.is_empty() {
        writeln!(out, "No accounts matched quota query.")?;
        return Ok(());
    }

    for entry in &payload.accounts {
        let active_tag = if entry.active { " (active)" } else { "" };
        writeln!(out, "{}{active_tag}", entry.email)?;
        let Some(quota) = &entry.quota else {
            writeln!(out, "  no quota data available")?;
            continue;
        };
        writeln!(
            out,
            "  lowest: {:.1}% | weighted: {:.1}% | checked: {}",
            quota.lowest_limit,
            quota.weighted_pct,
            quota.last_checked.to_rfc3339()
        )?;
        for group in &quota.groups {
            writeln!(out, "  [{}]", group.name)?;
            for bucket in &group.buckets {
                writeln!(
                    out,
                    "    - {:<24} {:>5.1}% ({})",
                    bucket.label,
                    bucket.remaining_pct,
                    bucket.window.as_str()
                )?;
            }
        }
    }
    Ok(())
}

/// Renders a successful switch outcome without leaking raw OAuth tokens.
pub fn render_switch(
    cli: &Cli,
    outcome: &SwitchOutcome,
    live_switch: Option<&LiveSwitchReport>,
) -> Result<()> {
    if let Some(ServerReloadOutcome::Failed(msg)) =
        live_switch.and_then(|report| report.server_reload.as_ref())
    {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(stderr, "warning: agy server reload failed: {msg}");
    }

    if cli.effective_format() == OutputFormat::Json {
        let payload = SwitchPayload {
            status: "ok",
            provider: outcome.provider,
            email: outcome.account_id.as_str(),
            token_health: &outcome.health,
            refreshed: outcome.refreshed,
            forced: outcome.forced,
            captured_previous: outcome.captured_previous.as_ref().map(AccountId::as_str),
            warnings: &outcome.warnings,
            live_switch,
        };
        return write_json(&payload);
    }

    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Switched {} active account to {}",
        outcome.provider, outcome.account_id
    )?;
    for warning in &outcome.warnings {
        writeln!(out, "warning: {warning}")?;
    }
    if !cli.silent
        && let Some(note) = &outcome.note
    {
        writeln!(out, "{note}")?;
    }
    if !cli.silent
        && let Some(report) = live_switch
    {
        if let Some(ServerReloadOutcome::Reloaded { forced }) = &report.server_reload {
            let mode = if *forced { "forced" } else { "wait" };
            writeln!(out, "Reloaded agy server ({mode}).")?;
        }
        if let Some(OrcaReloadOutcome::Reloaded {
            handle,
            resume_command,
            ..
        }) = &report.orca_reload
        {
            writeln!(out, "Reloaded Orca pane {handle} with `{resume_command}`.")?;
        }
    }
    Ok(())
}

/// Renders a guard evaluation decision.
pub fn render_guard(
    cli: &Cli,
    decision: &GuardDecision,
    current_lowest_limit: Option<f64>,
) -> Result<()> {
    let (action, target, reason, nearest_reset) = match decision {
        GuardDecision::Stay => ("stay", None, None, None),
        GuardDecision::Switch { target, reason, .. } => (
            "switch",
            Some(target.as_str().to_owned()),
            Some(reason.clone()),
            None,
        ),
        GuardDecision::DryRun { target, reason, .. } => (
            "dry_run_switch",
            Some(target.as_str().to_owned()),
            Some(reason.clone()),
            None,
        ),
        GuardDecision::Exhausted { nearest_reset } => ("exhausted", None, None, *nearest_reset),
        GuardDecision::NoAlternative => ("no_alternative", None, None, None),
    };

    if cli.effective_format() == OutputFormat::Json {
        let payload = GuardPayload {
            status: "ok",
            action,
            target,
            current_lowest_limit,
            reason,
            nearest_reset,
        };
        return write_json(&payload);
    }

    let mut out = io::stdout().lock();
    match decision {
        GuardDecision::Stay => writeln!(out, "Guard: active account is healthy (stay).")?,
        GuardDecision::Switch { target, reason, .. } => {
            writeln!(out, "Guard: switched to {target} ({reason}).")?;
        }
        GuardDecision::DryRun { target, reason, .. } => {
            writeln!(out, "Guard (dry-run): would switch to {target} ({reason}).")?;
        }
        GuardDecision::Exhausted { nearest_reset } => {
            let suffix = nearest_reset
                .map(|dt| format!(" (nearest reset: {})", dt.to_rfc3339()))
                .unwrap_or_default();
            writeln!(out, "Guard: all accounts exhausted{suffix}.")?;
        }
        GuardDecision::NoAlternative => {
            writeln!(out, "Guard: no healthy alternative account available.")?;
        }
    }
    Ok(())
}

/// Renders `vault check` integrity result.
pub fn render_vault_check(
    cli: &Cli,
    paths: &RuntimePaths,
    integrity: &VaultIntegrity,
) -> Result<()> {
    let (code, count, reason) = match integrity {
        VaultIntegrity::NotInitialized => ("not_initialized", Some(0), None),
        VaultIntegrity::Healthy { account_count } => ("healthy", Some(*account_count), None),
        VaultIntegrity::RecoveredFromBackup {
            account_count,
            reason,
        } => (
            "recovered_from_backup",
            Some(*account_count),
            Some(reason.clone()),
        ),
        VaultIntegrity::Corrupt { reason } => ("corrupt", None, Some(reason.clone())),
    };

    if cli.effective_format() == OutputFormat::Json {
        let payload = VaultCheckPayload {
            status: if matches!(integrity, VaultIntegrity::Corrupt { .. }) {
                "error"
            } else {
                "ok"
            },
            integrity: code,
            path: paths.vault.display().to_string(),
            account_count: count,
            reason,
        };
        return write_json(&payload);
    }

    let mut out = io::stdout().lock();
    match integrity {
        VaultIntegrity::NotInitialized => {
            writeln!(out, "Vault: not initialized ({})", paths.vault.display())?;
        }
        VaultIntegrity::Healthy { account_count } => {
            writeln!(
                out,
                "Vault: healthy ({account_count} accounts) at {}",
                paths.vault.display()
            )?;
        }
        VaultIntegrity::RecoveredFromBackup {
            account_count,
            reason,
        } => {
            writeln!(
                out,
                "Vault: recovered from backup ({account_count} accounts): {reason}"
            )?;
        }
        VaultIntegrity::Corrupt { reason } => {
            writeln!(out, "Vault: corrupt at {}: {reason}", paths.vault.display())?;
        }
    }
    Ok(())
}

/// Renders `config show`.
pub fn render_config_show(cli: &Cli, config: &AppConfig) -> Result<()> {
    if cli.effective_format() == OutputFormat::Json {
        return write_json(config);
    }
    let encoded = toml::to_string_pretty(config)?;
    let mut out = io::stdout().lock();
    writeln!(out, "{encoded}")?;
    Ok(())
}

/// Renders `config path`.
pub fn render_config_path(cli: &Cli, paths: &RuntimePaths) -> Result<()> {
    if cli.effective_format() == OutputFormat::Json {
        let payload = serde_json::json!({
            "status": "ok",
            "config": paths.config.display().to_string(),
            "vault": paths.vault.display().to_string(),
            "cache": paths.cache.display().to_string(),
            "event": paths.event.display().to_string(),
        });
        return write_json(&payload);
    }

    let mut out = io::stdout().lock();
    writeln!(out, "config: {}", paths.config.display())?;
    writeln!(out, "vault:  {}", paths.vault.display())?;
    writeln!(out, "cache:  {}", paths.cache.display())?;
    writeln!(out, "event:  {}", paths.event.display())?;
    Ok(())
}

/// Renders `update` / `update --check` in JSON or human-readable text mode.
pub fn render_update(cli: &Cli, result: &UpdateCheckResult) -> Result<()> {
    if cli.effective_format() == OutputFormat::Json {
        let payload = UpdatePayload {
            status: "ok",
            current_version: &result.current_version,
            latest_version: &result.latest_version,
            update_available: result.update_available,
            source: result.source,
            release_url: result.release_url.as_deref(),
            install_method: result.install_method,
            upgrade_hint: &result.upgrade_hint,
        };
        return write_json(&payload);
    }

    let mut out = io::stdout().lock();
    writeln!(out, "current version: {}", result.current_version)?;
    writeln!(
        out,
        "latest version:  {} ({})",
        result.latest_version, result.source
    )?;
    if result.update_available {
        writeln!(out, "status:          update available")?;
        writeln!(out, "upgrade:         {}", result.upgrade_hint)?;
    } else {
        writeln!(out, "status:          up to date")?;
    }
    Ok(())
}

/// Writes a single subtle cached update hint line to stderr without touching stdout.
pub fn render_update_hint(result: &UpdateCheckResult, running_version: &str) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(
        stderr,
        "hint: update available ({running_version} -> {}); {}",
        result.latest_version, result.upgrade_hint
    );
}

fn source_label(source: &AccountSource) -> &'static str {
    match source {
        AccountSource::Cli => "cli",
        AccountSource::Ide => "ide",
        AccountSource::Oauth => "oauth",
        AccountSource::Manual => "manual",
    }
}

fn health_label(health: &TokenHealth) -> &'static str {
    match health {
        TokenHealth::Healthy { .. } => "healthy",
        TokenHealth::ExpiringSoon { .. } => "expiring_soon",
        TokenHealth::ExpiredRefreshable => "expired",
        TokenHealth::NeedsReauth { .. } => "needs_reauth",
        TokenHealth::TransientError { .. } => "transient_error",
        TokenHealth::Unknown => "unknown",
    }
}

fn style_active(symbol: &str, active: bool, use_color: bool) -> String {
    if active && use_color {
        format!("\x1b[32m{symbol}\x1b[0m")
    } else {
        symbol.to_owned()
    }
}
