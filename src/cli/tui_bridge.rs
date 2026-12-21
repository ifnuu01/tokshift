//! Bridge wiring the `clap` CLI runtime to the interactive `ratatui` TUI.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use tokio::sync::mpsc;
use tokio::task::spawn_blocking;

use super::{Cli, RuntimePaths, load_config_or_default};
use crate::core::cache::QuotaCache;
use crate::core::guard::{
    AllowSwap, InspectSwapCoordinator, InspectSwapDeps, inspect_inactive_accounts,
};
use crate::core::live_switch::{
    AgyServerReloader, DEFAULT_ORCA_RELOAD_DELAY, LiveSwitchOptions, OrcaReloadOptions,
    ServerReloadOutcome, format_provider_resume_shell_command, reload_orca_pane, run_server_reload,
    select_orca_target,
};
use crate::core::quota::{AgyCliQuotaFetcher, QuotaFetcher};
use crate::core::scoring::{AccountCandidate, find_best_account, score_report};
use crate::core::session::{SwitchOptions, SwitchSource, classify_token_health};
use crate::core::vault::{AccountRecord, VaultStore};
use crate::core::{AccountId, AppConfig, ProviderKind};
use crate::infra::ide_sqlite;
use crate::infra::orca::{CliOrcaClient, OrcaClient};
use crate::infra::process::find_running_processes_by_name;
use crate::providers::agy::AgyKeyringStore;
use crate::tui::{AccountView, App, BannerSeverity, BgCommand, BgEvent, TuiOptions};

/// Builds initial TUI state, spawns the bounded background worker, and runs the TUI.
pub async fn launch(cli: &Cli, provider: ProviderKind, paths: &RuntimePaths) -> Result<()> {
    let config = load_config_or_default(paths)?;
    let (accounts, running_pids) = load_snapshot(provider, paths, &config)?;

    let options = TuiOptions {
        ascii: cli.ascii,
        no_color: !cli.use_color(),
        active_provider: provider,
    };

    let mut app = App::new(accounts, options, config.scoring.clone(), Utc::now());
    app.running_agy_pids = running_pids;

    let (cmd_tx, mut cmd_rx, event_tx, event_rx) = crate::tui::bg_channels();
    let worker_paths = paths.clone();
    let worker_config = config.clone();
    let force = cli.force;

    let worker = tokio::spawn(async move {
        let mut active_provider = provider;
        while let Some(cmd) = cmd_rx.recv().await {
            if let BgCommand::SwitchProvider(next) = &cmd {
                active_provider = *next;
            }
            if !handle_bg_command(
                cmd,
                active_provider,
                &worker_paths,
                &worker_config,
                force,
                &event_tx,
            )
            .await
            {
                break;
            }
        }
    });

    let tui_result = crate::tui::run_tui(app, cmd_tx, event_rx).await;
    worker.abort();
    Ok(tui_result?)
}

fn open_vault(paths: &RuntimePaths) -> Result<VaultStore<super::RuntimeKeyProvider>> {
    super::commands::open_vault(paths)
}

fn open_cache(paths: &RuntimePaths, config: &AppConfig) -> QuotaCache {
    QuotaCache::new(
        paths.cache.clone(),
        Duration::from_secs(config.quota.cache_ttl_secs),
    )
    .with_legacy_fallbacks(paths.legacy_caches.clone())
}

fn read_active_email(provider: ProviderKind) -> Option<AccountId> {
    super::commands::read_active_email(provider)
}

fn load_snapshot(
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
) -> Result<(Vec<AccountView>, Vec<u32>)> {
    let accounts = load_account_views(provider, paths, config)?;
    let running_pids = find_running_processes_by_name(process_name(provider));
    Ok((accounts, running_pids))
}

/// Process name to look for when detecting a running CLI for `provider`.
fn process_name(provider: ProviderKind) -> &'static str {
    match provider {
        ProviderKind::Agy => "agy",
        ProviderKind::Claude => "claude",
        ProviderKind::Codex => "codex",
    }
}

fn load_account_views(
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
) -> Result<Vec<AccountView>> {
    let vault = open_vault(paths)?;
    super::commands::auto_capture_active_if_missing(provider, paths, &vault);
    let records = if vault.path().exists() {
        vault.list(provider)?
    } else {
        Vec::new()
    };
    let cache = open_cache(paths, config);
    let cache_snapshot = cache.snapshot();
    let active_id = read_active_email(provider);
    let now = Utc::now();
    let threshold = SwitchOptions::default().expiring_soon_threshold_secs;

    Ok(records
        .into_iter()
        .map(|rec| {
            let is_active = active_id.as_ref() == Some(&rec.id);
            let token_health = classify_token_health(&rec.envelope, now, threshold);
            let fresh = cache_snapshot.get_fresh(provider, &rec.id, now);
            let (quota, is_stale) = match fresh {
                Some(report) => (Some(report), false),
                None => (cache_snapshot.get_stale(provider, &rec.id), true),
            };
            let score = quota.as_ref().map(|r| score_report(r, &config.scoring));

            AccountView {
                id: rec.id,
                display_name: rec.display_name,
                source: rec.source,
                is_active,
                token_health,
                quota,
                score,
                is_stale,
                is_refreshing: false,
            }
        })
        .collect())
}

async fn handle_bg_command(
    cmd: BgCommand,
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
    force: bool,
    event_tx: &mpsc::Sender<BgEvent>,
) -> bool {
    let event = match cmd {
        BgCommand::RefreshActive => handle_refresh_active(provider, paths, config).await,
        BgCommand::RefreshAll { force_swap } => {
            handle_refresh_all(provider, paths, config, force_swap).await
        }
        BgCommand::SwitchAccount(target) => {
            handle_switch(provider, paths.clone(), config.clone(), target, force).await
        }
        BgCommand::SwitchBest => {
            handle_switch_best(provider, paths.clone(), config.clone(), force).await
        }
        BgCommand::SyncIde => handle_sync_ide(provider, paths.clone(), config.clone()).await,
        BgCommand::DeleteAccount(target) => handle_delete(provider, paths.clone(), target).await,
        BgCommand::ProbeOrcaReload => handle_probe_orca_reload(provider).await,
        BgCommand::SwitchProvider(target) => handle_switch_provider(target, paths, config).await,
        BgCommand::ConfirmOrcaReload { handle } => {
            handle_confirm_orca_reload(provider, handle).await
        }
    };
    event_tx.send(event).await.is_ok()
}

async fn handle_switch_provider(
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
) -> BgEvent {
    let reload_paths = paths.clone();
    let reload_cfg = config.clone();
    let reloaded =
        spawn_blocking(move || load_snapshot(provider, &reload_paths, &reload_cfg)).await;
    match reloaded {
        Ok(Ok((accounts, running_pids))) => BgEvent::ProviderSwitched {
            provider,
            accounts,
            running_pids,
            message: Some((
                BannerSeverity::Info,
                format!("Switched to {provider} accounts."),
            )),
        },
        Ok(Err(err)) => BgEvent::ProviderSwitchFailed {
            provider,
            error: format!("Failed to load {provider} accounts: {err:#}"),
        },
        Err(join_err) => BgEvent::ProviderSwitchFailed {
            provider,
            error: format!("Provider switch task failed: {join_err}"),
        },
    }
}

async fn handle_refresh_active(
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
) -> BgEvent {
    if provider != ProviderKind::Agy {
        return BgEvent::ActionError {
            account_id: None,
            error: format!("Live quota refresh is not supported for provider '{provider}'."),
        };
    }

    let active_id = spawn_blocking(move || read_active_email(provider))
        .await
        .ok()
        .flatten();
    let Some(account_id) = active_id else {
        return BgEvent::ActionError {
            account_id: None,
            error: "No active account detected in OS keyring.".to_owned(),
        };
    };

    let fetcher = AgyCliQuotaFetcher::default();
    match fetcher.fetch_quota(&account_id, Utc::now()).await {
        Ok(report) => {
            let cache_paths = paths.clone();
            let cache_cfg = config.clone();
            let report_clone = report.clone();
            let reloaded = spawn_blocking(move || -> Result<(Vec<AccountView>, Vec<u32>)> {
                let cache = open_cache(&cache_paths, &cache_cfg);
                let _ = cache.insert(report_clone, Utc::now());
                load_snapshot(provider, &cache_paths, &cache_cfg)
            })
            .await;

            match reloaded {
                Ok(Ok((accounts, running_agy_pids))) => BgEvent::StateReloaded {
                    accounts,
                    running_agy_pids,
                    message: Some((
                        BannerSeverity::Success,
                        format!("Refreshed quota for {account_id}."),
                    )),
                },
                Ok(Err(_)) | Err(_) => BgEvent::QuotaUpdated {
                    account_id,
                    report,
                    is_stale: false,
                },
            }
        }
        Err(err) => BgEvent::ActionError {
            account_id: Some(account_id),
            error: format!("Failed to refresh quota: {err}"),
        },
    }
}

async fn handle_refresh_all(
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
    force_swap: bool,
) -> BgEvent {
    if provider != ProviderKind::Agy {
        return BgEvent::ActionError {
            account_id: None,
            error: format!("Global quota refresh is not supported for provider '{provider}'."),
        };
    }

    let (vault, accounts, orig_active) = match load_refresh_all_init(provider, paths).await {
        Ok(data) => data,
        Err(event) => return event,
    };

    let cache = Arc::new(open_cache(paths, config));
    let fetcher = AgyCliQuotaFetcher::default();
    let mut refreshed_count = 0_usize;
    let mut error_count = 0_usize;

    // 1. Refresh active account live first.
    match fetcher.fetch_quota(&orig_active, Utc::now()).await {
        Ok(live) => {
            let cache_clone = Arc::clone(&cache);
            let _ = spawn_blocking(move || {
                let _ = cache_clone.insert(live, Utc::now());
            })
            .await;
            refreshed_count += 1;
        }
        Err(err) => {
            tracing::warn!(account = %orig_active, error = %err, "active refresh failed during refresh-all");
            error_count += 1;
        }
    }

    // 2. Safely inspect inactive accounts via InspectSwapCoordinator unless isolated.
    let blocked_msg = if super::commands::is_isolated_mode() {
        None
    } else {
        let allow = if force_swap {
            AllowSwap::Force
        } else {
            AllowSwap::OnlyIfIdle
        };
        let deps = InspectSwapDeps {
            coordinator: Arc::new(InspectSwapCoordinator::new(paths.inspect_swap_path())),
            vault,
            store: Arc::new(AgyKeyringStore::default()),
            cache,
            fetcher: &fetcher,
            provider,
            original_active: orig_active,
            allow,
            switch_lock_path: paths.provider_switch_lock_path(provider),
        };
        match inspect_inactive_accounts(deps, &accounts).await {
            Ok(summary) => {
                refreshed_count += summary.reports.len();
                error_count += summary.errors.len();
                summary.blocked_pids.map(|pids| {
                    let pid_list = pids
                        .iter()
                        .take(5)
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(
                        "Inactive inspection skipped while agy running ({pid_list}); press R again to confirm."
                    )
                })
            }
            Err(err) => {
                return BgEvent::ActionError {
                    account_id: None,
                    error: format!("Global refresh failed: {err:#}"),
                };
            }
        }
    };

    finalize_refresh_all(
        provider,
        paths,
        config,
        refreshed_count,
        error_count,
        blocked_msg,
    )
    .await
}

async fn load_refresh_all_init(
    provider: ProviderKind,
    paths: &RuntimePaths,
) -> std::result::Result<
    (
        Arc<VaultStore<super::RuntimeKeyProvider>>,
        Vec<AccountRecord>,
        AccountId,
    ),
    BgEvent,
> {
    let init_paths = paths.clone();
    let init = spawn_blocking(move || -> Result<_> {
        let vault = Arc::new(open_vault(&init_paths)?);
        let accounts = if vault.path().exists() {
            vault.list(provider)?
        } else {
            Vec::new()
        };
        let active_id = read_active_email(provider);
        Ok((vault, accounts, active_id))
    })
    .await;

    let (vault, accounts, active_id) = match init {
        Ok(Ok(data)) => data,
        Ok(Err(err)) => {
            return Err(BgEvent::ActionError {
                account_id: None,
                error: format!("Global refresh failed: {err:#}"),
            });
        }
        Err(join_err) => {
            return Err(BgEvent::ActionError {
                account_id: None,
                error: format!("Global refresh init task failed: {join_err}"),
            });
        }
    };

    let Some(orig_active) = active_id else {
        return Err(BgEvent::ActionError {
            account_id: None,
            error: "No active account detected in OS keyring.".to_owned(),
        });
    };

    Ok((vault, accounts, orig_active))
}

async fn finalize_refresh_all(
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
    refreshed_count: usize,
    error_count: usize,
    blocked_msg: Option<String>,
) -> BgEvent {
    let reload_paths = paths.clone();
    let reload_cfg = config.clone();
    let reloaded =
        spawn_blocking(move || load_snapshot(provider, &reload_paths, &reload_cfg)).await;

    let (severity, message) = if let Some(msg) = blocked_msg {
        (BannerSeverity::Warning, msg)
    } else if error_count > 0 {
        (
            BannerSeverity::Warning,
            format!("Refreshed {refreshed_count} account(s) ({error_count} failed)."),
        )
    } else {
        (
            BannerSeverity::Success,
            format!("Refreshed {refreshed_count} account(s)."),
        )
    };

    match reloaded {
        Ok(Ok((views, running_agy_pids))) => BgEvent::StateReloaded {
            accounts: views,
            running_agy_pids,
            message: Some((severity, message)),
        },
        Ok(Err(err)) => BgEvent::ActionError {
            account_id: None,
            error: format!("Failed to reload TUI state: {err:#}"),
        },
        Err(join_err) => BgEvent::ActionError {
            account_id: None,
            error: format!("Reload task failed: {join_err}"),
        },
    }
}

async fn handle_switch(
    provider: ProviderKind,
    paths: RuntimePaths,
    config: AppConfig,
    target_id: AccountId,
    force: bool,
) -> BgEvent {
    let target_clone = target_id.clone();
    let res = spawn_blocking(move || {
        let outcome = super::commands::switch_provider_account(
            provider,
            &paths,
            &target_clone,
            force,
            SwitchSource::Cli,
        )?;
        let mut message = format!("Switched to {}", outcome.account_id);
        if provider == ProviderKind::Agy {
            let live_opts = LiveSwitchOptions {
                force_server_restart: force,
                ..LiveSwitchOptions::default()
            };
            match run_server_reload(provider, &live_opts, &AgyServerReloader::default()) {
                ServerReloadOutcome::Reloaded { forced } => {
                    let mode = if forced { "forced" } else { "wait" };
                    let _ = write!(message, " (agy server reloaded: {mode})");
                }
                ServerReloadOutcome::Failed(err) => {
                    let _ = write!(message, " (warning: agy server reload failed: {err})");
                }
                ServerReloadOutcome::SkippedDisabled
                | ServerReloadOutcome::SkippedUnsupportedProvider
                | ServerReloadOutcome::SkippedInactive => {}
            }
        }
        let snapshot = load_snapshot(provider, &paths, &config).ok();
        Ok::<_, anyhow::Error>((message, snapshot))
    })
    .await;

    match res {
        Ok(Ok((message, Some((accounts, running_agy_pids))))) => BgEvent::StateReloaded {
            accounts,
            running_agy_pids,
            message: Some((BannerSeverity::Success, message)),
        },
        Ok(Ok((message, None))) => BgEvent::SwitchCompleted {
            account_id: target_id,
            message,
        },
        Ok(Err(err)) => BgEvent::SwitchFailed {
            account_id: Some(target_id),
            error: format!("{err:#}"),
        },
        Err(join_err) => BgEvent::SwitchFailed {
            account_id: Some(target_id),
            error: format!("switch task failed: {join_err}"),
        },
    }
}

/// Selects the highest-scoring eligible account across ALL accounts, including
/// the currently active one (`excluded: false`), so pressing `b` stays on a
/// 100% active account instead of switching to a worse inactive account.
pub(crate) fn pick_best_account_id(
    provider: ProviderKind,
    records: &[AccountRecord],
    cache: &QuotaCache,
    config: &AppConfig,
    now: DateTime<Utc>,
) -> Option<AccountId> {
    let threshold = SwitchOptions::default().expiring_soon_threshold_secs;
    let entries: Vec<_> = records
        .iter()
        .filter_map(|rec| {
            let health = classify_token_health(&rec.envelope, now, threshold);
            let quota = cache.get_stale(provider, &rec.id)?;
            Some((rec.id.clone(), health, quota))
        })
        .collect();
    let candidates: Vec<AccountCandidate<'_>> = entries
        .iter()
        .map(|(id, health, quota)| AccountCandidate {
            account_id: id,
            health,
            report: quota,
            excluded: false,
        })
        .collect();
    find_best_account(&candidates, &config.scoring).map(|best| best.account_id)
}

async fn handle_switch_best(
    provider: ProviderKind,
    paths: RuntimePaths,
    config: AppConfig,
    force: bool,
) -> BgEvent {
    let paths_for_pick = paths.clone();
    let cfg_for_pick = config.clone();
    let picked = spawn_blocking(move || -> Result<(AccountId, Option<AccountId>)> {
        let vault = open_vault(&paths_for_pick)?;
        let records = if vault.path().exists() {
            vault.list(provider)?
        } else {
            Vec::new()
        };
        let cache = open_cache(&paths_for_pick, &cfg_for_pick);
        let active_id = read_active_email(provider);
        let best_id = pick_best_account_id(provider, &records, &cache, &cfg_for_pick, Utc::now())
            .ok_or_else(|| {
            crate::core::AppError::NotFound("no eligible account with remaining quota".to_owned())
        })?;
        Ok((best_id, active_id))
    })
    .await;

    match picked {
        Ok(Ok((best_id, active_id))) if active_id.as_ref() == Some(&best_id) => {
            BgEvent::StatusMessage {
                severity: BannerSeverity::Info,
                message: format!("{best_id} is already the highest-scoring active account."),
            }
        }
        Ok(Ok((best_id, _))) => handle_switch(provider, paths, config, best_id, force).await,
        Ok(Err(err)) => BgEvent::SwitchFailed {
            account_id: None,
            error: format!("{err:#}"),
        },
        Err(join_err) => BgEvent::SwitchFailed {
            account_id: None,
            error: format!("best-account task failed: {join_err}"),
        },
    }
}

async fn handle_sync_ide(
    provider: ProviderKind,
    paths: RuntimePaths,
    config: AppConfig,
) -> BgEvent {
    if provider != ProviderKind::Agy {
        return BgEvent::ActionError {
            account_id: None,
            error: format!("IDE sync is not supported for provider '{provider}'."),
        };
    }

    let ide_paths = match ide_sqlite::find_ide_paths() {
        Ok(p) => p,
        Err(err) => {
            return BgEvent::ActionError {
                account_id: None,
                error: format!("IDE sync failed: {err}"),
            };
        }
    };

    let sync_result = async {
        let decrypted = ide_sqlite::read_and_decrypt_ide_accounts(ide_paths).await?;
        spawn_blocking(move || -> Result<_> {
            let vault = open_vault(&paths)?;
            let report = if decrypted.accounts.is_empty() {
                ide_sqlite::IdeSyncReport {
                    discovered: decrypted.discovered,
                    skipped: decrypted.skipped,
                    ..ide_sqlite::IdeSyncReport::default()
                }
            } else {
                vault.mutate(|data| {
                    Ok(ide_sqlite::merge_ide_accounts_into_vault(
                        decrypted,
                        data,
                        provider,
                        Utc::now(),
                    ))
                })?
            };
            let (accounts, running_agy_pids) = load_snapshot(provider, &paths, &config)?;
            Ok((report, accounts, running_agy_pids))
        })
        .await
        .map_err(|err| anyhow::anyhow!("sync task failed: {err}"))?
    }
    .await;

    match sync_result {
        Ok((report, accounts, running_agy_pids)) => BgEvent::StateReloaded {
            accounts,
            running_agy_pids,
            message: Some((
                BannerSeverity::Success,
                format!(
                    "IDE sync complete: {} added, {} updated.",
                    report.added, report.updated
                ),
            )),
        },
        Err(err) => BgEvent::ActionError {
            account_id: None,
            error: format!("IDE sync failed: {err:#}"),
        },
    }
}

async fn handle_delete(
    provider: ProviderKind,
    paths: RuntimePaths,
    target_id: AccountId,
) -> BgEvent {
    let target_clone = target_id.clone();
    let res = spawn_blocking(move || -> Result<()> {
        let vault = open_vault(&paths)?;
        let _ = vault.remove(provider, &target_clone)?;
        Ok(())
    })
    .await;

    match res {
        Ok(Ok(())) => BgEvent::DeleteCompleted {
            account_id: target_id.clone(),
            message: format!("Removed {target_id} from vault."),
        },
        Ok(Err(err)) => BgEvent::ActionError {
            account_id: Some(target_id),
            error: format!("Delete failed: {err:#}"),
        },
        Err(join_err) => BgEvent::ActionError {
            account_id: Some(target_id),
            error: format!("Delete task failed: {join_err}"),
        },
    }
}

async fn handle_probe_orca_reload(provider: ProviderKind) -> BgEvent {
    let caller_handle = std::env::var("ORCA_TERMINAL_HANDLE").ok();
    let current_workspace = std::env::current_dir().ok();

    let res = spawn_blocking(move || -> Result<(String, String, String)> {
        let client = CliOrcaClient::default();
        let terminals = client.list_terminals()?;
        let target = select_orca_target(
            &terminals,
            caller_handle.as_deref(),
            current_workspace.as_deref(),
        )?;
        let resume_command = format_provider_resume_shell_command(provider, None)?;
        Ok((target.handle.clone(), target.title.clone(), resume_command))
    })
    .await;

    match res {
        Ok(Ok((handle, title, resume_command))) => BgEvent::OrcaReloadCandidate {
            handle,
            title,
            resume_command,
        },
        Ok(Err(err)) => BgEvent::StatusMessage {
            severity: BannerSeverity::Warning,
            message: format!("Orca reload unavailable: {err:#}"),
        },
        Err(join_err) => BgEvent::StatusMessage {
            severity: BannerSeverity::Error,
            message: format!("Orca probe task failed: {join_err}"),
        },
    }
}

async fn handle_confirm_orca_reload(provider: ProviderKind, handle: String) -> BgEvent {
    let res = spawn_blocking(move || -> Result<String> {
        let client = CliOrcaClient::default();
        let outcome = reload_orca_pane(
            &client,
            &OrcaReloadOptions {
                provider,
                conversation_id: None,
                explicit_handle: Some(&handle),
                caller_handle: None,
                current_workspace: None,
                delay: DEFAULT_ORCA_RELOAD_DELAY,
            },
        )?;
        match outcome {
            crate::core::live_switch::OrcaReloadOutcome::Reloaded {
                handle,
                resume_command,
            } => Ok(format!(
                "Reloaded Orca pane {handle} with `{resume_command}`."
            )),
        }
    })
    .await;

    match res {
        Ok(Ok(message)) => BgEvent::StatusMessage {
            severity: BannerSeverity::Success,
            message,
        },
        Ok(Err(err)) => BgEvent::StatusMessage {
            severity: BannerSeverity::Error,
            message: format!("Orca reload failed: {err:#}"),
        },
        Err(join_err) => BgEvent::StatusMessage {
            severity: BannerSeverity::Error,
            message: format!("Orca reload task failed: {join_err}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration as ChronoDuration;
    use secrecy::SecretString;

    use super::*;
    use crate::core::vault::AccountSource;
    use crate::core::{CredentialEnvelope, QuotaBucket, QuotaGroup, QuotaReport, QuotaWindow};

    fn make_rec(id: &str, now: DateTime<Utc>) -> AccountRecord {
        AccountRecord {
            id: AccountId::parse(id).expect("valid id"),
            provider: ProviderKind::Agy,
            display_name: None,
            source: AccountSource::Oauth,
            envelope: CredentialEnvelope {
                access_token: Some(SecretString::from("at")),
                refresh_token: Some(SecretString::from("rt")),
                id_token: None,
                expiry: Some(now + ChronoDuration::hours(1)),
                extra: serde_json::Map::new(),
            },
            last_updated: now,
        }
    }

    fn make_report(id: &AccountId, frac: f64, now: DateTime<Utc>) -> QuotaReport {
        QuotaReport {
            provider: ProviderKind::Agy,
            account_id: id.clone(),
            groups: vec![QuotaGroup {
                id: "gemini".to_owned(),
                name: "Gemini".to_owned(),
                description: None,
                buckets: vec![QuotaBucket::new(
                    "g-5h",
                    "5h",
                    QuotaWindow::FiveHour,
                    frac,
                    None,
                    None,
                )],
            }],
            fetched_at: now,
        }
    }

    #[test]
    fn process_name_maps_each_provider_kind() {
        assert_eq!(process_name(ProviderKind::Agy), "agy");
        assert_eq!(process_name(ProviderKind::Claude), "claude");
        assert_eq!(process_name(ProviderKind::Codex), "codex");
    }

    #[test]
    fn pick_best_account_id_includes_active_account_and_keeps_100_pct() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = QuotaCache::new(dir.path().join("cache.json"), Duration::from_secs(300));
        let now = Utc::now();

        let active = make_rec("active@example.com", now);
        let inactive = make_rec("inactive@example.com", now);

        cache
            .insert(make_report(&active.id, 1.0, now), now)
            .expect("cache active");
        cache
            .insert(make_report(&inactive.id, 0.2, now), now)
            .expect("cache inactive");

        let picked = pick_best_account_id(
            ProviderKind::Agy,
            &[active.clone(), inactive],
            &cache,
            &AppConfig::default(),
            now,
        );
        assert_eq!(picked, Some(active.id));
    }
}
