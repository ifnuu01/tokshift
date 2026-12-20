//! Bridge wiring the `clap` CLI runtime to the interactive `ratatui` TUI.

use std::time::Duration;

use anyhow::Result;
use chrono::Utc;
use tokio::sync::mpsc;
use tokio::task::spawn_blocking;

use super::{Cli, RuntimePaths, load_config_or_default};
use crate::core::cache::QuotaCache;
use crate::core::quota::{AgyCliQuotaFetcher, QuotaFetcher};
use crate::core::scoring::{AccountCandidate, find_best_account, score_report};
use crate::core::session::{CredentialStore, SessionManager, SwitchOptions, classify_token_health};
use crate::core::vault::VaultStore;
use crate::core::{AccountId, AppConfig, ProviderKind};
use crate::infra::http::HttpClient;
use crate::infra::ide_sqlite;
use crate::infra::process::find_running_processes_by_name;
use crate::providers::agy::{AgyKeyringStore, AgyOAuthClient, OAuthCredentials, OAuthEndpoints};
use crate::tui::{AccountView, App, BannerSeverity, BgCommand, BgEvent, TuiOptions};

/// Builds initial TUI state, spawns the bounded background worker, and runs the TUI.
pub async fn launch(cli: &Cli, provider: ProviderKind, paths: &RuntimePaths) -> Result<()> {
    let config = load_config_or_default(paths)?;
    let accounts = load_account_views(provider, paths, &config)?;

    let options = TuiOptions {
        ascii: cli.ascii,
        no_color: !cli.use_color(),
        active_provider: provider,
    };

    let mut app = App::new(accounts, options, config.scoring.clone(), Utc::now());
    app.running_agy_pids = find_running_processes_by_name("agy");

    let (cmd_tx, mut cmd_rx, event_tx, event_rx) = crate::tui::bg_channels();
    let worker_paths = paths.clone();
    let worker_config = config.clone();
    let force = cli.force;

    let worker = tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            if !handle_bg_command(
                cmd,
                provider,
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
    let key_provider = super::RuntimeKeyProvider::from_env()?;
    Ok(VaultStore::new(paths.vault.clone(), key_provider))
}

fn open_cache(paths: &RuntimePaths, config: &AppConfig) -> QuotaCache {
    QuotaCache::new(
        paths.cache.clone(),
        Duration::from_secs(config.quota.cache_ttl_secs),
    )
}

fn read_active_email(provider: ProviderKind) -> Option<AccountId> {
    if std::env::var_os(super::ENV_KEY_HEX).is_some_and(|v| !v.is_empty()) {
        return None;
    }
    AgyKeyringStore::default()
        .read_active(provider)
        .ok()
        .flatten()
        .and_then(|active| active.account_id)
}

fn load_account_views(
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
) -> Result<Vec<AccountView>> {
    let vault = open_vault(paths)?;
    let records = if vault.path().exists() {
        vault.list(provider)?
    } else {
        Vec::new()
    };
    let cache = open_cache(paths, config);
    let active_id = read_active_email(provider);
    let now = Utc::now();
    let threshold = SwitchOptions::default().expiring_soon_threshold_secs;

    Ok(records
        .into_iter()
        .map(|rec| {
            let is_active = active_id.as_ref() == Some(&rec.id);
            let token_health = classify_token_health(&rec.envelope, now, threshold);
            let fresh = cache.get_fresh(&rec.id, now);
            let (quota, is_stale) = match fresh {
                Some(report) => (Some(report), false),
                None => (cache.get_stale(&rec.id), true),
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
        BgCommand::RefreshAll { force_swap: _ } => BgEvent::StatusMessage {
            severity: BannerSeverity::Warning,
            message: "Use `agy-switch usage --all` for explicit multi-account inspection."
                .to_owned(),
        },
        BgCommand::SwitchAccount(target) => {
            handle_switch(provider, paths.clone(), target, force).await
        }
        BgCommand::SwitchBest => {
            handle_switch_best(provider, paths.clone(), config.clone(), force).await
        }
        BgCommand::SyncIde => handle_sync_ide(provider, paths.clone(), config.clone()).await,
        BgCommand::DeleteAccount(target) => handle_delete(provider, paths.clone(), target).await,
    };
    event_tx.send(event).await.is_ok()
}

async fn handle_refresh_active(
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
) -> BgEvent {
    let active_id = spawn_blocking(move || read_active_email(provider))
        .await
        .ok()
        .flatten();
    let Some(account_id) = active_id else {
        return BgEvent::StatusMessage {
            severity: BannerSeverity::Info,
            message: "No active account detected in OS keyring.".to_owned(),
        };
    };

    let fetcher = AgyCliQuotaFetcher::default();
    match fetcher.fetch_quota(&account_id, Utc::now()).await {
        Ok(report) => {
            let cache_paths = paths.clone();
            let cache_cfg = config.clone();
            let report_clone = report.clone();
            let _ = spawn_blocking(move || {
                let cache = open_cache(&cache_paths, &cache_cfg);
                let _ = cache.insert(report_clone, Utc::now());
            })
            .await;

            BgEvent::QuotaUpdated {
                account_id,
                report,
                is_stale: false,
            }
        }
        Err(err) => BgEvent::StatusMessage {
            severity: BannerSeverity::Warning,
            message: format!("Failed to refresh quota: {err}"),
        },
    }
}

async fn handle_switch(
    provider: ProviderKind,
    paths: RuntimePaths,
    target_id: AccountId,
    force: bool,
) -> BgEvent {
    let target_clone = target_id.clone();
    let res = spawn_blocking(move || -> Result<String> {
        let vault = open_vault(&paths)?;
        let store = AgyKeyringStore::default();
        let http = HttpClient::new()?;
        let refresher = AgyOAuthClient::new(
            http,
            OAuthEndpoints::default(),
            OAuthCredentials::from_env_or_default(),
        );
        let session = SessionManager::new(&vault, &store, &refresher, paths.event.clone());
        let outcome = session.switch_to(
            provider,
            &target_clone,
            Utc::now(),
            SwitchOptions {
                force,
                ..SwitchOptions::default()
            },
        )?;
        Ok(format!("Switched to {}", outcome.account_id))
    })
    .await;

    match res {
        Ok(Ok(message)) => BgEvent::SwitchCompleted {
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

async fn handle_switch_best(
    provider: ProviderKind,
    paths: RuntimePaths,
    config: AppConfig,
    force: bool,
) -> BgEvent {
    let paths_for_pick = paths.clone();
    let picked = spawn_blocking(move || -> Result<AccountId> {
        let vault = open_vault(&paths_for_pick)?;
        let records = if vault.path().exists() {
            vault.list(provider)?
        } else {
            Vec::new()
        };
        let cache = open_cache(&paths_for_pick, &config);
        let active_id = read_active_email(provider);
        let now = Utc::now();
        let threshold = SwitchOptions::default().expiring_soon_threshold_secs;

        let entries: Vec<_> = records
            .iter()
            .filter_map(|rec| {
                let health = classify_token_health(&rec.envelope, now, threshold);
                let quota = cache.get_stale(&rec.id)?;
                Some((rec.id.clone(), health, quota))
            })
            .collect();
        let candidates: Vec<AccountCandidate<'_>> = entries
            .iter()
            .map(|(id, health, quota)| AccountCandidate {
                account_id: id,
                health,
                report: quota,
                excluded: active_id.as_ref() == Some(id),
            })
            .collect();
        let best = find_best_account(&candidates, &config.scoring).ok_or_else(|| {
            crate::core::AppError::NotFound("no eligible account with remaining quota".to_owned())
        })?;
        Ok(best.account_id)
    })
    .await;

    match picked {
        Ok(Ok(best_id)) => handle_switch(provider, paths, best_id, force).await,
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
    let ide_paths = match ide_sqlite::find_ide_paths() {
        Ok(p) => p,
        Err(err) => {
            return BgEvent::StatusMessage {
                severity: BannerSeverity::Error,
                message: format!("IDE sync failed: {err}"),
            };
        }
    };

    let vault_paths = paths.clone();
    let sync_result = async {
        let vault = spawn_blocking(move || open_vault(&vault_paths))
            .await
            .map_err(|err| anyhow::anyhow!("vault task failed: {err}"))??;
        let mut data = if vault.path().exists() {
            vault.load()?
        } else {
            crate::core::vault::VaultData::default()
        };
        let report = ide_sqlite::sync_from_ide(ide_paths, &mut data, provider, Utc::now()).await?;
        if report.dirty() {
            vault.save(&data)?;
        }
        let accounts = spawn_blocking(move || load_account_views(provider, &paths, &config))
            .await
            .map_err(|err| anyhow::anyhow!("reload task failed: {err}"))??;
        Ok::<_, anyhow::Error>((report, accounts))
    }
    .await;

    match sync_result {
        Ok((report, accounts)) => BgEvent::SyncCompleted {
            message: format!(
                "IDE sync complete: {} added, {} updated.",
                report.added, report.updated
            ),
            accounts: Some(accounts),
        },
        Err(err) => BgEvent::StatusMessage {
            severity: BannerSeverity::Error,
            message: format!("IDE sync failed: {err:#}"),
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
        Ok(Err(err)) => BgEvent::StatusMessage {
            severity: BannerSeverity::Error,
            message: format!("Delete failed: {err:#}"),
        },
        Err(join_err) => BgEvent::StatusMessage {
            severity: BannerSeverity::Error,
            message: format!("Delete task failed: {join_err}"),
        },
    }
}
