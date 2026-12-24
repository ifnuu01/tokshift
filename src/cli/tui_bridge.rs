//! Bridge wiring the `clap` CLI runtime to the interactive `ratatui` TUI.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::Result;
use chrono::{DateTime, Utc};
use tokio::sync::{mpsc, watch};
use tokio::task::spawn_blocking;

use super::commands::AddedAgyAccount;
use super::{Cli, RuntimePaths, load_config_or_default};
use crate::core::AppError;
use crate::core::cache::QuotaCache;
use crate::core::guard::{
    AllowSwap, InspectSwapCoordinator, InspectSwapDeps, SwapReleaseOutcome,
    inspect_inactive_accounts,
};
use crate::core::live_switch::{
    AgyServerReloader, DEFAULT_ORCA_RELOAD_DELAY, LiveSwitchOptions, OrcaReloadOutcome,
    ServerReloadOutcome, list_orca_candidates_for_provider, reload_orca_panes,
    resolve_provider_binary, run_server_reload,
};
use crate::core::quota::{AgyCliQuotaFetcher, QuotaFetcher};
use crate::core::scoring::{AccountCandidate, find_best_account, score_report};
use crate::core::session::{
    CredentialStore, SwitchOptions, SwitchSource, capture_active_if_fresher,
    classify_account_health,
};
use crate::core::update::UpdateEndpoints;
use crate::core::vault::{AccountRecord, AccountSource, VaultStore};
use crate::core::{AccountId, AppConfig, ProviderKind};
use crate::infra::crypto::KeyProvider;
use crate::infra::fs as infra_fs;
use crate::infra::ide_sqlite;
use crate::infra::orca::{CliOrcaClient, OrcaClient};
use crate::infra::process::find_running_processes_by_name;
use crate::providers::agy::{
    AgyKeyringStore, AgyNativeLoginMode, BrowserOpenMode, has_custom_oauth_client_override,
};
use crate::providers::claude::ClaudeCredentialStore;
use crate::providers::codex::CodexCredentialStore;
use crate::tui::{
    AccountView, App, BannerSeverity, BgCommand, BgEvent, OrcaPaneCandidate, TuiOptions,
};

/// Graceful shutdown window before aborting the background worker on TUI exit.
const WORKER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

/// Polling interval for external vault/cache file fingerprint checks.
const EXTERNAL_CHANGE_POLL_INTERVAL: Duration = Duration::from_secs(1);

type FileFingerprint = Option<(SystemTime, u64)>;
type StoreFingerprints = (FileFingerprint, FileFingerprint);
type UiSnapshot = (Vec<AccountView>, Vec<u32>);

/// Reads cheap filesystem metadata `(mtime, size)` without touching keyring or vault encryption.
fn file_fingerprint(path: &Path) -> FileFingerprint {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    Some((modified, meta.len()))
}

fn store_fingerprints(paths: &RuntimePaths) -> StoreFingerprints {
    (
        file_fingerprint(&paths.vault),
        file_fingerprint(&paths.cache),
    )
}

/// Reloads the snapshot only when the vault or cache file metadata changed.
fn maybe_reload_on_external_change<F>(
    paths: &RuntimePaths,
    last_fingerprints: &mut StoreFingerprints,
    reload: F,
) -> Option<Result<UiSnapshot>>
where
    F: FnOnce() -> Result<UiSnapshot>,
{
    let current = store_fingerprints(paths);
    if current == *last_fingerprints {
        return None;
    }
    let result = reload();
    *last_fingerprints = store_fingerprints(paths);
    Some(result)
}

fn build_app(
    cli: &Cli,
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
) -> Result<App> {
    let (accounts, running_pids) = load_snapshot(provider, paths, config)?;
    let options = TuiOptions {
        ascii: cli.ascii || config.tui.ascii_mode,
        no_color: !cli.use_color(),
        active_provider: provider,
        force: cli.force,
    };
    let mut app = App::new(accounts, options, config.scoring.clone(), Utc::now());
    app.running_pids = running_pids;
    app.claude_managed_by_orca =
        super::commands::orca_claude_accounts(ProviderKind::Claude).is_some();
    Ok(app)
}

async fn announce_newer_version(paths: RuntimePaths, event_tx: mpsc::Sender<BgEvent>) {
    let endpoints = UpdateEndpoints::from_env_or_default();
    if let Some(version) = super::commands::newer_version(&endpoints, &paths).await {
        // Fails only when the TUI has closed already.
        let _ = event_tx.send(BgEvent::UpdateAvailable { version }).await;
    }
}

/// Builds initial TUI state, spawns the bounded background worker, and runs the TUI.
pub async fn launch(cli: &Cli, provider: ProviderKind, paths: &RuntimePaths) -> Result<()> {
    super::commands::recover_stale_inspect_swap_if_needed(ProviderKind::Agy, paths, None);

    let config = load_config_or_default(paths)?;
    let app = build_app(cli, provider, paths, &config)?;

    let (cmd_tx, mut cmd_rx, event_tx, event_rx) = crate::tui::bg_channels();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let worker_paths = paths.clone();
    let worker_config = config.clone();
    let force = cli.force;
    let update_tx = event_tx.clone();

    let worker = tokio::spawn(async move {
        let mut active_provider = provider;
        let mut last_fingerprints = store_fingerprints(&worker_paths);
        let mut poll_interval = tokio::time::interval(EXTERNAL_CHANGE_POLL_INTERVAL);
        poll_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        poll_interval.tick().await;

        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    if let BgCommand::SwitchProvider(next) = &cmd {
                        active_provider = *next;
                    }
                    let keep_going = handle_bg_command(
                        cmd,
                        active_provider,
                        &worker_paths,
                        &worker_config,
                        force,
                        &shutdown_rx,
                        &event_tx,
                    )
                    .await;
                    last_fingerprints = store_fingerprints(&worker_paths);
                    if !keep_going {
                        break;
                    }
                }
                _ = poll_interval.tick() => {
                    let changed_paths = worker_paths.clone();
                    let changed_cfg = worker_config.clone();
                    let mut prev_fp = last_fingerprints;
                    let checked = spawn_blocking(move || {
                        let reloaded = maybe_reload_on_external_change(
                            &changed_paths,
                            &mut prev_fp,
                            || load_snapshot(active_provider, &changed_paths, &changed_cfg),
                        );
                        (reloaded, prev_fp)
                    })
                    .await;
                    if let Ok((reloaded, next_fp)) = checked {
                        last_fingerprints = next_fp;
                        if let Some(Ok((accounts, running_pids))) = reloaded
                            && event_tx
                                .send(BgEvent::StateReloaded {
                                    accounts,
                                    running_pids,
                                    message: None,
                                })
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    });

    tokio::spawn(announce_newer_version(paths.clone(), update_tx));

    let (tui_result, shutdown_timeout) = tokio::select! {
        result = crate::tui::run_tui(app, cmd_tx, event_rx) => (result, WORKER_SHUTDOWN_TIMEOUT),
        // There are only seconds left, so nothing but the tokens below is waited for.
        () = super::commands::terminal_closed() => {
            ratatui::restore();
            (Ok(()), Duration::ZERO)
        }
    };
    let _ = shutdown_tx.send(true);
    let mut worker_handle = worker;
    if tokio::time::timeout(shutdown_timeout, &mut worker_handle)
        .await
        .is_err()
    {
        let _ = super::output::write_stderr_line("Finishing the last action before closing...");
        worker_handle.abort();
        let _ = worker_handle.await;
    }
    super::commands::finish_token_refreshes().await;
    recover_inspect_swap_on_exit(paths);
    Ok(tui_result?)
}

fn recover_inspect_swap_on_exit_with_store<K, C>(
    provider: ProviderKind,
    coord: &InspectSwapCoordinator,
    vault: &VaultStore<K>,
    store: &C,
    switch_lock_path: &Path,
    owner_pid: u32,
    now: DateTime<Utc>,
) -> Result<Option<AccountId>, crate::core::AppError>
where
    K: KeyProvider,
    C: CredentialStore,
{
    if provider != ProviderKind::Agy {
        return Ok(None);
    }
    let _switch_lock = infra_fs::FileLock::acquire(switch_lock_path)?;
    match coord.release(owner_pid)? {
        SwapReleaseOutcome::RestoreOriginal(orig_id) => {
            if let Err(err) = capture_active_if_fresher(vault, store, provider, now) {
                tracing::warn!(
                    provider = %provider,
                    error = %err,
                    "failed to capture active token during TUI exit inspect_swap restore"
                );
            }
            if let Some(record) = vault.find(provider, &orig_id)? {
                store.write_active(provider, &record.id, &record.envelope)?;
            } else {
                tracing::warn!(
                    provider = %provider,
                    account = %orig_id,
                    "inspect_swap original account missing from vault during TUI exit restore"
                );
            }
            Ok(Some(orig_id))
        }
        SwapReleaseOutcome::SkipRestoreUserSwitched(_)
        | SwapReleaseOutcome::NotOwner
        | SwapReleaseOutcome::NoMarker => Ok(None),
    }
}

pub(super) fn recover_inspect_swap_on_exit(paths: &RuntimePaths) {
    if super::commands::is_isolated_mode() || !paths.inspect_swap_path().exists() {
        return;
    }
    if let Ok(vault) = open_vault(paths) {
        let coord = InspectSwapCoordinator::new(paths.inspect_swap_path());
        let store = AgyKeyringStore::default();
        let lock_path = paths.provider_switch_lock_path(ProviderKind::Agy);
        match recover_inspect_swap_on_exit_with_store(
            ProviderKind::Agy,
            &coord,
            &vault,
            &store,
            &lock_path,
            std::process::id(),
            Utc::now(),
        ) {
            Ok(Some(restored)) => {
                tracing::warn!(
                    account = %restored,
                    "released in-flight inspect_swap marker and restored original agy account on TUI exit"
                );
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "failed to release inspect_swap marker on TUI exit"
                );
            }
        }
    }
    super::commands::recover_stale_inspect_swap_if_needed(ProviderKind::Agy, paths, None);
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
            let token_health = classify_account_health(provider, &rec.envelope, now, threshold);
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
    shutdown_rx: &watch::Receiver<bool>,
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
        BgCommand::DeleteAccount(target) => {
            handle_delete(provider, paths.clone(), config.clone(), target).await
        }
        BgCommand::AddAccount => {
            handle_add_account(provider, paths.clone(), config.clone(), shutdown_rx.clone()).await
        }
        BgCommand::ProbeOrcaReload => handle_probe_orca_reload(provider).await,
        BgCommand::SwitchProvider(target) => handle_switch_provider(target, paths, config).await,
        BgCommand::ReloadOrcaPanes(panes) => {
            handle_reload_orca_panes(provider, paths.clone(), config.clone(), panes).await
        }
    };
    event_tx.send(event).await.is_ok()
}

async fn reload_with_banner<F>(
    reload: F,
    severity: BannerSeverity,
    message: String,
    fallback: BgEvent,
) -> BgEvent
where
    F: FnOnce() -> Result<(Vec<AccountView>, Vec<u32>)> + Send + 'static,
{
    match spawn_blocking(reload).await {
        Ok(Ok((accounts, running_pids))) => BgEvent::StateReloaded {
            accounts,
            running_pids,
            message: Some((severity, message)),
        },
        Ok(Err(_)) | Err(_) => fallback,
    }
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
        return handle_refresh_active_oauth(provider, paths, config).await;
    }

    let init_paths = paths.clone();
    let init = spawn_blocking(move || -> Result<_> {
        let vault = open_vault(&init_paths)?;
        super::commands::ensure_no_agy_quota_check(provider, &init_paths, &vault)?;
        Ok(read_active_email(provider))
    })
    .await;
    let active_id = match init {
        Ok(Ok(active_id)) => active_id,
        Ok(Err(err)) => {
            return BgEvent::ActionError {
                account_id: None,
                error: format!("Failed to refresh quota: {err:#}"),
            };
        }
        Err(join_err) => {
            return BgEvent::ActionError {
                account_id: None,
                error: format!("Refresh init task failed: {join_err}"),
            };
        }
    };
    let Some(account_id) = active_id else {
        let error = "No active account detected in OS keyring.".to_owned();
        let reload_paths = paths.clone();
        let reload_cfg = config.clone();
        return reload_with_banner(
            move || load_snapshot(provider, &reload_paths, &reload_cfg),
            BannerSeverity::Error,
            error.clone(),
            BgEvent::ActionError {
                account_id: None,
                error,
            },
        )
        .await;
    };

    let fetcher = AgyCliQuotaFetcher::default();
    match fetcher.fetch_quota(&account_id, Utc::now()).await {
        Ok(report) => {
            let cache_paths = paths.clone();
            let cache_cfg = config.clone();
            let report_clone = report.clone();
            let reloaded = spawn_blocking(move || -> Result<(Vec<AccountView>, Vec<u32>)> {
                let cache = open_cache(&cache_paths, &cache_cfg);
                if let Err(err) = cache.insert(report_clone, Utc::now()) {
                    tracing::warn!(error = %err, "failed to persist quota cache");
                }
                load_snapshot(provider, &cache_paths, &cache_cfg)
            })
            .await;

            match reloaded {
                Ok(Ok((accounts, running_pids))) => BgEvent::StateReloaded {
                    accounts,
                    running_pids,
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
        Err(err) => {
            let error = format!("Failed to refresh quota: {err}");
            let reload_paths = paths.clone();
            let reload_cfg = config.clone();
            reload_with_banner(
                move || load_snapshot(provider, &reload_paths, &reload_cfg),
                BannerSeverity::Error,
                error.clone(),
                BgEvent::ActionError {
                    account_id: Some(account_id),
                    error,
                },
            )
            .await
        }
    }
}

async fn reload_error_event(
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
    account_id: Option<AccountId>,
    error: String,
) -> BgEvent {
    let reload_paths = paths.clone();
    let reload_cfg = config.clone();
    reload_with_banner(
        move || load_snapshot(provider, &reload_paths, &reload_cfg),
        BannerSeverity::Error,
        error.clone(),
        BgEvent::ActionError { account_id, error },
    )
    .await
}

/// Claude/Codex active refresh: direct vault-token fetch, no credential swap.
async fn handle_refresh_active_oauth(
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
) -> BgEvent {
    let init_paths = paths.clone();
    let init = spawn_blocking(
        move || -> Result<(Option<AccountId>, Option<AccountRecord>)> {
            let vault = open_vault(&init_paths)?;
            super::commands::auto_capture_active_if_missing(provider, &init_paths, &vault);
            let Some(active) = read_active_email(provider) else {
                return Ok((None, None));
            };
            let rec = if vault.path().exists() {
                vault.list(provider)?.into_iter().find(|r| r.id == active)
            } else {
                None
            };
            Ok((Some(active), rec))
        },
    )
    .await;

    let (account_id, record) = match init {
        Ok(Ok((Some(id), Some(rec)))) => (id, rec),
        Ok(Ok((Some(id), None))) => {
            return reload_error_event(
                provider,
                paths,
                config,
                Some(id),
                "Active account is not stored in the vault yet.".to_owned(),
            )
            .await;
        }
        Ok(Ok((None, _))) => {
            return reload_error_event(
                provider,
                paths,
                config,
                None,
                format!("No active {provider} account detected."),
            )
            .await;
        }
        Ok(Err(err)) => {
            return reload_error_event(
                provider,
                paths,
                config,
                None,
                format!("Failed to refresh quota: {err:#}"),
            )
            .await;
        }
        Err(join_err) => {
            return reload_error_event(
                provider,
                paths,
                config,
                None,
                format!("Refresh init task failed: {join_err}"),
            )
            .await;
        }
    };

    let client = match super::commands::OAuthQuotaClient::from_env(provider) {
        Ok(client) => client,
        Err(err) => {
            return reload_error_event(
                provider,
                paths,
                config,
                Some(account_id),
                format!("Failed to initialize quota client: {err}"),
            )
            .await;
        }
    };
    let reload_paths = paths.clone();
    let reload_cfg = config.clone();
    refresh_active_oauth_record(
        paths,
        config,
        account_id,
        &record,
        client.as_ref(),
        move || load_snapshot(provider, &reload_paths, &reload_cfg),
    )
    .await
}

async fn refresh_active_oauth_record<F>(
    paths: &RuntimePaths,
    config: &AppConfig,
    account_id: AccountId,
    record: &AccountRecord,
    client: Option<&super::commands::OAuthQuotaClient>,
    reload: F,
) -> BgEvent
where
    F: FnOnce() -> Result<(Vec<AccountView>, Vec<u32>)> + Send + 'static,
{
    let Some(client) = client else {
        let message = format!("Live quota is N/A for {account_id}.");
        return reload_with_banner(
            reload,
            BannerSeverity::Warning,
            message.clone(),
            BgEvent::StatusMessage {
                severity: BannerSeverity::Warning,
                message,
            },
        )
        .await;
    };

    let cache = Arc::new(open_cache(paths, config));
    match client.refresh_and_cache(&cache, record, Utc::now()).await {
        Ok(Some(report)) => match spawn_blocking(reload).await {
            Ok(Ok((accounts, running_pids))) => BgEvent::StateReloaded {
                accounts,
                running_pids,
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
        },
        Ok(None) => {
            let message = format!("Live quota is N/A for {account_id}.");
            reload_with_banner(
                reload,
                BannerSeverity::Warning,
                message.clone(),
                BgEvent::StatusMessage {
                    severity: BannerSeverity::Warning,
                    message,
                },
            )
            .await
        }
        Err(err) => {
            let error = format!("Failed to refresh quota (cached value kept): {err}");
            reload_with_banner(
                reload,
                BannerSeverity::Error,
                error.clone(),
                BgEvent::ActionError {
                    account_id: Some(account_id),
                    error,
                },
            )
            .await
        }
    }
}

/// Claude/Codex refresh-all: per-account vault-token fetch, no credential swap.
async fn handle_refresh_all_oauth(
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
) -> BgEvent {
    let init_paths = paths.clone();
    let accounts = spawn_blocking(move || -> Result<Vec<AccountRecord>> {
        let vault = open_vault(&init_paths)?;
        super::commands::auto_capture_active_if_missing(provider, &init_paths, &vault);
        Ok(if vault.path().exists() {
            vault.list(provider)?
        } else {
            Vec::new()
        })
    })
    .await;
    let accounts = match accounts {
        Ok(Ok(accounts)) => accounts,
        Ok(Err(err)) => {
            return BgEvent::ActionError {
                account_id: None,
                error: format!("Global refresh failed: {err:#}"),
            };
        }
        Err(join_err) => {
            return BgEvent::ActionError {
                account_id: None,
                error: format!("Global refresh init task failed: {join_err}"),
            };
        }
    };

    let client = match super::commands::OAuthQuotaClient::from_env(provider) {
        Ok(client) => client,
        Err(err) => {
            return BgEvent::ActionError {
                account_id: None,
                error: format!("Failed to initialize quota client: {err}"),
            };
        }
    };

    let (refreshed_count, error_count, notice_msg) =
        refresh_all_oauth_core(provider, paths, config, &accounts, client.as_ref()).await;
    finalize_refresh_all(
        provider,
        paths,
        config,
        refreshed_count,
        error_count,
        notice_msg,
    )
    .await
}

async fn refresh_all_oauth_core(
    _provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
    accounts: &[AccountRecord],
    client: Option<&super::commands::OAuthQuotaClient>,
) -> (usize, usize, Option<String>) {
    let cache = Arc::new(open_cache(paths, config));
    let mut refreshed_count = 0_usize;
    let mut skipped_count = 0_usize;
    let mut errors: Vec<String> = Vec::new();

    if let Some(client) = client {
        for rec in accounts {
            match client.refresh_and_cache(&cache, rec, Utc::now()).await {
                Ok(Some(_)) => refreshed_count += 1,
                Ok(None) => skipped_count += 1,
                Err(err) => {
                    tracing::warn!(account = %rec.id, error = %err, "quota refresh failed during refresh-all");
                    let reason = err.to_string();
                    errors.push(if reason.contains(rec.id.as_str()) {
                        reason
                    } else {
                        format!("{}: {reason}", rec.id)
                    });
                }
            }
        }
    } else {
        skipped_count = accounts.len();
    }

    let notice_msg = failure_notice(refreshed_count, &errors).or_else(|| {
        (refreshed_count == 0 && skipped_count > 0)
            .then(|| format!("Live quota is N/A for {skipped_count} account(s)."))
    });
    (refreshed_count, errors.len(), notice_msg)
}

/// Says which account failed and why, not just how many did.
fn failure_notice(refreshed_count: usize, errors: &[String]) -> Option<String> {
    let first = errors.first()?;
    let more = match errors.len() - 1 {
        0 => String::new(),
        rest => format!(" (+{rest} more)"),
    };
    Some(format!(
        "Refreshed {refreshed_count} account(s), {} failed: {first}{more}",
        errors.len()
    ))
}

#[cfg(test)]
mod oauth_refresh_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use secrecy::SecretString;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::cli::PathOverrides;
    use crate::core::vault::AccountSource;
    use crate::core::{CredentialEnvelope, QuotaBucket, QuotaGroup, QuotaReport, QuotaWindow};
    use crate::providers::codex::envelope_from_api_key;

    fn test_paths(dir: &std::path::Path) -> RuntimePaths {
        RuntimePaths::resolve_from(
            dir,
            dir,
            dir,
            PathOverrides {
                vault: Some(dir.join("vault.enc")),
                config: Some(dir.join("config.toml")),
                cache: Some(dir.join("quota_cache.json")),
                event: Some(dir.join("event.json")),
                update_cache: Some(dir.join("update.json")),
            },
        )
    }

    fn oauth_rec(provider: ProviderKind, id: &str, token: &str) -> AccountRecord {
        AccountRecord {
            id: AccountId::parse(id).expect("valid id"),
            provider,
            display_name: None,
            source: AccountSource::Oauth,
            envelope: CredentialEnvelope {
                access_token: Some(SecretString::from(token.to_owned())),
                ..CredentialEnvelope::default()
            },
            last_updated: Utc::now(),
        }
    }

    async fn mock_http(status: u16, body: &'static str) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0_u8; 2048];
                let _ = socket.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });
        (format!("http://{addr}"), hits)
    }

    #[tokio::test]
    async fn claude_active_refresh_200_caches_and_429_preserves_cache() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let config = AppConfig::default();
        let rec = oauth_rec(ProviderKind::Claude, "claude@example.com", "tok-secret-tui");

        let (ok_url, _) = mock_http(200, r#"{"five_hour":{"utilization":30.0}}"#).await;
        let ok_client =
            super::super::commands::OAuthQuotaClient::with_base_url(ProviderKind::Claude, &ok_url)
                .expect("client");

        let ev = refresh_active_oauth_record(
            &paths,
            &config,
            rec.id.clone(),
            &rec,
            Some(&ok_client),
            || Ok((Vec::new(), Vec::new())),
        )
        .await;
        assert!(matches!(ev, BgEvent::StateReloaded { .. }));

        let cache = open_cache(&paths, &config);
        let stored = cache
            .get_stale(ProviderKind::Claude, &rec.id)
            .expect("cached");
        assert!((stored.groups[0].buckets[0].remaining_pct - 70.0).abs() < 0.01);

        // Seed distinct report to verify 429 leaves cached data untouched.
        let seeded = QuotaReport {
            provider: ProviderKind::Claude,
            account_id: rec.id.clone(),
            groups: vec![QuotaGroup {
                id: "claude".to_owned(),
                name: "Claude Code".to_owned(),
                description: None,
                buckets: vec![QuotaBucket::new(
                    "five_hour",
                    "five hour",
                    QuotaWindow::FiveHour,
                    0.55,
                    None,
                    None,
                )],
            }],
            fetched_at: Utc::now(),
        };
        cache.insert(seeded, Utc::now()).expect("insert seed");

        let (rl_url, _) = mock_http(429, "{}").await;
        let rl_client =
            super::super::commands::OAuthQuotaClient::with_base_url(ProviderKind::Claude, &rl_url)
                .expect("rl client");
        let err_reload_hits = Arc::new(AtomicUsize::new(0));
        let err_reload_hits_cb = Arc::clone(&err_reload_hits);
        let err_ev = refresh_active_oauth_record(
            &paths,
            &config,
            rec.id.clone(),
            &rec,
            Some(&rl_client),
            move || {
                err_reload_hits_cb.fetch_add(1, Ordering::SeqCst);
                Ok((Vec::new(), Vec::new()))
            },
        )
        .await;
        assert_eq!(err_reload_hits.load(Ordering::SeqCst), 1);
        match err_ev {
            BgEvent::StateReloaded {
                message: Some((BannerSeverity::Error, error)),
                ..
            } => {
                assert!(!error.contains("tok-secret-tui"));
                assert!(error.contains("cached value kept"));
            }
            other => panic!("expected StateReloaded with Error banner, got {other:?}"),
        }
        let kept = cache
            .get_stale(ProviderKind::Claude, &rec.id)
            .expect("kept");
        assert!((kept.groups[0].buckets[0].remaining_pct - 55.0).abs() < 0.01);
    }

    #[tokio::test]
    async fn codex_active_api_key_is_non_fatal_warning_and_refresh_all_skips_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let config = AppConfig::default();
        let oauth = oauth_rec(ProviderKind::Codex, "oauth@example.com", "tok-codex-1");
        let api_key = AccountRecord {
            id: AccountId::parse("codex-api-0123456789ab").expect("valid id"),
            provider: ProviderKind::Codex,
            display_name: None,
            source: AccountSource::Manual,
            envelope: envelope_from_api_key(SecretString::from("sk-codex-key".to_owned())),
            last_updated: Utc::now(),
        };

        let (url, hits) = mock_http(
            200,
            r#"{"rate_limit":{"primary_window":{"used_percent":25.0,"limit_window_seconds":18000}}}"#,
        )
        .await;
        let client =
            super::super::commands::OAuthQuotaClient::with_base_url(ProviderKind::Codex, &url)
                .expect("client");

        let na_reload_hits = Arc::new(AtomicUsize::new(0));
        let na_reload_hits_cb = Arc::clone(&na_reload_hits);
        let ev = refresh_active_oauth_record(
            &paths,
            &config,
            api_key.id.clone(),
            &api_key,
            Some(&client),
            move || {
                na_reload_hits_cb.fetch_add(1, Ordering::SeqCst);
                Ok((Vec::new(), Vec::new()))
            },
        )
        .await;
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert_eq!(na_reload_hits.load(Ordering::SeqCst), 1);
        match ev {
            BgEvent::StateReloaded {
                message: Some((severity, message)),
                ..
            } => {
                assert_eq!(severity, BannerSeverity::Warning);
                assert!(message.contains("N/A"));
            }
            other => panic!("expected StateReloaded with Warning banner, got {other:?}"),
        }

        let (refreshed, errors, notice) = refresh_all_oauth_core(
            ProviderKind::Codex,
            &paths,
            &config,
            &[oauth.clone(), api_key],
            Some(&client),
        )
        .await;
        assert_eq!(refreshed, 1);
        assert_eq!(errors, 0);
        assert!(notice.is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let cache = open_cache(&paths, &config);
        let stored = cache
            .get_stale(ProviderKind::Codex, &oauth.id)
            .expect("cached");
        assert!((stored.groups[0].buckets[0].remaining_pct - 75.0).abs() < 0.01);
    }
}

async fn handle_refresh_all(
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
    force_swap: bool,
) -> BgEvent {
    if provider != ProviderKind::Agy {
        return handle_refresh_all_oauth(provider, paths, config).await;
    }

    let (vault, accounts, orig_active) = match load_refresh_all_init(provider, paths).await {
        Ok(data) => data,
        Err(event) => return event,
    };

    let cache = Arc::new(open_cache(paths, config));
    let fetcher = AgyCliQuotaFetcher::default();
    let mut refreshed_count = 0_usize;
    let mut errors: Vec<String> = Vec::new();

    // 1. Refresh active account live first.
    match fetcher.fetch_quota(&orig_active, Utc::now()).await {
        Ok(live) => {
            let cache_clone = Arc::clone(&cache);
            let _ = spawn_blocking(move || {
                if let Err(err) = cache_clone.insert(live, Utc::now()) {
                    tracing::warn!(error = %err, "failed to persist quota cache");
                }
            })
            .await;
            refreshed_count += 1;
        }
        Err(err) => {
            tracing::warn!(account = %orig_active, error = %err, "active refresh failed during refresh-all");
            errors.push(format!("{orig_active}: {err}"));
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
                errors.extend(
                    summary
                        .errors
                        .iter()
                        .map(|(id, err)| format!("{id}: {err}")),
                );
                let error_count = errors.len();
                let needs_sign_in = summary.skipped_unhealthy.len();
                let sign_in_notice = (needs_sign_in > 0).then(|| {
                    format!(
                        "Refreshed {refreshed_count} account(s), {error_count} failed; {needs_sign_in} need to sign in again (press [a])."
                    )
                });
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
                .or(sign_in_notice)
                .or_else(|| failure_notice(refreshed_count, &errors))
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
        errors.len(),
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
        super::commands::ensure_no_agy_quota_check(provider, &init_paths, &vault)?;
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
        Ok(Ok((views, running_pids))) => BgEvent::StateReloaded {
            accounts: views,
            running_pids,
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

fn format_switch_banner(
    account_id: &AccountId,
    server_reload: Option<&ServerReloadOutcome>,
    warnings: &[String],
) -> (BannerSeverity, String) {
    let mut message = format!("Switched to {account_id}");
    let mut has_warning = false;

    if let Some(outcome) = server_reload {
        match outcome {
            ServerReloadOutcome::Reloaded { forced } => {
                let mode = if *forced { "forced" } else { "wait" };
                let _ = write!(message, " (agy server reloaded: {mode})");
            }
            ServerReloadOutcome::Failed(err) => {
                has_warning = true;
                let _ = write!(message, " (warning: agy server reload failed: {err})");
            }
            ServerReloadOutcome::SkippedDisabled
            | ServerReloadOutcome::SkippedUnsupportedProvider
            | ServerReloadOutcome::SkippedInactive => {}
        }
    }

    let trimmed_warnings: Vec<&str> = warnings
        .iter()
        .map(|w| w.trim())
        .filter(|w| !w.is_empty())
        .collect();
    if !trimmed_warnings.is_empty() {
        has_warning = true;
        let _ = write!(message, " (warning: {})", trimmed_warnings.join("; "));
    }

    let severity = if has_warning {
        BannerSeverity::Warning
    } else {
        BannerSeverity::Success
    };
    (severity, message)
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
        let server_reload = if provider == ProviderKind::Agy {
            let live_opts = LiveSwitchOptions {
                force_server_restart: force,
                ..LiveSwitchOptions::default()
            };
            Some(run_server_reload(
                provider,
                &live_opts,
                &AgyServerReloader::default(),
            ))
        } else {
            None
        };
        let (severity, mut message) = format_switch_banner(
            &outcome.account_id,
            server_reload.as_ref(),
            &outcome.warnings,
        );
        if let Some(note) = &outcome.note {
            let _ = write!(message, ". {note}");
        }
        let snapshot = load_snapshot(provider, &paths, &config).ok();
        Ok::<_, anyhow::Error>((severity, message, snapshot))
    })
    .await;

    match res {
        Ok(Ok((severity, message, Some((accounts, running_pids))))) => BgEvent::StateReloaded {
            accounts,
            running_pids,
            message: Some((severity, message)),
        },
        Ok(Ok((severity, message, None))) => BgEvent::SwitchCompleted {
            account_id: target_id,
            severity,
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
            let health = classify_account_health(provider, &rec.envelope, now, threshold);
            let quota = cache.get_stale(provider, &rec.id)?.with_passed_resets(now);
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
                vault.mutate_if(|data| {
                    let report = ide_sqlite::merge_ide_accounts_into_vault(
                        decrypted,
                        data,
                        provider,
                        Utc::now(),
                    );
                    Ok((report.added > 0 || report.updated > 0, report))
                })?
            };
            let (accounts, running_pids) = load_snapshot(provider, &paths, &config)?;
            Ok((report, accounts, running_pids))
        })
        .await
        .map_err(|err| anyhow::anyhow!("sync task failed: {err}"))?
    }
    .await;

    match sync_result {
        Ok((report, accounts, running_pids)) => BgEvent::StateReloaded {
            accounts,
            running_pids,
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
    config: AppConfig,
    target_id: AccountId,
) -> BgEvent {
    let target_clone = target_id.clone();
    let res = spawn_blocking(move || -> Result<()> {
        super::commands::ensure_removable(provider, &target_clone)?;
        let vault = open_vault(&paths)?;
        let cache = open_cache(&paths, &config);
        super::commands::remove_account_and_cache(&vault, &cache, provider, &target_clone)?;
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

async fn handle_add_account(
    provider: ProviderKind,
    paths: RuntimePaths,
    config: AppConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> BgEvent {
    match provider {
        ProviderKind::Agy => handle_add_agy_account(paths, config, shutdown_rx).await,
        ProviderKind::Claude | ProviderKind::Codex => {
            handle_add_cli_account(provider, paths, config).await
        }
    }
}

async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    while shutdown_rx.changed().await.is_ok() {
        if *shutdown_rx.borrow() {
            return;
        }
    }
}

async fn run_add_agy_with_shutdown<Fut, Reload>(
    mut shutdown_rx: watch::Receiver<bool>,
    login_fut: Fut,
    label: &str,
    reload: Reload,
) -> BgEvent
where
    Fut: std::future::Future<Output = Result<AddedAgyAccount>>,
    Reload: FnOnce() -> Result<UiSnapshot> + Send + 'static,
{
    let login_result = tokio::select! {
        biased;
        () = wait_for_shutdown(&mut shutdown_rx) => {
            return BgEvent::StatusMessage {
                severity: BannerSeverity::Info,
                message: "Add account cancelled.".to_owned(),
            };
        }
        res = login_fut => res,
    };

    match login_result {
        Ok(added) => {
            let mut message = format!("Added account {} ({label}).", added.id);
            let severity = if added.warnings.is_empty() {
                BannerSeverity::Success
            } else {
                let _ = write!(message, " (warning: {})", added.warnings.join("; "));
                BannerSeverity::Warning
            };
            reload_with_banner(
                reload,
                severity,
                message.clone(),
                BgEvent::StatusMessage { severity, message },
            )
            .await
        }
        Err(err) => {
            let error = format!("Add account failed: {err:#}");
            reload_with_banner(
                reload,
                BannerSeverity::Error,
                error.clone(),
                BgEvent::ActionError {
                    account_id: None,
                    error,
                },
            )
            .await
        }
    }
}

async fn handle_add_agy_account(
    paths: RuntimePaths,
    config: AppConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> BgEvent {
    if *shutdown_rx.borrow() {
        return BgEvent::StatusMessage {
            severity: BannerSeverity::Info,
            message: "Add account cancelled.".to_owned(),
        };
    }

    if !has_custom_oauth_client_override() {
        match spawn_blocking(|| resolve_provider_binary(ProviderKind::Agy)).await {
            Ok(Ok(binary)) => {
                let reload_paths = paths.clone();
                let reload_cfg = config.clone();
                return run_add_agy_with_shutdown(
                    shutdown_rx,
                    Box::pin(super::commands::add_agy_account_with_native_login(
                        &paths,
                        &binary,
                        AgyNativeLoginMode::BackgroundSilent,
                        false,
                    )),
                    "agy login",
                    move || load_snapshot(ProviderKind::Agy, &reload_paths, &reload_cfg),
                )
                .await;
            }
            Ok(Err(crate::core::AppError::NotFound(_))) => {
                return BgEvent::ActionError {
                    account_id: None,
                    error: format!(
                        "Add account failed: {}",
                        super::commands::agy_cli_required_error()
                    ),
                };
            }
            Ok(Err(err)) => {
                return BgEvent::ActionError {
                    account_id: None,
                    error: format!("Add account failed: {err:#}"),
                };
            }
            Err(join_err) => {
                return BgEvent::ActionError {
                    account_id: None,
                    error: format!("Add account task failed: {join_err}"),
                };
            }
        }
    }

    handle_add_agy_oauth_fallback(paths, config, shutdown_rx).await
}

async fn handle_add_agy_oauth_fallback(
    paths: RuntimePaths,
    config: AppConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> BgEvent {
    let oauth = match super::commands::build_oauth_client() {
        Ok(client) => client,
        Err(err) => {
            return BgEvent::ActionError {
                account_id: None,
                error: format!("Add account failed: {err:#}"),
            };
        }
    };
    let login_result = tokio::select! {
        biased;
        () = wait_for_shutdown(&mut shutdown_rx) => {
            return BgEvent::StatusMessage {
                severity: BannerSeverity::Info,
                message: "Add account cancelled.".to_owned(),
            };
        }
        res = oauth.browser_login_with_mode(BrowserOpenMode::OpenSilent) => res,
    };
    let (id, envelope) = match login_result {
        Ok(pair) => pair,
        Err(err) => {
            return BgEvent::ActionError {
                account_id: None,
                error: format!("Add account failed: {err}"),
            };
        }
    };
    let id_for_msg = id.clone();
    let saved = spawn_blocking(move || -> Result<UiSnapshot> {
        let vault = open_vault(&paths)?;
        super::commands::upsert_agy_preserving_display_name(
            &vault,
            &id,
            AccountSource::Oauth,
            envelope,
            Utc::now(),
        )?;
        load_snapshot(ProviderKind::Agy, &paths, &config)
    })
    .await;

    match saved {
        Ok(Ok((accounts, running_pids))) => BgEvent::StateReloaded {
            accounts,
            running_pids,
            message: Some((
                BannerSeverity::Success,
                format!("Added account {id_for_msg} (OAuth)."),
            )),
        },
        Ok(Err(err)) => BgEvent::ActionError {
            account_id: None,
            error: format!("Add account failed: {err:#}"),
        },
        Err(join_err) => BgEvent::ActionError {
            account_id: None,
            error: format!("Add account task failed: {join_err}"),
        },
    }
}

async fn handle_add_cli_account(
    provider: ProviderKind,
    paths: RuntimePaths,
    config: AppConfig,
) -> BgEvent {
    let res = spawn_blocking(move || -> Result<(String, UiSnapshot)> {
        let vault = open_vault(&paths)?;
        let now = Utc::now();
        if let Some(orca) = super::commands::orca_claude_accounts(provider) {
            let ids = super::commands::capture_orca_claude_accounts(&vault, &orca, now)?;
            let snapshot = load_snapshot(provider, &paths, &config)?;
            return Ok((
                format!("{} Claude account(s) ready from Orca.", ids.len()),
                snapshot,
            ));
        }
        let id = match provider {
            ProviderKind::Claude => {
                let store = ClaudeCredentialStore::default_paths()?;
                super::commands::import_active_session(&vault, &store, provider, now)?
            }
            ProviderKind::Codex => {
                let store = CodexCredentialStore::default_paths()?;
                super::commands::import_active_session(&vault, &store, provider, now)?
            }
            ProviderKind::Agy => {
                return Err(anyhow::anyhow!("unexpected provider in CLI import path"));
            }
        };
        let snapshot = load_snapshot(provider, &paths, &config)?;
        Ok((
            format!("Added account {id} (imported active {provider} session)."),
            snapshot,
        ))
    })
    .await;

    match res {
        Ok(Ok((message, (accounts, running_pids)))) => BgEvent::StateReloaded {
            accounts,
            running_pids,
            message: Some((BannerSeverity::Success, message)),
        },
        Ok(Err(err)) => BgEvent::ActionError {
            account_id: None,
            error: format!("Add account failed: {err:#}"),
        },
        Err(join_err) => BgEvent::ActionError {
            account_id: None,
            error: format!("Add account task failed: {join_err}"),
        },
    }
}

fn probe_orca_reload_with_client<O: OrcaClient>(
    client: &O,
    provider: ProviderKind,
    caller_handle: Option<&str>,
    current_workspace: Option<&Path>,
) -> BgEvent {
    let terminals = match client.list_terminals() {
        Ok(list) => list,
        Err(err) => {
            return BgEvent::StatusMessage {
                severity: BannerSeverity::Warning,
                message: format!("Orca reload unavailable: {err}"),
            };
        }
    };
    BgEvent::OrcaReloadCandidates(
        list_orca_candidates_for_provider(&terminals, provider, caller_handle, current_workspace)
            .into_iter()
            .map(|term| OrcaPaneCandidate {
                handle: term.handle.clone(),
                title: term.title.clone(),
                workspace_path: term.workspace_path.clone(),
                branch: term.branch.clone(),
                agent_identity: term.agent_identity.clone(),
            })
            .collect(),
    )
}

async fn handle_probe_orca_reload(provider: ProviderKind) -> BgEvent {
    let caller_handle = std::env::var("ORCA_TERMINAL_HANDLE").ok();
    let current_workspace = std::env::current_dir().ok();

    let res = spawn_blocking(move || {
        let client = CliOrcaClient::default();
        probe_orca_reload_with_client(
            &client,
            provider,
            caller_handle.as_deref(),
            current_workspace.as_deref(),
        )
    })
    .await;

    match res {
        Ok(event) => event,
        Err(join_err) => BgEvent::StatusMessage {
            severity: BannerSeverity::Error,
            message: format!("Orca probe task failed: {join_err}"),
        },
    }
}

/// Describes the result of reloading `panes`, naming the first pane that failed.
fn summarize_orca_reload(
    provider: ProviderKind,
    panes: &[OrcaPaneCandidate],
    results: &[Result<OrcaReloadOutcome, AppError>],
) -> (BannerSeverity, String) {
    let total = panes.len();
    let failures: Vec<(&str, &AppError)> = panes
        .iter()
        .zip(results)
        .filter_map(|(pane, result)| {
            let folder = pane
                .workspace_path
                .as_deref()
                .and_then(|path| path.rsplit(['/', '\\']).find(|part| !part.is_empty()))
                .unwrap_or("unknown folder");
            result.as_ref().err().map(|err| (folder, err))
        })
        .collect();
    if let Some((folder, err)) = failures.first() {
        let more = match failures.len() {
            1 => String::new(),
            count => format!(" (+{} more)", count - 1),
        };
        return (
            BannerSeverity::Warning,
            format!(
                "Reloaded {} of {total} {provider} panes. {folder}: {err}{more}",
                total - failures.len()
            ),
        );
    }
    let empty = results
        .iter()
        .filter(|result| {
            matches!(
                result,
                Ok(OrcaReloadOutcome::Reloaded {
                    continued: false,
                    ..
                })
            )
        })
        .count();
    let note = match empty {
        0 => String::new(),
        count => format!(" ({count} had no conversation yet)"),
    };
    (
        BannerSeverity::Success,
        format!("Reloaded {total} {provider} pane(s), each in its own conversation{note}."),
    )
}

async fn handle_reload_orca_panes(
    provider: ProviderKind,
    paths: RuntimePaths,
    config: AppConfig,
    panes: Vec<OrcaPaneCandidate>,
) -> BgEvent {
    let res = spawn_blocking(move || -> Result<_> {
        let handles: Vec<&str> = panes.iter().map(|pane| pane.handle.as_str()).collect();
        let results = reload_orca_panes(
            &CliOrcaClient::default(),
            provider,
            &handles,
            super::commands::relaunch_via_tokshift(provider),
            DEFAULT_ORCA_RELOAD_DELAY,
        )?;
        let message = summarize_orca_reload(provider, &panes, &results);
        let snapshot = load_snapshot(provider, &paths, &config).ok();
        Ok((message, snapshot))
    })
    .await;

    match res {
        Ok(Ok((message, Some((accounts, running_pids))))) => BgEvent::StateReloaded {
            accounts,
            running_pids,
            message: Some(message),
        },
        Ok(Ok(((severity, message), None))) => BgEvent::StatusMessage { severity, message },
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
                extra: serde_json::Map::from_iter([("unified".to_owned(), true.into())]),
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
    fn refresh_all_names_the_account_that_failed_and_why() {
        assert_eq!(failure_notice(3, &[]), None);
        let errors = ["a@example.com: timed out".to_owned(), "b".to_owned()];
        assert_eq!(
            failure_notice(1, &errors).as_deref(),
            Some("Refreshed 1 account(s), 2 failed: a@example.com: timed out (+1 more)")
        );
    }

    #[test]
    fn best_account_counts_a_quota_whose_reset_has_passed_as_full() {
        let now = Utc::now();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let cache = QuotaCache::new(dir.path().join("cache.json"), Duration::from_secs(300));
        let account = |email: &str, left: f64, reset: DateTime<Utc>| {
            let id = AccountId::parse(email).expect("id");
            let bucket =
                QuotaBucket::new("5h", "5h", QuotaWindow::FiveHour, left, Some(reset), None);
            let report = QuotaReport {
                provider: ProviderKind::Codex,
                account_id: id.clone(),
                groups: vec![QuotaGroup {
                    id: "g".to_owned(),
                    name: "g".to_owned(),
                    description: None,
                    buckets: vec![bucket],
                }],
                fetched_at: now - ChronoDuration::hours(6),
            };
            cache
                .insert(report, now - ChronoDuration::hours(6))
                .expect("cache");
            AccountRecord {
                id,
                provider: ProviderKind::Codex,
                display_name: None,
                source: AccountSource::Cli,
                envelope: CredentialEnvelope {
                    access_token: Some(SecretString::from("at".to_owned())),
                    refresh_token: Some(SecretString::from("rt".to_owned())),
                    id_token: None,
                    expiry: Some(now + ChronoDuration::hours(1)),
                    extra: serde_json::Map::new(),
                },
                last_updated: now,
            }
        };
        let records = [
            account("used-up@example.com", 0.0, now - ChronoDuration::hours(1)),
            account("low@example.com", 0.1, now + ChronoDuration::hours(1)),
        ];
        let best = pick_best_account_id(
            ProviderKind::Codex,
            &records,
            &cache,
            &AppConfig::default(),
            now,
        );
        assert_eq!(best.expect("best").as_str(), "used-up@example.com");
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

    #[test]
    fn maybe_reload_on_external_change_skips_when_unchanged_and_reloads_on_update() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = RuntimePaths::resolve_from(
            dir.path(),
            dir.path(),
            dir.path(),
            crate::cli::PathOverrides {
                vault: Some(dir.path().join("vault.enc")),
                config: Some(dir.path().join("config.toml")),
                cache: Some(dir.path().join("cache.json")),
                event: Some(dir.path().join("event.json")),
                update_cache: Some(dir.path().join("update.json")),
            },
        );
        std::fs::write(&paths.vault, b"v1").expect("write vault");
        let mut last = store_fingerprints(&paths);
        let mut calls = 0_usize;

        assert!(
            maybe_reload_on_external_change(&paths, &mut last, || {
                calls += 1;
                Ok((Vec::new(), Vec::new()))
            })
            .is_none()
        );
        assert_eq!(calls, 0);

        std::fs::write(&paths.vault, b"v2-longer").expect("update vault");
        let reloaded = maybe_reload_on_external_change(&paths, &mut last, || {
            calls += 1;
            Ok((Vec::new(), Vec::new()))
        });
        assert!(reloaded.is_some());
        assert_eq!(calls, 1);

        // Immediately checking again with no change must not reload again.
        assert!(
            maybe_reload_on_external_change(&paths, &mut last, || {
                calls += 1;
                Ok((Vec::new(), Vec::new()))
            })
            .is_none()
        );
        assert_eq!(calls, 1);
    }

    #[tokio::test]
    async fn reload_with_banner_emits_state_reloaded_even_on_error_and_falls_back_on_reload_err() {
        let ev = reload_with_banner(
            || Ok((Vec::new(), vec![77])),
            BannerSeverity::Error,
            "boom".to_owned(),
            BgEvent::ActionError {
                account_id: None,
                error: "boom".to_owned(),
            },
        )
        .await;
        match ev {
            BgEvent::StateReloaded {
                running_pids,
                message: Some((BannerSeverity::Error, msg)),
                ..
            } => {
                assert_eq!(running_pids, vec![77]);
                assert_eq!(msg, "boom");
            }
            other => panic!("expected StateReloaded, got {other:?}"),
        }

        let fallback = reload_with_banner(
            || Err(anyhow::anyhow!("reload failed")),
            BannerSeverity::Error,
            "boom".to_owned(),
            BgEvent::ActionError {
                account_id: None,
                error: "boom".to_owned(),
            },
        )
        .await;
        assert!(matches!(fallback, BgEvent::ActionError { .. }));
    }

    #[test]
    fn recover_inspect_swap_on_exit_restores_original_account_for_owned_marker() {
        use std::sync::Mutex;

        use crate::core::ActiveCredential;
        use crate::infra::crypto::{InMemoryKeyProvider, MasterKey};

        struct MemStore(Mutex<Option<(AccountId, CredentialEnvelope)>>);
        impl CredentialStore for MemStore {
            fn read_active(
                &self,
                _provider: ProviderKind,
            ) -> Result<Option<ActiveCredential>, crate::core::AppError> {
                Ok(self
                    .0
                    .lock()
                    .expect("lock")
                    .as_ref()
                    .map(|(id, env)| ActiveCredential {
                        account_id: Some(id.clone()),
                        envelope: env.clone(),
                    }))
            }
            fn write_active(
                &self,
                _provider: ProviderKind,
                account_id: &AccountId,
                envelope: &CredentialEnvelope,
            ) -> Result<(), crate::core::AppError> {
                *self.0.lock().expect("lock") = Some((account_id.clone(), envelope.clone()));
                Ok(())
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let now = Utc::now();
        let orig = make_rec("orig@example.com", now);
        let temp = make_rec("temp@example.com", now);
        let vault = VaultStore::new(
            dir.path().join("vault.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        vault.upsert(orig.clone()).expect("upsert orig");
        vault.upsert(temp.clone()).expect("upsert temp");

        let coord = InspectSwapCoordinator::new(dir.path().join("inspect_swap.json"))
            .with_process_name("nonexistent-tokshift-test-proc");
        let _ = coord
            .try_acquire(&orig.id, &temp.id, AllowSwap::Force, now)
            .expect("acquire");

        let store = MemStore(Mutex::new(Some((temp.id.clone(), temp.envelope.clone()))));
        let restored = recover_inspect_swap_on_exit_with_store(
            ProviderKind::Agy,
            &coord,
            &vault,
            &store,
            &dir.path().join("switch.lock"),
            std::process::id(),
            now,
        )
        .expect("recover");

        assert_eq!(restored, Some(orig.id.clone()));
        assert_eq!(
            store.0.lock().expect("lock").as_ref().map(|(id, _)| id),
            Some(&orig.id)
        );
        assert!(!coord.path().exists());
    }

    #[test]
    fn format_switch_banner_surfaces_warnings_and_reload_status() {
        let id = AccountId::parse("alice@example.com").expect("valid id");

        let (sev, msg) = format_switch_banner(&id, None, &[]);
        assert_eq!(sev, BannerSeverity::Success);
        assert_eq!(msg, "Switched to alice@example.com");

        let (sev, msg) = format_switch_banner(
            &id,
            Some(&ServerReloadOutcome::Reloaded { forced: false }),
            &[],
        );
        assert_eq!(sev, BannerSeverity::Success);
        assert_eq!(
            msg,
            "Switched to alice@example.com (agy server reloaded: wait)"
        );

        let (sev, msg) = format_switch_banner(
            &id,
            Some(&ServerReloadOutcome::Reloaded { forced: true }),
            &[],
        );
        assert_eq!(sev, BannerSeverity::Success);
        assert_eq!(
            msg,
            "Switched to alice@example.com (agy server reloaded: forced)"
        );

        let (sev, msg) = format_switch_banner(
            &id,
            Some(&ServerReloadOutcome::Failed("rpc timeout".to_owned())),
            &[],
        );
        assert_eq!(sev, BannerSeverity::Warning);
        assert!(msg.contains("warning: agy server reload failed: rpc timeout"));

        let legacy_warn = "legacy non-unified agy credential; re-add via 'tokshift add'".to_owned();
        let (sev, msg) = format_switch_banner(&id, None, std::slice::from_ref(&legacy_warn));
        assert_eq!(sev, BannerSeverity::Warning);
        assert!(msg.contains(&legacy_warn));

        let (sev, msg) = format_switch_banner(
            &id,
            Some(&ServerReloadOutcome::Reloaded { forced: false }),
            &legacy_warn
                .lines()
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>(),
        );
        assert_eq!(sev, BannerSeverity::Warning);
        assert!(msg.contains("agy server reloaded: wait"));
        assert!(msg.contains(&legacy_warn));

        let (sev, msg) = format_switch_banner(&id, None, &["   ".to_owned(), String::new()]);
        assert_eq!(sev, BannerSeverity::Success);
        assert_eq!(msg, "Switched to alice@example.com");
    }

    fn added_account(warnings: &[&str]) -> AddedAgyAccount {
        AddedAgyAccount {
            id: AccountId::parse("alice@example.com").expect("valid id"),
            warnings: warnings.iter().map(|&w| w.to_owned()).collect(),
        }
    }

    #[tokio::test]
    async fn run_add_agy_with_shutdown_shows_follow_up_warnings() {
        let (_tx, rx) = watch::channel(false);
        let event = run_add_agy_with_shutdown(
            rx,
            std::future::ready(Ok(added_account(&["server reload failed"]))),
            "agy login",
            || Ok((Vec::new(), Vec::new())),
        )
        .await;
        match event {
            BgEvent::StateReloaded {
                message: Some((severity, message)),
                ..
            } => {
                assert_eq!(severity, BannerSeverity::Warning);
                assert!(message.contains("Added account alice@example.com"));
                assert!(message.contains("server reload failed"));
            }
            other => panic!("expected StateReloaded, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn run_add_agy_with_shutdown_reloads_on_success_cancels_on_shutdown_and_surfaces_error() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        // 1. Success reloads snapshot and emits BannerSeverity::Success.
        let (_tx, rx) = watch::channel(false);
        let ok_event = run_add_agy_with_shutdown(
            rx,
            std::future::ready(Ok(added_account(&[]))),
            "agy login",
            || Ok((Vec::new(), vec![101])),
        )
        .await;
        match ok_event {
            BgEvent::StateReloaded {
                running_pids,
                message: Some((BannerSeverity::Success, msg)),
                ..
            } => {
                assert_eq!(running_pids, vec![101]);
                assert_eq!(msg, "Added account alice@example.com (agy login).");
            }
            other => panic!("expected StateReloaded(Success), got {other:?}"),
        }

        // 2. Sending shutdown=true while login is pending drops future and skips reload.
        let dropped = Arc::new(AtomicBool::new(false));
        let drop_guard = DropFlag(Arc::clone(&dropped));
        let reload_hits = Arc::new(AtomicUsize::new(0));
        let reload_hits_cb = Arc::clone(&reload_hits);
        let (tx, rx) = watch::channel(false);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();

        let task = tokio::spawn(run_add_agy_with_shutdown(
            rx,
            async move {
                let _guard = drop_guard;
                let _ = started_tx.send(());
                std::future::pending::<Result<AddedAgyAccount>>().await
            },
            "agy login",
            move || {
                reload_hits_cb.fetch_add(1, Ordering::SeqCst);
                Ok((Vec::new(), Vec::new()))
            },
        ));
        started_rx.await.expect("login started");
        tx.send(true).expect("send shutdown");
        let cancelled_event = task.await.expect("task joined");
        assert!(
            dropped.load(Ordering::SeqCst),
            "login future must be dropped on shutdown"
        );
        assert_eq!(reload_hits.load(Ordering::SeqCst), 0);
        match cancelled_event {
            BgEvent::StatusMessage {
                severity: BannerSeverity::Info,
                message,
            } => assert_eq!(message, "Add account cancelled."),
            other => panic!("expected StatusMessage(Info, cancelled), got {other:?}"),
        }

        // 3. Pre-signaled shutdown=true cancels immediately without running login.
        let (tx, rx) = watch::channel(true);
        drop(tx);
        let polled = Arc::new(AtomicBool::new(false));
        let polled_cb = Arc::clone(&polled);
        let pre_cancelled = run_add_agy_with_shutdown(
            rx,
            async move {
                polled_cb.store(true, Ordering::SeqCst);
                Err(anyhow::anyhow!("should not run"))
            },
            "agy login",
            || Ok((Vec::new(), Vec::new())),
        )
        .await;
        assert!(!polled.load(Ordering::SeqCst));
        assert!(matches!(
            pre_cancelled,
            BgEvent::StatusMessage {
                severity: BannerSeverity::Info,
                ..
            }
        ));

        // 4. Error emits StateReloaded with BannerSeverity::Error.
        let (_tx, rx) = watch::channel(false);
        let err_event = run_add_agy_with_shutdown(
            rx,
            async { Err(anyhow::anyhow!("login exited with 1")) },
            "agy login",
            || Ok((Vec::new(), Vec::new())),
        )
        .await;
        match err_event {
            BgEvent::StateReloaded {
                message: Some((BannerSeverity::Error, msg)),
                ..
            } => {
                assert!(msg.contains("Add account failed: login exited with 1"));
            }
            other => panic!("expected StateReloaded(Error), got {other:?}"),
        }
    }

    #[test]
    fn probe_offers_every_matching_pane_and_the_summary_names_failures() {
        use crate::infra::orca::OrcaTerminal;

        struct StubOrca(Vec<OrcaTerminal>);
        impl OrcaClient for StubOrca {
            fn list_terminals(&self) -> std::result::Result<Vec<OrcaTerminal>, AppError> {
                Ok(self.0.clone())
            }
            fn send_command(
                &self,
                _handle: &str,
                _text: &str,
            ) -> std::result::Result<(), AppError> {
                Ok(())
            }
        }

        let make_term =
            |handle: &str, title: &str, ws: &str, identity: Option<&str>| OrcaTerminal {
                handle: handle.to_owned(),
                title: title.to_owned(),
                role: None,
                workspace_path: Some(ws.to_owned()),
                branch: Some("refs/heads/main".to_owned()),
                agent_identity: identity.map(str::to_owned),
                verdict: Some("live".to_owned()),
                connected: Some(true),
                writable: Some(true),
                orphaned: false,
                preview: None,
                metadata: None,
            };

        // 0 eligible panes: the TUI shows its own warning.
        let plain = make_term("term_plain", "pwsh.exe", "C:/work/Script", None);
        let ev_zero = probe_orca_reload_with_client(
            &StubOrca(vec![plain.clone()]),
            ProviderKind::Agy,
            None,
            Some(Path::new("C:/work/Script")),
        );
        assert!(
            matches!(&ev_zero, BgEvent::OrcaReloadCandidates(none) if none.is_empty()),
            "{ev_zero:?}"
        );

        // Every eligible pane is offered, current workspace first.
        let script = make_term(
            "term_script",
            r"C:\Program Files\WindowsApps\pwsh.exe",
            "C:/work/Script",
            Some("antigravity"),
        );
        let webshop = make_term(
            "term_webshop",
            "Webshop Project Context Introduction",
            "C:/work/Webshop-Brain",
            Some("antigravity"),
        );
        let event = probe_orca_reload_with_client(
            &StubOrca(vec![plain, webshop, script]),
            ProviderKind::Agy,
            None,
            Some(Path::new("C:/work/Script")),
        );
        let BgEvent::OrcaReloadCandidates(candidates) = event else {
            panic!("expected OrcaReloadCandidates, got {event:?}");
        };
        let handles: Vec<&str> = candidates.iter().map(|c| c.handle.as_str()).collect();
        assert_eq!(handles, vec!["term_script", "term_webshop"]);
        assert_eq!(candidates[0].branch.as_deref(), Some("refs/heads/main"));

        let done = |continued| {
            Ok(OrcaReloadOutcome::Reloaded {
                handle: "term".to_owned(),
                resume_command: "agy".to_owned(),
                continued,
            })
        };
        assert_eq!(
            summarize_orca_reload(ProviderKind::Agy, &candidates, &[done(true), done(false)]),
            (
                BannerSeverity::Success,
                "Reloaded 2 agy pane(s), each in its own conversation (1 had no conversation yet)."
                    .to_owned()
            )
        );
        let failed = Err(AppError::Transient(
            "agy is no longer running there".to_owned(),
        ));
        let (severity, message) =
            summarize_orca_reload(ProviderKind::Agy, &candidates, &[done(true), failed]);
        assert_eq!(severity, BannerSeverity::Warning);
        assert!(
            message.contains("1 of 2 agy panes. Webshop-Brain:"),
            "{message}"
        );
    }
}
