//! Command execution handlers bridging [`crate::cli::Cli`] to core domain APIs.

use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Utc;
use secrecy::{ExposeSecret, SecretString};
use tokio::task::spawn_blocking;
use zeroize::Zeroizing;

use super::output::{
    self, AccountStatusView, QuotaJson, StatusPayload, UsageAccountEntry, UsagePayload,
};
use super::{
    BrowserChoice, Cli, Command, ConfigCommand, ENV_KEY_HEX, ENV_NO_UPDATE_CHECK, LiveSwitchArgs,
    OutputFormat, RuntimeKeyProvider, RuntimePaths, VaultCommand, load_config_or_default,
    parse_duration_str,
};
use crate::core::cache::QuotaCache;
use crate::core::guard::{
    AllowSwap, GuardContext, GuardMode, InspectSwapCoordinator, InspectSwapDeps, WatchConfig,
    evaluate_guard, inspect_inactive_accounts, run_watch_loop,
};
use crate::core::live_switch::{
    AgyServerReloader, DEFAULT_ORCA_RELOAD_DELAY, LiveSwitchOptions, ServerReloadOutcome,
    ServerReloader, coordinate_live_switch, launch_provider_command, resolve_provider_binary,
    run_server_reload,
};
use crate::core::quota::{AgyCliQuotaFetcher, QuotaFetcher};
use crate::core::scoring::{AccountCandidate, find_best_account, score_report};
use crate::core::session::{
    CredentialStore, RefreshError, SessionManager, SwitchOptions, SwitchOutcome, SwitchSource,
    TokenRefresher, UNSAVED_REFRESH_KEY, capture_active_if_fresher, classify_account_health,
    classify_token_health, has_non_empty_refresh_token,
};
use crate::core::update::{
    UpdateCache, UpdateCheckResult, UpdateEndpoints, check_for_update,
    detect_current_install_method, is_update_check_disabled,
};
use crate::core::vault::{AccountRecord, AccountSource, VaultIntegrity, VaultStore};
use crate::core::{
    AccountId, AppConfig, AppError, CredentialEnvelope, GuardConfig, ProviderKind, QuotaReport,
    TokenHealth,
};
use crate::infra::crypto::{self, KeyProvider, KeyringKeyProvider};
use crate::infra::fs as infra_fs;
use crate::infra::http::HttpClient;
use crate::infra::ide_sqlite;
use crate::infra::notify::{DesktopNotifier, NoopNotifier};
use crate::infra::orca::{CliOrcaClient, OrcaAccountSelector};
use crate::providers::agy::{
    AgyKeyringStore, AgyNativeLoginMode, AgyOAuthClient, BrowserOpenMode, OAuthCredentials,
    OAuthEndpoints, ensure_default_auth_method, has_custom_oauth_client_override,
    is_unified_envelope, run_native_agy_login,
};
use crate::providers::claude::{
    CLAUDE_API_BASE_URL, ClaudeCredentialStore, ClaudeOAuthQuotaFetcher, NoopClaudeRefresher,
    claude_placeholder_account_id,
};
use crate::providers::codex::{
    CODEX_API_BASE_URL, CodexAuthMode, CodexCredentialStore, CodexOAuthQuotaFetcher,
    api_key_account_id, auth_mode_of as codex_auth_mode_of, envelope_from_api_key,
};
use crate::providers::oauth_refresh::OAuthTokenRefresher;
use crate::providers::orca_claude::{
    ORCA_CLAUDE_SIGN_IN_HINT, OrcaClaudeAccounts, OrcaClaudeStore,
};

const MAX_STDIN_TOKEN_BYTES: u64 = 64 * 1024;

/// No-op token refresher for Codex so `SessionManager` still performs
/// Capture-Before-Switch without inventing an unconfigured OAuth endpoint.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct NoopCodexRefresher;

impl TokenRefresher for NoopCodexRefresher {
    fn refresh(
        &self,
        _provider: ProviderKind,
        _account_id: &AccountId,
        _envelope: &CredentialEnvelope,
    ) -> Result<CredentialEnvelope, RefreshError> {
        Err(RefreshError::Unsupported(
            "no external Codex token refresh endpoint configured".to_owned(),
        ))
    }
}

/// Runs a non-interactive command, undoing half-done account changes on Ctrl+C.
///
/// Without this Windows ends the process at once, which can leave another account signed in.
pub async fn execute_interruptible(cli: &Cli) -> Result<ExitCode> {
    let interrupt = async {
        let ctrl_c = async {
            if let Err(err) = tokio::signal::ctrl_c().await {
                tracing::debug!(error = %err, "Ctrl+C handling unavailable");
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            () = ctrl_c => {}
            () = terminal_closed() => {}
        }
    };
    let cleanup = || async {
        finish_token_refreshes().await;
        let paths = RuntimePaths::resolve();
        super::tui_bridge::recover_inspect_swap_on_exit(&paths);
    };
    run_until_interrupted(Box::pin(execute(cli)), interrupt, cleanup).await
}

/// Resolves when the terminal window is closed, the user logs off, or the process is told to end.
///
/// Windows ends the process about five seconds later, so only quick cleanup fits.
pub(super) async fn terminal_closed() {
    #[cfg(windows)]
    let signals = {
        use tokio::signal::windows::{ctrl_close, ctrl_logoff, ctrl_shutdown};
        ctrl_close().and_then(|close| Ok((close, ctrl_logoff()?, ctrl_shutdown()?)))
    };
    #[cfg(unix)]
    let signals = {
        use tokio::signal::unix::{SignalKind, signal};
        signal(SignalKind::hangup()).and_then(|hangup| {
            Ok((
                hangup,
                signal(SignalKind::terminate())?,
                signal(SignalKind::quit())?,
            ))
        })
    };
    match signals {
        Ok((mut first, mut second, mut third)) => {
            tokio::select! {
                _ = first.recv() => {}
                _ = second.recv() => {}
                _ = third.recv() => {}
            }
        }
        Err(err) => {
            tracing::debug!(error = %err, "cannot watch for the terminal closing");
            std::future::pending::<()>().await;
        }
    }
}

/// Drops `work` on `interrupt`, which rolls back what it had open, and then runs `cleanup`.
async fn run_until_interrupted<C: Future<Output = ()>>(
    work: impl Future<Output = Result<ExitCode>>,
    interrupt: impl Future<Output = ()>,
    cleanup: impl FnOnce() -> C,
) -> Result<ExitCode> {
    // Work comes first, so commands that never wait keep the normal Ctrl+C behaviour.
    tokio::select! {
        biased;
        res = work => return res,
        () = interrupt => {}
    }
    cleanup().await;
    Ok(ExitCode::from(EXIT_CODE_INTERRUPTED))
}

/// Dispatches a parsed [`Cli`] invocation to its command handler.
pub async fn execute(cli: &Cli) -> Result<ExitCode> {
    let provider = cli.provider.to_kind();
    let paths = RuntimePaths::resolve();

    let Some(command) = &cli.command else {
        let res = if cli.effective_format() == OutputFormat::Json
            || !std::io::stdin().is_terminal()
            || !std::io::stdout().is_terminal()
        {
            cmd_status(cli, provider, &paths)
        } else {
            super::tui_bridge::launch(cli, provider, &paths).await
        };
        return res.map(|()| ExitCode::SUCCESS);
    };

    let is_update_cmd = matches!(command, Command::Update { .. });
    let outcome: Result<ExitCode> = match command {
        Command::Status => cmd_status(cli, provider, &paths).map(|()| ExitCode::SUCCESS),
        Command::Switch {
            target,
            source,
            live,
        } => cmd_switch(cli, provider, &paths, target, source.to_core(), live),
        Command::Best { live } => cmd_best(cli, provider, &paths, live),
        Command::Next { live } => cmd_next(cli, provider, &paths, live),
        Command::Run { args } => cmd_run(provider, &paths, args),
        Command::Usage { target, all } => cmd_usage(cli, provider, &paths, target.as_deref(), *all)
            .await
            .map(|()| ExitCode::SUCCESS),
        Command::Add {
            token,
            token_stdin,
            browser,
        } => cmd_add(
            cli,
            provider,
            &paths,
            token.as_deref(),
            *token_stdin,
            *browser,
        )
        .await
        .map(|()| ExitCode::SUCCESS),
        Command::Sync => cmd_sync(cli, provider, &paths)
            .await
            .map(|()| ExitCode::SUCCESS),
        Command::Remove { target } => {
            cmd_remove(cli, provider, &paths, target).map(|()| ExitCode::SUCCESS)
        }
        Command::Guard { threshold, dry_run } => {
            cmd_guard(cli, provider, &paths, *threshold, *dry_run)
                .await
                .map(|()| ExitCode::SUCCESS)
        }
        Command::Watch {
            interval,
            threshold,
            dry_run,
            once,
        } => cmd_watch(cli, provider, &paths, interval, *threshold, *dry_run, *once)
            .await
            .map(|()| ExitCode::SUCCESS),
        Command::Vault {
            command: VaultCommand::Check,
        } => cmd_vault_check(cli, &paths).map(|()| ExitCode::SUCCESS),
        Command::Config {
            command: ConfigCommand::Show,
        } => {
            let config = load_config_or_default(&paths)?;
            output::render_config_show(cli, &config).map(|()| ExitCode::SUCCESS)
        }
        Command::Config {
            command: ConfigCommand::Path,
        } => output::render_config_path(cli, &paths).map(|()| ExitCode::SUCCESS),
        Command::Update { check: _ } => cmd_update(cli, &paths).await.map(|()| ExitCode::SUCCESS),
    };

    if outcome.is_ok() && !is_update_cmd && !matches!(command, Command::Run { .. }) {
        maybe_print_update_hint(cli, &paths);
    }

    outcome
}

pub(super) fn open_vault(paths: &RuntimePaths) -> Result<VaultStore<RuntimeKeyProvider>> {
    let key_provider = RuntimeKeyProvider::from_env()?;
    paths.migrate_legacy_vault_if_needed(&key_provider)?;
    Ok(VaultStore::new(paths.vault.clone(), key_provider))
}

fn open_cache(paths: &RuntimePaths, config: &AppConfig) -> QuotaCache {
    QuotaCache::new(
        paths.cache.clone(),
        Duration::from_secs(config.quota.cache_ttl_secs),
    )
    .with_legacy_fallbacks(paths.legacy_caches.clone())
}

pub(super) fn is_isolated_mode() -> bool {
    std::env::var_os(ENV_KEY_HEX).is_some_and(|v| !v.is_empty())
}

/// Env override for the Claude OAuth usage base URL (tests / proxies).
pub const ENV_CLAUDE_API_BASE_URL: &str = "TOKSHIFT_CLAUDE_API_BASE_URL";
/// Env override for the `ChatGPT` backend base URL used for Codex quota (tests / proxies).
pub const ENV_CODEX_API_BASE_URL: &str = "TOKSHIFT_CODEX_API_BASE_URL";

/// Resolves an OAuth usage base URL: explicit env override wins; isolated mode
/// without an override disables live network quota fetches entirely.
fn oauth_usage_base_url(env_key: &str, default: &str) -> Option<String> {
    if let Some(url) = std::env::var(env_key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
    {
        return Some(url);
    }
    if is_isolated_mode() {
        None
    } else {
        Some(default.to_owned())
    }
}

enum OAuthQuotaFetcher {
    Claude(ClaudeOAuthQuotaFetcher),
    Codex(CodexOAuthQuotaFetcher),
}

impl OAuthQuotaFetcher {
    async fn fetch_report(
        &self,
        account_id: &AccountId,
        envelope: &CredentialEnvelope,
        now: chrono::DateTime<Utc>,
    ) -> Result<QuotaReport, AppError> {
        match self {
            Self::Claude(fetcher) => fetcher.fetch_report(account_id, envelope, now).await,
            Self::Codex(fetcher) => fetcher.fetch_report(account_id, envelope, now).await,
        }
    }
}

enum ProviderCredentialStore {
    Claude(ClaudeCredentialStore),
    Codex(CodexCredentialStore),
}

impl CredentialStore for ProviderCredentialStore {
    fn read_active(
        &self,
        provider: ProviderKind,
    ) -> Result<Option<crate::core::ActiveCredential>, AppError> {
        match self {
            Self::Claude(store) => store.read_active(provider),
            Self::Codex(store) => store.read_active(provider),
        }
    }

    fn write_active(
        &self,
        provider: ProviderKind,
        account_id: &AccountId,
        envelope: &CredentialEnvelope,
    ) -> Result<(), AppError> {
        match self {
            Self::Claude(store) => store.write_active(provider, account_id, envelope),
            Self::Codex(store) => store.write_active(provider, account_id, envelope),
        }
    }

    fn owns_tokens(&self) -> bool {
        match self {
            Self::Claude(store) => store.owns_tokens(),
            Self::Codex(store) => store.owns_tokens(),
        }
    }

    fn lock_for_refresh(&self) -> Result<Option<infra_fs::DirLock>, AppError> {
        match self {
            Self::Claude(store) => store.lock_for_refresh(),
            Self::Codex(store) => store.lock_for_refresh(),
        }
    }
}

#[cfg(test)]
struct DynCredentialStoreRef<'a>(&'a dyn CredentialStore);

#[cfg(test)]
impl CredentialStore for DynCredentialStoreRef<'_> {
    fn read_active(
        &self,
        provider: ProviderKind,
    ) -> Result<Option<crate::core::ActiveCredential>, AppError> {
        self.0.read_active(provider)
    }

    fn write_active(
        &self,
        provider: ProviderKind,
        account_id: &AccountId,
        envelope: &CredentialEnvelope,
    ) -> Result<(), AppError> {
        self.0.write_active(provider, account_id, envelope)
    }

    fn owns_tokens(&self) -> bool {
        self.0.owns_tokens()
    }

    fn lock_for_refresh(&self) -> Result<Option<infra_fs::DirLock>, AppError> {
        self.0.lock_for_refresh()
    }
}

#[derive(Clone)]
enum OAuthRefreshStorage {
    Runtime {
        paths: Arc<RuntimePaths>,
        isolated: bool,
    },
    #[cfg(test)]
    Custom {
        vault: Arc<VaultStore<crate::infra::crypto::InMemoryKeyProvider>>,
        store: Option<Arc<dyn CredentialStore>>,
        switch_lock_path: PathBuf,
    },
}

#[derive(Clone)]
struct OAuthRefreshContext {
    refresher: OAuthTokenRefresher,
    storage: OAuthRefreshStorage,
}

/// Read-locked by every token refresh from sending the old token until the new one is saved.
static REFRESH_IN_FLIGHT: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

/// Longer than the HTTP timeout plus saving.
const REFRESH_FINISH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How often the lock shared with Claude Code is renewed during a refresh.
const LOCK_RENEW_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

/// Conventional exit code after Ctrl+C.
const EXIT_CODE_INTERRUPTED: u8 = 130;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OAuthRefreshTrigger {
    Expired,
    Unauthorized,
}

enum RefreshPrep {
    AlreadyFresh(CredentialEnvelope),
    NeedsNetwork {
        lock: infra_fs::FileLock,
        native_lock: Option<infra_fs::DirLock>,
        base_envelope: CredentialEnvelope,
    },
}

fn open_vault_app_err(paths: &RuntimePaths) -> Result<VaultStore<RuntimeKeyProvider>, AppError> {
    open_vault(paths).map_err(|err| match err.downcast::<AppError>() {
        Ok(app_err) => app_err,
        Err(other) => AppError::Transient(format!("failed to open vault: {other}")),
    })
}

/// Orca's Claude accounts when Orca manages Claude sign-ins on this machine.
pub(super) fn orca_claude_accounts(provider: ProviderKind) -> Option<OrcaClaudeAccounts> {
    if provider != ProviderKind::Claude || is_isolated_mode() {
        return None;
    }
    OrcaClaudeAccounts::detect()
}

/// Whether an agent reopened in an existing terminal must be started by tokshift.
///
/// Orca terminals keep the Claude account they were opened with.
pub(super) fn relaunch_via_tokshift(provider: ProviderKind) -> bool {
    orca_claude_accounts(provider).is_some() && infra_fs::resolve_binary_in_path("tokshift").is_ok()
}

/// Copies every Orca Claude sign-in into `vault`, returning the accounts found.
pub(super) fn capture_orca_claude_accounts<K: KeyProvider>(
    vault: &VaultStore<K>,
    accounts: &OrcaClaudeAccounts,
    now: chrono::DateTime<Utc>,
) -> Result<Vec<AccountId>, AppError> {
    accounts
        .signed_in()
        .into_iter()
        .map(|(id, account)| {
            capture_active_if_fresher(vault, &account.store, ProviderKind::Claude, now)?;
            Ok(id)
        })
        .collect()
}

/// Opens the store holding `account_id`'s live tokens.
fn open_provider_credential_store(
    provider: ProviderKind,
    account_id: &AccountId,
) -> Option<ProviderCredentialStore> {
    if let Some(orca) = orca_claude_accounts(provider) {
        return orca
            .find(account_id)
            .map(|account| ProviderCredentialStore::Claude(account.store.clone()));
    }
    match provider {
        ProviderKind::Claude => match ClaudeCredentialStore::default_paths() {
            Ok(store) => Some(ProviderCredentialStore::Claude(store)),
            Err(err) => {
                tracing::debug!(
                    provider = %provider,
                    error = %err,
                    "claude active store unavailable during OAuth refresh"
                );
                None
            }
        },
        ProviderKind::Codex => match CodexCredentialStore::default_paths() {
            Ok(store) => Some(ProviderCredentialStore::Codex(store)),
            Err(err) => {
                tracing::debug!(
                    provider = %provider,
                    error = %err,
                    "codex active store unavailable during OAuth refresh"
                );
                None
            }
        },
        ProviderKind::Agy => None,
    }
}

fn access_token_changed(stale: &CredentialEnvelope, current: &CredentialEnvelope) -> bool {
    let Some(new_tok) = current
        .access_token
        .as_ref()
        .map(ExposeSecret::expose_secret)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let old_tok = stale
        .access_token
        .as_ref()
        .map(ExposeSecret::expose_secret)
        .map(str::trim);
    old_tok != Some(new_tok)
}

fn is_already_fresher_after_lock(
    stale: &CredentialEnvelope,
    current: &CredentialEnvelope,
    now: chrono::DateTime<Utc>,
    trigger: OAuthRefreshTrigger,
) -> bool {
    let health = classify_token_health(current, now, 0);
    if matches!(
        health,
        TokenHealth::ExpiredRefreshable | TokenHealth::NeedsReauth { .. }
    ) {
        return false;
    }
    match trigger {
        OAuthRefreshTrigger::Expired => {
            matches!(
                health,
                TokenHealth::Healthy { .. } | TokenHealth::ExpiringSoon { .. }
            ) || access_token_changed(stale, current)
        }
        OAuthRefreshTrigger::Unauthorized => access_token_changed(stale, current),
    }
}

fn merge_refreshed_oauth_envelope(target: &mut CredentialEnvelope, refreshed: &CredentialEnvelope) {
    if let Some(tok) = refreshed
        .access_token
        .as_ref()
        .filter(|s| !s.expose_secret().trim().is_empty())
    {
        target.access_token = Some(tok.clone());
    }
    if let Some(tok) = refreshed
        .refresh_token
        .as_ref()
        .filter(|s| !s.expose_secret().trim().is_empty())
    {
        target.refresh_token = Some(tok.clone());
    }
    if let Some(tok) = refreshed
        .id_token
        .as_ref()
        .filter(|s| !s.expose_secret().trim().is_empty())
    {
        target.id_token = Some(tok.clone());
    }
    if refreshed.expiry.is_some() {
        target.expiry = refreshed.expiry;
    }
    for (k, v) in &refreshed.extra {
        target.extra.insert(k.clone(), v.clone());
    }
}

fn is_matching_active_account(
    provider: ProviderKind,
    active_id: Option<&AccountId>,
    target_id: &AccountId,
    envelope: &CredentialEnvelope,
) -> bool {
    let Some(active_id) = active_id else {
        return false;
    };
    if active_id == target_id {
        return true;
    }
    if provider == ProviderKind::Claude
        && let Some(placeholder) = claude_placeholder_account_id(envelope)
    {
        return *active_id == placeholder;
    }
    false
}

fn map_oauth_refresh_error(
    provider: ProviderKind,
    account_id: &AccountId,
    err: RefreshError,
) -> AppError {
    match err {
        RefreshError::NeedsReauth { reason } => AppError::AuthRequired(format!(
            "{provider} OAuth token refresh failed for {account_id} ({reason}); sign in again via the native '{provider}' CLI or run `tokshift --provider {provider} add`"
        )),
        RefreshError::Transient { reason } => AppError::Transient(format!(
            "{provider} OAuth token refresh failed transiently for {account_id}: {reason}"
        )),
        RefreshError::Unsupported(reason) => AppError::Unsupported(reason),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal helper bundling lock, vault, store, and refresh trigger"
)]
fn prepare_oauth_refresh_with_store<K: KeyProvider, C: CredentialStore>(
    provider: ProviderKind,
    vault: &VaultStore<K>,
    store: Option<&C>,
    switch_lock_path: &Path,
    account_id: &AccountId,
    stale_envelope: &CredentialEnvelope,
    now: chrono::DateTime<Utc>,
    trigger: OAuthRefreshTrigger,
) -> Result<RefreshPrep, AppError> {
    let switch_lock = infra_fs::FileLock::acquire(switch_lock_path)?;
    // Taken before re-reading the tokens, so a refresh the native CLI just finished is seen.
    let native_lock = store
        .map(CredentialStore::lock_for_refresh)
        .transpose()?
        .flatten();

    if let Some(active_store) = store
        && let Err(err) = capture_active_if_fresher(vault, active_store, provider, now)
    {
        tracing::warn!(
            provider = %provider,
            account = %account_id,
            error = %err,
            "failed to re-capture active credential before OAuth refresh"
        );
    }

    let current_env = vault
        .find(provider, account_id)?
        .map_or_else(|| stale_envelope.clone(), |record| record.envelope);

    if is_already_fresher_after_lock(stale_envelope, &current_env, now, trigger) {
        return Ok(RefreshPrep::AlreadyFresh(current_env));
    }

    if !has_non_empty_refresh_token(&current_env) {
        return Err(map_oauth_refresh_error(
            provider,
            account_id,
            RefreshError::NeedsReauth {
                reason: "missing refresh token".to_owned(),
            },
        ));
    }

    Ok(RefreshPrep::NeedsNetwork {
        lock: switch_lock,
        native_lock,
        base_envelope: current_env,
    })
}

fn prepare_oauth_refresh_blocking(
    provider: ProviderKind,
    storage: &OAuthRefreshStorage,
    account_id: &AccountId,
    stale_envelope: &CredentialEnvelope,
    now: chrono::DateTime<Utc>,
    trigger: OAuthRefreshTrigger,
) -> Result<RefreshPrep, AppError> {
    match storage {
        OAuthRefreshStorage::Runtime { paths, isolated } => {
            let lock_path = paths.provider_switch_lock_path(provider);
            let vault = open_vault_app_err(paths)?;
            let store = (!isolated)
                .then(|| open_provider_credential_store(provider, account_id))
                .flatten();
            prepare_oauth_refresh_with_store(
                provider,
                &vault,
                store.as_ref(),
                &lock_path,
                account_id,
                stale_envelope,
                now,
                trigger,
            )
        }
        #[cfg(test)]
        OAuthRefreshStorage::Custom {
            vault,
            store,
            switch_lock_path,
        } => {
            let store_ref = store.as_deref().map(DynCredentialStoreRef);
            prepare_oauth_refresh_with_store(
                provider,
                vault,
                store_ref.as_ref(),
                switch_lock_path,
                account_id,
                stale_envelope,
                now,
                trigger,
            )
        }
    }
}

fn persist_refreshed_oauth_with_store<K: KeyProvider, C: CredentialStore>(
    provider: ProviderKind,
    vault: &VaultStore<K>,
    store: Option<&C>,
    account_id: &AccountId,
    refreshed: &CredentialEnvelope,
    now: chrono::DateTime<Utc>,
) -> Result<CredentialEnvelope, AppError> {
    let merged = vault.mutate_if(|data| {
        if let Some(existing) = data.find_mut(provider, account_id) {
            merge_refreshed_oauth_envelope(&mut existing.envelope, refreshed);
            if store.is_some_and(CredentialStore::owns_tokens) {
                existing
                    .envelope
                    .extra
                    .insert(UNSAVED_REFRESH_KEY.to_owned(), true.into());
            }
            existing.last_updated = now;
            Ok((true, existing.envelope.clone()))
        } else {
            tracing::warn!(
                provider = %provider,
                account = %account_id,
                "account missing from vault during OAuth refresh persist; skipping vault write"
            );
            Ok((false, refreshed.clone()))
        }
    })?;

    if let Some(active_store) = store {
        match active_store.read_active(provider) {
            Ok(Some(active))
                if is_matching_active_account(
                    provider,
                    active.account_id.as_ref(),
                    account_id,
                    &merged,
                ) =>
            {
                if let Err(err) = active_store.write_active(provider, account_id, &merged) {
                    tracing::warn!(
                        provider = %provider,
                        account = %account_id,
                        error = %err,
                        "failed to write rotated OAuth credential back to active OS store; vault holds the rotated token"
                    );
                } else if active_store.owns_tokens() {
                    vault.mutate_if_changed(|data| {
                        Ok(data.find_mut(provider, account_id).is_some_and(|rec| {
                            rec.envelope.extra.remove(UNSAVED_REFRESH_KEY).is_some()
                        }))
                    })?;
                }
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(
                    provider = %provider,
                    account = %account_id,
                    error = %err,
                    "failed to read active OS store after OAuth refresh; vault holds the rotated token"
                );
            }
        }
    }

    Ok(merged)
}

fn persist_refreshed_oauth_blocking(
    provider: ProviderKind,
    storage: &OAuthRefreshStorage,
    account_id: &AccountId,
    refreshed: &CredentialEnvelope,
    now: chrono::DateTime<Utc>,
) -> Result<CredentialEnvelope, AppError> {
    match storage {
        OAuthRefreshStorage::Runtime { paths, isolated } => {
            let vault = open_vault_app_err(paths)?;
            let store = (!isolated)
                .then(|| open_provider_credential_store(provider, account_id))
                .flatten();
            persist_refreshed_oauth_with_store(
                provider,
                &vault,
                store.as_ref(),
                account_id,
                refreshed,
                now,
            )
        }
        #[cfg(test)]
        OAuthRefreshStorage::Custom { vault, store, .. } => {
            let store_ref = store.as_deref().map(DynCredentialStoreRef);
            persist_refreshed_oauth_with_store(
                provider,
                vault,
                store_ref.as_ref(),
                account_id,
                refreshed,
                now,
            )
        }
    }
}

async fn try_refresh_oauth_account(
    provider: ProviderKind,
    ctx: &OAuthRefreshContext,
    rec: &AccountRecord,
    now: chrono::DateTime<Utc>,
    trigger: OAuthRefreshTrigger,
) -> Result<CredentialEnvelope, AppError> {
    let prep_storage = ctx.storage.clone();
    let prep_account_id = rec.id.clone();
    let prep_envelope = rec.envelope.clone();
    let prep = spawn_blocking(move || {
        prepare_oauth_refresh_blocking(
            provider,
            &prep_storage,
            &prep_account_id,
            &prep_envelope,
            now,
            trigger,
        )
    })
    .await
    .map_err(|err| AppError::Transient(format!("OAuth refresh prep task failed: {err}")))??;

    let (locks, base_envelope) = match prep {
        RefreshPrep::AlreadyFresh(fresh_env) => return Ok(fresh_env),
        RefreshPrep::NeedsNetwork {
            lock,
            native_lock,
            base_envelope,
        } => ((native_lock, lock), base_envelope),
    };

    // The refresh token is single-use: once sent, the replacement must be saved even when
    // the caller is cancelled. A separate task finishes that, and exiting waits for it.
    let refresher = ctx.refresher.clone();
    let persist_storage = ctx.storage.clone();
    let account_id = rec.id.clone();
    let refresh = tokio::spawn(async move {
        let _in_flight = REFRESH_IN_FLIGHT.read().await;
        let (native_lock, _) = &locks;
        let new_envelope = keep_lock_alive(
            native_lock.as_ref(),
            refresher.refresh_async(&base_envelope, now),
        )
        .await
        .map_err(|err| map_oauth_refresh_error(provider, &account_id, err))?;

        spawn_blocking(move || {
            let _locks = locks;
            persist_refreshed_oauth_blocking(
                provider,
                &persist_storage,
                &account_id,
                &new_envelope,
                now,
            )
        })
        .await
        .map_err(|err| AppError::Transient(format!("OAuth refresh persist task failed: {err}")))?
    });
    refresh
        .await
        .map_err(|err| AppError::Transient(format!("OAuth refresh task failed: {err}")))?
}

/// Renews `lock` while `work` runs.
async fn keep_lock_alive<T>(lock: Option<&infra_fs::DirLock>, work: impl Future<Output = T>) -> T {
    let mut renew = tokio::time::interval(LOCK_RENEW_INTERVAL);
    tokio::pin!(work);
    loop {
        tokio::select! {
            done = &mut work => return done,
            _ = renew.tick() => {
                if let Some(lock) = lock {
                    lock.keep_alive();
                }
            }
        }
    }
}

/// Waits until refreshed tokens are saved. Call before the process exits.
pub(super) async fn finish_token_refreshes() {
    if REFRESH_IN_FLIGHT.try_write().is_ok() {
        return;
    }
    let _ = output::write_stderr_line("Saving a refreshed sign-in before closing...");
    if tokio::time::timeout(REFRESH_FINISH_TIMEOUT, REFRESH_IN_FLIGHT.write())
        .await
        .is_err()
    {
        tracing::warn!("a token refresh did not finish before exit");
    }
}

/// Reusable OAuth quota client pooling the underlying `reqwest::Client` across accounts.
pub(super) struct OAuthQuotaClient {
    provider: ProviderKind,
    fetcher: OAuthQuotaFetcher,
    refresh: Option<OAuthRefreshContext>,
}

impl OAuthQuotaClient {
    /// Builds a client from env overrides, returning `Ok(None)` when disabled in isolated mode.
    pub(super) fn from_env(provider: ProviderKind) -> Result<Option<Self>, AppError> {
        let isolated = is_isolated_mode();
        let fetcher = match provider {
            ProviderKind::Claude => {
                let Some(base) = oauth_usage_base_url(ENV_CLAUDE_API_BASE_URL, CLAUDE_API_BASE_URL)
                else {
                    return Ok(None);
                };
                OAuthQuotaFetcher::Claude(ClaudeOAuthQuotaFetcher::with_base_url(&base)?)
            }
            ProviderKind::Codex => {
                let Some(base) = oauth_usage_base_url(ENV_CODEX_API_BASE_URL, CODEX_API_BASE_URL)
                else {
                    return Ok(None);
                };
                OAuthQuotaFetcher::Codex(CodexOAuthQuotaFetcher::with_base_url(&base)?)
            }
            ProviderKind::Agy => {
                return Err(AppError::Unsupported(
                    "OAuth quota refresh is not available for agy".to_owned(),
                ));
            }
        };

        let refresh = OAuthTokenRefresher::from_env(provider, isolated)?.map(|refresher| {
            OAuthRefreshContext {
                refresher,
                storage: OAuthRefreshStorage::Runtime {
                    paths: Arc::new(RuntimePaths::resolve()),
                    isolated,
                },
            }
        });

        Ok(Some(Self {
            provider,
            fetcher,
            refresh,
        }))
    }

    /// Builds a client targeting an explicit base URL (used by deterministic tests).
    #[cfg(test)]
    pub(super) fn with_base_url(provider: ProviderKind, base_url: &str) -> Result<Self, AppError> {
        let fetcher = match provider {
            ProviderKind::Claude => {
                OAuthQuotaFetcher::Claude(ClaudeOAuthQuotaFetcher::with_base_url(base_url)?)
            }
            ProviderKind::Codex => {
                OAuthQuotaFetcher::Codex(CodexOAuthQuotaFetcher::with_base_url(base_url)?)
            }
            ProviderKind::Agy => {
                return Err(AppError::Unsupported(
                    "OAuth quota refresh is not available for agy".to_owned(),
                ));
            }
        };
        Ok(Self {
            provider,
            fetcher,
            refresh: None,
        })
    }

    /// Builds a client with explicit usage + OAuth refresh endpoints and injected
    /// vault/store storage for end-to-end mock-HTTP refresh tests.
    #[cfg(test)]
    pub(super) fn with_refresh(
        provider: ProviderKind,
        usage_base_url: &str,
        token_url: &str,
        client_id: &str,
        vault: Arc<VaultStore<crate::infra::crypto::InMemoryKeyProvider>>,
        store: Option<Arc<dyn CredentialStore>>,
        switch_lock_path: PathBuf,
    ) -> Result<Self, AppError> {
        let mut client = Self::with_base_url(provider, usage_base_url)?;
        let refresher = OAuthTokenRefresher::new(provider, token_url, client_id)?;
        client.refresh = Some(OAuthRefreshContext {
            refresher,
            storage: OAuthRefreshStorage::Custom {
                vault,
                store,
                switch_lock_path,
            },
        });
        Ok(client)
    }

    /// Live-fetches Claude/Codex quota with the account's own vault token (no disk
    /// credential swap), safely auto-refreshing expired or HTTP-401 tokens when
    /// configured, and caches it. `Ok(None)` means N/A (e.g. Codex API key).
    pub(super) async fn refresh_and_cache(
        &self,
        cache: &Arc<QuotaCache>,
        rec: &AccountRecord,
        now: chrono::DateTime<Utc>,
    ) -> Result<Option<QuotaReport>, AppError> {
        if self.provider == ProviderKind::Codex
            && codex_auth_mode_of(&rec.envelope) == CodexAuthMode::ApiKey
        {
            return Ok(None);
        }

        let is_expired_refreshable =
            classify_token_health(&rec.envelope, now, 0) == TokenHealth::ExpiredRefreshable;

        let report = if is_expired_refreshable && let Some(refresh_ctx) = self.refresh.as_ref() {
            let fresh_env = try_refresh_oauth_account(
                self.provider,
                refresh_ctx,
                rec,
                now,
                OAuthRefreshTrigger::Expired,
            )
            .await?;
            self.fetcher.fetch_report(&rec.id, &fresh_env, now).await?
        } else {
            match self.fetcher.fetch_report(&rec.id, &rec.envelope, now).await {
                Ok(report) => report,
                Err(auth_err @ AppError::AuthRequired(_)) => {
                    if let Some(refresh_ctx) = self.refresh.as_ref()
                        && has_non_empty_refresh_token(&rec.envelope)
                    {
                        let fresh_env = try_refresh_oauth_account(
                            self.provider,
                            refresh_ctx,
                            rec,
                            now,
                            OAuthRefreshTrigger::Unauthorized,
                        )
                        .await?;
                        self.fetcher.fetch_report(&rec.id, &fresh_env, now).await?
                    } else {
                        return Err(auth_err);
                    }
                }
                Err(err) => return Err(err),
            }
        };

        let cache_clone = Arc::clone(cache);
        let to_store = report.clone();
        let _ = spawn_blocking(move || {
            if let Err(err) = cache_clone.insert(to_store, now) {
                tracing::warn!(error = %err, "failed to persist quota cache");
            }
        })
        .await;
        Ok(Some(report))
    }
}

pub(super) fn read_active_email(provider: ProviderKind) -> Option<AccountId> {
    if is_isolated_mode() {
        return None;
    }
    match provider {
        ProviderKind::Agy => AgyKeyringStore::default()
            .read_active(provider)
            .ok()
            .flatten()
            .and_then(|active| active.account_id),
        ProviderKind::Claude => ClaudeCredentialStore::default_paths()
            .ok()
            .and_then(|store| store.read_active(provider).ok().flatten())
            .and_then(|active| active.account_id),
        ProviderKind::Codex => CodexCredentialStore::default_paths()
            .ok()
            .and_then(|store| store.read_active(provider).ok().flatten())
            .and_then(|active| active.account_id),
    }
}

fn auto_capture_with_store<K, C>(
    provider: ProviderKind,
    store: &C,
    vault: &VaultStore<K>,
    isolated: bool,
    now: chrono::DateTime<Utc>,
) -> Result<Option<AccountId>, AppError>
where
    K: KeyProvider,
    C: CredentialStore,
{
    if isolated {
        return Ok(None);
    }
    capture_active_if_fresher(vault, store, provider, now)
}

fn recover_stale_inspect_swap_with_store<K, C>(
    provider: ProviderKind,
    coord: &InspectSwapCoordinator,
    vault: &VaultStore<K>,
    store: &C,
    switch_lock_path: &Path,
    now: chrono::DateTime<Utc>,
) -> Result<Option<AccountId>, AppError>
where
    K: KeyProvider,
    C: CredentialStore,
{
    if provider != ProviderKind::Agy {
        return Ok(None);
    }
    let _switch_lock = infra_fs::FileLock::acquire(switch_lock_path)?;
    let Some(orig_id) = coord.recover_stale(now)? else {
        return Ok(None);
    };
    if let Err(err) = capture_active_if_fresher(vault, store, provider, now) {
        tracing::warn!(
            provider = %provider,
            error = %err,
            "failed to capture active token during stale inspect_swap recovery"
        );
    }
    if let Some(record) = vault.find(provider, &orig_id)? {
        store.write_active(provider, &record.id, &record.envelope)?;
    } else {
        tracing::warn!(
            provider = %provider,
            account = %orig_id,
            "stale inspect_swap original account not found in vault; skipping restore"
        );
    }
    Ok(Some(orig_id))
}

pub(super) fn recover_stale_inspect_swap_if_needed(
    provider: ProviderKind,
    paths: &RuntimePaths,
    vault: Option<&VaultStore<RuntimeKeyProvider>>,
) {
    if provider != ProviderKind::Agy || is_isolated_mode() || !paths.inspect_swap_path().exists() {
        return;
    }
    let owned_vault;
    let vault_ref = match vault {
        Some(v) => v,
        None => match open_vault(paths) {
            Ok(v) => {
                owned_vault = v;
                &owned_vault
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to open vault for stale inspect_swap recovery");
                return;
            }
        },
    };
    let coord = InspectSwapCoordinator::new(paths.inspect_swap_path());
    let store = AgyKeyringStore::default();
    let lock_path = paths.provider_switch_lock_path(provider);
    match recover_stale_inspect_swap_with_store(
        provider,
        &coord,
        vault_ref,
        &store,
        &lock_path,
        Utc::now(),
    ) {
        Ok(Some(restored)) => {
            tracing::warn!(
                account = %restored,
                "recovered stale inspect_swap marker and restored original agy account"
            );
        }
        Ok(None) => {}
        Err(err) => {
            tracing::warn!(error = %err, "failed to recover stale inspect_swap marker on startup");
        }
    }
}

/// Imports the currently logged-in native CLI account into `vault` if missing,
/// or merges fresher active credentials and metadata into the existing record.
///
/// Strictly no-ops in isolated mode (`TOKSHIFT_KEY_HEX` set) and swallows transient credential
/// read errors at `debug` level so `status` and TUI startup never fail.
pub(super) fn auto_capture_active_if_missing(
    provider: ProviderKind,
    _paths: &RuntimePaths,
    vault: &VaultStore<RuntimeKeyProvider>,
) {
    if is_isolated_mode() {
        return;
    }
    let now = Utc::now();
    if let Some(orca) = orca_claude_accounts(provider) {
        if let Err(err) = capture_orca_claude_accounts(vault, &orca, now) {
            tracing::debug!(error = %err, "auto-capture of Orca Claude accounts skipped");
        }
        return;
    }
    let result = match provider {
        ProviderKind::Agy => {
            let store = AgyKeyringStore::default();
            auto_capture_with_store(provider, &store, vault, false, now)
        }
        ProviderKind::Claude => match ClaudeCredentialStore::default_paths() {
            Ok(store) => auto_capture_with_store(provider, &store, vault, false, now),
            Err(err) => {
                tracing::debug!(provider = %provider, error = %err, "auto-capture skipped: claude store init failed");
                return;
            }
        },
        ProviderKind::Codex => match CodexCredentialStore::default_paths() {
            Ok(store) => auto_capture_with_store(provider, &store, vault, false, now),
            Err(err) => {
                tracing::debug!(provider = %provider, error = %err, "auto-capture skipped: codex store init failed");
                return;
            }
        },
    };
    if let Err(err) = result {
        tracing::debug!(provider = %provider, error = %err, "auto-capture of active session skipped");
    }
}

fn load_accounts_or_empty(
    vault: &VaultStore<RuntimeKeyProvider>,
    provider: ProviderKind,
) -> Result<Vec<AccountRecord>> {
    if !vault.path().exists() {
        return Ok(Vec::new());
    }
    Ok(vault.list(provider)?)
}

fn resolve_target<'a>(accounts: &'a [AccountRecord], target: &str) -> Result<&'a AccountRecord> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput("target account must not be empty".to_owned()).into());
    }

    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let index = trimmed
            .parse::<usize>()
            .with_context(|| format!("invalid account index {trimmed:?}"))?;
        return index
            .checked_sub(1)
            .and_then(|zero_based| accounts.get(zero_based))
            .ok_or_else(|| {
                AppError::NotFound(format!(
                    "no account #{index} in vault (see `tokshift status`)"
                ))
                .into()
            });
    }

    let account_id = AccountId::parse(trimmed)?;
    accounts
        .iter()
        .find(|acc| acc.id == account_id)
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "account {account_id} not found in vault (see `tokshift status`)"
            ))
            .into()
        })
}

fn ensure_not_signed_in(
    provider: ProviderKind,
    id: &AccountId,
    active: Option<&AccountId>,
) -> Result<(), AppError> {
    if active != Some(id) {
        return Ok(());
    }
    Err(AppError::Unsupported(format!(
        "{id} is still signed in to {provider} and would come back; switch to another account or sign out of {provider} first"
    )))
}

/// Tells the user how to sign in to a `provider` account again.
fn sign_in_hint(provider: ProviderKind) -> String {
    if orca_claude_accounts(provider).is_some() {
        return ORCA_CLAUDE_SIGN_IN_HINT.to_owned();
    }
    match provider {
        ProviderKind::Agy => "run `tokshift add` to re-login".to_owned(),
        ProviderKind::Claude | ProviderKind::Codex => {
            format!("sign in with `{provider}`, then run `tokshift --provider {provider} add`")
        }
    }
}

/// Refuses to remove an account that would reappear because it is still signed in.
pub(super) fn ensure_removable(provider: ProviderKind, id: &AccountId) -> Result<(), AppError> {
    let Some(orca) = orca_claude_accounts(provider) else {
        return ensure_not_signed_in(provider, id, read_active_email(provider).as_ref());
    };
    let Some(account) = orca.find(id) else {
        return Ok(());
    };
    let how = if account.is_system() {
        "sign out of it with `/logout` in Claude".to_owned()
    } else {
        format!("remove it with `orca account rm --agent claude --account {id}`")
    };
    Err(AppError::Unsupported(format!(
        "{id} is still signed in and would come back; {how}"
    )))
}

fn map_switch_error(provider: ProviderKind, err: AppError) -> anyhow::Error {
    match err {
        AppError::AuthRequired(reason) => AppError::AuthRequired(format!(
            "{reason}; {}, or pass `--force`",
            sign_in_hint(provider)
        ))
        .into(),
        other => other.into(),
    }
}

pub(super) fn build_oauth_client() -> Result<AgyOAuthClient> {
    let http = HttpClient::new()?;
    Ok(AgyOAuthClient::new(
        http,
        OAuthEndpoints::default(),
        OAuthCredentials::from_env_or_default(),
    ))
}

/// Acquires the provider switch lock, explaining a timeout instead of naming a lock file.
fn acquire_switch_lock(
    provider: ProviderKind,
    paths: &RuntimePaths,
) -> Result<infra_fs::FileLock, AppError> {
    infra_fs::FileLock::acquire(&paths.provider_switch_lock_path(provider)).map_err(|err| match err
    {
        AppError::WriteFile { ref source, .. } if source.kind() == io::ErrorKind::TimedOut => {
            AppError::Transient(format!(
                "another tokshift operation for {provider} is still running (for example adding an account); finish it and try again"
            ))
        }
        other => other,
    })
}

/// Switches Claude by selecting the account in Orca, leaving every token where it is.
fn switch_orca_claude_account<K: KeyProvider, S: OrcaAccountSelector>(
    vault: &VaultStore<K>,
    orca: &OrcaClaudeAccounts,
    selector: &S,
    event_path: PathBuf,
    target_id: &AccountId,
    now: chrono::DateTime<Utc>,
    opts: SwitchOptions,
) -> Result<SwitchOutcome, AppError> {
    capture_orca_claude_accounts(vault, orca, now)?;
    let store = OrcaClaudeStore::new(orca, selector);
    let mut outcome = SessionManager::new(vault, &store, &NoopClaudeRefresher, event_path)
        .switch_to(ProviderKind::Claude, target_id, now, opts)?;
    if !outcome.forced {
        // Only says tokshift did not refresh the token; Claude Code does that when it starts.
        outcome.warnings.clear();
    }
    outcome.note = Some(
        "Open a new Orca terminal to use this account; Claude sessions already open keep theirs."
            .to_owned(),
    );
    Ok(outcome)
}

pub(super) fn switch_provider_account(
    provider: ProviderKind,
    paths: &RuntimePaths,
    target_id: &AccountId,
    force: bool,
    source: SwitchSource,
) -> Result<SwitchOutcome> {
    let _switch_lock = acquire_switch_lock(provider, paths)?;
    let vault = open_vault(paths)?;
    let opts = SwitchOptions {
        force,
        source,
        ..SwitchOptions::default()
    };
    let now = Utc::now();

    let outcome = match provider {
        ProviderKind::Agy => {
            let store = AgyKeyringStore::default();
            let refresher = build_oauth_client()?;
            let session = SessionManager::new(&vault, &store, &refresher, paths.event.clone());
            session.switch_to(provider, target_id, now, opts)
        }
        ProviderKind::Claude => {
            let refresher = NoopClaudeRefresher;
            if let Some(orca) = orca_claude_accounts(provider) {
                switch_orca_claude_account(
                    &vault,
                    &orca,
                    &CliOrcaClient::default(),
                    paths.event.clone(),
                    target_id,
                    now,
                    opts,
                )
            } else {
                let store = ClaudeCredentialStore::default_paths()?;
                let session = SessionManager::new(&vault, &store, &refresher, paths.event.clone());
                session.switch_to(provider, target_id, now, opts)
            }
        }
        ProviderKind::Codex => {
            let store = CodexCredentialStore::default_paths()?;
            let refresher = NoopCodexRefresher;
            let session = SessionManager::new(&vault, &store, &refresher, paths.event.clone());
            session.switch_to(provider, target_id, now, opts)
        }
    }
    .map_err(|err| map_switch_error(provider, err))?;

    if provider == ProviderKind::Agy {
        let coord = InspectSwapCoordinator::new(paths.inspect_swap_path());
        if let Err(err) = coord.note_user_switch(&outcome.account_id) {
            tracing::warn!(error = %err, "failed to record user switch on inspect_swap marker");
        }
    }

    Ok(outcome)
}

fn build_live_switch_options(
    cli: &Cli,
    provider: ProviderKind,
    live: &LiveSwitchArgs,
) -> Result<LiveSwitchOptions> {
    let opts = LiveSwitchOptions {
        no_reload_server: live.no_reload_server,
        force_server_restart: cli.force,
        resume: live.resume,
        conversation_id: live.conversation.clone(),
        reload_orca: live.reload_orca,
        orca_terminal: live.orca_terminal.clone(),
        caller_handle: std::env::var("ORCA_TERMINAL_HANDLE").ok(),
        current_workspace: std::env::current_dir().ok(),
        orca_delay: DEFAULT_ORCA_RELOAD_DELAY,
        orca_via_tokshift: relaunch_via_tokshift(provider),
    };
    opts.validate()?;
    Ok(opts)
}

fn build_session_and_switch(
    cli: &Cli,
    provider: ProviderKind,
    paths: &RuntimePaths,
    target_id: &AccountId,
    source: SwitchSource,
    live: &LiveSwitchArgs,
) -> Result<ExitCode> {
    let live_opts = build_live_switch_options(cli, provider, live)?;
    let outcome = switch_provider_account(provider, paths, target_id, cli.force, source)?;
    let server_reloader = AgyServerReloader::default();
    let orca_client = CliOrcaClient::default();
    let report = coordinate_live_switch(provider, &live_opts, &server_reloader, &orca_client)?;
    output::render_switch(cli, &outcome, Some(&report))?;

    if let Some(resume_args) = &report.resume_command {
        Ok(launch_provider_command(provider, resume_args)?)
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn cmd_run(provider: ProviderKind, paths: &RuntimePaths, args: &[String]) -> Result<ExitCode> {
    recover_stale_inspect_swap_if_needed(provider, paths, None);
    Ok(launch_provider_command(provider, args)?)
}

fn cmd_status(cli: &Cli, provider: ProviderKind, paths: &RuntimePaths) -> Result<()> {
    let config = load_config_or_default(paths)?;
    let vault = open_vault(paths)?;
    recover_stale_inspect_swap_if_needed(provider, paths, Some(&vault));
    auto_capture_active_if_missing(provider, paths, &vault);
    let accounts = load_accounts_or_empty(&vault, provider)?;
    let cache = open_cache(paths, &config);
    let cache_snapshot = cache.snapshot();
    let active_id = read_active_email(provider);
    let now = Utc::now();

    let rows: Vec<AccountStatusView> = accounts
        .iter()
        .enumerate()
        .map(|(idx, acc)| {
            let is_active = active_id.as_ref() == Some(&acc.id);
            let token_health = classify_account_health(
                provider,
                &acc.envelope,
                now,
                SwitchOptions::default().expiring_soon_threshold_secs,
            );
            let quota = cache_snapshot
                .get_stale(provider, &acc.id)
                .map(|report| QuotaJson::from_report(&report, &config.scoring));
            AccountStatusView {
                index: idx + 1,
                email: acc.id.as_str().to_owned(),
                name: acc.display_name.clone(),
                source: acc.source.clone(),
                active: is_active,
                token_health,
                quota,
            }
        })
        .collect();

    let payload = StatusPayload {
        status: "ok",
        provider,
        active: active_id.map(|id| id.as_str().to_owned()),
        total: rows.len(),
        accounts: rows,
    };
    output::render_status(cli, &payload)
}

fn cmd_switch(
    cli: &Cli,
    provider: ProviderKind,
    paths: &RuntimePaths,
    target: &str,
    source: SwitchSource,
    live: &LiveSwitchArgs,
) -> Result<ExitCode> {
    let _ = build_live_switch_options(cli, provider, live)?;
    let vault = open_vault(paths)?;
    recover_stale_inspect_swap_if_needed(provider, paths, Some(&vault));
    let accounts = load_accounts_or_empty(&vault, provider)?;
    let record = resolve_target(&accounts, target)?;
    build_session_and_switch(cli, provider, paths, &record.id, source, live)
}

fn cmd_best(
    cli: &Cli,
    provider: ProviderKind,
    paths: &RuntimePaths,
    live: &LiveSwitchArgs,
) -> Result<ExitCode> {
    let _ = build_live_switch_options(cli, provider, live)?;
    let config = load_config_or_default(paths)?;
    let vault = open_vault(paths)?;
    recover_stale_inspect_swap_if_needed(provider, paths, Some(&vault));
    let accounts = load_accounts_or_empty(&vault, provider)?;
    let cache = open_cache(paths, &config);
    let now = Utc::now();

    let prepared: Vec<(AccountId, TokenHealth, QuotaReport)> = accounts
        .iter()
        .filter_map(|acc| {
            let report = cache.get_stale(provider, &acc.id)?.with_passed_resets(now);
            let health = classify_account_health(
                provider,
                &acc.envelope,
                now,
                SwitchOptions::default().expiring_soon_threshold_secs,
            );
            Some((acc.id.clone(), health, report))
        })
        .collect();

    let candidates: Vec<AccountCandidate<'_>> = prepared
        .iter()
        .map(|(id, health, report)| AccountCandidate {
            account_id: id,
            health,
            report,
            excluded: false,
        })
        .collect();

    let best = find_best_account(&candidates, &config.scoring).ok_or_else(|| {
        AppError::NotFound(
            "no eligible healthy account with cached quota found (run `tokshift usage --all`)"
                .to_owned(),
        )
    })?;

    build_session_and_switch(
        cli,
        provider,
        paths,
        &best.account_id,
        SwitchSource::Cli,
        live,
    )
}

#[derive(Debug, PartialEq, Eq)]
enum NextSelection {
    SwitchTo(AccountId),
    AlreadyOnlyAccount(AccountId),
}

fn select_next_account(
    accounts: &[AccountRecord],
    active_id: Option<&AccountId>,
    now: chrono::DateTime<Utc>,
) -> Result<NextSelection, AppError> {
    let Some(first) = accounts.first() else {
        return Err(AppError::NotFound(
            "no accounts in vault (run `tokshift add` or `tokshift sync`)".to_owned(),
        ));
    };

    if accounts.len() == 1 {
        return Ok(NextSelection::AlreadyOnlyAccount(first.id.clone()));
    }

    let threshold = SwitchOptions::default().expiring_soon_threshold_secs;
    let current_pos = active_id.and_then(|id| accounts.iter().position(|a| a.id == *id));
    let start_pos = current_pos.map_or(0, |pos| (pos + 1) % accounts.len());

    for offset in 0..accounts.len() {
        let idx = (start_pos + offset) % accounts.len();
        let Some(candidate) = accounts.get(idx) else {
            continue;
        };
        if current_pos == Some(idx) {
            return Ok(NextSelection::AlreadyOnlyAccount(candidate.id.clone()));
        }
        let health =
            classify_account_health(candidate.provider, &candidate.envelope, now, threshold);
        if !health.needs_reauth() {
            return Ok(NextSelection::SwitchTo(candidate.id.clone()));
        }
    }

    Err(AppError::AuthRequired(
        "all accounts require re-authentication (run `tokshift add`)".to_owned(),
    ))
}

fn cmd_next(
    cli: &Cli,
    provider: ProviderKind,
    paths: &RuntimePaths,
    live: &LiveSwitchArgs,
) -> Result<ExitCode> {
    let _ = build_live_switch_options(cli, provider, live)?;
    let vault = open_vault(paths)?;
    recover_stale_inspect_swap_if_needed(provider, paths, Some(&vault));
    let accounts = load_accounts_or_empty(&vault, provider)?;
    let active_id = read_active_email(provider);

    match select_next_account(&accounts, active_id.as_ref(), Utc::now())? {
        NextSelection::SwitchTo(target_id) => {
            build_session_and_switch(cli, provider, paths, &target_id, SwitchSource::Cli, live)
        }
        NextSelection::AlreadyOnlyAccount(id) => {
            if cli.effective_format() == OutputFormat::Json {
                output::write_json(&serde_json::json!({
                    "status": "ok",
                    "provider": provider,
                    "email": id.as_str(),
                    "unchanged": true,
                    "message": "no other eligible account to switch to"
                }))?;
            } else {
                output::write_stdout_line(&format!(
                    "Only eligible account is {id}; staying on current account."
                ))?;
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn cmd_usage(
    cli: &Cli,
    provider: ProviderKind,
    paths: &RuntimePaths,
    target: Option<&str>,
    all: bool,
) -> Result<()> {
    let init_paths = paths.clone();
    let (config, vault, accounts, active_id, agy_busy) = spawn_blocking(move || -> Result<_> {
        let config = load_config_or_default(&init_paths)?;
        let vault = Arc::new(open_vault(&init_paths)?);
        let agy_busy = ensure_no_agy_quota_check(provider, &init_paths, &vault).is_err();
        auto_capture_active_if_missing(provider, &init_paths, &vault);
        let accounts = load_accounts_or_empty(&vault, provider)?;
        let active_id = read_active_email(provider);
        Ok((config, vault, accounts, active_id, agy_busy))
    })
    .await
    .map_err(|err| AppError::Transient(format!("usage init task failed: {err}")))??;

    let cache = Arc::new(open_cache(paths, &config));
    let now = Utc::now();

    let selected: Vec<AccountRecord> = if let Some(raw_target) = target {
        vec![resolve_target(&accounts, raw_target)?.clone()]
    } else if all || active_id.is_none() {
        accounts.clone()
    } else {
        accounts
            .iter()
            .filter(|a| active_id.as_ref() == Some(&a.id))
            .cloned()
            .collect()
    };

    let fetcher = AgyCliQuotaFetcher::default();
    let oauth_client = build_optional_oauth_client(provider);
    let mut reports_by_id = std::collections::HashMap::new();
    let mut inactive_needing_inspect: Vec<AccountRecord> = Vec::new();

    for acc in &selected {
        let is_active = active_id.as_ref() == Some(&acc.id);
        let fresh = {
            let cache_clone = Arc::clone(&cache);
            let id_clone = acc.id.clone();
            spawn_blocking(move || cache_clone.get_fresh(provider, &id_clone, now))
                .await
                .ok()
                .flatten()
        };

        if let Some(report) = fresh {
            reports_by_id.insert(acc.id.clone(), report);
            continue;
        }

        if provider != ProviderKind::Agy {
            if let Some(live) =
                refresh_usage_oauth_account(oauth_client.as_ref(), &cache, acc, now).await
            {
                reports_by_id.insert(acc.id.clone(), live);
            }
            continue;
        }

        if is_active && provider == ProviderKind::Agy && !agy_busy {
            match fetcher.fetch_quota(&acc.id, now).await {
                Ok(live) => {
                    let cache_clone = Arc::clone(&cache);
                    let live_clone = live.clone();
                    let _ = spawn_blocking(move || {
                        if let Err(err) = cache_clone.insert(live_clone, now) {
                            tracing::warn!(error = %err, "failed to persist quota cache");
                        }
                    })
                    .await;
                    reports_by_id.insert(acc.id.clone(), live);
                }
                Err(err) => {
                    tracing::warn!(account = %acc.id, error = %err, "live quota fetch failed; falling back to cache");
                }
            }
        } else if provider == ProviderKind::Agy && !is_isolated_mode() {
            inactive_needing_inspect.push(acc.clone());
        }
    }

    if !inactive_needing_inspect.is_empty()
        && let Some(orig_active) = active_id.clone()
    {
        inspect_inactive_for_usage(
            cli,
            paths,
            provider,
            Arc::clone(&vault),
            Arc::clone(&cache),
            &fetcher,
            orig_active,
            &inactive_needing_inspect,
            &mut reports_by_id,
        )
        .await?;
    }

    let payload = build_usage_payload(
        provider,
        &selected,
        active_id,
        &cache,
        &mut reports_by_id,
        &config,
    )
    .await;
    output::render_usage(cli, &payload)
}

async fn build_usage_payload(
    provider: ProviderKind,
    selected: &[AccountRecord],
    active_id: Option<AccountId>,
    cache: &Arc<QuotaCache>,
    reports_by_id: &mut std::collections::HashMap<AccountId, QuotaReport>,
    config: &AppConfig,
) -> UsagePayload {
    let mut entries = Vec::with_capacity(selected.len());
    for acc in selected {
        let is_active = active_id.as_ref() == Some(&acc.id);
        let report = if let Some(r) = reports_by_id.remove(&acc.id) {
            Some(r)
        } else {
            let cache_clone = Arc::clone(cache);
            let id_clone = acc.id.clone();
            spawn_blocking(move || cache_clone.get_stale(provider, &id_clone))
                .await
                .ok()
                .flatten()
        };

        entries.push(UsageAccountEntry {
            email: acc.id.as_str().to_owned(),
            active: is_active,
            quota: report.map(|r| QuotaJson::from_report(&r, &config.scoring)),
        });
    }

    let primary = entries
        .iter()
        .find(|e| e.active && e.quota.is_some())
        .or_else(|| (entries.len() == 1).then(|| entries.first()).flatten())
        .and_then(|e| e.quota.clone());

    UsagePayload {
        status: "ok",
        provider,
        active: active_id.map(|id| id.as_str().to_owned()),
        email: primary.as_ref().map(|q| q.email.clone()),
        groups: primary.as_ref().map(|q| q.groups.clone()),
        lowest_limit: primary.as_ref().map(|q| q.lowest_limit),
        weighted_pct: primary.as_ref().map(|q| q.weighted_pct),
        last_checked: primary.as_ref().map(|q| q.last_checked),
        quota: primary,
        accounts: entries,
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal helper bundling usage inspect dependencies"
)]
async fn inspect_inactive_for_usage(
    cli: &Cli,
    paths: &RuntimePaths,
    provider: ProviderKind,
    vault: Arc<VaultStore<RuntimeKeyProvider>>,
    cache: Arc<QuotaCache>,
    fetcher: &AgyCliQuotaFetcher,
    original_active: AccountId,
    targets: &[AccountRecord],
    reports_by_id: &mut std::collections::HashMap<AccountId, QuotaReport>,
) -> Result<()> {
    let allow = if cli.force {
        AllowSwap::Force
    } else {
        AllowSwap::OnlyIfIdle
    };
    let summary = inspect_inactive_accounts(
        InspectSwapDeps {
            coordinator: Arc::new(InspectSwapCoordinator::new(paths.inspect_swap_path())),
            vault,
            store: Arc::new(AgyKeyringStore::default()),
            cache,
            fetcher,
            provider,
            original_active,
            allow,
            switch_lock_path: paths.provider_switch_lock_path(provider),
        },
        targets,
    )
    .await?;

    if let Some(pids) = summary.blocked_pids {
        tracing::warn!(
            ?pids,
            "skipping inactive account inspection while agy is running (pass --force to override)"
        );
        if !cli.silent && cli.effective_format() != OutputFormat::Json {
            eprintln!(
                "warning: active agy process(es) detected ({}); showing cached quota for inactive accounts (pass --force to inspect)",
                pids.iter()
                    .take(5)
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    if let Some(holder_pid) = summary.busy_holder_pid {
        tracing::warn!(
            holder_pid,
            "skipping inactive account inspection because another inspect-swap is active"
        );
    }
    for (id, err) in summary.errors {
        tracing::warn!(account = %id, error = %err, "inactive quota inspection failed; falling back to cache");
    }
    for (id, report) in summary.reports {
        reports_by_id.insert(id, report);
    }
    Ok(())
}

pub(super) fn import_active_session<K, C>(
    vault: &VaultStore<K>,
    store: &C,
    provider: ProviderKind,
    now: chrono::DateTime<Utc>,
) -> Result<AccountId, AppError>
where
    K: crate::infra::crypto::KeyProvider,
    C: CredentialStore,
{
    let active = store.read_active(provider)?.ok_or_else(|| {
        AppError::NotFound(format!(
            "no active {provider} session found; sign in via the native '{provider}' CLI first"
        ))
    })?;
    let id = active.account_id.ok_or_else(|| {
        AppError::AuthRequired(format!(
            "could not determine account id from active {provider} session"
        ))
    })?;
    let display_name = crate::core::session::derive_display_name(provider, &active.envelope);
    vault.upsert(AccountRecord {
        id: id.clone(),
        provider,
        display_name,
        source: AccountSource::Cli,
        envelope: active.envelope,
        last_updated: now,
    })?;
    Ok(id)
}

fn render_added_account(
    cli: &Cli,
    provider: ProviderKind,
    id: &AccountId,
    source: &str,
    label: &str,
) -> Result<()> {
    if cli.effective_format() == OutputFormat::Json {
        output::write_json(&serde_json::json!({
            "status": "ok",
            "provider": provider,
            "email": id.as_str(),
            "source": source
        }))
    } else {
        output::write_stdout_line(&format!("Added account {id} ({label})."))
    }
}

fn cmd_add_codex_api_key(
    cli: &Cli,
    vault: &VaultStore<RuntimeKeyProvider>,
    raw_key: &SecretString,
    now: chrono::DateTime<Utc>,
) -> Result<()> {
    let trimmed = raw_key.expose_secret().trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput("API key must not be empty".to_owned()).into());
    }
    let id = api_key_account_id(trimmed)?;
    let envelope = envelope_from_api_key(SecretString::from(trimmed.to_owned()));
    vault.upsert(AccountRecord {
        id: id.clone(),
        provider: ProviderKind::Codex,
        display_name: Some("Codex API Key".to_owned()),
        source: AccountSource::Manual,
        envelope,
        last_updated: now,
    })?;
    render_added_account(cli, ProviderKind::Codex, &id, "manual", "Codex API key")
}

async fn cmd_add_agy_token(
    cli: &Cli,
    vault: &VaultStore<RuntimeKeyProvider>,
    raw_token: &SecretString,
    now: chrono::DateTime<Utc>,
) -> Result<()> {
    let trimmed = raw_token.expose_secret().trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput("refresh token must not be empty".to_owned()).into());
    }
    let mut envelope = CredentialEnvelope {
        refresh_token: Some(SecretString::from(trimmed.to_owned())),
        ..CredentialEnvelope::default()
    };
    let oauth = build_oauth_client()?;
    envelope = oauth
        .refresh_async(&envelope)
        .await
        .map_err(|err| match err {
            crate::core::RefreshError::NeedsReauth { reason } => AppError::AuthRequired(format!(
                "{reason}; verify the token or run `tokshift add` to login via browser"
            )),
            crate::core::RefreshError::Transient { reason } => AppError::Transient(reason),
            crate::core::RefreshError::Unsupported(reason) => AppError::Unsupported(reason),
        })?;
    ensure_default_auth_method(&mut envelope);
    let jwt_email = envelope
        .id_token
        .as_ref()
        .and_then(|t| crate::providers::agy::decode_jwt_email(t.expose_secret()));
    let email = if let Some(found) = jwt_email {
        found
    } else {
        let access = envelope.access_token.as_ref().ok_or_else(|| {
            AppError::AuthRequired("could not determine account email from token".to_owned())
        })?;
        oauth.fetch_userinfo(access).await?.email
    };
    let id = AccountId::parse(&email)?;
    upsert_agy_preserving_display_name(vault, &id, AccountSource::Manual, envelope, now)?;
    render_added_account(cli, ProviderKind::Agy, &id, "manual", "manual token")
}

fn read_token_from_stdin() -> Result<SecretString, AppError> {
    if !io::stdin().is_terminal() {
        let mut buf = Zeroizing::new(Vec::new());
        io::stdin()
            .take(MAX_STDIN_TOKEN_BYTES.saturating_add(1))
            .read_to_end(&mut buf)?;
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_STDIN_TOKEN_BYTES {
            return Err(AppError::InvalidInput(
                "stdin token exceeds maximum allowed size of 64 KiB".to_owned(),
            ));
        }
        let text =
            Zeroizing::new(String::from_utf8(buf.to_vec()).map_err(|_| {
                AppError::InvalidInput("stdin token must be valid UTF-8".to_owned())
            })?);
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(AppError::InvalidInput(
                "token read from stdin must not be empty".to_owned(),
            ));
        }
        return Ok(SecretString::from(trimmed.to_owned()));
    }

    read_hidden_prompt("Enter token/API key (input hidden): ")
}

fn apply_hidden_prompt_key(
    secret: &mut Zeroizing<String>,
    key: ratatui::crossterm::event::KeyEvent,
) -> Result<bool, AppError> {
    use ratatui::crossterm::event::{KeyCode, KeyEventKind, KeyModifiers};

    if key.kind != KeyEventKind::Press {
        return Ok(false);
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'C'))
    {
        return Err(AppError::InvalidInput("token input cancelled".to_owned()));
    }
    match key.code {
        KeyCode::Enter => Ok(true),
        KeyCode::Backspace => {
            secret.pop();
            Ok(false)
        }
        KeyCode::Char(ch)
            if !key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
        {
            if u64::try_from(secret.len()).unwrap_or(u64::MAX) >= MAX_STDIN_TOKEN_BYTES {
                return Err(AppError::InvalidInput(
                    "token exceeds maximum allowed size of 64 KiB".to_owned(),
                ));
            }
            secret.push(ch);
            Ok(false)
        }
        _ => Ok(false),
    }
}

fn read_hidden_prompt(prompt: &str) -> Result<SecretString, AppError> {
    use ratatui::crossterm::event::{self, Event};
    use ratatui::crossterm::terminal;

    struct RawModeGuard;
    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            let _ = terminal::disable_raw_mode();
        }
    }

    {
        let mut stderr = io::stderr().lock();
        let _ = write!(stderr, "{prompt}");
        let _ = stderr.flush();
    }

    terminal::enable_raw_mode()?;
    let raw_guard = RawModeGuard;
    let mut secret = Zeroizing::new(String::new());

    loop {
        if let Event::Key(key) = event::read()? {
            match apply_hidden_prompt_key(&mut secret, key) {
                Ok(true) => break,
                Ok(false) => {}
                Err(err) => {
                    drop(raw_guard);
                    let _ = writeln!(io::stderr().lock());
                    return Err(err);
                }
            }
        }
    }

    drop(raw_guard);
    let _ = writeln!(io::stderr().lock());

    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput(
            "token input must not be empty".to_owned(),
        ));
    }
    Ok(SecretString::from(trimmed.to_owned()))
}

/// Restores the previously active `agy` credential if native login fails,
/// returns no account ID, or is cancelled (future dropped mid-`.await`).
struct RestorePreviousActiveGuard<'a, C: CredentialStore> {
    store: &'a C,
    previous: Option<(AccountId, CredentialEnvelope)>,
}

impl<'a, C: CredentialStore> RestorePreviousActiveGuard<'a, C> {
    fn new(store: &'a C, previous: Option<(AccountId, CredentialEnvelope)>) -> Self {
        Self { store, previous }
    }

    fn disarm(&mut self) {
        self.previous = None;
    }

    fn restore_now(&mut self) {
        let Some((prev_id, prev_env)) = self.previous.take() else {
            return;
        };
        if let Err(err) = self
            .store
            .write_active(ProviderKind::Agy, &prev_id, &prev_env)
        {
            tracing::warn!(
                account = %prev_id,
                error = %err,
                "failed to restore previous active agy credential after aborted native login"
            );
        }
    }
}

impl<C: CredentialStore> Drop for RestorePreviousActiveGuard<'_, C> {
    fn drop(&mut self) {
        self.restore_now();
    }
}

/// Upserts an `agy` account, keeping its display name and refusing to replace a unified
/// sign-in with a legacy one that current `agy` builds reject.
pub(super) fn upsert_agy_preserving_display_name<K: KeyProvider>(
    vault: &VaultStore<K>,
    id: &AccountId,
    source: AccountSource,
    envelope: CredentialEnvelope,
    now: chrono::DateTime<Utc>,
) -> Result<(), AppError> {
    let derived_name = crate::core::session::derive_display_name(ProviderKind::Agy, &envelope);
    vault.mutate_if_changed(|data| {
        let existing = data.find(ProviderKind::Agy, id);
        if existing.is_some_and(|rec| is_unified_envelope(&rec.envelope))
            && !is_unified_envelope(&envelope)
        {
            return Err(AppError::InvalidInput(format!(
                "{id} already has a newer agy sign-in; remove the account first to replace it with an old-format token"
            )));
        }
        let preserved_display_name = existing
            .and_then(|existing| existing.display_name.clone())
            .or(derived_name);
        data.upsert(AccountRecord {
            id: id.clone(),
            provider: ProviderKind::Agy,
            display_name: preserved_display_name,
            source,
            envelope,
            last_updated: now,
        });
        Ok(true)
    })?;
    Ok(())
}

/// Pure-store helper implementing Capture-Before-Add -> native login -> read & upsert
/// unified credential -> restore `previous_active` on failure, missing ID, or cancellation.
async fn capture_and_upsert_agy_native_login<K, C, F, Fut>(
    vault: &VaultStore<K>,
    store: &C,
    now: chrono::DateTime<Utc>,
    run_login: F,
) -> Result<AccountId, AppError>
where
    K: KeyProvider,
    C: CredentialStore,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), AppError>>,
{
    if let Err(err) = capture_active_if_fresher(vault, store, ProviderKind::Agy, now) {
        tracing::warn!(
            error = %err,
            "failed to capture active agy credential before native login"
        );
    }

    let previous_active = match store.read_active(ProviderKind::Agy) {
        Ok(Some(active)) => active.account_id.map(|id| (id, active.envelope)),
        Ok(None) => None,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "failed to snapshot previous active agy credential before native login"
            );
            None
        }
    };

    let mut restore_guard = RestorePreviousActiveGuard::new(store, previous_active);
    run_login().await?;

    let active = store.read_active(ProviderKind::Agy)?.ok_or_else(|| {
        AppError::AuthRequired(
            "native agy login completed but no active agy credential was found in keyring"
                .to_owned(),
        )
    })?;
    let id = active.account_id.ok_or_else(|| {
        AppError::AuthRequired(
            "could not determine account id from native agy login credential".to_owned(),
        )
    })?;

    upsert_agy_preserving_display_name(vault, &id, AccountSource::Cli, active.envelope, now)?;
    restore_guard.disarm();
    Ok(id)
}

/// Account saved by a native `agy login`, plus follow-ups the user should know about.
#[derive(Debug)]
pub(super) struct AddedAgyAccount {
    pub(super) id: AccountId,
    pub(super) warnings: Vec<String>,
}

/// Error for `add` on machines without the `agy` CLI, the only issuer of usable sign-ins.
pub(super) fn agy_cli_required_error() -> AppError {
    AppError::NotFound(
        "agy CLI; install it and try again, because agy accounts are added through `agy login`"
            .to_owned(),
    )
}

fn ensure_no_live_inspect_swap(paths: &RuntimePaths) -> Result<(), AppError> {
    let coordinator = InspectSwapCoordinator::new(paths.inspect_swap_path());
    if coordinator.is_swap_active(Utc::now())? {
        return Err(AppError::Transient(
            "a quota check of other agy accounts is still running; try again when it finishes"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Makes sure the signed-in `agy` account is the user's own before it is read.
///
/// A quota check signs other accounts in for a moment. One that was killed is undone here;
/// one still running in another tokshift would get its quota stored under the wrong account.
pub(super) fn ensure_no_agy_quota_check(
    provider: ProviderKind,
    paths: &RuntimePaths,
    vault: &VaultStore<RuntimeKeyProvider>,
) -> Result<(), AppError> {
    if provider != ProviderKind::Agy || !paths.inspect_swap_path().exists() {
        return Ok(());
    }
    recover_stale_inspect_swap_if_needed(provider, paths, Some(vault));
    ensure_no_live_inspect_swap(paths)
}

/// Takes the `agy` switch lock for a login, refusing while a quota check has another
/// account temporarily active (its restore would undo the new sign-in).
fn lock_agy_for_login(paths: &RuntimePaths) -> Result<infra_fs::FileLock, AppError> {
    let lock = acquire_switch_lock(ProviderKind::Agy, paths)?;
    ensure_no_live_inspect_swap(paths)?;
    Ok(lock)
}

/// Reloads the shared `agy server` for the new sign-in and collects user-facing warnings.
fn finish_agy_add<K: KeyProvider, S: ServerReloader>(
    vault: &VaultStore<K>,
    id: AccountId,
    server_reloader: &S,
    force_server_restart: bool,
) -> Result<AddedAgyAccount, AppError> {
    let mut warnings = Vec::new();
    if vault
        .find(ProviderKind::Agy, &id)?
        .is_some_and(|rec| !is_unified_envelope(&rec.envelope))
    {
        warnings.push(
            "agy saved an old-format sign-in; run `agy update`, then add this account again"
                .to_owned(),
        );
    }
    let reload_opts = LiveSwitchOptions {
        force_server_restart,
        ..LiveSwitchOptions::default()
    };
    if let ServerReloadOutcome::Failed(err) =
        run_server_reload(ProviderKind::Agy, &reload_opts, server_reloader)
    {
        warnings.push(format!(
            "agy server reload failed, run `agy server restart`: {err}"
        ));
    }
    Ok(AddedAgyAccount { id, warnings })
}

/// Runs native `agy login` with Capture-Before-Add and cancellation-safe rollback.
///
/// Holds the `agy` switch lock for the whole login so `watch`, `switch`, and quota checks
/// never swap the active credential underneath it.
pub(super) async fn add_agy_account_with_native_login(
    paths: &RuntimePaths,
    binary: &Path,
    mode: AgyNativeLoginMode,
    force_server_restart: bool,
) -> Result<AddedAgyAccount> {
    let init_paths = paths.clone();
    let (vault, switch_lock) = spawn_blocking(move || -> Result<_> {
        let vault = open_vault(&init_paths)?;
        recover_stale_inspect_swap_if_needed(ProviderKind::Agy, &init_paths, Some(&vault));
        let lock = lock_agy_for_login(&init_paths)?;
        Ok((vault, lock))
    })
    .await
    .map_err(|err| AppError::Transient(format!("add account setup task failed: {err}")))??;

    let store = AgyKeyringStore::default();
    let id = capture_and_upsert_agy_native_login(&vault, &store, Utc::now(), || {
        run_native_agy_login(binary, mode)
    })
    .await?;
    drop(switch_lock);

    let added = spawn_blocking(move || {
        finish_agy_add(
            &vault,
            id,
            &AgyServerReloader::default(),
            force_server_restart,
        )
    })
    .await
    .map_err(|err| AppError::Transient(format!("add account reload task failed: {err}")))??;
    Ok(added)
}

/// Signs in to a new Claude account through Orca, then lists what is available.
///
/// Without a terminal it only picks up the accounts Orca already has.
fn cmd_add_orca_claude<K: KeyProvider>(
    cli: &Cli,
    vault: &VaultStore<K>,
    now: chrono::DateTime<Utc>,
) -> Result<()> {
    let is_json = cli.effective_format() == OutputFormat::Json;
    let interactive = !is_json && io::stdin().is_terminal();
    if interactive {
        let mut cmd = std::process::Command::new(infra_fs::resolve_binary_in_path("orca")?);
        cmd.args(["account", "add", "--agent", "claude"]);
        infra_fs::scrub_sensitive_env(&mut cmd);
        if !cmd.status()?.success() {
            return Err(AppError::Transient(
                "Orca did not finish signing in; check that Orca is open and try again".to_owned(),
            )
            .into());
        }
    }
    let ids = OrcaClaudeAccounts::detect()
        .map(|orca| capture_orca_claude_accounts(vault, &orca, now))
        .transpose()?
        .unwrap_or_default();
    if is_json {
        return output::write_json(&serde_json::json!({
            "status": "ok",
            "provider": ProviderKind::Claude,
            "accounts": ids.iter().map(AccountId::as_str).collect::<Vec<_>>(),
            "source": "orca"
        }));
    }
    output::write_stdout_line(&format!("{} Claude account(s) ready from Orca.", ids.len()))?;
    if !interactive {
        output::write_stdout_line(&format!("To add another one, {ORCA_CLAUDE_SIGN_IN_HINT}."))?;
    }
    Ok(())
}

async fn cmd_add(
    cli: &Cli,
    provider: ProviderKind,
    paths: &RuntimePaths,
    token_arg: Option<&str>,
    token_stdin: bool,
    browser: BrowserChoice,
) -> Result<()> {
    if provider == ProviderKind::Agy
        && (token_stdin || token_arg.is_some())
        && !has_custom_oauth_client_override()
    {
        return Err(AppError::Unsupported(
            "agy accounts are added through `agy login`, not by token; run `tokshift add` without a token".to_owned(),
        )
        .into());
    }

    let manual_token: Option<SecretString> = if token_stdin {
        Some(read_token_from_stdin()?)
    } else if let Some(raw_arg) = token_arg {
        eprintln!(
            "warning: passing --token on the command line may expose secrets in process listings and shell history; prefer --token-stdin"
        );
        Some(SecretString::from(raw_arg.to_owned()))
    } else {
        None
    };

    let vault = open_vault(paths)?;
    let now = Utc::now();

    match provider {
        ProviderKind::Codex => {
            if let Some(ref raw_key) = manual_token {
                return cmd_add_codex_api_key(cli, &vault, raw_key, now);
            }
            let store = CodexCredentialStore::default_paths()?;
            let id = import_active_session(&vault, &store, provider, now)?;
            return render_added_account(
                cli,
                provider,
                &id,
                "cli",
                "imported active codex session",
            );
        }
        ProviderKind::Claude => {
            if manual_token.is_some() {
                return Err(AppError::Unsupported(
                    "manual token import for provider 'claude' is not supported; sign in via the native 'claude' CLI and run `tokshift --provider claude add`".to_owned(),
                )
                .into());
            }
            if orca_claude_accounts(provider).is_some() {
                return cmd_add_orca_claude(cli, &vault, now);
            }
            let store = ClaudeCredentialStore::default_paths()?;
            let id = import_active_session(&vault, &store, provider, now)?;
            return render_added_account(
                cli,
                provider,
                &id,
                "cli",
                "imported active claude session",
            );
        }
        ProviderKind::Agy => {}
    }

    if let Some(ref raw_token) = manual_token {
        return cmd_add_agy_token(cli, &vault, raw_token, now).await;
    }

    if !has_custom_oauth_client_override() {
        let binary = resolve_provider_binary(ProviderKind::Agy).map_err(|err| match err {
            AppError::NotFound(_) => agy_cli_required_error(),
            other => other,
        })?;
        let native_mode = match browser {
            BrowserChoice::Default => AgyNativeLoginMode::Interactive,
            BrowserChoice::None => AgyNativeLoginMode::NoBrowser,
        };
        let added =
            add_agy_account_with_native_login(paths, &binary, native_mode, cli.force).await?;
        if !cli.silent {
            for warning in &added.warnings {
                eprintln!("warning: {warning}");
            }
        }
        return render_added_account(cli, provider, &added.id, "cli", "agy login");
    }

    let open_mode = match browser {
        BrowserChoice::Default => BrowserOpenMode::OpenDefault,
        BrowserChoice::None => BrowserOpenMode::PrintOnly,
    };
    let oauth = build_oauth_client()?;
    let (id, envelope) = oauth.browser_login_with_mode(open_mode).await?;
    upsert_agy_preserving_display_name(&vault, &id, AccountSource::Oauth, envelope, now)?;
    render_added_account(cli, provider, &id, "oauth", "OAuth")
}

async fn cmd_sync(cli: &Cli, provider: ProviderKind, paths: &RuntimePaths) -> Result<()> {
    if provider != ProviderKind::Agy {
        return Err(AppError::Unsupported(format!(
            "IDE sync is not supported for provider '{provider}'"
        ))
        .into());
    }
    let ide_paths = ide_sqlite::find_ide_paths()?;
    let decrypted = ide_sqlite::read_and_decrypt_ide_accounts(ide_paths).await?;

    let vault_paths = paths.clone();
    let report = spawn_blocking(move || -> Result<ide_sqlite::IdeSyncReport> {
        let vault = open_vault(&vault_paths)?;
        if decrypted.accounts.is_empty() {
            return Ok(ide_sqlite::IdeSyncReport {
                discovered: decrypted.discovered,
                skipped: decrypted.skipped,
                ..ide_sqlite::IdeSyncReport::default()
            });
        }
        let report = vault.mutate_if(|data| {
            let report =
                ide_sqlite::merge_ide_accounts_into_vault(decrypted, data, provider, Utc::now());
            Ok((report.added > 0 || report.updated > 0, report))
        })?;
        Ok(report)
    })
    .await
    .map_err(|err| AppError::Transient(format!("ide sync vault task failed: {err}")))??;

    if cli.effective_format() == OutputFormat::Json {
        output::write_json(&serde_json::json!({
            "status": "ok",
            "provider": provider,
            "discovered": report.discovered,
            "added": report.added,
            "updated": report.updated,
            "preserved": report.preserved,
            "skipped": report.skipped
        }))
    } else {
        output::write_stdout_line(&format!(
            "IDE sync complete: {} discovered, {} added, {} updated, {} preserved, {} skipped.",
            report.discovered, report.added, report.updated, report.preserved, report.skipped
        ))
    }
}

pub(super) fn remove_account_and_cache<K: KeyProvider>(
    vault: &VaultStore<K>,
    cache: &QuotaCache,
    provider: ProviderKind,
    target_id: &AccountId,
) -> Result<(), AppError> {
    vault.remove(provider, target_id)?;
    if let Err(err) = cache.remove(provider, target_id) {
        tracing::warn!(
            provider = %provider,
            account = %target_id,
            error = %err,
            "failed to remove account from quota cache"
        );
    }
    Ok(())
}

fn cmd_remove(cli: &Cli, provider: ProviderKind, paths: &RuntimePaths, target: &str) -> Result<()> {
    let vault = open_vault(paths)?;
    let accounts = load_accounts_or_empty(&vault, provider)?;
    let record = resolve_target(&accounts, target)?;
    let removed_id = record.id.clone();
    ensure_removable(provider, &removed_id)?;
    let config = load_config_or_default(paths).unwrap_or_default();
    let cache = open_cache(paths, &config);
    remove_account_and_cache(&vault, &cache, provider, &removed_id)?;

    if cli.effective_format() == OutputFormat::Json {
        output::write_json(&serde_json::json!({
            "status": "ok",
            "provider": provider,
            "removed": removed_id.as_str()
        }))
    } else {
        output::write_stdout_line(&format!("Removed account {removed_id}."))
    }
}

async fn cmd_guard(
    cli: &Cli,
    provider: ProviderKind,
    paths: &RuntimePaths,
    threshold: Option<f64>,
    dry_run: bool,
) -> Result<()> {
    let mut config = load_config_or_default(paths)?;
    if let Some(pct) = threshold {
        config.guard.threshold_pct = pct;
        config.validate()?;
    }
    let mode = if dry_run {
        GuardMode::DryRun
    } else {
        GuardMode::Apply
    };

    let (decision, lowest_limit) = run_guard_cycle(cli, provider, paths, &config, mode).await?;
    output::render_guard(cli, &decision, lowest_limit)
}

async fn run_guard_cycle(
    cli: &Cli,
    provider: ProviderKind,
    paths: &RuntimePaths,
    config: &AppConfig,
    mode: GuardMode,
) -> Result<(crate::core::guard::GuardDecision, Option<f64>)> {
    let init_paths = paths.clone();
    let (vault, accounts, active_id) = spawn_blocking(move || -> Result<_> {
        let vault = Arc::new(open_vault(&init_paths)?);
        ensure_no_agy_quota_check(provider, &init_paths, &vault)?;
        auto_capture_active_if_missing(provider, &init_paths, &vault);
        let accounts = load_accounts_or_empty(&vault, provider)?;
        let active_id = read_active_email(provider).ok_or_else(|| {
            AppError::NotFound("no active account detected in OS credential store".to_owned())
        })?;
        Ok((vault, accounts, active_id))
    })
    .await
    .map_err(|err| AppError::Transient(format!("guard init task failed: {err}")))??;

    let cache = Arc::new(open_cache(paths, config));
    let now = Utc::now();

    let fetcher = AgyCliQuotaFetcher::default();
    let oauth_client = build_optional_oauth_client(provider);
    let active_report = fetch_active_guard_report(
        provider,
        &fetcher,
        &cache,
        &active_id,
        &accounts,
        oauth_client.as_ref(),
        now,
    )
    .await?;

    let current_lowest = score_report(&active_report, &config.scoring).lowest_pct;
    let guard_cfg = GuardConfig {
        threshold_pct: config.guard.threshold_pct,
        target_group: config.guard.target_group.clone(),
    };
    let active_pct =
        crate::core::guard::effective_guard_pct(&active_report, &guard_cfg, &config.scoring);

    // If active account is low on agy, inspect inactive accounts lacking fresh cached quota.
    if provider == ProviderKind::Agy
        && !is_isolated_mode()
        && active_pct.is_some_and(|pct| pct <= config.guard.threshold_pct)
    {
        inspect_stale_inactives_for_guard(
            cli, paths, provider, &vault, &cache, &fetcher, &active_id, &accounts, now,
        )
        .await;
    }

    if provider != ProviderKind::Agy
        && let Some(client) = oauth_client.as_ref()
        && active_pct.is_some_and(|pct| pct <= config.guard.threshold_pct)
    {
        refresh_stale_oauth_inactives(provider, client, &cache, &active_id, &accounts, now).await;
    }

    let prepared =
        load_guard_prepared(provider, &cache, accounts, &active_id, &active_report, now).await?;

    let candidates: Vec<AccountCandidate<'_>> = prepared
        .iter()
        .map(|(id, health, report)| AccountCandidate {
            account_id: id,
            health,
            report,
            excluded: false,
        })
        .collect();

    let decision = evaluate_guard(&GuardContext {
        active_id: &active_id,
        active_report: &active_report,
        candidates: &candidates,
        guard: &guard_cfg,
        scoring: &config.scoring,
        mode,
        now,
    });

    if let crate::core::guard::GuardDecision::Switch { ref target, .. } = decision {
        let switch_paths = paths.clone();
        let target_clone = target.clone();
        let force = cli.force;
        spawn_blocking(move || {
            switch_provider_account(
                provider,
                &switch_paths,
                &target_clone,
                force,
                SwitchSource::Cli,
            )
        })
        .await
        .map_err(|err| AppError::Transient(format!("guard switch task failed: {err}")))??;
    }

    Ok((decision, Some(current_lowest)))
}

async fn refresh_usage_oauth_account(
    oauth_client: Option<&OAuthQuotaClient>,
    cache: &Arc<QuotaCache>,
    acc: &AccountRecord,
    now: chrono::DateTime<Utc>,
) -> Option<QuotaReport> {
    let client = oauth_client?;
    match client.refresh_and_cache(cache, acc, now).await {
        Ok(live) => live,
        Err(err) => {
            tracing::warn!(account = %acc.id, error = %err, "live quota fetch failed; falling back to cache");
            None
        }
    }
}

async fn load_guard_prepared(
    provider: ProviderKind,
    cache: &Arc<QuotaCache>,
    accounts: Vec<AccountRecord>,
    active_id: &AccountId,
    active_report: &QuotaReport,
    now: chrono::DateTime<Utc>,
) -> Result<Vec<(AccountId, TokenHealth, QuotaReport)>> {
    let cache_clone = Arc::clone(cache);
    let active_clone = active_id.clone();
    let active_rep_clone = active_report.clone();
    spawn_blocking(move || {
        accounts
            .iter()
            .filter_map(|acc| {
                let report = if acc.id == active_clone {
                    active_rep_clone.clone()
                } else {
                    cache_clone
                        .get_stale(provider, &acc.id)?
                        .with_passed_resets(now)
                };
                let health = classify_account_health(
                    provider,
                    &acc.envelope,
                    now,
                    SwitchOptions::default().expiring_soon_threshold_secs,
                );
                Some((acc.id.clone(), health, report))
            })
            .collect()
    })
    .await
    .map_err(|err| AppError::Transient(format!("guard cache read task failed: {err}")).into())
}

async fn refresh_stale_oauth_inactives(
    provider: ProviderKind,
    client: &OAuthQuotaClient,
    cache: &Arc<QuotaCache>,
    active_id: &AccountId,
    accounts: &[AccountRecord],
    now: chrono::DateTime<Utc>,
) {
    for acc in accounts.iter().filter(|a| a.id != *active_id) {
        let cache_clone = Arc::clone(cache);
        let id_clone = acc.id.clone();
        let fresh = spawn_blocking(move || cache_clone.get_fresh(provider, &id_clone, now))
            .await
            .ok()
            .flatten();
        if fresh.is_none()
            && let Err(err) = client.refresh_and_cache(cache, acc, now).await
        {
            tracing::warn!(account = %acc.id, error = %err, "inactive guard quota fetch failed; using cached quota");
        }
    }
}

fn build_optional_oauth_client(provider: ProviderKind) -> Option<OAuthQuotaClient> {
    if provider == ProviderKind::Agy {
        return None;
    }
    match OAuthQuotaClient::from_env(provider) {
        Ok(client) => client,
        Err(err) => {
            tracing::warn!(provider = %provider, error = %err, "failed to initialize OAuth quota client");
            None
        }
    }
}

async fn fetch_active_guard_report(
    provider: ProviderKind,
    fetcher: &AgyCliQuotaFetcher,
    cache: &Arc<QuotaCache>,
    active_id: &AccountId,
    accounts: &[AccountRecord],
    oauth_client: Option<&OAuthQuotaClient>,
    now: chrono::DateTime<Utc>,
) -> Result<QuotaReport> {
    match provider {
        ProviderKind::Agy => {
            // Always fetch fresh quota for the active account during guard checks.
            let live = fetcher.fetch_quota(active_id, now).await?;
            let cache_clone = Arc::clone(cache);
            let live_clone = live.clone();
            let _ = spawn_blocking(move || {
                if let Err(err) = cache_clone.insert(live_clone, now) {
                    tracing::warn!(error = %err, "failed to persist quota cache");
                }
            })
            .await;
            Ok(live)
        }
        ProviderKind::Claude | ProviderKind::Codex => {
            fetch_active_oauth_guard_report(provider, cache, active_id, accounts, oauth_client, now)
                .await
        }
    }
}

/// Resolves the active Claude/Codex guard report with cache-TTL protection:
/// fresh cache hit first (avoiding `429` bursts), then live OAuth fetch, then stale cache.
async fn fetch_active_oauth_guard_report(
    provider: ProviderKind,
    cache: &Arc<QuotaCache>,
    active_id: &AccountId,
    accounts: &[AccountRecord],
    oauth_client: Option<&OAuthQuotaClient>,
    now: chrono::DateTime<Utc>,
) -> Result<QuotaReport> {
    let cache_clone = Arc::clone(cache);
    let active_clone = active_id.clone();
    let fresh = spawn_blocking(move || cache_clone.get_fresh(provider, &active_clone, now))
        .await
        .map_err(|err| AppError::Transient(format!("guard cache task failed: {err}")))?;
    if let Some(report) = fresh {
        return Ok(report);
    }

    let mut last_err: Option<AppError> = None;
    if let (Some(client), Some(rec)) = (oauth_client, accounts.iter().find(|a| a.id == *active_id))
    {
        match client.refresh_and_cache(cache, rec, now).await {
            Ok(Some(live)) => return Ok(live),
            Ok(None) => {}
            Err(err @ AppError::AuthRequired(_)) => return Err(err.into()),
            Err(err) => {
                tracing::warn!(account = %active_id, error = %err, "live guard quota fetch failed; falling back to cache");
                last_err = Some(err);
            }
        }
    }

    let cache_clone = Arc::clone(cache);
    let active_clone = active_id.clone();
    let cached = spawn_blocking(move || cache_clone.get_stale(provider, &active_clone))
        .await
        .map_err(|err| AppError::Transient(format!("guard cache task failed: {err}")))?;
    if let Some(report) = cached {
        return Ok(report.with_passed_resets(now));
    }
    if let Some(err) = last_err {
        return Err(err.into());
    }
    Err(AppError::Unsupported(format!(
        "no cached quota exists and live quota fetch is unavailable for provider '{provider}'"
    ))
    .into())
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal helper bundling guard inspect dependencies"
)]
async fn inspect_stale_inactives_for_guard(
    cli: &Cli,
    paths: &RuntimePaths,
    provider: ProviderKind,
    vault: &Arc<VaultStore<RuntimeKeyProvider>>,
    cache: &Arc<QuotaCache>,
    fetcher: &AgyCliQuotaFetcher,
    active_id: &AccountId,
    accounts: &[AccountRecord],
    now: chrono::DateTime<Utc>,
) {
    let mut stale_inactives = Vec::new();
    for acc in accounts {
        if acc.id == *active_id {
            continue;
        }
        let cache_clone = Arc::clone(cache);
        let id_clone = acc.id.clone();
        let fresh = spawn_blocking(move || cache_clone.get_fresh(provider, &id_clone, now))
            .await
            .ok()
            .flatten();
        if fresh.is_none() {
            stale_inactives.push(acc.clone());
        }
    }
    if stale_inactives.is_empty() {
        return;
    }
    let allow = if cli.force {
        AllowSwap::Force
    } else {
        AllowSwap::OnlyIfIdle
    };
    match inspect_inactive_accounts(
        InspectSwapDeps {
            coordinator: Arc::new(InspectSwapCoordinator::new(paths.inspect_swap_path())),
            vault: Arc::clone(vault),
            store: Arc::new(AgyKeyringStore::default()),
            cache: Arc::clone(cache),
            fetcher,
            provider,
            original_active: active_id.clone(),
            allow,
            switch_lock_path: paths.provider_switch_lock_path(provider),
        },
        &stale_inactives,
    )
    .await
    {
        Ok(summary) => {
            if let Some(pids) = summary.blocked_pids {
                tracing::warn!(
                    ?pids,
                    "guard deferred inactive account inspection while agy is running"
                );
            }
        }
        Err(err) => {
            tracing::warn!(error = %err, "guard inactive inspection failed; using cached quotas");
        }
    }
}

async fn cmd_watch(
    cli: &Cli,
    provider: ProviderKind,
    paths: &RuntimePaths,
    interval_str: &str,
    threshold: Option<f64>,
    dry_run: bool,
    once: bool,
) -> Result<()> {
    let mut config = load_config_or_default(paths)?;
    if let Some(pct) = threshold {
        config.guard.threshold_pct = pct;
        config.validate()?;
    }
    let interval = parse_duration_str(interval_str)?;
    let mode = if dry_run {
        GuardMode::DryRun
    } else {
        GuardMode::Apply
    };

    if once {
        let (decision, lowest_limit) = run_guard_cycle(cli, provider, paths, &config, mode).await?;
        return output::render_guard(cli, &decision, lowest_limit);
    }

    let watch_cfg = WatchConfig {
        interval,
        guard: config.guard.clone(),
        mode,
    };
    if cli.silent {
        run_watch_loop(&watch_cfg, Arc::new(NoopNotifier), || async {
            let (decision, _) = run_guard_cycle(cli, provider, paths, &config, mode)
                .await
                .map_err(|err| AppError::Transient(err.to_string()))?;
            Ok(decision)
        })
        .await?;
    } else {
        run_watch_loop(&watch_cfg, Arc::new(DesktopNotifier::default()), || async {
            let (decision, _) = run_guard_cycle(cli, provider, paths, &config, mode)
                .await
                .map_err(|err| AppError::Transient(err.to_string()))?;
            Ok(decision)
        })
        .await?;
    }
    Ok(())
}

fn resolve_vault_check_target(
    paths: &RuntimePaths,
    isolated: bool,
) -> Result<(PathBuf, RuntimeKeyProvider)> {
    if paths.vault.exists() {
        return Ok((paths.vault.clone(), RuntimeKeyProvider::from_env()?));
    }
    if let Some(ref legacy) = paths.legacy_aisw_v3_vault {
        let kp = if isolated {
            RuntimeKeyProvider::from_env()?
        } else {
            RuntimeKeyProvider::Keyring(KeyringKeyProvider::new(
                crypto::LEGACY_AISW_KEYRING_SERVICE,
                crypto::KEYRING_USER,
            ))
        };
        return Ok((legacy.clone(), kp));
    }
    if let Some(ref legacy) = paths.legacy_v3_vault {
        let kp = if isolated {
            RuntimeKeyProvider::from_env()?
        } else {
            RuntimeKeyProvider::Keyring(KeyringKeyProvider::new(
                crypto::LEGACY_KEYRING_SERVICE,
                crypto::KEYRING_USER,
            ))
        };
        return Ok((legacy.clone(), kp));
    }
    if let Some(ref legacy) = paths.legacy_vault {
        return Ok((legacy.clone(), RuntimeKeyProvider::from_env()?));
    }
    Ok((paths.vault.clone(), RuntimeKeyProvider::from_env()?))
}

fn check_vault_integrity<K: KeyProvider>(vault: &VaultStore<K>) -> Result<VaultIntegrity> {
    let integrity = vault.try_check_integrity()?;
    if let VaultIntegrity::Corrupt { reason } = integrity {
        return Err(AppError::VaultCorrupt(reason).into());
    }
    Ok(integrity)
}

fn cmd_vault_check(cli: &Cli, paths: &RuntimePaths) -> Result<()> {
    let (target_path, key_provider) = resolve_vault_check_target(paths, is_isolated_mode())?;
    let mut display_paths = paths.clone();
    display_paths.vault.clone_from(&target_path);
    let vault = VaultStore::new(target_path, key_provider);
    let integrity = check_vault_integrity(&vault)?;
    output::render_vault_check(cli, &display_paths, &integrity)
}

async fn cmd_update(cli: &Cli, paths: &RuntimePaths) -> Result<()> {
    let endpoints = UpdateEndpoints::try_from_env_or_default()?;
    let result = check_and_cache_update(&endpoints, paths).await?;
    output::render_update(cli, &result)
}

async fn check_and_cache_update(
    endpoints: &UpdateEndpoints,
    paths: &RuntimePaths,
) -> Result<UpdateCheckResult> {
    let http = HttpClient::new()?;
    let install_method = detect_current_install_method();
    let result = check_for_update(
        &http,
        endpoints,
        env!("CARGO_PKG_VERSION"),
        install_method,
        Utc::now(),
    )
    .await?;

    let cache = UpdateCache::with_default_ttl(paths.update_cache.clone());
    if let Err(err) = cache.write(&result) {
        tracing::warn!(
            path = %cache.path().display(),
            error = %err,
            "failed to persist update check cache"
        );
    }
    Ok(result)
}

/// Returns the newest released version when this one is older, asking GitHub at most once a day.
///
/// `None` as well when checks are turned off or GitHub cannot be reached.
pub(super) async fn newer_version(
    endpoints: &UpdateEndpoints,
    paths: &RuntimePaths,
) -> Option<String> {
    if is_update_check_disabled(std::env::var(ENV_NO_UPDATE_CHECK).ok().as_deref()) {
        return None;
    }
    let cache = UpdateCache::with_default_ttl(paths.update_cache.clone());
    let result = match cache.read_fresh(Utc::now()) {
        Some(cached) => cached,
        None => check_and_cache_update(endpoints, paths)
            .await
            .inspect_err(|err| tracing::debug!(error = %err, "update check failed"))
            .ok()?,
    };
    result
        .is_update_available_for(env!("CARGO_PKG_VERSION"))
        .then_some(result.latest_version)
}

fn maybe_print_update_hint(cli: &Cli, paths: &RuntimePaths) {
    if cli.silent || cli.effective_format() == OutputFormat::Json {
        return;
    }
    if is_update_check_disabled(std::env::var(ENV_NO_UPDATE_CHECK).ok().as_deref()) {
        return;
    }
    let cache = UpdateCache::with_default_ttl(paths.update_cache.clone());
    let running_version = env!("CARGO_PKG_VERSION");
    if let Some(cached) = cache.read_fresh(Utc::now())
        && cached.is_update_available_for(running_version)
    {
        output::render_update_hint(&cached, running_version);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use chrono::Duration;
    use tempfile::TempDir;

    use super::*;
    use crate::infra::crypto::{InMemoryKeyProvider, MasterKey};

    fn make_record(
        provider: ProviderKind,
        id: &str,
        access: Option<&str>,
        refresh: Option<&str>,
        expiry: Option<chrono::DateTime<Utc>>,
    ) -> AccountRecord {
        let mut extra = serde_json::Map::new();
        if provider == ProviderKind::Agy {
            extra.insert("unified".to_owned(), serde_json::json!(true));
        }
        AccountRecord {
            id: AccountId::parse(id).expect("valid id"),
            provider,
            display_name: None,
            source: AccountSource::Oauth,
            envelope: CredentialEnvelope {
                access_token: access.map(|s| SecretString::from(s.to_owned())),
                refresh_token: refresh.map(|s| SecretString::from(s.to_owned())),
                id_token: None,
                expiry,
                extra,
            },
            last_updated: Utc::now(),
        }
    }

    #[test]
    fn select_next_account_short_circuits_and_skips_needs_reauth() {
        let now = Utc::now();
        let future = now + Duration::hours(1);
        let past = now - Duration::hours(1);

        assert!(select_next_account(&[], None, now).is_err());

        let single = vec![make_record(
            ProviderKind::Agy,
            "only@example.com",
            Some("a"),
            Some("r"),
            Some(future),
        )];
        assert_eq!(
            select_next_account(&single, Some(&single[0].id), now).expect("single"),
            NextSelection::AlreadyOnlyAccount(single[0].id.clone())
        );

        let mixed = vec![
            make_record(
                ProviderKind::Agy,
                "a@example.com",
                Some("a"),
                Some("r"),
                Some(future),
            ),
            make_record(
                ProviderKind::Agy,
                "dead@example.com",
                Some("expired"),
                None,
                Some(past),
            ),
            make_record(
                ProviderKind::Agy,
                "c@example.com",
                Some("c"),
                Some("r"),
                Some(future),
            ),
        ];
        assert_eq!(
            select_next_account(&mixed, Some(&mixed[0].id), now).expect("skip dead"),
            NextSelection::SwitchTo(mixed[2].id.clone())
        );

        let all_dead = vec![
            make_record(
                ProviderKind::Agy,
                "dead1@example.com",
                Some("e"),
                None,
                Some(past),
            ),
            make_record(
                ProviderKind::Agy,
                "dead2@example.com",
                Some("e"),
                None,
                Some(past),
            ),
        ];
        assert!(matches!(
            select_next_account(&all_dead, None, now),
            Err(AppError::AuthRequired(_))
        ));
    }

    #[test]
    fn import_active_session_supports_claude_and_errors_when_missing() {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let creds_path = dir.path().join(".credentials.json");
        let claude_json_path = dir.path().join(".claude.json");
        let store = ClaudeCredentialStore::with_paths(creds_path.clone(), claude_json_path.clone());
        let now = Utc::now();

        assert!(matches!(
            import_active_session(&vault, &store, ProviderKind::Claude, now),
            Err(AppError::NotFound(_))
        ));

        let future_ms = (now + Duration::hours(2)).timestamp_millis();
        std::fs::write(
            &creds_path,
            serde_json::json!({
                "claudeAiOauth": {
                    "accessToken": "sk-ant-test",
                    "refreshToken": "sk-ant-rt",
                    "expiresAt": future_ms
                }
            })
            .to_string(),
        )
        .expect("write creds");
        std::fs::write(
            &claude_json_path,
            serde_json::json!({
                "oauthAccount": {
                    "emailAddress": "claude.user@example.com",
                    "displayName": "Claude Dev"
                }
            })
            .to_string(),
        )
        .expect("write claude.json");

        let imported = import_active_session(&vault, &store, ProviderKind::Claude, now)
            .expect("import active claude session");
        assert_eq!(imported.as_str(), "claude.user@example.com");
        let stored = vault
            .find(ProviderKind::Claude, &imported)
            .expect("find")
            .expect("record exists");
        assert_eq!(stored.display_name.as_deref(), Some("Claude Dev"));
    }

    #[test]
    fn auto_capture_with_store_imports_missing_account_and_derives_display_name() {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let creds_path = dir.path().join(".credentials.json");
        let claude_json_path = dir.path().join(".claude.json");
        let store = ClaudeCredentialStore::with_paths(creds_path.clone(), claude_json_path.clone());
        let now = Utc::now();
        let future_ms = (now + Duration::hours(2)).timestamp_millis();

        std::fs::write(
            &creds_path,
            serde_json::json!({
                "claudeAiOauth": {
                    "accessToken": "sk-ant-auto",
                    "refreshToken": "sk-ant-auto-rt",
                    "expiresAt": future_ms
                }
            })
            .to_string(),
        )
        .expect("write creds");
        std::fs::write(
            &claude_json_path,
            serde_json::json!({
                "oauthAccount": {
                    "emailAddress": "auto@example.com",
                    "displayName": "Auto User"
                }
            })
            .to_string(),
        )
        .expect("write claude.json");

        let captured = auto_capture_with_store(ProviderKind::Claude, &store, &vault, false, now)
            .expect("auto-capture")
            .expect("should capture");
        assert_eq!(captured.as_str(), "auto@example.com");

        let records = vault.list(ProviderKind::Claude).expect("list");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].source, AccountSource::Cli);
        assert_eq!(records[0].display_name.as_deref(), Some("Auto User"));
    }

    #[test]
    fn auto_capture_with_store_does_not_duplicate_existing_account() {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let creds_path = dir.path().join(".credentials.json");
        let claude_json_path = dir.path().join(".claude.json");
        let store = ClaudeCredentialStore::with_paths(creds_path.clone(), claude_json_path.clone());
        let now = Utc::now();
        let fresher_expiry = now + Duration::hours(2);

        vault
            .upsert(make_record(
                ProviderKind::Claude,
                "existing@example.com",
                Some("existing-at"),
                Some("existing-rt"),
                Some(now + Duration::hours(1)),
            ))
            .expect("upsert existing");

        std::fs::write(
            &creds_path,
            serde_json::json!({
                "claudeAiOauth": {
                    "accessToken": "sk-ant-new",
                    "refreshToken": "sk-ant-new-rt",
                    "expiresAt": fresher_expiry.timestamp_millis()
                }
            })
            .to_string(),
        )
        .expect("write creds");
        std::fs::write(
            &claude_json_path,
            serde_json::json!({
                "oauthAccount": {
                    "emailAddress": "existing@example.com",
                    "displayName": "Synced User"
                }
            })
            .to_string(),
        )
        .expect("write claude.json");

        let captured = auto_capture_with_store(ProviderKind::Claude, &store, &vault, false, now)
            .expect("auto-capture")
            .expect("fresher active token should merge into existing record");
        assert_eq!(captured.as_str(), "existing@example.com");

        let records = vault.list(ProviderKind::Claude).expect("list");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].source, AccountSource::Oauth);
        assert_eq!(records[0].display_name.as_deref(), Some("Synced User"));
        assert_eq!(
            records[0]
                .envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("sk-ant-new")
        );
        assert_eq!(
            records[0]
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("sk-ant-new-rt")
        );
        assert_eq!(
            records[0].envelope.expiry.map(|d| d.timestamp_millis()),
            Some(fresher_expiry.timestamp_millis())
        );

        let before_repeat = std::fs::read(vault.path()).expect("read vault");
        let before_bak = std::fs::read(vault.backup_path()).expect("read bak");
        let repeated = auto_capture_with_store(
            ProviderKind::Claude,
            &store,
            &vault,
            false,
            now + Duration::minutes(1),
        )
        .expect("repeat auto-capture");
        assert!(repeated.is_none());
        assert_eq!(
            std::fs::read(vault.path()).expect("read vault"),
            before_repeat
        );
        assert_eq!(
            std::fs::read(vault.backup_path()).expect("read bak"),
            before_bak
        );
    }

    struct MockSingleStore {
        active: Option<crate::core::ActiveCredential>,
    }

    impl CredentialStore for MockSingleStore {
        fn read_active(
            &self,
            _provider: ProviderKind,
        ) -> Result<Option<crate::core::ActiveCredential>, AppError> {
            Ok(self.active.clone())
        }

        fn write_active(
            &self,
            _provider: ProviderKind,
            _account_id: &AccountId,
            _envelope: &CredentialEnvelope,
        ) -> Result<(), AppError> {
            Ok(())
        }
    }

    #[test]
    fn auto_capture_with_store_syncs_fresher_agy_unified_token_without_duplicating() {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let now = Utc::now();
        let id = AccountId::parse("agy.user@example.com").expect("valid id");
        let fresher_expiry = now + Duration::hours(1);

        vault
            .upsert(AccountRecord {
                id: id.clone(),
                provider: ProviderKind::Agy,
                display_name: None,
                source: AccountSource::Cli,
                envelope: CredentialEnvelope {
                    access_token: Some(SecretString::from("legacy-at")),
                    refresh_token: Some(SecretString::from("legacy-rt")),
                    id_token: Some(SecretString::from("legacy-jwt")),
                    expiry: Some(now - Duration::minutes(10)),
                    extra: serde_json::Map::new(),
                },
                last_updated: now - Duration::hours(1),
            })
            .expect("upsert legacy agy");

        let mut unified_extra = serde_json::Map::new();
        unified_extra.insert("unified".to_owned(), serde_json::json!(true));
        let store = MockSingleStore {
            active: Some(crate::core::ActiveCredential {
                account_id: Some(id.clone()),
                envelope: CredentialEnvelope {
                    access_token: Some(SecretString::from("unified-at")),
                    refresh_token: Some(SecretString::from("unified-rt")),
                    id_token: None,
                    expiry: Some(fresher_expiry),
                    extra: unified_extra,
                },
            }),
        };

        let captured = auto_capture_with_store(ProviderKind::Agy, &store, &vault, false, now)
            .expect("auto-capture agy")
            .expect("should sync unified token");
        assert_eq!(captured, id);

        let records = vault.list(ProviderKind::Agy).expect("list agy");
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0]
                .envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("unified-at")
        );
        assert_eq!(
            records[0]
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("unified-rt")
        );
        assert!(records[0].envelope.id_token.is_none());
        assert_eq!(
            records[0].envelope.extra.get("unified"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(records[0].envelope.expiry, Some(fresher_expiry));

        let repeated = auto_capture_with_store(
            ProviderKind::Agy,
            &store,
            &vault,
            false,
            now + Duration::minutes(1),
        )
        .expect("repeat auto-capture agy");
        assert!(repeated.is_none());
    }

    #[test]
    fn auto_capture_with_store_does_not_regress_fresher_claude_vault_token() {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let creds_path = dir.path().join(".credentials.json");
        let claude_json_path = dir.path().join(".claude.json");
        let claude_store =
            ClaudeCredentialStore::with_paths(creds_path.clone(), claude_json_path.clone());
        let now = Utc::now();
        let fresh_expiry = now + Duration::hours(2);
        let older_expiry = now + Duration::minutes(30);

        vault
            .upsert(make_record(
                ProviderKind::Claude,
                "claude@example.com",
                Some("fresh-at"),
                Some("fresh-rt"),
                Some(fresh_expiry),
            ))
            .expect("upsert fresh claude");
        std::fs::write(
            &creds_path,
            serde_json::json!({
                "claudeAiOauth": {
                    "accessToken": "older-at",
                    "refreshToken": "older-rt",
                    "expiresAt": older_expiry.timestamp_millis()
                }
            })
            .to_string(),
        )
        .expect("write older claude creds");
        std::fs::write(
            &claude_json_path,
            serde_json::json!({
                "oauthAccount": { "emailAddress": "claude@example.com" }
            })
            .to_string(),
        )
        .expect("write claude.json");

        let captured =
            auto_capture_with_store(ProviderKind::Claude, &claude_store, &vault, false, now)
                .expect("claude auto-capture");
        assert!(captured.is_none());
        let stored = vault
            .find(
                ProviderKind::Claude,
                &AccountId::parse("claude@example.com").expect("valid id"),
            )
            .expect("find claude")
            .expect("claude present");
        assert_eq!(
            stored
                .envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("fresh-at")
        );
        assert_eq!(
            stored
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("fresh-rt")
        );
        assert_eq!(stored.envelope.expiry, Some(fresh_expiry));
    }

    #[test]
    fn auto_capture_with_store_does_not_regress_fresher_agy_vault_token() {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let now = Utc::now();
        let fresh_expiry = now + Duration::hours(2);
        let older_expiry = now + Duration::minutes(30);
        let agy_id = AccountId::parse("agy@example.com").expect("valid id");

        let mut unified_extra = serde_json::Map::new();
        unified_extra.insert("unified".to_owned(), serde_json::json!(true));
        vault
            .upsert(AccountRecord {
                id: agy_id.clone(),
                provider: ProviderKind::Agy,
                display_name: None,
                source: AccountSource::Cli,
                envelope: CredentialEnvelope {
                    access_token: Some(SecretString::from("fresh-at")),
                    refresh_token: Some(SecretString::from("fresh-rt")),
                    id_token: None,
                    expiry: Some(fresh_expiry),
                    extra: unified_extra,
                },
                last_updated: now,
            })
            .expect("upsert fresh agy");

        let agy_store = MockSingleStore {
            active: Some(crate::core::ActiveCredential {
                account_id: Some(agy_id.clone()),
                envelope: CredentialEnvelope {
                    access_token: Some(SecretString::from("older-at")),
                    refresh_token: Some(SecretString::from("older-rt")),
                    id_token: Some(SecretString::from("older-jwt")),
                    expiry: Some(older_expiry),
                    extra: serde_json::Map::new(),
                },
            }),
        };

        let captured = auto_capture_with_store(ProviderKind::Agy, &agy_store, &vault, false, now)
            .expect("agy auto-capture");
        assert!(captured.is_none());
        let stored = vault
            .find(ProviderKind::Agy, &agy_id)
            .expect("find agy")
            .expect("agy present");
        assert_eq!(
            stored
                .envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("fresh-at")
        );
        assert_eq!(
            stored
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("fresh-rt")
        );
        assert!(stored.envelope.id_token.is_none());
        assert_eq!(
            stored.envelope.extra.get("unified"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(stored.envelope.expiry, Some(fresh_expiry));
    }

    #[test]
    fn auto_capture_with_store_is_noop_when_isolated() {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let creds_path = dir.path().join(".credentials.json");
        let claude_json_path = dir.path().join(".claude.json");
        let store = ClaudeCredentialStore::with_paths(creds_path.clone(), claude_json_path.clone());
        let now = Utc::now();

        std::fs::write(
            &creds_path,
            serde_json::json!({
                "claudeAiOauth": {
                    "accessToken": "sk-ant-iso",
                    "refreshToken": "sk-ant-iso-rt",
                    "expiresAt": (now + Duration::hours(2)).timestamp_millis()
                }
            })
            .to_string(),
        )
        .expect("write creds");
        std::fs::write(
            &claude_json_path,
            serde_json::json!({
                "oauthAccount": { "emailAddress": "iso@example.com" }
            })
            .to_string(),
        )
        .expect("write claude.json");

        let captured = auto_capture_with_store(ProviderKind::Claude, &store, &vault, true, now)
            .expect("auto-capture isolated");
        assert!(captured.is_none());
        assert!(!vault.path().exists());
    }

    #[test]
    fn auto_capture_with_store_migrates_claude_uuid_placeholder_to_email() {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let creds_path = dir.path().join(".credentials.json");
        let claude_json_path = dir.path().join(".claude.json");
        let store = ClaudeCredentialStore::with_paths(creds_path.clone(), claude_json_path.clone());
        let now = Utc::now();
        let later = now + Duration::minutes(5);
        let uuid = "12345678-abcd-ef01-2345-6789abcdef01";

        // Seed an unrelated Claude UUID account that must remain untouched.
        let other_uuid = "00000000-0000-0000-0000-000000000000";
        vault
            .upsert(make_record(
                ProviderKind::Claude,
                &format!("claude-{other_uuid}"),
                Some("other-at"),
                Some("other-rt"),
                Some(now + Duration::hours(1)),
            ))
            .expect("upsert unrelated uuid");

        // Initial capture before `.claude.json` has `emailAddress`.
        std::fs::write(
            &creds_path,
            serde_json::json!({
                "claudeAiOauth": {
                    "accessToken": "sk-ant-old",
                    "refreshToken": "sk-ant-old-rt",
                    "expiresAt": (now + Duration::hours(1)).timestamp_millis(),
                    "accountUuid": uuid
                }
            })
            .to_string(),
        )
        .expect("write initial creds");

        let first = auto_capture_with_store(ProviderKind::Claude, &store, &vault, false, now)
            .expect("first capture")
            .expect("should capture placeholder");
        assert_eq!(first.as_str(), format!("claude-{uuid}"));

        // Later `.claude.json` gains `emailAddress` for the same `accountUuid`.
        std::fs::write(
            &creds_path,
            serde_json::json!({
                "claudeAiOauth": {
                    "accessToken": "sk-ant-fresh",
                    "refreshToken": "sk-ant-fresh-rt",
                    "expiresAt": (later + Duration::hours(2)).timestamp_millis(),
                    "accountUuid": uuid
                }
            })
            .to_string(),
        )
        .expect("write refreshed creds");
        std::fs::write(
            &claude_json_path,
            serde_json::json!({
                "oauthAccount": {
                    "emailAddress": "migrated@example.com",
                    "displayName": "Migrated User",
                    "accountUuid": uuid
                }
            })
            .to_string(),
        )
        .expect("write claude.json");

        let second = auto_capture_with_store(ProviderKind::Claude, &store, &vault, false, later)
            .expect("second capture")
            .expect("should migrate placeholder to email");
        assert_eq!(second.as_str(), "migrated@example.com");

        let records = vault.list(ProviderKind::Claude).expect("list");
        assert_eq!(records.len(), 2);
        assert!(
            records
                .iter()
                .all(|r| r.id.as_str() != format!("claude-{uuid}"))
        );
        assert!(
            records
                .iter()
                .any(|r| r.id.as_str() == format!("claude-{other_uuid}"))
        );
        let migrated = records
            .iter()
            .find(|r| r.id.as_str() == "migrated@example.com")
            .expect("migrated email record present");
        assert_eq!(migrated.display_name.as_deref(), Some("Migrated User"));
        assert_eq!(migrated.last_updated, later);
        assert_eq!(
            migrated
                .envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("sk-ant-fresh")
        );
    }

    #[test]
    fn auto_capture_with_store_deduplicates_when_uuid_lives_only_in_oauth_account() {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let creds_path = dir.path().join(".credentials.json");
        let claude_json_path = dir.path().join(".claude.json");
        let store = ClaudeCredentialStore::with_paths(creds_path.clone(), claude_json_path.clone());
        let now = Utc::now();
        let uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

        vault
            .upsert(make_record(
                ProviderKind::Claude,
                &format!("claude-{uuid}"),
                Some("placeholder-at"),
                Some("placeholder-rt"),
                Some(now + Duration::hours(1)),
            ))
            .expect("upsert placeholder");

        std::fs::write(
            &creds_path,
            serde_json::json!({
                "claudeAiOauth": {
                    "accessToken": "sk-ant-meta",
                    "refreshToken": "sk-ant-meta-rt",
                    "expiresAt": (now + Duration::hours(2)).timestamp_millis()
                }
            })
            .to_string(),
        )
        .expect("write creds");
        std::fs::write(
            &claude_json_path,
            serde_json::json!({
                "oauthAccount": {
                    "emailAddress": "meta@example.com",
                    "accountUuid": uuid
                }
            })
            .to_string(),
        )
        .expect("write claude.json");

        let captured = auto_capture_with_store(ProviderKind::Claude, &store, &vault, false, now)
            .expect("auto-capture")
            .expect("should migrate");
        assert_eq!(captured.as_str(), "meta@example.com");

        let records = vault.list(ProviderKind::Claude).expect("list");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].id.as_str(), "meta@example.com");
    }

    async fn spawn_mock_http(
        status: u16,
        body: &'static str,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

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
    async fn active_oauth_guard_report_honors_fresh_cache_and_429_fallback() {
        use std::sync::atomic::Ordering;

        use crate::core::{QuotaBucket, QuotaGroup, QuotaWindow};

        let dir = TempDir::new().expect("tempdir");
        let cache = Arc::new(QuotaCache::new(
            dir.path().join("quota_cache.json"),
            std::time::Duration::from_secs(300),
        ));
        let now = Utc::now();
        let rec = make_record(
            ProviderKind::Claude,
            "guard@example.com",
            Some("tok-guard-secret"),
            None,
            Some(now + Duration::hours(1)),
        );
        let seed_report = QuotaReport {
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
                    0.8,
                    None,
                    None,
                )],
            }],
            fetched_at: now,
        };
        cache.insert(seed_report, now).expect("seed cache");

        // 1. Fresh cache hit must skip HTTP entirely (0 hits).
        let (ok_url, ok_hits) = spawn_mock_http(
            200,
            r#"{"five_hour":{"utilization":60.0,"resets_at":null}}"#,
        )
        .await;
        let ok_client =
            OAuthQuotaClient::with_base_url(ProviderKind::Claude, &ok_url).expect("client");
        let fresh = fetch_active_oauth_guard_report(
            ProviderKind::Claude,
            &cache,
            &rec.id,
            std::slice::from_ref(&rec),
            Some(&ok_client),
            now,
        )
        .await
        .expect("fresh cache report");
        assert_eq!(ok_hits.load(Ordering::SeqCst), 0);
        assert!((fresh.groups[0].buckets[0].remaining_pct - 80.0).abs() < 0.01);

        // 2. Stale cache triggers live HTTP fetch and updates cache.
        let later = now + Duration::seconds(301);
        let live = fetch_active_oauth_guard_report(
            ProviderKind::Claude,
            &cache,
            &rec.id,
            std::slice::from_ref(&rec),
            Some(&ok_client),
            later,
        )
        .await
        .expect("live report after ttl");
        assert_eq!(ok_hits.load(Ordering::SeqCst), 1);
        assert!((live.groups[0].buckets[0].remaining_pct - 40.0).abs() < 0.01);

        // 3. HTTP 429 on stale cache preserves and returns previous cached quota.
        let (rl_url, rl_hits) = spawn_mock_http(429, "{}").await;
        let rl_client =
            OAuthQuotaClient::with_base_url(ProviderKind::Claude, &rl_url).expect("rl client");
        let even_later = later + Duration::seconds(301);
        let fallback = fetch_active_oauth_guard_report(
            ProviderKind::Claude,
            &cache,
            &rec.id,
            std::slice::from_ref(&rec),
            Some(&rl_client),
            even_later,
        )
        .await
        .expect("fallback to stale cache on 429");
        assert_eq!(rl_hits.load(Ordering::SeqCst), 1);
        assert!((fallback.groups[0].buckets[0].remaining_pct - 40.0).abs() < 0.01);
    }

    #[tokio::test]
    async fn active_oauth_guard_report_propagates_auth_required_and_real_errors() {
        use crate::core::{QuotaBucket, QuotaGroup, QuotaWindow};

        let dir = TempDir::new().expect("tempdir");
        let cache = Arc::new(QuotaCache::new(
            dir.path().join("quota_cache.json"),
            std::time::Duration::from_secs(300),
        ));
        let now = Utc::now();
        let rec = make_record(
            ProviderKind::Claude,
            "auth@example.com",
            Some("expired-secret-token"),
            None,
            Some(now + Duration::hours(1)),
        );

        // 1. Without stale cache, HTTP 429 returns real Transient error (never fabricated Unsupported).
        let (rl_url, _) = spawn_mock_http(429, "{}").await;
        let rl_client =
            OAuthQuotaClient::with_base_url(ProviderKind::Claude, &rl_url).expect("rl client");
        let err = fetch_active_oauth_guard_report(
            ProviderKind::Claude,
            &cache,
            &rec.id,
            std::slice::from_ref(&rec),
            Some(&rl_client),
            now,
        )
        .await
        .expect_err("429 without cache must return Transient");
        assert!(
            matches!(err.downcast_ref::<AppError>(), Some(AppError::Transient(_))),
            "expected AppError::Transient, got {err:?}"
        );

        // 2. Even WITH stale cache present, HTTP 401/403 must propagate AuthRequired immediately.
        cache
            .insert(
                QuotaReport {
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
                            0.9,
                            None,
                            None,
                        )],
                    }],
                    fetched_at: now - Duration::hours(1),
                },
                now - Duration::hours(1),
            )
            .expect("seed stale cache");

        let (auth_url, _) = spawn_mock_http(401, r#"{"error":"unauthorized"}"#).await;
        let auth_client =
            OAuthQuotaClient::with_base_url(ProviderKind::Claude, &auth_url).expect("auth client");
        let err = fetch_active_oauth_guard_report(
            ProviderKind::Claude,
            &cache,
            &rec.id,
            std::slice::from_ref(&rec),
            Some(&auth_client),
            now,
        )
        .await
        .expect_err("401 must propagate AuthRequired instead of stale cache");
        assert!(
            matches!(
                err.downcast_ref::<AppError>(),
                Some(AppError::AuthRequired(_))
            ),
            "expected AppError::AuthRequired, got {err:?}"
        );
    }

    struct CaptureMockStore {
        active: std::sync::Mutex<Option<crate::core::ActiveCredential>>,
    }

    impl CredentialStore for CaptureMockStore {
        fn read_active(
            &self,
            _provider: ProviderKind,
        ) -> Result<Option<crate::core::ActiveCredential>, AppError> {
            Ok(self.active.lock().expect("lock").clone())
        }

        fn write_active(
            &self,
            _provider: ProviderKind,
            account_id: &AccountId,
            envelope: &CredentialEnvelope,
        ) -> Result<(), AppError> {
            *self.active.lock().expect("lock") = Some(crate::core::ActiveCredential {
                account_id: Some(account_id.clone()),
                envelope: envelope.clone(),
            });
            Ok(())
        }
    }

    #[test]
    fn recover_stale_inspect_swap_captures_active_and_restores_original() {
        use crate::core::guard::InspectSwapMarker;

        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let now = Utc::now();
        let orig = make_record(
            ProviderKind::Agy,
            "orig@example.com",
            Some("orig-at"),
            Some("orig-rt"),
            Some(now + Duration::hours(2)),
        );
        let crashed = make_record(
            ProviderKind::Agy,
            "crashed@example.com",
            Some("crashed-old-at"),
            Some("crashed-old-rt"),
            Some(now + Duration::hours(1)),
        );
        vault.upsert(orig.clone()).expect("upsert orig");
        vault.upsert(crashed.clone()).expect("upsert crashed");

        let marker_path = dir.path().join("inspect_swap.json");
        let stale_marker = InspectSwapMarker {
            owner_pid: 999_999_999,
            original_account: orig.id.clone(),
            inspecting_account: crashed.id.clone(),
            started_at: now - Duration::minutes(10),
            user_switched_to: None,
        };
        std::fs::write(
            &marker_path,
            serde_json::to_vec(&stale_marker).expect("serialize"),
        )
        .expect("write stale marker");

        let store = CaptureMockStore {
            active: std::sync::Mutex::new(Some(crate::core::ActiveCredential {
                account_id: Some(crashed.id.clone()),
                envelope: CredentialEnvelope {
                    access_token: Some(SecretString::from("crashed-rotated-at")),
                    refresh_token: Some(SecretString::from("crashed-rotated-rt")),
                    id_token: None,
                    expiry: Some(now + Duration::hours(3)),
                    extra: serde_json::Map::from_iter([("unified".to_owned(), true.into())]),
                },
            })),
        };
        let coord = InspectSwapCoordinator::new(marker_path);
        let lock_path = dir.path().join("switch-agy.lock");

        let recovered = recover_stale_inspect_swap_with_store(
            ProviderKind::Agy,
            &coord,
            &vault,
            &store,
            &lock_path,
            now,
        )
        .expect("recover succeeds");
        assert_eq!(recovered, Some(orig.id.clone()));
        assert!(!coord.path().exists());

        // Crashed inspected account's rotated tokens must be captured.
        let saved_crashed = vault
            .find(ProviderKind::Agy, &crashed.id)
            .expect("find crashed")
            .expect("crashed present");
        assert_eq!(
            saved_crashed
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("crashed-rotated-rt")
        );

        // Original account must be restored as active.
        let active = store
            .read_active(ProviderKind::Agy)
            .expect("read active")
            .expect("active present");
        assert_eq!(active.account_id, Some(orig.id));
    }

    #[test]
    fn remove_account_and_cache_clears_both_stores() {
        use crate::core::{QuotaBucket, QuotaGroup, QuotaWindow};

        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let cache = QuotaCache::new(
            dir.path().join("quota_cache.json"),
            std::time::Duration::from_secs(300),
        );
        let now = Utc::now();
        let victim = make_record(
            ProviderKind::Agy,
            "victim@example.com",
            Some("at"),
            Some("rt"),
            Some(now + Duration::hours(1)),
        );
        let keeper = make_record(
            ProviderKind::Agy,
            "keeper@example.com",
            Some("at2"),
            Some("rt2"),
            Some(now + Duration::hours(1)),
        );
        vault.upsert(victim.clone()).expect("upsert victim");
        vault.upsert(keeper.clone()).expect("upsert keeper");

        let make_rep = |id: &AccountId| QuotaReport {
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
                    0.5,
                    None,
                    None,
                )],
            }],
            fetched_at: now,
        };
        cache
            .insert(make_rep(&victim.id), now)
            .expect("cache victim");
        cache
            .insert(make_rep(&keeper.id), now)
            .expect("cache keeper");

        remove_account_and_cache(&vault, &cache, ProviderKind::Agy, &victim.id)
            .expect("remove succeeds");
        assert!(
            vault
                .find(ProviderKind::Agy, &victim.id)
                .expect("find")
                .is_none()
        );
        assert!(cache.get_stale(ProviderKind::Agy, &victim.id).is_none());
        assert!(
            vault
                .find(ProviderKind::Agy, &keeper.id)
                .expect("find")
                .is_some()
        );
        assert!(cache.get_stale(ProviderKind::Agy, &keeper.id).is_some());
    }

    #[test]
    fn resolve_vault_check_target_prefers_current_then_legacy_v3_then_v2() {
        let dir = TempDir::new().expect("tempdir");
        let default_vault = dir.path().join("tokshift").join("vault.v3.enc");
        let legacy_aisw = dir.path().join("aisw").join("vault.v3.enc");
        let legacy_v3 = dir.path().join("agy-switch").join("vault.v3.enc");
        let legacy_v2 = dir.path().join("accounts.json");

        let base_paths = RuntimePaths {
            vault: default_vault.clone(),
            legacy_aisw_v3_vault: Some(legacy_aisw.clone()),
            legacy_v3_vault: Some(legacy_v3.clone()),
            legacy_vault: Some(legacy_v2.clone()),
            config: dir.path().join("config.toml"),
            cache: dir.path().join("cache.json"),
            legacy_caches: Vec::new(),
            event: dir.path().join("event.json"),
            update_cache: dir.path().join("update.json"),
        };

        // 1. Prefers legacy_aisw_v3_vault when primary does not exist.
        let (path, _) = resolve_vault_check_target(&base_paths, false).expect("aisw v3");
        assert_eq!(path, legacy_aisw);

        // 2. Falls back to legacy_v3_vault when aisw v3 is absent.
        let mut p = base_paths.clone();
        p.legacy_aisw_v3_vault = None;
        let (path, _) = resolve_vault_check_target(&p, false).expect("agy-switch v3");
        assert_eq!(path, legacy_v3);

        // 3. Falls back to legacy_vault (v2).
        p.legacy_v3_vault = None;
        let (path, _) = resolve_vault_check_target(&p, false).expect("v2");
        assert_eq!(path, legacy_v2);

        // 4. Prefers primary vault once it exists.
        std::fs::create_dir_all(default_vault.parent().expect("parent")).expect("mkdir");
        std::fs::write(&default_vault, b"placeholder").expect("write vault");
        let (path, _) = resolve_vault_check_target(&base_paths, false).expect("primary");
        assert_eq!(path, default_vault);
    }

    #[test]
    fn apply_hidden_prompt_key_ignores_ctrl_and_alt_modifiers() {
        use ratatui::crossterm::event::{
            KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers,
        };

        let make_key = |code, modifiers| KeyEvent {
            code,
            modifiers,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        };

        let mut buf = Zeroizing::new(String::new());
        assert!(
            !apply_hidden_prompt_key(&mut buf, make_key(KeyCode::Char('a'), KeyModifiers::NONE))
                .expect("a")
        );
        assert!(
            !apply_hidden_prompt_key(&mut buf, make_key(KeyCode::Char('B'), KeyModifiers::SHIFT))
                .expect("B")
        );
        // Ctrl and Alt modified chars must be ignored.
        assert!(
            !apply_hidden_prompt_key(
                &mut buf,
                make_key(KeyCode::Char('v'), KeyModifiers::CONTROL)
            )
            .expect("ctrl+v")
        );
        assert!(
            !apply_hidden_prompt_key(&mut buf, make_key(KeyCode::Char('x'), KeyModifiers::ALT))
                .expect("alt+x")
        );
        assert_eq!(buf.as_str(), "aB");

        assert!(
            !apply_hidden_prompt_key(&mut buf, make_key(KeyCode::Backspace, KeyModifiers::NONE))
                .expect("bs")
        );
        assert_eq!(buf.as_str(), "a");

        // Release events must be ignored.
        let release = KeyEvent {
            code: KeyCode::Char('z'),
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Release,
            state: KeyEventState::NONE,
        };
        assert!(!apply_hidden_prompt_key(&mut buf, release).expect("release"));
        assert_eq!(buf.as_str(), "a");

        // Ctrl+C cancels input explicitly.
        assert!(matches!(
            apply_hidden_prompt_key(
                &mut buf,
                make_key(KeyCode::Char('c'), KeyModifiers::CONTROL)
            ),
            Err(AppError::InvalidInput(_))
        ));

        // Enter completes input.
        assert!(
            apply_hidden_prompt_key(&mut buf, make_key(KeyCode::Enter, KeyModifiers::NONE))
                .expect("enter")
        );
    }

    struct FailingKeyProvider;

    impl KeyProvider for FailingKeyProvider {
        fn load_key(&self) -> Result<Option<MasterKey>, AppError> {
            Err(AppError::Keyring("keyring locked".to_owned()))
        }

        fn get_or_create_key(&self) -> Result<MasterKey, AppError> {
            Err(AppError::Keyring("keyring locked".to_owned()))
        }
    }

    struct MissingKeyProvider;

    impl KeyProvider for MissingKeyProvider {
        fn load_key(&self) -> Result<Option<MasterKey>, AppError> {
            Ok(None)
        }

        fn get_or_create_key(&self) -> Result<MasterKey, AppError> {
            Err(AppError::Keyring("missing key".to_owned()))
        }
    }

    #[test]
    fn check_vault_integrity_propagates_keyring_errors_instead_of_corrupt() {
        let dir = TempDir::new().expect("tempdir");
        let vault_path = dir.path().join("vault.v3.enc");

        // Missing file reports NotInitialized even if the keyring fails.
        let missing = VaultStore::new(vault_path.clone(), FailingKeyProvider);
        assert_eq!(
            check_vault_integrity(&missing).expect("missing vault"),
            VaultIntegrity::NotInitialized
        );

        // Seed a valid encrypted v3 vault.
        let writer = VaultStore::new(
            vault_path.clone(),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        writer
            .upsert(make_record(
                ProviderKind::Agy,
                "alice@example.com",
                Some("at"),
                Some("rt"),
                Some(Utc::now() + Duration::hours(1)),
            ))
            .expect("seed vault");
        assert_eq!(
            check_vault_integrity(&writer).expect("healthy vault"),
            VaultIntegrity::Healthy { account_count: 1 }
        );

        // Locked keyring error propagates as AppError::Keyring, not VaultCorrupt.
        let locked = VaultStore::new(vault_path.clone(), FailingKeyProvider);
        let locked_err = check_vault_integrity(&locked).expect_err("locked keyring must error");
        assert!(
            matches!(
                locked_err.downcast_ref::<AppError>(),
                Some(AppError::Keyring(_))
            ),
            "expected AppError::Keyring, got {locked_err:?}"
        );
        assert_eq!(crate::cli::error_kind(&locked_err), "keyring");

        // Missing keyring key propagates as AppError::Keyring, not VaultCorrupt.
        let missing_key = VaultStore::new(vault_path, MissingKeyProvider);
        let missing_key_err =
            check_vault_integrity(&missing_key).expect_err("missing key must error");
        assert!(
            matches!(
                missing_key_err.downcast_ref::<AppError>(),
                Some(AppError::Keyring(_))
            ),
            "expected AppError::Keyring, got {missing_key_err:?}"
        );
        assert_eq!(crate::cli::error_kind(&missing_key_err), "keyring");

        // Genuine corrupt payload still maps to AppError::VaultCorrupt.
        let corrupt_path = dir.path().join("corrupt.v3.enc");
        std::fs::write(&corrupt_path, b"not valid json or vault").expect("write corrupt");
        let corrupt = VaultStore::new(
            corrupt_path,
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let corrupt_err = check_vault_integrity(&corrupt).expect_err("corrupt vault must error");
        assert!(
            matches!(
                corrupt_err.downcast_ref::<AppError>(),
                Some(AppError::VaultCorrupt(_))
            ),
            "expected AppError::VaultCorrupt, got {corrupt_err:?}"
        );
        assert_eq!(crate::cli::error_kind(&corrupt_err), "vaultCorrupt");
    }

    fn make_unified_agy_envelope(
        email: &str,
        access: &str,
        refresh: &str,
        expiry: chrono::DateTime<Utc>,
    ) -> CredentialEnvelope {
        let mut extra = serde_json::Map::new();
        extra.insert("unified".to_owned(), serde_json::json!(true));
        extra.insert("id_token_email".to_owned(), serde_json::json!(email));
        CredentialEnvelope {
            access_token: Some(SecretString::from(access.to_owned())),
            refresh_token: Some(SecretString::from(refresh.to_owned())),
            id_token: None,
            expiry: Some(expiry),
            extra,
        }
    }

    #[tokio::test]
    async fn capture_and_upsert_agy_native_login_captures_previous_and_upserts_unified_preserving_display_name()
     {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let now = Utc::now();
        let alice_id = AccountId::parse("alice@example.com").expect("alice id");
        let bob_id = AccountId::parse("bob@example.com").expect("bob id");

        vault
            .upsert(AccountRecord {
                id: alice_id.clone(),
                provider: ProviderKind::Agy,
                display_name: Some("Alice Primary".to_owned()),
                source: AccountSource::Cli,
                envelope: make_unified_agy_envelope(
                    "alice@example.com",
                    "alice-old-at",
                    "alice-old-rt",
                    now - Duration::minutes(10),
                ),
                last_updated: now - Duration::hours(1),
            })
            .expect("seed alice");
        vault
            .upsert(AccountRecord {
                id: bob_id.clone(),
                provider: ProviderKind::Agy,
                display_name: Some("Bob Work".to_owned()),
                source: AccountSource::Oauth,
                envelope: CredentialEnvelope {
                    access_token: Some(SecretString::from("bob-legacy-at")),
                    refresh_token: Some(SecretString::from("bob-legacy-rt")),
                    id_token: Some(SecretString::from("h.p.s")),
                    expiry: Some(now + Duration::hours(1)),
                    extra: serde_json::Map::new(),
                },
                last_updated: now - Duration::hours(2),
            })
            .expect("seed bob");

        let store = CaptureMockStore {
            active: std::sync::Mutex::new(Some(crate::core::ActiveCredential {
                account_id: Some(alice_id.clone()),
                envelope: make_unified_agy_envelope(
                    "alice@example.com",
                    "alice-rotated-at",
                    "alice-rotated-rt",
                    now + Duration::hours(1),
                ),
            })),
        };

        let added = capture_and_upsert_agy_native_login(&vault, &store, now, || async {
            *store.active.lock().expect("lock") = Some(crate::core::ActiveCredential {
                account_id: Some(bob_id.clone()),
                envelope: make_unified_agy_envelope(
                    "bob@example.com",
                    "bob-unified-at",
                    "bob-unified-rt",
                    now + Duration::hours(2),
                ),
            });
            Ok(())
        })
        .await
        .expect("native login upsert should succeed");

        assert_eq!(added, bob_id);

        let saved_alice = vault
            .find(ProviderKind::Agy, &alice_id)
            .expect("find alice")
            .expect("alice present");
        assert_eq!(
            saved_alice
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("alice-rotated-rt")
        );

        let saved_bob = vault
            .find(ProviderKind::Agy, &bob_id)
            .expect("find bob")
            .expect("bob present");
        assert_eq!(saved_bob.source, AccountSource::Cli);
        assert_eq!(saved_bob.display_name.as_deref(), Some("Bob Work"));
        assert!(is_unified_envelope(&saved_bob.envelope));
        assert_eq!(
            saved_bob
                .envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("bob-unified-at")
        );
        assert_eq!(
            saved_bob
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("bob-unified-rt")
        );
    }

    #[tokio::test]
    async fn capture_and_upsert_agy_native_login_restores_previous_on_error_and_missing_id() {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let now = Utc::now();
        let alice_id = AccountId::parse("alice@example.com").expect("alice id");
        let alice_env = make_unified_agy_envelope(
            "alice@example.com",
            "alice-at",
            "alice-rt",
            now + Duration::hours(1),
        );

        let store = CaptureMockStore {
            active: std::sync::Mutex::new(Some(crate::core::ActiveCredential {
                account_id: Some(alice_id.clone()),
                envelope: alice_env,
            })),
        };

        // 1. Login failure after mutating/clearing store restores previous active and still captures it.
        let err = capture_and_upsert_agy_native_login(&vault, &store, now, || async {
            *store.active.lock().expect("lock") = None;
            Err(AppError::Transient("login cancelled".to_owned()))
        })
        .await
        .expect_err("failed login must return error");
        assert!(matches!(err, AppError::Transient(_)));
        let restored = store
            .read_active(ProviderKind::Agy)
            .expect("read")
            .expect("previous active restored");
        assert_eq!(restored.account_id, Some(alice_id.clone()));
        assert_eq!(
            restored
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("alice-rt")
        );
        assert!(
            vault
                .find(ProviderKind::Agy, &alice_id)
                .expect("find")
                .is_some()
        );

        // 2. Login returning Ok(()) with missing account_id restores previous active.
        let err = capture_and_upsert_agy_native_login(&vault, &store, now, || async {
            *store.active.lock().expect("lock") = Some(crate::core::ActiveCredential {
                account_id: None,
                envelope: CredentialEnvelope::default(),
            });
            Ok(())
        })
        .await
        .expect_err("missing account id must fail");
        assert!(matches!(err, AppError::AuthRequired(_)));
        let restored = store
            .read_active(ProviderKind::Agy)
            .expect("read")
            .expect("previous active restored after missing id");
        assert_eq!(restored.account_id, Some(alice_id.clone()));

        // 3. Login returning Ok(()) with empty keyring restores previous active.
        let err = capture_and_upsert_agy_native_login(&vault, &store, now, || async {
            *store.active.lock().expect("lock") = None;
            Ok(())
        })
        .await
        .expect_err("empty keyring after login must fail");
        assert!(matches!(err, AppError::AuthRequired(_)));
        let restored = store
            .read_active(ProviderKind::Agy)
            .expect("read")
            .expect("previous active restored after empty keyring");
        assert_eq!(restored.account_id, Some(alice_id));
    }

    #[tokio::test]
    async fn capture_and_upsert_agy_native_login_restores_previous_on_cancellation() {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let now = Utc::now();
        let alice_id = AccountId::parse("alice@example.com").expect("alice id");
        let alice_env = make_unified_agy_envelope(
            "alice@example.com",
            "alice-at",
            "alice-rt",
            now + Duration::hours(1),
        );
        let store = CaptureMockStore {
            active: std::sync::Mutex::new(Some(crate::core::ActiveCredential {
                account_id: Some(alice_id.clone()),
                envelope: alice_env.clone(),
            })),
        };

        // Future cancellation (drop mid-.await) restores previous active via RAII guard.
        let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let cancelled = {
            let login_fut = capture_and_upsert_agy_native_login(&vault, &store, now, || async {
                *store.active.lock().expect("lock") = None;
                let _ = cancel_tx.send(());
                std::future::pending::<Result<(), AppError>>().await
            });
            tokio::pin!(login_fut);
            tokio::select! {
                _ = &mut login_fut => false,
                _ = &mut cancel_rx => true,
            }
        };
        assert!(cancelled, "cancel branch should win while login is pending");
        let restored_after_cancel = store
            .read_active(ProviderKind::Agy)
            .expect("read")
            .expect("previous active should be restored after drop");
        assert_eq!(restored_after_cancel.account_id, Some(alice_id));
        assert_eq!(
            restored_after_cancel
                .envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            alice_env
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret)
        );
    }

    #[test]
    fn custom_oauth_client_override_detection() {
        use crate::providers::agy::has_custom_oauth_client_override_values;

        // All None -> false
        assert!(!has_custom_oauth_client_override_values(
            None, None, None, None
        ));
        // Whitespace-only values -> false
        assert!(!has_custom_oauth_client_override_values(
            Some("   "),
            Some("\t"),
            Some(""),
            Some(" \n ")
        ));
        assert!(!has_custom_oauth_client_override_values(
            Some("   "),
            None,
            Some(""),
            Some("secret")
        ));
        // TOKSHIFT_OAUTH_CLIENT_ID only (no secret) -> false (regression guard)
        assert!(!has_custom_oauth_client_override_values(
            Some("custom-id"),
            None,
            None,
            None
        ));
        // TOKSHIFT_OAUTH_CLIENT_SECRET only (no ID) -> false
        assert!(!has_custom_oauth_client_override_values(
            None,
            Some("custom-secret"),
            None,
            None
        ));
        // AGY_CLIENT_ID only (no secret) -> false
        assert!(!has_custom_oauth_client_override_values(
            None,
            None,
            Some("agy-id-only"),
            None
        ));
        // AGY_CLIENT_SECRET only (no ID) -> false
        assert!(!has_custom_oauth_client_override_values(
            None,
            None,
            None,
            Some("agy-secret-only")
        ));
        // AGY_CLIENT_ID + whitespace secret -> false
        assert!(!has_custom_oauth_client_override_values(
            None,
            None,
            Some("agy-id"),
            Some("   ")
        ));
        // TOKSHIFT_OAUTH_CLIENT_ID + whitespace secret -> false
        assert!(!has_custom_oauth_client_override_values(
            Some("tokshift-id"),
            Some("   "),
            None,
            None
        ));
        // AGY_CLIENT_ID + AGY_CLIENT_SECRET -> true
        assert!(has_custom_oauth_client_override_values(
            None,
            None,
            Some("agy-id"),
            Some("agy-secret")
        ));
        // TOKSHIFT_OAUTH_CLIENT_ID + TOKSHIFT_OAUTH_CLIENT_SECRET -> true
        assert!(has_custom_oauth_client_override_values(
            Some("tokshift-id"),
            Some("tokshift-secret"),
            None,
            None
        ));
        // Mixed pair: TOKSHIFT_OAUTH_CLIENT_ID + AGY_CLIENT_SECRET -> true
        assert!(has_custom_oauth_client_override_values(
            Some("tokshift-id"),
            None,
            None,
            Some("agy-secret")
        ));
        // Mixed pair: AGY_CLIENT_ID + TOKSHIFT_OAUTH_CLIENT_SECRET -> true
        assert!(has_custom_oauth_client_override_values(
            None,
            Some("tokshift-secret"),
            Some("agy-id"),
            None
        ));
        // Blank AGY_* falls through to valid TOKSHIFT_OAUTH_* pair -> true
        assert!(has_custom_oauth_client_override_values(
            Some("tokshift-id"),
            Some("tokshift-secret"),
            Some("   "),
            Some("")
        ));
        // Both pairs populated -> true
        assert!(has_custom_oauth_client_override_values(
            Some("tokshift-id"),
            Some("tokshift-secret"),
            Some("agy-id"),
            Some("agy-secret")
        ));
    }

    #[test]
    fn add_agy_account_with_native_login_future_is_send() {
        fn assert_send<F: std::future::Future + Send>(_f: F) {}
        let paths = RuntimePaths {
            vault: PathBuf::from("vault.enc"),
            legacy_aisw_v3_vault: None,
            legacy_v3_vault: None,
            legacy_vault: None,
            config: PathBuf::from("config.toml"),
            cache: PathBuf::from("cache.json"),
            legacy_caches: Vec::new(),
            event: PathBuf::from("event.json"),
            update_cache: PathBuf::from("update.json"),
        };
        let binary = Path::new("agy");
        assert_send(add_agy_account_with_native_login(
            &paths,
            binary,
            AgyNativeLoginMode::BackgroundSilent,
            false,
        ));
    }

    fn agy_test_paths(dir: &Path) -> RuntimePaths {
        RuntimePaths {
            vault: dir.join("vault.v3.enc"),
            legacy_aisw_v3_vault: None,
            legacy_v3_vault: None,
            legacy_vault: None,
            config: dir.join("config.toml"),
            cache: dir.join("quota_cache.json"),
            legacy_caches: Vec::new(),
            event: dir.join("active_switch.json"),
            update_cache: dir.join("update_check.json"),
        }
    }

    #[test]
    fn select_next_account_skips_legacy_agy_accounts() {
        let now = Utc::now();
        let future = Some(now + Duration::hours(1));
        let mut accounts = vec![
            make_record(
                ProviderKind::Agy,
                "a@example.com",
                Some("a"),
                Some("r"),
                future,
            ),
            make_record(
                ProviderKind::Agy,
                "old@example.com",
                Some("o"),
                Some("r"),
                future,
            ),
            make_record(
                ProviderKind::Agy,
                "c@example.com",
                Some("c"),
                Some("r"),
                future,
            ),
        ];
        accounts[1].envelope.extra.remove("unified");

        assert_eq!(
            select_next_account(&accounts, Some(&accounts[0].id), now).expect("next"),
            NextSelection::SwitchTo(accounts[2].id.clone())
        );
    }

    #[test]
    fn agy_login_waits_for_quota_checks_and_blocks_other_switches() {
        let dir = TempDir::new().expect("tempdir");
        let paths = agy_test_paths(dir.path());
        let coordinator = InspectSwapCoordinator::new(paths.inspect_swap_path());
        let original = AccountId::parse("a@example.com").expect("id");
        let inspected = AccountId::parse("b@example.com").expect("id");
        coordinator
            .try_acquire(&original, &inspected, AllowSwap::Force, Utc::now())
            .expect("marker");

        assert!(matches!(
            lock_agy_for_login(&paths),
            Err(AppError::Transient(_))
        ));

        coordinator.release(std::process::id()).expect("release");
        let lock = lock_agy_for_login(&paths).expect("lock once idle");
        let lock_path = paths.provider_switch_lock_path(ProviderKind::Agy);
        assert!(
            infra_fs::FileLock::try_acquire(&lock_path)
                .expect("probe")
                .is_none(),
            "switch and watch must be kept out while a login is running"
        );
        drop(lock);
        assert!(
            infra_fs::FileLock::try_acquire(&lock_path)
                .expect("probe")
                .is_some()
        );
    }

    use crate::core::live_switch::{ServerRestartMode, ServerStatus};

    struct FakeServer {
        restart_ok: bool,
        restarts: std::sync::Mutex<usize>,
    }

    impl ServerReloader for FakeServer {
        fn status(&self) -> Result<ServerStatus, AppError> {
            Ok(ServerStatus::Active { active_turns: None })
        }

        fn restart(&self, _mode: ServerRestartMode) -> Result<(), AppError> {
            *self.restarts.lock().expect("lock") += 1;
            if self.restart_ok {
                Ok(())
            } else {
                Err(AppError::Transient("server busy".to_owned()))
            }
        }
    }

    #[test]
    fn finishing_an_agy_add_reloads_the_server_and_reports_problems() {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let future = Some(Utc::now() + Duration::hours(1));
        let good = make_record(
            ProviderKind::Agy,
            "a@example.com",
            Some("a"),
            Some("r"),
            future,
        );
        let mut old = make_record(
            ProviderKind::Agy,
            "o@example.com",
            Some("o"),
            Some("r"),
            future,
        );
        old.envelope.extra.remove("unified");
        vault.upsert(good.clone()).expect("seed");
        vault.upsert(old.clone()).expect("seed");

        let healthy = FakeServer {
            restart_ok: true,
            restarts: std::sync::Mutex::new(0),
        };
        let added = finish_agy_add(&vault, good.id, &healthy, false).expect("finish");
        assert!(added.warnings.is_empty(), "{:?}", added.warnings);
        assert_eq!(*healthy.restarts.lock().expect("lock"), 1);

        let failing = FakeServer {
            restart_ok: false,
            restarts: std::sync::Mutex::new(0),
        };
        let added = finish_agy_add(&vault, old.id, &failing, false).expect("finish");
        assert_eq!(added.warnings.len(), 2, "{:?}", added.warnings);
        assert!(added.warnings[0].contains("old-format"));
        assert!(added.warnings[1].contains("server busy"));
    }

    #[test]
    fn legacy_token_never_replaces_a_unified_agy_account() {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let now = Utc::now();
        let future = Some(now + Duration::hours(1));
        let good = make_record(
            ProviderKind::Agy,
            "a@example.com",
            Some("a"),
            Some("good"),
            future,
        );
        vault.upsert(good.clone()).expect("seed");
        let mut incoming = good.envelope.clone();
        incoming.extra.remove("unified");
        incoming.refresh_token = Some(SecretString::from("old"));

        let err = upsert_agy_preserving_display_name(
            &vault,
            &good.id,
            AccountSource::Manual,
            incoming,
            now,
        )
        .expect_err("must refuse");

        assert!(matches!(err, AppError::InvalidInput(_)));
        let kept = vault
            .find(ProviderKind::Agy, &good.id)
            .expect("find")
            .expect("kept");
        assert_secret_eq(kept.envelope.refresh_token.as_ref(), "good");
    }

    async fn spawn_auth_aware_usage_mock(
        expected_bearer: &str,
        ok_body: &str,
    ) -> (String, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let expected = format!(
            "authorization: bearer {}",
            expected_bearer.to_ascii_lowercase()
        );
        let ok_body = ok_body.to_owned();

        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0_u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let (status, body) = if req.contains(&expected) {
                    (200_u16, ok_body.as_str())
                } else {
                    (401_u16, r#"{"error":"unauthorized"}"#)
                };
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

    fn seed_claude_disk_fixture(
        creds_path: &Path,
        claude_json_path: &Path,
        email: &str,
        access_token: &str,
        refresh_token: &str,
        expiry: chrono::DateTime<Utc>,
    ) {
        std::fs::write(
            claude_json_path,
            serde_json::json!({
                "oauthAccount": {"emailAddress": email},
                "projects": {"demo": true}
            })
            .to_string(),
        )
        .expect("write claude.json");
        std::fs::write(
            creds_path,
            serde_json::json!({
                "claudeAiOauth": {
                    "accessToken": access_token,
                    "refreshToken": refresh_token,
                    "expiresAt": expiry.timestamp_millis(),
                    "subscriptionType": "max"
                },
                "mcpOAuth": {"srv": {"token": "keep-me"}}
            })
            .to_string(),
        )
        .expect("write credentials");
    }

    fn assert_secret_eq(actual: Option<&SecretString>, expected: &str) {
        assert_eq!(actual.map(ExposeSecret::expose_secret), Some(expected));
    }

    #[tokio::test]
    async fn oauth_quota_expired_claude_refreshes_vault_and_active_store_and_caches_quota() {
        use crate::providers::oauth_refresh::CLAUDE_OAUTH_CLIENT_ID;

        let dir = TempDir::new().expect("tempdir");
        let vault = Arc::new(VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        ));
        let cache = Arc::new(QuotaCache::new(
            dir.path().join("quota_cache.json"),
            std::time::Duration::from_secs(300),
        ));
        let creds_path = dir.path().join(".credentials.json");
        let claude_json_path = dir.path().join(".claude.json");
        let store = Arc::new(ClaudeCredentialStore::with_paths(
            creds_path.clone(),
            claude_json_path.clone(),
        ));
        let now = Utc::now();

        let mut expired_rec = make_record(
            ProviderKind::Claude,
            "claude@example.com",
            Some("sk-ant-old-expired-at"),
            Some("sk-ant-old-rt"),
            Some(now - Duration::hours(1)),
        );
        expired_rec
            .envelope
            .extra
            .insert("subscriptionType".to_owned(), serde_json::json!("max"));
        vault.upsert(expired_rec.clone()).expect("seed vault");
        seed_claude_disk_fixture(
            &creds_path,
            &claude_json_path,
            "claude@example.com",
            "sk-ant-old-expired-at",
            "sk-ant-old-rt",
            now - Duration::hours(1),
        );

        let (token_url, refresh_hits) = spawn_mock_http(
            200,
            r#"{"access_token":"sk-ant-new-fresh-at","refresh_token":"sk-ant-new-rotated-rt","expires_in":28800}"#,
        )
        .await;
        let (usage_url, usage_hits) = spawn_auth_aware_usage_mock(
            "sk-ant-new-fresh-at",
            r#"{"five_hour":{"utilization":20.0,"resets_at":null}}"#,
        )
        .await;

        let client = OAuthQuotaClient::with_refresh(
            ProviderKind::Claude,
            &usage_url,
            &token_url,
            CLAUDE_OAUTH_CLIENT_ID,
            Arc::clone(&vault),
            Some(store.clone()),
            dir.path().join("switch-claude.lock"),
        )
        .expect("client");

        let report = client
            .refresh_and_cache(&cache, &expired_rec, now)
            .await
            .expect("refresh_and_cache")
            .expect("some report");

        assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);
        assert_eq!(usage_hits.load(Ordering::SeqCst), 1);
        assert!((report.groups[0].buckets[0].remaining_pct - 80.0).abs() < 0.01);
        assert!(
            cache
                .get_fresh(ProviderKind::Claude, &expired_rec.id, now)
                .is_some()
        );

        let saved = vault
            .find(ProviderKind::Claude, &expired_rec.id)
            .expect("vault find")
            .expect("saved record");
        assert_secret_eq(saved.envelope.access_token.as_ref(), "sk-ant-new-fresh-at");
        assert_secret_eq(
            saved.envelope.refresh_token.as_ref(),
            "sk-ant-new-rotated-rt",
        );
        assert_eq!(
            saved.envelope.extra.get("subscriptionType"),
            Some(&serde_json::json!("max"))
        );

        let disk_raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&creds_path).expect("read creds"))
                .expect("json");
        assert_eq!(
            disk_raw["claudeAiOauth"]["accessToken"],
            "sk-ant-new-fresh-at"
        );
        assert_eq!(
            disk_raw["claudeAiOauth"]["refreshToken"],
            "sk-ant-new-rotated-rt"
        );
        assert_eq!(disk_raw["mcpOAuth"]["srv"]["token"], "keep-me");
    }

    fn age_dir(path: &Path, secs: u64) {
        #[cfg(windows)]
        let dir = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .access_mode(0x100)
                .custom_flags(0x0200_0000)
                .open(path)
        };
        #[cfg(not(windows))]
        let dir = std::fs::File::open(path);
        let modified = std::time::SystemTime::now() - std::time::Duration::from_secs(secs);
        dir.and_then(|dir| dir.set_modified(modified))
            .expect("age lock folder");
    }

    #[tokio::test]
    async fn the_shared_lock_is_renewed_while_a_refresh_runs() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join(".oauth_refresh.lock");
        let lock =
            infra_fs::DirLock::acquire(&path, std::time::Duration::ZERO, None).expect("lock");
        age_dir(&path, 120);
        keep_lock_alive(
            Some(&lock),
            tokio::time::sleep(std::time::Duration::from_millis(50)),
        )
        .await;
        let modified = std::fs::metadata(&path).and_then(|meta| meta.modified());
        let age = modified.expect("mtime").elapsed().unwrap_or_default();
        assert!(age < std::time::Duration::from_secs(60), "{age:?}");
    }

    async fn refresh_orca_profile(
        home: &Path,
        vault: &Arc<VaultStore<InMemoryKeyProvider>>,
        rec: &AccountRecord,
    ) -> (Result<Option<QuotaReport>, AppError>, usize) {
        let (token_url, hits) = spawn_mock_http(
            200,
            r#"{"access_token":"new-at","refresh_token":"new-rt","expires_in":28800,"refresh_token_expires_in":2592000}"#,
        )
        .await;
        let (usage_url, _) = spawn_auth_aware_usage_mock(
            "new-at",
            r#"{"five_hour":{"utilization":20.0,"resets_at":null}}"#,
        )
        .await;
        let client = OAuthQuotaClient::with_refresh(
            ProviderKind::Claude,
            &usage_url,
            &token_url,
            "client",
            Arc::clone(vault),
            Some(Arc::new(ClaudeCredentialStore::for_orca_home(home))),
            home.join("switch-claude.lock"),
        )
        .expect("client");
        let cache = Arc::new(QuotaCache::new(
            home.join("quota_cache.json"),
            std::time::Duration::from_secs(300),
        ));
        let result = client.refresh_and_cache(&cache, rec, Utc::now()).await;
        (result, hits.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn a_newer_version_is_looked_up_once_a_day_and_failures_stay_quiet() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = TempDir::new().expect("tempdir");
        let paths = RuntimePaths {
            update_cache: dir.path().join("update_check.json"),
            ..agy_test_paths(dir.path())
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let endpoints = UpdateEndpoints {
            github_latest_url: format!("http://{}/latest", listener.local_addr().expect("addr")),
        };
        let github = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut request = [0_u8; 2048];
            let _ = stream.read(&mut request).await.expect("read");
            let body = r#"{"tag_name":"v99.0.0"}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.expect("write");
        });

        let first = newer_version(&endpoints, &paths).await;
        // GitHub is gone now, so this answer can only come from the saved check.
        github.await.expect("server");
        let second = newer_version(&endpoints, &paths).await;
        std::fs::remove_file(&paths.update_cache).expect("saved check");
        let offline = newer_version(&endpoints, &paths).await;

        assert_eq!(first.as_deref(), Some("99.0.0"));
        assert_eq!(second, first);
        assert_eq!(offline, None);
    }

    #[tokio::test]
    async fn refreshing_an_orca_claude_account_uses_and_updates_its_own_profile() {
        let dir = TempDir::new().expect("tempdir");
        let vault = Arc::new(VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        ));
        let expired = Utc::now() - Duration::hours(1);
        let creds_path = dir.path().join(".credentials.json");
        seed_claude_disk_fixture(
            &creds_path,
            &dir.path().join(".claude.json"),
            "claude@example.com",
            "profile-at",
            "profile-rt",
            expired,
        );
        let rec = make_record(
            ProviderKind::Claude,
            "claude@example.com",
            Some("vault-at"),
            Some("vault-rt"),
            Some(expired),
        );
        vault.upsert(rec.clone()).expect("seed vault");

        // Claude Code is refreshing the same sign-in: leave the single-use token alone.
        let native_lock = dir.path().join(".oauth_refresh.lock");
        std::fs::create_dir(&native_lock).expect("native lock");
        let (busy, hits) = refresh_orca_profile(dir.path(), &vault, &rec).await;
        assert!(matches!(busy, Err(AppError::Transient(_))), "{busy:?}");
        assert_eq!(hits, 0);
        assert!(native_lock.is_dir());

        // Left behind by a killed process: nobody renews it, so it is taken over.
        age_dir(&native_lock, 120);
        let (report, hits) = refresh_orca_profile(dir.path(), &vault, &rec).await;
        assert!(report.expect("refresh").is_some());
        assert_eq!(hits, 1);
        assert!(!native_lock.exists());

        let disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&creds_path).expect("read")).expect("json");
        let oauth = &disk["claudeAiOauth"];
        assert_eq!(oauth["refreshToken"], "new-rt");
        assert!(oauth["refreshTokenExpiresAt"].as_i64() > Some(Utc::now().timestamp_millis()));
        assert_eq!(oauth.get(UNSAVED_REFRESH_KEY), None);
        let saved = vault
            .find(ProviderKind::Claude, &rec.id)
            .expect("find")
            .expect("record");
        assert_secret_eq(saved.envelope.refresh_token.as_ref(), "new-rt");
        assert_eq!(saved.envelope.extra.get(UNSAVED_REFRESH_KEY), None);
    }

    #[tokio::test]
    async fn ctrl_c_rolls_back_the_command_before_cleaning_up() {
        use std::sync::Mutex;
        struct Rollback(Arc<Mutex<Vec<&'static str>>>);
        impl Drop for Rollback {
            fn drop(&mut self) {
                self.0.lock().expect("steps").push("rolled back");
            }
        }

        let steps = Arc::new(Mutex::new(Vec::new()));
        let rollback = Rollback(Arc::clone(&steps));
        let code = run_until_interrupted(
            async move {
                let _rollback = rollback;
                std::future::pending::<()>().await;
                Ok(ExitCode::SUCCESS)
            },
            std::future::ready(()),
            || async { steps.lock().expect("steps").push("cleaned up") },
        )
        .await
        .expect("interrupted");

        assert_eq!(code, ExitCode::from(EXIT_CODE_INTERRUPTED));
        assert_eq!(*steps.lock().expect("steps"), ["rolled back", "cleaned up"]);
    }

    #[test]
    fn removing_the_signed_in_account_explains_why_it_would_come_back() {
        let me = AccountId::parse("me@example.com").expect("id");
        let other = AccountId::parse("other@example.com").expect("id");
        assert!(ensure_not_signed_in(ProviderKind::Agy, &me, Some(&other)).is_ok());
        assert!(ensure_not_signed_in(ProviderKind::Agy, &me, None).is_ok());
        let err = ensure_not_signed_in(ProviderKind::Agy, &me, Some(&me)).expect_err("signed in");
        assert!(err.to_string().contains("switch to another account"));
    }

    #[tokio::test]
    async fn quitting_during_a_refresh_still_saves_the_new_token() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = TempDir::new().expect("tempdir");
        let vault = Arc::new(VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        ));
        let expired = Utc::now() - Duration::hours(1);
        let creds_path = dir.path().join(".credentials.json");
        seed_claude_disk_fixture(
            &creds_path,
            &dir.path().join(".claude.json"),
            "claude@example.com",
            "old-at",
            "old-rt",
            expired,
        );
        let rec = make_record(
            ProviderKind::Claude,
            "claude@example.com",
            Some("old-at"),
            Some("old-rt"),
            Some(expired),
        );
        vault.upsert(rec.clone()).expect("seed vault");

        // The server has used up the old token but has not answered yet.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let token_url = format!("http://{}", listener.local_addr().expect("addr"));
        let (received_tx, received_rx) = tokio::sync::oneshot::channel();
        let (answer_tx, answer_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = [0_u8; 4096];
            let _ = socket.read(&mut buf).await;
            let _ = received_tx.send(());
            let _ = answer_rx.await;
            let body = r#"{"access_token":"new-at","refresh_token":"new-rt","expires_in":28800}"#;
            let _ = socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
        });

        let ctx = OAuthRefreshContext {
            refresher: OAuthTokenRefresher::new(ProviderKind::Claude, &token_url, "client")
                .expect("refresher"),
            storage: OAuthRefreshStorage::Custom {
                vault: Arc::clone(&vault),
                store: Some(Arc::new(ClaudeCredentialStore::for_orca_home(dir.path()))),
                switch_lock_path: dir.path().join("switch-claude.lock"),
            },
        };
        let refreshing = rec.clone();
        let caller = tokio::spawn(async move {
            try_refresh_oauth_account(
                ProviderKind::Claude,
                &ctx,
                &refreshing,
                Utc::now(),
                OAuthRefreshTrigger::Expired,
            )
            .await
        });
        received_rx.await.expect("request sent");
        caller.abort();
        let _ = caller.await;
        let _ = answer_tx.send(());
        finish_token_refreshes().await;

        let saved = vault
            .find(ProviderKind::Claude, &rec.id)
            .expect("find")
            .expect("record");
        assert_secret_eq(saved.envelope.refresh_token.as_ref(), "new-rt");
        let disk = std::fs::read_to_string(&creds_path).expect("read");
        assert!(disk.contains("new-rt"));
        assert!(!dir.path().join(".oauth_refresh.lock").exists());
    }

    #[test]
    fn a_refreshed_token_the_profile_could_not_save_is_not_thrown_away() {
        let dir = TempDir::new().expect("tempdir");
        let vault = VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        );
        let now = Utc::now();
        seed_claude_disk_fixture(
            &dir.path().join(".credentials.json"),
            &dir.path().join(".claude.json"),
            "claude@example.com",
            "used-at",
            "used-rt",
            now - Duration::hours(1),
        );
        let mut rec = make_record(
            ProviderKind::Claude,
            "claude@example.com",
            Some("new-at"),
            Some("new-rt"),
            Some(now + Duration::hours(8)),
        );
        rec.envelope
            .extra
            .insert(UNSAVED_REFRESH_KEY.to_owned(), true.into());
        vault.upsert(rec.clone()).expect("seed vault");

        let store = ClaudeCredentialStore::for_orca_home(dir.path());
        capture_active_if_fresher(&vault, &store, ProviderKind::Claude, now).expect("capture");

        let kept = vault
            .find(ProviderKind::Claude, &rec.id)
            .expect("find")
            .expect("record");
        assert_secret_eq(kept.envelope.refresh_token.as_ref(), "new-rt");
    }

    #[tokio::test]
    async fn oauth_quota_expired_inactive_account_does_not_overwrite_active_store() {
        use crate::providers::oauth_refresh::CLAUDE_OAUTH_CLIENT_ID;

        let dir = TempDir::new().expect("tempdir");
        let vault = Arc::new(VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        ));
        let cache = Arc::new(QuotaCache::new(
            dir.path().join("quota_cache.json"),
            std::time::Duration::from_secs(300),
        ));
        let creds_path = dir.path().join(".credentials.json");
        let claude_json_path = dir.path().join(".claude.json");
        let store = Arc::new(ClaudeCredentialStore::with_paths(
            creds_path.clone(),
            claude_json_path.clone(),
        ));
        let now = Utc::now();

        let active_rec = make_record(
            ProviderKind::Claude,
            "active@example.com",
            Some("active-at"),
            Some("active-rt"),
            Some(now + Duration::hours(3)),
        );
        let inactive_rec = make_record(
            ProviderKind::Claude,
            "inactive@example.com",
            Some("inactive-expired-at"),
            Some("inactive-old-rt"),
            Some(now - Duration::hours(1)),
        );
        vault.upsert(active_rec.clone()).expect("seed active");
        vault.upsert(inactive_rec.clone()).expect("seed inactive");
        std::fs::write(
            &claude_json_path,
            serde_json::json!({"oauthAccount": {"emailAddress": "active@example.com"}}).to_string(),
        )
        .expect("write claude.json");
        store
            .write_active(ProviderKind::Claude, &active_rec.id, &active_rec.envelope)
            .expect("seed active store");

        let (token_url, refresh_hits) = spawn_mock_http(
            200,
            r#"{"access_token":"inactive-new-at","refresh_token":"inactive-new-rt","expires_in":3600}"#,
        )
        .await;
        let (usage_url, _) = spawn_auth_aware_usage_mock(
            "inactive-new-at",
            r#"{"five_hour":{"utilization":10.0,"resets_at":null}}"#,
        )
        .await;

        let client = OAuthQuotaClient::with_refresh(
            ProviderKind::Claude,
            &usage_url,
            &token_url,
            CLAUDE_OAUTH_CLIENT_ID,
            Arc::clone(&vault),
            Some(store.clone()),
            dir.path().join("switch-claude.lock"),
        )
        .expect("client");

        let _ = client
            .refresh_and_cache(&cache, &inactive_rec, now)
            .await
            .expect("refresh inactive");
        assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);

        // Active OS store must still belong to active@example.com!
        let active_on_disk = store
            .read_active(ProviderKind::Claude)
            .expect("read active")
            .expect("present");
        assert_eq!(active_on_disk.account_id, Some(active_rec.id.clone()));
        assert_eq!(
            active_on_disk
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("active-rt")
        );

        // Inactive vault entry has the rotated refresh token.
        let saved_inactive = vault
            .find(ProviderKind::Claude, &inactive_rec.id)
            .expect("find")
            .expect("present");
        assert_eq!(
            saved_inactive
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("inactive-new-rt")
        );
    }

    #[tokio::test]
    async fn oauth_quota_recaptures_fresher_disk_token_with_zero_refresh_http_hits() {
        use crate::providers::oauth_refresh::CLAUDE_OAUTH_CLIENT_ID;

        let dir = TempDir::new().expect("tempdir");
        let vault = Arc::new(VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        ));
        let cache = Arc::new(QuotaCache::new(
            dir.path().join("quota_cache.json"),
            std::time::Duration::from_secs(300),
        ));
        let creds_path = dir.path().join(".credentials.json");
        let claude_json_path = dir.path().join(".claude.json");
        let store = Arc::new(ClaudeCredentialStore::with_paths(
            creds_path,
            claude_json_path.clone(),
        ));
        let now = Utc::now();

        let stale_rec = make_record(
            ProviderKind::Claude,
            "diskfresh@example.com",
            Some("vault-expired-at"),
            Some("vault-old-rt"),
            Some(now - Duration::hours(1)),
        );
        vault.upsert(stale_rec.clone()).expect("seed vault");

        // Native CLI already refreshed on disk!
        std::fs::write(
            &claude_json_path,
            serde_json::json!({"oauthAccount": {"emailAddress": "diskfresh@example.com"}})
                .to_string(),
        )
        .expect("write claude.json");
        let disk_fresh_env = CredentialEnvelope {
            access_token: Some(SecretString::from("disk-fresh-at")),
            refresh_token: Some(SecretString::from("disk-fresh-rt")),
            id_token: None,
            expiry: Some(now + Duration::hours(4)),
            extra: serde_json::Map::new(),
        };
        store
            .write_active(ProviderKind::Claude, &stale_rec.id, &disk_fresh_env)
            .expect("write fresh disk token");

        let (token_url, refresh_hits) = spawn_mock_http(
            200,
            r#"{"access_token":"should-not-be-called","refresh_token":"bad","expires_in":3600}"#,
        )
        .await;
        let (usage_url, usage_hits) = spawn_auth_aware_usage_mock(
            "disk-fresh-at",
            r#"{"five_hour":{"utilization":35.0,"resets_at":null}}"#,
        )
        .await;

        let client = OAuthQuotaClient::with_refresh(
            ProviderKind::Claude,
            &usage_url,
            &token_url,
            CLAUDE_OAUTH_CLIENT_ID,
            Arc::clone(&vault),
            Some(store),
            dir.path().join("switch-claude.lock"),
        )
        .expect("client");

        let report = client
            .refresh_and_cache(&cache, &stale_rec, now)
            .await
            .expect("refresh_and_cache")
            .expect("report");

        assert_eq!(
            refresh_hits.load(Ordering::SeqCst),
            0,
            "must NOT hit refresh endpoint when native CLI already refreshed token on disk"
        );
        assert_eq!(usage_hits.load(Ordering::SeqCst), 1);
        assert!((report.groups[0].buckets[0].remaining_pct - 65.0).abs() < 0.01);

        let saved = vault
            .find(ProviderKind::Claude, &stale_rec.id)
            .expect("find")
            .expect("saved");
        assert_eq!(
            saved
                .envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("disk-fresh-at")
        );
        assert_eq!(
            saved
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("disk-fresh-rt")
        );
    }

    #[tokio::test]
    async fn oauth_quota_401_on_unexpired_token_refreshes_once_and_retries() {
        use crate::providers::oauth_refresh::CLAUDE_OAUTH_CLIENT_ID;

        let dir = TempDir::new().expect("tempdir");
        let vault = Arc::new(VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        ));
        let cache = Arc::new(QuotaCache::new(
            dir.path().join("quota_cache.json"),
            std::time::Duration::from_secs(300),
        ));
        let now = Utc::now();

        let rec = make_record(
            ProviderKind::Claude,
            "retry401@example.com",
            Some("revoked-before-expiry-at"),
            Some("valid-rt"),
            Some(now + Duration::hours(2)),
        );
        vault.upsert(rec.clone()).expect("seed vault");

        let (token_url, refresh_hits) = spawn_mock_http(
            200,
            r#"{"access_token":"after-401-fresh-at","refresh_token":"after-401-rt","expires_in":3600}"#,
        )
        .await;
        let (usage_url, usage_hits) = spawn_auth_aware_usage_mock(
            "after-401-fresh-at",
            r#"{"five_hour":{"utilization":30.0,"resets_at":null}}"#,
        )
        .await;

        let client = OAuthQuotaClient::with_refresh(
            ProviderKind::Claude,
            &usage_url,
            &token_url,
            CLAUDE_OAUTH_CLIENT_ID,
            Arc::clone(&vault),
            None,
            dir.path().join("switch-claude.lock"),
        )
        .expect("client");

        let report = client
            .refresh_and_cache(&cache, &rec, now)
            .await
            .expect("retry after 401 succeeds")
            .expect("report");

        assert_eq!(usage_hits.load(Ordering::SeqCst), 2);
        assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);
        assert!((report.groups[0].buckets[0].remaining_pct - 70.0).abs() < 0.01);

        // Verify a persistent 401 after refresh NEVER triggers a second refresh.
        let (always_401_url, always_401_hits) = spawn_mock_http(401, "{}").await;
        let (token_url_2, refresh_hits_2) = spawn_mock_http(
            200,
            r#"{"access_token":"still-rejected-at","refresh_token":"rt-2","expires_in":3600}"#,
        )
        .await;
        let client_2 = OAuthQuotaClient::with_refresh(
            ProviderKind::Claude,
            &always_401_url,
            &token_url_2,
            CLAUDE_OAUTH_CLIENT_ID,
            Arc::clone(&vault),
            None,
            dir.path().join("switch-claude.lock"),
        )
        .expect("client2");
        let rec_after = vault
            .find(ProviderKind::Claude, &rec.id)
            .expect("find")
            .expect("present");
        let err = client_2
            .refresh_and_cache(&cache, &rec_after, now)
            .await
            .expect_err("persistent 401 must fail after single retry");
        assert!(matches!(err, AppError::AuthRequired(_)));
        assert_eq!(refresh_hits_2.load(Ordering::SeqCst), 1);
        assert_eq!(always_401_hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn oauth_quota_invalid_grant_returns_auth_required_without_corrupting_vault_or_cache() {
        use crate::core::{QuotaBucket, QuotaGroup, QuotaWindow};
        use crate::providers::oauth_refresh::CLAUDE_OAUTH_CLIENT_ID;

        let dir = TempDir::new().expect("tempdir");
        let vault = Arc::new(VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        ));
        let cache = Arc::new(QuotaCache::new(
            dir.path().join("quota_cache.json"),
            std::time::Duration::from_secs(300),
        ));
        let now = Utc::now();

        let rec = make_record(
            ProviderKind::Claude,
            "revoked@example.com",
            Some("expired-at-secret"),
            Some("revoked-rt-secret"),
            Some(now - Duration::hours(1)),
        );
        vault.upsert(rec.clone()).expect("seed vault");
        cache
            .insert(
                QuotaReport {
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
                    fetched_at: now - Duration::hours(1),
                },
                now - Duration::hours(1),
            )
            .expect("seed cache");

        let (token_url, refresh_hits) = spawn_mock_http(
            400,
            r#"{"error":"invalid_grant","error_description":"revoked-rt-secret is no longer valid"}"#,
        )
        .await;
        let (usage_url, usage_hits) = spawn_mock_http(200, "{}").await;

        let client = OAuthQuotaClient::with_refresh(
            ProviderKind::Claude,
            &usage_url,
            &token_url,
            CLAUDE_OAUTH_CLIENT_ID,
            Arc::clone(&vault),
            None,
            dir.path().join("switch-claude.lock"),
        )
        .expect("client");

        let err = client
            .refresh_and_cache(&cache, &rec, now)
            .await
            .expect_err("invalid_grant must return AuthRequired");
        assert!(matches!(err, AppError::AuthRequired(_)));
        assert!(!err.to_string().contains("revoked-rt-secret"));
        assert!(!err.to_string().contains("expired-at-secret"));
        assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);
        assert_eq!(usage_hits.load(Ordering::SeqCst), 0);

        // Vault and cache remain uncorrupted.
        let saved = vault
            .find(ProviderKind::Claude, &rec.id)
            .expect("vault intact")
            .expect("record intact");
        assert_eq!(
            saved
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("revoked-rt-secret")
        );
        let stale = cache
            .get_stale(ProviderKind::Claude, &rec.id)
            .expect("cache intact");
        assert!((stale.groups[0].buckets[0].remaining_pct - 55.0).abs() < 0.01);
    }

    #[tokio::test]
    async fn oauth_quota_expired_codex_refreshes_and_persists_vault_and_active_auth_json() {
        use crate::providers::oauth_refresh::CODEX_OAUTH_CLIENT_ID;

        let dir = TempDir::new().expect("tempdir");
        let vault = Arc::new(VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        ));
        let cache = Arc::new(QuotaCache::new(
            dir.path().join("quota_cache.json"),
            std::time::Duration::from_secs(300),
        ));
        let auth_path = dir.path().join("auth.json");
        let config_path = dir.path().join("config.toml");
        let store = Arc::new(CodexCredentialStore::with_paths(
            auth_path.clone(),
            config_path,
        ));
        let now = Utc::now();

        let mut extra = serde_json::Map::new();
        extra.insert("auth_mode".to_owned(), serde_json::json!("chatgpt"));
        extra.insert("account_id".to_owned(), serde_json::json!("acct-codex-99"));
        let rec = AccountRecord {
            id: AccountId::parse("acct-codex-99").expect("id"),
            provider: ProviderKind::Codex,
            display_name: None,
            source: AccountSource::Cli,
            envelope: CredentialEnvelope {
                access_token: Some(SecretString::from("codex-old-at")),
                refresh_token: Some(SecretString::from("codex-old-rt")),
                id_token: Some(SecretString::from("codex-old-id")),
                expiry: Some(now - Duration::minutes(30)),
                extra,
            },
            last_updated: now - Duration::hours(1),
        };
        vault.upsert(rec.clone()).expect("seed vault");
        store
            .write_active(ProviderKind::Codex, &rec.id, &rec.envelope)
            .expect("seed active codex auth.json");

        let (token_url, refresh_hits) = spawn_mock_http(
            200,
            r#"{"access_token":"codex-new-at","refresh_token":"codex-new-rt","id_token":"codex-new-id","expires_in":7200}"#,
        )
        .await;
        let (usage_url, usage_hits) = spawn_auth_aware_usage_mock(
            "codex-new-at",
            r#"{"rate_limit":{"primary_window":{"used_percent":25.0,"limit_window_seconds":18000}}}"#,
        )
        .await;

        let client = OAuthQuotaClient::with_refresh(
            ProviderKind::Codex,
            &usage_url,
            &token_url,
            CODEX_OAUTH_CLIENT_ID,
            Arc::clone(&vault),
            Some(store.clone()),
            dir.path().join("switch-codex.lock"),
        )
        .expect("client");

        let report = client
            .refresh_and_cache(&cache, &rec, now)
            .await
            .expect("codex refresh succeeds")
            .expect("report");

        assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);
        assert_eq!(usage_hits.load(Ordering::SeqCst), 1);
        assert!((report.groups[0].buckets[0].remaining_pct - 75.0).abs() < 0.01);

        let saved = vault
            .find(ProviderKind::Codex, &rec.id)
            .expect("find")
            .expect("saved");
        assert_eq!(
            saved
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("codex-new-rt")
        );
        assert_eq!(
            saved
                .envelope
                .id_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("codex-new-id")
        );

        let disk_raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&auth_path).expect("read auth.json"))
                .expect("json");
        assert_eq!(disk_raw["tokens"]["access_token"], "codex-new-at");
        assert_eq!(disk_raw["tokens"]["refresh_token"], "codex-new-rt");
        assert_eq!(disk_raw["tokens"]["id_token"], "codex-new-id");
    }

    #[tokio::test]
    async fn oauth_quota_vault_already_refreshed_under_lock_skips_network_refresh() {
        use crate::providers::oauth_refresh::CLAUDE_OAUTH_CLIENT_ID;

        let dir = TempDir::new().expect("tempdir");
        let vault = Arc::new(VaultStore::new(
            dir.path().join("vault.v3.enc"),
            InMemoryKeyProvider::new(MasterKey::generate()),
        ));
        let cache = Arc::new(QuotaCache::new(
            dir.path().join("quota_cache.json"),
            std::time::Duration::from_secs(300),
        ));
        let now = Utc::now();

        // Caller holds stale expired record, while another process already updated vault.
        let stale_rec = make_record(
            ProviderKind::Claude,
            "concurrent@example.com",
            Some("stale-expired-at"),
            Some("stale-rt"),
            Some(now - Duration::hours(1)),
        );
        let fresh_vault_rec = make_record(
            ProviderKind::Claude,
            "concurrent@example.com",
            Some("already-refreshed-at"),
            Some("already-refreshed-rt"),
            Some(now + Duration::hours(6)),
        );
        vault.upsert(fresh_vault_rec).expect("seed fresh vault");

        let (token_url, refresh_hits) = spawn_mock_http(
            200,
            r#"{"access_token":"must-not-run","refresh_token":"must-not-run","expires_in":3600}"#,
        )
        .await;
        let (usage_url, usage_hits) = spawn_auth_aware_usage_mock(
            "already-refreshed-at",
            r#"{"five_hour":{"utilization":15.0,"resets_at":null}}"#,
        )
        .await;

        let client = OAuthQuotaClient::with_refresh(
            ProviderKind::Claude,
            &usage_url,
            &token_url,
            CLAUDE_OAUTH_CLIENT_ID,
            Arc::clone(&vault),
            None,
            dir.path().join("switch-claude.lock"),
        )
        .expect("client");

        let report = client
            .refresh_and_cache(&cache, &stale_rec, now)
            .await
            .expect("uses fresher vault token")
            .expect("report");

        assert_eq!(refresh_hits.load(Ordering::SeqCst), 0);
        assert_eq!(usage_hits.load(Ordering::SeqCst), 1);
        assert!((report.groups[0].buckets[0].remaining_pct - 85.0).abs() < 0.01);
    }

    #[test]
    fn oauth_quota_client_with_base_url_has_no_live_refresher() {
        let claude = OAuthQuotaClient::with_base_url(ProviderKind::Claude, "http://127.0.0.1:9999")
            .expect("claude client");
        assert!(claude.refresh.is_none());

        let codex = OAuthQuotaClient::with_base_url(ProviderKind::Codex, "http://127.0.0.1:9999")
            .expect("codex client");
        assert!(codex.refresh.is_none());
    }
}
