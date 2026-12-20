//! Command execution handlers bridging [`crate::cli::Cli`] to core domain APIs.

use std::io::IsTerminal;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Utc;
use secrecy::SecretString;

use super::output::{
    self, AccountStatusView, QuotaJson, StatusPayload, UsageAccountEntry, UsagePayload,
};
use super::{
    BrowserChoice, Cli, Command, ConfigCommand, ENV_KEY_HEX, ENV_NO_UPDATE_CHECK, LiveSwitchArgs,
    OutputFormat, RuntimeKeyProvider, RuntimePaths, VaultCommand, load_config_or_default,
    parse_duration_str,
};
use crate::core::cache::QuotaCache;
use crate::core::guard::{GuardContext, GuardMode, WatchConfig, evaluate_guard, run_watch_loop};
use crate::core::live_switch::{
    AgyServerReloader, DEFAULT_ORCA_RELOAD_DELAY, LiveSwitchOptions, coordinate_live_switch,
    launch_provider_command,
};
use crate::core::quota::{AgyCliQuotaFetcher, QuotaFetcher};
use crate::core::scoring::{AccountCandidate, find_best_account, score_report};
use crate::core::session::{
    CredentialStore, RefreshError, SessionManager, SwitchOptions, TokenRefresher,
    classify_token_health,
};
use crate::core::update::{
    UpdateCache, UpdateEndpoints, check_for_update, detect_current_install_method,
    is_update_check_disabled,
};
use crate::core::vault::{AccountRecord, AccountSource, VaultData, VaultIntegrity, VaultStore};
use crate::core::{
    AccountId, AppConfig, AppError, CredentialEnvelope, GuardConfig, ProviderKind, QuotaReport,
    TokenHealth,
};
use crate::infra::http::HttpClient;
use crate::infra::ide_sqlite;
use crate::infra::notify::{DesktopNotifier, NoopNotifier};
use crate::infra::orca::CliOrcaClient;
use crate::providers::agy::{
    AgyKeyringStore, AgyOAuthClient, BrowserOpenMode, OAuthCredentials, OAuthEndpoints,
    ensure_default_auth_method,
};
use crate::providers::claude::{ClaudeCredentialStore, NoopClaudeRefresher};
use crate::providers::codex::{CodexCredentialStore, api_key_account_id, envelope_from_api_key};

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
        Command::Switch { target, live } => cmd_switch(cli, provider, &paths, target, live),
        Command::Best { live } => cmd_best(cli, provider, &paths, live),
        Command::Next { live } => cmd_next(cli, provider, &paths, live),
        Command::Run { args } => cmd_run(provider, args),
        Command::Usage { target, all } => cmd_usage(cli, provider, &paths, target.as_deref(), *all)
            .await
            .map(|()| ExitCode::SUCCESS),
        Command::Add { token, browser } => {
            cmd_add(cli, provider, &paths, token.as_deref(), *browser)
                .await
                .map(|()| ExitCode::SUCCESS)
        }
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

fn open_vault(paths: &RuntimePaths) -> Result<VaultStore<RuntimeKeyProvider>> {
    let key_provider = RuntimeKeyProvider::from_env()?;
    Ok(VaultStore::new(paths.vault.clone(), key_provider))
}

fn open_cache(paths: &RuntimePaths, config: &AppConfig) -> QuotaCache {
    QuotaCache::new(
        paths.cache.clone(),
        Duration::from_secs(config.quota.cache_ttl_secs),
    )
}

fn is_isolated_mode() -> bool {
    std::env::var_os(ENV_KEY_HEX).is_some_and(|v| !v.is_empty())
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
                    "no account #{index} in vault (see `agy-switch status`)"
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
                "account {account_id} not found in vault (see `agy-switch status`)"
            ))
            .into()
        })
}

fn map_switch_error(err: AppError) -> anyhow::Error {
    match err {
        AppError::AuthRequired(reason) => AppError::AuthRequired(format!(
            "{reason}; run `agy-switch add` to re-login, or pass `--force`"
        ))
        .into(),
        other => other.into(),
    }
}

fn build_oauth_client() -> Result<AgyOAuthClient> {
    let http = HttpClient::new()?;
    Ok(AgyOAuthClient::new(
        http,
        OAuthEndpoints::default(),
        OAuthCredentials::from_env_or_default(),
    ))
}

pub(super) fn switch_provider_account(
    provider: ProviderKind,
    paths: &RuntimePaths,
    target_id: &AccountId,
    force: bool,
) -> Result<crate::core::session::SwitchOutcome> {
    let vault = open_vault(paths)?;
    let opts = SwitchOptions {
        force,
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
            let store = ClaudeCredentialStore::default_paths()?;
            let refresher = NoopClaudeRefresher;
            let session = SessionManager::new(&vault, &store, &refresher, paths.event.clone());
            session.switch_to(provider, target_id, now, opts)
        }
        ProviderKind::Codex => {
            let store = CodexCredentialStore::default_paths()?;
            let refresher = NoopCodexRefresher;
            let session = SessionManager::new(&vault, &store, &refresher, paths.event.clone());
            session.switch_to(provider, target_id, now, opts)
        }
    };
    outcome.map_err(map_switch_error)
}

fn build_live_switch_options(cli: &Cli, live: &LiveSwitchArgs) -> Result<LiveSwitchOptions> {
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
    };
    opts.validate()?;
    Ok(opts)
}

fn build_session_and_switch(
    cli: &Cli,
    provider: ProviderKind,
    paths: &RuntimePaths,
    target_id: &AccountId,
    live: &LiveSwitchArgs,
) -> Result<ExitCode> {
    let live_opts = build_live_switch_options(cli, live)?;
    let outcome = switch_provider_account(provider, paths, target_id, cli.force)?;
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

fn cmd_run(provider: ProviderKind, args: &[String]) -> Result<ExitCode> {
    Ok(launch_provider_command(provider, args)?)
}

fn cmd_status(cli: &Cli, provider: ProviderKind, paths: &RuntimePaths) -> Result<()> {
    let config = load_config_or_default(paths)?;
    let vault = open_vault(paths)?;
    let accounts = load_accounts_or_empty(&vault, provider)?;
    let cache = open_cache(paths, &config);
    let active_id = read_active_email(provider);
    let now = Utc::now();

    let rows: Vec<AccountStatusView> = accounts
        .iter()
        .enumerate()
        .map(|(idx, acc)| {
            let is_active = active_id.as_ref() == Some(&acc.id);
            let token_health = classify_token_health(
                &acc.envelope,
                now,
                SwitchOptions::default().expiring_soon_threshold_secs,
            );
            let quota = cache
                .get_stale(&acc.id)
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
    live: &LiveSwitchArgs,
) -> Result<ExitCode> {
    let _ = build_live_switch_options(cli, live)?;
    let vault = open_vault(paths)?;
    let accounts = load_accounts_or_empty(&vault, provider)?;
    let record = resolve_target(&accounts, target)?;
    build_session_and_switch(cli, provider, paths, &record.id, live)
}

fn cmd_best(
    cli: &Cli,
    provider: ProviderKind,
    paths: &RuntimePaths,
    live: &LiveSwitchArgs,
) -> Result<ExitCode> {
    let _ = build_live_switch_options(cli, live)?;
    let config = load_config_or_default(paths)?;
    let vault = open_vault(paths)?;
    let accounts = load_accounts_or_empty(&vault, provider)?;
    let cache = open_cache(paths, &config);
    let now = Utc::now();

    let prepared: Vec<(AccountId, TokenHealth, QuotaReport)> = accounts
        .iter()
        .filter_map(|acc| {
            let report = cache.get_stale(&acc.id)?;
            let health = classify_token_health(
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
            "no eligible healthy account with cached quota found (run `agy-switch usage --all`)"
                .to_owned(),
        )
    })?;

    build_session_and_switch(cli, provider, paths, &best.account_id, live)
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
            "no accounts in vault (run `agy-switch add` or `agy-switch sync`)".to_owned(),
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
        let health = classify_token_health(&candidate.envelope, now, threshold);
        if !health.needs_reauth() {
            return Ok(NextSelection::SwitchTo(candidate.id.clone()));
        }
    }

    Err(AppError::AuthRequired(
        "all accounts require re-authentication (run `agy-switch add`)".to_owned(),
    ))
}

fn cmd_next(
    cli: &Cli,
    provider: ProviderKind,
    paths: &RuntimePaths,
    live: &LiveSwitchArgs,
) -> Result<ExitCode> {
    let _ = build_live_switch_options(cli, live)?;
    let vault = open_vault(paths)?;
    let accounts = load_accounts_or_empty(&vault, provider)?;
    let active_id = read_active_email(provider);

    match select_next_account(&accounts, active_id.as_ref(), Utc::now())? {
        NextSelection::SwitchTo(target_id) => {
            build_session_and_switch(cli, provider, paths, &target_id, live)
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
    let config = load_config_or_default(paths)?;
    let vault = open_vault(paths)?;
    let accounts = load_accounts_or_empty(&vault, provider)?;
    let cache = open_cache(paths, &config);
    let active_id = read_active_email(provider);
    let now = Utc::now();

    let selected: Vec<&AccountRecord> = if let Some(raw_target) = target {
        vec![resolve_target(&accounts, raw_target)?]
    } else if all || active_id.is_none() {
        accounts.iter().collect()
    } else {
        accounts
            .iter()
            .filter(|a| active_id.as_ref() == Some(&a.id))
            .collect()
    };

    let fetcher = AgyCliQuotaFetcher::default();
    let mut entries = Vec::with_capacity(selected.len());
    for acc in selected {
        let is_active = active_id.as_ref() == Some(&acc.id);
        let report = match cache.get_fresh(&acc.id, now) {
            Some(fresh) => Some(fresh),
            None => {
                if is_active && provider == ProviderKind::Agy {
                    match fetcher.fetch_quota(&acc.id, now).await {
                        Ok(live) => {
                            let _ = cache.insert(live.clone(), now);
                            Some(live)
                        }
                        Err(err) => {
                            tracing::warn!(account = %acc.id, error = %err, "live quota fetch failed; falling back to cache");
                            cache.get_stale(&acc.id)
                        }
                    }
                } else {
                    cache.get_stale(&acc.id)
                }
            }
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

    let payload = UsagePayload {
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
    };
    output::render_usage(cli, &payload)
}

fn import_active_session<K, C>(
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
    vault.upsert(AccountRecord {
        id: id.clone(),
        provider,
        display_name: None,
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
    raw_key: &str,
    now: chrono::DateTime<Utc>,
) -> Result<()> {
    let trimmed = raw_key.trim();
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
    raw_token: &str,
    now: chrono::DateTime<Utc>,
) -> Result<()> {
    let trimmed = raw_token.trim();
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
                "{reason}; verify the token or run `agy-switch add` to login via browser"
            )),
            crate::core::RefreshError::Transient { reason } => AppError::Transient(reason),
            crate::core::RefreshError::Unsupported(reason) => AppError::Unsupported(reason),
        })?;
    ensure_default_auth_method(&mut envelope);
    let jwt_email = envelope.id_token.as_ref().and_then(|t| {
        use secrecy::ExposeSecret;
        crate::providers::agy::decode_jwt_email(t.expose_secret())
    });
    let email = if let Some(found) = jwt_email {
        found
    } else {
        let access = envelope.access_token.as_ref().ok_or_else(|| {
            AppError::AuthRequired("could not determine account email from token".to_owned())
        })?;
        oauth.fetch_userinfo(access).await?.email
    };
    let id = AccountId::parse(&email)?;
    vault.upsert(AccountRecord {
        id: id.clone(),
        provider: ProviderKind::Agy,
        display_name: None,
        source: AccountSource::Manual,
        envelope,
        last_updated: now,
    })?;
    render_added_account(cli, ProviderKind::Agy, &id, "manual", "manual token")
}

async fn cmd_add(
    cli: &Cli,
    provider: ProviderKind,
    paths: &RuntimePaths,
    token: Option<&str>,
    browser: BrowserChoice,
) -> Result<()> {
    let vault = open_vault(paths)?;
    let now = Utc::now();

    match provider {
        ProviderKind::Codex => {
            if let Some(raw_key) = token {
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
            if token.is_some() {
                return Err(AppError::Unsupported(
                    "manual --token import for provider 'claude' is not supported; sign in via the native 'claude' CLI and run `agy-switch --provider claude add`".to_owned(),
                )
                .into());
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

    if let Some(raw_token) = token {
        return cmd_add_agy_token(cli, &vault, raw_token, now).await;
    }

    let open_mode = match browser {
        BrowserChoice::Default => BrowserOpenMode::OpenDefault,
        BrowserChoice::None => BrowserOpenMode::PrintOnly,
    };
    let oauth = build_oauth_client()?;
    let (id, envelope) = oauth.browser_login_with_mode(open_mode).await?;
    vault.upsert(AccountRecord {
        id: id.clone(),
        provider,
        display_name: None,
        source: AccountSource::Oauth,
        envelope,
        last_updated: now,
    })?;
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
    let vault = open_vault(paths)?;
    let mut data: VaultData = if vault.path().exists() {
        vault.load()?
    } else {
        VaultData::default()
    };

    let report = ide_sqlite::sync_from_ide(ide_paths, &mut data, provider, Utc::now()).await?;
    if report.dirty() {
        vault.save(&data)?;
    }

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

fn cmd_remove(cli: &Cli, provider: ProviderKind, paths: &RuntimePaths, target: &str) -> Result<()> {
    let vault = open_vault(paths)?;
    let accounts = load_accounts_or_empty(&vault, provider)?;
    let record = resolve_target(&accounts, target)?;
    let removed_id = record.id.clone();
    vault.remove(provider, &removed_id)?;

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
    let vault = open_vault(paths)?;
    let accounts = load_accounts_or_empty(&vault, provider)?;
    let cache = open_cache(paths, config);
    let active_id = read_active_email(provider).ok_or_else(|| {
        AppError::NotFound("no active account detected in OS credential store".to_owned())
    })?;
    let now = Utc::now();

    let fetcher = AgyCliQuotaFetcher::default();
    let active_report = if let Some(fresh) = cache.get_fresh(&active_id, now) {
        fresh
    } else {
        let live = fetcher.fetch_quota(&active_id, now).await?;
        let _ = cache.insert(live.clone(), now);
        live
    };
    let current_lowest = score_report(&active_report, &config.scoring).lowest_pct;

    let prepared: Vec<(AccountId, TokenHealth, QuotaReport)> = accounts
        .iter()
        .filter_map(|acc| {
            let report = if acc.id == active_id {
                active_report.clone()
            } else {
                cache.get_stale(&acc.id)?
            };
            let health = classify_token_health(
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

    let guard_cfg = GuardConfig {
        threshold_pct: config.guard.threshold_pct,
        target_group: config.guard.target_group.clone(),
    };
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
        let store = AgyKeyringStore::default();
        let refresher = build_oauth_client()?;
        let session = SessionManager::new(&vault, &store, &refresher, paths.event.clone());
        session
            .switch_to(
                provider,
                target,
                now,
                SwitchOptions {
                    force: cli.force,
                    ..SwitchOptions::default()
                },
            )
            .map_err(map_switch_error)?;
    }

    Ok((decision, Some(current_lowest)))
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
        run_watch_loop(&watch_cfg, &NoopNotifier, || async {
            let (decision, _) = run_guard_cycle(cli, provider, paths, &config, mode)
                .await
                .map_err(|err| AppError::Transient(err.to_string()))?;
            Ok(decision)
        })
        .await?;
    } else {
        let notifier = DesktopNotifier::default();
        run_watch_loop(&watch_cfg, &notifier, || async {
            let (decision, _) = run_guard_cycle(cli, provider, paths, &config, mode)
                .await
                .map_err(|err| AppError::Transient(err.to_string()))?;
            Ok(decision)
        })
        .await?;
    }
    Ok(())
}

fn cmd_vault_check(cli: &Cli, paths: &RuntimePaths) -> Result<()> {
    let vault = open_vault(paths)?;
    let integrity = vault.check_integrity();
    if let VaultIntegrity::Corrupt { reason } = integrity {
        return Err(AppError::VaultCorrupt(reason).into());
    }
    output::render_vault_check(cli, paths, &integrity)
}

async fn cmd_update(cli: &Cli, paths: &RuntimePaths) -> Result<()> {
    let http = HttpClient::new()?;
    let endpoints = UpdateEndpoints::from_env_or_default();
    let install_method = detect_current_install_method();
    let result = check_for_update(
        &http,
        &endpoints,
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

    output::render_update(cli, &result)
}

fn maybe_print_update_hint(cli: &Cli, paths: &RuntimePaths) {
    if cli.silent || cli.effective_format() == OutputFormat::Json {
        return;
    }
    if is_update_check_disabled(std::env::var(ENV_NO_UPDATE_CHECK).ok().as_deref()) {
        return;
    }
    let cache = UpdateCache::with_default_ttl(paths.update_cache.clone());
    if let Some(cached) = cache.read_fresh(Utc::now())
        && cached.update_available
    {
        output::render_update_hint(&cached);
    }
}

#[cfg(test)]
mod tests {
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
                extra: serde_json::Map::new(),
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
                "oauthAccount": { "emailAddress": "claude.user@example.com" }
            })
            .to_string(),
        )
        .expect("write claude.json");

        let imported = import_active_session(&vault, &store, ProviderKind::Claude, now)
            .expect("import active claude session");
        assert_eq!(imported.as_str(), "claude.user@example.com");
        assert!(
            vault
                .find(ProviderKind::Claude, &imported)
                .expect("find")
                .is_some()
        );
    }
}
