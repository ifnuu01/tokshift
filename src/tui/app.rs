//! Pure TUI state machine, commands, events, and transitions (zero rendering or I/O).

use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ratatui::widgets::ListState;

use crate::core::scoring::{ScoreSummary, score_report};
use crate::core::{
    AccountId, AccountSource, ProviderKind, QuotaReport, ScoringConfig, TokenHealth,
};

/// Providers in header-tab order.
pub const PROVIDER_TABS: [ProviderKind; 3] =
    [ProviderKind::Agy, ProviderKind::Claude, ProviderKind::Codex];

/// Returns the next (`forward`) or previous provider in tab order, wrapping around.
pub fn cycle_provider(current: ProviderKind, forward: bool) -> ProviderKind {
    let len = PROVIDER_TABS.len();
    let idx = PROVIDER_TABS
        .iter()
        .position(|p| *p == current)
        .unwrap_or(0);
    let next = if forward { idx + 1 } else { idx + len - 1 } % len;
    PROVIDER_TABS[next]
}

/// Default lifetime of a transient status banner.
pub const BANNER_DURATION: Duration = Duration::from_secs(4);
/// Warnings and errors stay longer because they usually say what to do next.
pub const PROBLEM_BANNER_DURATION: Duration = Duration::from_secs(12);
/// Upper bound for a progress banner; normally the action's result replaces it.
const PROGRESS_BANNER_DURATION: Duration = Duration::from_secs(600);

/// Visual and provider configuration passed into the TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TuiOptions {
    pub ascii: bool,
    pub no_color: bool,
    pub active_provider: ProviderKind,
    pub force: bool,
}

impl Default for TuiOptions {
    fn default() -> Self {
        Self {
            ascii: false,
            no_color: false,
            active_provider: ProviderKind::Agy,
            force: false,
        }
    }
}

/// View model representing a single account row in the TUI.
#[derive(Debug, Clone)]
pub struct AccountView {
    pub id: AccountId,
    pub display_name: Option<String>,
    pub source: AccountSource,
    pub is_active: bool,
    pub token_health: TokenHealth,
    pub quota: Option<QuotaReport>,
    pub score: Option<ScoreSummary>,
    pub is_stale: bool,
    pub is_refreshing: bool,
}

impl AccountView {
    /// Returns the preferred human-readable label for this account.
    pub fn label(&self) -> &str {
        self.display_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| self.id.as_str())
    }
}

/// Live Orca terminal pane eligible for interactive reload selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrcaPaneCandidate {
    pub handle: String,
    pub title: String,
    pub workspace_path: Option<String>,
    pub branch: Option<String>,
    pub agent_identity: Option<String>,
}

/// Active keyboard interaction mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputMode {
    Normal,
    Filter {
        query: String,
    },
    ConfirmDelete {
        account_id: AccountId,
    },
    ConfirmGlobalRefresh {
        running_pids: Vec<u32>,
    },
    SelectOrcaPane {
        candidates: Vec<OrcaPaneCandidate>,
        selected: usize,
        resume_command: String,
    },
    ConfirmOrcaReload {
        handle: String,
        title: String,
        workspace_path: Option<String>,
        agent_identity: Option<String>,
        resume_command: String,
    },
    ConfirmAdd {
        provider: ProviderKind,
    },
    Help,
}

/// Severity styling level for transient status banners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerSeverity {
    Info,
    Success,
    Warning,
    Error,
}

/// Expiring status banner rendered near the footer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Banner {
    pub message: String,
    pub severity: BannerSeverity,
    pub expires_at: Instant,
    /// Shown while an action runs and cleared when it reports back.
    pub is_progress: bool,
}

/// Commands emitted by the UI thread to the background async worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BgCommand {
    RefreshActive,
    RefreshAll { force_swap: bool },
    SwitchAccount(AccountId),
    SwitchBest,
    SyncIde,
    DeleteAccount(AccountId),
    AddAccount,
    ProbeOrcaReload,
    ConfirmOrcaReload { handle: String },
    SwitchProvider(ProviderKind),
}

/// Events sent back from the background async worker to the UI thread.
#[derive(Debug, Clone)]
pub enum BgEvent {
    QuotaUpdated {
        account_id: AccountId,
        report: QuotaReport,
        is_stale: bool,
    },
    SwitchCompleted {
        account_id: AccountId,
        severity: BannerSeverity,
        message: String,
    },
    SwitchFailed {
        account_id: Option<AccountId>,
        error: String,
    },
    SyncCompleted {
        message: String,
        accounts: Option<Vec<AccountView>>,
    },
    DeleteCompleted {
        account_id: AccountId,
        message: String,
    },
    ActionError {
        account_id: Option<AccountId>,
        error: String,
    },
    StateReloaded {
        accounts: Vec<AccountView>,
        running_pids: Vec<u32>,
        message: Option<(BannerSeverity, String)>,
    },
    OrcaReloadCandidate {
        handle: String,
        title: String,
        workspace_path: Option<String>,
        agent_identity: Option<String>,
        resume_command: String,
    },
    OrcaReloadCandidates {
        candidates: Vec<OrcaPaneCandidate>,
        resume_command: String,
    },
    ProviderSwitched {
        provider: ProviderKind,
        accounts: Vec<AccountView>,
        running_pids: Vec<u32>,
        message: Option<(BannerSeverity, String)>,
    },
    ProviderSwitchFailed {
        provider: ProviderKind,
        error: String,
    },
    StatusMessage {
        severity: BannerSeverity,
        message: String,
    },
}

/// High-level semantic user actions produced from raw terminal key events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Up,
    Down,
    Select,
    SwitchBest,
    RefreshActive,
    RefreshAll,
    SyncIde,
    RequestOrcaReload,
    RequestAdd,
    RequestDelete,
    OpenFilter,
    ToggleHelp,
    NextProvider,
    PrevProvider,
    Quit,
    ConfirmYes,
    ConfirmNo,
    FilterChar(char),
    FilterBackspace,
    FilterSubmit,
}

/// Full TUI state owned by the event loop and borrowed by the renderer.
#[derive(Debug, Clone)]
pub struct App {
    pub accounts: Vec<AccountView>,
    pub list_state: ListState,
    pub mode: InputMode,
    pub banner: Option<Banner>,
    pub running_pids: Vec<u32>,
    /// Orca owns the Claude sign-ins, so adding an account happens there.
    pub claude_managed_by_orca: bool,
    pub last_error: Option<String>,
    pub should_quit: bool,
    pub options: TuiOptions,
    pub scoring_config: ScoringConfig,
    pub now: DateTime<Utc>,
    pending_provider_switches: u32,
}

impl App {
    /// Creates a new [`App`] selecting the active account (or the first row) when available.
    pub fn new(
        accounts: Vec<AccountView>,
        options: TuiOptions,
        scoring_config: ScoringConfig,
        now: DateTime<Utc>,
    ) -> Self {
        let mut list_state = ListState::default();
        if let Some(active_idx) = accounts.iter().position(|acc| acc.is_active) {
            list_state.select(Some(active_idx));
        } else if !accounts.is_empty() {
            list_state.select(Some(0));
        }

        Self {
            accounts,
            list_state,
            mode: InputMode::Normal,
            banner: None,
            running_pids: Vec::new(),
            claude_managed_by_orca: false,
            last_error: None,
            should_quit: false,
            options,
            scoring_config,
            now,
            pending_provider_switches: 0,
        }
    }

    /// Returns the indices into `self.accounts` matching the current filter query.
    pub fn filtered_indices(&self) -> Vec<usize> {
        let query = match &self.mode {
            InputMode::Filter { query } => query.trim().to_ascii_lowercase(),
            InputMode::Normal
            | InputMode::ConfirmDelete { .. }
            | InputMode::ConfirmGlobalRefresh { .. }
            | InputMode::SelectOrcaPane { .. }
            | InputMode::ConfirmOrcaReload { .. }
            | InputMode::ConfirmAdd { .. }
            | InputMode::Help => return (0..self.accounts.len()).collect(),
        };

        if query.is_empty() {
            return (0..self.accounts.len()).collect();
        }

        self.accounts
            .iter()
            .enumerate()
            .filter(|(_, acc)| {
                acc.id.as_str().to_ascii_lowercase().contains(&query)
                    || acc
                        .display_name
                        .as_deref()
                        .is_some_and(|name| name.to_ascii_lowercase().contains(&query))
            })
            .map(|(idx, _)| idx)
            .collect()
    }

    /// Returns the currently highlighted account, respecting any active filter.
    pub fn selected_account(&self) -> Option<&AccountView> {
        let filtered = self.filtered_indices();
        let selected_pos = self.list_state.selected()?;
        let account_idx = *filtered.get(selected_pos)?;
        self.accounts.get(account_idx)
    }

    /// Displays a transient banner that automatically clears after [`BANNER_DURATION`].
    pub fn set_banner(&mut self, severity: BannerSeverity, message: impl Into<String>) {
        self.set_banner_at(severity, message, Instant::now());
    }

    /// Displays a transient banner expiring relative to `now` (deterministic for tests).
    pub fn set_banner_at(
        &mut self,
        severity: BannerSeverity,
        message: impl Into<String>,
        now: Instant,
    ) {
        let duration = match severity {
            BannerSeverity::Info | BannerSeverity::Success => BANNER_DURATION,
            BannerSeverity::Warning | BannerSeverity::Error => PROBLEM_BANNER_DURATION,
        };
        self.banner = Some(Banner {
            message: message.into(),
            severity,
            expires_at: now + duration,
            is_progress: false,
        });
    }

    /// Displays a banner that stays until the running action reports back.
    fn set_progress(&mut self, message: impl Into<String>) {
        self.banner = Some(Banner {
            message: message.into(),
            severity: BannerSeverity::Info,
            expires_at: Instant::now() + PROGRESS_BANNER_DURATION,
            is_progress: true,
        });
    }

    fn clear_progress(&mut self) {
        if self.banner.as_ref().is_some_and(|b| b.is_progress) {
            self.banner = None;
        }
    }

    /// Advances time-based UI state, expiring stale banners.
    pub fn tick(&mut self, now: Instant) {
        if let Some(banner) = &self.banner
            && now >= banner.expires_at
        {
            self.banner = None;
        }
    }

    /// Applies a semantic user action, returning an optional background command.
    pub fn handle_action(&mut self, action: Action) -> Option<BgCommand> {
        match &self.mode {
            InputMode::Normal => self.handle_normal_action(action),
            InputMode::Filter { .. } => {
                self.handle_filter_action(action);
                None
            }
            InputMode::ConfirmDelete { .. } => self.handle_confirm_delete_action(action),
            InputMode::ConfirmGlobalRefresh { .. } => self.handle_confirm_refresh_action(action),
            InputMode::SelectOrcaPane { .. } => {
                self.handle_select_orca_pane_action(action);
                None
            }
            InputMode::ConfirmOrcaReload { .. } => self.handle_confirm_orca_reload_action(action),
            InputMode::ConfirmAdd { .. } => self.handle_confirm_add_action(action),
            InputMode::Help => {
                self.handle_help_action(action);
                None
            }
        }
    }

    fn handle_normal_action(&mut self, action: Action) -> Option<BgCommand> {
        if self.pending_provider_switches > 0
            && matches!(
                action,
                Action::SwitchBest
                    | Action::RefreshActive
                    | Action::RefreshAll
                    | Action::SyncIde
                    | Action::RequestOrcaReload
                    | Action::RequestAdd
            )
        {
            return None;
        }

        match action {
            Action::Up => {
                self.move_selection(-1);
                None
            }
            Action::Down => {
                self.move_selection(1);
                None
            }
            Action::Select => self.request_switch_selected(),
            Action::SwitchBest => {
                self.set_progress("Finding the account with the most quota left...");
                Some(BgCommand::SwitchBest)
            }
            Action::RefreshActive => {
                self.mark_active_refreshing(true);
                self.set_progress("Refreshing the active account...");
                Some(BgCommand::RefreshActive)
            }
            Action::RefreshAll => {
                if self.options.active_provider == ProviderKind::Agy
                    && !self.running_pids.is_empty()
                {
                    self.mode = InputMode::ConfirmGlobalRefresh {
                        running_pids: self.running_pids.clone(),
                    };
                    return None;
                }
                self.mark_all_refreshing(true);
                self.set_progress("Refreshing all accounts...");
                Some(BgCommand::RefreshAll { force_swap: false })
            }
            Action::SyncIde => self.request_ide_sync(),
            Action::RequestOrcaReload => {
                self.set_progress("Inspecting Orca panes...");
                Some(BgCommand::ProbeOrcaReload)
            }
            Action::RequestAdd => {
                self.mode = InputMode::ConfirmAdd {
                    provider: self.options.active_provider,
                };
                None
            }
            Action::RequestDelete => {
                if let Some(selected) = self.selected_account() {
                    self.mode = InputMode::ConfirmDelete {
                        account_id: selected.id.clone(),
                    };
                }
                None
            }
            Action::OpenFilter => {
                self.mode = InputMode::Filter {
                    query: String::new(),
                };
                self.clamp_selection();
                None
            }
            Action::ToggleHelp => {
                self.mode = InputMode::Help;
                None
            }
            Action::NextProvider => {
                Some(self.switch_provider(cycle_provider(self.options.active_provider, true)))
            }
            Action::PrevProvider => {
                Some(self.switch_provider(cycle_provider(self.options.active_provider, false)))
            }
            Action::Quit => {
                self.should_quit = true;
                None
            }
            Action::ConfirmYes
            | Action::ConfirmNo
            | Action::FilterChar(_)
            | Action::FilterBackspace
            | Action::FilterSubmit => None,
        }
    }

    fn handle_filter_action(&mut self, action: Action) {
        match action {
            Action::FilterChar(ch) => {
                if let InputMode::Filter { query } = &mut self.mode {
                    query.push(ch);
                }
                self.clamp_selection();
            }
            Action::FilterBackspace => {
                if let InputMode::Filter { query } = &mut self.mode {
                    query.pop();
                }
                self.clamp_selection();
            }
            Action::Up => self.move_selection(-1),
            Action::Down => self.move_selection(1),
            Action::FilterSubmit => {
                let target_idx = self
                    .list_state
                    .selected()
                    .and_then(|pos| self.filtered_indices().get(pos).copied());
                self.mode = InputMode::Normal;
                if let Some(idx) = target_idx {
                    self.list_state.select(Some(idx));
                } else {
                    self.clamp_selection();
                }
            }
            Action::Quit | Action::ConfirmNo => {
                self.mode = InputMode::Normal;
                self.clamp_selection();
            }
            Action::Select
            | Action::SwitchBest
            | Action::RefreshActive
            | Action::RefreshAll
            | Action::SyncIde
            | Action::RequestOrcaReload
            | Action::RequestAdd
            | Action::RequestDelete
            | Action::OpenFilter
            | Action::ToggleHelp
            | Action::NextProvider
            | Action::PrevProvider
            | Action::ConfirmYes => {}
        }
    }

    fn handle_confirm_delete_action(&mut self, action: Action) -> Option<BgCommand> {
        let account_id = match &self.mode {
            InputMode::ConfirmDelete { account_id } => account_id.clone(),
            InputMode::Normal
            | InputMode::Filter { .. }
            | InputMode::ConfirmGlobalRefresh { .. }
            | InputMode::SelectOrcaPane { .. }
            | InputMode::ConfirmOrcaReload { .. }
            | InputMode::ConfirmAdd { .. }
            | InputMode::Help => return None,
        };

        match action {
            Action::ConfirmYes => {
                self.mode = InputMode::Normal;
                Some(BgCommand::DeleteAccount(account_id))
            }
            Action::ConfirmNo | Action::Quit => {
                self.mode = InputMode::Normal;
                self.set_banner(BannerSeverity::Info, "Delete cancelled.");
                None
            }
            Action::Up
            | Action::Down
            | Action::Select
            | Action::SwitchBest
            | Action::RefreshActive
            | Action::RefreshAll
            | Action::SyncIde
            | Action::RequestOrcaReload
            | Action::RequestAdd
            | Action::RequestDelete
            | Action::OpenFilter
            | Action::ToggleHelp
            | Action::NextProvider
            | Action::PrevProvider
            | Action::FilterChar(_)
            | Action::FilterBackspace
            | Action::FilterSubmit => None,
        }
    }

    fn handle_confirm_refresh_action(&mut self, action: Action) -> Option<BgCommand> {
        match action {
            Action::ConfirmYes => {
                self.mode = InputMode::Normal;
                self.mark_all_refreshing(true);
                self.set_banner(
                    BannerSeverity::Warning,
                    "Refreshing all accounts (inspect-swap enabled)...",
                );
                Some(BgCommand::RefreshAll { force_swap: true })
            }
            Action::ConfirmNo | Action::Quit => {
                self.mode = InputMode::Normal;
                self.set_banner(BannerSeverity::Info, "Global refresh cancelled.");
                None
            }
            Action::Up
            | Action::Down
            | Action::Select
            | Action::SwitchBest
            | Action::RefreshActive
            | Action::RefreshAll
            | Action::SyncIde
            | Action::RequestOrcaReload
            | Action::RequestAdd
            | Action::RequestDelete
            | Action::OpenFilter
            | Action::ToggleHelp
            | Action::NextProvider
            | Action::PrevProvider
            | Action::FilterChar(_)
            | Action::FilterBackspace
            | Action::FilterSubmit => None,
        }
    }

    fn move_orca_pane_selection(&mut self, delta: isize) {
        let is_empty = match &mut self.mode {
            InputMode::SelectOrcaPane {
                candidates,
                selected,
                ..
            } => {
                if candidates.is_empty() {
                    true
                } else {
                    let current = (*selected).min(candidates.len() - 1);
                    *selected = if delta < 0 {
                        current.saturating_sub(delta.unsigned_abs())
                    } else {
                        current
                            .saturating_add(delta.unsigned_abs())
                            .min(candidates.len() - 1)
                    };
                    false
                }
            }
            InputMode::Normal
            | InputMode::Filter { .. }
            | InputMode::ConfirmDelete { .. }
            | InputMode::ConfirmGlobalRefresh { .. }
            | InputMode::ConfirmOrcaReload { .. }
            | InputMode::ConfirmAdd { .. }
            | InputMode::Help => return,
        };
        if is_empty {
            self.mode = InputMode::Normal;
            self.set_banner(
                BannerSeverity::Warning,
                format!(
                    "No live {} agent pane found in Orca.",
                    self.options.active_provider
                ),
            );
        }
    }

    fn select_current_orca_pane(&mut self) {
        let chosen = match &self.mode {
            InputMode::SelectOrcaPane {
                candidates,
                selected,
                resume_command,
            } => {
                let idx = (*selected).min(candidates.len().saturating_sub(1));
                candidates
                    .get(idx)
                    .cloned()
                    .map(|candidate| (candidate, resume_command.clone()))
            }
            InputMode::Normal
            | InputMode::Filter { .. }
            | InputMode::ConfirmDelete { .. }
            | InputMode::ConfirmGlobalRefresh { .. }
            | InputMode::ConfirmOrcaReload { .. }
            | InputMode::ConfirmAdd { .. }
            | InputMode::Help => return,
        };
        if let Some((candidate, resume_command)) = chosen {
            self.banner = None;
            self.mode = InputMode::ConfirmOrcaReload {
                handle: candidate.handle,
                title: candidate.title,
                workspace_path: candidate.workspace_path,
                agent_identity: candidate.agent_identity,
                resume_command,
            };
        } else {
            self.mode = InputMode::Normal;
            self.set_banner(
                BannerSeverity::Warning,
                format!(
                    "No live {} agent pane found in Orca.",
                    self.options.active_provider
                ),
            );
        }
    }

    fn handle_select_orca_pane_action(&mut self, action: Action) {
        match action {
            Action::Up => self.move_orca_pane_selection(-1),
            Action::Down => self.move_orca_pane_selection(1),
            Action::Select => self.select_current_orca_pane(),
            Action::ConfirmNo | Action::Quit => {
                self.mode = InputMode::Normal;
                self.set_banner(BannerSeverity::Info, "Orca pane reload cancelled.");
            }
            Action::SwitchBest
            | Action::RefreshActive
            | Action::RefreshAll
            | Action::SyncIde
            | Action::RequestOrcaReload
            | Action::RequestAdd
            | Action::RequestDelete
            | Action::OpenFilter
            | Action::ToggleHelp
            | Action::NextProvider
            | Action::PrevProvider
            | Action::ConfirmYes
            | Action::FilterChar(_)
            | Action::FilterBackspace
            | Action::FilterSubmit => {}
        }
    }

    fn handle_confirm_orca_reload_action(&mut self, action: Action) -> Option<BgCommand> {
        let handle = match &self.mode {
            InputMode::ConfirmOrcaReload { handle, .. } => handle.clone(),
            InputMode::Normal
            | InputMode::Filter { .. }
            | InputMode::ConfirmDelete { .. }
            | InputMode::ConfirmGlobalRefresh { .. }
            | InputMode::SelectOrcaPane { .. }
            | InputMode::ConfirmAdd { .. }
            | InputMode::Help => return None,
        };

        match action {
            Action::ConfirmYes => {
                self.mode = InputMode::Normal;
                self.set_progress("Reloading Orca pane...");
                Some(BgCommand::ConfirmOrcaReload { handle })
            }
            Action::ConfirmNo | Action::Quit => {
                self.mode = InputMode::Normal;
                self.set_banner(BannerSeverity::Info, "Orca pane reload cancelled.");
                None
            }
            Action::Up
            | Action::Down
            | Action::Select
            | Action::SwitchBest
            | Action::RefreshActive
            | Action::RefreshAll
            | Action::SyncIde
            | Action::RequestOrcaReload
            | Action::RequestAdd
            | Action::RequestDelete
            | Action::OpenFilter
            | Action::ToggleHelp
            | Action::NextProvider
            | Action::PrevProvider
            | Action::FilterChar(_)
            | Action::FilterBackspace
            | Action::FilterSubmit => None,
        }
    }

    fn handle_confirm_add_action(&mut self, action: Action) -> Option<BgCommand> {
        let provider = match &self.mode {
            InputMode::ConfirmAdd { provider } => *provider,
            InputMode::Normal
            | InputMode::Filter { .. }
            | InputMode::ConfirmDelete { .. }
            | InputMode::ConfirmGlobalRefresh { .. }
            | InputMode::SelectOrcaPane { .. }
            | InputMode::ConfirmOrcaReload { .. }
            | InputMode::Help => return None,
        };

        match action {
            Action::ConfirmYes => {
                self.mode = InputMode::Normal;
                let msg = if provider == ProviderKind::Agy {
                    "Finish signing in to agy in your browser...".to_owned()
                } else if provider == ProviderKind::Claude && self.claude_managed_by_orca {
                    "Loading Claude accounts from Orca...".to_owned()
                } else {
                    format!("Importing active {provider} session...")
                };
                self.set_progress(msg);
                Some(BgCommand::AddAccount)
            }
            Action::ConfirmNo | Action::Quit => {
                self.mode = InputMode::Normal;
                self.set_banner(BannerSeverity::Info, "Add account cancelled.");
                None
            }
            Action::Up
            | Action::Down
            | Action::Select
            | Action::SwitchBest
            | Action::RefreshActive
            | Action::RefreshAll
            | Action::SyncIde
            | Action::RequestOrcaReload
            | Action::RequestAdd
            | Action::RequestDelete
            | Action::OpenFilter
            | Action::ToggleHelp
            | Action::NextProvider
            | Action::PrevProvider
            | Action::FilterChar(_)
            | Action::FilterBackspace
            | Action::FilterSubmit => None,
        }
    }

    fn handle_help_action(&mut self, action: Action) {
        match action {
            Action::ToggleHelp | Action::Quit | Action::ConfirmNo | Action::Select => {
                self.mode = InputMode::Normal;
            }
            Action::Up
            | Action::Down
            | Action::SwitchBest
            | Action::RefreshActive
            | Action::RefreshAll
            | Action::SyncIde
            | Action::RequestOrcaReload
            | Action::RequestAdd
            | Action::RequestDelete
            | Action::OpenFilter
            | Action::NextProvider
            | Action::PrevProvider
            | Action::ConfirmYes
            | Action::FilterChar(_)
            | Action::FilterBackspace
            | Action::FilterSubmit => {}
        }
    }

    fn request_ide_sync(&mut self) -> Option<BgCommand> {
        if self.options.active_provider != ProviderKind::Agy {
            self.set_banner(
                BannerSeverity::Info,
                "Only agy accounts can be synced from the IDE.",
            );
            return None;
        }
        self.set_progress("Syncing accounts from IDE...");
        Some(BgCommand::SyncIde)
    }

    fn request_switch_selected(&mut self) -> Option<BgCommand> {
        let selected = self.selected_account()?;
        let id = selected.id.clone();

        if selected.token_health.needs_reauth() && !self.options.force {
            // Offer the fix right away instead of naming a command to run elsewhere.
            self.set_banner(
                BannerSeverity::Warning,
                format!("{id} needs to sign in again before you can switch to it."),
            );
            self.mode = InputMode::ConfirmAdd {
                provider: self.options.active_provider,
            };
            return None;
        }

        self.set_progress(format!("Switching to {id}..."));
        Some(BgCommand::SwitchAccount(id))
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.filtered_indices().len();
        if len == 0 {
            self.list_state.select(None);
            return;
        }

        let current = self.list_state.selected().unwrap_or(0);
        let next = if delta < 0 {
            current.saturating_sub(delta.unsigned_abs())
        } else {
            current.saturating_add(delta.unsigned_abs()).min(len - 1)
        };
        self.list_state.select(Some(next));
    }

    /// Activates `provider`, clearing per-provider view state until the worker reloads it.
    fn switch_provider(&mut self, provider: ProviderKind) -> BgCommand {
        self.pending_provider_switches = self.pending_provider_switches.saturating_add(1);
        self.options.active_provider = provider;
        self.accounts.clear();
        self.running_pids.clear();
        self.list_state.select(None);
        self.mode = InputMode::Normal;
        self.last_error = None;
        self.set_banner(
            BannerSeverity::Info,
            format!("Loading {provider} accounts..."),
        );
        BgCommand::SwitchProvider(provider)
    }

    fn clamp_selection(&mut self) {
        let len = self.filtered_indices().len();
        if len == 0 {
            self.list_state.select(None);
        } else {
            let current = self.list_state.selected().unwrap_or(0);
            self.list_state.select(Some(current.min(len - 1)));
        }
    }

    fn mark_active_refreshing(&mut self, refreshing: bool) {
        if let Some(active) = self.accounts.iter_mut().find(|acc| acc.is_active) {
            active.is_refreshing = refreshing;
        }
    }

    fn mark_all_refreshing(&mut self, refreshing: bool) {
        for acc in &mut self.accounts {
            acc.is_refreshing = refreshing;
        }
    }

    /// Applies an event received from the background worker task.
    pub fn apply_event(&mut self, event: BgEvent) {
        match event {
            BgEvent::ProviderSwitched {
                provider,
                accounts,
                running_pids,
                message,
            } => {
                self.pending_provider_switches = self.pending_provider_switches.saturating_sub(1);
                if self.pending_provider_switches == 0 && provider == self.options.active_provider {
                    self.apply_state_reloaded(accounts, running_pids, message);
                }
            }
            BgEvent::ProviderSwitchFailed { provider, error } => {
                self.pending_provider_switches = self.pending_provider_switches.saturating_sub(1);
                if self.pending_provider_switches == 0 && provider == self.options.active_provider {
                    self.last_error = Some(error.clone());
                    self.set_banner(BannerSeverity::Error, error);
                }
            }
            other if self.pending_provider_switches > 0 => {
                let _ = other;
            }
            other => self.apply_active_provider_event(other),
        }
    }

    fn apply_active_provider_event(&mut self, event: BgEvent) {
        match event {
            BgEvent::QuotaUpdated {
                account_id,
                report,
                is_stale,
            } => {
                let score = score_report(&report, &self.scoring_config);
                if let Some(acc) = self.accounts.iter_mut().find(|a| a.id == account_id) {
                    acc.quota = Some(report);
                    acc.score = Some(score);
                    acc.is_stale = is_stale;
                    acc.is_refreshing = false;
                }
                self.clear_progress();
            }
            BgEvent::SwitchCompleted {
                account_id,
                severity,
                message,
            } => {
                for acc in &mut self.accounts {
                    acc.is_active = acc.id == account_id;
                }
                self.last_error = None;
                self.set_banner(severity, message);
            }
            BgEvent::SwitchFailed { account_id, error } => {
                if let Some(id) = account_id
                    && let Some(acc) = self.accounts.iter_mut().find(|a| a.id == id)
                {
                    acc.is_refreshing = false;
                }
                self.last_error = Some(error.clone());
                self.set_banner(BannerSeverity::Error, error);
            }
            BgEvent::SyncCompleted { message, accounts } => {
                if let Some(updated) = accounts {
                    self.accounts = updated;
                    self.clamp_selection();
                }
                self.set_banner(BannerSeverity::Success, message);
            }
            BgEvent::DeleteCompleted {
                account_id,
                message,
            } => {
                self.accounts.retain(|acc| acc.id != account_id);
                self.clamp_selection();
                self.set_banner(BannerSeverity::Success, message);
            }
            BgEvent::ActionError {
                account_id: _,
                error,
            } => {
                self.mark_all_refreshing(false);
                self.last_error = Some(error.clone());
                self.set_banner(BannerSeverity::Error, error);
            }
            BgEvent::StateReloaded {
                accounts,
                running_pids,
                message,
            } => self.apply_state_reloaded(accounts, running_pids, message),
            BgEvent::OrcaReloadCandidate {
                handle,
                title,
                workspace_path,
                agent_identity,
                resume_command,
            } => {
                if self.mode == InputMode::Normal {
                    self.banner = None;
                    self.mode = InputMode::ConfirmOrcaReload {
                        handle,
                        title,
                        workspace_path,
                        agent_identity,
                        resume_command,
                    };
                }
            }
            BgEvent::OrcaReloadCandidates {
                candidates,
                resume_command,
            } => self.apply_orca_reload_candidates(candidates, resume_command),
            BgEvent::ProviderSwitched { .. } | BgEvent::ProviderSwitchFailed { .. } => {}
            BgEvent::StatusMessage { severity, message } => {
                if matches!(severity, BannerSeverity::Warning | BannerSeverity::Error) {
                    self.mark_all_refreshing(false);
                }
                if severity == BannerSeverity::Error {
                    self.last_error = Some(message.clone());
                }
                self.set_banner(severity, message);
            }
        }
    }

    fn apply_orca_reload_candidates(
        &mut self,
        mut candidates: Vec<OrcaPaneCandidate>,
        resume_command: String,
    ) {
        if self.mode != InputMode::Normal {
            return;
        }
        match candidates.len() {
            0 => {
                self.set_banner(
                    BannerSeverity::Warning,
                    format!(
                        "No live {} agent pane found in Orca.",
                        self.options.active_provider
                    ),
                );
            }
            1 => {
                if let Some(single) = candidates.pop() {
                    self.banner = None;
                    self.mode = InputMode::ConfirmOrcaReload {
                        handle: single.handle,
                        title: single.title,
                        workspace_path: single.workspace_path,
                        agent_identity: single.agent_identity,
                        resume_command,
                    };
                }
            }
            _ => {
                self.banner = None;
                self.mode = InputMode::SelectOrcaPane {
                    candidates,
                    selected: 0,
                    resume_command,
                };
            }
        }
    }

    fn apply_state_reloaded(
        &mut self,
        accounts: Vec<AccountView>,
        running_pids: Vec<u32>,
        message: Option<(BannerSeverity, String)>,
    ) {
        let previously_selected_id = self.selected_account().map(|a| a.id.clone());
        self.clear_progress();
        self.accounts = accounts;
        self.running_pids = running_pids;
        self.mark_all_refreshing(false);

        if let Some(prev_id) = previously_selected_id
            && let Some(pos) = self.accounts.iter().position(|a| a.id == prev_id)
        {
            let filtered = self.filtered_indices();
            if let Some(filtered_pos) = filtered.iter().position(|&idx| idx == pos) {
                self.list_state.select(Some(filtered_pos));
            } else {
                self.clamp_selection();
            }
        } else if let Some(active_pos) = self.accounts.iter().position(|a| a.is_active) {
            let filtered = self.filtered_indices();
            if let Some(filtered_pos) = filtered.iter().position(|&idx| idx == active_pos) {
                self.list_state.select(Some(filtered_pos));
            } else {
                self.clamp_selection();
            }
        } else {
            self.clamp_selection();
        }

        if let Some((severity, text)) = message {
            if severity == BannerSeverity::Error {
                self.last_error = Some(text.clone());
            } else {
                self.last_error = None;
            }
            self.set_banner(severity, text);
        }
    }
}
