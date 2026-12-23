//! Claude accounts managed by Orca.
//!
//! Orca keeps one Claude config directory per account and starts agents in the selected
//! one. Claude refresh tokens are single-use, so copying one account's tokens into another
//! directory signs out whichever copy refreshes second. In this setup tokshift therefore
//! switches accounts through Orca and treats each directory as the owner of its tokens.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use super::claude::{
    CLAUDE_CONFIG_DIR_ENV, ClaudeCredentialStore, ORCA_CLAUDE_CONFIG_DIR_ENV,
    ORCA_CLAUDE_PROFILE_POINTER_ENV, is_orca_managed_home, non_empty_config_dir,
    read_orca_profile_pointer, resolve_claude_paths, resolve_orca_pointer_path,
};
use crate::core::{
    AccountId, ActiveCredential, AppError, CredentialEnvelope, CredentialStore, ProviderKind,
};
use crate::infra::orca::OrcaAccountSelector;

/// Account name Orca uses for Claude's own sign-in outside its managed profiles.
const SYSTEM_ACCOUNT: &str = "system";

/// How to sign in to a Claude account when Orca manages them.
pub const ORCA_CLAUDE_SIGN_IN_HINT: &str = "run `orca account add --agent claude` in a terminal";

/// One Claude sign-in known to Orca.
#[derive(Debug, Clone)]
pub struct OrcaClaudeAccount {
    /// Identifier accepted by `orca account select`.
    pub orca_id: String,
    pub store: ClaudeCredentialStore,
}

impl OrcaClaudeAccount {
    /// Whether this is Claude's own sign-in in `~/.claude`, which Orca cannot remove.
    pub fn is_system(&self) -> bool {
        self.orca_id == SYSTEM_ACCOUNT
    }
}

/// Every Claude sign-in known to Orca, the selected one first.
#[derive(Debug, Clone)]
pub struct OrcaClaudeAccounts {
    accounts: Vec<OrcaClaudeAccount>,
    has_selection: bool,
}

impl OrcaClaudeAccounts {
    /// Finds Orca's Claude accounts, or `None` when Orca does not manage Claude here or the
    /// user points Claude at a config directory of their own.
    ///
    /// Not supported on macOS, where Claude keeps tokens in the Keychain instead.
    pub fn detect() -> Option<Self> {
        if cfg!(target_os = "macos") {
            return None;
        }
        let pointer_env = std::env::var_os(ORCA_CLAUDE_PROFILE_POINTER_ENV);
        let pointer = resolve_orca_pointer_path(pointer_env.as_deref(), dirs::config_dir())?;
        let root = pointer.parent()?;
        let has_own_config_dir = [CLAUDE_CONFIG_DIR_ENV, ORCA_CLAUDE_CONFIG_DIR_ENV]
            .into_iter()
            .filter_map(|key| non_empty_config_dir(std::env::var_os(key).as_deref()))
            .any(|dir| !is_orca_managed_home(root, &dir));
        if has_own_config_dir {
            return None;
        }
        Self::from_pointer(&pointer, dirs::home_dir())
    }

    /// Lists the accounts stored next to Orca's `pointer` file.
    pub fn from_pointer(pointer: &Path, user_home: Option<PathBuf>) -> Option<Self> {
        let selected = read_orca_profile_pointer(pointer);
        let mut homes: Vec<(String, PathBuf)> = std::fs::read_dir(pointer.parent()?)
            .ok()?
            .flatten()
            .filter_map(|entry| read_profile(&entry.path()))
            .collect();
        if homes.is_empty() {
            return None;
        }
        homes.sort();

        let mut accounts: Vec<OrcaClaudeAccount> = Vec::with_capacity(homes.len() + 1);
        let mut has_selection = false;
        for (orca_id, home) in homes {
            let account = OrcaClaudeAccount {
                orca_id,
                store: ClaudeCredentialStore::for_orca_home(&home),
            };
            if selected.as_ref() == Some(&home) {
                has_selection = true;
                accounts.insert(0, account);
            } else {
                accounts.push(account);
            }
        }

        if let Some(user_home) = user_home
            && let Ok((creds_path, claude_json_path)) =
                resolve_claude_paths(None, Some(user_home.clone()))
            && creds_path.is_file()
        {
            let system = OrcaClaudeAccount {
                orca_id: SYSTEM_ACCOUNT.to_owned(),
                store: ClaudeCredentialStore::with_paths(creds_path, claude_json_path)
                    .owning_tokens(),
            };
            let is_selected = selected.is_none_or(|dir| dir == user_home.join(".claude"));
            if is_selected {
                has_selection = true;
                accounts.insert(0, system);
            } else {
                accounts.push(system);
            }
        }
        Some(Self {
            accounts,
            has_selection,
        })
    }

    /// The account Orca starts new agents with.
    fn selected(&self) -> Option<&OrcaClaudeAccount> {
        self.accounts.first().filter(|_| self.has_selection)
    }

    /// Makes `cmd` start Claude with the selected account. A terminal keeps the config
    /// directory it was opened with, which is outdated after a switch.
    pub fn use_selected_account(&self, cmd: &mut Command) {
        let Some(account) = self.selected() else {
            return;
        };
        let config_dir = account.store.creds_path().and_then(Path::parent);
        for key in [CLAUDE_CONFIG_DIR_ENV, ORCA_CLAUDE_CONFIG_DIR_ENV] {
            match config_dir {
                Some(dir) if !account.is_system() => cmd.env(key, dir),
                _ => cmd.env_remove(key),
            };
        }
    }

    /// Signed-in accounts with their emails; an email found twice keeps the first entry.
    pub fn signed_in(&self) -> Vec<(AccountId, &OrcaClaudeAccount)> {
        let mut found: Vec<(AccountId, &OrcaClaudeAccount)> = Vec::new();
        for account in &self.accounts {
            match account.store.read_active(ProviderKind::Claude) {
                Ok(Some(ActiveCredential {
                    account_id: Some(id),
                    ..
                })) if found.iter().all(|(known, _)| *known != id) => found.push((id, account)),
                Ok(_) => {}
                Err(err) => {
                    tracing::debug!(error = %err, "skipping unreadable Orca Claude profile");
                }
            }
        }
        found
    }

    /// Finds the sign-in for `id`.
    pub fn find(&self, id: &AccountId) -> Option<&OrcaClaudeAccount> {
        self.signed_in()
            .into_iter()
            .find_map(|(known, account)| (known == *id).then_some(account))
    }
}

/// Reads `<dir>/profile.json`, returning the account id and its Claude config directory.
fn read_profile(dir: &Path) -> Option<(String, PathBuf)> {
    let raw = std::fs::read(dir.join("profile.json")).ok()?;
    let profile: Value = serde_json::from_slice(&raw).ok()?;
    // WSL profiles belong to a Claude install this process cannot switch.
    if profile.get("runtime").and_then(Value::as_str) != Some("host") {
        return None;
    }
    let id = profile.get("accountId")?.as_str()?.to_owned();
    let home = dir.join("home");
    home.is_dir().then_some((id, home))
}

/// [`CredentialStore`] that activates an account by selecting it in Orca.
///
/// `write_active` never writes tokens: the selected directory already holds its own.
#[derive(Debug)]
pub struct OrcaClaudeStore<'a, S> {
    accounts: &'a OrcaClaudeAccounts,
    selector: &'a S,
}

impl<'a, S: OrcaAccountSelector> OrcaClaudeStore<'a, S> {
    pub fn new(accounts: &'a OrcaClaudeAccounts, selector: &'a S) -> Self {
        Self { accounts, selector }
    }
}

impl<S: OrcaAccountSelector> CredentialStore for OrcaClaudeStore<'_, S> {
    fn read_active(&self, provider: ProviderKind) -> Result<Option<ActiveCredential>, AppError> {
        self.accounts
            .selected()
            .map_or(Ok(None), |account| account.store.read_active(provider))
    }

    fn write_active(
        &self,
        _provider: ProviderKind,
        account_id: &AccountId,
        _envelope: &CredentialEnvelope,
    ) -> Result<(), AppError> {
        let account = self.accounts.find(account_id).ok_or_else(|| {
            AppError::NotFound(format!(
                "{account_id} in Orca, which manages Claude accounts on this computer; {ORCA_CLAUDE_SIGN_IN_HINT} and sign in with it"
            ))
        })?;
        self.selector.select_claude_account(&account.orca_id)
    }

    fn owns_tokens(&self) -> bool {
        true
    }
}
