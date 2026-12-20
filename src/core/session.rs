//! Anti-logout session manager enforcing:
//! 1. Capture-Before-Switch
//! 2. Verify-Before-Activate
//! 3. Lossless Write
//! 4. Switch Event Emission (`active_switch.json`)

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};

use super::vault::{AccountRecord, AccountSource, VaultStore};
use super::{AccountId, AppError, CredentialEnvelope, ProviderKind, TokenHealth};
use crate::infra::crypto::KeyProvider;
use crate::infra::fs as infra_fs;

/// Default threshold below which an access token is proactively refreshed.
pub const DEFAULT_EXPIRING_SOON_SECS: i64 = 300;

/// Currently active credential read from the OS credential store.
#[derive(Debug, Clone)]
pub struct ActiveCredential {
    pub account_id: Option<AccountId>,
    pub envelope: CredentialEnvelope,
}

/// Typed refresh outcome distinguishing permanent auth failures from transient errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshError {
    NeedsReauth { reason: String },
    Transient { reason: String },
}

/// Abstraction over the active OS credential store (e.g., Win `CredMan` / macOS Keychain).
pub trait CredentialStore: Send + Sync {
    /// Reads the currently active credential envelope for `provider`, if any.
    fn read_active(&self, provider: ProviderKind) -> Result<Option<ActiveCredential>, AppError>;

    /// Writes the full, lossless credential envelope for `provider`.
    fn write_active(
        &self,
        provider: ProviderKind,
        account_id: &AccountId,
        envelope: &CredentialEnvelope,
    ) -> Result<(), AppError>;
}

/// Abstraction over provider OAuth token refresh.
pub trait TokenRefresher: Send + Sync {
    fn refresh(
        &self,
        provider: ProviderKind,
        account_id: &AccountId,
        envelope: &CredentialEnvelope,
    ) -> Result<CredentialEnvelope, RefreshError>;
}

/// Options controlling switch behavior.
#[derive(Debug, Clone, Copy)]
pub struct SwitchOptions {
    /// Explicitly overrides `NeedsReauth` and expired-transient aborts.
    pub force: bool,
    /// Seconds before expiry considered `ExpiringSoon`.
    pub expiring_soon_threshold_secs: i64,
}

impl Default for SwitchOptions {
    fn default() -> Self {
        Self {
            force: false,
            expiring_soon_threshold_secs: DEFAULT_EXPIRING_SOON_SECS,
        }
    }
}

/// Event written atomically to `active_switch.json` after a successful switch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchEvent {
    pub email: AccountId,
    pub timestamp: DateTime<Utc>,
    pub source: AccountSource,
    pub provider: ProviderKind,
}

/// Summary returned after a successful account switch.
#[derive(Debug, Clone)]
pub struct SwitchOutcome {
    pub account_id: AccountId,
    pub provider: ProviderKind,
    pub health: TokenHealth,
    pub warnings: Vec<String>,
    pub captured_previous: Option<AccountId>,
    pub refreshed: bool,
    pub forced: bool,
}

/// Orchestrates lossless, verified account switching.
#[derive(Debug)]
pub struct SessionManager<'a, K: KeyProvider, C: CredentialStore, R: TokenRefresher> {
    vault: &'a VaultStore<K>,
    store: &'a C,
    refresher: &'a R,
    switch_event_path: PathBuf,
}

impl<'a, K: KeyProvider, C: CredentialStore, R: TokenRefresher> SessionManager<'a, K, C, R> {
    pub fn new(
        vault: &'a VaultStore<K>,
        store: &'a C,
        refresher: &'a R,
        switch_event_path: PathBuf,
    ) -> Self {
        Self {
            vault,
            store,
            refresher,
            switch_event_path,
        }
    }

    pub fn switch_event_path(&self) -> &Path {
        &self.switch_event_path
    }

    /// Executes the full Anti-Logout Protocol to activate `target_id`.
    pub fn switch_to(
        &self,
        provider: ProviderKind,
        target_id: &AccountId,
        now: DateTime<Utc>,
        opts: SwitchOptions,
    ) -> Result<SwitchOutcome, AppError> {
        let mut warnings = Vec::new();

        // 1. Capture-Before-Switch: persist rotated tokens / fresher expiry / extra fields.
        let captured_previous = self.capture_active_if_fresher(provider, now)?;

        // 2. Verify-Before-Activate: load target and evaluate token health.
        let mut target = self
            .vault
            .find(provider, target_id)?
            .ok_or_else(|| AppError::NotFound(format!("{provider}:{target_id}")))?;

        let mut health =
            classify_token_health(&target.envelope, now, opts.expiring_soon_threshold_secs);
        let mut refreshed = false;
        let mut forced = false;

        if health.needs_refresh() {
            match self
                .refresher
                .refresh(provider, target_id, &target.envelope)
            {
                Ok(new_env) => {
                    merge_refreshed_envelope(&mut target.envelope, &new_env);
                    target.last_updated = now;
                    self.vault.upsert(target.clone())?;
                    health = classify_token_health(
                        &target.envelope,
                        now,
                        opts.expiring_soon_threshold_secs,
                    );
                    refreshed = true;
                }
                Err(RefreshError::NeedsReauth { reason }) => {
                    if !opts.force {
                        return Err(AppError::AuthRequired(format!(
                            "account {target_id} requires re-authentication: {reason}"
                        )));
                    }
                    warnings.push(format!(
                        "forced switch despite NeedsReauth for {target_id}: {reason}"
                    ));
                    health = TokenHealth::NeedsReauth { reason };
                    forced = true;
                }
                Err(RefreshError::Transient { reason }) => {
                    let cached_still_valid = is_access_token_unexpired(&target.envelope, now);
                    if cached_still_valid {
                        warnings.push(format!(
                            "token refresh hit transient error for {target_id} ({reason}); using unexpired cached access token"
                        ));
                    } else if opts.force {
                        warnings.push(format!(
                            "forced switch despite transient refresh error for {target_id}: {reason}"
                        ));
                        forced = true;
                    } else {
                        return Err(AppError::Transient(format!(
                            "token refresh failed for {target_id} and cached token is expired: {reason}"
                        )));
                    }
                    health = TokenHealth::TransientError { reason };
                }
            }
        }

        // 3. Lossless Write: write full envelope including unknown `extra` fields.
        self.store
            .write_active(provider, &target.id, &target.envelope)?;

        // 4. Emit Switch Event atomically (`active_switch.json`).
        let event = SwitchEvent {
            email: target.id.clone(),
            timestamp: now,
            source: target.source.clone(),
            provider,
        };
        let encoded = serde_json::to_vec_pretty(&event)?;
        infra_fs::write_atomic(&self.switch_event_path, &encoded)?;

        Ok(SwitchOutcome {
            account_id: target.id,
            provider,
            health,
            warnings,
            captured_previous,
            refreshed,
            forced,
        })
    }

    fn capture_active_if_fresher(
        &self,
        provider: ProviderKind,
        now: DateTime<Utc>,
    ) -> Result<Option<AccountId>, AppError> {
        let Some(active) = self.store.read_active(provider)? else {
            return Ok(None);
        };
        let Some(active_id) = active.account_id else {
            return Ok(None);
        };

        let captured = self.vault.mutate(|data| {
            let Some(existing) = data.find_mut(provider, &active_id) else {
                return Ok(false);
            };
            if merge_active_envelope(existing, &active.envelope, now) {
                Ok(true)
            } else {
                Ok(false)
            }
        })?;

        Ok(captured.then_some(active_id))
    }
}

/// Classifies a [`CredentialEnvelope`]'s [`TokenHealth`] relative to `now`.
pub fn classify_token_health(
    envelope: &CredentialEnvelope,
    now: DateTime<Utc>,
    expiring_soon_threshold_secs: i64,
) -> TokenHealth {
    let has_refresh = envelope.refresh_token.is_some();
    let has_access = envelope.access_token.is_some();

    match envelope.expiry {
        Some(expiry) => {
            let remaining = (expiry - now).num_seconds();
            if remaining <= 0 {
                if has_refresh {
                    TokenHealth::ExpiredRefreshable
                } else {
                    TokenHealth::NeedsReauth {
                        reason: "access token expired and no refresh token available".to_owned(),
                    }
                }
            } else if remaining <= expiring_soon_threshold_secs {
                TokenHealth::ExpiringSoon {
                    remaining_secs: remaining,
                }
            } else {
                TokenHealth::Healthy {
                    remaining_secs: remaining,
                }
            }
        }
        None => {
            if has_access {
                TokenHealth::Unknown
            } else if has_refresh {
                TokenHealth::ExpiredRefreshable
            } else {
                TokenHealth::NeedsReauth {
                    reason: "missing both access and refresh tokens".to_owned(),
                }
            }
        }
    }
}

fn is_access_token_unexpired(envelope: &CredentialEnvelope, now: DateTime<Utc>) -> bool {
    envelope.access_token.is_some() && envelope.expiry.is_some_and(|expiry| expiry > now)
}

fn merge_active_envelope(
    existing: &mut AccountRecord,
    active: &CredentialEnvelope,
    now: DateTime<Utc>,
) -> bool {
    let mut changed = false;

    // 1. Capture rotated refresh_token (never overwrite with None).
    if let Some(active_rt) = &active.refresh_token {
        let differs = existing
            .envelope
            .refresh_token
            .as_ref()
            .is_none_or(|old| old.expose_secret() != active_rt.expose_secret());
        if differs {
            existing.envelope.refresh_token = Some(active_rt.clone());
            changed = true;
        }
    }

    // 2. Capture fresher expiry and associated access/id tokens.
    let active_is_fresher_or_equal = match (active.expiry, existing.envelope.expiry) {
        (Some(new_exp), Some(old_exp)) => new_exp >= old_exp,
        (Some(_), None) => true,
        (None, _) => false,
    };

    if let Some(new_exp) = active.expiry
        && existing
            .envelope
            .expiry
            .is_none_or(|old_exp| new_exp > old_exp)
    {
        existing.envelope.expiry = Some(new_exp);
        changed = true;
    }

    if active_is_fresher_or_equal || existing.envelope.access_token.is_none() {
        if let Some(active_at) = &active.access_token {
            let differs = existing
                .envelope
                .access_token
                .as_ref()
                .is_none_or(|old| old.expose_secret() != active_at.expose_secret());
            if differs {
                existing.envelope.access_token = Some(active_at.clone());
                changed = true;
            }
        }
        if let Some(active_id) = &active.id_token {
            let differs = existing
                .envelope
                .id_token
                .as_ref()
                .is_none_or(|old| old.expose_secret() != active_id.expose_secret());
            if differs {
                existing.envelope.id_token = Some(active_id.clone());
                changed = true;
            }
        }
    }

    // 3. Merge new or updated unknown/extra fields without deleting existing vault keys.
    for (k, v) in &active.extra {
        if existing.envelope.extra.get(k) != Some(v) {
            existing.envelope.extra.insert(k.clone(), v.clone());
            changed = true;
        }
    }

    if changed {
        existing.last_updated = now;
    }

    changed
}

fn merge_refreshed_envelope(target: &mut CredentialEnvelope, refreshed: &CredentialEnvelope) {
    if refreshed.access_token.is_some() {
        target.access_token.clone_from(&refreshed.access_token);
    }
    if refreshed.refresh_token.is_some() {
        target.refresh_token.clone_from(&refreshed.refresh_token);
    }
    if refreshed.id_token.is_some() {
        target.id_token.clone_from(&refreshed.id_token);
    }
    if refreshed.expiry.is_some() {
        target.expiry = refreshed.expiry;
    }
    for (k, v) in &refreshed.extra {
        target.extra.insert(k.clone(), v.clone());
    }
}
