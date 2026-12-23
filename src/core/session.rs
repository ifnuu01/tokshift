//! Anti-logout session manager enforcing:
//! 1. Capture-Before-Switch
//! 2. Verify-Before-Activate
//! 3. Lossless Write
//! 4. Switch Event Emission (`active_switch.json`)

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::vault::{AccountRecord, AccountSource, VaultStore};
use super::{AccountId, AppError, CredentialEnvelope, ProviderKind, TokenHealth};
use crate::infra::crypto::KeyProvider;
use crate::infra::fs as infra_fs;
use crate::providers::agy::{has_custom_oauth_client_override, is_unified_envelope};
use crate::providers::claude::{
    CLAUDE_REFRESH_EXPIRES_AT_KEY, claude_oauth_account_meta, claude_placeholder_account_id,
};

/// Reason attached to old-format `agy` accounts that current `agy` builds sign out.
pub const LEGACY_AGY_REAUTH_REASON: &str = "old agy sign-in format that current agy rejects";

/// Vault-only marker for a refreshed token its owning store could not save.
pub(crate) const UNSAVED_REFRESH_KEY: &str = "__tokshift_unsaved_refresh";

/// Default threshold below which an access token is proactively refreshed.
pub const DEFAULT_EXPIRING_SOON_SECS: i64 = 300;

/// Currently active credential read from the OS credential store.
#[derive(Debug, Clone)]
pub struct ActiveCredential {
    pub account_id: Option<AccountId>,
    pub envelope: CredentialEnvelope,
}

/// Typed refresh outcome distinguishing permanent auth failures, transient
/// errors, and providers whose native CLI refreshes credentials on launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshError {
    NeedsReauth { reason: String },
    Transient { reason: String },
    Unsupported(String),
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

    /// Whether this store, rather than the vault, holds the authoritative tokens.
    fn owns_tokens(&self) -> bool {
        false
    }

    /// Takes the native CLI's own token refresh lock, if it has one.
    fn lock_for_refresh(&self) -> Result<Option<infra_fs::DirLock>, AppError> {
        Ok(None)
    }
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

/// Trigger origin of an account switch written to `active_switch.json`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SwitchSource {
    #[default]
    Cli,
    Ide,
}

/// Options controlling switch behavior.
#[derive(Debug, Clone, Copy)]
pub struct SwitchOptions {
    /// Explicitly overrides `NeedsReauth` and expired-transient aborts.
    pub force: bool,
    /// Seconds before expiry considered `ExpiringSoon`.
    pub expiring_soon_threshold_secs: i64,
    /// Trigger origin written into `active_switch.json` (`"cli"` or `"ide"`).
    pub source: SwitchSource,
}

impl Default for SwitchOptions {
    fn default() -> Self {
        Self {
            force: false,
            expiring_soon_threshold_secs: DEFAULT_EXPIRING_SOON_SECS,
            source: SwitchSource::Cli,
        }
    }
}

/// Event written atomically to `active_switch.json` after a successful switch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchEvent {
    pub email: AccountId,
    /// Numeric Unix epoch seconds (required by `agy-ide-switch/extension.js`).
    pub timestamp: i64,
    /// Optional RFC3339 timestamp for human/v3 readability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_rfc3339: Option<DateTime<Utc>>,
    /// Trigger origin (`"cli"` or `"ide"`).
    pub source: SwitchSource,
    pub provider: ProviderKind,
}

/// Resolves the provider-scoped switch event path derived from `base`.
///
/// Returns `base` unchanged for [`ProviderKind::Agy`] (`active_switch.json`) so
/// `agy-ide-switch` continues watching its canonical event file. For non-Agy
/// providers, returns a sibling `<stem>_<provider>.<ext>` (or `<name>_<provider>`
/// when `base` has no extension) so Claude/Codex switches never overwrite Agy's
/// switch event.
pub fn provider_switch_event_path(base: &Path, provider: ProviderKind) -> PathBuf {
    match provider {
        ProviderKind::Agy => return base.to_path_buf(),
        ProviderKind::Claude | ProviderKind::Codex => {}
    }

    let Some(stem) = base.file_stem() else {
        return base.to_path_buf();
    };

    let mut file_name = OsString::with_capacity(stem.len() + 16);
    file_name.push(stem);
    file_name.push("_");
    file_name.push(provider.as_str());
    if let Some(ext) = base.extension().filter(|ext| !ext.is_empty()) {
        file_name.push(".");
        file_name.push(ext);
    }
    base.with_file_name(file_name)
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
    /// Follow-up worth telling the user about a switch that worked.
    pub note: Option<String>,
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
        let captured_previous = capture_active_if_fresher(self.vault, self.store, provider, now)?;

        // 2. Verify-Before-Activate: load target and evaluate token health.
        let mut target = self
            .vault
            .find(provider, target_id)?
            .ok_or_else(|| AppError::NotFound(format!("{provider}:{target_id}")))?;

        let mut health = classify_account_health(
            provider,
            &target.envelope,
            now,
            opts.expiring_soon_threshold_secs,
        );
        let mut refreshed = false;
        let mut forced = false;

        if let TokenHealth::NeedsReauth { ref reason } = health {
            if !opts.force {
                return Err(AppError::AuthRequired(format!(
                    "account {target_id} requires re-authentication: {reason}"
                )));
            }
            warnings.push(format!(
                "forced switch despite NeedsReauth for {target_id}: {reason}"
            ));
            forced = true;
        } else if health.needs_refresh() {
            let expiring_without_refresh = matches!(health, TokenHealth::ExpiringSoon { .. })
                && !has_non_empty_refresh_token(&target.envelope);
            if expiring_without_refresh {
                warnings.push(format!(
                    "account {target_id} access token is expiring soon without a refresh token; using unexpired cached token"
                ));
            } else {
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
                    Err(err) => {
                        let (warning, was_forced, updated_health) = handle_refresh_error(
                            err,
                            provider,
                            target_id,
                            &target.envelope,
                            now,
                            opts.force,
                        )?;
                        warnings.push(warning);
                        forced |= was_forced;
                        if let Some(new_health) = updated_health {
                            health = new_health;
                        }
                    }
                }
            }
        }

        // 3. Lossless Write: write full envelope including unknown `extra` fields.
        self.store
            .write_active(provider, &target.id, &target.envelope)?;

        // 4. Emit Switch Event atomically (`active_switch.json`).
        let event = SwitchEvent {
            email: target.id.clone(),
            timestamp: now.timestamp(),
            timestamp_rfc3339: Some(now),
            source: opts.source,
            provider,
        };
        let encoded = serde_json::to_vec_pretty(&event)?;
        let event_path = provider_switch_event_path(&self.switch_event_path, provider);
        infra_fs::write_atomic(&event_path, &encoded)?;

        Ok(SwitchOutcome {
            account_id: target.id,
            provider,
            health,
            warnings,
            captured_previous,
            refreshed,
            forced,
            note: None,
        })
    }
}

/// Derives a trimmed display name from Claude OAuth account metadata
/// (`displayName`, falling back to `fullName`) across current and legacy keys.
pub(crate) fn derive_display_name(
    provider: ProviderKind,
    envelope: &CredentialEnvelope,
) -> Option<String> {
    if provider != ProviderKind::Claude {
        return None;
    }

    let oauth_account = claude_oauth_account_meta(envelope)?;

    for key in ["displayName", "fullName"] {
        if let Some(name) = oauth_account
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(name.to_owned());
        }
    }
    None
}

/// Captures the currently active OS credential into `vault`:
/// - Merges fresher expiry, rotated tokens, or additional metadata into an existing record.
/// - Reconciles Claude `claude-<uuid>` placeholder records when an email account appears.
/// - Upserts unknown active accounts (as `AccountSource::Cli`) so switching never discards them.
pub(crate) fn capture_active_if_fresher<K: KeyProvider, C: CredentialStore>(
    vault: &VaultStore<K>,
    store: &C,
    provider: ProviderKind,
    now: DateTime<Utc>,
) -> Result<Option<AccountId>, AppError> {
    let Some(active) = store.read_active(provider)? else {
        return Ok(None);
    };
    let Some(active_id) = active.account_id else {
        return Ok(None);
    };

    let placeholder_id = if provider == ProviderKind::Claude && active_id.as_str().contains('@') {
        claude_placeholder_account_id(&active.envelope).filter(|pid| *pid != active_id)
    } else {
        None
    };
    let display_name = derive_display_name(provider, &active.envelope);

    let captured = vault.mutate_if_changed(|data| {
        let removed_placeholder = placeholder_id
            .as_ref()
            .and_then(|pid| data.remove(provider, pid));
        if let Some(existing) = data.find_mut(provider, &active_id) {
            let mut modified = removed_placeholder.is_some();
            let merged = if store.owns_tokens() {
                replace_with_owned_envelope(existing, &active.envelope, now)
            } else {
                merge_active_envelope(existing, &active.envelope, now)
            };
            if merged {
                modified = true;
            }
            let candidate_name =
                display_name.or_else(|| removed_placeholder.and_then(|old| old.display_name));
            if existing.display_name.is_none()
                && let Some(name) = candidate_name
            {
                existing.display_name = Some(name);
                existing.last_updated = now;
                modified = true;
            }
            return Ok(modified);
        }

        if let Some(mut old) = removed_placeholder {
            old.id = active_id.clone();
            let _ = merge_active_envelope(&mut old, &active.envelope, now);
            old.display_name = display_name.or(old.display_name);
            old.last_updated = now;
            data.upsert(old);
        } else {
            data.upsert(AccountRecord {
                id: active_id.clone(),
                provider,
                display_name,
                source: AccountSource::Cli,
                envelope: active.envelope,
                last_updated: now,
            });
        }
        Ok(true)
    })?;

    Ok(captured.then_some(active_id))
}

/// Replaces the vault copy with the tokens of the store that owns them.
///
/// The exception is a refreshed token that could not be saved to that store: it is the only
/// valid one, so it stays until the store holds something newer.
fn replace_with_owned_envelope(
    existing: &mut AccountRecord,
    owned: &CredentialEnvelope,
    now: DateTime<Utc>,
) -> bool {
    let secret = |value: &Option<SecretString>| {
        value
            .as_ref()
            .map(|token| token.expose_secret().to_owned())
            .map(zeroize::Zeroizing::new)
    };
    let current = &existing.envelope;
    if current.extra.contains_key(UNSAVED_REFRESH_KEY) && current.expiry > owned.expiry {
        return false;
    }
    if secret(&current.access_token) == secret(&owned.access_token)
        && secret(&current.refresh_token) == secret(&owned.refresh_token)
        && current.expiry == owned.expiry
        && current.extra == owned.extra
    {
        return false;
    }
    existing.envelope = owned.clone();
    existing.last_updated = now;
    true
}

/// Classifies a [`CredentialEnvelope`]'s [`TokenHealth`] relative to `now`.
pub fn classify_token_health(
    envelope: &CredentialEnvelope,
    now: DateTime<Utc>,
    expiring_soon_threshold_secs: i64,
) -> TokenHealth {
    let has_refresh = has_non_empty_refresh_token(envelope);
    let has_access = has_non_empty_access_token(envelope);

    if !has_access {
        return if has_refresh {
            TokenHealth::ExpiredRefreshable
        } else {
            TokenHealth::NeedsReauth {
                reason: "missing both access and refresh tokens".to_owned(),
            }
        };
    }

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
        None => TokenHealth::Unknown,
    }
}

/// Classifies an account's health including provider rules beyond token expiry.
///
/// Legacy (non-unified) `agy` credentials are reported as `NeedsReauth` even while their
/// tokens are valid: activating one clears the unified entry `agy` prefers, which logs the
/// user out. A custom OAuth client opts out of this rule.
pub fn classify_account_health(
    provider: ProviderKind,
    envelope: &CredentialEnvelope,
    now: DateTime<Utc>,
    expiring_soon_threshold_secs: i64,
) -> TokenHealth {
    let health = classify_token_health(envelope, now, expiring_soon_threshold_secs);
    if provider == ProviderKind::Agy
        && !health.needs_reauth()
        && !is_unified_envelope(envelope)
        && !has_custom_oauth_client_override()
    {
        return TokenHealth::NeedsReauth {
            reason: LEGACY_AGY_REAUTH_REASON.to_owned(),
        };
    }
    if provider == ProviderKind::Claude
        && health == TokenHealth::ExpiredRefreshable
        && envelope
            .extra
            .get(CLAUDE_REFRESH_EXPIRES_AT_KEY)
            .and_then(Value::as_i64)
            .is_some_and(|millis| millis <= now.timestamp_millis())
    {
        return TokenHealth::NeedsReauth {
            reason: "the Claude sign-in has expired".to_owned(),
        };
    }
    health
}

/// Returns `true` when `envelope` contains a non-empty, non-whitespace `refresh_token`.
pub(crate) fn has_non_empty_refresh_token(envelope: &CredentialEnvelope) -> bool {
    envelope
        .refresh_token
        .as_ref()
        .is_some_and(|tok| !tok.expose_secret().trim().is_empty())
}

/// Returns `true` when `envelope` contains a non-empty, non-whitespace `access_token`.
pub(crate) fn has_non_empty_access_token(envelope: &CredentialEnvelope) -> bool {
    envelope
        .access_token
        .as_ref()
        .is_some_and(|tok| !tok.expose_secret().trim().is_empty())
}

fn handle_refresh_error(
    err: RefreshError,
    provider: ProviderKind,
    target_id: &AccountId,
    envelope: &CredentialEnvelope,
    now: DateTime<Utc>,
    force: bool,
) -> Result<(String, bool, Option<TokenHealth>), AppError> {
    match err {
        RefreshError::NeedsReauth { reason } => {
            if !force {
                return Err(AppError::AuthRequired(format!(
                    "account {target_id} requires re-authentication: {reason}"
                )));
            }
            let warning = format!("forced switch despite NeedsReauth for {target_id}: {reason}");
            Ok((warning, true, Some(TokenHealth::NeedsReauth { reason })))
        }
        RefreshError::Transient { reason } => {
            let (warning, forced) = if is_access_token_unexpired(envelope, now) {
                (
                    format!(
                        "token refresh hit transient error for {target_id} ({reason}); using unexpired cached access token"
                    ),
                    false,
                )
            } else if force {
                (
                    format!(
                        "forced switch despite transient refresh error for {target_id}: {reason}"
                    ),
                    true,
                )
            } else {
                return Err(AppError::Transient(format!(
                    "token refresh failed for {target_id} and cached token is expired: {reason}"
                )));
            };
            Ok((
                warning,
                forced,
                Some(TokenHealth::TransientError { reason }),
            ))
        }
        RefreshError::Unsupported(reason) => {
            let (warning, forced) =
                resolve_unsupported_refresh(provider, target_id, envelope, now, force, &reason)?;
            Ok((warning, forced, None))
        }
    }
}

fn resolve_unsupported_refresh(
    provider: ProviderKind,
    target_id: &AccountId,
    envelope: &CredentialEnvelope,
    now: DateTime<Utc>,
    force: bool,
    reason: &str,
) -> Result<(String, bool), AppError> {
    if has_non_empty_refresh_token(envelope) {
        return Ok((
            format!(
                "token refresh unsupported for {provider} ({reason}); switching anyway so native CLI can refresh on launch"
            ),
            false,
        ));
    }
    if is_access_token_unexpired(envelope, now) {
        return Ok((
            format!(
                "token refresh unsupported for {provider} ({reason}); using unexpired cached access token"
            ),
            false,
        ));
    }
    if force {
        return Ok((
            format!("forced switch despite unsupported refresh for {target_id}: {reason}"),
            true,
        ));
    }
    Err(AppError::AuthRequired(format!(
        "token refresh unsupported for {target_id} ({reason}) and no unexpired access token or refresh token is available"
    )))
}

fn is_access_token_unexpired(envelope: &CredentialEnvelope, now: DateTime<Utc>) -> bool {
    has_non_empty_access_token(envelope) && envelope.expiry.is_some_and(|expiry| expiry > now)
}

fn merge_token_field(
    target: &mut Option<SecretString>,
    incoming: Option<&SecretString>,
    allow_overwrite: bool,
    allow_backfill: bool,
) -> bool {
    if !(allow_overwrite || (allow_backfill && target.is_none())) {
        return false;
    }
    let Some(new_tok) = incoming.filter(|tok| !tok.expose_secret().trim().is_empty()) else {
        return false;
    };
    let differs = target
        .as_ref()
        .is_none_or(|old| old.expose_secret() != new_tok.expose_secret());
    if differs {
        *target = Some(new_tok.clone());
        true
    } else {
        false
    }
}

pub(crate) fn merge_active_envelope(
    existing: &mut AccountRecord,
    active: &CredentialEnvelope,
    now: DateTime<Utc>,
) -> bool {
    // Unified and legacy agy tokens belong to different OAuth clients, so their fields are
    // never mixed and expiry says nothing about which sign-in is the better one.
    if existing.provider == ProviderKind::Agy {
        match (
            is_unified_envelope(&existing.envelope),
            is_unified_envelope(active),
        ) {
            (true, false) => return false,
            (false, true) => {
                if !has_non_empty_refresh_token(active) {
                    return false;
                }
                existing.envelope = active.clone();
                existing.source = AccountSource::Cli;
                existing.last_updated = now;
                return true;
            }
            (true, true) | (false, false) => {}
        }
    }

    let mut changed = false;

    let active_is_strictly_older = match (active.expiry, existing.envelope.expiry) {
        (Some(new_exp), Some(old_exp)) => new_exp < old_exp,
        _ => false,
    };
    let active_is_undated_over_dated =
        active.expiry.is_none() && existing.envelope.expiry.is_some();
    let active_is_fresher_or_equal = match (active.expiry, existing.envelope.expiry) {
        (Some(new_exp), Some(old_exp)) => new_exp >= old_exp,
        (Some(_) | None, None) => true,
        (None, Some(_)) => false,
    };

    // 1. Capture rotated refresh_token, access_token, and id_token without regressing or writing blanks.
    changed |= merge_token_field(
        &mut existing.envelope.refresh_token,
        active.refresh_token.as_ref(),
        active_is_fresher_or_equal,
        true,
    );
    if let Some(new_exp) = active.expiry
        && existing
            .envelope
            .expiry
            .is_none_or(|old_exp| new_exp > old_exp)
    {
        existing.envelope.expiry = Some(new_exp);
        changed = true;
    }
    changed |= merge_token_field(
        &mut existing.envelope.access_token,
        active.access_token.as_ref(),
        active_is_fresher_or_equal,
        !active_is_strictly_older,
    );
    changed |= merge_token_field(
        &mut existing.envelope.id_token,
        active.id_token.as_ref(),
        active_is_fresher_or_equal,
        !active_is_strictly_older,
    );

    // 4. Merge unknown/extra fields: overwrite on fresher/equal, fill only missing keys when undated over dated.
    if active_is_fresher_or_equal {
        for (k, v) in &active.extra {
            if existing.envelope.extra.get(k) != Some(v) {
                existing.envelope.extra.insert(k.clone(), v.clone());
                changed = true;
            }
        }
    } else if active_is_undated_over_dated && !active_is_strictly_older {
        for (k, v) in &active.extra {
            if !existing.envelope.extra.contains_key(k) {
                existing.envelope.extra.insert(k.clone(), v.clone());
                changed = true;
            }
        }
    }

    // 5. Unified agy sign-ins carry no id_token; drop one left over from an older vault.
    if existing.provider == ProviderKind::Agy
        && active_is_fresher_or_equal
        && is_unified_envelope(active)
        && active.id_token.is_none()
        && existing.envelope.id_token.take().is_some()
    {
        changed = true;
    }

    if changed {
        existing.last_updated = now;
    }

    changed
}

fn merge_refreshed_envelope(target: &mut CredentialEnvelope, refreshed: &CredentialEnvelope) {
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

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;
    use crate::providers::claude::{
        CLAUDE_OAUTH_ACCOUNT_META_KEY, LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY,
    };

    #[test]
    fn resolve_unsupported_refresh_covers_all_branches() {
        let now = Utc::now();
        let id = AccountId::parse("user@example.com").expect("valid id");

        let with_refresh = CredentialEnvelope {
            access_token: Some(SecretString::from("old-access")),
            refresh_token: Some(SecretString::from("valid-refresh")),
            expiry: Some(now - Duration::minutes(10)),
            ..CredentialEnvelope::default()
        };
        let (warn, forced) = resolve_unsupported_refresh(
            ProviderKind::Claude,
            &id,
            &with_refresh,
            now,
            false,
            "no endpoint",
        )
        .expect("refresh_token allows switch");
        assert!(!forced);
        assert!(warn.contains("native CLI can refresh"));

        let unexpired_no_refresh = CredentialEnvelope {
            access_token: Some(SecretString::from("valid-access")),
            refresh_token: None,
            expiry: Some(now + Duration::minutes(10)),
            ..CredentialEnvelope::default()
        };
        let (warn, forced) = resolve_unsupported_refresh(
            ProviderKind::Claude,
            &id,
            &unexpired_no_refresh,
            now,
            false,
            "no endpoint",
        )
        .expect("unexpired access allows switch");
        assert!(!forced);
        assert!(warn.contains("unexpired cached access token"));

        let expired_no_refresh = CredentialEnvelope {
            access_token: Some(SecretString::from("expired-access")),
            refresh_token: Some(SecretString::from("   ")),
            expiry: Some(now - Duration::minutes(10)),
            ..CredentialEnvelope::default()
        };
        let err = resolve_unsupported_refresh(
            ProviderKind::Claude,
            &id,
            &expired_no_refresh,
            now,
            false,
            "no endpoint",
        )
        .expect_err("expired without refresh must fail unless forced");
        assert!(matches!(err, AppError::AuthRequired(_)));

        let (warn, forced) = resolve_unsupported_refresh(
            ProviderKind::Claude,
            &id,
            &expired_no_refresh,
            now,
            true,
            "no endpoint",
        )
        .expect("force overrides unsupported abort");
        assert!(forced);
        assert!(warn.contains("forced switch"));
    }

    #[test]
    fn classify_token_health_treats_missing_access_and_whitespace_refresh_as_needs_reauth() {
        let now = Utc::now();
        let env = CredentialEnvelope {
            access_token: None,
            refresh_token: Some(SecretString::from("   ")),
            expiry: Some(now + Duration::hours(2)),
            ..CredentialEnvelope::default()
        };
        assert!(classify_token_health(&env, now, 300).needs_reauth());
    }

    #[test]
    fn merge_active_envelope_clears_stale_id_token_on_agy_legacy_to_unified_relogin() {
        use serde_json::json;

        use crate::core::vault::AccountSource;

        let now = Utc::now();
        let mut record = AccountRecord {
            id: AccountId::parse("agy@example.com").expect("valid id"),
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
        };

        let mut active_extra = serde_json::Map::new();
        active_extra.insert("unified".to_owned(), json!(true));
        let active = CredentialEnvelope {
            access_token: Some(SecretString::from("unified-at")),
            refresh_token: Some(SecretString::from("unified-rt")),
            id_token: None,
            expiry: Some(now + Duration::hours(1)),
            extra: active_extra,
        };

        assert!(merge_active_envelope(&mut record, &active, now));
        assert!(record.envelope.id_token.is_none());
        assert_eq!(record.envelope.extra.get("unified"), Some(&json!(true)));
        assert_eq!(
            record
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("unified-rt")
        );
        assert_eq!(
            record
                .envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("unified-at")
        );
        assert_eq!(record.envelope.expiry, Some(now + Duration::hours(1)));
        assert_eq!(record.last_updated, now);

        // Repeating the identical merge must report no change.
        assert!(!merge_active_envelope(
            &mut record,
            &active,
            now + Duration::minutes(5)
        ));
    }

    #[test]
    fn merge_active_envelope_keeps_unified_agy_sign_in_over_fresher_legacy_session() {
        use serde_json::json;

        use crate::core::vault::AccountSource;

        let now = Utc::now();
        let mut vault_extra = serde_json::Map::new();
        vault_extra.insert("unified".to_owned(), json!(true));
        let mut record = AccountRecord {
            id: AccountId::parse("agy@example.com").expect("valid id"),
            provider: ProviderKind::Agy,
            display_name: None,
            source: AccountSource::Cli,
            envelope: CredentialEnvelope {
                access_token: Some(SecretString::from("unified-at")),
                refresh_token: Some(SecretString::from("unified-rt")),
                id_token: None,
                expiry: Some(now + Duration::minutes(10)),
                extra: vault_extra,
            },
            last_updated: now - Duration::hours(1),
        };

        let active = CredentialEnvelope {
            access_token: Some(SecretString::from("legacy-at")),
            refresh_token: Some(SecretString::from("legacy-rt")),
            id_token: Some(SecretString::from("legacy-jwt")),
            expiry: Some(now + Duration::hours(1)),
            extra: serde_json::Map::new(),
        };

        assert!(!merge_active_envelope(&mut record, &active, now));
        assert_eq!(record.envelope.extra.get("unified"), Some(&json!(true)));
        assert!(record.envelope.id_token.is_none());
        assert_eq!(
            record
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("unified-rt")
        );
        assert_eq!(record.last_updated, now - Duration::hours(1));
    }

    #[test]
    fn merge_active_envelope_does_not_regress_fresher_vault_token() {
        use serde_json::json;

        use crate::core::vault::AccountSource;

        let now = Utc::now();
        let fresh_expiry = now + Duration::hours(2);
        let old_expiry = now + Duration::minutes(30);
        let mut vault_extra = serde_json::Map::new();
        vault_extra.insert("unified".to_owned(), json!(true));
        let mut record = AccountRecord {
            id: AccountId::parse("agy@example.com").expect("valid id"),
            provider: ProviderKind::Agy,
            display_name: None,
            source: AccountSource::Cli,
            envelope: CredentialEnvelope {
                access_token: Some(SecretString::from("fresh-at")),
                refresh_token: Some(SecretString::from("fresh-rt")),
                id_token: None,
                expiry: Some(fresh_expiry),
                extra: vault_extra,
            },
            last_updated: now - Duration::minutes(5),
        };

        let mut old_extra = serde_json::Map::new();
        old_extra.insert("stale_key".to_owned(), json!("should-not-overwrite"));
        let older_active = CredentialEnvelope {
            access_token: Some(SecretString::from("old-at")),
            refresh_token: Some(SecretString::from("old-rt")),
            id_token: Some(SecretString::from("old-jwt")),
            expiry: Some(old_expiry),
            extra: old_extra,
        };

        assert!(!merge_active_envelope(&mut record, &older_active, now));
        assert_eq!(
            record
                .envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("fresh-at")
        );
        assert_eq!(
            record
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("fresh-rt")
        );
        assert!(record.envelope.id_token.is_none());
        assert_eq!(record.envelope.expiry, Some(fresh_expiry));
        assert_eq!(record.envelope.extra.get("unified"), Some(&json!(true)));
        assert!(record.envelope.extra.get("stale_key").is_none());
        assert_eq!(record.last_updated, now - Duration::minutes(5));
    }

    #[test]
    fn merge_active_envelope_captures_differing_tokens_when_both_expiries_none() {
        let now = Utc::now();
        let mut record = AccountRecord {
            id: AccountId::parse("codex@example.com").expect("valid id"),
            provider: ProviderKind::Codex,
            display_name: None,
            source: AccountSource::Cli,
            envelope: CredentialEnvelope {
                access_token: Some(SecretString::from("at-1")),
                refresh_token: Some(SecretString::from("rt-1")),
                id_token: Some(SecretString::from("id-1")),
                expiry: None,
                extra: serde_json::Map::new(),
            },
            last_updated: now - Duration::minutes(10),
        };

        let active = CredentialEnvelope {
            access_token: Some(SecretString::from("at-2")),
            refresh_token: Some(SecretString::from("   ")),
            id_token: Some(SecretString::from("id-2")),
            expiry: None,
            extra: serde_json::Map::new(),
        };

        assert!(merge_active_envelope(&mut record, &active, now));
        assert_eq!(
            record
                .envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("at-2")
        );
        assert_eq!(
            record
                .envelope
                .id_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("id-2")
        );
        // Whitespace-only refresh_token must not overwrite existing token.
        assert_eq!(
            record
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("rt-1")
        );
        assert_eq!(record.last_updated, now);
    }

    #[test]
    fn merge_active_envelope_does_not_overwrite_dated_record_with_undated_unless_missing() {
        use serde_json::json;

        let now = Utc::now();
        let expiry = now + Duration::hours(1);
        let mut existing_extra = serde_json::Map::new();
        existing_extra.insert("plan".to_owned(), json!("pro"));
        let mut record = AccountRecord {
            id: AccountId::parse("dated@example.com").expect("valid id"),
            provider: ProviderKind::Claude,
            display_name: None,
            source: AccountSource::Cli,
            envelope: CredentialEnvelope {
                access_token: Some(SecretString::from("dated-at")),
                refresh_token: Some(SecretString::from("dated-rt")),
                id_token: Some(SecretString::from("dated-id")),
                expiry: Some(expiry),
                extra: existing_extra,
            },
            last_updated: now - Duration::minutes(10),
        };

        // Undated active envelope must not overwrite dated tokens or existing extra keys.
        let mut active_extra = serde_json::Map::new();
        active_extra.insert("plan".to_owned(), json!("free"));
        let active_overwrite = CredentialEnvelope {
            access_token: Some(SecretString::from("undated-at")),
            refresh_token: Some(SecretString::from("undated-rt")),
            id_token: Some(SecretString::from("undated-id")),
            expiry: None,
            extra: active_extra,
        };
        assert!(!merge_active_envelope(&mut record, &active_overwrite, now));
        assert_eq!(
            record
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("dated-rt")
        );
        assert_eq!(
            record
                .envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("dated-at")
        );
        assert_eq!(
            record
                .envelope
                .id_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("dated-id")
        );
        assert_eq!(record.envelope.extra.get("plan"), Some(&json!("pro")));

        // Missing refresh_token and missing extra key SHOULD be backfilled.
        record.envelope.refresh_token = None;
        let mut fill_extra = serde_json::Map::new();
        fill_extra.insert("plan".to_owned(), json!("free"));
        fill_extra.insert("org".to_owned(), json!("acme"));
        let active_fill = CredentialEnvelope {
            access_token: Some(SecretString::from("undated-at")),
            refresh_token: Some(SecretString::from("backfilled-rt")),
            id_token: Some(SecretString::from("undated-id")),
            expiry: None,
            extra: fill_extra,
        };
        assert!(merge_active_envelope(&mut record, &active_fill, now));
        assert_eq!(
            record
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("backfilled-rt")
        );
        assert_eq!(record.envelope.extra.get("plan"), Some(&json!("pro")));
        assert_eq!(record.envelope.extra.get("org"), Some(&json!("acme")));
    }

    #[test]
    fn merge_refreshed_envelope_rejects_empty_and_whitespace_tokens() {
        let now = Utc::now();
        let mut target = CredentialEnvelope {
            access_token: Some(SecretString::from("orig-at")),
            refresh_token: Some(SecretString::from("orig-rt")),
            id_token: Some(SecretString::from("orig-id")),
            expiry: Some(now),
            extra: serde_json::Map::new(),
        };
        let refreshed = CredentialEnvelope {
            access_token: Some(SecretString::from("")),
            refresh_token: Some(SecretString::from("   \t ")),
            id_token: Some(SecretString::from("\n")),
            expiry: Some(now + Duration::hours(1)),
            extra: serde_json::Map::new(),
        };

        merge_refreshed_envelope(&mut target, &refreshed);
        assert_eq!(
            target
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("orig-at")
        );
        assert_eq!(
            target
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("orig-rt")
        );
        assert_eq!(
            target.id_token.as_ref().map(ExposeSecret::expose_secret),
            Some("orig-id")
        );
        assert_eq!(target.expiry, Some(now + Duration::hours(1)));
    }

    #[test]
    fn derive_display_name_covers_current_legacy_fallback_and_non_claude_providers() {
        use serde_json::json;

        let make_envelope = |entries: &[(&str, Value)]| {
            let mut extra = serde_json::Map::new();
            for (k, v) in entries {
                extra.insert((*k).to_owned(), v.clone());
            }
            CredentialEnvelope {
                extra,
                ..CredentialEnvelope::default()
            }
        };

        // Current key `displayName` trimmed and preferred over `fullName`.
        let current_display = make_envelope(&[(
            CLAUDE_OAUTH_ACCOUNT_META_KEY,
            json!({
                "displayName": "  Ada Lovelace  ",
                "fullName": "Augusta Ada"
            }),
        )]);
        assert_eq!(
            derive_display_name(ProviderKind::Claude, &current_display).as_deref(),
            Some("Ada Lovelace")
        );

        // `fullName` fallback when `displayName` is missing.
        let current_full_missing = make_envelope(&[(
            CLAUDE_OAUTH_ACCOUNT_META_KEY,
            json!({ "fullName": "  Grace Hopper  " }),
        )]);
        assert_eq!(
            derive_display_name(ProviderKind::Claude, &current_full_missing).as_deref(),
            Some("Grace Hopper")
        );

        // `fullName` fallback when `displayName` is blank/whitespace.
        let current_full_blank = make_envelope(&[(
            CLAUDE_OAUTH_ACCOUNT_META_KEY,
            json!({ "displayName": "   ", "fullName": "Katherine Johnson" }),
        )]);
        assert_eq!(
            derive_display_name(ProviderKind::Claude, &current_full_blank).as_deref(),
            Some("Katherine Johnson")
        );

        // Missing or blank for both keys returns None.
        let both_blank = make_envelope(&[(
            CLAUDE_OAUTH_ACCOUNT_META_KEY,
            json!({ "displayName": "  ", "fullName": "\t\n" }),
        )]);
        assert_eq!(derive_display_name(ProviderKind::Claude, &both_blank), None);
        let both_missing = make_envelope(&[(CLAUDE_OAUTH_ACCOUNT_META_KEY, json!({}))]);
        assert_eq!(
            derive_display_name(ProviderKind::Claude, &both_missing),
            None
        );

        // Legacy key fallback when current key is absent.
        let legacy_only = make_envelope(&[(
            LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY,
            json!({ "displayName": "Legacy User" }),
        )]);
        assert_eq!(
            derive_display_name(ProviderKind::Claude, &legacy_only).as_deref(),
            Some("Legacy User")
        );

        // Legacy key fallback when current key is non-object (null).
        let current_null_legacy_valid = make_envelope(&[
            (CLAUDE_OAUTH_ACCOUNT_META_KEY, Value::Null),
            (
                LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY,
                json!({ "fullName": "Legacy Fallback" }),
            ),
        ]);
        assert_eq!(
            derive_display_name(ProviderKind::Claude, &current_null_legacy_valid).as_deref(),
            Some("Legacy Fallback")
        );

        // Current valid object takes precedence over legacy key.
        let both_keys = make_envelope(&[
            (
                CLAUDE_OAUTH_ACCOUNT_META_KEY,
                json!({ "displayName": "Current User" }),
            ),
            (
                LEGACY_AISW_CLAUDE_OAUTH_ACCOUNT_META_KEY,
                json!({ "displayName": "Legacy User" }),
            ),
        ]);
        assert_eq!(
            derive_display_name(ProviderKind::Claude, &both_keys).as_deref(),
            Some("Current User")
        );

        // Non-Claude providers always return None even when Claude metadata exists.
        assert_eq!(
            derive_display_name(ProviderKind::Agy, &current_display),
            None
        );
        assert_eq!(
            derive_display_name(ProviderKind::Codex, &current_display),
            None
        );
    }
}
