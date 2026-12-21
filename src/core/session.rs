//! Anti-logout session manager enforcing:
//! 1. Capture-Before-Switch
//! 2. Verify-Before-Activate
//! 3. Lossless Write
//! 4. Switch Event Emission (`active_switch.json`)

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::vault::{AccountRecord, VaultStore};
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
        let captured_previous = capture_active_if_fresher(self.vault, self.store, provider, now)?;

        // 2. Verify-Before-Activate: load target and evaluate token health.
        let mut target = self
            .vault
            .find(provider, target_id)?
            .ok_or_else(|| AppError::NotFound(format!("{provider}:{target_id}")))?;

        let mut health =
            classify_token_health(&target.envelope, now, opts.expiring_soon_threshold_secs);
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
}

/// Captures the currently active OS credential into `vault` if it contains
/// fresher expiry, rotated tokens, or additional metadata fields.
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

    let captured = vault.mutate(|data| {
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

pub(crate) fn merge_active_envelope(
    existing: &mut AccountRecord,
    active: &CredentialEnvelope,
    now: DateTime<Utc>,
) -> bool {
    let mut changed = false;

    let active_is_strictly_older = match (active.expiry, existing.envelope.expiry) {
        (Some(new_exp), Some(old_exp)) => new_exp < old_exp,
        _ => false,
    };
    let active_is_fresher_or_equal = match (active.expiry, existing.envelope.expiry) {
        (Some(new_exp), Some(old_exp)) => new_exp >= old_exp,
        (Some(_), None) => true,
        (None, _) => false,
    };

    // 1. Capture rotated refresh_token (never overwrite with None or older active token).
    let mut rotated_refresh_token = false;
    if (!active_is_strictly_older || existing.envelope.refresh_token.is_none())
        && let Some(active_rt) = &active.refresh_token
    {
        let differs = existing
            .envelope
            .refresh_token
            .as_ref()
            .is_none_or(|old| old.expose_secret() != active_rt.expose_secret());
        if differs {
            existing.envelope.refresh_token = Some(active_rt.clone());
            rotated_refresh_token = true;
            changed = true;
        }
    }

    // 2. Capture fresher expiry and associated access/id tokens.
    if let Some(new_exp) = active.expiry
        && existing
            .envelope
            .expiry
            .is_none_or(|old_exp| new_exp > old_exp)
    {
        existing.envelope.expiry = Some(new_exp);
        changed = true;
    }

    if active_is_fresher_or_equal
        || (!active_is_strictly_older && rotated_refresh_token)
        || existing.envelope.access_token.is_none()
    {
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
    if !active_is_strictly_older {
        for (k, v) in &active.extra {
            if existing.envelope.extra.get(k) != Some(v) {
                existing.envelope.extra.insert(k.clone(), v.clone());
                changed = true;
            }
        }
    }

    // 4. Reconcile Agy unified <-> legacy metadata on rotated refresh token or fresher/equal expiry.
    if existing.provider == ProviderKind::Agy
        && !active_is_strictly_older
        && (rotated_refresh_token || active_is_fresher_or_equal)
    {
        if active.extra.get("unified").and_then(Value::as_bool) == Some(true)
            && active.id_token.is_none()
        {
            if existing.envelope.id_token.take().is_some() {
                changed = true;
            }
        } else if active.extra.get("unified").is_none()
            && active.id_token.is_some()
            && existing.envelope.extra.remove("unified").is_some()
        {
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

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use secrecy::SecretString;

    use super::*;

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
    fn merge_active_envelope_removes_stale_unified_flag_on_agy_unified_to_legacy_relogin() {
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

        assert!(merge_active_envelope(&mut record, &active, now));
        assert!(record.envelope.extra.get("unified").is_none());
        assert_eq!(
            record
                .envelope
                .id_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("legacy-jwt")
        );
        assert_eq!(
            record
                .envelope
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("legacy-rt")
        );
        assert_eq!(record.last_updated, now);

        assert!(!merge_active_envelope(
            &mut record,
            &active,
            now + Duration::minutes(5)
        ));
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
}
