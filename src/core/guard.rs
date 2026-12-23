//! Auto-failover guard evaluator, safe inspect-swap coordinator, and watch daemon.

use std::fs;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::cache::QuotaCache;
use super::quota::QuotaFetcher;
use super::scoring::{AccountCandidate, ScoreSummary, find_best_account, score_report};
use super::session::{
    CredentialStore, DEFAULT_EXPIRING_SOON_SECS, capture_active_if_fresher, classify_account_health,
};
use super::vault::{AccountRecord, VaultStore};
use super::{
    AccountId, AppError, GuardConfig, ProviderKind, QuotaGroup, QuotaReport, ScoringConfig,
};
use crate::infra::crypto::KeyProvider;
use crate::infra::fs as infra_fs;
use crate::infra::notify::Notifier;
use crate::infra::process as infra_process;

/// Maximum age before an `inspect_swap.json` marker is considered stale.
pub const INSPECT_SWAP_MAX_AGE: Duration = Duration::from_secs(120);

/// Maximum allowed size (in bytes) when reading `inspect_swap.json`.
const MAX_INSPECT_SWAP_MARKER_BYTES: u64 = 64 * 1024;

/// Default process name checked before performing background credential swaps.
pub const DEFAULT_AGY_PROCESS_NAME: &str = "agy";

/// Decision mode for [`evaluate_guard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardMode {
    Apply,
    DryRun,
}

/// Exhaustive outcome produced by [`evaluate_guard`].
#[derive(Debug, Clone, PartialEq)]
pub enum GuardDecision {
    Stay,
    Switch {
        target: AccountId,
        score: ScoreSummary,
        reason: String,
    },
    DryRun {
        target: AccountId,
        score: ScoreSummary,
        reason: String,
    },
    Exhausted {
        nearest_reset: Option<DateTime<Utc>>,
    },
    NoAlternative,
}

/// Input bundle for [`evaluate_guard`].
#[derive(Debug, Clone)]
pub struct GuardContext<'a> {
    pub active_id: &'a AccountId,
    pub active_report: &'a QuotaReport,
    pub candidates: &'a [AccountCandidate<'a>],
    pub guard: &'a GuardConfig,
    pub scoring: &'a ScoringConfig,
    pub mode: GuardMode,
    pub now: DateTime<Utc>,
}

/// Evaluates whether the active account should stay or fail over to an alternative.
///
/// Properly treats `0.0%` as a genuine exhausted reading (`Option<f64>`, never `> 0.0`).
/// If `guard.target_group` is configured but absent from the live payload, logs a warning
/// and gracefully falls back to the primary 5h / composite score.
pub fn evaluate_guard(ctx: &GuardContext<'_>) -> GuardDecision {
    let Some(active_pct) = effective_guard_pct(ctx.active_report, ctx.guard, ctx.scoring) else {
        return GuardDecision::NoAlternative;
    };

    if active_pct > ctx.guard.threshold_pct {
        return GuardDecision::Stay;
    }

    let eligible: Vec<AccountCandidate<'_>> = ctx
        .candidates
        .iter()
        .filter(|c| c.account_id != ctx.active_id && c.health.is_switchable())
        .filter(|c| {
            effective_guard_pct(c.report, ctx.guard, ctx.scoring)
                .is_some_and(|pct| pct > ctx.guard.threshold_pct)
        })
        .cloned()
        .collect();

    if let Some(best) = find_best_account(&eligible, ctx.scoring) {
        let label = ctx
            .guard
            .target_group
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("quota");
        let reason = format!(
            "{label} at {active_pct:.1}% (<= {:.1}% threshold)",
            ctx.guard.threshold_pct
        );

        return match ctx.mode {
            GuardMode::Apply => GuardDecision::Switch {
                target: best.account_id,
                score: best.score,
                reason,
            },
            GuardMode::DryRun => GuardDecision::DryRun {
                target: best.account_id,
                score: best.score,
                reason,
            },
        };
    }

    let nearest_reset = find_nearest_reset(ctx.active_report, ctx.candidates, ctx.now);
    let any_switchable_nonzero = ctx.candidates.iter().any(|c| {
        c.account_id != ctx.active_id
            && c.health.is_switchable()
            && effective_guard_pct(c.report, ctx.guard, ctx.scoring).is_some_and(|pct| pct > 0.0)
    });

    if active_pct <= 0.0 && !any_switchable_nonzero {
        GuardDecision::Exhausted { nearest_reset }
    } else {
        GuardDecision::NoAlternative
    }
}

/// Computes the guarded percentage for `report`, preserving `Some(0.0)` accurately.
pub fn effective_guard_pct(
    report: &QuotaReport,
    guard: &GuardConfig,
    scoring: &ScoringConfig,
) -> Option<f64> {
    if let Some(target) = guard
        .target_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(group) = find_target_group(report, target) {
            return group_min_pct(group);
        }

        tracing::warn!(
            target_group = target,
            account = %report.account_id,
            "configured guard target_group not found in quota report; falling back to composite score"
        );
    }

    let has_buckets = report.groups.iter().any(|g| !g.buckets.is_empty());
    if !has_buckets {
        return None;
    }

    let summary = score_report(report, scoring);
    Some(summary.primary_5h_pct.unwrap_or(summary.composite_pct))
}

fn find_target_group<'a>(report: &'a QuotaReport, target: &str) -> Option<&'a QuotaGroup> {
    let target_lower = target.to_ascii_lowercase();

    report
        .groups
        .iter()
        .find(|g| {
            g.id.trim().eq_ignore_ascii_case(&target_lower)
                || g.name.trim().eq_ignore_ascii_case(&target_lower)
        })
        .or_else(|| {
            report.groups.iter().find(|g| {
                g.id.to_ascii_lowercase().contains(&target_lower)
                    || g.name.to_ascii_lowercase().contains(&target_lower)
            })
        })
}

fn group_min_pct(group: &QuotaGroup) -> Option<f64> {
    group
        .buckets
        .iter()
        .map(|b| {
            if b.remaining_pct.is_finite() {
                b.remaining_pct.clamp(0.0, 100.0)
            } else {
                0.0
            }
        })
        .reduce(f64::min)
}

fn find_nearest_reset(
    active_report: &QuotaReport,
    candidates: &[AccountCandidate<'_>],
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let active_buckets = active_report.groups.iter().flat_map(|g| g.buckets.iter());
    let candidate_buckets = candidates
        .iter()
        .filter(|c| c.health.is_switchable())
        .flat_map(|c| c.report.groups.iter().flat_map(|g| g.buckets.iter()));

    active_buckets
        .chain(candidate_buckets)
        .filter_map(|b| b.reset_at)
        .filter(|dt| *dt > now)
        .min()
}

/// Controls whether a background credential swap may proceed while `agy` is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowSwap {
    OnlyIfIdle,
    Force,
}

/// Persisted marker coordinating safe temporary account swaps (`inspect_swap.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectSwapMarker {
    pub owner_pid: u32,
    pub original_account: AccountId,
    pub inspecting_account: AccountId,
    pub started_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_switched_to: Option<AccountId>,
}

/// Result of attempting to acquire an inspect-swap lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwapAcquireOutcome {
    Acquired {
        marker: InspectSwapMarker,
        recovered_original: Option<AccountId>,
    },
    BlockedByActiveProcess {
        pids: Vec<u32>,
    },
    Busy {
        holder_pid: u32,
    },
}

/// Result of releasing an inspect-swap lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwapReleaseOutcome {
    RestoreOriginal(AccountId),
    SkipRestoreUserSwitched(AccountId),
    NotOwner,
    NoMarker,
}

/// Coordinates PID-owned, crash-recoverable background quota inspection swaps.
#[derive(Debug, Clone)]
pub struct InspectSwapCoordinator {
    path: PathBuf,
    max_age: Duration,
    process_name: String,
}

impl InspectSwapCoordinator {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            max_age: INSPECT_SWAP_MAX_AGE,
            process_name: DEFAULT_AGY_PROCESS_NAME.to_owned(),
        }
    }

    #[must_use]
    pub fn with_max_age(mut self, max_age: Duration) -> Self {
        self.max_age = max_age;
        self
    }

    #[must_use]
    pub fn with_process_name(mut self, process_name: impl Into<String>) -> Self {
        self.process_name = process_name.into();
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Attempts to acquire the inspect-swap marker for the current process.
    pub fn try_acquire(
        &self,
        original: &AccountId,
        inspecting: &AccountId,
        allow: AllowSwap,
        now: DateTime<Utc>,
    ) -> Result<SwapAcquireOutcome, AppError> {
        let lock_path = infra_fs::sidecar_lock_path(&self.path);
        let _lock = infra_fs::FileLock::acquire(&lock_path)?;

        if matches!(allow, AllowSwap::OnlyIfIdle) {
            let pids = infra_process::find_running_processes_by_name(&self.process_name);
            if !pids.is_empty() {
                return Ok(SwapAcquireOutcome::BlockedByActiveProcess { pids });
            }
        }

        let mut recovered_original = None;
        if let Some(existing) = self.read_marker() {
            if !self.is_stale(&existing, now) {
                return Ok(SwapAcquireOutcome::Busy {
                    holder_pid: existing.owner_pid,
                });
            }

            tracing::warn!(
                stale_pid = existing.owner_pid,
                original = %existing.original_account,
                "recovering stale inspect_swap marker"
            );
            if existing.user_switched_to.is_none() {
                recovered_original = Some(existing.original_account);
            }
        }

        let marker_original = recovered_original
            .clone()
            .unwrap_or_else(|| original.clone());
        let marker = InspectSwapMarker {
            owner_pid: std::process::id(),
            original_account: marker_original,
            inspecting_account: inspecting.clone(),
            started_at: now,
            user_switched_to: None,
        };
        let encoded = serde_json::to_vec_pretty(&marker)?;
        infra_fs::write_atomic(&self.path, &encoded)?;

        Ok(SwapAcquireOutcome::Acquired {
            marker,
            recovered_original,
        })
    }

    /// Whether a live inspect-swap currently has another account activated.
    pub fn is_swap_active(&self, now: DateTime<Utc>) -> Result<bool, AppError> {
        let lock_path = infra_fs::sidecar_lock_path(&self.path);
        let _lock = infra_fs::FileLock::acquire(&lock_path)?;

        Ok(self
            .read_marker()
            .is_some_and(|marker| !self.is_stale(&marker, now)))
    }

    /// Records an explicit user account switch so an in-flight inspect never reverts it.
    pub fn note_user_switch(&self, new_account: &AccountId) -> Result<bool, AppError> {
        let lock_path = infra_fs::sidecar_lock_path(&self.path);
        let _lock = infra_fs::FileLock::acquire(&lock_path)?;

        let Some(mut marker) = self.read_marker() else {
            return Ok(false);
        };
        marker.user_switched_to = Some(new_account.clone());
        let encoded = serde_json::to_vec_pretty(&marker)?;
        infra_fs::write_atomic(&self.path, &encoded)?;
        Ok(true)
    }

    /// Releases the marker if owned by `owner_pid`, telling the caller whether to restore.
    pub fn release(&self, owner_pid: u32) -> Result<SwapReleaseOutcome, AppError> {
        let lock_path = infra_fs::sidecar_lock_path(&self.path);
        let _lock = infra_fs::FileLock::acquire(&lock_path)?;

        let Some(marker) = self.read_marker() else {
            return Ok(SwapReleaseOutcome::NoMarker);
        };
        if marker.owner_pid != owner_pid {
            return Ok(SwapReleaseOutcome::NotOwner);
        }

        self.remove_marker_file()?;
        if let Some(user_account) = marker.user_switched_to {
            Ok(SwapReleaseOutcome::SkipRestoreUserSwitched(user_account))
        } else {
            Ok(SwapReleaseOutcome::RestoreOriginal(marker.original_account))
        }
    }

    /// Recovers and removes a stale or dead-PID marker on startup.
    pub fn recover_stale(&self, now: DateTime<Utc>) -> Result<Option<AccountId>, AppError> {
        let lock_path = infra_fs::sidecar_lock_path(&self.path);
        let _lock = infra_fs::FileLock::acquire(&lock_path)?;

        let Some(marker) = self.read_marker() else {
            return Ok(None);
        };
        if !self.is_stale(&marker, now) {
            return Ok(None);
        }

        self.remove_marker_file()?;
        if marker.user_switched_to.is_some() {
            Ok(None)
        } else {
            Ok(Some(marker.original_account))
        }
    }

    fn is_stale(&self, marker: &InspectSwapMarker, now: DateTime<Utc>) -> bool {
        if !infra_process::is_pid_alive(marker.owner_pid) {
            return true;
        }
        now.signed_duration_since(marker.started_at)
            .to_std()
            .is_ok_and(|age| age > self.max_age)
    }

    fn read_marker(&self) -> Option<InspectSwapMarker> {
        let bytes = match infra_fs::read_bounded(&self.path, MAX_INSPECT_SWAP_MARKER_BYTES) {
            Ok(bytes) => bytes,
            Err(AppError::ReadFile { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return None;
            }
            Err(err) => {
                tracing::warn!(path = %self.path.display(), error = %err, "failed to read inspect_swap marker");
                return None;
            }
        };

        match serde_json::from_slice(&bytes) {
            Ok(marker) => Some(marker),
            Err(err) => {
                tracing::warn!(path = %self.path.display(), error = %err, "corrupt inspect_swap marker; ignoring");
                None
            }
        }
    }

    fn remove_marker_file(&self) -> Result<(), AppError> {
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(AppError::WriteFile {
                path: self.path.clone(),
                source,
            }),
        }
    }
}

/// Dependencies required by [`inspect_inactive_accounts`].
pub struct InspectSwapDeps<'a, K: KeyProvider, C: CredentialStore, F: QuotaFetcher> {
    pub coordinator: Arc<InspectSwapCoordinator>,
    pub vault: Arc<VaultStore<K>>,
    pub store: Arc<C>,
    pub cache: Arc<QuotaCache>,
    pub fetcher: &'a F,
    pub provider: ProviderKind,
    pub original_active: AccountId,
    pub allow: AllowSwap,
    pub switch_lock_path: PathBuf,
}

/// Summary returned after safely inspecting inactive accounts via swap-and-restore.
#[derive(Debug, Default)]
pub struct InspectSwapSummary {
    pub reports: Vec<(AccountId, QuotaReport)>,
    pub errors: Vec<(AccountId, String)>,
    pub skipped_unhealthy: Vec<AccountId>,
    pub blocked_pids: Option<Vec<u32>>,
    pub busy_holder_pid: Option<u32>,
    pub user_switched: bool,
    pub recovered_stale_original: Option<AccountId>,
}

/// Safely inspects inactive accounts by temporarily swapping credentials under
/// [`InspectSwapCoordinator`] + per-provider [`infra_fs::FileLock`], fetching live
/// quota, caching results, and always restoring the original account unless the
/// user explicitly switched accounts mid-inspection.
///
/// No lock is ever held across `.await`; all blocking disk/keyring I/O runs via
/// `tokio::task::spawn_blocking`.
pub async fn inspect_inactive_accounts<K, C, F>(
    deps: InspectSwapDeps<'_, K, C, F>,
    targets: &[AccountRecord],
) -> Result<InspectSwapSummary, AppError>
where
    K: KeyProvider + 'static,
    C: CredentialStore + 'static,
    F: QuotaFetcher,
{
    let mut summary = InspectSwapSummary::default();
    let mut original_active = deps.original_active.clone();

    summary.recovered_stale_original = recover_and_capture(&deps).await?;
    if let Some(ref recovered) = summary.recovered_stale_original {
        original_active = recovered.clone();
    }

    for acc in targets {
        if acc.id == original_active {
            continue;
        }
        let health = classify_account_health(
            deps.provider,
            &acc.envelope,
            Utc::now(),
            DEFAULT_EXPIRING_SOON_SECS,
        );
        if health.needs_reauth() {
            summary.skipped_unhealthy.push(acc.id.clone());
            continue;
        }
        if !inspect_single_account(&deps, &mut original_active, acc, &mut summary).await? {
            break;
        }
    }

    Ok(summary)
}

async fn recover_and_capture<K, C, F>(
    deps: &InspectSwapDeps<'_, K, C, F>,
) -> Result<Option<AccountId>, AppError>
where
    K: KeyProvider + 'static,
    C: CredentialStore + 'static,
    F: QuotaFetcher,
{
    let provider = deps.provider;
    let coord = Arc::clone(&deps.coordinator);
    let vault = Arc::clone(&deps.vault);
    let store = Arc::clone(&deps.store);
    let lock_path = deps.switch_lock_path.clone();

    // Lock DAG: switch.lock -> inspect_swap.lock -> vault.lock.
    tokio::task::spawn_blocking(move || -> Result<Option<AccountId>, AppError> {
        let _switch_lock = infra_fs::FileLock::acquire(&lock_path)?;
        let recovered = coord.recover_stale(Utc::now())?;
        if let Err(err) = capture_active_if_fresher(&vault, store.as_ref(), provider, Utc::now()) {
            tracing::warn!(provider = %provider, error = %err, "failed to capture active token before inspect recovery");
        }
        if let Some(ref orig_id) = recovered {
            restore_account_unlocked(&vault, store.as_ref(), provider, orig_id)?;
        }
        Ok(recovered)
    })
    .await
    .map_err(|err| AppError::Transient(format!("inspect setup task failed: {err}")))?
}

enum AcquireAndSwapResult {
    Swapped {
        marker: InspectSwapMarker,
        recovered_original: Option<AccountId>,
    },
    WriteFailed {
        err: AppError,
        recovered_original: Option<AccountId>,
    },
    BlockedByActiveProcess {
        pids: Vec<u32>,
    },
    Busy {
        holder_pid: u32,
    },
    UserSwitched,
}

async fn acquire_and_swap_account<K, C, F>(
    deps: &InspectSwapDeps<'_, K, C, F>,
    original_active: &AccountId,
    acc: &AccountRecord,
) -> Result<AcquireAndSwapResult, AppError>
where
    K: KeyProvider + 'static,
    C: CredentialStore + 'static,
    F: QuotaFetcher,
{
    let provider = deps.provider;
    let coord = Arc::clone(&deps.coordinator);
    let vault = Arc::clone(&deps.vault);
    let store = Arc::clone(&deps.store);
    let lock_path = deps.switch_lock_path.clone();
    let orig = original_active.clone();
    let target_id = acc.id.clone();
    let target_env = acc.envelope.clone();
    let allow = deps.allow;
    // Hold switch.lock across try_acquire + write_active (strict lock DAG: switch -> inspect_swap -> vault).
    tokio::task::spawn_blocking(move || -> Result<AcquireAndSwapResult, AppError> {
        let _switch_lock = infra_fs::FileLock::acquire(&lock_path)?;
        let (marker, recovered_original) =
            match coord.try_acquire(&orig, &target_id, allow, Utc::now())? {
                SwapAcquireOutcome::Acquired {
                    marker,
                    recovered_original,
                } => (marker, recovered_original),
                SwapAcquireOutcome::BlockedByActiveProcess { pids } => {
                    return Ok(AcquireAndSwapResult::BlockedByActiveProcess { pids });
                }
                SwapAcquireOutcome::Busy { holder_pid } => {
                    return Ok(AcquireAndSwapResult::Busy { holder_pid });
                }
            };

        // A login or switch may have finished between two inspected accounts. Swapping now
        // would later restore the outdated original over it.
        if recovered_original.is_none()
            && let Ok(Some(active)) = store.read_active(provider)
            && active.account_id.is_some_and(|id| id != orig)
        {
            coord.release(marker.owner_pid)?;
            return Ok(AcquireAndSwapResult::UserSwitched);
        }

        let fresh_env = vault
            .find(provider, &target_id)?
            .map_or(target_env, |record| record.envelope);
        if let Err(err) = store.write_active(provider, &target_id, &fresh_env) {
            let _ = release_and_restore_locked(
                &coord,
                &vault,
                store.as_ref(),
                marker.owner_pid,
                recovered_original.as_ref(),
                provider,
                false,
            );
            return Ok(AcquireAndSwapResult::WriteFailed {
                err,
                recovered_original,
            });
        }

        Ok(AcquireAndSwapResult::Swapped {
            marker,
            recovered_original,
        })
    })
    .await
    .map_err(|err| AppError::Transient(format!("inspect acquire/write task failed: {err}")))?
}

/// Inspects a single inactive account; returns `false` if iteration should stop.
async fn inspect_single_account<K, C, F>(
    deps: &InspectSwapDeps<'_, K, C, F>,
    original_active: &mut AccountId,
    acc: &AccountRecord,
    summary: &mut InspectSwapSummary,
) -> Result<bool, AppError>
where
    K: KeyProvider + 'static,
    C: CredentialStore + 'static,
    F: QuotaFetcher,
{
    let provider = deps.provider;
    let swap_result = acquire_and_swap_account(deps, original_active, acc).await?;

    let (marker, recovered_original) = match swap_result {
        AcquireAndSwapResult::Swapped {
            marker,
            recovered_original,
        } => (marker, recovered_original),
        AcquireAndSwapResult::WriteFailed {
            err,
            recovered_original,
        } => {
            if let Some(ref rec_orig) = recovered_original {
                *original_active = rec_orig.clone();
                if summary.recovered_stale_original.is_none() {
                    summary.recovered_stale_original = Some(rec_orig.clone());
                }
            }
            summary.errors.push((acc.id.clone(), err.to_string()));
            return Ok(true);
        }
        AcquireAndSwapResult::BlockedByActiveProcess { pids } => {
            summary.blocked_pids = Some(pids);
            return Ok(false);
        }
        AcquireAndSwapResult::Busy { holder_pid } => {
            summary.busy_holder_pid = Some(holder_pid);
            return Ok(false);
        }
        AcquireAndSwapResult::UserSwitched => {
            summary.user_switched = true;
            return Ok(false);
        }
    };

    if let Some(ref rec_orig) = recovered_original {
        *original_active = rec_orig.clone();
        if summary.recovered_stale_original.is_none() {
            summary.recovered_stale_original = Some(rec_orig.clone());
        }
    }

    let fetch_result = deps.fetcher.fetch_quota(&acc.id, Utc::now()).await;
    let user_switched = release_and_restore(
        deps,
        marker.owner_pid,
        recovered_original.as_ref(),
        provider,
        true,
    )
    .await?;

    match fetch_result {
        Ok(report) => {
            let cache = Arc::clone(&deps.cache);
            let report_for_cache = report.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(err) = cache.insert(report_for_cache, Utc::now()) {
                    tracing::warn!(error = %err, "failed to cache inspected quota report");
                }
            })
            .await;
            summary.reports.push((acc.id.clone(), report));
        }
        Err(err) => {
            summary.errors.push((acc.id.clone(), err.to_string()));
        }
    }

    if user_switched {
        summary.user_switched = true;
        return Ok(false);
    }
    Ok(true)
}

async fn release_and_restore<K, C, F>(
    deps: &InspectSwapDeps<'_, K, C, F>,
    owner_pid: u32,
    recovered_original: Option<&AccountId>,
    provider: ProviderKind,
    capture_inspected: bool,
) -> Result<bool, AppError>
where
    K: KeyProvider + 'static,
    C: CredentialStore + 'static,
    F: QuotaFetcher,
{
    let coord = Arc::clone(&deps.coordinator);
    let vault = Arc::clone(&deps.vault);
    let store = Arc::clone(&deps.store);
    let lock_path = deps.switch_lock_path.clone();
    let fallback_orig = recovered_original.cloned();

    // Hold switch.lock across capture_active_if_fresher(inspected) + coord.release + restore_account.
    tokio::task::spawn_blocking(move || -> Result<bool, AppError> {
        let _switch_lock = infra_fs::FileLock::acquire(&lock_path)?;
        release_and_restore_locked(
            &coord,
            &vault,
            store.as_ref(),
            owner_pid,
            fallback_orig.as_ref(),
            provider,
            capture_inspected,
        )
    })
    .await
    .map_err(|err| AppError::Transient(format!("inspect restore task failed: {err}")))?
}

fn release_and_restore_locked<K: KeyProvider, C: CredentialStore>(
    coord: &InspectSwapCoordinator,
    vault: &VaultStore<K>,
    store: &C,
    owner_pid: u32,
    fallback_orig: Option<&AccountId>,
    provider: ProviderKind,
    capture_inspected: bool,
) -> Result<bool, AppError> {
    match coord.release(owner_pid)? {
        SwapReleaseOutcome::RestoreOriginal(orig_id) => {
            if capture_inspected
                && let Err(err) = capture_active_if_fresher(vault, store, provider, Utc::now())
            {
                tracing::warn!(
                    provider = %provider,
                    error = %err,
                    "failed to capture inspected account tokens before restore"
                );
            }
            if let Err(err) = restore_account_unlocked(vault, store, provider, &orig_id) {
                if let Some(fb_id) = fallback_orig
                    && fb_id != &orig_id
                {
                    restore_account_unlocked(vault, store, provider, fb_id)?;
                } else {
                    return Err(err);
                }
            }
            Ok(false)
        }
        SwapReleaseOutcome::SkipRestoreUserSwitched(_) => Ok(true),
        SwapReleaseOutcome::NotOwner | SwapReleaseOutcome::NoMarker => Ok(false),
    }
}

fn restore_account_unlocked<K: KeyProvider, C: CredentialStore>(
    vault: &VaultStore<K>,
    store: &C,
    provider: ProviderKind,
    account_id: &AccountId,
) -> Result<(), AppError> {
    let Some(record) = vault.find(provider, account_id)? else {
        tracing::warn!(
            account = %account_id,
            provider = %provider,
            "cannot restore account after inspect-swap: record not found in vault"
        );
        return Ok(());
    };
    store.write_active(provider, &record.id, &record.envelope)
}

/// Validated runtime configuration for [`run_watch_loop`].
#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub interval: Duration,
    pub guard: GuardConfig,
    pub mode: GuardMode,
}

impl WatchConfig {
    /// Validates interval and guard threshold invariants before starting the daemon.
    pub fn validate(&self) -> Result<(), AppError> {
        if self.interval.is_zero() {
            return Err(AppError::InvalidConfig(
                "watch interval must be greater than 0".to_owned(),
            ));
        }
        let threshold = self.guard.threshold_pct;
        if !(threshold.is_finite() && threshold > 0.0 && threshold <= 100.0) {
            return Err(AppError::InvalidConfig(format!(
                "guard.threshold_pct must be within (0.0, 100.0], got {threshold}"
            )));
        }
        Ok(())
    }
}

/// Runs the periodic guard watcher loop until `Ctrl+C` (`SIGINT`) is received.
pub async fn run_watch_loop<N, F, Fut>(
    config: &WatchConfig,
    notifier: Arc<N>,
    mut check_once: F,
) -> Result<(), AppError>
where
    N: Notifier + 'static,
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<GuardDecision, AppError>>,
{
    config.validate()?;
    let mut ticker = tokio::time::interval(config.interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("watch daemon received Ctrl+C; shutting down cleanly");
                return Ok(());
            }
            _ = ticker.tick() => {
                handle_watch_tick(Arc::clone(&notifier), check_once().await).await;
            }
        }
    }
}

async fn handle_watch_tick<N>(notifier: Arc<N>, outcome: Result<GuardDecision, AppError>)
where
    N: Notifier + 'static,
{
    match outcome {
        Ok(GuardDecision::Switch { target, reason, .. }) => {
            tracing::info!(target = %target, reason = %reason, "guard switched active account");
            notify_async(
                notifier,
                "tokshift: account switched".to_owned(),
                format!("Switched to {target}: {reason}"),
                "failed to emit switch notification",
            )
            .await;
        }
        Ok(GuardDecision::DryRun { target, reason, .. }) => {
            tracing::info!(target = %target, reason = %reason, "guard dry-run would switch account");
        }
        Ok(GuardDecision::Exhausted { nearest_reset }) => {
            let body = match nearest_reset {
                Some(dt) => format!("All accounts exhausted. Nearest reset: {}", dt.to_rfc3339()),
                None => "All accounts exhausted.".to_owned(),
            };
            tracing::warn!("{body}");
            notify_async(
                notifier,
                "tokshift: quota exhausted".to_owned(),
                body,
                "failed to emit exhausted notification",
            )
            .await;
        }
        Ok(GuardDecision::Stay | GuardDecision::NoAlternative) => {
            tracing::debug!("guard tick completed with no switch");
        }
        Err(err) => {
            tracing::warn!(error = %err, "guard watch tick failed");
        }
    }
}

async fn notify_async<N>(notifier: Arc<N>, title: String, body: String, failure_msg: &'static str)
where
    N: Notifier + 'static,
{
    match tokio::task::spawn_blocking(move || notifier.notify(&title, &body)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => tracing::warn!(error = %err, "{failure_msg}"),
        Err(err) => tracing::warn!(error = %err, "{failure_msg} (task join failed)"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct RecordingNotifier {
        events: Mutex<Vec<(String, String)>>,
    }

    impl RecordingNotifier {
        fn new() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
            }
        }

        fn take_events(&self) -> Vec<(String, String)> {
            let mut guard = self.events.lock().expect("recording mutex not poisoned");
            std::mem::take(&mut *guard)
        }
    }

    impl Notifier for RecordingNotifier {
        fn notify(&self, title: &str, body: &str) -> Result<(), AppError> {
            self.events
                .lock()
                .expect("recording mutex not poisoned")
                .push((title.to_owned(), body.to_owned()));
            Ok(())
        }
    }

    struct FailingNotifier {
        calls: AtomicUsize,
    }

    impl FailingNotifier {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl Notifier for FailingNotifier {
        fn notify(&self, _title: &str, _body: &str) -> Result<(), AppError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(AppError::Transient(
                "simulated notification failure".to_owned(),
            ))
        }
    }

    #[tokio::test]
    async fn handle_watch_tick_supports_non_clone_notifier() {
        let notifier = Arc::new(RecordingNotifier::new());
        let target = AccountId::parse("next@example.com").expect("valid account id");
        let score = ScoreSummary {
            composite_pct: 80.0,
            lowest_pct: 75.0,
            primary_5h_pct: Some(80.0),
        };

        handle_watch_tick(
            Arc::clone(&notifier),
            Ok(GuardDecision::Switch {
                target: target.clone(),
                score,
                reason: "quota at 5.0% (<= 10.0% threshold)".to_owned(),
            }),
        )
        .await;
        assert_eq!(
            notifier.take_events(),
            vec![(
                "tokshift: account switched".to_owned(),
                "Switched to next@example.com: quota at 5.0% (<= 10.0% threshold)".to_owned(),
            )]
        );

        let reset = Utc::now() + chrono::Duration::minutes(30);
        handle_watch_tick(
            Arc::clone(&notifier),
            Ok(GuardDecision::Exhausted {
                nearest_reset: Some(reset),
            }),
        )
        .await;
        assert_eq!(
            notifier.take_events(),
            vec![(
                "tokshift: quota exhausted".to_owned(),
                format!(
                    "All accounts exhausted. Nearest reset: {}",
                    reset.to_rfc3339()
                ),
            )]
        );

        handle_watch_tick(
            Arc::clone(&notifier),
            Ok(GuardDecision::Exhausted {
                nearest_reset: None,
            }),
        )
        .await;
        assert_eq!(
            notifier.take_events(),
            vec![(
                "tokshift: quota exhausted".to_owned(),
                "All accounts exhausted.".to_owned(),
            )]
        );

        handle_watch_tick(
            Arc::clone(&notifier),
            Ok(GuardDecision::DryRun {
                target,
                score,
                reason: "dry run".to_owned(),
            }),
        )
        .await;
        handle_watch_tick(Arc::clone(&notifier), Ok(GuardDecision::Stay)).await;
        handle_watch_tick(Arc::clone(&notifier), Ok(GuardDecision::NoAlternative)).await;
        handle_watch_tick(
            Arc::clone(&notifier),
            Err(AppError::Transient("network error".to_owned())),
        )
        .await;
        assert_eq!(notifier.take_events(), Vec::new());
    }

    #[tokio::test]
    async fn notify_async_handles_non_clone_failing_notifier() {
        let notifier = Arc::new(FailingNotifier::new());
        notify_async(
            Arc::clone(&notifier),
            "title".to_owned(),
            "body".to_owned(),
            "failed to emit test notification",
        )
        .await;
        assert_eq!(notifier.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn run_watch_loop_accepts_non_clone_notifier_and_validates_config() {
        let notifier = Arc::new(RecordingNotifier::new());
        let config = WatchConfig {
            interval: Duration::ZERO,
            guard: GuardConfig::default(),
            mode: GuardMode::DryRun,
        };
        let err = run_watch_loop(&config, notifier, || async { Ok(GuardDecision::Stay) })
            .await
            .expect_err("zero interval must fail validation");
        assert!(matches!(err, AppError::InvalidConfig(_)));
    }
}
