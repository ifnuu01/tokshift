//! Single-source-of-truth dynamic scoring engine for [`QuotaReport`].

use std::cmp::Ordering;

use super::{
    AccountId, QuotaGroup, QuotaReport, QuotaWindow, ScoringConfig, TokenHealth, WindowWeights,
};

/// Normalized score summary computed solely from the groups and buckets present.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScoreSummary {
    /// Weighted average percentage across all present buckets (`0.0..=100.0`).
    pub composite_pct: f64,
    /// Lowest individual bucket percentage across all present buckets (`0.0..=100.0`).
    pub lowest_pct: f64,
    /// Lowest `FiveHour` bucket percentage if at least one exists (preserves `Some(0.0)`).
    pub primary_5h_pct: Option<f64>,
}

/// Candidate account passed to [`find_best_account`].
#[derive(Debug, Clone)]
pub struct AccountCandidate<'a> {
    pub account_id: &'a AccountId,
    pub health: &'a TokenHealth,
    pub report: &'a QuotaReport,
    pub excluded: bool,
}

/// Best eligible account selected by [`find_best_account`].
#[derive(Debug, Clone, PartialEq)]
pub struct BestAccountMatch {
    pub account_id: AccountId,
    pub score: ScoreSummary,
}

/// Computes the normalized [`ScoreSummary`] for `report` using only the groups
/// and buckets actually present in the payload.
pub fn score_report(report: &QuotaReport, config: &ScoringConfig) -> ScoreSummary {
    let mut weighted_sum = 0.0_f64;
    let mut total_weight = 0.0_f64;
    let mut lowest_pct: Option<f64> = None;
    let mut primary_5h_pct: Option<f64> = None;

    for group in &report.groups {
        let group_weight = resolve_group_weight(group, config);
        for bucket in &group.buckets {
            let pct = if bucket.remaining_pct.is_finite() {
                bucket.remaining_pct.clamp(0.0, 100.0)
            } else {
                0.0
            };
            let bucket_weight =
                window_weight(&bucket.window, &config.window_weights) * group_weight;

            if bucket_weight.is_finite() && bucket_weight > 0.0 {
                weighted_sum += pct * bucket_weight;
                total_weight += bucket_weight;
            }

            lowest_pct = Some(lowest_pct.map_or(pct, |current| current.min(pct)));

            if matches!(bucket.window, QuotaWindow::FiveHour) {
                primary_5h_pct = Some(primary_5h_pct.map_or(pct, |current| current.min(pct)));
            }
        }
    }

    let composite_pct = if total_weight > 0.0 {
        round_one_decimal(weighted_sum / total_weight)
    } else {
        0.0
    };

    ScoreSummary {
        composite_pct,
        lowest_pct: lowest_pct.map_or(0.0, round_one_decimal),
        primary_5h_pct: primary_5h_pct.map(round_one_decimal),
    }
}

/// Returns the weight assigned to `group` from `config.group_weights`, defaulting to `1.0`.
///
/// Prefers an exact case-insensitive match on group `id` or `name`, then falls back
/// to a case-insensitive substring match (e.g. `"gemini"` matches `"Gemini Models"`).
pub fn resolve_group_weight(group: &QuotaGroup, config: &ScoringConfig) -> f64 {
    let id_lower = group.id.trim().to_ascii_lowercase();
    let name_lower = group.name.trim().to_ascii_lowercase();

    for (key, weight) in &config.group_weights {
        let key_lower = key.trim().to_ascii_lowercase();
        if !key_lower.is_empty() && (id_lower == key_lower || name_lower == key_lower) {
            return clamp_weight(*weight);
        }
    }

    for (key, weight) in &config.group_weights {
        let key_lower = key.trim().to_ascii_lowercase();
        if !key_lower.is_empty()
            && (id_lower.contains(&key_lower) || name_lower.contains(&key_lower))
        {
            return clamp_weight(*weight);
        }
    }

    1.0
}

/// Computes the base weight of a [`QuotaWindow`] from `weights`.
pub fn window_weight(window: &QuotaWindow, weights: &WindowWeights) -> f64 {
    let raw = match window {
        QuotaWindow::FiveHour => weights.five_hour,
        QuotaWindow::Daily => weights.daily,
        QuotaWindow::Weekly => weights.weekly,
        QuotaWindow::Custom(_) => weights.custom,
    };
    clamp_weight(raw)
}

/// Computes normalized percentage weights summing to `100.0` across all present buckets.
///
/// Returns an empty `Vec` if there are no buckets or all effective weights are `0.0`.
pub fn normalized_bucket_weights(report: &QuotaReport, config: &ScoringConfig) -> Vec<f64> {
    let raw_weights: Vec<f64> = report
        .groups
        .iter()
        .flat_map(|group| {
            let group_weight = resolve_group_weight(group, config);
            group.buckets.iter().map(move |bucket| {
                window_weight(&bucket.window, &config.window_weights) * group_weight
            })
        })
        .collect();

    let total: f64 = raw_weights.iter().copied().sum();
    if total <= 0.0 || !total.is_finite() {
        return Vec::new();
    }

    raw_weights
        .into_iter()
        .map(|w| (w / total) * 100.0)
        .collect()
}

/// Selects the highest-scoring switchable, non-exhausted account.
///
/// - Ignores accounts whose [`TokenHealth::is_switchable`] is `false`.
/// - Ignores accounts with zero or non-finite composite quota (`<= 0.0%`).
/// - Prefers non-excluded accounts over excluded accounts.
/// - Breaks ties deterministically by `composite_pct`, `lowest_pct`, then `account_id`.
pub fn find_best_account(
    candidates: &[AccountCandidate<'_>],
    config: &ScoringConfig,
) -> Option<BestAccountMatch> {
    let mut best: Option<(bool, BestAccountMatch)> = None;

    for candidate in candidates {
        if !candidate.health.is_switchable() {
            continue;
        }

        let score = score_report(candidate.report, config);
        if !score.composite_pct.is_finite() || score.composite_pct <= 0.0 {
            continue;
        }

        let entry = BestAccountMatch {
            account_id: candidate.account_id.clone(),
            score,
        };

        let should_replace = match &best {
            None => true,
            Some((best_excluded, best_match)) => {
                compare_candidates(candidate.excluded, &entry, *best_excluded, best_match)
                    == Ordering::Greater
            }
        };

        if should_replace {
            best = Some((candidate.excluded, entry));
        }
    }

    best.map(|(_, entry)| entry)
}

fn compare_candidates(
    excluded: bool,
    candidate: &BestAccountMatch,
    best_excluded: bool,
    best: &BestAccountMatch,
) -> Ordering {
    // Non-excluded (false) ranks higher than excluded (true).
    match (!excluded).cmp(&(!best_excluded)) {
        Ordering::Equal => {}
        ord => return ord,
    }

    match candidate
        .score
        .composite_pct
        .total_cmp(&best.score.composite_pct)
    {
        Ordering::Equal => {}
        ord => return ord,
    }

    match candidate.score.lowest_pct.total_cmp(&best.score.lowest_pct) {
        Ordering::Equal => {}
        ord => return ord,
    }

    // Lexicographically smaller account ID wins deterministic tie-break.
    best.account_id.cmp(&candidate.account_id)
}

fn clamp_weight(value: f64) -> f64 {
    if value.is_finite() && value >= 0.0 {
        value
    } else {
        0.0
    }
}

pub(crate) fn round_one_decimal(pct: f64) -> f64 {
    if !pct.is_finite() {
        return 0.0;
    }
    (pct.clamp(0.0, 100.0) * 10.0).round() / 10.0
}
