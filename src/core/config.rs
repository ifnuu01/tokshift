use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::error::AppError;

const DEFAULT_GUARD_THRESHOLD_PCT: f64 = 15.0;
const DEFAULT_CACHE_TTL_SECS: u64 = 300;
const DEFAULT_FIVE_HOUR_WEIGHT: f64 = 3.0;
const DEFAULT_DAILY_WEIGHT: f64 = 2.0;
const DEFAULT_WEEKLY_WEIGHT: f64 = 1.5;
const DEFAULT_CUSTOM_WEIGHT: f64 = 1.0;

/// Validated application configuration (`~/.config/agy-switch/config.toml`).
///
/// All sections use `#[serde(default)]` so older or partial config files keep
/// loading safely with sensible defaults.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub guard: GuardConfig,
    pub scoring: ScoringConfig,
    pub quota: QuotaConfig,
    pub tui: TuiConfig,
}

impl AppConfig {
    /// Parses a TOML configuration document and validates all invariants.
    pub fn from_toml(raw: &str) -> Result<Self, AppError> {
        let config: Self = toml::from_str(raw)?;
        config.validate()?;
        Ok(config)
    }

    /// Validates numeric bounds and invariants across all config sections.
    pub fn validate(&self) -> Result<(), AppError> {
        validate_threshold_pct(self.guard.threshold_pct)?;

        if self.quota.cache_ttl_secs == 0 {
            return Err(AppError::InvalidConfig(
                "quota.cache_ttl_secs must be greater than 0".to_owned(),
            ));
        }

        validate_non_negative_weight(
            "scoring.window_weights.five_hour",
            self.scoring.window_weights.five_hour,
        )?;
        validate_non_negative_weight(
            "scoring.window_weights.daily",
            self.scoring.window_weights.daily,
        )?;
        validate_non_negative_weight(
            "scoring.window_weights.weekly",
            self.scoring.window_weights.weekly,
        )?;
        validate_non_negative_weight(
            "scoring.window_weights.custom",
            self.scoring.window_weights.custom,
        )?;

        for (group, weight) in &self.scoring.group_weights {
            if group.trim().is_empty() {
                return Err(AppError::InvalidConfig(
                    "scoring.group_weights keys must not be empty".to_owned(),
                ));
            }
            validate_non_negative_weight(&format!("scoring.group_weights.{group}"), *weight)?;
        }

        Ok(())
    }
}

/// Auto-failover guard configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardConfig {
    /// Percentage threshold in `(0.0, 100.0]` that triggers failover.
    pub threshold_pct: f64,
    /// Optional case-insensitive group name/id substring to guard on.
    pub target_group: Option<String>,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            threshold_pct: DEFAULT_GUARD_THRESHOLD_PCT,
            target_group: None,
        }
    }
}

/// Dynamic scoring weights configuration.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScoringConfig {
    /// Optional per-group weight multipliers (key matched case-insensitively).
    pub group_weights: BTreeMap<String, f64>,
    /// Base weights per dynamic quota window.
    pub window_weights: WindowWeights,
}

/// Base weights assigned to each [`crate::core::QuotaWindow`] variant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowWeights {
    pub five_hour: f64,
    pub daily: f64,
    pub weekly: f64,
    pub custom: f64,
}

impl Default for WindowWeights {
    fn default() -> Self {
        Self {
            five_hour: DEFAULT_FIVE_HOUR_WEIGHT,
            daily: DEFAULT_DAILY_WEIGHT,
            weekly: DEFAULT_WEEKLY_WEIGHT,
            custom: DEFAULT_CUSTOM_WEIGHT,
        }
    }
}

/// Quota cache configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QuotaConfig {
    /// Cache TTL in seconds (must be > 0).
    pub cache_ttl_secs: u64,
}

impl Default for QuotaConfig {
    fn default() -> Self {
        Self {
            cache_ttl_secs: DEFAULT_CACHE_TTL_SECS,
        }
    }
}

/// Terminal UI display preferences.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TuiConfig {
    /// Use pure ASCII glyphs instead of minimal Unicode symbols.
    pub ascii_mode: bool,
}

fn validate_threshold_pct(value: f64) -> Result<(), AppError> {
    if !(value.is_finite() && value > 0.0 && value <= 100.0) {
        return Err(AppError::InvalidConfig(format!(
            "guard.threshold_pct must be within (0.0, 100.0], got {value}"
        )));
    }
    Ok(())
}

fn validate_non_negative_weight(name: &str, value: f64) -> Result<(), AppError> {
    if !value.is_finite() || value < 0.0 {
        return Err(AppError::InvalidConfig(format!(
            "{name} must be a finite number >= 0.0, got {value}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::AppConfig;

    #[test]
    fn empty_toml_loads_safe_defaults() {
        let config = AppConfig::from_toml("").expect("empty toml should load defaults");
        assert!((config.guard.threshold_pct - 15.0).abs() < f64::EPSILON);
        assert_eq!(config.guard.target_group, None);
        assert_eq!(config.quota.cache_ttl_secs, 300);
        assert!(!config.tui.ascii_mode);
        assert!(config.scoring.group_weights.is_empty());
    }

    #[test]
    fn partial_toml_merges_with_defaults() {
        let raw = r#"
[guard]
threshold_pct = 20.5
target_group = "gemini"

[scoring.group_weights]
gemini = 2.5
claude = 0.5

[tui]
ascii_mode = true
"#;
        let config = AppConfig::from_toml(raw).expect("valid partial config");
        assert!((config.guard.threshold_pct - 20.5).abs() < f64::EPSILON);
        assert_eq!(config.guard.target_group.as_deref(), Some("gemini"));
        assert_eq!(config.quota.cache_ttl_secs, 300);
        assert!(config.tui.ascii_mode);
        assert_eq!(config.scoring.group_weights.get("gemini"), Some(&2.5));
        assert_eq!(config.scoring.group_weights.get("claude"), Some(&0.5));
    }

    #[test]
    fn threshold_pct_rejects_out_of_range_and_nan() {
        for bad in [0.0, -5.0, 101.0, f64::NAN, f64::INFINITY] {
            let mut config = AppConfig::default();
            config.guard.threshold_pct = bad;
            assert!(
                config.validate().is_err(),
                "expected threshold_pct={bad} to fail validation"
            );
        }

        let mut exact_max = AppConfig::default();
        exact_max.guard.threshold_pct = 100.0;
        assert!(exact_max.validate().is_ok());
    }

    #[test]
    fn cache_ttl_zero_is_rejected() {
        let raw = r"
[quota]
cache_ttl_secs = 0
";
        assert!(AppConfig::from_toml(raw).is_err());
    }

    #[test]
    fn negative_or_nan_scoring_weight_is_rejected() {
        let mut negative_group = AppConfig::default();
        negative_group
            .scoring
            .group_weights
            .insert("gemini".to_owned(), -1.0);
        assert!(negative_group.validate().is_err());

        let mut nan_window = AppConfig::default();
        nan_window.scoring.window_weights.five_hour = f64::NAN;
        assert!(nan_window.validate().is_err());

        let mut empty_key = AppConfig::default();
        empty_key
            .scoring
            .group_weights
            .insert("   ".to_owned(), 1.0);
        assert!(empty_key.validate().is_err());
    }
}
