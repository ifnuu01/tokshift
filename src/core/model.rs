use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::error::AppError;

/// Maximum allowed length (in bytes) for an [`AccountId`].
pub const MAX_ACCOUNT_ID_LEN: usize = 254;

/// Supported upstream CLI providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Agy,
    Claude,
    Codex,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProviderKind {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "agy" | "antigravity" => Ok(Self::Agy),
            "claude" | "claude-code" => Ok(Self::Claude),
            "codex" | "openai-codex" => Ok(Self::Codex),
            other => Err(AppError::InvalidInput(format!(
                "unknown provider: {other:?}"
            ))),
        }
    }
}

/// Validated, normalized account identifier (e.g., email address).
///
/// Uses `#[serde(try_from = "String", into = "String")]` instead of `transparent`
/// so deserialization always enforces the exact same validation invariants.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AccountId(String);

impl AccountId {
    /// Parses, trims, lowercases, and validates a raw account identifier.
    ///
    /// Rejects empty/whitespace-only values, control characters (including `\n`, `\r`, `\0`),
    /// and identifiers longer than [`MAX_ACCOUNT_ID_LEN`] bytes.
    pub fn parse(raw: &str) -> Result<Self, AppError> {
        if raw.chars().any(char::is_control) {
            return Err(AppError::InvalidInput(
                "account id must not contain control characters".to_owned(),
            ));
        }

        let normalized = raw.trim().to_lowercase();
        if normalized.is_empty() {
            return Err(AppError::InvalidInput(
                "account id must not be empty or whitespace".to_owned(),
            ));
        }
        if normalized.len() > MAX_ACCOUNT_ID_LEN {
            return Err(AppError::InvalidInput(format!(
                "account id exceeds maximum length of {MAX_ACCOUNT_ID_LEN} bytes"
            )));
        }

        Ok(Self(normalized))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for AccountId {
    type Error = AppError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl From<AccountId> for String {
    fn from(id: AccountId) -> Self {
        id.0
    }
}

impl FromStr for AccountId {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Explicit controlled serialization for `Option<SecretString>`.
///
/// `secrecy` 0.10 intentionally omits `Serialize` on `SecretString` to prevent
/// accidental exposure in logs or unencrypted payloads. This helper exists
/// strictly for persisting [`CredentialEnvelope`] into encrypted vault storage
/// or the OS credential manager.
pub mod secret_serde {
    use secrecy::{ExposeSecret, SecretString};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(secret: &Option<SecretString>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match secret {
            Some(value) => serializer.serialize_some(value.expose_secret()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<SecretString>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Option::<String>::deserialize(deserializer)?;
        Ok(raw.map(SecretString::from))
    }
}

/// Lossless credential envelope preserving unknown upstream JSON fields.
///
/// Secret fields are stored as [`SecretString`] and custom [`fmt::Debug`]
/// prints only `extra` keys (never values) so raw tokens never leak into logs.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct CredentialEnvelope {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "secret_serde"
    )]
    pub access_token: Option<SecretString>,

    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "secret_serde"
    )]
    pub refresh_token: Option<SecretString>,

    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "secret_serde"
    )]
    pub id_token: Option<SecretString>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry: Option<DateTime<Utc>>,

    /// Unknown/extra fields from upstream CLI payloads (e.g., `auth_method`).
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl fmt::Debug for CredentialEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let extra_keys: Vec<&str> = self.extra.keys().map(String::as_str).collect();
        f.debug_struct("CredentialEnvelope")
            .field("access_token", &self.access_token)
            .field("refresh_token", &self.refresh_token)
            .field("id_token", &self.id_token)
            .field("expiry", &self.expiry)
            .field("extra_keys", &extra_keys)
            .finish()
    }
}

/// Explicit token health classification used to prevent overwriting live
/// sessions with dead or unverified tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TokenHealth {
    Healthy { remaining_secs: i64 },
    ExpiringSoon { remaining_secs: i64 },
    ExpiredRefreshable,
    NeedsReauth { reason: String },
    TransientError { reason: String },
    Unknown,
}

impl TokenHealth {
    /// Whether the token can currently be used without forcing a re-login.
    pub fn is_usable(&self) -> bool {
        match self {
            Self::Healthy { .. } | Self::ExpiringSoon { .. } => true,
            Self::ExpiredRefreshable
            | Self::NeedsReauth { .. }
            | Self::TransientError { .. }
            | Self::Unknown => false,
        }
    }

    /// Whether the account is eligible as a switch/failover target.
    ///
    /// Allows `Healthy`, `ExpiringSoon`, `ExpiredRefreshable` (refreshed on switch),
    /// and `Unknown` (no expiry metadata); rejects `NeedsReauth` and `TransientError`.
    pub fn is_switchable(&self) -> bool {
        match self {
            Self::Healthy { .. }
            | Self::ExpiringSoon { .. }
            | Self::ExpiredRefreshable
            | Self::Unknown => true,
            Self::NeedsReauth { .. } | Self::TransientError { .. } => false,
        }
    }

    /// Whether a proactive token refresh should be attempted before activation.
    pub fn needs_refresh(&self) -> bool {
        match self {
            Self::ExpiringSoon { .. } | Self::ExpiredRefreshable => true,
            Self::Healthy { .. }
            | Self::NeedsReauth { .. }
            | Self::TransientError { .. }
            | Self::Unknown => false,
        }
    }

    /// Whether the token requires explicit user re-authentication.
    pub fn needs_reauth(&self) -> bool {
        match self {
            Self::NeedsReauth { .. } => true,
            Self::Healthy { .. }
            | Self::ExpiringSoon { .. }
            | Self::ExpiredRefreshable
            | Self::TransientError { .. }
            | Self::Unknown => false,
        }
    }
}

/// Dynamic rolling/fixed quota window type.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaWindow {
    FiveHour,
    Daily,
    Weekly,
    Custom(String),
}

impl QuotaWindow {
    pub fn as_str(&self) -> &str {
        match self {
            Self::FiveHour => "five_hour",
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Custom(name) => name.as_str(),
        }
    }
}

/// Clamps a raw remaining fraction into `0.0..=1.0`, mapping `NaN` to `0.0`.
pub fn clamp_fraction(fraction: f64) -> f64 {
    if fraction.is_nan() {
        0.0
    } else {
        fraction.clamp(0.0, 1.0)
    }
}

/// Converts a clamped `0.0..=1.0` fraction into a 1-decimal percentage (`0.0..=100.0`).
pub fn fraction_to_pct(fraction: f64) -> f64 {
    (clamp_fraction(fraction) * 1000.0).round() / 10.0
}

/// A single dynamically reported quota bucket within a [`QuotaGroup`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaBucket {
    pub id: String,
    pub label: String,
    pub window: QuotaWindow,
    pub remaining_fraction: f64,
    pub remaining_pct: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl QuotaBucket {
    /// Creates a [`QuotaBucket`] with `remaining_fraction` clamped to `0.0..=1.0`
    /// and `remaining_pct` derived consistently to 1 decimal place.
    pub fn new(
        id: impl Into<String>,
        label: impl Into<String>,
        window: QuotaWindow,
        remaining_fraction: f64,
        reset_at: Option<DateTime<Utc>>,
        description: Option<String>,
    ) -> Self {
        let clamped = clamp_fraction(remaining_fraction);
        Self {
            id: id.into(),
            label: label.into(),
            window,
            remaining_fraction: clamped,
            remaining_pct: fraction_to_pct(clamped),
            reset_at,
            description,
        }
    }
}

/// A logical group of quota buckets as returned dynamically by a provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaGroup {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub buckets: Vec<QuotaBucket>,
}

/// Complete dynamic quota snapshot for an account.
///
/// Contains zero static model fields so upstream model additions/removals
/// never require code changes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaReport {
    pub provider: ProviderKind,
    pub account_id: AccountId,
    #[serde(default)]
    pub groups: Vec<QuotaGroup>,
    pub fetched_at: DateTime<Utc>,
}

impl QuotaReport {
    /// Counts every quota whose reset time has passed as full again.
    ///
    /// For choosing an account from cached numbers, which still show the use before the reset.
    #[must_use]
    pub fn with_passed_resets(mut self, now: DateTime<Utc>) -> Self {
        for bucket in self.groups.iter_mut().flat_map(|group| &mut group.buckets) {
            if bucket.reset_at.is_some_and(|reset| reset <= now) {
                bucket.remaining_fraction = 1.0;
                bucket.remaining_pct = 100.0;
                bucket.reset_at = None;
            }
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;
    use serde_json::json;

    use super::{
        AccountId, CredentialEnvelope, MAX_ACCOUNT_ID_LEN, ProviderKind, QuotaBucket, QuotaGroup,
        QuotaReport, QuotaWindow, TokenHealth, clamp_fraction, fraction_to_pct,
    };

    #[test]
    fn account_id_normalizes_trim_and_lowercase() {
        let id = AccountId::parse("  Alice.Smith@Example.COM  ").expect("valid account id");
        assert_eq!(id.as_str(), "alice.smith@example.com");
        assert_eq!(id.to_string(), "alice.smith@example.com");
    }

    #[test]
    fn account_id_rejects_empty_whitespace_control_and_overlong() {
        assert!(AccountId::parse("").is_err());
        assert!(AccountId::parse("   \t  ").is_err());
        assert!(AccountId::parse("alice\nbob").is_err());
        assert!(AccountId::parse("alice\rbob").is_err());
        assert!(AccountId::parse("alice\0bob").is_err());

        let exact_max = "a".repeat(MAX_ACCOUNT_ID_LEN);
        assert!(AccountId::parse(&exact_max).is_ok());

        let too_long = "a".repeat(MAX_ACCOUNT_ID_LEN + 1);
        assert!(AccountId::parse(&too_long).is_err());
    }

    #[test]
    fn account_id_serde_enforces_validation() {
        assert!(serde_json::from_str::<AccountId>(r#""""#).is_err());
        assert!(serde_json::from_str::<AccountId>(r#""   ""#).is_err());
        assert!(serde_json::from_str::<AccountId>(r#""bad\nvalue""#).is_err());

        let parsed: AccountId =
            serde_json::from_str(r#""  USER@EXAMPLE.COM ""#).expect("valid serde id");
        assert_eq!(parsed.as_str(), "user@example.com");
        let serialized = serde_json::to_string(&parsed).expect("serialize id");
        assert_eq!(serialized, r#""user@example.com""#);
    }

    #[test]
    fn credential_envelope_redacts_secrets_in_debug() {
        let raw_json = json!({
            "access_token": "ya29.super-secret-access-token",
            "refresh_token": "1//super-secret-refresh-token",
            "id_token": "eyJhbGciOiJSUzI1NiJ9.secret-id-token",
            "expiry": "2026-12-20T12:00:00Z",
            "auth_method": "enterprise"
        });

        let envelope: CredentialEnvelope =
            serde_json::from_value(raw_json).expect("deserialize envelope");
        let debug_output = format!("{envelope:?}");

        assert!(debug_output.contains("REDACTED"));
        assert!(!debug_output.contains("super-secret-access-token"));
        assert!(!debug_output.contains("super-secret-refresh-token"));
        assert!(!debug_output.contains("secret-id-token"));
        assert!(debug_output.contains("auth_method"));
        assert!(!debug_output.contains("enterprise"));
    }

    #[test]
    fn credential_envelope_debug_prints_only_extra_keys_not_values() {
        let raw_json = json!({
            "access_token": "tok-a",
            "nested_secret": { "token": "super-secret-extra-val" },
            "plain_key": "never-print-this-value"
        });
        let envelope: CredentialEnvelope =
            serde_json::from_value(raw_json).expect("deserialize envelope");
        let debug_output = format!("{envelope:?}");

        assert!(debug_output.contains("extra_keys"));
        assert!(debug_output.contains("nested_secret"));
        assert!(debug_output.contains("plain_key"));
        assert!(!debug_output.contains("super-secret-extra-val"));
        assert!(!debug_output.contains("never-print-this-value"));
    }

    #[test]
    fn credential_envelope_round_trips_unknown_fields() {
        let input = json!({
            "access_token": "tok-access",
            "refresh_token": "tok-refresh",
            "expiry": "2026-12-20T12:00:00Z",
            "auth_method": "enterprise",
            "future_nested": { "k": [1, 2] }
        });

        let envelope: CredentialEnvelope =
            serde_json::from_value(input.clone()).expect("deserialize envelope");
        assert_eq!(
            envelope
                .access_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("tok-access")
        );
        assert_eq!(
            envelope.extra.get("auth_method"),
            Some(&json!("enterprise"))
        );

        let output = serde_json::to_value(&envelope).expect("serialize envelope");
        assert_eq!(output, input);
    }

    #[test]
    fn token_health_state_helpers_match_contract() {
        let healthy = TokenHealth::Healthy {
            remaining_secs: 3_600,
        };
        assert!(healthy.is_usable());
        assert!(healthy.is_switchable());
        assert!(!healthy.needs_refresh());
        assert!(!healthy.needs_reauth());

        let expiring = TokenHealth::ExpiringSoon {
            remaining_secs: 120,
        };
        assert!(expiring.is_usable());
        assert!(expiring.is_switchable());
        assert!(expiring.needs_refresh());
        assert!(!expiring.needs_reauth());

        assert!(!TokenHealth::ExpiredRefreshable.is_usable());
        assert!(TokenHealth::ExpiredRefreshable.is_switchable());
        assert!(TokenHealth::ExpiredRefreshable.needs_refresh());

        let reauth = TokenHealth::NeedsReauth {
            reason: "invalid_grant".to_owned(),
        };
        assert!(!reauth.is_usable());
        assert!(!reauth.is_switchable());
        assert!(reauth.needs_reauth());

        let transient = TokenHealth::TransientError {
            reason: "timeout".to_owned(),
        };
        assert!(!transient.is_usable());
        assert!(!transient.is_switchable());
        assert!(!transient.needs_reauth());

        assert!(!TokenHealth::Unknown.is_usable());
        assert!(TokenHealth::Unknown.is_switchable());
        assert!(!TokenHealth::Unknown.needs_refresh());
        assert!(!TokenHealth::Unknown.needs_reauth());
    }

    #[test]
    fn quota_bucket_clamps_fraction_and_derives_pct() {
        assert!((clamp_fraction(-0.5) - 0.0).abs() < f64::EPSILON);
        assert!((clamp_fraction(1.7) - 1.0).abs() < f64::EPSILON);
        assert!((clamp_fraction(f64::NAN) - 0.0).abs() < f64::EPSILON);
        assert!((fraction_to_pct(0.846) - 84.6).abs() < f64::EPSILON);

        let over = QuotaBucket::new(
            "gemini-5h",
            "Gemini 5h",
            QuotaWindow::FiveHour,
            1.4,
            None,
            None,
        );
        assert!((over.remaining_fraction - 1.0).abs() < f64::EPSILON);
        assert!((over.remaining_pct - 100.0).abs() < f64::EPSILON);

        let under = QuotaBucket::new(
            "custom-slot",
            "Custom Slot",
            QuotaWindow::Custom("rolling_2h".to_owned()),
            -0.25,
            None,
            Some("test".to_owned()),
        );
        assert!((under.remaining_fraction - 0.0).abs() < f64::EPSILON);
        assert!((under.remaining_pct - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn dynamic_quota_report_serializes_without_static_model_fields() {
        let account_id = AccountId::parse("dev@example.com").expect("valid id");
        let report = QuotaReport {
            provider: ProviderKind::Agy,
            account_id,
            groups: vec![QuotaGroup {
                id: "gemini".to_owned(),
                name: "Gemini Models".to_owned(),
                description: None,
                buckets: vec![QuotaBucket::new(
                    "gemini-weekly",
                    "Weekly",
                    QuotaWindow::Weekly,
                    0.75,
                    None,
                    None,
                )],
            }],
            fetched_at: chrono::Utc::now(),
        };

        let serialized = serde_json::to_value(&report).expect("serialize report");
        let encoded = serialized.to_string();
        assert!(encoded.contains("gemini-weekly"));
        assert!(!encoded.contains("argon_weekly"));
        assert!(!encoded.contains("gemini_5h"));
        assert!(!encoded.contains("claude_5h"));
    }

    #[test]
    fn provider_kind_from_str_and_display() {
        assert_eq!("AGY".parse::<ProviderKind>().ok(), Some(ProviderKind::Agy));
        assert_eq!(
            "claude".parse::<ProviderKind>().ok(),
            Some(ProviderKind::Claude)
        );
        assert_eq!(
            "codex".parse::<ProviderKind>().ok(),
            Some(ProviderKind::Codex)
        );
        assert_eq!(ProviderKind::Agy.to_string(), "agy");
        assert!("unknown".parse::<ProviderKind>().is_err());
    }
}
