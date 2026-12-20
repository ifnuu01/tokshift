//! Pure domain layer for `agy-switch` (zero OS, UI, or HTTP dependencies).

pub mod config;
pub mod error;
pub mod model;

pub use config::{AppConfig, GuardConfig, QuotaConfig, ScoringConfig, TuiConfig, WindowWeights};
pub use error::AppError;
pub use model::{
    AccountId, CredentialEnvelope, ProviderKind, QuotaBucket, QuotaGroup, QuotaReport, QuotaWindow,
    TokenHealth,
};
