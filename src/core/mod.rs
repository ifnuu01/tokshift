//! Pure domain layer for `agy-switch` (zero OS, UI, or HTTP dependencies).

pub mod config;
pub mod error;
pub mod model;
pub mod session;
pub mod vault;

pub use config::{AppConfig, GuardConfig, QuotaConfig, ScoringConfig, TuiConfig, WindowWeights};
pub use error::AppError;
pub use model::{
    AccountId, CredentialEnvelope, ProviderKind, QuotaBucket, QuotaGroup, QuotaReport, QuotaWindow,
    TokenHealth,
};
pub use session::{
    ActiveCredential, CredentialStore, RefreshError, SessionManager, SwitchEvent, SwitchOptions,
    SwitchOutcome, TokenRefresher, classify_token_health,
};
pub use vault::{AccountRecord, AccountSource, VaultData, VaultIntegrity, VaultStore};
