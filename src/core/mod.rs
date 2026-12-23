//! Pure domain layer for `tokshift` (zero OS, UI, or HTTP dependencies).

pub mod cache;
pub mod config;
pub mod error;
pub mod guard;
pub mod live_switch;
pub mod model;
pub mod quota;
pub mod scoring;
pub mod session;
pub mod update;
pub mod vault;

pub use config::{AppConfig, GuardConfig, QuotaConfig, ScoringConfig, TuiConfig, WindowWeights};
pub use error::AppError;
pub use live_switch::{
    LiveSwitchOptions, LiveSwitchReport, OrcaReloadOutcome, ServerReloadOutcome, ServerStatus,
};
pub use model::{
    AccountId, CredentialEnvelope, ProviderKind, QuotaBucket, QuotaGroup, QuotaReport, QuotaWindow,
    TokenHealth,
};
pub use session::{
    ActiveCredential, CredentialStore, RefreshError, SessionManager, SwitchEvent, SwitchOptions,
    SwitchOutcome, TokenRefresher, classify_account_health, classify_token_health,
};
pub use vault::{AccountRecord, AccountSource, VaultData, VaultIntegrity, VaultStore};
