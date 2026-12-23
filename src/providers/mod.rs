//! Multi-provider capability matrix and trait definitions.
//!
//! Keeps Antigravity (`agy`), Claude Code (`claude`), and `OpenAI` Codex (`codex`)
//! decoupled behind explicit capability enums without forcing providers to
//! implement unsupported features.

pub mod agy;
pub mod claude;
pub mod codex;
pub mod oauth_refresh;
pub mod orca_claude;

use serde::{Deserialize, Serialize};

use crate::core::ProviderKind;

/// How a provider reports quota usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaSupport {
    /// Supported directly via the provider's official CLI output.
    NativeCli,
    /// Best-effort/experimental endpoint with graceful fallback to unavailable.
    ExperimentalApi,
    /// Quota retrieval is not supported for this provider or auth mode.
    Unsupported,
}

/// Whether a provider supports interactive OAuth login/refresh flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthSupport {
    Supported,
    Unsupported,
}

/// Whether a provider supports syncing credentials with a desktop IDE database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdeSyncSupport {
    Supported,
    Unsupported,
}

/// Declarative capability flags exposed by each [`AccountProvider`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProviderCapabilities {
    pub quota: QuotaSupport,
    pub oauth: OAuthSupport,
    pub ide_sync: IdeSyncSupport,
}

impl ProviderCapabilities {
    pub fn supports_quota(self) -> bool {
        match self.quota {
            QuotaSupport::NativeCli | QuotaSupport::ExperimentalApi => true,
            QuotaSupport::Unsupported => false,
        }
    }

    pub fn supports_oauth(self) -> bool {
        match self.oauth {
            OAuthSupport::Supported => true,
            OAuthSupport::Unsupported => false,
        }
    }

    pub fn supports_ide_sync(self) -> bool {
        match self.ide_sync {
            IdeSyncSupport::Supported => true,
            IdeSyncSupport::Unsupported => false,
        }
    }
}

/// Common metadata and capability contract for all account providers.
pub trait AccountProvider: Send + Sync {
    /// Canonical provider identifier.
    fn kind(&self) -> ProviderKind;

    /// Human-readable provider label for CLI/TUI display.
    fn display_name(&self) -> &'static str;

    /// Features supported by this provider implementation.
    fn capabilities(&self) -> ProviderCapabilities;
}

#[cfg(test)]
mod tests {
    use super::{
        AccountProvider, IdeSyncSupport, OAuthSupport, ProviderCapabilities, QuotaSupport,
    };
    use crate::core::ProviderKind;

    struct DummyCodexApiKeyProvider;

    impl AccountProvider for DummyCodexApiKeyProvider {
        fn kind(&self) -> ProviderKind {
            ProviderKind::Codex
        }

        fn display_name(&self) -> &'static str {
            "OpenAI Codex"
        }

        fn capabilities(&self) -> ProviderCapabilities {
            ProviderCapabilities {
                quota: QuotaSupport::Unsupported,
                oauth: OAuthSupport::Unsupported,
                ide_sync: IdeSyncSupport::Unsupported,
            }
        }
    }

    struct DummyAgyProvider;

    impl AccountProvider for DummyAgyProvider {
        fn kind(&self) -> ProviderKind {
            ProviderKind::Agy
        }

        fn display_name(&self) -> &'static str {
            "Antigravity"
        }

        fn capabilities(&self) -> ProviderCapabilities {
            ProviderCapabilities {
                quota: QuotaSupport::NativeCli,
                oauth: OAuthSupport::Supported,
                ide_sync: IdeSyncSupport::Supported,
            }
        }
    }

    #[test]
    fn provider_capabilities_reflect_supported_features() {
        let agy = DummyAgyProvider;
        assert_eq!(agy.kind(), ProviderKind::Agy);
        assert!(agy.capabilities().supports_quota());
        assert!(agy.capabilities().supports_oauth());
        assert!(agy.capabilities().supports_ide_sync());

        let codex = DummyCodexApiKeyProvider;
        assert_eq!(codex.kind(), ProviderKind::Codex);
        assert!(!codex.capabilities().supports_quota());
        assert!(!codex.capabilities().supports_oauth());
        assert!(!codex.capabilities().supports_ide_sync());
    }
}
