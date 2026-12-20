use std::path::PathBuf;

/// Domain error type for `agy-switch` core and provider layers.
///
/// Preserves original error causes via `#[from]` / `#[source]` and maps every
/// variant to a stable machine-readable code via [`AppError::kind`].
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("authentication required: {0}")]
    AuthRequired(String),

    #[error("transient failure: {0}")]
    Transient(String),

    #[error("unsupported operation: {0}")]
    Unsupported(String),

    #[error("invalid config: {0}")]
    InvalidConfig(String),

    #[error("vault is corrupt: {0}")]
    VaultCorrupt(String),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("credential store error: {0}")]
    Keyring(String),

    #[error("application state is corrupted (lock poisoned)")]
    LockPoisoned,

    #[error("failed to read file at {path}")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to write file at {path}")]
    WriteFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Json(#[from] serde_json::Error),

    #[error(transparent)]
    TomlDeserialize(#[from] toml::de::Error),
}

impl AppError {
    /// Stable machine-readable error code for CLI JSON output and callers.
    ///
    /// Exhaustive by design (no wildcard branch) so every new variant must
    /// declare its public error code explicitly.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "invalidInput",
            Self::NotFound(_) => "notFound",
            Self::AuthRequired(_) => "authRequired",
            Self::Transient(_) => "transient",
            Self::Unsupported(_) => "unsupported",
            Self::InvalidConfig(_) | Self::TomlDeserialize(_) => "invalidConfig",
            Self::VaultCorrupt(_) => "vaultCorrupt",
            Self::Crypto(_) => "crypto",
            Self::Keyring(_) => "keyring",
            Self::LockPoisoned => "internal",
            Self::ReadFile { .. } | Self::WriteFile { .. } | Self::Io(_) => "io",
            Self::Json(_) => "invalidData",
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io;
    use std::path::PathBuf;

    use super::AppError;

    #[test]
    fn error_kind_codes_are_stable() {
        assert_eq!(
            AppError::InvalidInput("x".to_owned()).kind(),
            "invalidInput"
        );
        assert_eq!(AppError::NotFound("x".to_owned()).kind(), "notFound");
        assert_eq!(
            AppError::AuthRequired("x".to_owned()).kind(),
            "authRequired"
        );
        assert_eq!(AppError::Transient("x".to_owned()).kind(), "transient");
        assert_eq!(AppError::Unsupported("x".to_owned()).kind(), "unsupported");
        assert_eq!(
            AppError::InvalidConfig("x".to_owned()).kind(),
            "invalidConfig"
        );
        assert_eq!(
            AppError::VaultCorrupt("x".to_owned()).kind(),
            "vaultCorrupt"
        );
        assert_eq!(AppError::Crypto("x".to_owned()).kind(), "crypto");
        assert_eq!(AppError::Keyring("x".to_owned()).kind(), "keyring");
        assert_eq!(AppError::LockPoisoned.kind(), "internal");
        assert_eq!(AppError::Io(io::Error::other("disk")).kind(), "io");
    }

    #[test]
    fn read_file_preserves_source_chain() {
        let err = AppError::ReadFile {
            path: PathBuf::from("missing.toml"),
            source: io::Error::new(io::ErrorKind::NotFound, "no such file"),
        };
        assert_eq!(err.kind(), "io");
        assert!(err.source().is_some());
        assert!(err.to_string().contains("missing.toml"));
    }

    #[test]
    fn from_json_error_preserves_typed_error() {
        let json_err = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        let expected_msg = json_err.to_string();
        let app_err = AppError::from(json_err);
        assert_eq!(app_err.kind(), "invalidData");
        assert!(matches!(app_err, AppError::Json(_)));
        assert_eq!(app_err.to_string(), expected_msg);
    }
}
