//! Command-line interface boundary layer built with `clap` 4 derive.
//!
//! Keeps parsing, tracing initialization, path/key overrides, and exit-code
//! mapping isolated from domain logic in [`crate::core`].

pub mod commands;
pub mod output;
mod tui_bridge;

use std::ffi::OsString;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use crate::core::session::SwitchSource;
use crate::core::{AppError, ProviderKind, VaultData, VaultStore};
use crate::infra::crypto::{self, KeyProvider, KeyringKeyProvider, MASTER_KEY_LEN, MasterKey};
use crate::infra::fs as infra_fs;

/// Environment variable overriding the vault file path.
pub const ENV_VAULT_PATH: &str = "TOKSHIFT_VAULT_PATH";
/// Environment variable overriding the config TOML file path.
pub const ENV_CONFIG_PATH: &str = "TOKSHIFT_CONFIG_PATH";
/// Environment variable overriding the quota cache JSON file path.
pub const ENV_CACHE_PATH: &str = "TOKSHIFT_CACHE_PATH";
/// Environment variable overriding the active switch event JSON file path.
pub const ENV_EVENT_PATH: &str = "TOKSHIFT_EVENT_PATH";
/// Environment variable supplying a 32-byte hex master key (isolated tests).
pub const ENV_KEY_HEX: &str = "TOKSHIFT_KEY_HEX";
/// Environment variable overriding the update check cache JSON file path.
pub const ENV_UPDATE_CACHE_PATH: &str = "TOKSHIFT_UPDATE_CACHE_PATH";
/// Environment variable disabling passive update hints when set to `1` or `true`.
pub const ENV_NO_UPDATE_CHECK: &str = "TOKSHIFT_NO_UPDATE_CHECK";

/// Cross-platform multi-account switcher for Antigravity, Claude Code, and Codex.
#[derive(Debug, Parser)]
#[command(name = "tokshift", version, about, long_about = None)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "clap CLI global boolean flags (--json, --silent, --verbose, --force, --ascii, --no-color)"
)]
pub struct Cli {
    /// Target upstream provider.
    #[arg(
        long,
        global = true,
        value_enum,
        default_value_t = ProviderArg::Agy,
        env = "TOKSHIFT_PROVIDER"
    )]
    pub provider: ProviderArg,

    /// Output format for command results.
    #[arg(
        long,
        global = true,
        value_enum,
        default_value_t = OutputFormat::Text
    )]
    pub format: OutputFormat,

    /// Shorthand alias for `--format json`.
    #[arg(long, global = true, conflicts_with = "format")]
    pub json: bool,

    /// Suppress non-essential output and desktop notifications.
    #[arg(short, long, global = true)]
    pub silent: bool,

    /// Print full diagnostic logs and error cause chains to stderr.
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// Override safety checks (e.g. switch even if token needs re-auth).
    #[arg(long, global = true)]
    pub force: bool,

    /// Use plain ASCII symbols instead of Unicode glyphs.
    #[arg(long, global = true)]
    pub ascii: bool,

    /// Disable ANSI color codes (also honored when `NO_COLOR` is set or stdout is not a TTY).
    #[arg(long, global = true)]
    pub no_color: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

impl Cli {
    /// Resolves the effective output format considering `--json` and `--format`.
    pub fn effective_format(&self) -> OutputFormat {
        if self.json {
            OutputFormat::Json
        } else {
            self.format
        }
    }

    /// Returns `true` when ANSI color codes may be emitted to stdout.
    pub fn use_color(&self) -> bool {
        if self.no_color || self.effective_format() == OutputFormat::Json {
            return false;
        }
        if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
            return false;
        }
        io::stdout().is_terminal()
    }
}

/// Supported `--provider` CLI argument values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProviderArg {
    /// Antigravity CLI & IDE (default).
    Agy,
    /// Claude Code CLI (lossless `.credentials.json` / macOS Keychain).
    Claude,
    /// `OpenAI` Codex CLI (`ChatGPT` OAuth and API key).
    Codex,
}

impl ProviderArg {
    /// Converts the CLI argument into the core [`ProviderKind`].
    pub fn to_kind(self) -> ProviderKind {
        match self {
            Self::Agy => ProviderKind::Agy,
            Self::Claude => ProviderKind::Claude,
            Self::Codex => ProviderKind::Codex,
        }
    }
}

/// Supported output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable text output.
    Text,
    /// Machine-readable JSON contract output.
    Json,
}

/// Browser preference passed to `tokshift add --browser`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BrowserChoice {
    /// Open the system default browser.
    Default,
    /// Print the login URL without launching a browser.
    None,
}

/// Trigger source argument passed to `tokshift switch --source`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SwitchSourceArg {
    /// Initiated by the CLI or terminal user (default).
    #[default]
    Cli,
    /// Initiated by the Antigravity IDE extension.
    Ide,
}

impl SwitchSourceArg {
    /// Converts the CLI argument into the core [`SwitchSource`].
    pub fn to_core(self) -> SwitchSource {
        match self {
            Self::Cli => SwitchSource::Cli,
            Self::Ide => SwitchSource::Ide,
        }
    }
}

/// Shared live-switching flags supported on `switch`, `best`, and `next`.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct LiveSwitchArgs {
    /// Skip automatic `agy server restart` after switching.
    #[arg(long)]
    pub no_reload_server: bool,

    /// Launch the provider's native resume command in-place after switching.
    #[arg(long)]
    pub resume: bool,

    /// Optional explicit conversation/session ID to resume.
    #[arg(long, value_name = "ID")]
    pub conversation: Option<String>,

    /// Opt-in: reload an interactive Orca terminal pane via `/exit` + resume command.
    #[arg(long)]
    pub reload_orca: bool,

    /// Explicit Orca terminal handle to reload (used with `--reload-orca`).
    #[arg(long, value_name = "HANDLE", requires = "reload_orca")]
    pub orca_terminal: Option<String>,
}

/// Top-level CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Switch to an account by 1-based index or email address.
    #[command(alias = "to")]
    Switch {
        /// Account index (1-based, as shown in `status`) or email address.
        target: String,
        /// Trigger source written to `active_switch.json` (`cli` or `ide`).
        #[arg(long, value_enum, default_value_t = SwitchSourceArg::Cli)]
        source: SwitchSourceArg,
        #[command(flatten)]
        live: LiveSwitchArgs,
    },

    /// Switch to the highest-scoring healthy account based on live/cached quota.
    Best {
        #[command(flatten)]
        live: LiveSwitchArgs,
    },

    /// Rotate to the next healthy account in vault order.
    Next {
        #[command(flatten)]
        live: LiveSwitchArgs,
    },

    /// Launch the active provider CLI with scrubbed environment variables.
    Run {
        /// Optional arguments forwarded verbatim to the provider CLI (after `--`).
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Show vault accounts, active status, token health, and cached quotas.
    #[command(aliases = ["list", "ls"])]
    Status,

    /// Display dynamic quota usage for one or all accounts.
    #[command(alias = "quota")]
    Usage {
        /// Optional account index (1-based) or email address.
        target: Option<String>,
        /// Query quota for all accounts in the vault.
        #[arg(long)]
        all: bool,
    },

    /// Add or re-authenticate an account via OAuth browser flow or manual token.
    Add {
        /// Import a refresh token manually instead of launching OAuth (prefer `--token-stdin`).
        #[arg(long, conflicts_with = "token_stdin")]
        token: Option<String>,
        /// Read the manual refresh token or API key from stdin (or hidden terminal prompt).
        #[arg(long, conflicts_with = "token")]
        token_stdin: bool,
        /// Browser behavior for interactive OAuth login.
        #[arg(long, value_enum, default_value_t = BrowserChoice::Default)]
        browser: BrowserChoice,
    },

    /// Sync accounts non-destructively from the local Antigravity IDE database.
    Sync,

    /// Remove an account from the vault by 1-based index or email address.
    #[command(aliases = ["rm", "del", "delete"])]
    Remove {
        /// Account index (1-based, as shown in `status`) or email address.
        target: String,
    },

    /// Evaluate active quota against a threshold and fail over if needed.
    Guard {
        /// Quota percentage threshold in `(0, 100]` (overrides config).
        #[arg(long)]
        threshold: Option<f64>,
        /// Show the guard decision without switching accounts.
        #[arg(long)]
        dry_run: bool,
    },

    /// Run periodic background quota guard checks until Ctrl+C.
    Watch {
        /// Polling interval (e.g. `30s`, `5m`, `1h`).
        #[arg(long, default_value = "5m")]
        interval: String,
        /// Quota percentage threshold in `(0, 100]` (overrides config).
        #[arg(long)]
        threshold: Option<f64>,
        /// Log guard decisions without switching accounts.
        #[arg(long)]
        dry_run: bool,
        /// Execute a single guard cycle and exit immediately.
        #[arg(long)]
        once: bool,
    },

    /// Inspect encrypted vault storage integrity.
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },

    /// Inspect configuration values and file paths.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },

    /// Check for a newer tokshift release without overwriting binaries.
    Update {
        /// Check for updates without modifying any files or binaries.
        #[arg(long)]
        check: bool,
    },
}

/// Subcommands under `tokshift vault`.
#[derive(Debug, Subcommand)]
pub enum VaultCommand {
    /// Verify vault file existence, decryption, and backup health.
    Check,
}

/// Subcommands under `tokshift config`.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Display the effective validated configuration.
    Show,
    /// Print resolved filesystem paths for config, vault, cache, and events.
    Path,
}

/// Optional explicit environment path overrides used by [`RuntimePaths::resolve_from`].
#[derive(Debug, Default, Clone)]
pub struct PathOverrides {
    pub vault: Option<PathBuf>,
    pub config: Option<PathBuf>,
    pub cache: Option<PathBuf>,
    pub event: Option<PathBuf>,
    pub update_cache: Option<PathBuf>,
}

/// Resolved filesystem paths with environment variable overrides for isolated testing.
#[derive(Debug, Clone)]
pub struct RuntimePaths {
    pub vault: PathBuf,
    pub legacy_aisw_v3_vault: Option<PathBuf>,
    pub legacy_v3_vault: Option<PathBuf>,
    pub legacy_vault: Option<PathBuf>,
    pub config: PathBuf,
    pub cache: PathBuf,
    pub legacy_caches: Vec<PathBuf>,
    pub event: PathBuf,
    pub update_cache: PathBuf,
}

impl RuntimePaths {
    /// Resolves paths from env overrides or platform-standard defaults.
    pub fn resolve() -> Self {
        let data_dir = dirs::data_local_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let config_dir = dirs::config_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let home_dir = dirs::home_dir().unwrap_or_else(|| data_dir.clone());
        let overrides = PathOverrides {
            vault: env_path(ENV_VAULT_PATH),
            config: env_path(ENV_CONFIG_PATH),
            cache: env_path(ENV_CACHE_PATH),
            event: env_path(ENV_EVENT_PATH),
            update_cache: env_path(ENV_UPDATE_CACHE_PATH),
        };
        Self::resolve_from(&data_dir, &config_dir, &home_dir, overrides)
    }

    /// Pure path resolver supporting isolated directory tests and legacy auto-discovery.
    pub fn resolve_from(
        data_dir: &Path,
        config_dir: &Path,
        home_dir: &Path,
        overrides: PathOverrides,
    ) -> Self {
        let default_v3_vault = data_dir.join("tokshift").join("vault.v3.enc");
        let prev_aisw_v3_vault = data_dir.join("aisw").join("vault.v3.enc");
        let prev_v3_vault = data_dir.join("agy-switch").join("vault.v3.enc");
        let legacy_v2_vault = home_dir
            .join(".gemini")
            .join("antigravity-cli")
            .join("accounts.json");

        let (vault, legacy_aisw_v3_vault, legacy_v3_vault, legacy_vault) =
            if let Some(explicit) = overrides.vault {
                (explicit, None, None, None)
            } else {
                let discovered_aisw = (!default_v3_vault.exists() && prev_aisw_v3_vault.is_file())
                    .then_some(prev_aisw_v3_vault);
                let discovered_v3 = (!default_v3_vault.exists()
                    && discovered_aisw.is_none()
                    && prev_v3_vault.is_file())
                .then_some(prev_v3_vault);
                let discovered_v2 = (!default_v3_vault.exists()
                    && discovered_aisw.is_none()
                    && discovered_v3.is_none()
                    && legacy_v2_vault.is_file())
                .then_some(legacy_v2_vault);
                (
                    default_v3_vault,
                    discovered_aisw,
                    discovered_v3,
                    discovered_v2,
                )
            };

        let legacy_aisw_cache = data_dir.join("aisw").join("quota_cache.json");
        let legacy_v2_cache = home_dir
            .join(".gemini")
            .join("antigravity-cli")
            .join("quota_cache.json");
        let (cache, legacy_caches) = if let Some(explicit) = overrides.cache {
            (explicit, Vec::new())
        } else {
            (
                data_dir.join("tokshift").join("quota_cache.json"),
                vec![legacy_aisw_cache, legacy_v2_cache],
            )
        };

        Self {
            vault,
            legacy_aisw_v3_vault,
            legacy_v3_vault,
            legacy_vault,
            config: overrides
                .config
                .unwrap_or_else(|| config_dir.join("tokshift").join("config.toml")),
            cache,
            legacy_caches,
            event: overrides
                .event
                .unwrap_or_else(|| home_dir.join(".tokshift").join("active_switch.json")),
            update_cache: overrides
                .update_cache
                .unwrap_or_else(|| data_dir.join("tokshift").join("update_check.json")),
        }
    }

    /// Returns the path to the crash-recoverable `inspect_swap.json` marker file.
    pub fn inspect_swap_path(&self) -> PathBuf {
        self.vault_parent_dir().join("inspect_swap.json")
    }

    /// Returns the per-provider advisory lock file path serializing credential switches.
    pub fn provider_switch_lock_path(&self, provider: ProviderKind) -> PathBuf {
        self.vault_parent_dir()
            .join(format!("switch-{}.lock", provider.as_str()))
    }

    /// Auto-migrates an existing `aisw` v3.1 vault, `agy-switch` v3.0.0 vault,
    /// or legacy v2.1 vault into `self.vault` when `tokshift/vault.v3.enc` does not yet exist.
    ///
    /// Never deletes the source legacy vault file. Safe and idempotent under the
    /// vault sidecar lock.
    pub fn migrate_legacy_vault_if_needed<K: KeyProvider>(
        &self,
        key_provider: &K,
    ) -> Result<bool, AppError> {
        let aisw_key_provider =
            KeyringKeyProvider::new(crypto::LEGACY_AISW_KEYRING_SERVICE, crypto::KEYRING_USER);
        let legacy_key_provider =
            KeyringKeyProvider::new(crypto::LEGACY_KEYRING_SERVICE, crypto::KEYRING_USER);
        self.migrate_legacy_vault_with_key_providers(
            key_provider,
            &aisw_key_provider,
            &legacy_key_provider,
        )
    }

    /// Variant of [`Self::migrate_legacy_vault_if_needed`] accepting explicit
    /// legacy key providers so tests can verify `aisw` / `agy-switch` → `tokshift`
    /// migration without touching the OS keychain.
    pub fn migrate_legacy_vault_with_key_providers<
        K: KeyProvider,
        A: KeyProvider,
        L: KeyProvider,
    >(
        &self,
        key_provider: &K,
        aisw_key_provider: &A,
        legacy_key_provider: &L,
    ) -> Result<bool, AppError> {
        const MAX_LEGACY_VAULT_BYTES: u64 = 16 * 1024 * 1024;

        if self.legacy_aisw_v3_vault.is_none()
            && self.legacy_v3_vault.is_none()
            && self.legacy_vault.is_none()
        {
            return Ok(false);
        }

        let lock_path = infra_fs::sidecar_lock_path(&self.vault);
        let _lock = infra_fs::FileLock::acquire(&lock_path)?;

        if self.vault.exists() {
            return Ok(false);
        }

        // 1. Prefer migrating an existing `aisw` v3.1 vault.
        if let Some(prev_aisw_path) = &self.legacy_aisw_v3_vault
            && try_migrate_v3_vault(
                prev_aisw_path,
                &self.vault,
                aisw_key_provider,
                key_provider,
                "aisw",
                MAX_LEGACY_VAULT_BYTES,
            )?
        {
            return Ok(true);
        }

        // 2. Next migrate an existing `agy-switch` v3.0.0 vault.
        if let Some(prev_v3_path) = &self.legacy_v3_vault
            && try_migrate_v3_vault(
                prev_v3_path,
                &self.vault,
                legacy_key_provider,
                key_provider,
                "agy-switch",
                MAX_LEGACY_VAULT_BYTES,
            )?
        {
            return Ok(true);
        }

        // 3. Otherwise migrate legacy v2.1 `~/.gemini/antigravity-cli/accounts.json`.
        let Some(legacy_path) = &self.legacy_vault else {
            return Ok(false);
        };
        if !legacy_path.is_file() {
            return Ok(false);
        }

        let raw = infra_fs::read_bounded(legacy_path, MAX_LEGACY_VAULT_BYTES)?;
        let key = key_provider.get_or_create_key()?;

        let mut migrated_data: VaultData = match crypto::detect_vault_format(&raw)? {
            crypto::DetectedVaultFormat::V1Plaintext(_) => {
                let enc_backup = append_suffix(&self.vault, ".v1-backup.enc");
                let backup_env = crypto::encrypt(&key, &raw)?;
                let backup_bytes = serde_json::to_vec_pretty(&backup_env)?;
                infra_fs::write_atomic(&enc_backup, &backup_bytes)?;
                decode_legacy_via_temp_store(legacy_path, &raw, key_provider)?
            }
            crypto::DetectedVaultFormat::V2Dpapi { .. } => {
                let v2_backup = append_suffix(&self.vault, ".v2.bak");
                infra_fs::write_atomic(&v2_backup, &raw)?;
                decode_legacy_via_temp_store(legacy_path, &raw, key_provider)?
            }
            crypto::DetectedVaultFormat::V3(envelope) => {
                let plaintext = Zeroizing::new(crypto::decrypt(&key, &envelope)?);
                serde_json::from_slice(&plaintext).map_err(|err| {
                    AppError::VaultCorrupt(format!(
                        "invalid migrated v3 vault payload (line {}, column {})",
                        err.line(),
                        err.column()
                    ))
                })?
            }
        };
        ensure_agy_auth_method_default(&mut migrated_data);

        let plaintext = Zeroizing::new(serde_json::to_vec(&migrated_data)?);
        let envelope = crypto::encrypt(&key, &plaintext)?;
        let encoded = serde_json::to_vec_pretty(&envelope)?;
        infra_fs::write_atomic(&self.vault, &encoded)?;

        tracing::info!(
            legacy_path = %legacy_path.display(),
            vault_path = %self.vault.display(),
            "auto-migrated legacy v2.1 vault into encrypted v3 vault"
        );
        Ok(true)
    }

    fn vault_parent_dir(&self) -> &Path {
        self.vault
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    }
}

fn try_migrate_v3_vault<L: KeyProvider, K: KeyProvider>(
    source_path: &Path,
    dest_path: &Path,
    source_key_provider: &L,
    dest_key_provider: &K,
    label: &str,
    max_bytes: u64,
) -> Result<bool, AppError> {
    if !source_path.is_file() {
        return Ok(false);
    }
    let raw = infra_fs::read_bounded(source_path, max_bytes)?;
    let crypto::DetectedVaultFormat::V3(envelope) = crypto::detect_vault_format(&raw)? else {
        return Ok(false);
    };
    let prev_key = source_key_provider.load_key()?.ok_or_else(|| {
        AppError::Keyring(format!(
            "legacy {label} vault exists on disk but master key is missing from keyring"
        ))
    })?;
    let plaintext = Zeroizing::new(crypto::decrypt(&prev_key, &envelope)?);
    let mut migrated_data: VaultData = serde_json::from_slice(&plaintext).map_err(|err| {
        AppError::VaultCorrupt(format!(
            "invalid legacy {label} v3 vault payload (line {}, column {})",
            err.line(),
            err.column()
        ))
    })?;
    ensure_agy_auth_method_default(&mut migrated_data);

    let new_key = dest_key_provider.get_or_create_key()?;
    let reencoded = Zeroizing::new(serde_json::to_vec(&migrated_data)?);
    let new_env = crypto::encrypt(&new_key, &reencoded)?;
    let encoded = serde_json::to_vec_pretty(&new_env)?;
    infra_fs::write_atomic(dest_path, &encoded)?;

    tracing::info!(
        legacy_path = %source_path.display(),
        vault_path = %dest_path.display(),
        source = label,
        "auto-migrated legacy v3 vault into tokshift encrypted vault"
    );
    Ok(true)
}

fn ensure_agy_auth_method_default(data: &mut VaultData) {
    if let Some(records) = data.providers.get_mut(&ProviderKind::Agy) {
        for rec in records {
            crate::providers::agy::ensure_default_auth_method(&mut rec.envelope);
        }
    }
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn decode_legacy_via_temp_store<K: KeyProvider>(
    legacy_path: &Path,
    raw: &[u8],
    key_provider: &K,
) -> Result<VaultData, AppError> {
    use aes_gcm::aead::{OsRng, rand_core::RngCore};

    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let _ = std::fs::remove_file(append_suffix(&self.0, ".v1-backup.enc"));
            let _ = std::fs::remove_file(append_suffix(&self.0, ".v2.bak"));
            let _ = std::fs::remove_file(infra_fs::sidecar_lock_path(&self.0));
        }
    }

    let key = key_provider.get_or_create_key()?;
    let mut nonce = [0_u8; 8];
    OsRng.fill_bytes(&mut nonce);
    let parent = legacy_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_vault = parent.join(format!(".agy-migrate-{}.json", hex::encode(nonce)));
    let _cleanup = TempCleanup(tmp_vault.clone());
    infra_fs::write_atomic(&tmp_vault, raw)?;
    let store = VaultStore::new(
        tmp_vault,
        crate::infra::crypto::InMemoryKeyProvider::new(key),
    );
    store.load()
}

fn env_path(var_name: &str) -> Option<PathBuf> {
    std::env::var_os(var_name)
        .filter(|val| !val.is_empty())
        .map(PathBuf::from)
}

/// [`KeyProvider`] supporting `TOKSHIFT_KEY_HEX` for isolated tests while
/// defaulting to the OS keychain via [`KeyringKeyProvider`].
#[derive(Debug, Clone)]
pub enum RuntimeKeyProvider {
    EnvHex(MasterKey),
    Keyring(KeyringKeyProvider),
}

impl RuntimeKeyProvider {
    /// Constructs a key provider from `TOKSHIFT_KEY_HEX` when set, else the OS keyring.
    pub fn from_env() -> Result<Self, AppError> {
        let Some(raw) = std::env::var_os(ENV_KEY_HEX).filter(|v| !v.is_empty()) else {
            return Ok(Self::Keyring(KeyringKeyProvider::default()));
        };

        #[cfg(not(debug_assertions))]
        eprintln!(
            "warning: {ENV_KEY_HEX} is active; environment master key override is intended for isolated testing only"
        );

        let text = Zeroizing::new(raw.to_string_lossy().into_owned());
        Ok(Self::EnvHex(decode_key_hex(&text)?))
    }
}

/// Decodes a 32-byte hex-encoded master key, zeroizing temporary decode buffers.
pub fn decode_key_hex(raw: &str) -> Result<MasterKey, AppError> {
    let decoded = Zeroizing::new(
        hex::decode(raw.trim())
            .map_err(|err| AppError::InvalidInput(format!("invalid {ENV_KEY_HEX}: {err}")))?,
    );
    if decoded.len() != MASTER_KEY_LEN {
        return Err(AppError::InvalidInput(format!(
            "{ENV_KEY_HEX} must decode to {MASTER_KEY_LEN} bytes, got {}",
            decoded.len()
        )));
    }
    let mut key_bytes = Zeroizing::new([0_u8; MASTER_KEY_LEN]);
    key_bytes.copy_from_slice(&decoded);
    Ok(MasterKey::from_bytes(*key_bytes))
}

impl KeyProvider for RuntimeKeyProvider {
    fn load_key(&self) -> Result<Option<MasterKey>, AppError> {
        match self {
            Self::EnvHex(key) => Ok(Some(key.clone())),
            Self::Keyring(provider) => provider.load_key(),
        }
    }

    fn get_or_create_key(&self) -> Result<MasterKey, AppError> {
        match self {
            Self::EnvHex(key) => Ok(key.clone()),
            Self::Keyring(provider) => provider.get_or_create_key(),
        }
    }
}

/// Rewrites numeric shorthand (`tokshift 1`) into `tokshift switch 1` so
/// global flags work both before and after the index.
pub fn normalize_args<I>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = OsString>,
{
    let mut raw: Vec<OsString> = args.into_iter().collect();
    if let Some(pos) = find_first_positional(&raw)
        && let Some(token) = raw.get(pos).and_then(|s| s.to_str())
        && !token.is_empty()
        && token.bytes().all(|b| b.is_ascii_digit())
    {
        raw.insert(pos, OsString::from("switch"));
    }
    raw
}

fn find_first_positional(args: &[OsString]) -> Option<usize> {
    let mut idx = 1; // skip argv[0]
    while let Some(arg) = args.get(idx) {
        let Some(text) = arg.to_str() else {
            return Some(idx);
        };
        if text == "--" {
            return None;
        }
        if text == "--provider" || text == "--format" {
            idx += 2;
            continue;
        }
        if text.starts_with('-') {
            idx += 1;
            continue;
        }
        return Some(idx);
    }
    None
}

/// Parses a human-friendly duration string like `30s`, `5m`, `1h`, `2m30s`, or `60`.
pub fn parse_duration_str(raw: &str) -> Result<Duration, AppError> {
    let input = raw.trim();
    if input.is_empty() {
        return Err(AppError::InvalidInput(
            "duration must not be empty".to_owned(),
        ));
    }

    if input.bytes().all(|b| b.is_ascii_digit()) {
        let secs = input.parse::<u64>().map_err(|err| {
            AppError::InvalidInput(format!("invalid duration seconds {input:?}: {err}"))
        })?;
        return ensure_nonzero_duration(Duration::from_secs(secs));
    }

    let mut total_secs = 0_u64;
    let mut num_buf = String::new();
    for ch in input.chars() {
        if ch.is_ascii_digit() {
            num_buf.push(ch);
            continue;
        }
        let amount = num_buf.parse::<u64>().map_err(|_| {
            AppError::InvalidInput(format!("invalid duration component in {input:?}"))
        })?;
        num_buf.clear();
        let multiplier = match ch {
            's' | 'S' => 1_u64,
            'm' | 'M' => 60_u64,
            'h' | 'H' => 3_600_u64,
            'd' | 'D' => 86_400_u64,
            other => {
                return Err(AppError::InvalidInput(format!(
                    "unsupported duration unit {other:?} in {input:?} (use s, m, h, or d)"
                )));
            }
        };
        let segment = amount.checked_mul(multiplier).ok_or_else(|| {
            AppError::InvalidInput(format!("duration overflows range in {input:?}"))
        })?;
        total_secs = total_secs.checked_add(segment).ok_or_else(|| {
            AppError::InvalidInput(format!("duration overflows range in {input:?}"))
        })?;
    }

    if !num_buf.is_empty() {
        return Err(AppError::InvalidInput(format!(
            "missing duration unit in {input:?} (use s, m, h, or d)"
        )));
    }

    ensure_nonzero_duration(Duration::from_secs(total_secs))
}

fn ensure_nonzero_duration(duration: Duration) -> Result<Duration, AppError> {
    if duration.is_zero() {
        return Err(AppError::InvalidInput(
            "duration must be greater than 0".to_owned(),
        ));
    }
    Ok(duration)
}

/// Initializes `tracing` strictly on `stderr` so `stdout` stays clean for pipes/JSON.
pub fn init_tracing(verbose: bool, silent: bool) {
    let default_level = if verbose {
        "debug"
    } else if silent {
        "error"
    } else {
        "warn"
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(filter)
        .with_ansi(io::stderr().is_terminal())
        .with_target(false)
        .try_init();
}

/// Entry point invoked by `src/main.rs` returning an OS [`ExitCode`].
pub async fn run_entrypoint() -> ExitCode {
    let args = normalize_args(std::env::args_os());
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            return if err.use_stderr() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
        }
    };

    let is_interactive_tui = cli.command.is_none()
        && cli.effective_format() != OutputFormat::Json
        && io::stdin().is_terminal()
        && io::stdout().is_terminal();
    if !is_interactive_tui {
        init_tracing(cli.verbose, cli.silent);
    }

    match commands::execute(&cli).await {
        Ok(code) => code,
        Err(err) => {
            output::write_error(&cli, &err);
            ExitCode::FAILURE
        }
    }
}

/// Maps an [`anyhow::Error`] to a stable JSON error kind string.
pub fn error_kind(err: &anyhow::Error) -> &'static str {
    if let Some(app_err) = err.downcast_ref::<AppError>() {
        return app_err.kind();
    }
    "internal"
}

/// Formats an [`anyhow::Error`] for human-readable stderr display.
pub fn format_error_message(err: &anyhow::Error, verbose: bool) -> String {
    if verbose {
        format!("{err:?}")
    } else {
        format!("{err:#}")
    }
}

/// Helper used by command handlers to run synchronous vault/config calls cleanly.
pub fn load_config_or_default(paths: &RuntimePaths) -> Result<crate::core::AppConfig> {
    match std::fs::read_to_string(&paths.config) {
        Ok(raw) => Ok(crate::core::AppConfig::from_toml(&raw)?),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(crate::core::AppConfig::default()),
        Err(source) => Err(AppError::ReadFile {
            path: paths.config.clone(),
            source,
        }
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_args_rewrites_numeric_shorthand() {
        let out = normalize_args(["tokshift", "2", "--json"].into_iter().map(OsString::from));
        assert_eq!(out, vec!["tokshift", "switch", "2", "--json"]);

        let unchanged = normalize_args(["tokshift", "status"].into_iter().map(OsString::from));
        assert_eq!(unchanged, vec!["tokshift", "status"]);
    }

    #[test]
    fn parse_duration_str_supports_common_formats() {
        assert_eq!(
            parse_duration_str("30s").ok(),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            parse_duration_str("5m").ok(),
            Some(Duration::from_secs(300))
        );
        assert_eq!(
            parse_duration_str("1h30m").ok(),
            Some(Duration::from_secs(5_400))
        );
        assert_eq!(parse_duration_str("45").ok(), Some(Duration::from_secs(45)));
        assert!(parse_duration_str("0s").is_err());
        assert!(parse_duration_str("5x").is_err());
        assert!(parse_duration_str("10").is_ok());
        assert!(parse_duration_str("").is_err());
    }

    #[test]
    fn runtime_paths_auto_discovers_and_migrates_legacy_v2_vault() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("local");
        let config_dir = dir.path().join("config");
        let home_dir = dir.path().join("home");

        let legacy_path = home_dir
            .join(".gemini")
            .join("antigravity-cli")
            .join("accounts.json");
        std::fs::create_dir_all(legacy_path.parent().expect("parent")).expect("mkdir legacy");
        std::fs::write(
            &legacy_path,
            br#"{"accounts":[{"email":"Legacy@Example.com","refresh_token":"rt_leg","source":"cli"}]}"#,
        )
        .expect("write legacy");

        // Explicit env override ignores legacy vault.
        let explicit_vault = dir.path().join("explicit.enc");
        let overridden = RuntimePaths::resolve_from(
            &data_dir,
            &config_dir,
            &home_dir,
            PathOverrides {
                vault: Some(explicit_vault.clone()),
                ..PathOverrides::default()
            },
        );
        assert_eq!(overridden.vault, explicit_vault);
        assert_eq!(overridden.legacy_vault, None);

        // Absent v3 default + present legacy file discovers legacy path.
        let resolved =
            RuntimePaths::resolve_from(&data_dir, &config_dir, &home_dir, PathOverrides::default());
        assert_eq!(
            resolved.vault,
            data_dir.join("tokshift").join("vault.v3.enc")
        );
        assert_eq!(
            resolved.legacy_vault.as_deref(),
            Some(legacy_path.as_path())
        );

        // Auto-migration creates encrypted v3 vault and is idempotent on re-run.
        let key_provider = crate::infra::crypto::InMemoryKeyProvider::new(MasterKey::generate());
        assert!(
            resolved
                .migrate_legacy_vault_if_needed(&key_provider)
                .expect("migrate")
        );
        assert!(resolved.vault.is_file());
        assert!(
            !resolved
                .migrate_legacy_vault_if_needed(&key_provider)
                .expect("idempotent second migrate")
        );

        let store = VaultStore::new(resolved.vault.clone(), key_provider);
        let accounts = store.list(ProviderKind::Agy).expect("list migrated");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].id.as_str(), "legacy@example.com");
        assert_eq!(
            accounts[0].envelope.extra.get("auth_method"),
            Some(&serde_json::json!("consumer"))
        );

        // Once default v3 exists, resolve_from does not mark legacy_vault.
        let after =
            RuntimePaths::resolve_from(&data_dir, &config_dir, &home_dir, PathOverrides::default());
        assert_eq!(after.legacy_vault, None);
    }

    #[test]
    fn runtime_paths_migrates_previous_agy_switch_v3_vault_without_deleting_source() {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        use aes_gcm::{Aes256Gcm, Nonce};
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as BASE64;

        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("local");
        let config_dir = dir.path().join("config");
        let home_dir = dir.path().join("home");

        let prev_key = MasterKey::generate();
        let new_key = MasterKey::generate();

        let prev_vault_path = data_dir.join("agy-switch").join("vault.v3.enc");
        std::fs::create_dir_all(prev_vault_path.parent().expect("parent")).expect("mkdir prev");

        let mut prev_data = VaultData::default();
        prev_data.upsert(crate::core::vault::AccountRecord {
            id: crate::core::AccountId::parse("prev@example.com").expect("id"),
            provider: ProviderKind::Agy,
            display_name: Some("Prev User".to_owned()),
            source: crate::core::vault::AccountSource::Oauth,
            envelope: crate::core::CredentialEnvelope {
                access_token: Some(secrecy::SecretString::from("at_prev")),
                refresh_token: Some(secrecy::SecretString::from("rt_prev")),
                id_token: None,
                expiry: None,
                extra: serde_json::Map::new(), // missing auth_method
            },
            last_updated: chrono::Utc::now(),
        });

        let cipher = Aes256Gcm::new(prev_key.expose_bytes().into());
        let nonce_bytes = [5_u8; crypto::NONCE_LEN];
        let pt = serde_json::to_vec(&prev_data).expect("serialize prev");
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: pt.as_slice(),
                    aad: crypto::LEGACY_VAULT_V3_AAD,
                },
            )
            .expect("encrypt legacy v3");
        let env = crypto::EncryptedVaultV3 {
            version: crypto::VAULT_FORMAT_VERSION,
            alg: crypto::VAULT_ALG_AES_256_GCM.to_owned(),
            nonce: BASE64.encode(nonce_bytes),
            ciphertext: BASE64.encode(ct),
        };
        std::fs::write(
            &prev_vault_path,
            serde_json::to_vec_pretty(&env).expect("json"),
        )
        .expect("write prev vault");

        let resolved =
            RuntimePaths::resolve_from(&data_dir, &config_dir, &home_dir, PathOverrides::default());
        assert_eq!(
            resolved.vault,
            data_dir.join("tokshift").join("vault.v3.enc")
        );
        assert_eq!(
            resolved.legacy_v3_vault.as_deref(),
            Some(prev_vault_path.as_path())
        );

        let new_kp = crypto::InMemoryKeyProvider::new(new_key.clone());
        let empty_aisw_kp = crypto::InMemoryKeyProvider::empty();
        let legacy_kp = crypto::InMemoryKeyProvider::new(prev_key);
        assert!(
            resolved
                .migrate_legacy_vault_with_key_providers(&new_kp, &empty_aisw_kp, &legacy_kp)
                .expect("migrate v3")
        );
        // Source vault MUST remain intact on disk.
        assert!(prev_vault_path.is_file());
        assert!(resolved.vault.is_file());

        // New vault decrypts with new key and canonical AAD, with auth_method defaulted.
        let store = VaultStore::new(resolved.vault.clone(), new_kp);
        let accounts = store.list(ProviderKind::Agy).expect("list new");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].id.as_str(), "prev@example.com");
        assert_eq!(
            accounts[0].envelope.extra.get("auth_method"),
            Some(&serde_json::json!("consumer"))
        );
    }

    #[test]
    fn decode_key_hex_validates_exact_length() {
        let valid_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(decode_key_hex(valid_hex).is_ok());
        assert!(decode_key_hex("abcd").is_err());
        assert!(decode_key_hex("not-hex!").is_err());
    }
}
