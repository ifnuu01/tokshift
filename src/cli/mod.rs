//! Command-line interface boundary layer built with `clap` 4 derive.
//!
//! Keeps parsing, tracing initialization, path/key overrides, and exit-code
//! mapping isolated from domain logic in [`crate::core`].

pub mod commands;
pub mod output;
mod tui_bridge;

use std::ffi::OsString;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;

use crate::core::{AppError, ProviderKind};
use crate::infra::crypto::{KeyProvider, KeyringKeyProvider, MASTER_KEY_LEN, MasterKey};

/// Environment variable overriding the vault file path.
pub const ENV_VAULT_PATH: &str = "AGY_SWITCH_VAULT_PATH";
/// Environment variable overriding the config TOML file path.
pub const ENV_CONFIG_PATH: &str = "AGY_SWITCH_CONFIG_PATH";
/// Environment variable overriding the quota cache JSON file path.
pub const ENV_CACHE_PATH: &str = "AGY_SWITCH_CACHE_PATH";
/// Environment variable overriding the active switch event JSON file path.
pub const ENV_EVENT_PATH: &str = "AGY_SWITCH_EVENT_PATH";
/// Environment variable supplying a 32-byte hex master key (isolated tests).
pub const ENV_KEY_HEX: &str = "AGY_SWITCH_KEY_HEX";
/// Environment variable overriding the update check cache JSON file path.
pub const ENV_UPDATE_CACHE_PATH: &str = "AGY_SWITCH_UPDATE_CACHE_PATH";
/// Environment variable disabling passive update hints when set to `1` or `true`.
pub const ENV_NO_UPDATE_CHECK: &str = "AGY_SWITCH_NO_UPDATE_CHECK";

/// Cross-platform multi-account switcher for Antigravity, Claude Code, and Codex.
#[derive(Debug, Parser)]
#[command(name = "agy-switch", version, about, long_about = None)]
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
        env = "AGY_SWITCH_PROVIDER"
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

/// Browser preference passed to `agy-switch add --browser`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BrowserChoice {
    /// Open the system default browser.
    Default,
    /// Print the login URL without launching a browser.
    None,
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
        /// Import a refresh token manually instead of launching OAuth.
        #[arg(long)]
        token: Option<String>,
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

    /// Check for a newer agy-switch release without overwriting binaries.
    Update {
        /// Check for updates without modifying any files or binaries.
        #[arg(long)]
        check: bool,
    },
}

/// Subcommands under `agy-switch vault`.
#[derive(Debug, Subcommand)]
pub enum VaultCommand {
    /// Verify vault file existence, decryption, and backup health.
    Check,
}

/// Subcommands under `agy-switch config`.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Display the effective validated configuration.
    Show,
    /// Print resolved filesystem paths for config, vault, cache, and events.
    Path,
}

/// Resolved filesystem paths with environment variable overrides for isolated testing.
#[derive(Debug, Clone)]
pub struct RuntimePaths {
    pub vault: PathBuf,
    pub config: PathBuf,
    pub cache: PathBuf,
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

        Self {
            vault: env_path(ENV_VAULT_PATH)
                .unwrap_or_else(|| data_dir.join("agy-switch").join("vault.v3.enc")),
            config: env_path(ENV_CONFIG_PATH)
                .unwrap_or_else(|| config_dir.join("agy-switch").join("config.toml")),
            cache: env_path(ENV_CACHE_PATH).unwrap_or_else(|| {
                home_dir
                    .join(".gemini")
                    .join("antigravity-cli")
                    .join("quota_cache.json")
            }),
            event: env_path(ENV_EVENT_PATH)
                .unwrap_or_else(|| home_dir.join(".agy-switch").join("active_switch.json")),
            update_cache: env_path(ENV_UPDATE_CACHE_PATH)
                .unwrap_or_else(|| data_dir.join("agy-switch").join("update_check.json")),
        }
    }
}

fn env_path(var_name: &str) -> Option<PathBuf> {
    std::env::var_os(var_name)
        .filter(|val| !val.is_empty())
        .map(PathBuf::from)
}

/// [`KeyProvider`] supporting `AGY_SWITCH_KEY_HEX` for isolated tests while
/// defaulting to the OS keychain via [`KeyringKeyProvider`].
#[derive(Debug, Clone)]
pub enum RuntimeKeyProvider {
    EnvHex(MasterKey),
    Keyring(KeyringKeyProvider),
}

impl RuntimeKeyProvider {
    /// Constructs a key provider from `AGY_SWITCH_KEY_HEX` when set, else the OS keyring.
    pub fn from_env() -> Result<Self, AppError> {
        let Some(raw) = std::env::var_os(ENV_KEY_HEX).filter(|v| !v.is_empty()) else {
            return Ok(Self::Keyring(KeyringKeyProvider::default()));
        };

        let text = raw.to_string_lossy();
        let bytes = hex::decode(text.trim())
            .map_err(|err| AppError::InvalidInput(format!("invalid {ENV_KEY_HEX}: {err}")))?;
        let key_bytes: [u8; MASTER_KEY_LEN] = bytes.try_into().map_err(|v: Vec<u8>| {
            AppError::InvalidInput(format!(
                "{ENV_KEY_HEX} must decode to {MASTER_KEY_LEN} bytes, got {}",
                v.len()
            ))
        })?;
        Ok(Self::EnvHex(MasterKey::from_bytes(key_bytes)))
    }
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

/// Rewrites numeric shorthand (`agy-switch 1`) into `agy-switch switch 1` so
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

    init_tracing(cli.verbose, cli.silent);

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
        let out = normalize_args(
            ["agy-switch", "2", "--json"]
                .into_iter()
                .map(OsString::from),
        );
        assert_eq!(out, vec!["agy-switch", "switch", "2", "--json"]);

        let unchanged = normalize_args(["agy-switch", "status"].into_iter().map(OsString::from));
        assert_eq!(unchanged, vec!["agy-switch", "status"]);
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
}
