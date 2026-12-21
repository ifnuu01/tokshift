# aisw

Cross-platform multi-account switcher for **Google Antigravity (`agy`)**, **Claude Code (`claude`)**, and **OpenAI Codex (`codex`)**.

Built in **Rust** (`edition = "2024"`, MSRV `1.89`) and distributed via `npm` using prebuilt platform binaries (`optionalDependencies`, zero `postinstall` scripts, zero runtime dependencies).

> **Migrating from `agy-switch`?** `aisw` (`v3.1.0+`) replaces the `agy-switch` npm package name with a clean rename (no alias). On first run, `aisw` automatically migrates an existing `agy-switch` v3.0.0 vault (`%LOCALAPPDATA%\agy-switch\vault.v3.enc`) or legacy v2.1 vault (`~/.gemini/antigravity-cli/accounts.json`) into `aisw/vault.v3.enc` without deleting the source vault. Legacy v2.1 `quota_cache.json` files are read transparently as a fallback.

---

## Install

```bash
# Global install
npm install -g aisw

# Or run directly with npx
npx aisw --help
```

Prebuilt standalone binaries are also published on [GitHub Releases](https://github.com/ifnuu01/agy-switch/releases).

### Supported Platforms

| OS | Architecture | npm Package |
| :--- | :--- | :--- |
| Windows | x64 | `aisw-win32-x64` |
| macOS | arm64 (Apple Silicon) | `aisw-darwin-arm64` |
| macOS | x64 (Intel) | `aisw-darwin-x64` |
| Linux (glibc) | x64 | `aisw-linux-x64-gnu` |
| Linux (glibc) | arm64 | `aisw-linux-arm64-gnu` |

If you install with `--no-optional` or `--omit=optional`, the native binary will not be downloaded. Reinstall without those flags.

---

## Core Design

### Dynamic Quota (Zero Hardcoded Models)

`aisw` parses, caches, scores, and displays whatever `groups[] -> buckets[]` payload the provider returns live (preferring native `agy usage --json` with fallback to `agy -p "/quota" --output-format json`). When upstream providers add, rename, or remove models, scoring weights rebalance automatically without needing a binary update.

- Real `0.0%` readings are preserved as exhausted (never treated as missing).
- Optional overrides live in `config.toml` under `[guard]` and `[scoring.group_weights]`.
- Quota caches are namespaced per provider so identical emails across `agy`, `claude`, and `codex` never collide.

### Anti-Logout Session Preservation

Every account switch follows a three-step protocol designed to eliminate unexpected logouts and `invalid_grant` loops:

1. **Capture-Before-Switch:** Before overwriting the active OS credential store, any newer expiry, rotated refresh token, or updated envelope field from the currently active account is saved back into the encrypted vault.
2. **Verify-Before-Activate:** Target tokens are classified (`Healthy`, `ExpiringSoon`, `ExpiredRefreshable`, `NeedsReauth`, `TransientError`) and refreshed when supported. Dead tokens never silently overwrite a working session unless `--force` is passed.
3. **Lossless Envelope:** Unknown JSON fields introduced by newer CLI versions are preserved verbatim across every round-trip via `#[serde(flatten)]` (including `agy`'s nested `token` structure and Claude's `oauthAccount` metadata).

Credentials are encrypted at rest with **AES-256-GCM** (with AAD binding) using a 32-byte random master key stored in the OS keychain (Windows Credential Manager, macOS Keychain, Linux Secret Service). Legacy v2.1 vaults migrate automatically on first run with encrypted backups.

### Live Conversation Switching

Keep your terminal workflow moving without manually typing `/exit` and `agy -c`:

1. **Shared `agy server` Auto-Reload:** When `agy server` is running, switching accounts automatically runs `agy server restart --wait` (`--force` with global `--force`, or skip via `--no-reload-server`) so conversations stay alive while credentials reload.
2. **Seamless Auto-Resume (`--resume`):** Pass `--resume` (optionally `--conversation <ID>`) to `switch`, `best`, or `next` to launch the provider's native resume command in-place (`agy -c`, `claude --continue`, `codex resume --last`). Use `aisw run -- <args...>` to run the active provider CLI with scrubbed environment variables.
3. **Opt-In Orca Pane Reload (`--reload-orca` / TUI `l`):** Send `/exit` and the resume command to an interactive Orca terminal pane (optionally targeting `--orca-terminal <HANDLE>`). Caller panes and worker/orchestrator agent panes are strictly excluded.

---

## Usage

### Interactive TUI

Run `aisw` with no subcommand to open the Ratatui interface:

| Key | Action |
| :--- | :--- |
| `↑` / `↓` | Move selection |
| `Enter` | Switch to selected account |
| `b` | Switch to best healthy account |
| `r` | Refresh active account quota |
| `R` | Refresh all accounts (opt-in swap lock) |
| `s` | Sync accounts from Antigravity IDE |
| `l` | Opt-in reload of an interactive Orca pane (with confirmation) |
| `a` | Add account |
| `d` | Remove account (with confirmation) |
| `/` | Filter accounts |
| `?` | Toggle help |
| `q` | Quit |

### CLI Reference

| Command | Description |
| :--- | :--- |
| `aisw switch <index \| email> [flags]` | Switch active account (alias: `to`; supports `--source cli\|ide`, `--resume`, `--conversation <ID>`, `--no-reload-server`, `--reload-orca`, `--orca-terminal <HANDLE>`) |
| `aisw best [flags]` | Switch to highest-scoring healthy account (supports live-switch flags) |
| `aisw next [flags]` | Rotate to the next healthy account in vault order (supports live-switch flags) |
| `aisw run [-- <args...>]` | Launch the active provider CLI with scrubbed environment variables |
| `aisw status` | Show accounts, active status, token health, and cached quotas (aliases: `list`, `ls`) |
| `aisw usage [target] [--all]` | Fetch dynamic quota usage (alias: `quota`) |
| `aisw add [--token-stdin \| --token <rt>] [--browser default\|none]` | Add/import or re-authenticate an account (`--token-stdin` recommended over `--token` argv) |
| `aisw sync` | Non-destructively sync accounts from Antigravity IDE (`state.vscdb`) |
| `aisw remove <index \| email>` | Remove an account from the vault (aliases: `rm`, `del`, `delete`) |
| `aisw guard [--threshold <pct>] [--dry-run]` | Evaluate active quota and fail over if below threshold |
| `aisw watch [--interval 5m] [--threshold <pct>] [--dry-run] [--once]` | Run periodic background quota guard checks |
| `aisw vault check` | Verify encrypted vault decryption and backup integrity |
| `aisw config show \| path` | Show effective configuration or resolved file paths |
| `aisw update [--check]` | Check for newer releases via npm or GitHub Releases (24h passive hint; disable with `AISW_NO_UPDATE_CHECK=1`) |

Common global flags: `--provider agy|claude|codex`, `--json` / `--format json|text`, `--silent`, `--verbose`, `--force`, `--ascii`, `--no-color`.

---

## Multi-Provider Support

| Provider | Status | Notes |
| :--- | :--- | :--- |
| `agy` (Antigravity) | **v3.1.0** | Windows/macOS/Linux OS keychain (UTF-8), nested JSON schema, dynamic `usage --json`, OAuth PKCE, IDE SQLite sync, `agy server` reload |
| `claude` (Claude Code) | **v3.1.0** | Capture-Before-Switch for rotating OAuth tokens, lossless `oauthAccount` merge with sidecar file locking, native session enrollment |
| `codex` (OpenAI Codex) | **v3.1.0** | ChatGPT OAuth and multi-profile API key switching with unique IDs and isolated namespaces |

---

## Repository Layout

```text
src/                Rust v3 CLI, TUI, core engine, infra, and provider modules
tests/              Rust integration tests and npm launcher tests
npm/                Root npm launcher and 5 platform optionalDependency packages
scripts/            npm staging and version-sync verification scripts
agy-ide-switch/     Companion VS Code / Antigravity IDE extension
.github/workflows/  SHA-pinned CI and release workflows
```

---

## Building from Source

Prerequisites: [Rust](https://rustup.rs/) 1.89+ (edition 2024) and Node.js 18+.

```bash
git clone https://github.com/ifnuu01/agy-switch.git
cd agy-switch

# Build optimized release binary
cargo build --release --locked

# Run Rust, npm launcher, and IDE extension tests
cargo test --all-features --locked
node scripts/package-npm.mjs --check-versions
node --test tests/npm_launcher.test.mjs
node --test agy-ide-switch/test/*.test.js
```

To stage a locally built binary for smoke testing without committing it:

```bash
node scripts/package-npm.mjs --stage x86_64-pc-windows-msvc --bin target/release/aisw.exe
node npm/aisw/bin/cli.js --version
```

---

## Security Highlights

- PATH-safe binary resolution (ignores CWD on Windows) and environment variable scrubbing before spawning child processes.
- Bounded streaming HTTP responses and disabled automatic redirects.
- Memory zeroization for master keys and DPAPI buffers via `zeroize` and `secrecy`, plus RAII `LocalFree` cleanup on Windows.
- Hardened loopback OAuth callback server with per-connection read timeouts, `GET`/`/callback`/`Host` validation, CSRF `state`, PKCE S256, HTML escaping, and strict CSP/headers.
- SHA-pinned GitHub Actions, clean-room release builds, and zero npm lifecycle scripts.

## License

[MIT](LICENSE)
