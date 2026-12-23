# tokshift

Cross-platform multi-account switcher for **Google Antigravity (`agy`)**, **Claude Code (`claude`)**, and **OpenAI Codex (`codex`)**.

Built in **Rust** (`edition = "2024"`, MSRV `1.89`) and distributed via `npm` using prebuilt platform binaries (`optionalDependencies`, zero `postinstall` scripts, zero runtime dependencies).

> **Migrating from `aisw` or `agy-switch`?** `tokshift` (`v3.2.0+`) is a clean rename (no `aisw` or `agy-switch` bin aliases). On first run, `tokshift` automatically migrates existing vaults in order without deleting source files: `aisw` (`%LOCALAPPDATA%\aisw\vault.v3.enc`), `agy-switch` v3 (`%LOCALAPPDATA%\agy-switch\vault.v3.enc`), and legacy v2.1 (`~/.gemini/antigravity-cli/accounts.json`) into `tokshift/vault.v3.enc`. Legacy `aisw` and v2.1 `quota_cache.json` files are read transparently as fallbacks.

---

## Install

```bash
# Global install
npm install -g tokshift

# Or run directly with npx
npx tokshift --help
```

Prebuilt standalone binaries are also published on [GitHub Releases](https://github.com/ifnuu01/tokshift/releases).

### Supported Platforms

| OS | Architecture | npm Package |
| :--- | :--- | :--- |
| Windows | x64 | `tokshift-win32-x64` |
| macOS | arm64 (Apple Silicon) | `tokshift-darwin-arm64` |
| macOS | x64 (Intel) | `tokshift-darwin-x64` |
| Linux (glibc) | x64 | `tokshift-linux-x64-gnu` |
| Linux (glibc) | arm64 | `tokshift-linux-arm64-gnu` |

If you install with `--no-optional` or `--omit=optional`, the native binary will not be downloaded. Reinstall without those flags.

---

## Core Design

### Dynamic Quota (Zero Hardcoded Models)

`tokshift` parses, caches, scores, and displays whatever `groups[] -> buckets[]` payload the provider returns live (`agy` prefers native `agy usage --json` with fallback to `agy -p "/quota" --output-format json`; `claude` and `codex` ChatGPT OAuth fetch live OAuth usage endpoints, while Codex API key mode reports `N/A`). When upstream providers add, rename, or remove models, scoring weights rebalance automatically without needing a binary update.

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
2. **Seamless Auto-Resume (`--resume`):** Pass `--resume` (optionally `--conversation <ID>`) to `switch`, `best`, or `next` to launch the provider's native resume command in-place (`agy -c`, `claude --continue`, `codex resume --last`). Use `tokshift run -- <args...>` to run the active provider CLI with scrubbed environment variables.
3. **Opt-In Orca Pane Reload (`--reload-orca` / TUI `l`):** Stop the agent in an Orca pane, even mid-task, and reopen it in the same conversation. In the TUI, `l` lists every pane running the current provider and reloads all checked ones at once; `--reload-orca` handles one pane (optionally `--orca-terminal <HANDLE>`). Extra flags the agent was started with, such as skipped permission prompts, are not carried over. Caller panes and worker/orchestrator agent panes are strictly excluded.

---

## Usage

### Interactive TUI

Run `tokshift` with no subcommand to open the Ratatui interface:

| Key | Action |
| :--- | :--- |
| `↑` / `↓` / `j` / `k` | Move selection |
| `Tab` / `Shift+Tab` | Switch provider (`agy` / `claude` / `codex`) |
| `Enter` | Switch to selected account, or sign in again if it needs it |
| `b` | Switch to best healthy account |
| `r` | Refresh active account quota |
| `R` | Refresh all accounts (opt-in swap lock) |
| `s` | Sync accounts from Antigravity IDE (`agy` only) |
| `l` | Reload agents open in Orca: `Space` picks panes, `a` toggles all, `Enter` reloads |
| `a` | Add account |
| `d` | Remove account (with confirmation) |
| `/` | Filter accounts |
| `?` | Toggle help |
| `q` | Quit |

### CLI Reference

| Command | Description |
| :--- | :--- |
| `tokshift switch <index \| email> [flags]` | Switch active account (alias: `to`; supports `--source cli\|ide`, `--resume`, `--conversation <ID>`, `--no-reload-server`, `--reload-orca`, `--orca-terminal <HANDLE>`) |
| `tokshift best [flags]` | Switch to highest-scoring healthy account (supports live-switch flags) |
| `tokshift next [flags]` | Rotate to the next healthy account in vault order (supports live-switch flags) |
| `tokshift run [-- <args...>]` | Launch the active provider CLI with scrubbed environment variables |
| `tokshift status` | Show accounts, active status, token health, and cached quotas (aliases: `list`, `ls`) |
| `tokshift usage [target] [--all]` | Fetch dynamic quota usage (alias: `quota`) |
| `tokshift add [--token-stdin \| --token <rt>] [--browser default\|none]` | Add or re-authenticate an account. `agy` signs in through `agy login`; tokens are for Codex API keys (`--token-stdin` recommended over `--token` argv) |
| `tokshift sync` | Non-destructively sync accounts from Antigravity IDE (`state.vscdb`) |
| `tokshift remove <index \| email>` | Remove an account from the vault (aliases: `rm`, `del`, `delete`) |
| `tokshift guard [--threshold <pct>] [--dry-run]` | Evaluate active quota and fail over if below threshold |
| `tokshift watch [--interval 5m] [--threshold <pct>] [--dry-run] [--once]` | Run periodic background quota guard checks |
| `tokshift vault check` | Verify encrypted vault decryption and backup integrity |
| `tokshift config show \| path` | Show effective configuration or resolved file paths |
| `tokshift update [--check]` | Check for newer releases via npm or GitHub Releases (24h passive hint; disable with `TOKSHIFT_NO_UPDATE_CHECK=1`) |

Common global flags: `--provider agy|claude|codex`, `--json` / `--format json|text`, `--silent`, `--verbose`, `--force`, `--ascii`, `--no-color`.

---

## Multi-Provider Support (Current: v3.6.0)

| Provider | Since | Notes |
| :--- | :--- | :--- |
| `agy` (Antigravity) | **Since v3.2.0** | Windows/macOS/Linux OS keychain (UTF-8), nested JSON schema, dynamic `usage --json`, OAuth PKCE, IDE SQLite sync, `agy server` reload |
| `claude` (Claude Code) | **Since v3.2.0** | Capture-Before-Switch for rotating OAuth tokens, lossless `oauthAccount` merge with sidecar file locking, native session enrollment, live OAuth quota `usage` & `guard` |
| `codex` (OpenAI Codex) | **Since v3.2.0** | ChatGPT OAuth (with live OAuth quota `usage` & `guard`) and multi-profile API key switching (`usage`/`guard` report `N/A` in API key mode) with unique IDs and isolated namespaces |

### Provider Guides (`agy`, `claude`, `codex`)

Already logged into a provider CLI? `tokshift` **auto-captures** your active session into the vault on `tokshift status` or TUI launch — no manual `add` is needed for your first account.

Set `TOKSHIFT_PROVIDER=claude` or `TOKSHIFT_PROVIDER=codex` to switch the default provider for the current shell, or pass `--provider <name>` per command.

#### `claude` inside Orca

When Orca manages your Claude accounts, tokshift shows all of them automatically and switches with `orca account select`. Tokens stay in each account's own Orca profile and are refreshed there. Open a new Orca terminal to use the new account; Claude sessions that are already open keep theirs. Add an account with `tokshift --provider claude add` or `orca account add --agent claude`, and remove one with `orca account rm`. On macOS tokshift still uses the regular Claude sign-in.

#### `agy` (Google Antigravity)

```bash
tokshift status
tokshift usage --all
tokshift 2 --resume
```

Accounts shown as needing re-authentication with "old agy sign-in format" were saved by an older sign-in that current `agy` builds reject. Run `tokshift add` once for each of them. Until then `switch`, `best`, `next`, `guard`, and refresh-all leave them alone so your working session is not signed out (`--force` still switches to one, for older `agy` versions). Accounts imported with `tokshift sync` use the old format too.

#### `claude` (Claude Code)

1. Run `tokshift --provider claude status` (or launch the TUI) to auto-capture your first already logged-in account.
2. To add a second account, sign in with `claude /login`, then run `tokshift --provider claude add`.
3. Switch and resume your session:

```bash
tokshift --provider claude switch 2 --resume
```

`tokshift` preserves the full `oauthAccount` snapshot in `~/.claude.json` under a sidecar file lock so switching accounts never clobbers organization or role metadata. Live OAuth quota `usage` and `guard` checks are supported for Claude Code OAuth sessions (`tokshift --provider claude usage` / `guard`).

#### `codex` (OpenAI Codex)

- **ChatGPT OAuth:** Automatically captured from `~/.codex/auth.json` (with OS keyring fallback) when running `tokshift --provider codex status` or launching the TUI. Supports live OAuth quota `usage` and `guard` checks (`tokshift --provider codex usage` / `guard`).
- **API key profile:** Import a key safely over stdin (note: live quota `usage` and `guard` report `N/A` for API key profiles):

```bash
echo "$OPENAI_API_KEY" | tokshift --provider codex add --token-stdin
```

- Switch and resume the latest Codex session (`codex resume --last`):

```bash
tokshift --provider codex switch 2 --resume
```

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
git clone https://github.com/ifnuu01/tokshift.git
cd tokshift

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
node scripts/package-npm.mjs --stage x86_64-pc-windows-msvc --bin target/release/tokshift.exe
node npm/tokshift/bin/cli.js --version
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
