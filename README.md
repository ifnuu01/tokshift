# tokshift

**Switch between several Antigravity, Claude Code and Codex accounts from one terminal, without signing in again each time.**

[Install](#install) · [Quick start](#quick-start) · [Keys](#keys) · [Commands](#commands) · [Providers](#providers) · [Troubleshooting](#troubleshooting)

![tokshift showing four sample accounts and the quota left on the selected one](docs/screenshots/accounts.svg)

<sub>All accounts shown on this page are made up.</sub>

## What it does

- **Shows every account and its remaining quota** in one list, read live from the provider.
- **Switches in one key press**, or picks the account with the most quota left for you.
- **Keeps you signed in.** Tokens that changed since the last switch are saved before another account takes over.
- **Continues your work.** Agents open in [Orca](#reload-agents-open-in-orca) can be reloaded together, each in its own conversation.
- **Encrypts credentials** with AES-256-GCM, with the key kept in your operating system's keychain.

It is a single program written in Rust for Windows, macOS and Linux, with nothing else to install.

## Install

Download the binary for your platform from [GitHub Releases](https://github.com/ifnuu01/tokshift/releases/latest), check it against `SHA256SUMS.txt`, rename it to `tokshift` (`tokshift.exe` on Windows) and put it in a folder on your `PATH`.

| OS | Architecture | File |
| :--- | :--- | :--- |
| Windows | x64 | `tokshift-win32-x64.exe` |
| macOS | arm64 (Apple Silicon) | `tokshift-darwin-arm64` |
| macOS | x64 (Intel) | `tokshift-darwin-x64` |
| Linux (glibc) | x64 | `tokshift-linux-x64-gnu` |
| Linux (glibc) | arm64 | `tokshift-linux-arm64-gnu` |

> `tokshift` is **not on npm yet**. Do not install a package with that name from npm: it is not this project.

Check that it works:

```bash
tokshift --version
```

## Quick start

1. **Sign in** to `agy`, `claude` or `codex` as you normally do.
2. **Run `tokshift`.** The account you are signed in to is saved automatically. Press `Tab` to change provider.
3. **Add another account** with `a`, then press `Enter` on the one you want to use.

The same from the command line:

```bash
tokshift status                  # list accounts and quota
tokshift add                     # add another account
tokshift switch 2                # use account 2
tokshift best                    # use the account with the most quota left
tokshift --provider claude best  # the same for Claude Code
```

Set `TOKSHIFT_PROVIDER=claude` or `TOKSHIFT_PROVIDER=codex` to change the default provider, which is `agy`.

## Screenshots

### Claude Code accounts

![The Claude tab with two sample accounts and their 5-hour and weekly quota](docs/screenshots/claude.svg)

### Reload agents open in Orca

Press `l` after switching to restart the agents in the panes you check. Each one stops, even mid-task, and continues its own conversation with the new account.

![Picker listing three sample Orca panes, all checked for reload](docs/screenshots/reload.svg)

## Keys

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

## Commands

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
| `tokshift update [--check]` | Check for a newer release and show where to download it. The TUI checks once a day by itself; turn that off with `TOKSHIFT_NO_UPDATE_CHECK=1` |

Common global flags: `--provider agy|claude|codex`, `--json` / `--format json|text`, `--silent`, `--verbose`, `--force`, `--ascii`, `--no-color`.

## Providers

| Provider | Since | Notes |
| :--- | :--- | :--- |
| `agy` (Antigravity) | **Since v3.2.0** | Windows/macOS/Linux OS keychain (UTF-8), nested JSON schema, dynamic `usage --json`, OAuth PKCE, IDE SQLite sync, `agy server` reload |
| `claude` (Claude Code) | **Since v3.2.0** | Capture-Before-Switch for rotating OAuth tokens, lossless `oauthAccount` merge with sidecar file locking, native session enrollment, live OAuth quota `usage` & `guard` |
| `codex` (OpenAI Codex) | **Since v3.2.0** | ChatGPT OAuth (with live OAuth quota `usage` & `guard`) and multi-profile API key switching (`usage`/`guard` report `N/A` in API key mode) with unique IDs and isolated namespaces |

### Antigravity (`agy`)

```bash
tokshift status
tokshift usage --all
tokshift switch 2 --resume
```

Accounts shown as needing re-authentication with "old agy sign-in format" were saved by an older sign-in that current `agy` builds reject. Run `tokshift add` once for each of them. Until then `switch`, `best`, `next`, `guard`, and refresh-all leave them alone so your working session is not signed out (`--force` still switches to one, for older `agy` versions). Accounts imported with `tokshift sync` use the old format too.

### Claude Code (`claude`)

1. Run `tokshift --provider claude status` (or launch the TUI) to auto-capture your first already logged-in account.
2. To add a second account, sign in with `claude /login`, then run `tokshift --provider claude add`.
3. Switch and resume your session:

```bash
tokshift --provider claude switch 2 --resume
```

`tokshift` preserves the full `oauthAccount` snapshot in `~/.claude.json` under a sidecar file lock so switching accounts never clobbers organization or role metadata. Live OAuth quota `usage` and `guard` checks are supported for Claude Code OAuth sessions (`tokshift --provider claude usage` / `guard`).

#### Claude accounts managed by Orca

When Orca manages your Claude accounts, tokshift shows all of them automatically and switches with `orca account select`. Tokens stay in each account's own Orca profile and are refreshed there. Open a new Orca terminal to use the new account; Claude sessions that are already open keep theirs. Add an account with `tokshift --provider claude add` or `orca account add --agent claude`, and remove one with `orca account rm`. On macOS tokshift still uses the regular Claude sign-in.

### OpenAI Codex (`codex`)

- **ChatGPT OAuth:** Automatically captured from `~/.codex/auth.json` (with OS keyring fallback) when running `tokshift --provider codex status` or launching the TUI. Supports live OAuth quota `usage` and `guard` checks (`tokshift --provider codex usage` / `guard`).
- **API key profile:** Import a key safely over stdin (note: live quota `usage` and `guard` report `N/A` for API key profiles):

```bash
echo "$OPENAI_API_KEY" | tokshift --provider codex add --token-stdin
```

- Switch and resume the latest Codex session (`codex resume --last`):

```bash
tokshift --provider codex switch 2 --resume
```

## Troubleshooting

| What you see | What to do |
| :--- | :--- |
| `SIGN IN AGAIN` | The saved sign-in no longer works. Select the account and press `Enter`, or run `tokshift add`. |
| `AUTO-RENEWS` | Nothing. The token renews when the account is used. |
| `TRY AGAIN` | A temporary problem, often the network. Press `r` to retry. |
| An open agent still uses the old account | Agents read the account when they start. Restart it, or press `l` if it runs in Orca. |
| The vault may be damaged | Run `tokshift vault check`. It checks the vault and its backup. |

## How it works

### Quota

`tokshift` parses, caches, scores, and displays whatever `groups[] -> buckets[]` payload the provider returns live (`agy` prefers native `agy usage --json` with fallback to `agy -p "/quota" --output-format json`; `claude` and `codex` ChatGPT OAuth fetch live OAuth usage endpoints, while Codex API key mode reports `N/A`). When upstream providers add, rename, or remove models, scoring weights rebalance automatically without needing a binary update.

- Real `0.0%` readings are preserved as exhausted (never treated as missing).
- Optional overrides live in `config.toml` under `[guard]` and `[scoring.group_weights]`.
- Quota caches are namespaced per provider so identical emails across `agy`, `claude`, and `codex` never collide.

### Staying signed in

Every account switch follows a three-step protocol designed to eliminate unexpected logouts and `invalid_grant` loops:

1. **Capture-Before-Switch:** Before overwriting the active OS credential store, any newer expiry, rotated refresh token, or updated envelope field from the currently active account is saved back into the encrypted vault.
2. **Verify-Before-Activate:** Target tokens are classified (`Healthy`, `ExpiringSoon`, `ExpiredRefreshable`, `NeedsReauth`, `TransientError`) and refreshed when supported. Dead tokens never silently overwrite a working session unless `--force` is passed.
3. **Lossless Envelope:** Unknown JSON fields introduced by newer CLI versions are preserved verbatim across every round-trip via `#[serde(flatten)]` (including `agy`'s nested `token` structure and Claude's `oauthAccount` metadata).

Credentials are encrypted at rest with **AES-256-GCM** (with AAD binding) using a 32-byte random master key stored in the OS keychain (Windows Credential Manager, macOS Keychain, Linux Secret Service). Legacy v2.1 vaults migrate automatically on first run with encrypted backups.

### Continuing a conversation after a switch

1. **Shared `agy server` Auto-Reload:** When `agy server` is running, switching accounts automatically runs `agy server restart --wait` (`--force` with global `--force`, or skip via `--no-reload-server`) so conversations stay alive while credentials reload.
2. **Seamless Auto-Resume (`--resume`):** Pass `--resume` (optionally `--conversation <ID>`) to `switch`, `best`, or `next` to launch the provider's native resume command in-place (`agy -c`, `claude --continue`, `codex resume --last`). Use `tokshift run -- <args...>` to run the active provider CLI with scrubbed environment variables.
3. **Opt-In Orca Pane Reload (`--reload-orca` / TUI `l`):** Stop the agent in an Orca pane, even mid-task, and reopen it in the same conversation. In the TUI, `l` lists every pane running the current provider and reloads all checked ones at once; `--reload-orca` handles one pane (optionally `--orca-terminal <HANDLE>`). Permission, sandbox and model options the agent was started with are kept. Caller panes and worker/orchestrator agent panes are strictly excluded.

### Security

- PATH-safe binary resolution (ignores CWD on Windows) and environment variable scrubbing before spawning child processes.
- Bounded streaming HTTP responses and disabled automatic redirects.
- Memory zeroization for master keys and DPAPI buffers via `zeroize` and `secrecy`, plus RAII `LocalFree` cleanup on Windows.
- Hardened loopback OAuth callback server with per-connection read timeouts, `GET`/`/callback`/`Host` validation, CSRF `state`, PKCE S256, HTML escaping, and strict CSP/headers.
- SHA-pinned GitHub Actions, clean-room release builds, and zero npm lifecycle scripts.

## Migrating from `aisw` or `agy-switch`

On first run, `tokshift` imports existing accounts automatically and leaves the old files in place. It looks for `aisw` (`%LOCALAPPDATA%\aisw\vault.v3.enc`), then `agy-switch` v3 (`%LOCALAPPDATA%\agy-switch\vault.v3.enc`), then v2.1 (`~/.gemini/antigravity-cli/accounts.json`). The old command names are not kept as aliases.

## Building from source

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

To redraw the screenshots after changing the TUI (sample accounts only, your own are never read):

```bash
cargo run --example screenshots
```

### Repository layout

```text
src/                Rust v3 CLI, TUI, core engine, infra, and provider modules
examples/           Generator for the screenshots in this README
tests/              Rust integration tests and npm launcher tests
npm/                Root npm launcher and 5 platform optionalDependency packages
scripts/            npm staging and version-sync verification scripts
agy-ide-switch/     Companion VS Code / Antigravity IDE extension
.github/workflows/  SHA-pinned CI and release workflows
```

## License

[MIT](LICENSE)
