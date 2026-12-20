# agy-switch

Cross-platform multi-account switcher for **Google Antigravity (`agy`)**, with Phase 2 support planned for **Claude Code (`claude`)** and **OpenAI Codex (`codex`)**.

Built in **Rust** (`edition = "2024"`, MSRV `1.89`) and distributed via `npm` using prebuilt platform binaries (`optionalDependencies`, zero `postinstall` scripts, zero runtime dependencies).

---

## Install

```bash
# Global install
npm install -g agy-switch

# Or run directly with npx
npx agy-switch --help
```

### Supported Platforms

| OS | Architecture | npm Package |
| :--- | :--- | :--- |
| Windows | x64 | `agy-switch-win32-x64` |
| macOS | arm64 (Apple Silicon) | `agy-switch-darwin-arm64` |
| macOS | x64 (Intel) | `agy-switch-darwin-x64` |
| Linux (glibc) | x64 | `agy-switch-linux-x64-gnu` |
| Linux (glibc) | arm64 | `agy-switch-linux-arm64-gnu` |

If you install with `--no-optional` or `--omit=optional`, the native binary will not be downloaded. Reinstall without those flags.

---

## Core Design

### Dynamic Quota (Zero Hardcoded Models)

`agy-switch` parses, caches, scores, and displays whatever `groups[] -> buckets[]` payload the provider returns live. When upstream providers add, rename, or remove models (e.g., removing Argon), scoring weights rebalance automatically without needing a binary update.

- Real `0.0%` readings are preserved as exhausted (never treated as missing).
- Optional overrides live in `config.toml` under `[guard]` and `[scoring.group_weights]`.

### Anti-Logout Session Preservation

Every account switch follows a three-step protocol designed to eliminate unexpected logouts and `invalid_grant` loops:

1. **Capture-Before-Switch:** Before overwriting the active OS credential store, any newer expiry, rotated refresh token, or updated envelope field from the currently active account is saved back into the encrypted vault.
2. **Verify-Before-Activate:** Target tokens are classified (`Healthy`, `ExpiringSoon`, `ExpiredRefreshable`, `NeedsReauth`, `TransientError`) and refreshed when needed. Dead tokens never silently overwrite a working session unless `--force` is passed.
3. **Lossless Envelope:** Unknown JSON fields introduced by newer CLI versions are preserved verbatim across every round-trip via `#[serde(flatten)]`.

Credentials are encrypted at rest with **AES-256-GCM** using a 32-byte random master key stored in the OS keychain (Windows Credential Manager, macOS Keychain, Linux Secret Service).

---

## Usage

### Interactive TUI

Run `agy-switch` with no subcommand to open the Ratatui interface:

| Key | Action |
| :--- | :--- |
| `↑` / `↓` | Move selection |
| `Enter` | Switch to selected account |
| `b` | Switch to best healthy account |
| `r` | Refresh active account quota |
| `R` | Refresh all accounts (opt-in swap lock) |
| `s` | Sync accounts from Antigravity IDE |
| `a` | Add account |
| `d` | Remove account (with confirmation) |
| `/` | Filter accounts |
| `?` | Toggle help |
| `q` | Quit |

### CLI Reference

| Command | Description |
| :--- | :--- |
| `agy-switch switch <index \| email>` | Switch active account (alias: `to`) |
| `agy-switch best` | Switch to highest-scoring healthy account |
| `agy-switch next` | Rotate to the next healthy account in vault order |
| `agy-switch status` | Show accounts, active status, token health, and cached quotas (aliases: `list`, `ls`) |
| `agy-switch usage [target] [--all]` | Fetch dynamic quota usage (alias: `quota`) |
| `agy-switch add [--token <rt>] [--browser default\|none]` | Add or re-authenticate an account |
| `agy-switch sync` | Non-destructively sync accounts from Antigravity IDE (`state.vscdb`) |
| `agy-switch remove <index \| email>` | Remove an account from the vault (aliases: `rm`, `del`, `delete`) |
| `agy-switch guard [--threshold <pct>] [--dry-run]` | Evaluate active quota and fail over if below threshold |
| `agy-switch watch [--interval 5m] [--threshold <pct>] [--dry-run] [--once]` | Run periodic background quota guard checks |
| `agy-switch vault check` | Verify encrypted vault decryption and backup integrity |
| `agy-switch config show \| path` | Show effective configuration or resolved file paths |

Common global flags: `--provider agy|claude|codex`, `--json` / `--format json|text`, `--silent`, `--verbose`, `--force`, `--ascii`, `--no-color`.

---

## Multi-Provider Roadmap

| Provider | Status | Notes |
| :--- | :--- | :--- |
| `agy` (Antigravity) | **v3 MVP** | OS keychain, dynamic `/quota`, OAuth PKCE, IDE SQLite sync |
| `claude` (Claude Code) | Phase 2 | Capture-Before-Switch for rotating OAuth refresh tokens |
| `codex` (OpenAI Codex) | Phase 2 | ChatGPT OAuth and API key profile switching |

---

## Building from Source

Prerequisites: [Rust](https://rustup.rs/) 1.89+ (edition 2024) and Node.js 18+ (for npm packaging checks).

```bash
git clone https://github.com/your-username/agy-switch.git
cd agy-switch

# Build optimized release binary
cargo build --release

# Verify npm package versions and launcher tests
node scripts/package-npm.mjs --check-versions
node --test tests/npm_launcher.test.mjs
```

To stage a locally built binary for smoke testing without committing it:

```bash
node scripts/package-npm.mjs --stage x86_64-pc-windows-msvc --bin target/release/agy-switch.exe
node npm/agy-switch/bin/cli.js --version
```

---

## Legacy v2.1 Note

Legacy Go v2.1 source files (`*.go`, `go.mod`, `build.bat`) remain untouched on the `dev` branch until final v3 cutover.

## License

[MIT](LICENSE)
