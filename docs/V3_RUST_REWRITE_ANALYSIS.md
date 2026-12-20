# agy-switch v3: Rust Cross-Platform Rewrite — Architecture & Root-Cause Analysis

> **Status:** Planning / Specification (Branch: `dev`, Base: `main@c9d771a`)  
> **MVP Scope:** Antigravity (`agy`) full parity + dynamic quota + anti-logout + Ratatui TUI + npm packaging  
> **Phase 2 Scope:** Claude Code (`claude`) & OpenAI Codex (`codex`) multi-provider expansion  
> **Engineering Standard:** `rust-craft` (`edition = "2024"`, MSRV `1.85`, zero-panic, strict clippy)

---

## 1. Executive Summary & Product Mission

`agy-switch` v2.1 (Go) successfully proved the value of instant multi-account switching for Antigravity CLI (`agy`) and Orca, but real daily usage exposed structural limitations:

1. **Windows-only lock-in** due to direct Win32 DLL calls (`advapi32`, `crypt32`, `kernel32`, `msvcrt`, Windows Registry, PowerShell Toast, and `%APPDATA%` + `node -e` SQLite).
2. **Sudden logouts & re-verification loops** triggered by missing capture-before-switch back-sync, silent writes of expired/dead tokens, lossy credential reconstruction, and aggressive background global credential swapping.
3. **Static model/quota assumptions** (e.g., hardcoded `Gemini5h`, `ArgonWeek`, `Claude5h`) that break whenever providers rename, remove, or introduce models (verified live: `Argon` no longer exists in `agy -p "/quota" --output-format json`, yet v2.1 still displays and weights it at `100.0%`).
4. **Single-provider design** that makes adding `claude` and `codex` awkward without a clean trait/capability boundary.

### Mission of v3 (Rust Rewrite)

- **Zero re-login friction:** Preserve rotated refresh tokens and unknown credential envelope fields across every switch. Never silently overwrite the active OS store with a dead token.
- **100% dynamic model & quota engine:** Render, cache, score, and guard directly from the provider's live `groups[] -> buckets[]` payload — zero binary updates required when upstream providers add or remove models.
- **True cross-platform distribution via `npm`:** Single `npm i -g` / `npx` install serving native binaries for Windows, macOS (Intel & Apple Silicon), and Linux (x64 & arm64) with zero runtime Node.js/SQLite dependency.
- **Calm, anti-slop TUI:** Built on `ratatui` 0.30 + `crossterm` with clean Tokyo Night / zinc styling, zero emoji clutter, responsive layout, and safe opt-in background quota refresh.
- **Phased delivery:** Ship a rock-solid **Antigravity (`agy`) MVP** first (Tickets 19–25), with clean provider abstractions ready for **Claude Code** and **OpenAI Codex** (Tickets 26–27).

---

## 2. Root-Cause Audit of v2.1 (Go)

All findings below are verified against the `dev` base commit `c9d771a`.

### 2.1 Four Root Causes of Sudden Logout & Re-Verification Loops

| # | Root Cause | Evidence in v2.1 | Failure Mechanism |
| :- | :--- | :--- | :--- |
| 1 | **Missing Capture-Before-Switch Back-Sync** | [main.go](file:///C:/Users/rivol/orca/workspaces/Script/dev/main.go#L1013-L1084) | When `agy` (or future `claude`/`codex`) silently rotates its `access_token` / `refresh_token` in the OS credential store during normal use, `runSwitchWithOptions` overwrites the OS store with Account B **without** saving Account A's latest credential back to the vault. Switching back to A sends a revoked/stale refresh token → `invalid_grant` / forced re-login. |
| 2 | **Silent Overwrite With Dead/Expired Tokens** | [main.go](file:///C:/Users/rivol/orca/workspaces/Script/dev/main.go#L1058) | On token refresh failure, v2.1 prints `[WARN] Token refresh failed... Using cached token...` and proceeds to call `writeCurrentCred(&payload)` anyway, injecting a dead token into Credential Manager and forcing immediate logout in `agy` and IDE. |
| 3 | **Lossy Credential Envelope Reconstruction** | [main.go](file:///C:/Users/rivol/orca/workspaces/Script/dev/main.go#L1081), [inspect_swap.go](file:///C:/Users/rivol/orca/workspaces/Script/dev/inspect_swap.go#L155-L165) | `TokenPayload` hardcodes `payload.AuthMethod = "consumer"` and strips any extra/unknown JSON fields introduced by newer versions of `agy`, potentially breaking session validation after CLI updates. |
| 4 | **Unsolicited Global Credential Swap Collision** | [quota_cache.go](file:///C:/Users/rivol/orca/workspaces/Script/dev/quota_cache.go#L279-L360), [quota_stream.go](file:///C:/Users/rivol/orca/workspaces/Script/dev/quota_stream.go) | Opening the TUI automatically starts up to 3 background workers that swap the global OS credential for every non-active account via `InspectAccountQuota`. Concurrent `agy` / Orca / IDE requests running at that exact moment pick up the wrong or mid-swap token. |

### 2.2 Static Model & "Ghost Argon" Bug

Running `agy -p "/quota" --output-format json` live on 2026-12-20 returned only **two** groups:
- `"Gemini Models"` (`gemini-weekly`, `gemini-5h`) — models: Gemini Neon, Gemini Carbon, Gemini Helium, Gemini Hydrogen, Orchestrator (Neon), Orchestrator (Carbon)
- `"Claude and GPT models"` (`3p-weekly`, `3p-5h`) — models: Claude Opus 5.5, Claude Sonnet 5.5

**Argon is no longer returned.** Yet v2.1 exhibits four interlocking bugs:
1. `ParseQuotaJSON` ([quota.go](file:///C:/Users/rivol/orca/workspaces/Script/dev/quota.go#L159-L168)) initializes `ArgonWeek: 100.0`, `Gemini5h: 100.0`, `Claude5h: 100.0`, etc.
2. `HasArgon()` ([quota.go](file:///C:/Users/rivol/orca/workspaces/Script/dev/quota.go#L46-L58)) checks `if aq.ArgonWeek > 0 { return true }`, so it **always returns `true`** even when Argon is completely absent from the JSON payload.
3. TUI inspector ([tui.go](file:///C:/Users/rivol/orca/workspaces/Script/dev/tui.go#L1399-L1410)) hardcodes `Gemini 5-Hour`, `Gemini Weekly`, `Gemini 4 Argon`, and `Claude & GPT 5h`, displaying phantom `Gemini 4 Argon: 100.0%` and skewing scoring by 15%.
4. **Scoring & Guard inconsistency:**
   - [quota.go](file:///C:/Users/rivol/orca/workspaces/Script/dev/quota.go#L88-L89) fallback weights are `45/35/15/5`, whereas [smart_switch.go](file:///C:/Users/rivol/orca/workspaces/Script/dev/smart_switch.go#L51) uses `45/40/15`.
   - `effectiveGeminiFlashQuota` ([guard.go](file:///C:/Users/rivol/orca/workspaces/Script/dev/guard.go#L53-L59)) checks `if q.Gemini5h > 0`, which erroneously falls back to `LowestLimit` when `Gemini5h` is genuinely `0.0%`.

### 2.3 Windows-Only Win32 Lock-In

| Subsystem | v2.1 Go Implementation | Portability Blocker |
| :--- | :--- | :--- |
| OS Credential Store | `wincred.go` (`advapi32.dll` `CredReadW`/`CredWriteW`) | Windows only |
| Vault Encryption | `dpapi.go` (`crypt32.dll` `CryptProtectData`) | Windows only |
| Vault File Locking | `vault.go` (`kernel32.dll` `LockFileEx`) | Windows only |
| TUI Input & Size | `tui.go` (`msvcrt.dll` `_getch`/`_kbhit`, `kernel32.dll`) | Windows only |
| OAuth Browser Lookup | `oauth.go` (`RegOpenKeyEx`) | Windows only |
| Notifications | `watch.go` (spawns `powershell.exe` WinRT Toast) | Windows only + slow subprocess |
| IDE SQLite Sync | `idesync.go` (`%APPDATA%` + DPAPI + spawns `node -e` `node:sqlite`) | Windows + external Node.js dependency |

### 2.4 Maintainability & Security Gaps

- **Monolithic files:** `main.go` (1,607 lines), `tui.go` (1,563 lines), and `oauth.go` (896 lines) all share `package main`.
- **Reflected XSS in OAuth error page:** [oauth.go](file:///C:/Users/rivol/orca/workspaces/Script/dev/oauth.go#L681-L682) interpolates `title` and `message` (derived from query parameter `error`) with `strings.ReplaceAll` and zero HTML escaping.
- **Unredacted secrets in memory/debug:** Tokens are plain Go `string` structs, risking accidental printing in logs or error dumps.
- **HTTP client churn:** Individual `&http.Client{}` allocations per call instead of a single pooled client with bounded retry/backoff for transient 5xx/network glitches.

---

## 3. Target Architecture: v3 Rust Rewrite (`rust-craft`)

Toolchain verified locally: **`rustc 1.100.0`**, **`cargo 1.100.0`**, **`node v24.21.0`**, **`npm 11.19.0`**.

### 3.1 Compiler, Edition & Lint Baseline

- `edition = "2024"`, `rust-version = "1.85"`.
- Strict `[lints.rust]` and `[lints.clippy]` in `Cargo.toml`:
  - `unsafe_code = "deny"` (any unavoidable OS FFI isolated in a minimal `#[cfg(windows)]` module with `#[allow(unsafe_code, reason = "...")]` and `// SAFETY:` comments; prefer safe crates wherever possible).
  - `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `todo = "deny"`, `unimplemented = "deny"`, `dbg_macro = "deny"`.
  - `all = "warn"`, `pedantic = "warn"` (with targeted allows: `module_name_repetitions`, `must_use_candidate`, `missing_errors_doc`, `missing_panics_doc`).
  - `print_stdout = "allow"`, `print_stderr = "allow"` (CLI crate prints output to stdout, errors to stderr).
- `clippy.toml` enables `allow-unwrap-in-tests`, `allow-expect-in-tests`, `allow-panic-in-tests`, `allow-dbg-in-tests`.
- Error handling: `thiserror` domain error enums in `core/`/`providers/`/`infra/` with exhaustive `kind(&self) -> &'static str` (zero `_ =>` wildcards); `anyhow` only in `src/main.rs`.
- Async runtime: single `#[tokio::main(flavor = "current_thread")]` owned by `main.rs`; no blocking I/O on async threads (`spawn_blocking` for keyring/SQLite/file locks when called from async); explicit timeouts on every HTTP and subprocess call.

### 3.2 Layered Directory Layout (Files ≤ ~500 lines)

```text
src/
├── main.rs            # Thin entry point: clap parse, tokio runtime, tracing init, ExitCode
├── cli/               # Boundary layer: CLI arguments, subcommand handlers, text/JSON formatters
│   ├── mod.rs
│   ├── commands.rs
│   └── output.rs
├── tui/               # Boundary layer: ratatui 0.30 + crossterm (zero business logic in draw)
│   ├── mod.rs
│   ├── app.rs         # Pure state transitions & background event handling
│   ├── ui.rs          # Responsive layout rendering
│   └── events.rs      # KeyEventKind::Press filtering & keybindings
├── core/              # Pure domain logic (zero OS / UI / HTTP dependencies)
│   ├── mod.rs
│   ├── error.rs       # AppError (thiserror) + stable error kinds
│   ├── model.rs       # ProviderKind, AccountId, CredentialEnvelope, DynamicQuotaReport
│   ├── config.rs      # Validated AppConfig (~/.config/agy-switch/config.toml)
│   ├── vault.rs       # Encrypted vault service, upsert/find/remove, integrity check
│   ├── session.rs     # Anti-logout Capture-Before-Switch & Verify-Before-Activate
│   ├── quota.rs       # Dynamic quota types & parser traits
│   ├── scoring.rs     # Window-weighted adaptive scoring (normalizes over present groups)
│   ├── guard.rs       # Auto-failover evaluator & nearest-reset calculation
│   └── cache.rs       # TTL quota cache & stale-while-revalidate
├── providers/         # Multi-provider trait & implementations
│   ├── mod.rs         # AccountProvider trait + ProviderCapabilities
│   ├── agy.rs         # MVP: Antigravity (keyring, agy /quota, Google OAuth, IDE sync)
│   ├── claude.rs      # Phase 2: Claude Code (~/.claude/.credentials.json / macOS Keychain)
│   └── codex.rs       # Phase 2: OpenAI Codex (~/.codex/auth.json / config-aware store)
└── infra/             # I/O & OS abstractions
    ├── mod.rs
    ├── crypto.rs      # AES-256-GCM + OS keyring master key + Windows DPAPI v2 migrator
    ├── fs.rs          # Atomic write (temp + sync_all + rename) + File::lock()
    ├── http.rs        # Single reused reqwest::Client + timeouts + transient retry
    ├── ide_sqlite.rs  # Bundled rusqlite reader for Antigravity IDE state.vscdb
    ├── notify.rs      # Cross-platform desktop notification (notify-rust)
    └── process.rs     # Cross-platform running process inspection (no console flash)
```

### 3.3 Cross-Platform Replacements Matrix

| Capability | v2.1 (Go, Windows-only) | v3 (Rust, Win / macOS / Linux) |
| :--- | :--- | :--- |
| OS Keychain | `advapi32.dll` | `keyring` (Win CredMan, macOS Keychain, Linux Secret Service) |
| Vault Encryption | `crypt32.dll` DPAPI | `aes-gcm` (AES-256-GCM) + 32-byte random key stored in `keyring` (+ one-way `#[cfg(windows)]` DPAPI v2 migration) |
| Secret Handling | Plain `string` | `secrecy::SecretString` (`[REDACTED]` in `Debug`/logs) |
| Cross-Process Lock | `kernel32.dll` `LockFileEx` | `std::fs::File::lock()` / `try_lock()` (stable std ≥ 1.89) |
| Atomic File Save | Custom `CreateTemp` + retry | Shared `infra::fs::write_atomic` (`tmp` + `sync_all` + `rename` with transient Windows lock retry) |
| TUI | 1,563 LOC raw `_getch` + ANSI | `ratatui` 0.30 + `ratatui::crossterm` |
| Open Browser | Windows Registry | `open` crate |
| Notifications | Spawn `powershell.exe` | `notify-rust` |
| IDE SQLite | Spawn `node -e` (`node:sqlite`) | `rusqlite` (`bundled` feature) |
| Process Detection | Spawn `tasklist.exe` | `sysinfo` (minimal process feature) or safe no-flash OS lookup |

---

## 4. Anti-Logout Session Preservation Protocol

This protocol directly eliminates sudden logouts and repeated verification prompts:

```mermaid
sequenceDiagram
    participant U as User / Guard
    participant S as SessionManager
    participant OS as OS Credential Store
    participant V as Encrypted Vault
    participant OAuth as Provider OAuth

    U->>S: switch_to(target_account, opts)
    S->>OS: 1. Read active credential envelope
    alt Active account matches vault entry
        S->>V: Capture-Before-Switch: persist newer expiry, rotated refresh_token, or extra fields
    end
    S->>V: 2. Load target account raw envelope
    S->>S: 3. Classify TokenHealth
    alt ExpiredRefreshable or ExpiringSoon
        S->>OAuth: Refresh token (reused Client, timeout, bounded retry)
        alt Refresh succeeds
            S->>V: Save updated envelope atomically
        else NeedsReauth (400 invalid_grant / revoked)
            alt --force NOT set
                S-->>U: ABORT switch (OS store untouched) + actionable re-login message
            end
        else TransientError (timeout / 5xx)
            alt Cached access_token still unexpired
                S->>S: Proceed with warning
            else Expired & no --force
                S-->>U: ABORT switch (OS store untouched)
            end
        end
    end
    S->>OS: 4. Write lossless envelope (preserving unknown/extra fields)
    S->>S: 5. Record switch in active_switch.json + notify inspect_swap marker
```

### Key Guarantees
1. **Capture-Before-Switch:** Rotated refresh tokens are never lost when switching A → B → A.
2. **Lossless `CredentialEnvelope`:** Core known fields (`access_token`, `refresh_token`, `id_token`, `expiry`) sit alongside `#[serde(flatten)] extra: serde_json::Map<String, serde_json::Value>`. Upstream fields like `auth_method` or future provider keys survive round-trips intact.
3. **Verify-Before-Activate:** `TokenHealth` explicitly separates `Healthy`, `ExpiringSoon`, `ExpiredRefreshable`, `NeedsReauth { reason }`, and `TransientError { reason }`. Dead tokens never silently overwrite a working session.
4. **Session-Safe Quota Inspection:** Opening the TUI does **not** automatically hijack the global OS credential to probe inactive accounts. Instead, it displays stale cache immediately, refreshes only the *active* account by default, and requires explicit user opt-in (`[R]` or `usage --all`) for cross-account inspection — protected by a PID-owned `inspect_swap.json` lock, crash recovery, and concurrent `agy` process warnings.

---

## 5. 100% Dynamic Model & Quota Engine

No model names are hardcoded in domain structs, TUI rendering, scoring, or guard logic:

```rust
pub enum QuotaWindow {
    FiveHour,
    Daily,
    Weekly,
    Custom(String),
}

pub struct QuotaBucket {
    pub id: String,
    pub label: String,
    pub window: QuotaWindow,
    pub remaining_fraction: f64, // clamped 0.0..=1.0
    pub remaining_pct: f64,      // derived 0.0..=100.0 (1 decimal)
    pub reset_at: Option<DateTime<Utc>>,
    pub description: Option<String>,
}

pub struct QuotaGroup {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub buckets: Vec<QuotaBucket>,
}

pub struct QuotaReport {
    pub provider: ProviderKind,
    pub account_id: AccountId,
    pub groups: Vec<QuotaGroup>,
    pub fetched_at: DateTime<Utc>,
}
```

### Dynamic Scoring Rules
- Each bucket receives a base weight derived from its `QuotaWindow` (defaults: `FiveHour = 3.0`, `Daily = 2.0`, `Weekly = 1.5`, `Custom = 1.0`) multiplied by its group weight (default `1.0`).
- Optional user overrides in `~/.config/agy-switch/config.toml`:
  - `[guard] target_group = "gemini"` (matches group `name`/`id` case-insensitively; if omitted, uses the primary/first group or weighted composite).
  - `[scoring.group_weights]` map (e.g. `"gemini" = 2.5`, `"claude" = 0.5`).
- Weights are **auto-normalized** over the groups and buckets actually returned by the provider — so adding a new model group or removing Argon automatically rebalances to 100% with zero code changes.
- **Guard Bug Fixed:** `0.0%` is treated as a real exhausted reading (`Option<f64>` instead of `> 0.0` truthiness).

### Backward Compatibility for `agy-ide-switch`
- `--format json` outputs `groups[]` as the authoritative source of truth alongside derived convenience fields (`lowest_limit`, `weighted_pct`, `active`, `email`, `token_health`).
- `active_switch.json` preserves `{ "email", "timestamp", "source" }` (and adds optional `"provider"` so existing extensions keep parsing cleanly).

---

## 6. UI/TUI & CLI UX Redesign (Anti-Slop)

Following the user's explicit preference for calm, clutter-free UI and the `antislop-ui` rules:
- **Zero emoji/icon spam.** Clean ASCII/minimal Unicode glyphs (`●`, `○`, `▸`, `─`) with automatic ASCII fallback (`--ascii` / non-UTF8 terminals).
- **Palette:** Tokyo Night / Zinc tokens respecting `NO_COLOR` and `IsTerminal`.
- **Layout:**
  - **Header bar:** Version + provider tabs (`[1] agy` active in MVP; `claude` / `codex` marked for Phase 2).
  - **Wide terminal (≥ 90 cols):** Two-pane split — left account list (index, status bullet, email, compact health/score), right dynamic quota inspector showing **every** group & bucket returned by the provider with bar, percentage, and countdown (`Resets in 4h 59m`).
  - **Narrow terminal (< 90 cols):** Stacked single-pane layout with focused account detail below.
  - **Footer bar:** Concise key hints (`↑/↓ move  Enter switch  b best  r refresh  R all  s sync  a add  d remove  / filter  ? help  q quit`).
- **Key safety & polish:**
  - Filter `KeyEventKind::Press` (prevents double keypresses on Windows).
  - Guaranteed `ratatui::restore()` on every exit path (including errors).
  - Inline `[y/N]` confirmation for account deletion (`d`).
  - Clear visual distinction between `TOKEN 48m`, `EXPIRING`, `NEEDS RE-AUTH`, and `OFFLINE/STALE`.
  - Bounded `tokio::sync::mpsc::channel(64)` for background events — never freezes keyboard navigation.

---

## 7. Cross-Platform Vault & `npm` Distribution

### Vault v3 Format
```json
{
  "version": 3,
  "alg": "aes-256-gcm",
  "nonce": "<base64 12 bytes>",
  "ciphertext": "<base64>"
}
```
- 32-byte random master key stored in the OS Keychain (`keyring` service: `agy-switch`, user: `vault-master-key-v3`).
- `#[cfg(windows)]` one-way migrator reads legacy v2 DPAPI vaults and v1 plaintext vaults, writes a `.v2.bak` safety backup before migrating to v3.
- Corrupt primary vault falls back to `.bak` only when valid; never silently overwrites corrupt files with an empty vault.

### `npm` Distribution (`optionalDependencies` Pattern)
Same industry-standard model used by `esbuild`, `biome`, and `turbo`:
```text
npm/
├── agy-switch/                  # Root launcher package (bin/cli.js, ~40 LOC, zero runtime deps)
├── agy-switch-win32-x64/        # agy-switch.exe
├── agy-switch-darwin-arm64/     # agy-switch (Apple Silicon)
├── agy-switch-darwin-x64/       # agy-switch (Intel macOS)
├── agy-switch-linux-x64-gnu/    # agy-switch (Linux x64)
└── agy-switch-linux-arm64-gnu/  # agy-switch (Linux arm64)
```
No `postinstall` script, works behind corporate proxies, zero compilation on end-user machines.

---

## 8. Multi-Provider Capability Matrix

| Provider | Phase | Auth Storage | Switch | Quota Capability | Notes |
| :--- | :---: | :--- | :---: | :---: | :--- |
| **`agy`** (Antigravity) | **MVP** | OS Keychain (`gemini:antigravity`) | Full + OAuth + IDE Sync | `NativeCli` (`agy -p "/quota" --output-format json`) | Lossless envelope, dynamic groups |
| **`claude`** (Claude Code) | Phase 2 | Win/Linux: `~/.claude/.credentials.json` + `~/.claude.json`; macOS: Keychain (`Claude Code-credentials`) | Full + Capture-Before-Switch | `ExperimentalApi` (graceful `N/A` fallback) | Rotating OAuth refresh tokens make Capture-Before-Switch critical |
| **`codex`** (OpenAI Codex) | Phase 2 | `~/.codex/auth.json` or OS Keychain per `config.toml` | Full (ChatGPT OAuth + API Key) | `ExperimentalApi` / `Unsupported` (API key) | Preserves `account_id` and unknown fields |

---

## 9. Decisions & Open Assumptions

- **CLI / Package Name (assumed for planning, easily renamed in Ticket 25):** Keeping `agy-switch` as the binary and npm package name during MVP while supporting `--provider agy|claude|codex`.
- **Branch Strategy:** All v3 work happens on `dev` (branched from `main@c9d771a`) via dedicated ticket child worktrees. `main` and the legacy `dev-branch` worktree remain untouched until v3 MVP is fully verified.
- **Zero Impact on Running Go Binary:** Your current `agy-switch.exe` in `%LOCALAPPDATA%\agy\bin\` continues working undisturbed throughout the rewrite.
