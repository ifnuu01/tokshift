# TKT-529-30 — P1/P2 Core, IDE Sync, Subprocess Safety & TUI Reliability

- **Priority:** P1 (High Reliability & Security)
- **Base Branch:** `dev` (after Wave 1 merges!)
- **Worktree / Branch:** `ticket-30-p1-core-ide-tui`
- **Wave:** Wave 2 (parallel with `TKT-745-32`)
- **Depends On:** `TKT-418-29`, `TKT-634-31`

## Problem Statement
Several P1/P2 issues remain in core orchestration, IDE sync, CLI wiring, subprocess invocation, and TUI UX:
1. `AgyCliQuotaFetcher` spawns unqualified `"agy"` (Windows CWD binary hijacking) and leaks sensitive env vars (`AGY_SWITCH_KEY_HEX`, `AGY_CLIENT_SECRET`, `AGY_CLIENT_ID`). It also uses `agy -p "/quota"` instead of the faster native `agy usage --json`, and forwards unbounded raw `stderr`.
2. Legacy v2.1 DPAPI vault (`~/.gemini/antigravity-cli/accounts.json`) is never auto-discovered when v3 default path is absent.
3. `InspectSwapCoordinator` is dead code (`usage --all`, `guard`, `watch`, and TUI `R` never inspect inactive accounts), and `run_guard_cycle` hardcodes `AgyKeyringStore`/`AgyCliQuotaFetcher` with stale 5-minute cache on the async thread.
4. `ide_sqlite.rs` reads `ItemTable.value` as `String` (silently failing on `BLOB`), lacks `busy_timeout`, doesn't zeroize the IDE AES master key, and leaks raw JSON errors / `Debug` fields.
5. `agy-ide-switch` extension compatibility is broken (`--source ide` rejected by `clap`, `active_switch.json` missing numeric Unix timestamp and trigger source).
6. `QuotaCache` uses a single namespace across providers, colliding when the same email exists in `agy`/`claude`/`codex`.
7. TUI issues: `handle_switch_best` (`b`) excludes the active account (switching away from 100% to 1%), `run_loop` busy-spins at 100% CPU if background worker disconnects, `FilterSubmit` (`Enter`) jumps to wrong index, `is_refreshing` sticks on error, and `handle_refresh_active` runs `agy` for Claude/Codex.
8. Security/CLI polish: `--token-stdin` missing (`--token` argv exposes secrets), `AGY_SWITCH_KEY_HEX` silent in release builds, hand-rolled `constant_time_eq` instead of `subtle::ConstantTimeEq`, `cmd_sync` TOCTOU race, and `maybe_print_update_hint` using cached `current_version`.

## Owned Files (Blast Radius)
- `src/core/quota.rs`, `src/core/cache.rs`, `src/core/guard.rs`, `src/core/inspect.rs`
- `src/infra/ide_sqlite.rs`
- `src/providers/agy.rs` (ONLY swap `constant_time_eq` to `subtle::ConstantTimeEq`)
- `src/cli/mod.rs`, `src/cli/commands.rs`, `src/cli/output.rs`, `src/cli/tui_bridge.rs`
- `src/tui/app.rs`, `src/tui/mod.rs`, `src/tui/ui.rs`
- New/updated tests under `tests/`

## Detailed Requirements

### 1. HIGH-1, P2-4, MED-3 — PATH-Safe Subprocess Resolver, `agy usage --json`, & Sanitized `stderr` (`src/core/quota.rs`)
- Reuse `crate::infra::fs::{resolve_binary_with_fallbacks, scrub_sensitive_env_tokio}` (merged in Wave 1 `TKT-634-31`) instead of spawning bare `"agy"`. Include `%LOCALAPPDATA%\agy\bin` as explicit fallback dir for `agy` on Windows.
- Strip `AGY_SWITCH_KEY_HEX`, `AGY_CLIENT_SECRET`, `AGY_CLIENT_ID` before spawning child processes.
- Switch `AgyCliQuotaFetcher` primary invocation to native **`agy usage --json`** (with fallback to `agy -p "/quota" --output-format json` if `usage` subcommand returns unsupported/unknown-command error). Verify JSON parser handles both responses cleanly.
- Cap captured stdout/stderr to `2 MiB`, and truncate+sanitize `stderr` (`<= 512` bytes, strip ANSI escape/control chars, redact `Bearer <token>` patterns) before returning in `AppError::Transient`.

### 2. P1-1 — Auto-Discover Legacy v2.1 Vault (`src/cli/mod.rs`)
- When resolving `RuntimePaths`: if `AGY_SWITCH_VAULT_PATH` is NOT set and the default v3 vault path (`%LOCALAPPDATA%\agy-switch\vault.v3.enc` / platform config dir) does not exist, check legacy v2.1 `~/.gemini/antigravity-cli/accounts.json` and smoothly route/migrate it into the v3 vault. Add unit tests with isolated temp paths.

### 3. P1-2, LOW-1, LOW-2 — Wire `InspectSwapCoordinator`, Provider-Aware Guard, Locking & `spawn_blocking`
- Wire `InspectSwapCoordinator` into `usage --all`, `guard`, `watch`, and TUI `R` (`RefreshAll`) so inactive accounts are safely inspected and cached with crash-recovery journal support.
- Make `run_guard_cycle` provider-aware (using active provider's store/fetcher instead of hardcoding `AgyKeyringStore`/`AgyCliQuotaFetcher`), fetch fresh quota for active account rather than 5-minute stale cache, and offload blocking disk/keyring I/O via `tokio::task::spawn_blocking`.
- Fix TOCTOU lost-update race in `cmd_sync` and `handle_sync_ide` by merging IDE-discovered accounts inside `vault.mutate(...)`.
- Serialize `SessionManager::switch_to` calls under a per-provider `FileLock` (or lock helper in `cli/commands.rs` / `tui_bridge.rs`).

### 4. P1-4 — IDE SQLite `BLOB`, `busy_timeout`, Zeroization & Redaction (`src/infra/ide_sqlite.rs`)
- Read `ItemTable.value` handling both `rusqlite::types::ValueRef::Text` and `ValueRef::Blob` (UTF-8 decoded cleanly; no silent swallowing of `InvalidColumnType`).
- Set `conn.busy_timeout(Duration::from_secs(5))`.
- Wrap the IDE AES-256 master key in `zeroize::Zeroizing<[u8; 32]>`.
- Change `IdeSecretPayload` token fields to `Option<SecretString>`.
- Format JSON parse errors in `ide_sqlite.rs` using only `err.line()` and `err.column()`.

### 5. P1-5 — `agy-ide-switch` Extension Contract (`src/cli/mod.rs`, `src/cli/commands.rs`, `src/core/session.rs` event struct)
- Add `--source <cli|ide>` optional flag on `Command::Switch` (default `cli`).
- Write the trigger source (`"cli"` or `"ide"`) and numeric Unix epoch seconds `timestamp` (plus optional `timestamp_rfc3339` for backward/v3 readability) into `active_switch.json`. Add regression test matching `agy-ide-switch/extension.js` expectations.

### 6. P1-7 — Provider-Namespaced `QuotaCache` (`src/core/cache.rs`, `src/cli/commands.rs`, `src/cli/tui_bridge.rs`)
- Key `QuotaCache` entries by `format!("{}:{}", provider.as_str(), account_id.as_str())` with read fallback for legacy unprefixed `agy` keys.
- Fix TUI `handle_refresh_active` so non-`agy` providers do not invoke `agy` CLI.

### 7. P1-8, P1-9, P2-1, P2-2 — TUI Reliability Fixes (`src/cli/tui_bridge.rs`, `src/tui/mod.rs`, `src/tui/app.rs`, `src/tui/ui.rs`)
- `handle_switch_best`: set `excluded: false` for the active account so pressing `b` stays on a 100% active account instead of switching to a worse inactive one.
- `run_loop` in `src/tui/mod.rs`: exit cleanly (break loop) when the background channel returns `TryRecvError::Disconnected` (no 100% CPU busy-spin).
- `FilterSubmit` (`Enter`) in `src/tui/app.rs`: resolve the selected account against the filtered slice before clearing/closing filter input so the exact highlighted account is selected.
- Clear `is_refreshing` when `ActionError` arrives (spinner must never stick forever). Refresh `token_health` and `running_agy_pids` on reload.

### 8. MED-2, MED-7, LOW-4, & `TKT-28` Wire
- Add `--token-stdin` on `Command::Add` (reading from piped stdin or hidden prompt), store `token` as `Option<SecretString>`, and print a concise stderr warning if `--token` argv is used.
- Emit a concise stderr warning when `AGY_SWITCH_KEY_HEX` is active in release builds (`#[cfg(not(debug_assertions))]`) and zeroize the decoded temporary buffer.
- Replace hand-rolled `constant_time_eq` in `src/providers/agy.rs` with `subtle::ConstantTimeEq`.
- Update `maybe_print_update_hint` in `src/cli/commands.rs` to call `cached.is_update_available_for(env!("CARGO_PKG_VERSION"))` (helper added by `TKT-634-31`).

## Acceptance Criteria & Verification
- `cargo fmt --all -- --check` exits 0
- `cargo clippy --all-targets --all-features -- -D warnings` exits 0
- `cargo test --all-features` passes (including tests for `resolve_binary_with_fallbacks` / `agy usage --json` fallback, sanitized stderr, namespaced `QuotaCache`, `ide_sqlite` BLOB decoding, `--source ide` + numeric Unix `timestamp`, TUI `b` best-switch active account, `TryRecvError::Disconnected` exit, `FilterSubmit` index, `is_refreshing` error reset, `--token-stdin`, `is_update_available_for`).
- Write `tickets/TKT-529-30-p1-core-ide-sync-tui-reliability/penjelasan.md` and mirror to `REVIEW_TKT-529-30.md`.
- Commit cleanly on `ticket-30-p1-core-ide-tui` and report `worker_done` (never touch `main` or real user credentials).
