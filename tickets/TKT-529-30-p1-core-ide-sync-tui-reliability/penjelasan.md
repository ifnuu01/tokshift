# TKT-529-30 — P1/P2 Core, IDE Sync, Subprocess Safety & TUI Reliability

## 📌 Feature Overview
Resolved P1/P2 reliability, security, extension compatibility, and TUI UX defects across subprocess quota fetching, legacy v2.1 vault discovery, `InspectSwapCoordinator` orchestration, provider-aware guard checks, IDE SQLite decryption, `QuotaCache` namespacing, CLI secret handling, and TUI event/state management.

All changes remain strictly within the assigned blast radius on branch `ticket-30-p1-core-ide-tui`. No unowned files (`src/core/mod.rs`, `src/infra/mod.rs`, `src/tui/events.rs`, `src/core/vault.rs`, `src/core/update.rs`) were modified, avoiding conflicts with parallel Wave 2 work (`TKT-745-32`).

## 🔍 Changes Breakdown
- **`src/providers/agy.rs` (+2 / -10 lines):** Replaced hand-rolled XOR loop in `constant_time_eq` with `subtle::ConstantTimeEq`. No other changes were made to this file.
- **`src/core/quota.rs` (+563 / -60 lines):**
  - Added `agy_fallback_dirs()` (`%LOCALAPPDATA%\agy\bin` on Windows) and `resolve_agy_binary()` reusing `crate::infra::fs::resolve_binary_with_fallbacks` (no bare `"agy"` spawns).
  - Switched `AgyCliQuotaFetcher` to invoke native `agy usage --json` first, falling back to `agy -p "/quota" --output-format json` when the `usage` subcommand is unsupported.
  - Added `run_bounded_command` using `scrub_sensitive_env_tokio`, `Stdio::null()` stdin, `CREATE_NO_WINDOW` on Windows, and concurrent chunked pipe reading capped at `2 MiB` (`MAX_SUBPROCESS_OUTPUT_BYTES`) with a heap scratch buffer so futures remain small on the stack.
  - Added `sanitize_stderr()` stripping ANSI/OSC escape sequences and control characters, redacting `Bearer <token>` patterns case-insensitively, collapsing whitespace, and truncating strictly to `<= 512` UTF-8 bytes.
  - Updated `parse_agy_quota_json` to strip optional UTF-8 BOM and handle `command.data.groups`, `data.groups`, `quota.groups`, `usage.groups`, and flat top-level `groups`, plus percentage fallbacks (`remaining_pct` / `remainingPercentage` / `percentage`) and `resetAt`.
- **`src/core/cache.rs` (+60 / -19 lines):**
  - Namespaced `QuotaCache` entries by `cache_key(provider, account_id)` (`"<provider>:<account_id>"`).
  - Added read fallback to legacy unprefixed keys strictly for `ProviderKind::Agy` entries whose stored `report.provider == ProviderKind::Agy`, cleaning up the legacy key on subsequent writes/removals.
- **`src/core/session.rs` (+79 / -30 lines):**
  - Added `SwitchSource` (`Cli`, `Ide`) to `SwitchOptions` (default `Cli`) and updated `SwitchEvent` to serialize numeric Unix epoch seconds `timestamp: i64`, optional `timestamp_rfc3339`, and trigger `source: SwitchSource` matching `agy-ide-switch/extension.js`.
  - Extracted `pub(crate) fn capture_active_if_fresher` so `inspect_inactive_accounts` reuses Capture-Before-Switch logic.
- **`src/infra/ide_sqlite.rs` (+197 / -58 lines):**
  - Set `conn.busy_timeout(Duration::from_secs(5))`.
  - Decoded `ItemTable.value` via `ValueRef::Text | ValueRef::Blob` as UTF-8, skipped `ValueRef::Null`, and propagated invalid column types and row errors instead of silently swallowing them.
  - Wrapped `decrypt_ide_master_key` return value in `zeroize::Zeroizing<[u8; 32]>`, switched `Local State` reading to `infra_fs::read_bounded`, and redacted all JSON parse errors to line/column coordinates only.
  - Changed `IdeSecretPayload` token fields to `Option<SecretString>`.
  - Split `read_and_decrypt_ide_accounts` from `merge_ide_accounts_into_vault` so callers can merge inside `vault.mutate(...)` without TOCTOU races.
- **`src/core/guard.rs` (+264 / -1 lines):**
  - Added `InspectSwapDeps`, `InspectSwapSummary`, and `inspect_inactive_accounts` (with focused `recover_and_capture` and `inspect_single_account` helpers) to recover stale markers, capture active rotated tokens, temporarily swap under per-provider `FileLock`, fetch and cache quota, and always restore the original account unless the user explicitly switched mid-inspection.
  - All blocking disk/keyring work runs via `tokio::task::spawn_blocking`, and no lock is held across `.await`.
- **`src/cli/mod.rs` (+323 / -23 lines):**
  - Added `SwitchSourceArg` (`--source <cli|ide>`, default `cli`) on `Command::Switch`.
  - Added `--token-stdin` (conflicting with `--token`) on `Command::Add`.
  - Added `RuntimePaths::resolve_from`, `inspect_swap_path`, `provider_switch_lock_path`, and `migrate_legacy_vault_if_needed` to auto-discover and migrate legacy v2.1 `~/.gemini/antigravity-cli/accounts.json` when `AGY_SWITCH_VAULT_PATH` is unset and the default v3 vault does not exist.
  - Added `decode_key_hex` using `Zeroizing` buffers and a release-build (`#[cfg(not(debug_assertions))]`) stderr warning when `AGY_SWITCH_KEY_HEX` is active.
- **`src/cli/commands.rs` (+671 / -148 lines) & `src/cli/output.rs` (+6 / -3 lines):**
  - Wired `open_vault` to auto-migrate discovered legacy v2.1 vaults while keeping `cmd_vault_check` strictly read-only.
  - Serialized `switch_provider_account` under per-provider `FileLock` and recorded `coord.note_user_switch` for `agy`.
  - Wired `inspect_inactive_accounts` into `cmd_usage` and `run_guard_cycle` (used by `guard` and `watch`).
  - Made `run_guard_cycle` provider-aware (no hardcoded `AgyKeyringStore`/`AgyCliQuotaFetcher` for non-`agy` providers), always fetches fresh quota for active `agy` accounts, and offloads blocking I/O via `spawn_blocking`.
  - Fixed TOCTOU race in `cmd_sync` by calling `read_and_decrypt_ide_accounts` followed by `vault.mutate(...)`.
  - Added `read_token_from_stdin` / `read_hidden_prompt` (with RAII raw-mode restore guard) for `--token-stdin` and emitted a concise stderr warning when `--token` argv is used.
  - Updated `maybe_print_update_hint` and `render_update_hint` to use `cached.is_update_available_for(env!("CARGO_PKG_VERSION"))`.
- **`src/tui/app.rs` (+82 / -1 lines), `src/tui/mod.rs` (+79 / -14 lines), & `src/cli/tui_bridge.rs` (+524 / -114 lines):**
  - Fixed `Action::FilterSubmit` to resolve the selected account index against `filtered_indices()` before resetting `mode` to `InputMode::Normal`.
  - Added `BgEvent::ActionError` (clearing `is_refreshing` so the spinner never sticks) and `BgEvent::StateReloaded` (refreshing `token_health` and `running_agy_pids` while preserving selection).
  - Updated `run_loop_with_backend` to break cleanly on `None` or `TryRecvError::Disconnected` (eliminating 100% CPU busy-spin on worker exit).
  - Wired `handle_refresh_all` to `InspectSwapCoordinator` / `inspect_inactive_accounts`.
  - Fixed `handle_refresh_active` to return `ActionError` for non-`agy` providers without running `agy` CLI.
  - Fixed `handle_switch_best` (`pick_best_account_id`) to set `excluded: false` for all accounts so pressing `b` keeps a 100% active account instead of switching to a worse inactive one.
  - Fixed TOCTOU race in `handle_sync_ide` using `read_and_decrypt_ide_accounts` + `vault.mutate(...)`.
- **Tests (`src/core/quota.rs`, `src/cli/mod.rs`, `src/tui/mod.rs`, `src/cli/tui_bridge.rs`, `tests/agy_provider.rs`, `tests/cli.rs`, `tests/quota_guard.rs`, `tests/tui_state.rs`, `tests/update_check.rs`, `tests/vault_session.rs`):**
  - Added coverage for `resolve_agy_binary`, `agy usage --json` + `-p /quota` fallback + `AGY_SWITCH_KEY_HEX` scrubbing, `sanitize_stderr`, legacy v2.1 auto-discovery/migration, `decode_key_hex`, namespaced `QuotaCache` isolation + `agy`-only legacy fallback, `inspect_inactive_accounts` capture/cache/restore-on-error, `ide_sqlite` BLOB decoding + bad type rejection + JSON redaction, `constant_time_eq`, `--source ide` + numeric Unix `timestamp`, `--token-stdin` / `--token` warning / conflict, `pick_best_account_id` keeping 100% active account, `run_loop_with_backend` disconnect exit, `FilterSubmit` index preservation, `ActionError` clearing `is_refreshing`, `StateReloaded`, and stale `update_check.json` hint suppression.

## 💡 Architectural Rationale ("The Why")
- **Heap scratch buffers keep async state machines tiny:** Placing an 8 KiB `[u8; 8192]` buffer directly inside `read_bounded_pipe` inflated every caller's future to ~17–19 KiB (triggering `clippy::large_futures`). Using `vec![0_u8; READ_CHUNK_BYTES]` avoids stack bloat across `tokio::join!` and keeps futures small without extra `Box::pin` boilerplate.
- **Lock discipline & `spawn_blocking`:** Per-provider `switch-<provider>.lock` is always acquired before `vault.lock_path()`, matching `SessionManager::switch_to` and `inspect_inactive_accounts` to prevent deadlocks. Every `FileLock`, SQLite, keyring, and cache operation inside `async fn` runs in `spawn_blocking` and drops locks before any `.await`.
- **Zero-TOCTOU IDE sync:** Reading and decrypting `state.vscdb` happens outside the vault lock; merging into `VaultData` happens atomically inside `vault.mutate(...)` so concurrent writers never lose updates.
- **Redacted errors & secret hygiene:** `IdeSecretPayload` uses `Option<SecretString>`, master keys and decoded hex/stdin buffers use `Zeroizing`, and JSON parse errors in `ide_sqlite.rs` and `cli/mod.rs` expose only `(line, column)`.

## 🧪 Testing & Verification Evidence
- `cargo fmt --all -- --check` — exited `0`.
- `cargo clippy --all-targets --all-features -- -D warnings` — exited `0` (0 warnings).
- `cargo test --all-features` — exited `0` (**172 passed, 0 failed**):
  - Unit tests (`src/lib.rs`): `69 passed`
  - `tests/agy_provider.rs`: `14 passed`
  - `tests/claude_provider.rs`: `12 passed`
  - `tests/cli.rs`: `15 passed`
  - `tests/codex_provider.rs`: `7 passed`
  - `tests/quota_guard.rs`: `13 passed`
  - `tests/tui_state.rs`: `13 passed`
  - `tests/update_check.rs`: `11 passed`
  - `tests/vault_session.rs`: `18 passed`

## 🛡️ Security & Breaking Changes Check
- **Extension compatibility fix (`active_switch.json`):** `SwitchEvent.timestamp` is now a numeric Unix epoch integer (`i64`) with optional `timestamp_rfc3339`, and `SwitchEvent.source` now represents trigger origin (`"cli"` or `"ide"`) via `SwitchSource`, matching `agy-ide-switch/extension.js`.
- **Cache key format (`QuotaCache`):** Entries are now stored under `"<provider>:<account_id>"`. Legacy unprefixed entries continue to be read safely for `ProviderKind::Agy` only and migrate cleanly on write.
- **Zero new dependencies, zero `unsafe` code added:** Reused `subtle`, `zeroize`, `secrecy`, `tokio`, `rusqlite`, and `ratatui::crossterm` already present in `Cargo.toml`.
- **No real user credentials touched:** All tests use isolated temp directories, mock credential stores, mock quota fetchers, temp scripts, and `InMemoryKeyProvider`.
