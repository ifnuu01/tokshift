# TKT-745-32 — Live Conversation Switching (`agy server`, `--resume`, Opt-In Orca Reload)

## 📌 Feature Overview
Implemented all three sanctioned, official live conversation switching mechanisms so switching accounts no longer forces manual `/exit` + resume steps or risks patching another process's RAM:

1. **Mode 1 — `agy server` shared-server reload:** Automatically queries `agy server status` after a successful `agy` account switch (unless `--no-reload-server` is passed), skips silently when `Inactive`, and runs `agy server restart --wait` (or `--force` when `--force` is set) when `Active`. Restart failures never fail the already-committed credential switch — they record `ServerReloadOutcome::Failed(msg)` and emit a clear warning on stderr plus the JSON field.
2. **Mode 2 — Seamless auto-resume & wrapper:** Added `--resume`, `--conversation <ID>`, and `--no-reload-server` to `switch`, `best`, and `next`, plus a new `agy-switch run [-- <ARGS>...]` subcommand that launches the active provider CLI with PATH-safe binary resolution, scrubbed sensitive environment variables, inherited stdio, and exit-code propagation.
3. **Mode 3 — Opt-in Orca-aware live pane reload:** Added `--reload-orca [--orca-terminal <HANDLE>]` on `switch`, `best`, and `next` and an opt-in TUI shortcut `l` with an explicit confirmation modal (`ConfirmOrcaReload`) before executing `/exit` -> configurable delay (`600ms` default, `0ms` in tests) -> provider resume command. Auto-selection strictly excludes the caller's own handle (`ORCA_TERMINAL_HANDLE`), orphaned/disconnected/non-writable panes, and any worker/orchestrator/coordinator/subagent/dispatch/`ticket-*` pane, and refuses to guess when multiple safe panes remain.

All changes remain strictly within the assigned blast radius on branch `ticket-32-live-conversation-switch`.

## 🔍 Changes Breakdown
- **NEW `src/infra/orca.rs`:**
  - `OrcaTerminal` struct with `serde` aliases for `worktreePath`/`workspacePath` and `agentIdentity`.
  - `validate_orca_terminal_handle` rejecting empty, >128-byte, or non-`[A-Za-z0-9_-]` handles.
  - `validate_send_text` rejecting empty text or control characters.
  - `parse_terminal_list_json` stripping leading UTF-8 BOM (`\u{FEFF}`) before parsing Orca envelopes (`result.terminals`, `terminals`, or bare array) and checking `ok != false`.
  - Mockable `OrcaClient` trait and `CliOrcaClient` using `resolve_binary_in_path("orca")`, `scrub_sensitive_env`, and bounded subprocess timeout execution (`run_command_with_timeout`, draining stdout/stderr on threads to avoid deadlocks and passing `CREATE_NO_WINDOW` on Windows).
- **NEW `src/core/live_switch.rs`:**
  - Mode 1: `ServerStatus`, `ServerRestartMode`, `ServerReloadOutcome`, mockable `ServerReloader` trait, `AgyServerReloader` (using `resolve_binary_with_fallbacks` and `scrub_sensitive_env`), `parse_server_status`, `provider_fallback_dirs`, and `resolve_provider_binary`.
  - Mode 2: `validate_conversation_id`, `build_resume_command` (`agy`: `-c`/`--conversation`; `claude`: `--continue`/`--resume`; `codex`: `resume --last`/`resume <id>`), `format_provider_resume_shell_command` (enforces shell-safe ID charset `[A-Za-z0-9._:@/-]`), and `launch_provider_command` with scrubbed env, inherited stdio, and exit-code propagation.
  - Mode 3: `is_safe_interactive_target`, `select_orca_target` (prefers matching workspace path; returns `AppError::InvalidInput` listing handles when ambiguous), `OrcaReloadOptions`, `OrcaReloadOutcome`, and `reload_orca_pane`.
  - Unified coordinator: `LiveSwitchOptions` (with upfront `validate()`), `LiveSwitchReport`, `coordinate_live_switch`, and `run_server_reload`.
- **NEW `tests/live_switch.rs`:** 14 isolated tests covering Modes 1, 2, 3, CLI help/validation via `assert_cmd`, and TUI `l` probe/confirm/cancel modal flow with zero live terminal calls and zero real credential mutations.
- **`src/infra/mod.rs` (+2 / -1 lines):** Exported `pub mod orca;`.
- **`src/core/mod.rs` (+4 / -0 lines):** Exported `pub mod live_switch;` and re-exported public types.
- **`src/cli/mod.rs` (+42 / -3 lines):** Added `LiveSwitchArgs` (`--no-reload-server`, `--resume`, `--conversation`, `--reload-orca`, `--orca-terminal` requiring `--reload-orca`) flattened onto `Switch`/`Best`/`Next`, added `Command::Run`, and propagated `ExitCode` from `run_entrypoint`.
- **`src/cli/output.rs` (+31 / -1 lines):** Added optional `live_switch` field to `SwitchPayload`, emitted `warning: agy server reload failed: ...` on stderr even in JSON mode, and printed human-readable reload lines in non-silent text mode.
- **`src/cli/commands.rs` (+134 / -39 lines):** Validated live-switch options upfront before swapping credentials, invoked `coordinate_live_switch` after successful switch, launched resume command in-place when `--resume` is set, added `cmd_run`, and propagated `ExitCode` through `execute`.
- **`src/cli/tui_bridge.rs` (+107 / -2 lines):** Ran Mode 1 server reload after TUI `handle_switch` for `agy` (non-failing) and handled `BgCommand::ProbeOrcaReload` and `BgCommand::ConfirmOrcaReload` via `spawn_blocking`.
- **`src/tui/app.rs` (+89 / -4 lines):** Added `InputMode::ConfirmOrcaReload`, `Action::RequestOrcaReload`, `BgCommand::ProbeOrcaReload`, `BgCommand::ConfirmOrcaReload`, and `BgEvent::OrcaReloadCandidate` with exhaustive matches.
- **`src/tui/events.rs` (+7 / -3 lines):** Bound `l` to `Action::RequestOrcaReload` and routed `ConfirmOrcaReload` through `map_confirm_key`.
- **`src/tui/ui.rs` (+72 / -8 lines):** Added `draw_orca_reload_modal`, updated help modal height/shortcut list, and added `l:orca`/`l orca` footer hints.

## 💡 Architectural Rationale ("The Why")
- **Non-blocking safety & clean boundaries:** Subprocess calls run behind mockable traits (`ServerReloader`, `OrcaClient`) with bounded timeouts (`run_command_with_timeout`) and `spawn_blocking` inside the async TUI bridge so the UI event loop never blocks and unit tests never touch real terminals or credentials.
- **Parse, don't guess:** Both `--conversation` and `--orca-terminal` are validated upfront in `LiveSwitchOptions::validate()` before swapping credentials, and `format_provider_resume_shell_command` enforces a strict shell-safe alphabet before sending text to an Orca PTY.
- **Fail-safe orchestration guardrail:** Automatic pane selection strictly excludes `ORCA_TERMINAL_HANDLE` and agent/worker/ticket panes, prefers the current workspace, and refuses to broadcast `/exit` when multiple safe panes remain. In the TUI, pressing `l` only probes and opens a `[y/N]` confirmation modal.
- **Non-fatal server reload:** Once credentials are committed on disk/keyring, a `ServerReloader` failure is captured as `ServerReloadOutcome::Failed(msg)` with a stderr warning and JSON field instead of leaving the caller thinking the switch failed.
- **Rust notes:** `std::fmt::Write` (`write!`) is used instead of `push_str(&format!(...))` in `tui_bridge.rs` to avoid unnecessary intermediate `String` allocations; `OrcaReloadOptions<'a>` borrows `&str`/`&Path` slices to keep callers allocation-free.

## 🧪 Testing & Verification Evidence
- `cargo fmt --all -- --check` — exited `0`.
- `cargo clippy --all-targets --all-features -- -D warnings` — exited `0` (0 warnings).
- `cargo test --all-features` — exited `0` (`168` passed, `0` failed, `0` ignored):
  - Unit tests (`src/lib.rs`): `61 passed`
  - Unit tests (`src/main.rs`): `0 passed`
  - `tests/agy_provider.rs`: `12 passed`
  - `tests/claude_provider.rs`: `12 passed`
  - `tests/cli.rs`: `13 passed`
  - `tests/codex_provider.rs`: `7 passed`
  - `tests/live_switch.rs`: `14 passed`
  - `tests/quota_guard.rs`: `11 passed`
  - `tests/tui_state.rs`: `11 passed`
  - `tests/update_check.rs`: `10 passed`
  - `tests/vault_session.rs`: `17 passed`
  - Doc-tests (`agy_switch`): `0 passed`

## 🛡️ Security & Breaking Changes Check
- **Zero `unsafe` code:** Complies strictly with `unsafe_code = "deny"` (environment values in tests are passed as explicit parameters).
- **Zero-panic production code:** No `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`, or `dbg!` added in `src/`.
- **Subprocess hardening:** Every `agy`, `claude`, `codex`, and `orca` invocation uses Wave-1 safe absolute-`PATH` resolution (`resolve_binary_in_path` / `resolve_binary_with_fallbacks`) and `scrub_sensitive_env` to avoid CWD hijacking and leaking `AGY_SWITCH_KEY_HEX` / OAuth secrets.
- **Shell/argument safety:** `--orca-terminal` restricts handles to `[A-Za-z0-9_-]`, `--conversation` rejects empty/control characters, and Orca shell reload strings additionally restrict IDs to `[A-Za-z0-9._:@/-]`.
- **Backward compatibility:** Existing `switch`/`best`/`next` JSON fields remain unchanged; `live_switch` is an additive optional field (`skip_serializing_if = "Option::is_none"`). No existing CLI flags or behaviors were removed.
- **No live mutations:** All tests use `MockServerReloader`, `MockOrcaClient`, and isolated temp dirs; real user credentials and Orca panes were never modified.
