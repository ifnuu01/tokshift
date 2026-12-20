# TKT-745-32 — Live Conversation Switching (`agy server`, `--resume`, Opt-In Orca Reload)

- **Priority:** P1 (Feature Request)
- **Base Branch:** `dev` (after Wave 1 merges!)
- **Worktree / Branch:** `ticket-32-live-conversation-switch`
- **Wave:** Wave 2 (parallel with `TKT-529-30`)
- **Depends On:** `TKT-418-29`, `TKT-634-31`

## Problem Statement
When a user switches accounts in a terminal, an already-running `agy.exe` (or `claude` / `codex`) keeps its old OAuth token in RAM, forcing the user to manually type `/exit` and `agy -c` to resume the conversation on the new account. No external tool can or should patch another process's RAM, so this ticket implements all three **sanctioned, official** mechanisms so account switching keeps the user in their conversation seamlessly without manual resume steps:
1. **Mode 1 (`agy server` shared-server reload):** Restart `agy server` when active so conversations stay alive while credentials reload.
2. **Mode 2 (Seamless auto-resume & wrapper):** `switch`/`best`/`next --resume [--conversation <ID>]` and `agy-switch run [-- <ARGS>...]` automatically launch the provider's native resume command in-place.
3. **Mode 3 (Opt-in Orca-aware live pane reload):** `--reload-orca [--orca-terminal <HANDLE>]` and TUI action `l` (with confirmation) send `/exit` + resume command to a targeted interactive Orca pane while strictly excluding worker/orchestrator panes.

## Owned Files (Blast Radius)
- **NEW:** `src/core/live_switch.rs`
- **NEW:** `src/infra/orca.rs`
- **NEW:** `tests/live_switch.rs`
- Wiring (minimal, additive edits only):
  - `src/core/mod.rs`
  - `src/infra/mod.rs`
  - `src/cli/mod.rs` (add `--no-reload-server`, `--resume`, `--conversation`, `--reload-orca`, `--orca-terminal` on `Switch`/`Best`/`Next`, plus `Command::Run`)
  - `src/cli/commands.rs` (invoke live-switch coordinator after successful switch + `cmd_run`)
  - `src/cli/output.rs` (include optional `live_switch` metadata in JSON/text output)
  - `src/cli/tui_bridge.rs`, `src/tui/app.rs`, `src/tui/events.rs`, `src/tui/ui.rs` (minimal opt-in `l` Orca reload action with confirmation prompt)

## Detailed Requirements

### 1. Mode 1 — `agy server` Shared-Server Reload (`src/core/live_switch.rs`)
- Define `ServerStatus` (`Inactive`, `Active { active_turns: Option<usize> }`, `Unknown(String)`) and `ServerReloader` trait (mockable for unit tests).
- Implement `AgyServerReloader` using `crate::infra::fs::{resolve_binary_with_fallbacks, scrub_sensitive_env}` (merged in Wave 1 `TKT-634-31` — zero CWD hijack, zero leaked secrets!).
- After a successful `agy` account switch (`switch`, `best`, `next`), unless `--no-reload-server` is passed:
  1. Query `agy server status`.
  2. If `Inactive`, skip silently and record `ServerReloadOutcome::SkippedInactive`.
  3. If `Active`, run `agy server restart --wait` (or `--force` when user passed `--force`). Record `ServerReloadOutcome::Reloaded { forced }`.
  4. Never fail the already-committed credential switch if server restart fails — record `ServerReloadOutcome::Failed(msg)` and emit a clear warning on stderr + JSON field.

### 2. Mode 2 — Seamless Auto-Resume (`--resume`, `--conversation`, `agy-switch run`)
- Add flags to `switch`, `best`, and `next`:
  - `--resume` (bool): after swapping credentials, launch the provider's native resume command in-place inheriting stdin/stdout/stderr and propagating its exit code.
  - `--conversation <ID>` (`Option<String>`): optional explicit conversation/session ID to resume (validate non-empty and reject control chars).
  - `--no-reload-server` (bool): skip automatic `agy server restart`.
- Add `Command::Run { args: Vec<String> }` (`agy-switch run [-- <ARGS>...]`) that launches the active provider CLI (or forwards explicit args after `--`) with scrubbed env and PATH-safe binary resolution.
- Pure helper `build_resume_command(provider: ProviderKind, conversation_id: Option<&str>) -> Vec<String>`:
  - `agy`: `["-c"]` or `["--conversation", id]`
  - `claude`: `["--continue"]` or `["--resume", id]`
  - `codex`: `["resume", "--last"]` or `["resume", id]`
- Spawn resolved binary via `std::process::Command` with `scrub_sensitive_env`, inherited stdio, and propagate child exit code cleanly.

### 3. Mode 3 — Opt-In Orca-Aware Live Pane Reload (`src/infra/orca.rs`, `src/core/live_switch.rs`, TUI `l`)
- Define `OrcaTerminal` struct and mockable `OrcaClient` trait (`list_terminals`, `send_command`).
- Implement `CliOrcaClient` using `resolve_binary_in_path("orca")` and `scrub_sensitive_env`:
  - `orca terminal list --json`: strip leading UTF-8 BOM (`\u{FEFF}`) before parsing JSON!
  - `orca terminal send --terminal <HANDLE> --text <TEXT> --enter --json`.
- Add `--reload-orca` (bool) and `--orca-terminal <HANDLE>` (`Option<String>`) flags on `switch`, `best`, `next`.
- **Strict Safety Guardrail (`is_safe_interactive_target`):**
  - When auto-selecting panes (when `--orca-terminal` is omitted), **STRICTLY EXCLUDE**:
    - The caller's own terminal (`ORCA_TERMINAL_HANDLE` env var).
    - Any terminal whose title, role, or metadata suggests an orchestration/worker/coordinator agent (case-insensitive check for `worker`, `orchestrat`, `subagent`, `dispatch`, `ticket-`) or non-interactive state.
    - Prefer panes matching the current workspace path/worktree.
  - If multiple ambiguous candidate panes remain, do NOT blindly send `/exit` to all of them — return a clear error listing candidate handles so the user passes `--orca-terminal <HANDLE>`.
  - Validate `--orca-terminal` handle contains only safe characters (`[A-Za-z0-9_-]`) before calling `orca`.
- Reload sequence for a confirmed target pane:
  1. Send `/exit` + Enter.
  2. Wait brief configurable delay (default `600ms`, `0ms` in tests).
  3. Send the provider resume command (`agy -c` / `claude --continue` / `codex resume --last`, joined safely) + Enter.
- TUI integration: add opt-in shortcut `l` with an explicit confirmation prompt before reloading a selected Orca pane (never auto-reload on keypress without confirmation!).

### 4. Tests (`tests/live_switch.rs`)
Cover all 3 modes using mock `ServerReloader` and mock `OrcaClient` (ZERO live terminal calls, ZERO real credential mutations):
- Server `Inactive` -> skipped cleanly.
- Server `Active` -> `--wait` default vs `--force`.
- `--no-reload-server` -> never queries or restarts server.
- Server restart failure -> credential switch stays `Ok` with warning outcome.
- `build_resume_command` for `agy`, `claude`, `codex` with and without `--conversation`.
- `--conversation` rejects empty / control characters.
- Orca JSON BOM stripping (`"\u{FEFF}{...}"`).
- `is_safe_interactive_target` excludes caller handle (`ORCA_TERMINAL_HANDLE`), `worker`, `orchestrator`, `ticket-*`, and prefers interactive pane in same workspace.
- Ambiguous multiple Orca panes error cleanly listing handles.
- Confirmed Orca reload sends exact sequence: `/exit` -> delay -> resume command.
- Invalid `--orca-terminal` handle rejected.

## Acceptance Criteria & Verification
- `cargo fmt --all -- --check` exits 0
- `cargo clippy --all-targets --all-features -- -D warnings` exits 0
- `cargo test --all-features` passes
- Write `tickets/TKT-745-32-live-conversation-switching/penjelasan.md` and mirror to `REVIEW_TKT-745-32.md`.
- Commit cleanly on `ticket-32-live-conversation-switch` and report `worker_done` (never touch `main` or real user credentials/terminals).
