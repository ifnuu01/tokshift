# TKT-684-24: ratatui Cross-Platform TUI Redesign & Session-Safe Refresh

## Feature Overview
Implemented the cross-platform `ratatui` 0.30 TUI module under `src/tui/` using `ratatui::crossterm` (no separate `crossterm` crate, no Windows `msvcrt.dll`/`kernel32.dll` syscalls). The redesign separates pure state (`app.rs`), keyboard mapping (`events.rs`), and pure rendering (`ui.rs`) from the bounded async terminal loop (`mod.rs`), with a dynamic quota inspector that renders every `QuotaGroup` and `QuotaBucket` present in a `QuotaReport` without hardcoded model labels.

## Changes Breakdown
- `Cargo.toml`, `Cargo.lock`: Added `ratatui = "0.30"` only (using the re-exported `ratatui::crossterm`).
- `src/lib.rs`: Exported `pub mod tui;`.
- `src/tui/app.rs`: Pure state machine with `TuiOptions`, `AccountView`, `InputMode`, `Banner` (`BANNER_DURATION = 4s`), `BannerSeverity`, `BgCommand`, `BgEvent`, `Action`, and `App` (`filtered_indices`, `selected_account`, `handle_action`, `apply_event`, `tick`).
- `src/tui/events.rs`: Keyboard event translator strictly filtering `key.kind == KeyEventKind::Press` so Windows release/repeat events never double-fire.
- `src/tui/ui.rs`: Pure renderer with Tokyo Night / Zinc palette, `no_color` and `ascii` support, responsive layout (`>= 90` cols 2-pane split, `< 90` cols stacked), dynamic quota inspector with progress bars + `format_countdown`, honest empty/no-quota/stale states, inline `/` filter bar, `[y/N]` delete confirmation bar, global refresh modal when `agy` PIDs are running, `?` help modal, and `render_buffer_snapshot` backed by `TestBackend`.
- `src/tui/mod.rs`: Bounded `tokio::sync::mpsc::channel(64)` channel helper (`bg_channels`), `run_tui` with guaranteed `ratatui::restore()` on every exit path, non-blocking event polling via `tokio::select!`, and session-safe startup that auto-refreshes only the active account.
- `tests/tui_state.rs`: 11 `TestBackend` integration tests covering wide/narrow/tiny renders, empty vault, missing quota, dynamic 2-group (no Argon) & 3-group (`"Quantum Models"`) rendering, `/` filter + `Esc`, `[y/N]` delete confirm, global refresh confirmation modal with running PIDs, `?` help overlay, `KeyEventKind::Release`/`Repeat` filtering, `NeedsReauth` switch banner, and `ascii`/`no_color` + banner expiry.

## Architectural Rationale ("The Why") & Rust Learning Notes
- **Pure `App` / `draw` / `map_key_event` separation:** Keeping I/O and mutations out of `ui.rs` makes every visual state directly testable with `TestBackend` without spawning a real terminal.
- **Exhaustive `match` on our own enums (`InputMode`, `Action`, `BgEvent`):** Avoiding `_ =>` wildcards lets the compiler point directly to every handler that must be updated if a mode or event variant is added later.
- **Zero-cast progress bar fill calculation:** Using a slot-threshold filter over `0..bar_slots` avoids `f64 as u64` truncation casts that clippy pedantic (`cast_possible_truncation`, `cast_sign_loss`) flags.
- **Always-restored terminal lifecycle:** `run_tui` captures `let result = run_loop(...).await; ratatui::restore(); result;` so even an error exit leaves the shell clean rather than stuck in raw mode.
- **Session-safe startup:** Only `BgCommand::RefreshActive` is sent when the TUI opens and an active account exists; global refresh (`R`) requires explicit confirmation whenever `running_agy_pids` is non-empty.

## Improvements & Gaps Identified
- **Provider tab bar:** Rendered the active provider label (`[agy]`) in the header without dead `[claude]`/`[codex]` controls, keeping the interface aligned with anti-slop principles until Phase 2 providers are wired.
- **File size note:** `app.rs` (567 lines) and `ui.rs` (649 lines) grew slightly past ~500 lines after `rustfmt` expansion; they are cohesive and clean, and could optionally be split (`ui/modals.rs`, `ui/inspector.rs`) in a follow-up if more overlays are added.
- **CLI wiring seam:** Because parallel ticket `TKT-568-23` owns `src/main.rs` and `src/cli/*`, `src/tui/mod.rs` exposes clean `bg_channels()` and `run_tui(...)` entry points ready to be connected once both branches merge.

## Testing & Verification Evidence
- `cargo fmt --all -- --check`: PASSED
- `cargo clippy --all-targets --all-features -- -D warnings`: PASSED (0 warnings)
- `cargo test --all-features`: PASSED (76 passed, 0 failed)
  - `agy-switch` lib unit tests: 33 passed
  - `tests/agy_provider.rs`: 11 passed
  - `tests/quota_guard.rs`: 11 passed
  - `tests/tui_state.rs`: 11 passed
  - `tests/vault_session.rs`: 10 passed
- `C:\Program Files\Git\bin\bash.exe C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`: PASSED (`All checks passed.`)

## Security & Zero-Suppression Check
- Zero `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or `dbg!()` in production `src/tui/` code.
- Zero `#[allow(...)]` suppressions in `src/tui/`. Only `tests/tui_state.rs` carries the standard test-code allow attribute with `reason = "test code"`.
- Zero `unsafe` code, zero credential logging, zero hardcoded model names (`"Argon"`, `"Gemini 5-Hour"`, `"Claude 5h"` absent from `src/tui/`).
- Strictly respected parallel branch seams (`src/main.rs`, `src/cli/*`, `src/core/*`, `src/providers/*`, `src/infra/*`, and legacy Go files untouched).
