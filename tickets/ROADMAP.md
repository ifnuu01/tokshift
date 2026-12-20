# agy-switch v3 (Rust Rewrite) — Ticket Roadmap

> **Base Branch:** `dev` (branched from `main@c9d771a`)  
> **Architecture Reference:** [V3_RUST_REWRITE_ANALYSIS.md](../docs/V3_RUST_REWRITE_ANALYSIS.md)  
> **Engineering Standard:** `rust-craft` (`edition = "2024"`, MSRV `1.85`, zero-panic, strict clippy)

---

## Overview Table

| # | Ticket Folder | Title | Phase | Priority | Depends On | Branch / Worktree | Status |
| :- | :--- | :--- | :---: | :---: | :--- | :--- | :---: |
| 19 | `TKT-104-19-rust-workspace-core-foundation` | Rust Project Scaffold, Lints & Core Domain Types | MVP | P0 | — | `ticket-19-rust-foundation` | DONE |
| 20 | `TKT-219-20-cross-platform-vault-and-anti-logout-session` | Cross-Platform AES-GCM Vault & Anti-Logout Session Manager | MVP | P0 | 19 | `ticket-20-vault-anti-logout` | DONE |
| 21 | `TKT-337-21-agy-provider-oauth-and-ide-sync` | Antigravity Provider, PKCE OAuth & Bundled SQLite IDE Sync | MVP | P0 | 19, 20 | `ticket-21-agy-provider` | DONE |
| 22 | `TKT-452-22-dynamic-quota-engine-scoring-and-guard` | Dynamic Quota Engine, Adaptive Scoring, Guard & Watcher | MVP | P1 | 19, 20, 21 | `ticket-22-dynamic-quota-guard` | DONE |
| 23 | `TKT-568-23-cli-commands-and-json-contract` | `clap` CLI Subcommands, Exit Codes & Backward-Compatible JSON | MVP | P1 | 20, 21, 22 | `ticket-23-cli-json-contract` | DONE |
| 24 | `TKT-684-24-ratatui-tui-ux-redesign` | `ratatui` Cross-Platform TUI Redesign & Session-Safe Refresh | MVP | P1 | 20, 21, 22 | `ticket-24-ratatui-tui` | DONE |
| 25 | `TKT-791-25-npm-cross-platform-packaging-and-ci` | `npm` Optional-Deps Packaging, GitHub Actions CI & Docs | MVP | P1 | 23, 24 | `ticket-25-npm-packaging-ci` | DONE |
| 26 | `TKT-845-26-claude-code-provider` | Claude Code Provider (`claude`) Multi-Account Switcher | Phase 2 | P2 | 20, 23, 24 | `ticket-26-claude-provider` | DONE |
| 27 | `TKT-912-27-openai-codex-provider` | OpenAI Codex Provider (`codex`) Multi-Account Switcher | Phase 2 | P2 | 20, 23, 24 | `ticket-27-codex-provider` | DONE |
| 28 | `TKT-963-28-update-check-command` | `agy-switch update` Command & Cached 24h Release Notifier | Phase 3 | P1 | 25 | `ticket-28-update-check` | DONE |
| 29 | `TKT-418-29-p0-runtime-keyring-provider-fixes` | P0 Runtime, Windows Keyring, Nested AGY Format & Provider Fixes | Audit Fix | P0 | 28 | `ticket-29-p0-runtime-fixes` | DONE |
| 31 | `TKT-634-31-security-hardening-audit-remediation` | Security Hardening & Audit Remediation (HTTP, Vault, DPAPI, CI, npm) | Audit Fix | P0 | 28 | `ticket-31-security-hardening` | DONE |
| 30 | `TKT-529-30-p1-core-ide-sync-tui-reliability` | P1/P2 Core, IDE Sync, Subprocess Safety & TUI Reliability | Audit Fix | P1 | 29, 31 | `ticket-30-p1-core-ide-tui` | TODO |
| 32 | `TKT-745-32-live-conversation-switching` | Live Conversation Switching (`agy server`, `--resume`, Orca Reload) | Feature | P1 | 29, 31 | `ticket-32-live-conversation-switch` | TODO |

---

## Dependency DAG

```mermaid
flowchart LR
    T19["TKT-19 Foundation & Core"] --> T20["TKT-20 Vault & Anti-Logout"]
    T19 --> T21["TKT-21 AGY Provider & OAuth"]
    T20 --> T21
    T20 --> T22["TKT-22 Dynamic Quota & Guard"]
    T21 --> T22
    T22 --> T23["TKT-23 CLI & JSON Contract"]
    T22 --> T24["TKT-24 Ratatui TUI"]
    T23 --> T25["TKT-25 npm Packaging & CI"]
    T24 --> T25
    T23 -.-> T26["TKT-26 Claude Provider (P2)"]
    T24 -.-> T26
    T23 -.-> T27["TKT-27 Codex Provider (P2)"]
    T24 -.-> T27
```

**Parallel Execution Opportunities:**
- Once **TKT-19** merges into `dev`, **TKT-20** starts immediately.
- Once **TKT-22** merges into `dev`, **TKT-23 (CLI)** and **TKT-24 (TUI)** can run in parallel in separate Orca child worktrees.
- After **TKT-25** merges into `dev`, **TKT-26 (Claude)** and **TKT-27 (Codex)** can run in parallel.

---

## Branch & Merge Workflow

1. Every ticket is executed inside its own **Orca child worktree** branched from `dev` (never `main`).
2. Only **`agy`** workers are dispatched per repository rules.
3. On ticket completion, each worker writes:
   - `tickets/<TICKET_FOLDER>/penjelasan.md`
   - Quality gate evidence from `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test`, and `bash C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`.
4. Merge ticket branch → `dev`, transition board card to `completed`.
5. Merge `dev` → `main` only after MVP (`TKT-19`..`TKT-25`) passes end-to-end verification.

---

## Legacy Go Files Safety Note

During the v3 rewrite on `dev`, legacy Go source files (`*.go`, `go.mod`, `build.bat`, `agy-switch.exe`) remain untouched in the repository until Ticket 25 is merged and parity is verified. This guarantees instant fallback and zero disruption to existing `agy-ide-switch` tests.
