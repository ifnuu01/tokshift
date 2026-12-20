# TKT-845-26: Claude Code Provider (`claude`) Multi-Account Switcher

## 📌 Feature Overview
Implemented the Phase 2 **Claude Code (`claude`)** provider in [`src/providers/claude.rs`](file:///C:/Users/rivol/orca/workspaces/Script/ticket-26-claude-provider/src/providers/claude.rs), registered it in [`src/providers/mod.rs`](file:///C:/Users/rivol/orca/workspaces/Script/ticket-26-claude-provider/src/providers/mod.rs), and verified it with 9 isolated `tempdir` integration tests in [`tests/claude_provider.rs`](file:///C:/Users/rivol/orca/workspaces/Script/ticket-26-claude-provider/tests/claude_provider.rs).

- `ClaudeProvider` implements `AccountProvider` (`ProviderKind::Claude`, `"Claude Code"`, `QuotaSupport::ExperimentalApi`, `OAuthSupport::Supported`, `IdeSyncSupport::Unsupported`).
- `ClaudeCredentialStore` implements `CredentialStore` with:
  - `default_paths()` targeting `~/.claude/.credentials.json` + `~/.claude.json` on Windows/Linux, and macOS Keychain (`service = "Claude Code-credentials"`) + `~/.claude.json` on macOS.
  - `with_paths(creds_path, claude_json_path)` for 100%-isolated testing.
  - Lossless `.credentials.json` handling: preserves `mcpOAuth` and all unknown top-level sibling keys, replaces only `claudeAiOauth` from the target account's `CredentialEnvelope` (preserving each account's own unknown subkeys in `envelope.extra` without leaking fields across accounts), and writes atomically via `infra::fs::write_atomic` (unique sibling temp file, `sync_all`, `0600` on Unix).
  - Safe `.claude.json` metadata handling: `read_oauth_account()` and `sync_oauth_account()` preserve all `projects`, `mcpServers`, and other settings untouched; corrupt `.claude.json` returns `Err` without ever overwriting the file; missing `.claude.json` is a safe no-op.
  - Capture-Before-Switch attribution fix inside `write_active`: validates `.claude.json` (if present) before mutating `.credentials.json` and updates `oauthAccount.emailAddress` to match the newly activated account so subsequent switches never attribute the wrong account's rotated `refreshToken`.
- `NoopClaudeRefresher` provides a safe `TokenRefresher` fallback compatible with `SessionManager`.
- `ClaudeQuotaStatus` models `Available(QuotaReport)` / `Unavailable { reason }` honestly for `ExperimentalApi`.

## 🔍 Changes Breakdown
- **`src/providers/claude.rs`** (new): `ClaudeProvider`, `ClaudeCredentialStore`, `NoopClaudeRefresher`, `ClaudeQuotaStatus`, lossless JSON helpers.
- **`src/providers/mod.rs`** (+1 line): added `pub mod claude;`.
- **`tests/claude_provider.rs`** (new): 9 isolated integration tests covering capability metadata, A → B → A lossless switching (top-level `mcpOAuth` & unknown keys + no cross-account `rateLimitTier` leakage), Capture-Before-Switch rotated `refreshToken` & newer `expiresAt` preservation, corrupt `.credentials.json` / `.claude.json` safety, missing `.claude.json` no-op, `sync_oauth_account` preservation of `projects`/`mcpServers`, `ProviderKind::Claude` vs `Agy` vault isolation, `Debug` secret redaction, and wrong-provider rejection.

## 💡 Architectural Rationale ("The Why")
1. **Replace `claudeAiOauth` from target envelope rather than merging into the previous account's object:** Each account's unknown `claudeAiOauth` subkeys (like `scopes`, `subscriptionType`, `rateLimitTier`) are captured into `envelope.extra` on read. Replacing `claudeAiOauth` solely from the target account's envelope guarantees zero cross-account field leakage (e.g., A's `rateLimitTier` leaking onto B) while keeping every top-level sibling key (`mcpOAuth`, future keys) completely untouched.
2. **Validate `.claude.json` before writing `.credentials.json` and keep `oauthAccount.emailAddress` aligned on `write_active`:** During initial test runs, switching A → B without updating `oauthAccount.emailAddress` caused the subsequent B → A Capture-Before-Switch to read Bob's tokens under Alice's email and overwrite Alice's vault record. Checking `.claude.json` up front and updating `oauthAccount.emailAddress` atomically prevents both corrupt-file overwrites and cross-account token corruption.
3. **Reuse `infra::fs::write_atomic` and `InMemoryKeyProvider`:** Zero duplicated atomic-write logic and zero new dependencies in `Cargo.toml`.

## 🧪 Testing & Verification Evidence
- `cargo fmt --all -- --check`: **passed** (exit code 0).
- `cargo clippy --all-targets --all-features -- -D warnings`: **passed** (0 warnings).
- `cargo test --all-features`: **passed** (97 passed, 0 failed, 0 ignored):
  - `lib` unit tests: 35 passed
  - `agy_provider`: 11 passed
  - `claude_provider`: 9 passed
  - `cli`: 10 passed
  - `quota_guard`: 11 passed
  - `tui_state`: 11 passed
  - `vault_session`: 10 passed
- `bash C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`: script file not present in this environment (exit code 1).

## 💡 Improvements & Gaps Identified
- **CLI wiring (`--provider claude`):** Intentionally deferred out of this ticket's strict seam so parallel tickets do not conflict. Once merged, `src/cli/commands.rs` can wire `ClaudeProvider`, `ClaudeCredentialStore::default_paths()`, and `NoopClaudeRefresher` into the CLI/TUI switcher.
- **Token refresh endpoint:** `NoopClaudeRefresher` safely prevents silent overwrites with expired tokens and preserves rotating `refreshToken` values via Capture-Before-Switch. A real OAuth refresh client can be swapped in behind `TokenRefresher` in a follow-up ticket once Anthropic's public/supported refresh contract is verified.
- **Schema evolution note:** On `claudeAiOauth`, `expiresAt` is handled as an integer millisecond Unix epoch. Any non-integer or out-of-range value returns a clean `AppError::InvalidInput` rather than panicking.

## 🛡️ Security & Breaking Changes Check
- Zero `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`, `dbg!`, or `unsafe` in production code.
- `accessToken` and `refreshToken` are stored inside `secrecy::SecretString` and redacted as `[REDACTED]` in `Debug` output.
- Zero tests or manual commands touched the user's real `~/.claude` or `~/.claude.json`.
- Zero changes to `Cargo.toml`, `Cargo.lock`, `src/providers/agy.rs`, `src/providers/codex.rs`, `src/cli/*`, `src/tui/*`, `npm/`, or legacy Go files.
