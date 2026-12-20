# TKT-418-29 — P0 Runtime, Windows Keyring, Nested AGY Format & Provider Fixes

- **Priority:** P0 (Critical Runtime Blocker)
- **Base Branch:** `dev`
- **Worktree / Branch:** `ticket-29-p0-runtime-fixes`
- **Wave:** Wave 1 (parallel with `TKT-634-31`)
- **Depends On:** `TKT-963-28` (merged into `dev`)

## Problem Statement
The post-review deep code & security audit found critical P0 runtime defects that unit tests missed because unit tests mocked OS keyring and native credential payloads:
1. Windows keyring `TargetName` mismatch and UTF-16LE encoding break `agy.exe` credential interoperability.
2. `AgyKeyringStore` reads/writes flat JSON instead of `agy.exe`'s nested `{ "token": { ... }, "auth_method", "id_token" }` structure, leaking `token` into unredacted `extra["token"]` and logging `agy.exe` out on write.
3. `SessionManager::switch_to` does not block `TokenHealth::NeedsReauth` even when `--force` is false, and aborts `ExpiringSoon` accounts lacking a `refresh_token` even while unexpired.
4. `NoopClaudeRefresher` / `NoopCodexRefresher` return `RefreshError::Transient`, causing every switch to an expired Claude/Codex OAuth account to abort even though native CLIs refresh on launch.
5. No CLI enrollment/capture path exists for Claude/Codex OAuth sessions, and Codex API keys hardcode ID `"codex-api-key"` while leaving `account_id: None`.
6. Claude `write_active` overwrites `oauthAccount` in `~/.claude.json` (destroying `accountUuid`/`organizationUuid`) without file locking.
7. OAuth callback server hangs indefinitely on Slowloris connections (missing read timeout), aborts on `/favicon.ico` (single-connection accept), skips `GET`/`/callback`/`Host` validation, omits CSP/`X-Frame-Options`/`Referrer-Policy` headers, skips URL scheme validation before `open::that`, and breaks `--browser none`.
8. Secret-bearing `Debug` output (`CredentialEnvelope.extra`) and raw `serde_json::Error` messages can leak tokens.

## Owned Files (Blast Radius)
- `src/providers/agy.rs`
- `src/providers/claude.rs`
- `src/providers/codex.rs`
- `src/core/model.rs`
- `src/core/session.rs`
- `src/cli/commands.rs` (ONLY provider-add / capture / Codex API key / `cmd_next` helpers and `Noop*Refresher` impls — do NOT touch `update`, `guard`, `sync`, or `tui_bridge`)
- New/updated tests under `tests/` and module unit tests in the owned files above

**DO NOT EDIT** (owned by Wave 1 sibling `TKT-634-31`):
- `Cargo.toml`, `Cargo.lock`
- `src/infra/crypto.rs`, `src/infra/http.rs`, `src/infra/fs.rs`
- `src/core/vault.rs`, `src/core/update.rs`
- `.github/workflows/*`, `scripts/package-npm.mjs`, `npm/*`

## Detailed Requirements

### 1. P0-1 — Windows Keyring `TargetName` & Raw UTF-8 Bytes (`src/providers/agy.rs`)
- In `AgyKeyringStore`, on `#[cfg(windows)]` construct `keyring::Entry::new_with_target("gemini:antigravity", "gemini:antigravity", "antigravity")` and read/write raw **UTF-8 bytes** via `get_secret()` / `set_secret(encoded.as_bytes())` (matching `agy.exe` and legacy `wincred.go`, avoiding UTF-16LE 2x bloat and the 2560-byte Win32 CredMan blob limit).
- On `#[cfg(not(windows))]`, use `Entry::new("gemini:antigravity", "antigravity")` with raw UTF-8 `get_secret()` / `set_secret(encoded.as_bytes())` (or UTF-8 string fallback on read if legacy entry exists).
- Verify `keyring` 3.6.3 API semantics. If `keyring` on Windows cannot store/read raw UTF-8 under exact target `"gemini:antigravity"`, document why and implement a clean isolated fallback (without violating `unsafe_code = "deny"` unless scoped with `#[allow(unsafe_code)]` + `// SAFETY:`; prefer pure `keyring::Entry::new_with_target` + `get_secret`/`set_secret`).
- Add regression tests verifying UTF-8 roundtrip and target-name construction logic.

### 2. P0-2 — Lossless Nested `agy` JSON Schema (`src/providers/agy.rs`)
- Implement `parse_agy_keyring_json(raw: &str)` and `serialize_agy_keyring_json(env: &CredentialEnvelope)`:
  - Canonical `agy.exe` schema:
    ```json
    {
      "token": {
        "access_token": "...",
        "token_type": "Bearer",
        "refresh_token": "...",
        "expiry": "2026-12-20T..."
      },
      "auth_method": "oauth",
      "id_token": "..."
    }
    ```
  - Preserve unknown fields under `token` (e.g., via structured non-secret metadata or a dedicated redacted container) and unknown root fields in `extra`, **never** placing `"token"` (or raw access/refresh/id tokens) into `CredentialEnvelope.extra`.
  - Support reading flat legacy JSON as fallback during `parse_agy_keyring_json`, while **always** serializing canonical nested JSON for `agy`.
  - Add round-trip unit tests covering nested format, unknown root & `token` fields, missing optional fields, and flat legacy fallback.

### 3. P0-3 & P0-4 — `NeedsReauth` Guard & `RefreshError::Unsupported` (`src/core/session.rs`, `src/providers/claude.rs`, `src/providers/codex.rs`, `src/cli/commands.rs`)
- Add `RefreshError::Unsupported(String)` to `RefreshError` in `src/core/session.rs`.
- In `SessionManager::switch_to`:
  - When `health == TokenHealth::NeedsReauth` and `!options.force`, return `Err(AppError::AuthRequired(...))` (never overwrite a healthy active session with a dead token unless `--force` is explicit).
  - When `health == TokenHealth::ExpiringSoon` and `credential.refresh_token` is absent/empty, do NOT call the refresher and abort — allow switching with a warning if the access token is still unexpired.
  - When the refresher returns `Err(RefreshError::Unsupported(_))`:
    - If `credential.refresh_token` is present (non-empty), **allow the switch with a warning** (native CLI refreshes on launch).
    - If there is neither a valid unexpired access token nor a `refresh_token`, block unless `options.force` is true.
- Update `NoopClaudeRefresher` and `NoopCodexRefresher` to return `RefreshError::Unsupported(...)` instead of `RefreshError::Transient(...)`.
- Add unit tests in `tests/` or `src/core/session.rs` covering every branch: `NeedsReauth` blocked vs forced, `ExpiringSoon` without `refresh_token`, `Unsupported` with `refresh_token`, `Unsupported` without `refresh_token`.

### 4. P0-5 — Claude/Codex Enrollment & Multiple Codex API Keys (`src/cli/commands.rs`, `src/providers/codex.rs`)
- Allow `agy-switch --provider claude add` and `agy-switch --provider codex add` (when no `--token` is passed) to snapshot/import the currently logged-in native session from `ClaudeCredentialStore` / `CodexCredentialStore` into the vault.
- For Codex API key addition (`cmd_add_codex_api_key`): stop hardcoding `"codex-api-key"` which overwrites prior keys. Accept an optional label (or derive a deterministic unique ID such as `codex-api-<short-sha256-prefix>` of the API key / label; ensure no secret characters appear in the ID!).
- In `src/providers/codex.rs::parse_api_key_object`, populate `account_id` deterministically (matching the vault ID convention or derived non-secret key fingerprint) so `status` accurately detects the active Codex API key account.

### 5. P1-3 — Preserve Claude `oauthAccount` + Sidecar File Lock (`src/providers/claude.rs`)
- In `ClaudeCredentialStore::write_active`, read existing `~/.claude.json` and **merge** `emailAddress` into the existing `oauthAccount` JSON object (preserving `accountUuid`, `organizationUuid`, roles, and any unknown fields). Only create a new object if `oauthAccount` is missing or not an object.
- Acquire a sidecar `FileLock` (via `crate::infra::fs::FileLock`) around read-modify-write of `.credentials.json` and `.claude.json` to prevent concurrent `watch` + `switch` clobbering `mcpOAuth` or settings.

### 6. P1-6, HIGH-2, MED-5 (URL scheme), MED-6 — Hardened OAuth Callback & Browser Login (`src/providers/agy.rs`, `src/cli/commands.rs`)
- Rewrite `await_oauth_callback` in `src/providers/agy.rs`:
  - Maintain a single overall `Instant` deadline across a `listener.accept()` loop.
  - Wrap each accepted connection's read loop (reading until `\r\n\r\n` or `MAX_CALLBACK_REQUEST_BYTES`) in a short per-connection timeout (5 seconds) to prevent Slowloris hangs.
  - Strictly validate: HTTP method is `GET`, request target starts with `/callback` (with `?` or end-of-target), and `Host` header equals `127.0.0.1:<port>` (or `[::1]:<port>` if bound there — reject foreign hosts to prevent DNS rebinding).
  - For `/favicon.ico`, non-`/callback` paths, bad method/host, or mismatched `state`, respond with `404`/`403`/`400` and **continue looping** until overall timeout rather than aborting login.
- Add defense-in-depth headers to `send_html_response`:
  - `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
  (Keep existing `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and HTML escaping.)
- Validate `url.scheme()` in `build_auth_url` and immediately prior to `open::that`: allow only `"https"` (or `"http"` strictly for loopback `127.0.0.1`/`localhost` in tests).
- Fix `--browser none` so it prints the OAuth URL cleanly without calling `open::that` and waits for the loopback callback. Always print the OAuth URL as fallback in `browser_login`.
- In `cmd_add --token` for `agy`, add `fetch_userinfo` fallback when `id_token` is absent and call `ensure_default_auth_method`.

### 7. MED-3, P2-5, P2-7 — Redaction, `cmd_next`, JWT Hardening
- Implement custom `std::fmt::Debug` on `CredentialEnvelope` (`src/core/model.rs`) printing only `extra.keys()` (never values).
- Format `serde_json` parse errors on credential payloads in `src/providers/agy.rs` and `src/providers/claude.rs` using only `err.line()` and `err.column()` (never echoing `{err}` which can include raw token strings on `invalid_type`).
- In `cmd_next` (`src/cli/commands.rs`), skip `TokenHealth::NeedsReauth` accounts and short-circuit cleanly for a 1-account vault.
- In `src/providers/codex.rs`, prefer `access_token`'s `exp` claim over `id_token`'s `exp` when both exist.
- In `src/providers/agy.rs`, assert JWT strings have exactly 3 dot-separated segments before decoding payload.

## Acceptance Criteria & Verification
- `cargo fmt --all -- --check` exits 0
- `cargo clippy --all-targets --all-features -- -D warnings` exits 0
- `cargo test --all-features` passes (including new tests for nested AGY JSON, Windows keyring target/UTF-8, `NeedsReauth` guard, `RefreshError::Unsupported`, Claude `oauthAccount` merge, Codex multi-API-key IDs, OAuth `/favicon.ico` + Slowloris timeout + `Host` check + CSP headers, URL scheme validation, and `CredentialEnvelope` `Debug` redaction).
- Write `tickets/TKT-418-29-p0-runtime-keyring-provider-fixes/penjelasan.md` and mirror to `REVIEW_TKT-418-29.md`.
- Commit cleanly on `ticket-29-p0-runtime-fixes` and report `worker_done` (never touch `main` or real user credentials).
