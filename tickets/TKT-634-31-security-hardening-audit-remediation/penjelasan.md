# TKT-634-31 — Security Hardening & Audit Remediation

## 📌 Feature Overview
Remediated the High, Medium, and Low security audit findings on `dev` across HTTP transport, AES-256-GCM cryptography and Windows DPAPI FFI hygiene, encrypted Vault v3 migration and integrity checks, file I/O and subprocess safety helpers (including shared Wave-2 binary resolution and env scrubbing), update-check URL validation and version freshness, CI/release supply-chain SHA pinning, and npm packaging validation.

All changes remain strictly within the assigned blast radius on branch `ticket-31-security-hardening`. No unowned modules (`src/providers/*`, `src/core/model.rs`, `src/core/session.rs`, `src/cli/*`, `src/tui/*`, `src/infra/ide_sqlite.rs`) were modified.

## 🔍 Changes Breakdown
- **`Cargo.toml` / `Cargo.lock` (+2 / +2 lines):** Promoted `subtle = "2"` and `zeroize = { version = "1", features = ["derive"] }` from transitive dependencies already present in `Cargo.lock` to direct dependencies.
- **`src/infra/http.rs` (+117 / -13 lines):**
  - Disabled automatic HTTP redirects (`reqwest::redirect::Policy::none()`) in `HttpClient::new()` to prevent `307`/`308` POST redirects from leaking `client_secret` / `refresh_token`.
  - Replaced `resp.bytes().await` in `read_bounded_text` with streaming `resp.chunk().await` enforcing `MAX_RESPONSE_BYTES` incrementally via `saturating_add`.
  - Routed chunk-read errors through `describe_reqwest_error` so full URLs and query strings never leak in error strings.
  - Added mock `TcpListener` tests for oversized chunked responses and non-followed `307` POST redirects.
- **`src/infra/crypto.rs` (+123 / -35 lines):**
  - Added `Zeroize` + `ZeroizeOnDrop` derives to `MasterKey`.
  - Zeroized temporary base64 decode buffers in `MasterKey::from_base64`; changed `MasterKey::to_base64` to return `SecretString` and updated `KeyringKeyProvider` call sites.
  - Bound `VAULT_V3_AAD` (`b"agy-switch:vault:v3:aes-256-gcm"`) into AES-256-GCM encryption and decryption via `Payload`.
  - Redacted `serde_json::Error` in `detect_vault_format` to line/column coordinates only.
  - Hardened Windows `unprotect_dpapi_bytes`: passed `CRYPTPROTECT_UI_FORBIDDEN` (`0x1`) to `CryptUnprotectData` and added `DpapiOutputGuard` RAII drop guard that zeroes `pbData[..cbData]` before calling `LocalFree`.
  - Added unit tests for `SecretString` base64 roundtrip, rejecting ciphertext without AAD, and `MasterKey::zeroize()`.
- **`src/infra/fs.rs` (+522 / -31 lines):**
  - Created new private parent directories with mode `0o700` on Unix (`DirBuilderExt::mode(0o700)`).
  - Applied `0o600` permissions directly on open `File` handles before drop in `write_atomic` and `open_lock_file`.
  - Added Unix symlink rejection and `(dev, ino)` verification in `open_lock_file` to prevent symlink TOCTOU races.
  - Replaced predictable temp filenames in `unique_sibling_tmp` with 64-bit OS CSPRNG hex randomness (`OsRng` + `hex::encode`).
  - Added `read_bounded(path, max_bytes)` using `File::open` + `.take(max_bytes.saturating_add(1))`.
  - Added bounded lock acquisition via `FileLock::acquire_with_timeout` (default `DEFAULT_LOCK_TIMEOUT = 15s`) returning `io::ErrorKind::TimedOut`.
  - Added zero-`unsafe` Windows helper `warn_if_outside_user_profile`.
  - Added shared Wave-2 helpers: `SENSITIVE_ENV_VARS`, `scrub_sensitive_env`, `scrub_sensitive_env_tokio`, `resolve_binary_in_path`, and `resolve_binary_with_fallbacks` (backed by pure `resolve_binary_in_dirs` that skips empty, `.`, and relative `PATH` entries and rejects path separators/traversal names).
  - Added unit tests covering timeout locking, bounded reads, CSPRNG temp names, env scrubbing, and CWD/relative `PATH` hijacking prevention.
- **`src/core/vault.rs` (+131 / -51 lines):**
  - Added `MAX_VAULT_BYTES` (16 MiB) and switched vault/backup reads to `infra_fs::read_bounded`.
  - **HIGH-5:** Legacy v1 plaintext migration now writes an AES-256-GCM encrypted backup to `<vault>.v1-backup.enc` (via `encrypted_legacy_backup_path()`) instead of unencrypted `<vault>.v2.bak`, warns on backup failure, and verifies the newly saved v3 primary vault decrypts cleanly.
  - Wrapped decrypted vault plaintext buffers (`crypto::decrypt`, `crypto::decrypt_legacy_dpapi`) and serialized plaintext in `save_v3_raw` in `zeroize::Zeroizing<Vec<u8>>`.
  - Changed `LegacyAccount` token fields (`refresh_token`, `access_token`, `id_token`) to `Option<SecretString>`.
  - Sanitized vault JSON parse errors via `redact_json_error` (line/column only).
  - **P2-7:** Added `deserialize_legacy_datetime` treating `None`, `""`, `"0001-01-01T00:00:00Z"`, and timestamps `<= -62_135_596_800` as `None`.
  - **P1-1:** Added read-only `inspect_vault_bytes` so `VaultStore::check_integrity` reports valid legacy v1/v2 vaults as `VaultIntegrity::Healthy` without mutating disk; updated `load_unlocked` to propagate `AppError::Keyring(_)` directly instead of masking it as `VaultCorrupt`.
- **`src/core/update.rs` (+24 / -6 lines):**
  - Validated GitHub Release `html_url` via `sanitize_release_url` (requiring `https://` and zero ASCII control characters), falling back to `DEFAULT_GITHUB_RELEASES_PAGE`.
  - Added `UpdateCheckResult::is_update_available_for(&self, running_version: &str) -> bool` using strict `SemVer` comparison.
- **`.github/workflows/rust.yml` (+16 / -16 lines) & `.github/workflows/release.yml` (+25 / -15 lines):**
  - Pinned all GitHub Actions to the verified immutable 40-char commit SHAs with version comments.
  - Removed `Swatinem/rust-cache` from `release.yml` `build` job.
  - Added `environment: release` and tag-vs-`Cargo.toml` version verification (via `node` heredoc) to `publish-npm`.
  - Added `--locked` to `cargo clippy` and `cargo test` in `rust.yml`, and pinned `cargo-audit --version 0.21.2 --locked`.
- **`scripts/package-npm.mjs` (+9 / -4 lines) & `npm/agy-switch/bin/cli.js` (+2 / -1 lines):**
  - Rejected any `scripts` entry (not only `postinstall`) across all npm packages in `package-npm.mjs`.
  - Guarded object lookups with `Object.hasOwn(TARGET_MAP, target)` and `Object.hasOwn(PLATFORM_PACKAGES, key)`.
- **Tests (`tests/vault_session.rs`, `tests/update_check.rs`, `tests/npm_launcher.test.mjs`):**
  - Updated v1 migration test for `.v1-backup.enc` and absence of `.v2.bak`.
  - Added tests for Go zero-time migration, read-only `check_integrity` on valid legacy v1, `AppError::Keyring` preservation, redacted JSON error output, GitHub URL rejection (`http://`, `javascript:`, ANSI escape, CRLF), `is_update_available_for`, and prototype-key rejection in `resolvePlatformPackage`.

## 💡 Architectural Rationale ("The Why")
- **Zero-panic & memory hygiene:** `Zeroizing<Vec<u8>>` and `ZeroizeOnDrop` on `MasterKey` guarantee decrypted tokens and key material are cleared even on early returns or errors. On Windows, `DpapiOutputGuard` wraps `out_blob.pbData` immediately after `CryptUnprotectData` returns so zeroization and `LocalFree` run unconditionally.
- **Streaming bounds + no redirects:** Checking `content_length()` alone is bypassed by chunked/compressed HTTP bodies; streaming `resp.chunk().await` bounds memory regardless of headers. Disabling redirects guarantees credential-bearing `POST` requests never forward secrets to a redirect target.
- **Pure testable resolver helper:** Splitting `resolve_binary_in_dirs` from `resolve_binary_in_path` avoids mutating process-global environment variables in tests (which is `unsafe` in Rust 2024) while strictly validating the real Windows/Unix PATH filtering logic.
- **Preserving `VaultIntegrity` enum shape:** `check_integrity` handles valid legacy v1/v2 vaults as `Healthy` via read-only inspection without changing the public `VaultIntegrity` variants consumed by unowned `src/cli/output.rs`.

## 🧪 Testing & Verification Evidence
- `cargo fmt --all -- --check` — exited `0`.
- `cargo clippy --all-targets --all-features -- -D warnings` — exited `0` (0 warnings).
- `cargo test --all-features` — exited `0` (`131` passed, `0` failed):
  - Unit tests (`src/lib.rs`): `50 passed`
  - `tests/agy_provider.rs`: `11 passed`
  - `tests/claude_provider.rs`: `9 passed`
  - `tests/cli.rs`: `10 passed`
  - `tests/codex_provider.rs`: `5 passed`
  - `tests/quota_guard.rs`: `11 passed`
  - `tests/tui_state.rs`: `11 passed`
  - `tests/update_check.rs`: `10 passed`
  - `tests/vault_session.rs`: `14 passed`
- `node scripts/package-npm.mjs --check-versions` — exited `0` (`OK: all 6 npm package.json files and optionalDependencies match Cargo.toml (3.0.0).`).
- `node --test tests/npm_launcher.test.mjs` — exited `0` (`6 passed`, `0 failed`).

## 🛡️ Security & Breaking Changes Check
- **Breaking format note (AAD binding):** Vault v3 AES-256-GCM encryption/decryption now binds `VAULT_V3_AAD` (`b"agy-switch:vault:v3:aes-256-gcm"`). Any pre-hardening test envelopes encrypted without AAD will be rejected by `crypto::decrypt`.
- **Legacy v1 backup change:** Plaintext v1 vaults now back up encrypted to `<vault>.v1-backup.enc` instead of plaintext `<vault>.v2.bak`; v2 DPAPI vaults continue backing up to `<vault>.v2.bak` (already DPAPI-encrypted).
- **Signature note:** `MasterKey::to_base64(&self)` now returns `SecretString` instead of `String`. All callers in the crate were updated (`src/infra/crypto.rs`).
- **No `unsafe` added outside existing DPAPI FFI:** `warn_if_outside_user_profile`, `resolve_binary_in_dirs`, and symlink checks use safe standard-library APIs only.
- **No secrets or real user credentials touched:** All tests use isolated temp directories, mock TCP listeners, and `InMemoryKeyProvider`.
- **Verification note:** `cargo-audit` version `0.21.2` was pinned in `.github/workflows/rust.yml` as requested; it was not executed locally here (CI runs `cargo install cargo-audit --version 0.21.2 --locked && cargo audit`).
