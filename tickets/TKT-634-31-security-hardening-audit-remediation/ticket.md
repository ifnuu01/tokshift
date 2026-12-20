# TKT-634-31 — Security Hardening & Audit Remediation

- **Priority:** P0/P1 (Security Hardening)
- **Base Branch:** `dev`
- **Worktree / Branch:** `ticket-31-security-hardening`
- **Wave:** Wave 1 (parallel with `TKT-418-29`)
- **Depends On:** `TKT-963-28` (merged into `dev`)

## Problem Statement
The security audit on `dev` identified High and Medium security gaps in HTTP streaming bounds, redirect policy, plaintext legacy vault backup retention, memory zeroization / Windows DPAPI FFI hygiene, file I/O hardening, CI/release supply-chain pinning, npm packaging validation, and two minor `TKT-963-28` update-check gaps. Additionally, Wave 2 (`TKT-529-30` and `TKT-745-32`) needs a shared PATH-safe binary resolver and sensitive-env scrubber in `src/infra/fs.rs`.

## Owned Files (Blast Radius)
- `Cargo.toml` (add `zeroize = { version = "1", features = ["derive"] }` and `subtle = "2"` — keep existing deps untouched)
- `Cargo.lock` (updated via `cargo` for `zeroize` and `subtle` if promoted to direct deps; both are already in `Cargo.lock`!)
- `src/infra/crypto.rs`
- `src/infra/http.rs`
- `src/infra/fs.rs`
- `src/core/vault.rs`
- `src/core/update.rs`
- `.github/workflows/rust.yml`
- `.github/workflows/release.yml`
- `scripts/package-npm.mjs`
- `npm/agy-switch/bin/cli.js`
- New/updated tests under `tests/` and module unit tests in the owned files above

**DO NOT EDIT** (owned by Wave 1 sibling `TKT-418-29`):
- `src/providers/*`
- `src/core/model.rs`, `src/core/session.rs`
- `src/cli/*`, `src/tui/*`

## Detailed Requirements

### 1. HIGH-3 & MED-5 — Bounded Streaming HTTP Client & No Redirects (`src/infra/http.rs`)
- In `HttpClient::new()`, disable automatic redirects: `.redirect(reqwest::redirect::Policy::none())` (prevents `307`/`308` redirects from leaking `client_secret` / `refresh_token` in POST bodies).
- Replace `resp.bytes().await` in `read_bounded_text` with streaming `while let Some(chunk) = resp.chunk().await` into a `Vec<u8>`, rejecting immediately when `buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES` (closes OOM bypass on chunked/compressed responses where `content_length()` is `None`).
- Route body-read `reqwest::Error` through `describe_reqwest_error` so full URLs with query strings are never leaked in error messages.
- Add mock-HTTP tests verifying chunked oversized response rejection and 307 redirect non-following.

### 2. HIGH-5, MED-1, MED-3, LOW-3, P1-1 helper, P2-7 — Crypto, DPAPI RAII Guard & Vault Hardening (`src/infra/crypto.rs`, `src/core/vault.rs`)
- Promote `zeroize = { version = "1", features = ["derive"] }` and `subtle = "2"` to direct dependencies in `Cargo.toml` (both already exist transitively in `Cargo.lock`).
- In `src/infra/crypto.rs`:
  - Derive/implement `Zeroize` + `ZeroizeOnDrop` on `MasterKey` (so raw 32-byte key material is cleared on drop).
  - Return `SecretString` from `MasterKey::to_base64()` (update call sites in `src/infra/crypto.rs` and `src/core/vault.rs` / tests). Zeroize temporary decode buffers in `from_base64()`.
  - In `unprotect_dpapi_bytes` (`#[cfg(windows)]`):
    - Pass `CRYPTPROTECT_UI_FORBIDDEN` (`0x1`) as `dwFlags` to `CryptUnprotectData` (prevents modal UI hangs in headless sessions).
    - Wrap `out_blob.pbData` in a dedicated RAII drop guard whose `Drop` zeroes `pbData[..cbData]` via `zeroize` before calling `LocalFree` (eliminates both memory leak on error/OOM and lingering plaintext bytes).
  - Bind Additional Authenticated Data (`AAD = b"agy-switch:vault:v3:aes-256-gcm"`) in AES-256-GCM encrypt/decrypt (`Payload { msg, aad }`), and update crypto/vault tests accordingly.
- In `src/core/vault.rs`:
  - **HIGH-5:** When migrating `DetectedVaultFormat::V1Plaintext`, do NOT leave an unencrypted plaintext `<vault>.v2.bak` on disk permanently. Instead, encrypt the legacy backup with the v3 master key (`<vault>.v1-backup.enc` using `encrypt`) OR verify the migrated v3 vault decrypts cleanly and remove any unencrypted legacy backup immediately. Emit a clear `tracing::warn!` if a backup step fails.
  - Wrap decrypted vault plaintext buffers in `zeroize::Zeroizing<Vec<u8>>`.
  - Convert `LegacyAccount` token fields (`access_token`, `refresh_token`, `id_token`) to `Option<SecretString>` (or implement custom redacted `Debug`).
  - Format `serde_json` parse errors on vault payloads using only `err.line()` and `err.column()` (never echoing raw values).
  - **P2-7:** In `migrate_legacy_v1_json`, treat Go zero-time (`"0001-01-01T00:00:00Z"` or `""`) as `None` instead of failing migration.
  - **P1-1 (integrity & error classification):** In `VaultStore::check_integrity`, report valid legacy v1/v2 vaults cleanly (do not falsely report valid migratable vaults as `Corrupt`). In `load_unlocked`, preserve `AppError::Keyring` instead of masking it as `AppError::VaultCorrupt`.

### 3. MED-4, LOW-2, Shared Wave-2 Helpers — File I/O & Subprocess Safety (`src/infra/fs.rs`)
- Unix `open_lock_file`: open with `O_NOFOLLOW` via `std::os::unix::fs::OpenOptionsExt` (`custom_flags`) or verify `symlink_metadata` cleanly without adding unnecessary deps (note: on Linux/macOS, `libc` is already transitive or check `Cargo.lock` — prefer `std::fs::symlink_metadata` check + `O_NOFOLLOW` if `libc` is available without bloat).
- Create new private parent directories with mode `0o700` on Unix (`DirBuilderExt::mode(0o700)`).
- In `write_atomic`, apply `0o600` permissions on the open `File` handle before drop (in addition to `O_CREAT | O_EXCL` creation).
- Add 64-bit OS CSPRNG hex randomness (via `aes_gcm::aead::OsRng` + `RngCore`, already a dependency) to `unique_sibling_tmp` instead of predictable `{pid}.{nanos}.{seq}`.
- Add `read_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, AppError>` (rejecting oversized files via `File::open` + `.take(max_bytes.saturating_add(1))`).
- Add bounded retry/timeout to `FileLock::acquire` (e.g., `try_lock` loop up to a sensible timeout such as 15s, returning explicit error instead of hanging forever).
- On Windows, add a helper `warn_if_outside_user_profile(path: &Path)` used for private files if env overrides point outside `%USERPROFILE%` / `%LOCALAPPDATA%` (zero `unsafe`!).
- **Add shared helpers for Wave 2 (`TKT-529-30` & `TKT-745-32`):**
  - `pub fn resolve_binary_in_path(name: &str) -> Result<PathBuf, AppError>`: explicitly walks `std::env::var_os("PATH")`, skipping empty entries and `.` / relative entries on Windows (eliminating CWD binary hijacking!). Checks `PATHEXT` on Windows (`.exe`, `.cmd`, `.bat`, `.com`) and executable bit on Unix. Also checks explicit safe fallback directories when requested (helper parameter or `resolve_binary_with_fallbacks(name, extra_dirs)`).
  - `pub const SENSITIVE_ENV_VARS: &[&str] = &["AGY_SWITCH_KEY_HEX", "AGY_CLIENT_SECRET", "AGY_CLIENT_ID"];`
  - `pub fn scrub_sensitive_env(cmd: &mut std::process::Command)` and `pub fn scrub_sensitive_env_tokio(cmd: &mut tokio::process::Command)` that call `.env_remove(...)` for each entry in `SENSITIVE_ENV_VARS`.
  - Add unit tests for `resolve_binary_in_path` (verifying CWD file is ignored!), `read_bounded`, `unique_sibling_tmp` randomness, and `scrub_sensitive_env`.

### 4. `TKT-963-28` Audit Fixes (`src/core/update.rs`)
- Validate `html_url` returned by GitHub Releases API: require `https://` scheme and zero ASCII control characters (`!c.is_control()`); drop invalid URLs and fall back to `DEFAULT_GITHUB_RELEASES_PAGE`.
- Add `pub fn is_update_available_for(&self, running_version: &str) -> bool` on `UpdateCheckResult` that parses both `self.latest_version` and `running_version` via `SemVer` and returns `latest > running` (preventing stale update hints after upgrading while cache is still fresh).
- Add unit tests in `src/core/update.rs` or `tests/update_check.rs`.

### 5. HIGH-4 & LOW-6 — CI/Release Supply Chain Pinning & npm Script Hardening
- Pin every GitHub Action in `.github/workflows/rust.yml` and `.github/workflows/release.yml` to these verified immutable 40-char commit SHAs (with version comments):
  - `actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4`
  - `dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1 # stable`
  - `Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2` (in `rust.yml` ONLY)
  - `actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4`
  - `actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4`
  - `actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4`
- In `.github/workflows/release.yml`:
  - Remove `Swatinem/rust-cache` from the `build` job so release binaries build cleanly from `--locked` sources.
  - Add `environment: release` to `publish-npm`.
  - Add a verification step in `publish-npm` confirming `${{ github.ref_name }}` matches `v<Cargo.toml version>`.
- In `.github/workflows/rust.yml`:
  - Add `--locked` to `cargo clippy` and `cargo test`.
  - Pin `cargo-audit` version (e.g., `cargo install cargo-audit --version 0.21.2 --locked` or latest verified compatible with rustc; check via note if offline — verify valid crates.io version or use `--locked`).
- In `scripts/package-npm.mjs`: reject ANY `scripts` entry (not just `postinstall`) across all packages (`Object.keys(data.scripts ?? {}).length > 0`), and use `Object.hasOwn(TARGET_MAP, target)`.
- In `npm/agy-switch/bin/cli.js`: use `Object.hasOwn(PLATFORM_PACKAGES, key)`.

## Acceptance Criteria & Verification
- `cargo fmt --all -- --check` exits 0
- `cargo clippy --all-targets --all-features -- -D warnings` exits 0
- `cargo test --all-features` passes
- `node scripts/package-npm.mjs --check-versions` exits 0
- `node --test tests/npm_launcher.test.mjs` passes
- Write `tickets/TKT-634-31-security-hardening-audit-remediation/penjelasan.md` and mirror to `REVIEW_TKT-634-31.md`.
- Commit cleanly on `ticket-31-security-hardening` and report `worker_done` (never touch `main` or real user credentials).
