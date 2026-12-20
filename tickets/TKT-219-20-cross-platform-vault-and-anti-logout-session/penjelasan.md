# TKT-219-20: Cross-Platform AES-GCM Vault & Anti-Logout Session Manager

## Feature Overview

Implemented the cross-platform encrypted **Vault v3** (AES-256-GCM with OS keychain master key storage via `keyring`), atomic filesystem primitives (`write_atomic` + `std::fs::File::lock()`), one-way legacy vault migration (v1 plaintext and `#[cfg(windows)]` v2 DPAPI), and the **Anti-Logout Session Manager** enforcing:

1. **Capture-Before-Switch:** Read active OS credential store and merge any rotated `refresh_token`, fresher `expiry`, or updated unknown `extra` fields back into the vault atomically *before* overwriting the OS store.
2. **Verify-Before-Activate:** Evaluate `TokenHealth`. Refresh `ExpiringSoon` / `ExpiredRefreshable` tokens. Abort switch on `NeedsReauth` (unless `SwitchOptions.force == true`). On `Transient` refresh error, proceed with a warning only if the cached `access_token` is still unexpired (or `force == true`); otherwise abort without touching the OS store.
3. **Lossless Write:** Persist the full `CredentialEnvelope` (including unknown `extra` fields) to the OS credential store.
4. **Switch Event Emission:** Write `active_switch.json` (`{ "email", "timestamp", "source", "provider" }`) atomically (`0600` on Unix).

Multi-provider namespacing (`BTreeMap<ProviderKind, Vec<AccountRecord>>`) is built in from day one so Phase 2 providers (`claude`, `codex`) plug in with zero vault format migration.

---

## Changes Breakdown

| File | Summary |
| :--- | :--- |
| `Cargo.toml` | Bumped `rust-version = "1.89"` (for `std::fs::File::lock()` / `try_lock()`); added `aes-gcm`, `base64`, `keyring`, `tracing`, Windows-only `windows-sys`, and dev-dep `tempfile`. |
| `src/lib.rs` | Exported `pub mod infra`. |
| `src/core/mod.rs` | Exported `session` and `vault` modules and key public types. |
| `src/core/error.rs` | Added `VaultCorrupt`, `Crypto`, `Keyring`, and `WriteFile` variants with exhaustive `kind()` codes and updated unit tests. |
| `src/infra/mod.rs` | Declared `crypto` and `fs` submodules. |
| `src/infra/fs.rs` | (263 lines) `write_atomic` (unique sibling temp file + `sync_all()` + explicit handle drop + bounded retry on Windows `ERROR_ACCESS_DENIED`/`ERROR_SHARING_VIOLATION`/`ERROR_LOCK_VIOLATION` + `0600` on Unix) and cross-process `FileLock` using `std::fs::File::lock()` / `try_lock()`. |
| `src/infra/crypto.rs` | (417 lines) `MasterKey` (redacted `Debug`), `KeyProvider` trait, `KeyringKeyProvider` (`agy-switch` / `vault-master-key-v3`), `InMemoryKeyProvider`, AES-256-GCM `encrypt`/`decrypt` with fresh CSPRNG 12-byte nonce, `detect_vault_format`, and isolated `#[cfg(windows)]` DPAPI v2 unprotect helper. |
| `src/core/vault.rs` | (451 lines) `AccountSource`, `AccountRecord`, `VaultData` (multi-provider `BTreeMap`), `VaultIntegrity`, `VaultStore<K>` with `load`, `save`, `mutate`, `upsert`, `find`, `find_by_id`, `remove`, `list`, `check_integrity`, `.bak` recovery, and one-way v1/v2 migration with `.v2.bak` safety backup. |
| `src/core/session.rs` | (392 lines) `CredentialStore`, `TokenRefresher`, `RefreshError`, `SwitchOptions`, `SwitchEvent`, `SwitchOutcome`, `classify_token_health`, and `SessionManager` implementing the full Anti-Logout Protocol. |
| `tests/vault_session.rs` | (697 lines) 10 isolated `tempdir` integration tests covering every acceptance criterion and edge case. |

### Dependency Rationale

- **`aes-gcm = "0.10"`**: Industry-standard AEAD encryption (AES-256-GCM) for Vault v3. Also re-exports `aes_gcm::aead::OsRng` (backed by `getrandom`), avoiding a duplicate `getrandom` version or extra `rand` crate for nonce/key generation.
- **`base64 = "0.22"`**: Standard base64 encoding for vault JSON `nonce`, `ciphertext`, master key storage, and legacy DPAPI blobs.
- **`keyring = "3"`**: Cross-platform OS keychain abstraction (`apple-native`, `windows-native`, `sync-secret-service`, `crypto-rust`).
- **`tracing = "0.1"`**: Structured diagnostics and warnings (e.g., corrupt primary recovery, transient rename retries, legacy migration).
- **`windows-sys = "0.59"` (`#[cfg(windows)]` only, `Win32_Foundation`, `Win32_Security_Cryptography`)**: Minimal FFI bindings exclusively for `CryptUnprotectData` + `LocalFree` to migrate legacy v2 DPAPI vaults.
- **`tempfile = "3"` (`[dev-dependencies]`)**: Isolated temporary directories for unit and integration tests.

---

## Architectural Rationale ("The Why") & Rust Learning Notes

1. **Why `rust-version = "1.89"` instead of `1.85`:** `std::fs::File::lock()` and `File::try_lock()` stabilized in Rust 1.89 (local toolchain is `1.100.0`). Using stdlib advisory locking removes custom `LockFileEx` Win32 FFI and works identically on Windows, macOS, and Linux.
2. **Why `VaultStore::mutate()` holds a single `FileLock` across read-modify-write:** Calling `load()` and then `save()` separately creates a race window between concurrent writers. `mutate()` acquires the exclusive `.lock` once, loads the latest bytes, applies the closure, and atomically writes back—preventing lost updates.
3. **Why corrupt primary vaults never fall back to an empty `VaultData`:** Returning `Ok(VaultData::default())` on corrupt JSON invites callers to save over real account data on the next write. Distinguishing `io::ErrorKind::NotFound` (first-run) from corruption guarantees we either recover from a verified `.bak` or return `Err(AppError::VaultCorrupt(_))`.
4. **Why `MasterKey` is a custom newtype instead of `[u8; 32]`:** Wrapping the key allows overriding `fmt::Debug` to print `MasterKey([REDACTED])`, preventing accidental key material leaks in logs or error formatting.
5. **Why `VaultStore` and `SessionManager` use generic trait bounds (`K: KeyProvider`, `C: CredentialStore`, `R: TokenRefresher`):** Tests inject `InMemoryKeyProvider`, `MockCredentialStore`, and `MockRefresher` without touching the real OS keychain, network, or user vault, while production code pays zero dynamic-dispatch overhead.

---

## Improvements & Gaps Identified

- **Multi-provider namespace included now:** `VaultData.providers` keys records by `ProviderKind`, so TKT-26 (`claude`) and TKT-27 (`codex`) can store credentials directly without a Vault v4 migration.
- **No `cargo-audit` installed locally:** `check.sh` skipped `cargo audit` because it is not installed in this environment.
- **Note for downstream tickets (TKT-21, TKT-22):**
  - Implement `CredentialStore` backed by `keyring` (for `agy`, service `gemini` / user `antigravity`) and `TokenRefresher` backed by `reqwest` with pooled client + timeouts.
  - When calling `VaultStore` or `SessionManager` from async Tokio code, wrap calls in `tokio::task::spawn_blocking(...)` so synchronous file locking and keyring I/O never stall the async runtime.

---

## Testing & Verification Evidence

### `cargo fmt --all -- --check`
Passed (exit code `0`).

### `cargo clippy --all-targets --all-features -- -D warnings`
Passed with zero warnings (exit code `0`).

### `cargo test --all-features`
- Unit tests (`src/lib.rs`): **24 passed; 0 failed** (0.03s)
- Integration tests (`tests/vault_session.rs`): **10 passed; 0 failed** (0.49s)
  - `switch_a_to_b_to_a_preserves_rotated_refresh_token_and_extra_fields`
  - `needs_reauth_aborts_switch_and_leaves_account_a_active`
  - `force_option_overrides_needs_reauth_abort`
  - `transient_error_aborts_when_expired_and_warns_when_unexpired`
  - `corrupt_primary_recovers_from_valid_bak_and_errors_without_valid_bak`
  - `v1_plaintext_migration_writes_v2_bak_and_converts_to_v3`
  - `nonce_uniqueness_for_identical_plaintext`
  - `concurrent_writers_preserve_all_accounts_via_file_lock`
  - `multi_provider_namespaces_are_isolated`
  - `successful_refresh_persists_rotated_token_and_preserves_extra`
- Doc-tests: **0 passed; 0 failed**

### `bash C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`
```text
==> cargo fmt --check
==> cargo clippy --workspace --all-targets --all-features
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.48s
==> cargo test --workspace --all-features
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.49s
running 24 tests ... test result: ok. 24 passed; 0 failed
running 10 tests ... test result: ok. 10 passed; 0 failed
(skipping cargo audit: not installed; install with: cargo install cargo-audit)
All checks passed.
```

---

## Security & Zero-Suppression Check

- **Zero panics / zero suppressions in production code:** No `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or `dbg!()` anywhere in `src/`.
- **Single scoped `unsafe_code` allowance:** Only `unprotect_dpapi_bytes` in `src/infra/crypto.rs` (`#[cfg(windows)]`) carries:
  `#[allow(unsafe_code, reason = "Windows DPAPI FFI for legacy v2 vault migration")]`.
  - Input `CRYPT_INTEGER_BLOB` borrows a live `&[u8]` slice (`input.len()` validated via `u32::try_from`).
  - Output `CRYPT_INTEGER_BLOB` is zero-initialized on the stack; on success, `pbData` is null-checked, copied into an owned `Vec<u8>` via `slice::from_raw_parts`, and freed exactly once with `LocalFree`.
- **Secret redaction:** Both `CredentialEnvelope` (`SecretString`) and `MasterKey` redact sensitive material in `Debug` output.
- **File permissions:** On Unix (`#[cfg(unix)]`), vault files, `.bak`, `.v2.bak`, `.lock`, and `active_switch.json` are created/enforced with mode `0600`.
- **No legacy files modified:** Zero edits to `*.go`, `go.mod`, `build.bat`, `agy-switch.exe`, or `agy-ide-switch/`.
