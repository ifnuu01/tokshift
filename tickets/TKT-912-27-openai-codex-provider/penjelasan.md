# Penjelasan Implementasi: TKT-912-27 — OpenAI Codex Provider (`codex`)

## 📌 Feature Overview

Mengimplementasikan provider **`OpenAI Codex` (`codex`)** di `src/providers/codex.rs` sebagai bagian dari arsitektur multi-provider `agy-switch` v3. Provider ini mendukung:

- Deteksi mode penyimpanan kredensial (`file`, `keyring`, `auto`) secara **read-only** dari `~/.codex/config.toml` (`cli_auth_credentials_store`) tanpa mengubah konfigurasi pengguna.
- Dua mode autentikasi eksplisit melalui `CodexAuthMode`:
  - **`ChatGptOAuth`**: envelope lossless yang mempertahankan `tokens` (`id_token`, `access_token`, `refresh_token`, `account_id`), `last_refresh`, seluruh field `extra` di top-level, maupun field tambahan di dalam objek `tokens` (`tokens_extra`).
  - **`ApiKey`**: menyimpan `OPENAI_API_KEY` sebagai `SecretString` (di dalam `CredentialEnvelope.access_token` agar selalu `[REDACTED]` di `Debug`), serta membersihkan seluruh field OAuth (`tokens`, `account_id`, `last_refresh`, `auth_mode`) saat berpindah mode.
- Integrasi aman dengan `SessionManager` **Capture-Before-Switch** sehingga `refresh_token` yang berotasi saat Codex aktif tidak pernah hilang ketika berpindah akun `A -> B -> A`.
- Isolasi penuh di namespace vault `ProviderKind::Codex`.

## 🔍 Changes Breakdown

- **`src/providers/codex.rs`** (baru):
  - Enum `CodexAuthMode::{ChatGptOAuth, ApiKey}` dan `CodexStoreMode::{File, Keyring, Auto}` dengan helper `as_str` dan `Display`.
  - `CodexProvider` mengimplementasikan `AccountProvider` (`kind() -> ProviderKind::Codex`, `display_name() -> "OpenAI Codex"`), dengan `capabilities_for_mode(mode)`:
    - `ChatGptOAuth`: `QuotaSupport::ExperimentalApi`, `OAuthSupport::Supported`, `IdeSyncSupport::Unsupported`.
    - `ApiKey`: `QuotaSupport::Unsupported`, `OAuthSupport::Unsupported`, `IdeSyncSupport::Unsupported`.
  - `CodexCredentialStore` mengimplementasikan `CredentialStore` dengan `default_paths()` (menghormati `CODEX_HOME` jika diset, selain itu `~/.codex`), `with_paths(...)` untuk test terisolasi, dan `with_paths_and_keyring(...)`.
  - Backend file memakai `infra::fs::write_atomic` (temp + `sync_all` + rename, `0600` di Unix).
  - Backend keyring memakai `keyring::Entry` dengan service `"Codex Auth"` dan account key `"cli|" + 16 hex chars pertama dari SHA-256(canonical_codex_home)` (sesuai format `codex-rs/core/src/auth/storage.rs`).
  - Helper `compute_store_key`, `read_store_mode`, `parse_codex_auth_json`, `serialize_codex_auth_json`, `envelope_from_api_key`, dan `auth_mode_of`.
- **`src/providers/mod.rs`** (+1 baris):
  - Menambahkan `pub mod codex;`.
- **`tests/codex_provider.rs`** (baru, 5 integration tests terisolasi di `tempdir`):
  - `oauth_switch_a_b_a_preserves_metadata_extra_fields_and_rotated_refresh_token`
  - `switch_oauth_to_api_key_and_back_separates_fields_cleanly`
  - `config_toml_parses_store_mode_read_only_with_unknown_keys`
  - `corrupt_auth_json_returns_err_without_overwriting_file`
  - `secret_redaction_and_provider_namespace_isolation`

## 💡 Architectural Rationale ("The Why")

1. **Menyimpan API key di `access_token: Option<SecretString>`, bukan di `extra`:** `CredentialEnvelope.extra` adalah `serde_json::Map<String, Value>`, yang tidak menyensor nilai di `Debug`. Menempatkan `OPENAI_API_KEY` di `access_token` menjamin `Debug` selalu mencetak `[REDACTED]` tanpa risiko kebocoran rahasia.
2. **Tidak menaruh `last_refresh` ke `envelope.expiry`:** `last_refresh` adalah timestamp masa lalu saat refresh terakhir terjadi. Jika dipetakan ke `expiry`, `classify_token_health` akan salah mengklasifikasikannya sebagai `ExpiredRefreshable`. Sebagai gantinya, `last_refresh` dipertahankan di `extra["last_refresh"]`, sedangkan `expiry` hanya diekstrak dari klaim `exp` pada JWT `id_token`/`access_token` jika tersedia.
3. **Zero-panic & error sanitization:** `parse_codex_auth_json` tidak pernah menyertakan teks JSON mentah pada pesan error, hanya lokasi baris/kolom atau jenis kesalahan struktur, sehingga rahasia di file korup tidak pernah bocor ke log/stderr.
4. **Rust note (`let ... else` & `.get(..16)`):** Pola `let Value::Object(mut root) = root_value else { return Err(...); };` meratakan nesting fungsi, dan `hex_digest.get(..16)` mencegah potensi panic slicing indeks.

## 💡 Improvements & Gaps Identified

- **Format Keyring Codex CLI (Terverifikasi):**
  - Service name: `"Codex Auth"`
  - Account key: `"cli|" + 16 karakter hex huruf kecil pertama dari SHA-256(canonical_codex_home)`
  - Nilai `cli_auth_credentials_store` di Codex terbaru juga mendukung `"ephemeral"` (in-memory only, tidak ditulis ke disk/keyring); saat ini ditolak eksplisit sebagai `AppError::InvalidConfig` karena switcher tidak dapat mempersistensikan profil ephemeral lintas proses.
- **Integrasi CLI (`src/cli/commands.rs`):** Sesuai batasan seam paralel dengan TKT-791-25 dan TKT-845-26, `src/cli/commands.rs` sengaja tidak disentuh pada tiket ini. Flag `--provider codex` dapat disambungkan ke `CodexProvider` dan `CodexCredentialStore` pada tiket integrasi CLI berikutnya.

## 🧪 Testing & Verification Evidence

- **Formatting:** `cargo fmt --all -- --check` — PASSED (0 diff).
- **Lint:** `cargo clippy --all-targets --all-features -- -D warnings` — PASSED (0 warnings).
- **Tests:** `cargo test --all-features` — PASSED:
  - Unit tests (`lib`): 40 passed, 0 failed
  - `agy_provider`: 11 passed, 0 failed
  - `cli`: 10 passed, 0 failed
  - `codex_provider`: 5 passed, 0 failed
  - `quota_guard`: 11 passed, 0 failed
  - `tui_state`: 11 passed, 0 failed
  - `vault_session`: 10 passed, 0 failed
  - **Total: 98 passed, 0 failed, 0 ignored.**
- **Seluruh test terisolasi di `tempdir`:** Tidak pernah membaca atau memodifikasi `~/.codex` asli pengguna.

## 🛡️ Security & Breaking Changes Check

- **Zero Breaking Changes:** Hanya menambah modul `providers::codex` tanpa mengubah kontrak `agy`, `core`, `cli`, atau `tui`.
- **Zero New Dependencies:** Memakai crate yang sudah ada (`toml`, `serde`, `serde_json`, `keyring`, `secrecy`, `sha2`, `hex`, `base64`, `chrono`).
- **Zero Secrets Leaked:** `OPENAI_API_KEY`, `access_token`, `refresh_token`, dan `id_token` selalu `[REDACTED]` di `Debug` dan tidak pernah dicetak di pesan error parsing.
- **Strict File Seam:** Tidak menyentuh `Cargo.toml`, `Cargo.lock`, `src/cli/*`, `src/tui/*`, `src/providers/agy.rs`, `src/providers/claude.rs`, `npm/`, atau file Go lama.
