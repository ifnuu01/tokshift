# Penjelasan Implementasi: TKT-418-29 — P0 Runtime, Windows Keyring, Nested AGY Format & Provider Fixes

## 📌 Feature Overview

Memperbaiki seluruh defect runtime dan keamanan P0/P1/MED yang ditemukan pada deep code & security audit pasca-review:

1. **Windows Keyring `TargetName` & Raw UTF-8 Bytes (P0-1):** `AgyKeyringStore` kini memakai `keyring::Entry::new_with_target("gemini:antigravity", "gemini:antigravity", "antigravity")` di Windows dan menyimpan/membaca raw UTF-8 bytes melalui `get_secret()` / `set_secret()`, menghindari bloat UTF-16LE dan batas blob Win32 CredMan 2560 byte (serta mendukung fallback baca UTF-16LE untuk entri legacy).
2. **Lossless Nested `agy.exe` JSON Schema (P0-2):** Implementasi `parse_agy_keyring_json` dan `serialize_agy_keyring_json` untuk skema kanonik `{ "token": { "access_token", "token_type", "refresh_token", "expiry", ... }, "auth_method", "id_token", ... }` dalam format compact JSON. Field tidak dikenal pada root dan `token` dipertahankan tanpa pernah membocorkan `"token"` atau secret mentah ke `CredentialEnvelope.extra`. Format flat legacy tetap didukung saat membaca dan selalu diserialisasi ulang ke format nested.
3. **`NeedsReauth` Guard & `RefreshError::Unsupported` (P0-3 & P0-4):**
   - Menambahkan varian `RefreshError::Unsupported(String)`.
   - `SessionManager::switch_to` kini memblokir `TokenHealth::NeedsReauth` saat `!force` (tanpa memanggil refresher), melewati refresh untuk `ExpiringSoon` tanpa `refresh_token`, dan mengizinkan switch dengan peringatan saat refresher mengembalikan `Unsupported` selama `refresh_token` masih ada (atau access token belum kedaluwarsa).
   - `NoopClaudeRefresher` dan `NoopCodexRefresher` diubah dari `RefreshError::Transient` ke `RefreshError::Unsupported`.
4. **Enrollment Claude/Codex & Multi-API-Key Codex (P0-5):**
   - `agy-switch --provider claude add` dan `agy-switch --provider codex add` (tanpa `--token`) kini mengimpor sesi aktif CLI native ke vault.
   - `cmd_add_codex_api_key` menggunakan ID deterministik non-secret `codex-api-<12-hex-sha256>` (tidak lagi hardcode `"codex-api-key"`).
   - `codex::parse_api_key_object` mengisi `account_id` deterministik yang cocok sehingga `status` mendeteksi API key aktif secara akurat.
5. **Claude `oauthAccount` Merge & Sidecar `FileLock` (P1-3):** `ClaudeCredentialStore::write_active` kini me-lock file `.credentials.json` dan `.claude.json` via `infra::fs::FileLock` dan me-merge `emailAddress` ke objek `oauthAccount` eksisting (mempertahankan `accountUuid`, `organizationUuid`, role, dan metadata lain). `sync_oauth_account` juga memakai sidecar lock saat `.claude.json` ada.
6. **Hardened OAuth Callback Server & Browser Login (P1-6, HIGH-2, MED-5, MED-6):**
   - `await_oauth_callback` memakai deadline `Instant` tunggal dengan loop `accept()`, timeout baca per koneksi 5 detik (`CALLBACK_READ_TIMEOUT`) untuk mitigasi Slowloris, validasi ketat method `GET`, target `/callback` atau `/callback?...`, dan header `Host` unik sesuai port lokal (`127.0.0.1:<port>` / `[::1]:<port>`). Request noise seperti `/favicon.ico`, host asing, method non-GET, dan `state` salah dijawab `404`/`400`/`403` dan server terus menunggu hingga timeout keseluruhan.
   - Menambahkan header `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, dan `Referrer-Policy: no-referrer` pada `send_html_response`.
   - Menambahkan `validate_oauth_url` (`https://` atau `http://` khusus loopback) di `build_auth_url` dan tepat sebelum `open::that`.
   - Memperbaiki `--browser none` lewat `BrowserOpenMode::PrintOnly` (selalu mencetak URL OAuth ke `stderr` sebagai fallback tanpa memanggil `open::that`).
   - Menambahkan fallback `fetch_userinfo` dan `ensure_default_auth_method` pada `cmd_add --token` untuk `agy`.
7. **Redaction, `cmd_next`, & JWT Hardening (MED-3, P2-5, P2-7):**
   - Custom `fmt::Debug` pada `CredentialEnvelope` hanya mencetak `extra_keys` (nama key saja, tanpa nilai).
   - Pesan error parse JSON pada kredensial `agy` dan `claude` hanya mencetak nomor `line` dan `column`.
   - `cmd_next` (via helper `select_next_account`) melewati akun `NeedsReauth` dan short-circuit bersih untuk vault 1 akun.
   - `codex::parse_oauth_object` memprioritaskan klaim `exp` milik `access_token` dibanding `id_token`.
   - `agy::decode_jwt_email` dan `codex::decode_jwt_claims` memvalidasi tepat 3 segmen JWT non-kosong.

## 🔍 Changes Breakdown

- **`src/core/model.rs`** (`+39 / -?`): Custom `fmt::Debug` untuk `CredentialEnvelope` yang hanya menampilkan `extra_keys`, serta unit test `credential_envelope_debug_prints_only_extra_keys_not_values`.
- **`src/core/session.rs`** (`+277 / -?`): Varian `RefreshError::Unsupported(String)`, guard `NeedsReauth` dan `ExpiringSoon` tanpa `refresh_token`, helper `has_non_empty_refresh_token`, `has_non_empty_access_token`, `handle_refresh_error`, dan `resolve_unsupported_refresh`, plus unit tests.
- **`src/providers/agy.rs`** (`+721 / -?`): Target Windows `new_with_target`, raw UTF-8 `get_secret`/`set_secret`, `decode_keyring_secret_bytes`, `parse_agy_keyring_json`, `serialize_agy_keyring_json`, `validate_oauth_url`, `BrowserOpenMode`, `browser_login_with_mode`, loop callback hardened + Slowloris timeout + CSP/XFO/Referrer-Policy headers, redaksi error JSON (line/column), strict 3-segment JWT check, dan unit tests.
- **`src/providers/claude.rs`** (`+46 / -?`): `NoopClaudeRefresher` -> `RefreshError::Unsupported`, sidecar `FileLock` pada `write_active` dan `sync_oauth_account`, merge `oauthAccount`, dan redaksi error JSON pada `parse_json_object`.
- **`src/providers/codex.rs`** (`+27 / -?`): `api_key_account_id`, pengisian `account_id` di `parse_api_key_object`, prioritas `exp` dari `access_token`, dan strict 3-segment JWT check.
- **`src/cli/commands.rs`** (`+438 / -?`): `NoopCodexRefresher` -> `RefreshError::Unsupported`, `select_next_account` + short-circuit `cmd_next`, `import_active_session` + `render_added_account` + `cmd_add_agy_token`, multi-API-key Codex, `--browser none` untuk `agy`, serta unit tests. (Tidak menyentuh `update`, `guard`, `sync`, atau `tui_bridge`.)
- **`tests/agy_provider.rs`, `tests/claude_provider.rs`, `tests/cli.rs`, `tests/codex_provider.rs`, `tests/vault_session.rs`**: Penambahan dan penyesuaian test terisolasi untuk seluruh perilaku baru di atas.

## 💡 Architectural Rationale ("The Why")

1. **Pure `keyring::Entry::new_with_target` + `get_secret`/`set_secret` tanpa `unsafe`:** Setelah memverifikasi sumber `keyring` 3.6.3 (`src/windows.rs`), `Entry::new_with_target("gemini:antigravity", "gemini:antigravity", "antigravity")` langsung menetapkan `CREDENTIALW.TargetName = "gemini:antigravity"` dan `UserName = "antigravity"`, sedangkan `set_secret` menyimpan raw bytes tanpa konversi UTF-16LE. Ini mempertahankan `unsafe_code = "deny"` di `Cargo.toml`.
2. **Pemisahan `token_extra` di `CredentialEnvelope.extra`:** Menyimpan field non-secret milik objek `token` (seperti `token_type` dan field masa depan) di `extra["token_extra"]` memastikan round-trip lossless tanpa menempatkan `"token"` atau token sensitif ke dalam `extra`.
3. **Helper murni (`resolve_unsupported_refresh`, `select_next_account`, `import_active_session`, `handle_refresh_error`):** Memecah logika dari fungsi panjang memenuhi `clippy::too_many_lines` dan membuat setiap cabang keamanan dapat diuji secara unit tanpa menyentuh keyring asli maupun jaringan.
4. **URL OAuth dicetak ke `stderr`:** Pada `browser_login_with_mode`, mencetak URL login ke `stderr` menjaga output `stdout` tetap valid JSON saat dijalankan dengan `--json`.
5. **Rust note (`as_chunks::<2>()` & `let ... = ...?`):** Fallback UTF-16LE memakai `bytes.as_chunks::<2>()` untuk menghindari slicing dinamis/panic, dan `extract_unique_host_header` memakai `?` langsung agar lebih idiomatis dan memenuhi `clippy::pedantic`.

## 💡 Improvements & Gaps Identified

- Di `src/providers/agy.rs`, jika `agy.exe` di masa depan mulai menyimpan `id_token` hanya di dalam `token`, parser sudah menanganinya sebagai fallback (`root_id_token.or(nested_id_token)`) dan selalu menserialisasi kanonik di root sesuai skema `agy.exe`.
- Di `src/providers/claude.rs`, `read_active` tidak mengambil lock karena membaca file JSON yang ditulis atomik (`write_atomic`). Jika di masa depan dibutuhkan snapshot konsisten lintas dua file (`.credentials.json` + `.claude.json`), kedua file dapat di-lock dengan urutan yang sama seperti `write_active`.
- Test Windows keyring (`windows_keyring_entry_uses_exact_gemini_antigravity_target_name`) memverifikasi metadata `WinCredential` tanpa menulis atau membaca Windows Credential Manager asli pengguna.

## 🧪 Testing & Verification Evidence

Semua perintah dijalankan di branch `ticket-29-p0-runtime-fixes` dan keluar dengan status **0**:

- **Formatting:** `cargo fmt --all -- --check` — PASSED (0 diff).
- **Lint:** `cargo clippy --all-targets --all-features -- -D warnings` — PASSED (0 warnings).
- **Tests:** `cargo test --all-features` — PASSED:
  - Unit tests (`src/lib.rs`): **51 passed**, 0 failed
  - Unit tests (`src/main.rs`): **0 passed**, 0 failed
  - `tests/agy_provider.rs`: **12 passed**, 0 failed
  - `tests/claude_provider.rs`: **12 passed**, 0 failed
  - `tests/cli.rs`: **13 passed**, 0 failed
  - `tests/codex_provider.rs`: **7 passed**, 0 failed
  - `tests/quota_guard.rs`: **11 passed**, 0 failed
  - `tests/tui_state.rs`: **11 passed**, 0 failed
  - `tests/update_check.rs`: **8 passed**, 0 failed
  - `tests/vault_session.rs`: **13 passed**, 0 failed
  - Doc-tests: **0 passed**, 0 failed
  - **Total: 138 passed, 0 failed, 0 ignored.**
- Seluruh test terisolasi menggunakan `tempdir`, `CODEX_HOME`, `ClaudeCredentialStore::with_paths`, dan socket loopback lokal (`127.0.0.1:0`) tanpa menyentuh kredensial nyata pengguna.

## 🛡️ Security & Breaking Changes Check

- **Zero New Dependencies:** Tidak menyentuh `Cargo.toml` atau `Cargo.lock`.
- **Strict Blast Radius:** Hanya memodifikasi file milik `TKT-418-29` (`src/core/model.rs`, `src/core/session.rs`, `src/providers/agy.rs`, `src/providers/claude.rs`, `src/providers/codex.rs`, `src/cli/commands.rs`, dan `tests/*`). Tidak menyentuh file milik sibling `TKT-634-31` (`src/infra/*`, `src/core/vault.rs`, `src/core/update.rs`, `.github/*`, `scripts/*`, `npm/*`).
- **Breaking Changes:** Varian baru `RefreshError::Unsupported(String)` bersifat breaking bagi matcher eksternal yang exhaustive terhadap `RefreshError` (seluruh callsite di repo sudah diperbarui).
- **Secret Hygiene:** `CredentialEnvelope` `Debug` hanya mencetak nama key `extra`, pesan error JSON hanya menampilkan baris/kolom, URL OAuth divalidasi skemanya, dan ID Codex API key memakai prefix SHA-256 12-hex tanpa karakter secret.
- **Zero `unsafe` / Zero Production Panics:** Lolos `unsafe_code = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, dan `panic = "deny"`.
