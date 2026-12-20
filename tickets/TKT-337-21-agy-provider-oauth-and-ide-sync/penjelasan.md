# Penjelasan Implementasi — TKT-337-21 (Antigravity Provider, PKCE OAuth & Bundled SQLite IDE Sync)

## 📌 Feature Overview
Mengimplementasikan integrasi penuh provider Antigravity (`agy`) lintas-platform (Windows, macOS, Linux) tanpa ketergantungan Win32 Registry maupun `node.exe`:
- **`infra::http::HttpClient`**: Satu `reqwest::Client` yang direuse (pool koneksi) dengan `connect_timeout = 5s`, `timeout = 20s`, `user_agent` app, batas ukuran body 1 MiB, dan bounded retry (maks 2 retry dengan exponential backoff) **hanya** untuk error jaringan transient, HTTP 429, atau HTTP 5xx. HTTP 400/401/403 tidak pernah di-retry.
- **`infra::ide_sqlite`**: Pembaca read-only `state.vscdb` menggunakan `rusqlite` (`bundled`) di dalam `tokio::task::spawn_blocking` (tanpa runtime Node.js), deteksi direktori IDE lintas-OS, dekripsi DPAPI + AES-256-GCM (`v10`/`v11`), dan merge non-destruktif yang mempertahankan akun `cli`/`oauth`/`manual`.
- **`providers::agy`**: `AgyProvider` (`QuotaSupport::NativeCli`, `OAuthSupport::Supported`, `IdeSyncSupport::Supported`), `AgyKeyringStore` lossless (`service = "gemini:antigravity"`, `user = "antigravity"`), decoder JWT `id_token` anti-panic, dan `AgyOAuthClient` (PKCE S256, CSRF `state` constant-time, local `tokio::net::TcpListener` callback server, security headers, dan HTML escaping penuh untuk mencegah reflected XSS v2.1).
- **`tests/agy_provider.rs`**: 11 integration test terisolasi menggunakan local mock `TcpListener` dan `tempdir` SQLite DB tanpa menyentuh jaringan asli maupun OS keychain.

## 🔍 Changes Breakdown
| File | Ringkasan Perubahan |
| :--- | :--- |
| [Cargo.toml](file:///C:/Users/rivol/orca/workspaces/Script/ticket-21-agy-provider/Cargo.toml) & `Cargo.lock` | Menambah dependency: `dirs = "6"`, `hex = "0.4"`, `open = "5"`, `reqwest = { version = "0.12", default-features = false, features = ["json", "rustls-tls"] }`, `rusqlite = { version = "0.32", features = ["bundled"] }`, `sha2 = "0.10"`, `tokio = { version = "1", features = ["rt", "net", "io-util", "time", "sync", "process", "macros"] }`, `url = "2"`. |
| [src/infra/crypto.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-21-agy-provider/src/infra/crypto.rs) | Membuka visibilitas helper `unprotect_dpapi_bytes` menjadi `pub(crate)` agar dipakai ulang oleh `ide_sqlite.rs` pada Windows. |
| [src/infra/mod.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-21-agy-provider/src/infra/mod.rs) | Mengekspor modul `http` dan `ide_sqlite`. |
| [src/infra/http.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-21-agy-provider/src/infra/http.rs) | Implementasi `HttpClient` pooled, `HttpResponse`, batas ukuran response 1 MiB, `is_retryable_status`, dan redaksi query string pada log. |
| [src/infra/ide_sqlite.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-21-agy-provider/src/infra/ide_sqlite.rs) | Implementasi reader SQLite read-only (`SQLITE_OPEN_READ_ONLY \| SQLITE_OPEN_NO_MUTEX`), parser email JSON `secret://...` dengan fallback aman, decrypt Chromium `v10`/`v11`, dan `merge_ide_account` non-destruktif. |
| [src/providers/mod.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-21-agy-provider/src/providers/mod.rs) | Mengekspor modul `agy`. |
| [src/providers/agy.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-21-agy-provider/src/providers/agy.rs) | Implementasi `AgyProvider`, `AgyKeyringStore`, `OAuthEndpoints`, `OAuthCredentials`, `AgyOAuthClient`, `TokenRefresher` bridge, `classify_refresh_error`, PKCE/CSRF helpers, callback server, dan `escape_html`. |
| [tests/agy_provider.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-21-agy-provider/tests/agy_provider.rs) | 11 test terisolasi untuk XSS escaping, CSRF 403, refresh 400 tanpa retry, refresh 503→200 retry, JWT decoding, lossless envelope, redaksi `Debug`, dan SQLite read-only + merge rules. |

## 💡 Architectural Rationale ("The Why") & Rust Learning Notes
- **Mengapa `HttpClient` tidak memakai fitur `form` reqwest?** Form body dikirim dengan `url::form_urlencoded::Serializer` + header `application/x-www-form-urlencoded` sehingga kompatibel tanpa menebak feature flag antar versi `reqwest`.
- **Mengapa `TokenRefresher` (sync) menjalankan `refresh_async` di short-lived OS thread dengan `current_thread` runtime?** Karena trait `TokenRefresher` di `core::session` bersifat sinkron sementara binary memakai Tokio `current_thread` runtime. Memanggil `tokio::task::block_in_place` akan gagal kompilasi tanpa fitur `rt-multi-thread` (dan panic jika dijalankan pada `current_thread`). Dedicated thread + runtime kecil mencegah deadlock/panic sekaligus menjaga fitur `tokio` tetap minimal.
- **Mengapa `OAuthEndpoints` dipisahkan menjadi struct?** Agar `AgyOAuthClient` bisa diarahkan ke local mock `TcpListener` dalam integration test tanpa menyentuh server Google asli.
- **Catatan Parity Credential OAuth:** `DEFAULT_CLIENT_ID_HEX` dan `DEFAULT_CLIENT_SECRET_HEX` berasal dari parity implementasi v2.1 (`oauth.go`, di-XOR mask `0x5a`), bukan secret baru. Pengguna dapat menimpanya melalui env var `AGY_CLIENT_ID` dan `AGY_CLIENT_SECRET`.
- **Mengapa `escape_html` ditulis 10 baris tanpa crate tambahan?** Menghindari dependency baru hanya untuk escaping 5 karakter HTML standar (`&`, `<`, `>`, `"`, `'`).

## 💡 Improvements & Gaps Identified
- **Local Callback Server Ringan:** Menggunakan `tokio::net::TcpListener` langsung (tanpa menarik `hyper`/`axum` server) untuk 1 endpoint `/callback`, dengan batas read buffer 16 KiB.
- **Parsing Key SQLite Lebih Aman:** `extract_email_from_ide_key` mem-parse JSON setelah prefix `secret://` menggunakan `serde_json` terlebih dahulu sebelum fallback substring untuk format legacy/parsial.
- **Perbaikan Non-Windows:** Pada macOS/Linux, `decrypt_ide_master_key` mengembalikan `AppError::Unsupported` terstruktur dengan instruksi `agy-switch add` sampai dekripsi Keychain/Secret Service Chromium diimplementasikan.
- **Catatan Ukuran File:** `src/providers/agy.rs` berjumlah ~732 baris setelah `cargo fmt` karena menggabungkan keyring store, OAuth client, PKCE helpers, dan callback server dalam satu file sesuai batas seam tiket (`src/providers/agy.rs`). Untuk iterasi berikutnya, file ini dapat dipecah menjadi `src/providers/agy/{mod,keyring,oauth,callback}.rs` jika dibutuhkan.

## 🧪 Testing & Verification Evidence
Seluruh verifikasi dijalankan tanpa error dan tanpa warning:
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --all-targets --all-features -- -D warnings`: **PASS** (0 warnings)
- `cargo test --all-features`: **PASS** (**47 passed, 0 failed**: 26 unit tests, 11 `tests/agy_provider.rs`, 10 `tests/vault_session.rs`)
- `C:\Program Files\Git\bin\bash.exe C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`: **PASS** (`All checks passed.`, `cargo audit` dilewati karena belum terpasang)

Daftar test baru di `tests/agy_provider.rs` (11/11 passed):
- `agy_provider_reports_expected_capabilities`
- `oauth_credentials_debug_redacts_client_secret`
- `oauth_callback_escapes_xss_in_error_query_and_sets_security_headers`
- `oauth_callback_rejects_csrf_state_mismatch_with_403`
- `refresh_400_invalid_grant_returns_needs_reauth_with_zero_retries`
- `refresh_503_then_200_succeeds_after_retry`
- `decode_jwt_email_handles_valid_and_malformed_tokens`
- `lossless_credential_envelope_preserves_existing_auth_method_and_extra`
- `ide_sqlite_reads_readonly_and_merges_non_destructively`
- `extract_email_handles_json_and_legacy_fallback_keys`
- `escape_html_escapes_all_special_chars`

## 🛡️ Security & Zero-Suppression Check
- **Reflected XSS Fixed:** Query `?error=<script>alert(1)</script>` di-escape menjadi `&lt;script&gt;alert(1)&lt;/script&gt;`, disertai header `Cache-Control: no-store` dan `X-Content-Type-Options: nosniff`.
- **CSRF State Protection:** Dibandingkan dengan `constant_time_eq`; mismatch mengembalikan HTTP `403 Forbidden`.
- **Zero Secret Leaks:** `access_token`, `refresh_token`, `id_token`, dan `client_secret` dibungkus `secrecy::SecretString` (`[REDACTED]` di `Debug`), log HTTP menghapus query string URL, dan error klasifikasi OAuth tidak menyertakan raw body/secret.
- **Zero Panics & Zero Unsafe Baru:** Seluruh lint workspace (`unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `dbg_macro`, `unsafe_code`) lulus tanpa suppression tambahan.
