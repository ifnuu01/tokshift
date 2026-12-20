---
id: TKT-337-21-agy-provider-oauth-and-ide-sync
title: Antigravity Provider, PKCE OAuth & Bundled SQLite IDE Sync
status: TODO
priority: P0
assignee: AI Worker (agy)
created_at: 2026-12-20
tags: [rust, agy, oauth, sqlite, cross-platform, security]
---

# TKT-337-21: Antigravity Provider, PKCE OAuth & Bundled SQLite IDE Sync

## 1. 🎯 Context & Objective ("The Why & What")
- **Masalah:** Integrasi Antigravity di v2.1 bergantung pada Win32 Credential Manager (`wincred.go`), Registry browser lookup (`oauth.go`), unescaped HTML error template (reflected XSS di `oauth.go:681-682`), pembuatan `http.Client` baru tiap request, dan IDE sync yang memanggil `node -e` (`node:sqlite`) di `%APPDATA%` (`idesync.go`).
- **Tujuan Akhir:** Mengimplementasikan `AgyProvider` yang cross-platform (Windows, macOS, Linux) dan tahan update:
  - Membaca/menulis credential Antigravity via `keyring` (`service = "gemini:antigravity"`, `user = "antigravity"`) secara lossless.
  - Client HTTP tunggal yang direuse (`infra::http`) dengan timeout eksplisit & bounded retry untuk 5xx/network error transient.
  - OAuth 2.0 PKCE S256 + CSRF state browser login dengan HTML escaping ketat dan browser launcher lintas-OS (`open`).
  - IDE `state.vscdb` sync menggunakan `rusqlite` (`bundled`) — nol ketergantungan Node.js saat runtime.

## 2. 🛡️ Seams & Blast Radius (Batasan Wilayah Kerja)
- **File Target (Boleh Dibuat / Dimodifikasi):**
  - `Cargo.toml` (hanya tambah dependency yang diperlukan tiket ini)
  - `src/infra/mod.rs` (export modul baru)
  - `src/infra/http.rs`
  - `src/infra/ide_sqlite.rs`
  - `src/providers/mod.rs` (jika perlu tweak minor signature trait)
  - `src/providers/agy.rs`
  - `tests/agy_provider.rs`
- **File Terlarang (DILARANG KERAS DIUBAH):**
  - Semua file Go lama (`*.go`, `go.mod`, `build.bat`, `agy-switch.exe`)
  - `src/core/vault.rs`, `src/core/session.rs`
  - `agy-ide-switch/`
- **Dependensi Package:**
  - `tokio = { version = "1", features = ["rt", "net", "io-util", "time", "sync", "process", "macros"] }` (jangan pakai `"full"`)
  - `reqwest = { version = "0.12", default-features = false, features = ["json", "rustls-tls", "form"] }` (atau `0.13` dengan fitur `rustls` — cek docs versi yang dipakai)
  - `sha2 = "0.10"` (PKCE S256)
  - `open = "5"` (buka browser cross-platform)
  - `rusqlite = { version = "0.32", features = ["bundled"] }` (baca `state.vscdb` read-only tanpa `node.exe`)
  - `dirs = "6"` (lokasi config/app-data cross-platform)
  - `url = "2"` (encoding URL OAuth aman)
  - `html-escape = "0.2"` (atau fungsi escape HTML kecil 10 baris bebas dep)

## 3. 📋 Acceptance Criteria (Kriteria Lolos Uji Terukur)
- [ ] 1. `infra::http::HttpClient` membangun **satu** `reqwest::Client` dengan `connect_timeout = 5s`, `timeout = 20s`, `user_agent` app, serta bounded retry (maks 2 retry exponential backoff) **hanya** untuk error jaringan transient / HTTP 429 / 5xx — tidak pernah retry pada HTTP 400/401/403 (`invalid_grant`).
- [ ] 2. `AgyProvider` mengimplementasikan `AccountProvider` dengan `ProviderCapabilities` (`QuotaSupport::NativeCli`, `OAuthSupport::PkceBrowserAndToken`, `IdeSyncSupport::SqliteLocal`).
- [ ] 3. Pembacaan/penulisan OS keyring `gemini:antigravity` memakai `CredentialEnvelope` lossless (tidak pernah hardcode `auth_method: "consumer"` ketika field asli sudah ada; default `"consumer"` hanya saat membuat akun baru dari OAuth).
- [ ] 4. Klasifikasi error refresh token akurat:
  - HTTP 400/401 dengan `"invalid_grant"` / `"invalid_client"` / revoked → `TokenHealth::NeedsReauth { reason }`
  - Timeout / DNS / HTTP 5xx → `TokenHealth::TransientError { reason }`
  - Jangan pernah mencetak `access_token`, `refresh_token`, atau `client_secret` ke log maupun pesan error.
- [ ] 5. Browser OAuth flow menggunakan PKCE S256 + random CSRF `state` (validasi constant-time comparison jika memungkinkan), bind port lokal `127.0.0.1` (range `19876..19950` atau ephemeral `0`), timeout 3 menit, header security (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`), dan **HTML escaping penuh** pada `{{TITLE}}` dan `{{MESSAGE}}` (memperbaiki XSS di v2.1).
- [ ] 6. OAuth client credentials mendukung override env var `AGY_CLIENT_ID` dan `AGY_CLIENT_SECRET`. Catat di `penjelasan.md` bahwa credential bawaan berasal dari parity v2.1 (bukan secret baru).
- [ ] 7. `infra::ide_sqlite` membuka `state.vscdb` secara **read-only** (`OpenFlags::SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX`) menggunakan `rusqlite` bundled di dalam `spawn_blocking`, mencari lokasi standar lintas-OS:
  - Windows: `%APPDATA%\Antigravity IDE` dan `%APPDATA%\Antigravity`
  - macOS: `~/Library/Application Support/Antigravity IDE` dan `Antigravity`
  - Linux: `$XDG_CONFIG_HOME` / `~/.config/Antigravity IDE` dan `Antigravity`
- [ ] 8. Merge rule IDE sync non-destruktif (parity v2.1): tidak pernah menghapus akun yang ada, tidak pernah menimpa akun `cli`/`oauth`, hanya menambah akun baru atau memperbarui token akun ber-source `ide`.
- [ ] 9. Unit & integration tests (pakai mock HTTP / in-memory SQLite temp file — tanpa menyentuh jaringan asli atau credential OS asli).

## 4. 🧪 Edge Cases & Failure Scenarios (Skenario Ekstrem)
1. **Reflected XSS pada OAuth Callback:** Query `?error=<script>alert(1)</script>` wajib di-escape menjadi `&lt;script&gt;...` di response HTML.
2. **CSRF State Mismatch:** Callback dengan `state` salah mengembalikan HTTP 403 dan menolak authorization code.
3. **Token Refresh Classification:** Simulasi HTTP 400 `{"error":"invalid_grant"}` → `NeedsReauth` (0 retry); simulasi HTTP 503 lalu 200 → sukses setelah retry.
4. **IDE `state.vscdb` Tidak Ada / Terkunci:** Mengembalikan `AppError::NotFound` / `IdeSync` yang informatif (tidak panic, tidak mengosongkan vault).
5. **JWT `id_token` Decoding:** Token malformed / non-base64 / tanpa claim `email` mengembalikan `None` (bukan panic).
6. **Platform macOS/Linux Decrypt:** Jika mekanisme dekripsi OS keystore IDE berbeda/belum tersedia di non-Windows, kembalikan pesan error terstruktur yang jelas (`Unsupported` / panduan pakai `agy-switch add`).

## 5. 💡 Worker Gap-Finding & Improvement Protocol
- Evaluasi `tokio::net::TcpListener` untuk local OAuth callback server (menghindari dependency server HTTP berat seperti `hyper`/`axum` hanya untuk 1 route `/callback`).
- Periksa parsing email dari key SQLite `secret://{"extensionId":"...","key":"ag.account.<email>"}` — gunakan `serde_json` untuk parse JSON setelah prefix `secret://` jika valid, bukan hanya `trim_end_matches`, agar lebih aman terhadap variasi format.
- Catat temuan di `penjelasan.md` seksi `💡 Improvements & Gaps Identified`.

## 6. 🔬 Verification Commands (Cara Menguji Kebenaran)
- Format: `cargo fmt --all -- --check`
- Lint: `cargo clippy --all-targets --all-features -- -D warnings`
- Tests: `cargo test --all-features`
- Full Gate: `bash C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`

## 7. 📝 Deliverable Documentation
- File `tickets/TKT-337-21-agy-provider-oauth-and-ide-sync/penjelasan.md` berisi:
  - 📌 Feature Overview
  - 🔍 Changes Breakdown (file + diff summary + dependency baru)
  - 💡 Architectural Rationale ("The Why") & Rust Learning Notes
  - 💡 Improvements & Gaps Identified
  - 🧪 Testing & Verification Evidence
  - 🛡️ Security & Zero-Suppression Check (bukti XSS escape, zero secret leak di log/Debug)
