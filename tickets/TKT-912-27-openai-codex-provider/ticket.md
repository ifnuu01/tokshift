---
id: TKT-912-27-openai-codex-provider
title: OpenAI Codex Provider (codex) Multi-Account Switcher
status: TODO
priority: P2
assignee: AI Worker (agy)
created_at: 2026-12-20
tags: [rust, provider, codex, openai, phase-2, cross-platform]
---

# TKT-912-27: OpenAI Codex Provider (`codex`) Multi-Account Switcher

> **Phase 2 Backlog** — Dikerjakan setelah MVP Antigravity (`TKT-19`..`TKT-25`) selesai dan terverifikasi.

## 1. 🎯 Context & Objective ("The Why & What")
- **Masalah:** Pengguna juga memakai **OpenAI Codex CLI (`codex`)** dengan beberapa akun (baik login ChatGPT OAuth maupun API key) dan ingin berpindah akun cepat dari `agy-switch` tanpa logout/re-login manual.
- **Tujuan Akhir:** Mengimplementasikan `CodexProvider` (`src/providers/codex.rs`) yang mendukung penyimpanan file `~/.codex/auth.json` maupun OS keychain sesuai konfigurasi `cli_auth_credentials_store` di `~/.codex/config.toml`, mendukung profil ChatGPT OAuth & `OPENAI_API_KEY`, dan memanfaatkan protokol anti-logout `SessionManager`.

## 2. 🛡️ Seams & Blast Radius (Batasan Wilayah Kerja)
- **File Target (Boleh Dibuat / Dimodifikasi):**
  - `src/providers/codex.rs`
  - `src/providers/mod.rs` (registrasi provider `codex`)
  - `src/cli/commands.rs` (aktifkan `--provider codex`)
  - `tests/codex_provider.rs`
- **File Terlarang (DILARANG KERAS DIUBAH):**
  - `src/providers/agy.rs`, `src/providers/claude.rs`
  - Semua file Go lama (`*.go`, `go.mod`)
- **Dependensi Package:**
  - Hanya gunakan crate yang sudah ada di `Cargo.toml` (TOML parser sudah ada sejak Ticket 19).

## 3. 📋 Acceptance Criteria (Kriteria Lolos Uji Terukur)
- [ ] 1. Membaca `~/.codex/config.toml` (jika ada) untuk mendeteksi backend credential (`file` vs `keyring` / `auto`) tanpa memodifikasi `config.toml`.
- [ ] 2. Mendukung dua mode autentikasi Codex melalui enum eksplisit (`CodexAuthMode::ChatGptOAuth | ApiKey`):
  - **ChatGPT OAuth:** menyimpan/mempertahankan `tokens` (`id_token`, `access_token`, `refresh_token`, `account_id`), `last_refresh`, dan seluruh field `extra`.
  - **API Key:** menyimpan `OPENAI_API_KEY` secara aman sebagai `SecretString`.
- [ ] 3. Mengintegrasikan **Capture-Before-Switch** agar token OAuth Codex yang diperbarui di background tidak pernah hilang saat switch.
- [ ] 4. `ProviderCapabilities`:
  - `quota_support`: `Unsupported` untuk profil API key; `ExperimentalApi` (graceful `N/A`) untuk ChatGPT OAuth.
  - `ide_sync`: `IdeSyncSupport::None`.
- [ ] 5. Terisolasi di namespace vault `ProviderKind::Codex`.
- [ ] 6. Unit & integration tests di `tempdir` (tidak menyentuh `~/.codex` asli!) memverifikasi switch OAuth ↔ OAuth, OAuth ↔ API Key, dan preservasi `account_id` + field asing.

## 4. 🧪 Edge Cases & Failure Scenarios (Skenario Ekstrem)
1. **Codex Belum Terpasang / `~/.codex/auth.json` Kosong:** Menampilkan pesan error yang jelas dan aman tanpa panic.
2. **Campuran Profil OAuth dan API Key:** Switch dari akun API Key ke akun OAuth menulis ulang format envelope yang benar tanpa mencampur field `OPENAI_API_KEY` dan `tokens`.
3. **Config TOML dengan Setting Lain:** Parsing `config.toml` mengabaikan setting yang tidak dikenal (`#[serde(default)]`, tanpa `deny_unknown_fields`).
4. **Secret Redaction:** `OPENAI_API_KEY` dan semua OAuth tokens tidak pernah tercetak di `Debug`, log, maupun pesan error.

## 5. 💡 Worker Gap-Finding & Improvement Protocol
- Verifikasi format penyimpanan keyring Codex di versi terbaru saat tiket mulai dikerjakan (mis. service name / account key format) dan dokumentasikan di `penjelasan.md`.
- Catat temuan di `penjelasan.md` seksi `💡 Improvements & Gaps Identified`.

## 6. 🔬 Verification Commands (Cara Menguji Kebenaran)
- Format: `cargo fmt --all -- --check`
- Lint: `cargo clippy --all-targets --all-features -- -D warnings`
- Tests: `cargo test --all-features`
- Full Gate: `bash C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`

## 7. 📝 Deliverable Documentation
- File `tickets/TKT-912-27-openai-codex-provider/penjelasan.md` berisi seluruh seksi standar dokumentasi tiket.
