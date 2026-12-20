---
id: TKT-104-19-rust-workspace-core-foundation
title: Rust Project Scaffold, Lints & Core Domain Types
status: TODO
priority: P0
assignee: AI Worker (agy)
created_at: 2026-12-20
tags: [rust, core, architecture, foundation]
---

# TKT-104-19: Rust Project Scaffold, Lints & Core Domain Types

## 1. 🎯 Context & Objective ("The Why & What")
- **Masalah:** `agy-switch` v2.1 berupa monolith Go (`package main`, Windows-only) dengan struct `Account` yang tidak melindungi secret, `AccountQuota` dengan field model statis (`ArgonWeek`, `Gemini5h`, `Claude5h`), dan rekonstruksi credential yang membuang field JSON baru dari upstream CLI.
- **Tujuan Akhir:** Menyiapkan fondasi crate Rust (`edition = "2024"`, MSRV `1.85`) yang mematuhi standar `rust-craft` secara ketat beserta tipe domain inti bebas ketergantungan OS/UI/HTTP:
  - `AppError` berbasis `thiserror` dengan `kind()` exhaustive (tanpa `_ =>`).
  - `AccountId` newtype tervalidasi (*parse, don't validate*) + `ProviderKind`.
  - `CredentialEnvelope` lossless menggunakan `secrecy::SecretString` dan `#[serde(flatten)] extra`.
  - Struktur kuota 100% dinamis (`QuotaReport`, `QuotaGroup`, `QuotaBucket`, `QuotaWindow`).
  - `TokenHealth` enum untuk mencegah overwrite token mati.
  - `AppConfig` tervalidasi dengan default aman untuk `guard` dan `scoring`.
  - Trait `AccountProvider` + `ProviderCapabilities` untuk mendukung `agy` (MVP), `claude`, dan `codex` (Phase 2).

## 2. 🛡️ Seams & Blast Radius (Batasan Wilayah Kerja)
- **File Target (Boleh Dibuat / Dimodifikasi):**
  - `Cargo.toml`
  - `clippy.toml`
  - `src/main.rs` (stub minimal `fn main() -> ExitCode` yang lulus kompilasi)
  - `src/lib.rs`
  - `src/core/mod.rs`
  - `src/core/error.rs`
  - `src/core/model.rs`
  - `src/core/config.rs`
  - `src/providers/mod.rs`
- **File Terlarang (DILARANG KERAS DIUBAH):**
  - Semua file Go lama (`*.go`, `go.mod`, `build.bat`, `agy-switch.exe`)
  - `agy-ide-switch/`
  - `docs/`
  - `tickets/` (kecuali membuat `penjelasan.md` di folder tiket ini)
- **Dependensi Package (Tambahkan di `Cargo.toml` dan catat di `penjelasan.md`):**
  - `thiserror = "2"` (domain error enum)
  - `anyhow = "1"` (hanya di `src/main.rs`)
  - `serde = { version = "1", features = ["derive"] }`
  - `serde_json = "1"`
  - `secrecy = { version = "0.10", features = ["serde"] }`
  - `chrono = { version = "0.4", features = ["serde"] }`
  - `toml = "0.8"` (untuk `config.toml`; atau versi stabil terbaru yang tersedia tanpa pre-release)

## 3. 📋 Acceptance Criteria (Kriteria Lolos Uji Terukur)
- [ ] 1. `Cargo.toml` memakai `edition = "2024"`, `rust-version = "1.85"`, lints `rust-craft` (`unsafe_code = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `todo = "deny"`, `unimplemented = "deny"`, `dbg_macro = "deny"`, `all = "warn"`, `pedantic = "warn"`, `print_stdout = "allow"`, `print_stderr = "allow"`), serta `[profile.release]` (`opt-level = "s"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true`) dan `[profile.dev.package."*"] opt-level = 2`.
- [ ] 2. `clippy.toml` mengizinkan `unwrap`/`expect`/`panic`/`dbg` hanya di tests.
- [ ] 3. `AccountId` menggunakan `#[serde(try_from = "String", into = "String")]` (BUKAN `transparent`), memvalidasi panjang 1..=254, trim/lowercase konsisten, menolak whitespace kosong & karakter kontrol.
- [ ] 4. `CredentialEnvelope` menyimpan `access_token`, `refresh_token`, `id_token` sebagai `Option<SecretString>` (implementasi `Debug` tidak pernah mencetak nilai token asli), `expiry: Option<DateTime<Utc>>`, serta `#[serde(flatten)] pub extra: serde_json::Map<String, serde_json::Value>` agar field asing (`auth_method`, dll.) lolos round-trip serialize/deserialize tanpa hilang.
- [ ] 5. `QuotaReport`, `QuotaGroup`, `QuotaBucket`, dan `QuotaWindow` (`FiveHour | Daily | Weekly | Custom(String)`) tidak memiliki field model statis apa pun (tidak ada `argon_weekly`, `gemini_5h`, `claude_5h`).
- [ ] 6. `TokenHealth` membedakan state secara eksplisit: `Healthy { remaining_secs: i64 }`, `ExpiringSoon { remaining_secs: i64 }`, `ExpiredRefreshable`, `NeedsReauth { reason: String }`, `TransientError { reason: String }`, `Unknown`.
- [ ] 7. `AppError` memakai `thiserror::Error` dengan `#[source]` / `#[from]` untuk menjaga cause chain, serta method `kind(&self) -> &'static str` dengan `match` exhaustive (tanpa `_ =>`).
- [ ] 8. `ProviderCapabilities` dan trait `AccountProvider` mendefinisikan `QuotaSupport` (`NativeCli | ExperimentalApi | Unsupported`), `OAuthSupport`, `IdeSyncSupport` tanpa memaksa semua provider mengimplementasikan fitur yang tidak dimilikinya.
- [ ] 9. `AppConfig` menggunakan `#[serde(default)]`, mendukung `guard.threshold_pct`, `guard.target_group`, `scoring.group_weights`, `scoring.window_weights`, `quota.cache_ttl_secs`, `tui.ascii_mode`, dan memvalidasi nilai batas (`0.0 < threshold_pct <= 100.0`, `cache_ttl_secs > 0`, dll.).
- [ ] 10. Unit tests komprehensif lulus dan `scripts/check.sh` lulus tanpa warning.

## 4. 🧪 Edge Cases & Failure Scenarios (Skenario Ekstrem)
1. **Input Kosong / Invalid:** `AccountId::parse("")`, `"   "`, string > 254 char, atau string berisi newline/null byte harus mengembalikan `Err(AppError::InvalidInput(..))` baik lewat `parse()` maupun `serde_json::from_str`.
2. **Boundary Values:** `AppConfig` dengan `threshold_pct = 0.0`, `-5.0`, `101.0`, atau `NaN` harus ditolak. `QuotaBucket` harus clamp `remaining_fraction` di rentang `0.0..=1.0`.
3. **Unknown Fields Round-Trip:** JSON `CredentialEnvelope` yang mengandung `"auth_method": "enterprise"`, `"future_nested": { "k": [1, 2] }` harus tetap utuh setelah deserialize → serialize.
4. **Secret Redaction:** `format!("{envelope:?}")` dipastikan mengandung `[REDACTED]` (atau tidak mengandung substring token asli).
5. **Backward Compatibility Serde:** Config TOML kosong (`""`) atau kehilangan beberapa field tetap ter-load menggunakan `Default`.

## 5. 💡 Worker Gap-Finding & Improvement Protocol
Worker agent diberikan mandat positif untuk:
- Memeriksa versi `rustc`/`cargo` dan crate stabil terbaru sebelum menulis `Cargo.toml` (tanpa upgrade ke pre-release).
- Mengidentifikasi apakah `secrecy::SecretString` versi 0.10 memerlukan custom serialize helper (ingat: `SecretString` sengaja tidak mengimplementasikan `Serialize` secara default untuk mencegah kebocoran tidak sengaja — buat helper serialization eksplisit khusus untuk layer vault yang terenkripsi atau wrap `SecretField`).
- Mencatat setiap gap atau keputusan desain tersebut di `penjelasan.md` pada seksi `💡 Improvements & Gaps Identified`.

## 6. 🔬 Verification Commands (Cara Menguji Kebenaran)
- Format: `cargo fmt --all -- --check`
- Lint: `cargo clippy --all-targets --all-features -- -D warnings`
- Tests: `cargo test --all-features`
- Full Gate: `bash C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`

## 7. 📝 Deliverable Documentation
- File `tickets/TKT-104-19-rust-workspace-core-foundation/penjelasan.md` berisi:
  - 📌 Feature Overview
  - 🔍 Changes Breakdown (file + diff summary + alasan tiap dependency baru)
  - 💡 Architectural Rationale ("The Why") & Rust Learning Notes
  - 💡 Improvements & Gaps Identified
  - 🧪 Testing & Verification Evidence (raw stdout/stderr dari `fmt`, `clippy`, `test`, `check.sh`)
  - 🛡️ Security & Zero-Suppression Check (konfirmasi zero `unwrap`/`expect`/`panic`/`unsafe` di kode produksi dan secret redaction lulus uji)
