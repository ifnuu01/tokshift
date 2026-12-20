---
id: TKT-963-28-update-check-command
title: Update Check Command & Cached 24h Release Notifier
status: TODO
priority: P1
assignee: AI Worker (agy)
created_at: 2026-12-20
tags: [rust, cli, update, semver, npm, github-releases]
---

# TKT-963-28: Update Check Command & Cached 24h Release Notifier

## 1. 🎯 Context & Objective ("The Why & What")
- **Masalah:** Pengguna belum memiliki cara bawaan untuk mengetahui apakah ada rilis terbaru `agy-switch` di npm registry maupun GitHub Releases.
- **Tujuan Akhir:**
  - Menambahkan modul `src/core/update.rs` yang murni & teruji (semver parsing/comparison tanpa pre-release drift, cache TTL 24 jam via `update_check.json`, deteksi metode instalasi npm vs standalone).
  - Menambahkan subcommand `agy-switch update` dan `agy-switch update --check` (mendukung `--format json` / `--json`).
  - Memeriksa `https://registry.npmjs.org/agy-switch/latest` dengan fallback `https://api.github.com/repos/ifnuu01/agy-switch/releases/latest` memakai `infra::http::HttpClient` yang sudah ada (reused client + timeout).
  - Menampilkan 1 baris hint halus saat ada versi baru di mode teks non-silent/interaktif ketika cache 24 jam menunjukkan versi baru (menghormati `--silent`, `--json`, dan `AGY_SWITCH_NO_UPDATE_CHECK=1`).
  - **Tidak** menimpa binary secara diam-diam: berikan instruksi akurat (`npm install -g agy-switch@latest` jika dari npm, atau link release GitHub jika standalone).

## 2. 🛡️ Seams & Blast Radius (Batasan Wilayah Kerja)
- **File Target (Boleh Dibuat / Dimodifikasi):**
  - `src/core/update.rs`
  - `src/core/mod.rs` (hanya export `pub mod update;`)
  - `src/cli/mod.rs` (tambah `Command::Update { check: bool }` + `ENV_UPDATE_CACHE_PATH` / `ENV_NO_UPDATE_CHECK`)
  - `src/cli/commands.rs` (handler `cmd_update` + hint cache pasif non-blocking)
  - `src/cli/output.rs` (helper `render_update` text & JSON)
  - `tests/update_check.rs`
- **File Terlarang (DILARANG KERAS DIUBAH):**
  - `Cargo.toml`, `Cargo.lock` (gunakan crate yang sudah ada: `reqwest`, `serde`, `serde_json`, `chrono`, `tracing`, `thiserror`, `anyhow` — **nol** dependency baru!)
  - `src/providers/*`, `src/tui/*`, `src/core/vault.rs`, `src/core/session.rs`
  - Legacy Go files (`*.go`, `go.mod`, `build.bat`, `agy-switch.exe`)

## 3. 📋 Acceptance Criteria (Kriteria Lolos Uji Terukur)
- [ ] 1. `core::update::SemVer` mem-parse versi `X.Y.Z` (menerima prefix `v` opsional, mengabaikan suffix build metadata jika ada, membandingkan numeric `major`/`minor`/`patch` dengan benar sehingga `3.10.0 > 3.2.0` dan `3.0.1 > 3.0.0`).
- [ ] 2. `UpdateSource` & `UpdateChecker`:
  - Primary: npm registry (`https://registry.npmjs.org/agy-switch/latest`, membaca field `"version"`).
  - Fallback: GitHub Releases (`https://api.github.com/repos/ifnuu01/agy-switch/releases/latest`, membaca `"tag_name"` dan `"html_url"`).
  - URL bisa di-override di struct/constructor untuk unit test lokal (mock `tokio::net::TcpListener`, nol akses internet asli di test).
- [ ] 3. `UpdateCache` (`update_check.json`):
  - TTL 24 jam (`86_400` detik), atomic write via `infra::fs::write_atomic`.
  - File cache hilang atau corrupt -> graceful `None` + `tracing::warn!` (tidak panic / tidak gagalkan CLI).
- [ ] 4. `InstallMethod` detection (`InstallMethod::Npm | Standalone`):
  - Mendeteksi bila dijalankan lewat launcher npm (mis. env var `AGY_SWITCH_INSTALL_METHOD=npm` atau path berisi `node_modules`).
  - Mengembalikan command upgrade yang sesuai (`npm install -g agy-switch@latest` vs URL GitHub Releases).
- [ ] 5. Subcommand `agy-switch update` & `agy-switch update --check`:
  - Text mode: menampilkan versi saat ini, versi terbaru, status (`up to date` / `update available`), dan langkah update.
  - JSON mode: `{ "status": "ok", "current_version", "latest_version", "update_available", "source", "release_url", "install_method", "upgrade_hint" }`.
  - Jika kedua endpoint gagal, error rapi di stderr / JSON error + exit code non-zero.
- [ ] 6. Hint pasif: hanya dibaca dari cache lokal (`update_check.json`) — **tidak pernah** memblokir startup CLI dengan request jaringan — dan otomatis mati jika `--silent`, `--format json`/`--json`, atau `AGY_SWITCH_NO_UPDATE_CHECK=1`.
- [ ] 7. Zero `unwrap`/`expect`/`panic`/`unsafe` di kode produksi; zero dependency baru.

## 4. 🧪 Edge Cases & Failure Scenarios (Skenario Ekstrem)
1. **Perbandingan SemVer:** `3.10.0 > 3.2.0`, `v3.0.1 == 3.0.1`, `3.0.0-alpha.1` / string invalid -> error parse terkendali (tidak panic).
2. **npm 404 / 503 → Fallback GitHub 200:** Berhasil mengembalikan versi dari GitHub Releases dengan `source = "github"`.
3. **Kedua Endpoint Gagal:** Mengembalikan `Err` yang jelas (tanpa panic / tanpa timeout gantung).
4. **Cache Corrupt / Expired (> 24h):** Corrupt tidak crash; expired memicu fetch ulang saat `update` dipanggil.
5. **Hint Pasif Suppressed:** `AGY_SWITCH_NO_UPDATE_CHECK=1`, `--silent`, dan `--json` tidak pernah mencetak hint di stdout.

## 5. 💡 Worker Gap-Finding & Improvement Protocol
- Pastikan `tests/update_check.rs` memakai local mock `TcpListener` dan `tempfile::tempdir()` (zero real network!).
- Periksa apakah `npm/agy-switch/bin/cli.js` perlu tahu tentang env var instalasi (jangan ubah di tiket ini kalau di luar seam — catat saja sebagai saran di `penjelasan.md`).

## 6. 🔬 Verification Commands (Cara Menguji Kebenaran)
- Format: `cargo fmt --all -- --check`
- Lint: `cargo clippy --all-targets --all-features -- -D warnings`
- Tests: `cargo test --all-features`
- Full Gate: `bash C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`

## 7. 📝 Deliverable Documentation
- File `tickets/TKT-963-28-update-check-command/penjelasan.md` berisi seluruh seksi standar dokumentasi tiket.
