---
id: TKT-791-25-npm-cross-platform-packaging-and-ci
title: npm Optional-Deps Packaging, GitHub Actions CI & Docs
status: TODO
priority: P1
assignee: AI Worker (agy)
created_at: 2026-12-20
tags: [npm, packaging, ci, github-actions, release, docs]
---

# TKT-791-25: npm Optional-Deps Packaging, GitHub Actions CI & Docs

## 1. 🎯 Context & Objective ("The Why & What")
- **Masalah:** Distribusi v2.1 hanya berupa `agy-switch.exe` hasil `build.bat` lokal di Windows, tanpa CI otomatis, tanpa dukungan macOS/Linux, dan tanpa instalasi satu perintah lintas-OS via `npm`.
- **Tujuan Akhir:** Menyediakan distribusi `npm` modern memakai pola **`optionalDependencies` platform packages** (seperti `esbuild`/`biome`/`turbo` — tanpa `postinstall` script), workflow GitHub Actions untuk CI (`fmt`, `clippy`, `test`, `audit`) dan release matrix 5 target OS/CPU, serta pembaruan `README.md` untuk v3.

## 2. 🛡️ Seams & Blast Radius (Batasan Wilayah Kerja)
- **File Target (Boleh Dibuat / Dimodifikasi):**
  - `npm/agy-switch/package.json`
  - `npm/agy-switch/bin/cli.js`
  - `npm/agy-switch-win32-x64/package.json`
  - `npm/agy-switch-darwin-arm64/package.json`
  - `npm/agy-switch-darwin-x64/package.json`
  - `npm/agy-switch-linux-x64-gnu/package.json`
  - `npm/agy-switch-linux-arm64-gnu/package.json`
  - `scripts/package-npm.mjs` (helper untuk copy binary & sinkronisasi versi di semua `package.json`)
  - `.github/workflows/rust.yml`
  - `.github/workflows/release.yml`
  - `README.md` (dokumentasi v3 — tetap catat legacy v2.1 Go jika masih ada di branch)
- **File Terlarang (DILARANG KERAS DIUBAH):**
  - `src/` (ticket ini fokus packaging, CI, & dokumentasi)
  - Semua file Go lama (`*.go`, `go.mod`, `build.bat`)
  - `agy-ide-switch/`
- **Dependensi Package:**
  - Zero runtime dependencies di `npm/agy-switch/package.json` (hanya `optionalDependencies` ke 5 platform packages).

## 3. 📋 Acceptance Criteria (Kriteria Lolos Uji Terukur)
- [ ] 1. `npm/agy-switch/bin/cli.js` (~40–60 baris Node.js ESM/CJS kompatibel Node ≥ 18) memetakan `(process.platform, process.arch)` ke package binary yang sesuai, menangani sinyal exit code secara transparan (`stdio: 'inherit'`), dan menampilkan pesan error informatif jika platform tidak didukung (tidak crash dengan stack trace membingungkan).
- [ ] 2. Masing-masing platform package memiliki field `os`, `cpu`, `version`, dan `files` yang tepat (`["bin/"]`). Untuk Linux gunakan `libc: ["glibc"]` jika relevan.
- [ ] 3. **Zero `postinstall` script** di `package.json` agar aman di corporate proxy dan environment dengan `--ignore-scripts`.
- [ ] 4. `scripts/package-npm.mjs` dapat dijalankan lokal maupun di CI untuk memverifikasi sinkronisasi versi antara `Cargo.toml` dan semua 6 `npm/*/package.json`.
- [ ] 5. `.github/workflows/rust.yml` menjalankan:
  - `cargo fmt --all -- --check`
  - `cargo clippy --all-targets --all-features -- -D warnings`
  - `cargo test --all-features`
  - `cargo audit` (dengan `cargo install cargo-audit --locked`)
  - Test launcher JS `node --test` atau smoke check `npm/agy-switch/bin/cli.js --version` dengan binary release lokal di runner.
- [ ] 6. `.github/workflows/release.yml` (trigger `v*` tag / `workflow_dispatch`) membangun 5 target (`x86_64-pc-windows-msvc`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`), menyiapkan artifact npm packages, dan punya step publish terproteksi (`NPM_TOKEN` / OIDC provenance).
- [ ] 7. `cargo build --release` lulus lokal di Windows dan `node npm/agy-switch/bin/cli.js --version` berhasil mengeksekusi binary hasil build (via copy ke `npm/agy-switch-win32-x64/bin/agy-switch.exe` saat smoke test, jangan commit file `.exe` ke git — tambahkan di `.gitignore`!).
- [ ] 8. `README.md` diperbarui dengan jelas: instalasi via `npm`/`npx`, dukungan Windows/macOS/Linux, fitur Dynamic Quota & Anti-Logout, referensi command CLI/TUI, dan cara build dari source Rust.

## 4. 🧪 Edge Cases & Failure Scenarios (Skenario Ekstrem)
1. **Platform / Arch Tidak Didukung (mis. `freebsd-x64`):** `bin/cli.js` mencetak pesan jelas ke `stderr` + exit code `1` (bukan uncaught exception).
2. **Binary Optional Dep Tidak Terpasang (mis. `--no-optional`):** `bin/cli.js` memberi petunjuk jelas untuk reinstall tanpa `--no-optional`.
3. **Propagation Exit Code & Ctrl+C:** Ketika binary Rust keluar dengan code `1` atau `2`, launcher Node wajib keluar dengan exit code yang sama persis.
4. **Versi Drift:** `scripts/package-npm.mjs --check-versions` gagal jika ada satu saja `package.json` yang versinya tidak cocok dengan `Cargo.toml`.
5. **Repo Hygiene:** Tidak ada binary hasil build (`target/`, `npm/*/bin/*.exe`) yang ter-commit ke git.

## 5. 💡 Worker Gap-Finding & Improvement Protocol
- Pastikan scope nama paket npm mudah diganti di satu tempat (mis. `@agy-switch/*` atau unscoped `agy-switch-*` — cek apakah ada konflik catatan di `docs/V3_RUST_REWRITE_ANALYSIS.md`).
- Sertakan `.gitignore` update untuk `target/` dan `npm/*/bin/agy-switch*` agar `git status` selalu bersih.
- Catat temuan di `penjelasan.md` seksi `💡 Improvements & Gaps Identified`.

## 6. 🔬 Verification Commands (Cara Menguji Kebenaran)
- Rust Gate: `cargo build --release` dan `bash C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`
- Version Check: `node scripts/package-npm.mjs --check-versions`
- Launcher Smoke Test: `node npm/agy-switch/bin/cli.js --version` (setelah copy release binary lokal)

## 7. 📝 Deliverable Documentation
- File `tickets/TKT-791-25-npm-cross-platform-packaging-and-ci/penjelasan.md` berisi:
  - 📌 Feature Overview
  - 🔍 Changes Breakdown (file + diff summary)
  - 💡 Architectural Rationale ("The Why")
  - 💡 Improvements & Gaps Identified
  - 🧪 Testing & Verification Evidence (ukuran binary release, output smoke test `cli.js`, validasi YAML)
  - 🛡️ Security & Zero-Suppression Check (konfirmasi zero `postinstall`, tidak ada binary besar ter-commit)
