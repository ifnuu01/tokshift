---
id: TKT-568-23-cli-commands-and-json-contract
title: clap CLI Subcommands, Exit Codes & Backward-Compatible JSON
status: TODO
priority: P1
assignee: AI Worker (agy)
created_at: 2026-12-20
tags: [rust, cli, clap, json, contract]
---

# TKT-568-23: clap CLI Subcommands, Exit Codes & Backward-Compatible JSON

## 1. 🎯 Context & Objective ("The Why & What")
- **Masalah:** Parser CLI di `main.go` (1.607 baris) ditulis manual dengan if/else panjang, tidak memiliki `--help` terstruktur yang akurat, terkadang mencampur output log/error dengan stdout, dan tidak konsisten mengembalikan exit code non-zero saat error.
- **Tujuan Akhir:** Membangun boundary layer CLI yang bersih menggunakan `clap` 4 derive API, memisahkan stdout (hasil/JSON) vs stderr (error/diagnostik), mengembalikan `ExitCode` yang akurat, mendukung seluruh perintah parity v2.1 + flag `--provider` / `--format` / `--force` / `--no-color`, dan menjaga kompatibilitas JSON untuk `agy-ide-switch`.

## 2. 🛡️ Seams & Blast Radius (Batasan Wilayah Kerja)
- **File Target (Boleh Dibuat / Dimodifikasi):**
  - `Cargo.toml` (hanya tambah dependency tiket ini)
  - `src/main.rs`
  - `src/cli/mod.rs`
  - `src/cli/commands.rs`
  - `src/cli/output.rs`
  - `tests/cli.rs`
- **File Terlarang (DILARANG KERAS DIUBAH):**
  - Semua file Go lama (`*.go`, `go.mod`, `build.bat`, `agy-switch.exe`)
  - `src/core/*`, `src/providers/*`, `src/infra/*` (jika ada signature kurang, catat di `penjelasan.md` — jangan rombak logika core)
  - `agy-ide-switch/`
- **Dependensi Package:**
  - `clap = { version = "4", features = ["derive", "env"] }`
  - `tracing = "0.1"`
  - `tracing-subscriber = { version = "0.3", features = ["env-filter"] }`
  - `[dev-dependencies]`: `assert_cmd = "2"`, `predicates = "3"`

## 3. 📋 Acceptance Criteria (Kriteria Lolos Uji Terukur)
- [ ] 1. `clap` 4 derive parser mendukung global flags:
  - `--provider <agy|claude|codex>` (default `agy`, `env = "AGY_SWITCH_PROVIDER"`)
  - `--format <text|json>` (default `text`, plus alias `--json` untuk kompatibilitas v2.1)
  - `--silent` / `-s`, `--verbose` / `-v`, `--force`, `--ascii`, `--no-color` (juga hormati env `NO_COLOR` dan `IsTerminal`)
- [ ] 2. Subcommands lengkap dengan doc comments (`///`) untuk `--help`:
  - *(tanpa subcommand)*: meluncurkan TUI (jika bukan `--format json`)
  - `switch <target>` / `to <target>` (index 1-based atau email)
  - `best`
  - `next`
  - `status` (alias `list`, `ls`)
  - `usage [target]` (alias `quota`) dengan `--all`
  - `add` dengan `--token <token>` dan `--browser <choice>`
  - `sync`
  - `remove <target>` (alias `rm`, `del`, `delete`)
  - `guard` dengan `--threshold <pct>` dan `--dry-run`
  - `watch` dengan `--interval <dur>`, `--threshold <pct>`, `--dry-run`, `--once`
  - `vault check`
  - `config show` / `config path`
- [ ] 3. Output stdout vs stderr ketat:
  - Semua output hasil (tabel, JSON, pesan sukses) ditulis ke locked `io::stdout().lock()` dengan `writeln!` (bukan `println!` yang panic saat broken pipe).
  - Semua error dan diagnostik `tracing` diarahkan ke `stderr`.
  - `--verbose` mencetak full cause chain (`{err:?}`), default satu baris ringkas (`{err:#}`).
  - Return `ExitCode::SUCCESS` / `ExitCode::FAILURE` dari `main()` (jangan panggil `std::process::exit` di tengah fungsi).
- [ ] 4. **Kompatibilitas JSON `agy-ide-switch`:**
  - `status --json` mengembalikan `{ status, active, total, accounts: [{ index, email, name, source, active, token_health, quota }] }`.
  - `usage --json` mengembalikan `groups[]` sebagai source of truth dinamis beserta field ringkasan turunan (`lowest_limit`, `weighted_pct`, `email`, `last_checked`).
  - **Tidak ada** field statis `argon_weekly` yang dipaksa `100.0`.
- [ ] 5. Pesan error `NeedsReauth` menjelaskan dengan jelas apa yang terjadi & perintah perbaikannya (mis. `account requires re-authentication; run \`agy-switch add\` to re-login, or pass \`--force\``).
- [ ] 6. Indeks 1-based dari user dikonversi memakai `checked_sub(1)`, tidak pernah `idx - 1`.
- [ ] 7. Integration tests di `tests/cli.rs` (menggunakan `assert_cmd` + `tempdir` via env override vault/config/cache) memverifikasi exit code, stdout, stderr, dan broken-input handling.

## 4. 🧪 Edge Cases & Failure Scenarios (Skenario Ekstrem)
1. **Index `0` atau di luar range:** `agy-switch to 0` dan `agy-switch to 99` gagal dengan `ExitCode::FAILURE`, stdout kosong (mode text), pesan error jelas di stderr.
2. **Broken Pipe / Non-TTY:** Output `--format text` otomatis tanpa kode warna ANSI saat stdout bukan terminal atau `NO_COLOR=1`.
3. **Phase 2 Provider Dipilih pada MVP:** `--provider claude` / `--provider codex` keluar rapi dengan exit code non-zero dan pesan informatif `"provider 'claude' is not yet implemented in this build (Phase 2)"` — tidak panic.
4. **JSON Mode Saat Error:** `status --json` / `to 99 --json` mengembalikan JSON valid `{ "status": "error", "kind": "...", "message": "..." }` dan exit code non-zero.
5. **Secret Safety:** `--json` pada `status`/`usage` tidak pernah membocorkan `access_token`, `refresh_token`, atau `id_token`. (Perhatikan: `switch --json` v2.1 dulu mencetak raw tokens — di v3, *default* sembunyikan token dan hanya sertakan jika diperlukan secara eksplisit; catat perubahan keamanan ini di `penjelasan.md`!)

## 5. 💡 Worker Gap-Finding & Improvement Protocol
- Cek `agy-ide-switch/quota-helpers.js` dan `agy-ide-switch/extension.js` secara *read-only* untuk memastikan nama key JSON yang dibaca ekstensi IDE tidak rusak oleh skema baru.
- Tambahkan alias shorthand angka langsung `agy-switch 1` / `agy-switch 2` (kompatibilitas muscle-memory v2.1) jika tidak bentrok dengan subcommand `clap` (`external_subcommand` atau fallback arg).
- Catat temuan di `penjelasan.md` seksi `💡 Improvements & Gaps Identified`.

## 6. 🔬 Verification Commands (Cara Menguji Kebenaran)
- Format: `cargo fmt --all -- --check`
- Lint: `cargo clippy --all-targets --all-features -- -D warnings`
- Tests: `cargo test --all-features`
- Full Gate: `bash C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`

## 7. 📝 Deliverable Documentation
- File `tickets/TKT-568-23-cli-commands-and-json-contract/penjelasan.md` berisi:
  - 📌 Feature Overview
  - 🔍 Changes Breakdown (file + diff summary + dependency baru)
  - 💡 Architectural Rationale ("The Why") & Rust Learning Notes
  - 💡 Improvements & Gaps Identified
  - 🧪 Testing & Verification Evidence (raw output `tests/cli.rs` + `--help` snapshot)
  - 🛡️ Security & Zero-Suppression Check (penegasan stdout/stderr separation & tidak membocorkan token di JSON)
