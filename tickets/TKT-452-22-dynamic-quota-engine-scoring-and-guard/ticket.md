---
id: TKT-452-22-dynamic-quota-engine-scoring-and-guard
title: Dynamic Quota Engine, Adaptive Scoring, Guard & Watcher
status: TODO
priority: P1
assignee: AI Worker (agy)
created_at: 2026-12-20
tags: [rust, quota, dynamic-models, scoring, guard, watcher]
---

# TKT-452-22: Dynamic Quota Engine, Adaptive Scoring, Guard & Watcher

## 1. 🎯 Context & Objective ("The Why & What")
- **Masalah:**
  1. `quota.go:159-168` menginisialisasi `ArgonWeek: 100.0`, sehingga `HasArgon()` selalu `true` padahal `agy -p "/quota" --output-format json` live sekarang hanya memiliki `"Gemini Models"` dan `"Claude and GPT models"`.
  2. Bobot scoring di `quota.go:88-89` (`45/35/15/5`) tidak konsisten dengan `smart_switch.go:51` (`45/40/15`).
  3. `guard.go:53-59` memakai kondisi `if q.Gemini5h > 0`, yang salah jatuh ke `LowestLimit` saat kuota benar-benar `0.0%`.
  4. Inspeksi kuota akun non-aktif menukar credential global OS secara agresif tanpa deteksi proses `agy` aktif, berisiko mengganggu sesi terminal/Orca lain.
  5. Notifikasi `watch` memanggil `powershell.exe` (Windows-only).
- **Tujuan Akhir:**
  - Parser kuota 100% dinamis (`groups[] -> buckets[]`) yang langsung mendukung penambahan/penghapusan/rename model apa pun tanpa update binary.
  - Satu sumber kebenaran (*single source of truth*) untuk scoring dinamis yang menormalisasi bobot berdasarkan grup & window yang benar-benar ada (plus override `config.toml`).
  - Evaluator `guard` bebas bug `0.0%`, cache TTL atomik, `inspect_swap.json` aman (PID lock + crash recovery + kesadaran proses `agy` aktif), serta daemon `watch` dengan graceful Ctrl+C & `notify-rust`.

## 2. 🛡️ Seams & Blast Radius (Batasan Wilayah Kerja)
- **File Target (Boleh Dibuat / Dimodifikasi):**
  - `Cargo.toml` (hanya tambah dependency tiket ini)
  - `src/core/mod.rs` (export modul baru)
  - `src/core/quota.rs`
  - `src/core/scoring.rs`
  - `src/core/guard.rs`
  - `src/core/cache.rs`
  - `src/infra/mod.rs` (export modul baru)
  - `src/infra/notify.rs`
  - `src/infra/process.rs`
  - `tests/quota_guard.rs`
- **File Terlarang (DILARANG KERAS DIUBAH):**
  - Semua file Go lama (`*.go`, `go.mod`, `build.bat`, `agy-switch.exe`)
  - `src/cli/`, `src/tui/`
- **Dependensi Package:**
  - `notify-rust = "4"` (notifikasi desktop cross-platform: Windows Toast, macOS, Linux libnotify)
  - `sysinfo = { version = "0.33", default-features = false, features = ["system"] }` (cek PID hidup & deteksi proses `agy` aktif tanpa spawn `tasklist.exe` / flash console)

## 3. 📋 Acceptance Criteria (Kriteria Lolos Uji Terukur)
- [ ] 1. `parse_agy_quota_json(bytes, account_id, now)` mem-parse `command.data.groups[]` secara 100% dinamis menjadi `QuotaReport`. **Nol referensi hardcode ke `Argon`, `Gemini5h`, atau `Claude5h`**.
- [ ] 2. `QuotaWindow::from_raw(window, id, name)` memetakan `"5h"` / `"five hour"` → `FiveHour`, `"daily"` → `Daily`, `"weekly"` → `Weekly`, dan lainnya → `Custom(label)`.
- [ ] 3. `remaining_fraction` di-clamp ke `0.0..=1.0`, `remaining_pct` dibulatkan 1 desimal (`0.0..=100.0`), `reset_at` diparse sebagai `Option<DateTime<Utc>>` (string kosong = `None`).
- [ ] 4. **Single Scoring Engine** (`core::scoring::score_report(report, config)`):
  - Menghitung bobot dari **grup dan bucket yang benar-benar ada** (default window weights: `FiveHour = 3.0`, `Daily = 2.0`, `Weekly = 1.5`, `Custom = 1.0`, dikali `group_weight` dari `config.scoring.group_weights`, default `1.0`).
  - Otomatis menormalisasi total bobot ke `100%`. Jika grup kosong, kembalikan `None`/`0.0`.
  - Menghitung `lowest_pct` dan `primary_5h_pct` (`Option<f64>`) yang menghormati nilai `0.0%` secara akurat.
- [ ] 5. `core::guard::evaluate_guard`:
  - Jika `config.guard.target_group` diset (mis. `"gemini"`), evaluasi bucket terpendek/terbobot di grup itu; jika tidak ada, gunakan grup pertama / composite.
  - **Fix bug v2.1:** `0.0%` **tetap** dievaluasi sebagai `0.0%` (exhausted!), tidak pernah jatuh ke fallback `lowest_limit`.
  - Menghasilkan `GuardDecision` enum exhaustive: `Stay`, `Switch { target, reason }`, `DryRun { target, reason }`, `Exhausted { nearest_reset }`, `NoAlternative`.
- [ ] 6. `core::cache::QuotaCache` menyimpan cache TTL ke `quota_cache.json` secara atomik (`infra::fs::write_atomic`), mendukung stale-while-revalidate, dan tahan terhadap file cache lama/corrupt (fallback cache kosong + log `tracing::warn!`).
- [ ] 7. `infra::process` mendeteksi keberadaan PID hidup (lintas OS) dan proses `agy` yang sedang berjalan tanpa popup console.
- [ ] 8. **Safe Inspect-Swap Coordinator:**
  - `inspect_swap.json` dengan PID owner, timestamp, max age 2 menit, crash recovery, dan `note_user_switch` agar background inspect tidak pernah mengembalikan akun lama setelah user switch.
  - Saat proses `agy` lain sedang berjalan, sediakan mode aman (`AllowSwap::OnlyIfIdle` vs `AllowSwap::Force`) supaya background refresh tidak diam-diam merusak sesi aktif.
- [ ] 9. Daemon `watch` mendukung interval & threshold tervalidasi, shutdown bersih saat `tokio::signal::ctrl_c()`, dan trait `Notifier` (implementasi `DesktopNotifier` via `notify-rust` + mock di test).
- [ ] 10. Eksekusi subprocess `agy -p "/quota" --output-format json` menggunakan `tokio::process::Command` dengan `timeout`, serta `#[cfg(windows)] creation_flags(0x08000000)` (`CREATE_NO_WINDOW`) agar tidak pernah ada kedip console window!

## 4. 🧪 Edge Cases & Failure Scenarios (Skenario Ekstrem)
1. **Payload Tanpa Argon (Real Live Response 2026-12-20):** Fixture JSON hanya berisi `"Gemini Models"` dan `"Claude and GPT models"` → hasil hanya punya 2 grup, nol grup Argon hantu, total bobot tetap normal 100%.
2. **Payload Dengan Grup Baru Masa Depan:** Fixture JSON berisi grup fiktif `"Quantum Models"` dengan window `"daily"` dan `"monthly"` → parser, scoring, dan formatter menanganinya mulus tanpa panic/hilang data.
3. **Nilai Quota Tepat `0.0%`:** Target group = `0.0%`, grup lain = `100.0%` → `evaluate_guard` **wajib** memicu failover (bukan menganggap `0.0%` kosong).
4. **Target Group Tidak Ada di Provider:** Jika user mengkonfigurasi `target_group = "argon"` namun grup itu sudah dihapus provider → graceful fallback ke composite/grup pertama + warning di log (tidak error fatal/panic).
5. **NaN / Infinity / Fraction > 1.0 / Negatif:** Di-clamp aman ke `0.0..=100.0`.
6. **Inspect Swap Interrupted / Stale PID:** Marker milik PID mati otomatis di-recover ke akun original sebelum operasi berikutnya.
7. **User Switch di Tengah Inspect Swap:** Owner swap **tidak** boleh me-restore akun lama setelah marker diperbarui oleh switch user.

## 5. 💡 Worker Gap-Finding & Improvement Protocol
- Pastikan unit test menyertakan snapshot fixture JSON asli dari `agy -p "/quota" --output-format json` (2 grup tanpa Argon) dan fixture sintetis 3 grup (dengan model baru masa depan).
- Pertimbangkan menambahkan method `format_countdown(reset_at, now)` yang pure & mudah dites di `core::quota` agar bisa dipakai bersama oleh CLI (`output.rs`) dan TUI (`ui.rs`) tanpa duplikasi.
- Catat temuan di `penjelasan.md` seksi `💡 Improvements & Gaps Identified`.

## 6. 🔬 Verification Commands (Cara Menguji Kebenaran)
- Format: `cargo fmt --all -- --check`
- Lint: `cargo clippy --all-targets --all-features -- -D warnings`
- Tests: `cargo test --all-features`
- Full Gate: `bash C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`

## 7. 📝 Deliverable Documentation
- File `tickets/TKT-452-22-dynamic-quota-engine-scoring-and-guard/penjelasan.md` berisi:
  - 📌 Feature Overview
  - 🔍 Changes Breakdown (file + diff summary + dependency baru)
  - 💡 Architectural Rationale ("The Why") & Rust Learning Notes
  - 💡 Improvements & Gaps Identified
  - 🧪 Testing & Verification Evidence (termasuk uji fixture tanpa Argon, grup baru masa depan, dan bug `0.0%`)
  - 🛡️ Security & Zero-Suppression Check
