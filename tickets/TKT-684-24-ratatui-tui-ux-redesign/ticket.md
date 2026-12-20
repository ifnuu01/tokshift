---
id: TKT-684-24-ratatui-tui-ux-redesign
title: ratatui Cross-Platform TUI Redesign & Session-Safe Refresh
status: TODO
priority: P1
assignee: AI Worker (agy)
created_at: 2026-12-20
tags: [rust, tui, ratatui, ux, anti-slop, cross-platform]
---

# TKT-684-24: ratatui Cross-Platform TUI Redesign & Session-Safe Refresh

## 1. 🎯 Context & Objective ("The Why & What")
- **Masalah:**
  1. `tui.go` (1.563 baris) memakai syscall Windows `msvcrt.dll` (`_getch`/`_kbhit`) dan `kernel32.dll`, sehingga tidak bisa jalan di macOS/Linux.
  2. Layout inspector di `tui.go:1399-1410` hardcode `Gemini 5-Hour`, `Gemini Weekly`, `Gemini 4 Argon`, dan `Claude & GPT 5h`, menampilkan Argon hantu.
  3. Membuka TUI langsung menukar credential global OS untuk semua akun non-aktif di background, mengganggu sesi `agy`/Orca lain.
- **Tujuan Akhir:** Membangun TUI modern, tenang, dan lintas-OS memakai `ratatui` 0.30 + `ratatui::crossterm` yang mematuhi `antislop-ui` (bersih, minim emoji/icon noise, fokus fungsi) dan `rust-craft` (arsitektur `App` / `draw` / `handle_events` murni + `ratatui::restore()` terjamin di semua exit path).

## 2. 🛡️ Seams & Blast Radius (Batasan Wilayah Kerja)
- **File Target (Boleh Dibuat / Dimodifikasi):**
  - `Cargo.toml` (hanya tambah dependency tiket ini)
  - `src/tui/mod.rs`
  - `src/tui/app.rs`
  - `src/tui/ui.rs`
  - `src/tui/events.rs`
  - `src/cli/commands.rs` (hanya sambungkan branch peluncuran TUI jika belum terhubung)
  - `tests/tui_state.rs`
- **File Terlarang (DILARANG KERAS DIUBAH):**
  - Semua file Go lama (`*.go`, `go.mod`, `build.bat`, `agy-switch.exe`)
  - `src/core/*`, `src/providers/*`, `src/infra/*`
- **Dependensi Package:**
  - `ratatui = "0.30"` (gunakan re-export `ratatui::crossterm` — JANGAN menambah crate `crossterm` terpisah agar versi selalu sinkron)

## 3. 📋 Acceptance Criteria (Kriteria Lolos Uji Terukur)
- [ ] 1. Struktur kode rapi:
  - `app.rs`: struct `App` menyimpan seluruh state & transisi murni (tanpa panggilan render).
  - `ui.rs`: fungsi render murni (`draw(&App, &mut Frame)`) — nol I/O, nol mutasi business logic.
  - `events.rs`: mapping keyboard/tick dengan filter **`KeyEventKind::Press`** (wajib di Windows agar aksi tidak terpanggil 2x).
  - `mod.rs`: lifecycle terminal (`let mut terminal = ratatui::init(); let res = run(...); ratatui::restore(); res`).
- [ ] 2. **Dynamic Quota Inspector:** Merender *seluruh* `QuotaGroup` dan `QuotaBucket` yang ada di `QuotaReport` akun terpilih (progress bar, persentase, dan countdown reset). Tidak ada teks hardcode `"Argon"`, `"Gemini 5-Hour"`, atau `"Claude 5h"`.
- [ ] 3. **Anti-Slop Visual Design:**
  - Palet Tokyo Night / Zinc yang tenang dan seragam (tanpa warna-warni pelangi acak di label atau icon dekoratif).
  - Mendukung mode `--ascii` dan `NO_COLOR`.
  - Glif minimal (`●`, `○`, `▸`, `─`, atau ASCII `*`, `o`, `>`, `-`).
- [ ] 4. **Responsive Layout:**
  - Lebar ≥ 90 kolom: 2-pane split (kiri: daftar akun + filter + status badge; kanan: dynamic quota inspector + token health & metadata akun).
  - Lebar < 90 kolom: layout vertikal bertumpuk (daftar di atas, inspector di bawah).
- [ ] 5. **Session-Safe Refresh (Anti-Logout):**
  - Saat TUI dibuka, tampilkan quota dari cache instan (*stale-while-revalidate*).
  - Refresh otomatis **hanya** untuk akun aktif.
  - Refresh seluruh akun (`R`) bersifat opt-in eksplisit. Jika ada proses `agy` lain terdeteksi berjalan, tampilkan prompt konfirmasi inline sebelum melakukan inspect-swap global.
- [ ] 6. **Token Health & Re-Auth UX:**
  - Tampilkan badge jelas per akun: `TOKEN 48m`, `EXPIRING`, `NEEDS RE-AUTH`, `OFFLINE/STALE`.
  - Jika user mencoba switch ke akun berstatus `NeedsReauth`, tampilkan banner instruksi jelas (jangan diam-diam logout).
- [ ] 7. **Full Keyboard UX:**
  - `↑/↓` atau `j/k` navigasi, `Enter` switch akun, `b` switch best, `r` refresh akun aktif, `R` refresh semua (opt-in), `s` sync IDE, `a` info/add flow, `d` delete dengan konfirmasi inline `[y/N]`, `/` mode filter/search instan (Esc untuk keluar filter), `?` toggle help overlay, `q`/`Esc` keluar.
- [ ] 8. **Non-blocking Async:** Semua pekerjaan I/O (refresh quota, sync IDE, switch) berjalan di task background dan mengirim hasil lewat bounded `tokio::sync::mpsc::channel(64)` — UI tidak pernah freeze.
- [ ] 9. Unit test menggunakan `ratatui::backend::TestBackend` untuk memverifikasi rendering wide & narrow, dynamic groups (tanpa Argon & dengan grup baru), filter `/`, delete confirm `[y/N]`, dan `KeyEventKind::Release` diabaikan.

## 4. 🧪 Edge Cases & Failure Scenarios (Skenario Ekstrem)
1. **Empty Vault (0 Akun):** Menampilkan empty state informatif yang menyebutkan penyebab dan langkah berikutnya (`No accounts in vault yet. Press [s] to sync from IDE or run 'agy-switch add'.`) — bukan layar kosong / panic.
2. **Terminal Sangat Kecil (60×18):** Tidak panic / overflow / layout terpotong aneh.
3. **KeyEventKind::Release di Windows:** Event `Release` untuk `Enter` atau `j` wajib diabaikan.
4. **Error Saat Loop TUI Berjalan:** `ratatui::restore()` tetap dipanggil sebelum mengembalikan `Err`, sehingga terminal user tidak pernah tertinggal dalam raw mode.
5. **Quota Group Kosong / Belum Di-fetch:** Menampilkan `"No quota data yet — press [r] to refresh"` yang jujur (bukan `0%` atau `100%` palsu!).

## 5. 💡 Worker Gap-Finding & Improvement Protocol
- Pertimbangkan merender provider tab bar di header (`[1] agy` aktif; `claude` dan `codex` ditampilkan halus sebagai `[Phase 2]` jika belum diimplementasi, atau disembunyikan hingga tersedia agar tidak melanggar prinsip antislop soal kontrol mati — putuskan dan catat alasannya di `penjelasan.md`).
- Tambahkan helper status banner berbatas waktu (`Instant`) agar pesan hasil switch/sync/error terlihat jelas tanpa mengganggu layar.
- Catat temuan di `penjelasan.md` seksi `💡 Improvements & Gaps Identified`.

## 6. 🔬 Verification Commands (Cara Menguji Kebenaran)
- Format: `cargo fmt --all -- --check`
- Lint: `cargo clippy --all-targets --all-features -- -D warnings`
- Tests: `cargo test --all-features`
- Full Gate: `bash C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`

## 7. 📝 Deliverable Documentation
- File `tickets/TKT-684-24-ratatui-tui-ux-redesign/penjelasan.md` berisi:
  - 📌 Feature Overview
  - 🔍 Changes Breakdown (file + diff summary)
  - 💡 Architectural Rationale ("The Why") & Rust Learning Notes
  - 💡 Improvements & Gaps Identified
  - 🧪 Testing & Verification Evidence (termasuk hasil render `TestBackend` snapshot wide/narrow & dynamic groups)
  - 🛡️ Security & Zero-Suppression Check
