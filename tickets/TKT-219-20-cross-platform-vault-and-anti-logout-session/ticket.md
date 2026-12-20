---
id: TKT-219-20-cross-platform-vault-and-anti-logout-session
title: Cross-Platform AES-GCM Vault & Anti-Logout Session Manager
status: TODO
priority: P0
assignee: AI Worker (agy)
created_at: 2026-12-20
tags: [rust, security, vault, anti-logout, cross-platform]
---

# TKT-219-20: Cross-Platform AES-GCM Vault & Anti-Logout Session Manager

## 1. 🎯 Context & Objective ("The Why & What")
- **Masalah:**
  1. Vault v2.1 hanya berjalan di Windows (DPAPI `crypt32.dll` + `kernel32.dll` `LockFileEx`).
  2. Penyebab utama logout mendadak dan prompt verifikasi berulang di v2.1 adalah:
     - Tidak ada **Capture-Before-Switch** (`main.go:1013-1084`) sehingga `refresh_token` yang sudah dirotasi oleh CLI aktif hilang permanen saat pindah ke akun lain.
     - Refresh gagal tetap menimpa OS credential store dengan token mati (`main.go:1058`).
     - Envelope credential direkonstruksi ulang secara lossy (`main.go:1081`).
- **Tujuan Akhir:**
  - Membangun `infra::crypto` (AES-256-GCM + master key 32-byte di OS Keychain via `keyring`), `infra::fs` (atomic temp-file + `sync_all` + `rename` + `std::fs::File::lock()`), dan `core::vault` (Vault v3 + `.bak` recovery + migrator satu arah `#[cfg(windows)]` DPAPI v2 & v1 plaintext).
  - Membangun `core::session::SessionManager` yang menegakkan protokol anti-logout: **Capture-Before-Switch → Verify-Before-Activate → Lossless Write → Switch Event Emission**.

## 2. 🛡️ Seams & Blast Radius (Batasan Wilayah Kerja)
- **File Target (Boleh Dibuat / Dimodifikasi):**
  - `Cargo.toml` (hanya tambah dependency yang dibutuhkan untuk tiket ini)
  - `src/infra/mod.rs`
  - `src/infra/fs.rs`
  - `src/infra/crypto.rs`
  - `src/core/mod.rs` (hanya tambah export modul baru)
  - `src/core/vault.rs`
  - `src/core/session.rs`
  - `tests/vault_session.rs`
- **File Terlarang (DILARANG KERAS DIUBAH):**
  - Semua file Go lama (`*.go`, `go.mod`, `build.bat`, `agy-switch.exe`)
  - `src/core/model.rs` (kecuali benar-benar dibutuhkan field minor — catat jelas jika diubah)
  - `src/cli/`, `src/tui/` (belum ada / tiket terpisah)
- **Dependensi Package:**
  - `aes-gcm = "0.10"` (enkripsi vault cross-platform AES-256-GCM)
  - `rand = "0.9"` atau `getrandom` (nonce 12-byte & master key 32-byte CSPRNG)
  - `base64 = "0.22"`
  - `keyring = "3"` (master key di Win CredMan / macOS Keychain / Linux Secret Service)
  - `tempfile = "3"` (di `[dev-dependencies]` atau untuk atomic temp sibling di dir yang sama)
  - Khusus `#[cfg(windows)]` untuk migrasi baca DPAPI v2: gunakan `windows-sys` minimal feature (`Win32_Security_Cryptography`, `Win32_Foundation`) atau crate terpercaya; isolasi `unsafe` sekecil mungkin dengan `#[allow(unsafe_code, reason = "...")]` dan `// SAFETY:`.

## 3. 📋 Acceptance Criteria (Kriteria Lolos Uji Terukur)
- [ ] 1. `infra::fs::write_atomic(path, bytes)` menulis ke sibling temp file di folder yang sama, `sync_all()`, drop file handle, lalu `rename()` dengan bounded retry untuk transient Windows sharing violation (`ERROR_SHARING_VIOLATION` / `ERROR_LOCK_VIOLATION`).
- [ ] 2. `VaultStore` melakukan cross-process locking memakai `std::fs::File::lock()` (bukan `LockFileEx` manual) pada sidecar file `.lock`.
- [ ] 3. Format Vault v3 di disk: `{ "version": 3, "alg": "aes-256-gcm", "nonce": "<base64 12B>", "ciphertext": "<base64>" }`. Master key 32-byte disimpan di `keyring` (`service = "agy-switch"`, `user = "vault-master-key-v3"`). Sediakan trait `KeyProvider` agar unit test memakai mock key in-memory tanpa menyentuh OS Keychain asli.
- [ ] 4. Load vault membedakan `NotFound` (first-run → vault kosong) dari **file corrupt** (coba `.bak` valid; jika `.bak` juga tidak valid → return `Err`, **DILARANG** mengembalikan vault kosong agar caller tidak menimpa data asli!).
- [ ] 5. Sebelum `Save()` menimpa vault yang valid, salin isi lama yang valid ke `<vault>.bak` secara atomik (jangan pernah menimpa `.bak` dengan file corrupt).
- [ ] 6. Migrasi satu arah: jika file v1 plaintext atau `#[cfg(windows)]` v2 DPAPI terdeteksi, buat backup `.v2.bak` sebelum menyimpan dalam format v3.
- [ ] 7. `SessionManager::switch_to` wajib melakukan:
  1. **Capture-Before-Switch:** baca OS credential aktif; jika email/account_id cocok dengan entri vault dan memiliki `expiry` lebih baru, `refresh_token` berbeda (rotasi), atau field `extra` baru → simpan balik ke vault atomik *sebelum* menimpa OS store.
  2. **Verify-Before-Activate:** cek `TokenHealth` akun target. Jika `ExpiredRefreshable`/`ExpiringSoon`, panggil refresher. Jika refresher mengembalikan `NeedsReauth` → **ABORT** switch (OS store tidak diubah) kecuali `SwitchOptions.force == true`. Jika `TransientError` dan token lama belum expired → lanjut dengan warning; jika sudah expired dan `!force` → ABORT.
  3. **Lossless Write:** tulis `CredentialEnvelope` lengkap termasuk `extra` ke OS credential store.
  4. **Emit Event:** tulis `active_switch.json` (`{ email, timestamp, source, provider }`) secara atomik.
- [ ] 8. File permission di Unix (`#[cfg(unix)]`): `0600` pada vault, backup, lock, dan `active_switch.json`.
- [ ] 9. Zero panic di kode produksi; semua test lulus dengan mock `KeyProvider`, `CredentialStore`, dan `TokenRefresher` di `tempdir`.

## 4. 🧪 Edge Cases & Failure Scenarios (Skenario Ekstrem)
1. **Switch A → B → A dengan Rotated Refresh Token:** Akun A awalnya punya `rt_old`. Saat A aktif, OS store berisi `rt_new` (dirotasi oleh CLI). Switch A → B harus menyimpan `rt_new` ke vault; switch B → A harus menulis `rt_new` (bukan `rt_old`).
2. **Failed Refresh (`NeedsReauth`):** Switching dari A (sehat) ke B (revoked `invalid_grant`) harus mengembalikan error `NeedsReauth` dan OS store **tetap berisi A** (tidak tertimpa B).
3. **Corrupt Vault + Valid Backup:** Primary berisi garbage JSON, `.bak` valid → load berhasil memulihkan dari `.bak` + warning via `tracing`.
4. **Corrupt Vault + No Valid Backup:** Primary berisi garbage JSON, tidak ada `.bak` → load mengembalikan `Err` (bukan vault kosong).
5. **Nonce Uniqueness:** Dua kali `encrypt()` terhadap plaintext identik wajib menghasilkan ciphertext berbeda (nonce random 12-byte).
6. **Concurrent Writers:** Dua thread menulis akun berbeda secara bersamaan via `.lock()` tidak boleh menghilangkan salah satu akun atau meninggalkan JSON terpotong.
7. **Unknown Envelope Fields:** Switch bolak-balik tidak boleh menghapus key kustom di `extra`.

## 5. 💡 Worker Gap-Finding & Improvement Protocol
- Evaluasi `std::fs::File::lock()` (stabil sejak Rust 1.89; toolchain lokal `1.100.0`). Jika MSRV `1.85` perlu dipertahankan, periksa apakah perlu fallback atau naikkan `rust-version = "1.89"` dengan penjelasan jelas di `penjelasan.md`.
- Evaluasi apakah `Vault` perlu mendukung multi-provider namespace (`provider -> accounts`) sejak sekarang agar Ticket 26 & 27 tinggal plug-in tanpa migrasi format v4.
- Catat temuan di `penjelasan.md` seksi `💡 Improvements & Gaps Identified`.

## 6. 🔬 Verification Commands (Cara Menguji Kebenaran)
- Format: `cargo fmt --all -- --check`
- Lint: `cargo clippy --all-targets --all-features -- -D warnings`
- Tests: `cargo test --all-features`
- Full Gate: `bash C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`

## 7. 📝 Deliverable Documentation
- File `tickets/TKT-219-20-cross-platform-vault-and-anti-logout-session/penjelasan.md` berisi:
  - 📌 Feature Overview
  - 🔍 Changes Breakdown (file + diff summary + alasan tiap dependency baru)
  - 💡 Architectural Rationale ("The Why") & Rust Learning Notes
  - 💡 Improvements & Gaps Identified
  - 🧪 Testing & Verification Evidence (bukti test Capture-Before-Switch, NeedsReauth abort, corrupt vault recovery)
  - 🛡️ Security & Zero-Suppression Check (penjelasan `// SAFETY:` jika ada `unsafe` DPAPI migrator)
