---
id: TKT-845-26-claude-code-provider
title: Claude Code Provider (claude) Multi-Account Switcher
status: TODO
priority: P2
assignee: AI Worker (agy)
created_at: 2026-12-20
tags: [rust, provider, claude, phase-2, cross-platform]
---

# TKT-845-26: Claude Code Provider (`claude`) Multi-Account Switcher

> **Phase 2 Backlog** — Dikerjakan setelah MVP Antigravity (`TKT-19`..`TKT-25`) selesai dan terverifikasi.

## 1. 🎯 Context & Objective ("The Why & What")
- **Masalah:** Pengguna juga memakai **Claude Code (`claude`)** dan sering mengalami logout/login ulang ketika harus berganti akun subscription. Anthropic menggunakan token OAuth dengan rotasi refresh token — sangat rentan kehilangan sesi jika berpindah akun tanpa Capture-Before-Switch.
- **Tujuan Akhir:** Mengimplementasikan `ClaudeProvider` (`src/providers/claude.rs`) yang plug-in ke trait `AccountProvider`, menggunakan `SessionManager` (Capture-Before-Switch + Verify-Before-Activate + Lossless Envelope) untuk switch akun Claude Code lintas OS secara aman.

## 2. 🛡️ Seams & Blast Radius (Batasan Wilayah Kerja)
- **File Target (Boleh Dibuat / Dimodifikasi):**
  - `src/providers/claude.rs`
  - `src/providers/mod.rs` (registrasi provider `claude`)
  - `src/cli/commands.rs` (aktifkan `--provider claude`)
  - `tests/claude_provider.rs`
- **File Terlarang (DILARANG KERAS DIUBAH):**
  - `src/providers/agy.rs`
  - Semua file Go lama (`*.go`, `go.mod`)
- **Dependensi Package:**
  - Hanya gunakan crate yang sudah ada di `Cargo.toml`. Dilarang menambah dependency baru tanpa alasan kuat di `penjelasan.md`.

## 3. 📋 Acceptance Criteria (Kriteria Lolos Uji Terukur)
- [ ] 1. Mendukung pembacaan/penulisan credential Claude Code lintas OS secara lossless (mempertahankan seluruh key sibling seperti `mcpOAuth`, `claudeAiOauth`, dan key masa depan lainnya!):
  - Windows & Linux: `~/.claude/.credentials.json` (atomic write, `0600` di Unix)
  - macOS: Keychain (`Claude Code-credentials`) via `keyring`
- [ ] 2. Menyinkronkan metadata akun aktif (`oauthAccount` di `~/.claude.json` jika tersedia) secara hati-hati dengan atomic write tanpa merusak setting proyek/MCP lain di file tersebut.
- [ ] 3. **Wajib** mengintegrasikan Capture-Before-Switch untuk mencegah hilangnya `refreshToken` yang dirotasi Claude Code saat dipakai.
- [ ] 4. `ProviderCapabilities`:
  - `quota_support: QuotaSupport::ExperimentalApi` (graceful fallback `N/A` bila endpoint usage internal tidak tersedia/ditolak — tidak boleh menggagalkan switch akun).
  - `ide_sync: IdeSyncSupport::None`.
- [ ] 5. Terisolasi di namespace vault `ProviderKind::Claude` agar tidak pernah bercampur dengan akun `agy` maupun `codex`.
- [ ] 6. Unit & integration tests di `tempdir` (tidak menyentuh `~/.claude` asli!) membuktikan key `mcpOAuth` dan rotated `refreshToken` tetap utuh saat switch A → B → A.

## 4. 🧪 Edge Cases & Failure Scenarios (Skenario Ekstrem)
1. **Preservasi `mcpOAuth` & Field Tak Dikenal:** Berpindah akun Claude A → B tidak boleh menghapus atau menimpa section `mcpOAuth` di `.credentials.json`.
2. **Stale Temp / Lock Artifacts:** `.credentials.json` memiliki sibling temp files (lihat `.credentials.json.tmp.*` di real environment); gunakan nama temp unik + cleanup jika rename gagal.
3. **File `~/.claude.json` Tidak Ada atau Besar:** Metadata sync bersifat best-effort & atomik; jika corrupt → error aman (jangan pernah menimpa `~/.claude.json` dengan objek kosong!).
4. **Quota Endpoint Ditolak (401/403/404):** Mengembalikan status `Unavailable` yang jujur tanpa mengganggu fitur switch.

## 5. 💡 Worker Gap-Finding & Improvement Protocol
- Verifikasi apakah Claude Code di macOS/Linux/Windows versi terbaru menggunakan struktur key berbeda pada `.credentials.json` sebelum mengimplementasikan.
- Catat setiap temuan schema atau keterbatasan API usage di `penjelasan.md` seksi `💡 Improvements & Gaps Identified`.

## 6. 🔬 Verification Commands (Cara Menguji Kebenaran)
- Format: `cargo fmt --all -- --check`
- Lint: `cargo clippy --all-targets --all-features -- -D warnings`
- Tests: `cargo test --all-features`
- Full Gate: `bash C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`

## 7. 📝 Deliverable Documentation
- File `tickets/TKT-845-26-claude-code-provider/penjelasan.md` berisi seluruh seksi standar dokumentasi tiket.
