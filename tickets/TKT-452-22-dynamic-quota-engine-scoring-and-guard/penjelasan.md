# Penjelasan — TKT-452-22: Dynamic Quota Engine, Adaptive Scoring, Guard & Watcher

## 📌 Feature Overview
Mengimplementasikan engine kuota 100% dinamis, *single source of truth* untuk scoring adaptif, evaluator `guard` bebas bug `0.0%`, cache TTL atomik (`quota_cache.json`), koordinator `inspect_swap.json` yang aman terhadap proses `agy` aktif & user switch, notifikasi desktop lintas-platform (`notify-rust`), deteksi proses tanpa subprocess/console flash (`sysinfo`), serta daemon `watch` dengan graceful shutdown `Ctrl+C`.

Semua implementasi mematuhi batasan seam paralel dengan TKT-337-21 (tidak menyentuh `src/core/error.rs`, `src/infra/http.rs`, `src/infra/ide_sqlite.rs`, `src/providers/*`, atau file Go lama).

## 🔍 Changes Breakdown
- **`Cargo.toml` / `Cargo.lock`**:
  - Tambah `notify-rust = "4"` (notifikasi desktop cross-platform: Windows Toast, macOS, Linux libnotify).
  - Tambah `sysinfo = { version = "0.33", default-features = false, features = ["system"] }` (cek PID hidup & proses aktif tanpa spawn `tasklist.exe` / flash console).
  - Tambah `tokio = { version = "1", features = ["macros", "process", "signal", "time"] }` di `[dependencies]` dan `["macros", "rt", "test-util"]` di `[dev-dependencies]` (minimal features, tanpa `full`).
- **`src/core/mod.rs`**: Export `cache`, `guard`, `quota`, `scoring`.
- **`src/infra/mod.rs`**: Export `notify`, `process`.
- **`src/infra/notify.rs`** (78 LOC): Trait `Notifier: Send + Sync`, `DesktopNotifier` via `notify-rust`, dan `NoopNotifier` untuk `--silent`/tests.
- **`src/infra/process.rs`** (76 LOC): `is_pid_alive(pid)` dan `find_running_processes_by_name(name)` berbasis `sysinfo` (zero subprocess, case-insensitive, normalisasi suffix `.exe`).
- **`src/core/quota.rs`** (351 LOC):
  - `parse_agy_quota_json(bytes, account_id, now)` mem-parse `command.data.groups[] -> buckets[]` secara 100% dinamis tanpa hardcode `Argon`, `Gemini5h`, atau `Claude5h`.
  - `window_from_raw(window, id, name)` memetakan `"5h"` / `"five hour"` / `"5-hour"` -> `FiveHour`, `"daily"` -> `Daily`, `"weekly"` -> `Weekly`, lainnya -> `Custom(label)`.
  - `remaining_fraction` di-clamp ke `0.0..=1.0` dan `remaining_pct` dibulatkan 1 desimal (via `QuotaBucket::new`), `reset_at` diparse sebagai `Option<DateTime<Utc>>` (kosong/invalid = `None`).
  - Helper pure `format_countdown(reset_at, now)` siap dipakai bersama CLI & TUI.
  - Trait `QuotaFetcher` + `AgyCliQuotaFetcher` menjalankan `agy -p "/quota" --output-format json` via `tokio::process::Command` dengan `timeout`, `kill_on_drop(true)`, dan `#[cfg(windows)] cmd.creation_flags(0x0800_0000)` (`CREATE_NO_WINDOW`).
- **`src/core/scoring.rs`** (224 LOC):
  - `score_report(report, config) -> ScoreSummary { composite_pct, lowest_pct, primary_5h_pct }`.
  - Normalisasi bobot hanya atas grup & bucket yang benar-benar ada (override via `ScoringConfig.window_weights` & `group_weights`).
  - `normalized_bucket_weights(report, config)` dan `find_best_account(candidates, config)` (mengabaikan token tidak usable & akun exhausted `<= 0.0%`, memprioritaskan non-excluded).
- **`src/core/cache.rs`** (156 LOC):
  - `QuotaCache` (`quota_cache.json`) dengan penulisan atomik (`infra::fs::write_atomic`) + sidecar lock, `get_fresh` (cek TTL) vs `get_stale` (stale-while-revalidate), serta fallback aman ke cache kosong + `tracing::warn!` saat file corrupt atau versi tidak cocok.
- **`src/core/guard.rs`** (509 LOC):
  - `evaluate_guard(ctx) -> GuardDecision` (`Stay`, `Switch`, `DryRun`, `Exhausted { nearest_reset }`, `NoAlternative`).
  - `effective_guard_pct` memakai `Option<f64>` sehingga `0.0%` tetap dihitung sebagai exhausted (`Some(0.0)`), tidak pernah jatuh ke fallback `lowest_limit`.
  - Mendukung `config.guard.target_group` case-insensitive (exact lalu substring) dan fallback aman + `tracing::warn!` jika grup target sudah dihapus provider.
  - `InspectSwapCoordinator` (`inspect_swap.json`): PID ownership, `INSPECT_SWAP_MAX_AGE = 120s`, recovery PID mati/stale (`is_pid_alive`), `note_user_switch` (mencegah inspect mengembalikan akun lama setelah user switch), dan `AllowSwap::OnlyIfIdle | Force`.
  - `WatchConfig` (validasi interval & threshold) + `run_watch_loop` dengan `Notifier` dan shutdown bersih saat `tokio::signal::ctrl_c()`.
- **`tests/quota_guard.rs`** (620 LOC): 11 integration test menyeluruh.

## 💡 Architectural Rationale ("The Why") & Rust Learning Notes
- **Zero-hardcode & `Option<f64>` untuk bug `0.0%`:** Di Go v2.1, `if q.Gemini5h > 0` menyamakan kuota kosong (`0.0%`) dengan data tidak ada. Di Rust, `Option<f64>` memisahkan secara tipe antara `None` (tidak ada data) dan `Some(0.0)` (benar-benar habis).
- **RPITIT (`impl Future` di trait `QuotaFetcher`):** Menghindari dependency `async-trait` dan alokasi `Box<dyn Future>` di setiap panggilan async.
- **Zero subprocess untuk proses & notifikasi:** `sysinfo` dan `notify-rust` menghapus kebutuhan `tasklist.exe` dan `powershell.exe`, sehingga lintas-platform dan bebas kedip jendela console di Windows.
- **Penguncian file & penulisan atomik:** `QuotaCache` dan `InspectSwapCoordinator` memakai ulang `infra::fs::FileLock` dan `write_atomic` agar aman dari race condition lintas proses.
- **Non-panic error handling:** Semua error eksternal (timeout subprocess, I/O, JSON corrupt, notifikasi) dipetakan ke varian `AppError` yang sudah ada agar merge dengan TKT-337-21 bebas konflik.

## 💡 Improvements & Gaps Identified
- `format_countdown` dibuat pure di `core::quota` sehingga CLI dan TUI nanti tidak perlu menduplikasi logika formatting countdown.
- `normalized_bucket_weights` diekspos di `core::scoring` agar UI/TUI bisa langsung menampilkan bobot riil (%) tiap bucket dinamis.
- `WatchDaemon` memakai generic `F: FnMut() -> Fut` agar mudah di-test tanpa mock runtime berat; integrasi penuh dengan `SessionManager` & `AgyCliQuotaFetcher` dilakukan di tiket CLI/TUI berikutnya.
- `cargo audit` belum terpasang di mesin lokal (di-skip otomatis oleh `check.sh`).

## 🧪 Testing & Verification Evidence
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --all-targets --all-features -- -D warnings`: **PASS**
- `cargo test --all-features`: **52 passed, 0 failed**
  - Unit tests (`src/lib.rs`): 31 passed
  - Integration tests (`tests/quota_guard.rs`): 11 passed (termasuk fixture live 2-grup tanpa Argon, fixture sintetis 3-grup `"Quantum Models"`, failover `0.0%`, fallback `target_group = "argon"`, clamping `NaN`/`Infinity`/`>1.0`/negatif, cache corrupt + TTL expiry, stale PID recovery + `note_user_switch`, boundary `format_countdown`, `find_best_account`, `Exhausted`, dan validasi `WatchConfig`)
  - Integration tests (`tests/vault_session.rs`): 10 passed
- `rust-craft/scripts/check.sh`: **All checks passed.**

## 🛡️ Security & Zero-Suppression Check
- Zero hardcoded model names (`Argon`, `Gemini5h`, `Claude5h`) di seluruh file produksi `src/`.
- Zero `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()`, `dbg!()`, atau `#[allow(...)]` di seluruh file produksi `src/` yang diubah/dibuat.
- Semua file produksi <= ~509 lines.
- `CREATE_NO_WINDOW` (`0x0800_0000`) dan `kill_on_drop(true)` aktif pada subprocess `agy`.
