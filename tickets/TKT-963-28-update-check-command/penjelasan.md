# Penjelasan — TKT-963-28: Update Check Command & Cached 24h Release Notifier

## Feature Overview
Menambahkan fitur pengecekan rilis terbaru `agy-switch` (`agy-switch update` / `agy-switch update --check`) dengan:
- Parsing & perbandingan `SemVer` numerik ketat (`X.Y.Z`, menerima prefix `v` opsional, mengabaikan `+build` metadata, menolak string malformed/pre-release tanpa panic).
- Pengecekan primary ke npm registry (`https://registry.npmjs.org/agy-switch/latest`) dengan fallback otomatis ke GitHub Releases (`https://api.github.com/repos/ifnuu01/agy-switch/releases/latest`).
- Cache lokal atomik `update_check.json` dengan TTL 24 jam (`86_400` detik) menggunakan `infra::fs::write_atomic`.
- Deteksi metode instalasi (`npm` vs `standalone`) dan instruksi upgrade yang akurat tanpa pernah menimpa binary secara diam-diam.
- Notifikasi hint pasif 1 baris ke `stderr` (bukan `stdout`) ketika cache lokal menunjukkan versi baru dan belum kedaluwarsa, tanpa request jaringan saat startup, serta otomatis nonaktif pada `--silent`, `--json` / `--format json`, atau `AGY_SWITCH_NO_UPDATE_CHECK=1`/`true`.

## Changes Breakdown
- [src/core/update.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-28-update-check/src/core/update.rs) (baru): Domain module `SemVer`, `UpdateSource`, `InstallMethod`, `UpdateEndpoints`, `UpdateCheckResult`, `UpdateCache`, `detect_install_method`, `detect_current_install_method`, `upgrade_hint`, `is_update_check_disabled`, dan `check_for_update`.
- [src/core/mod.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-28-update-check/src/core/mod.rs) (`+1`): Menambahkan `pub mod update;`.
- [src/infra/http.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-28-update-check/src/infra/http.rs) (`+7`): Menambahkan `pub async fn get(&self, url: &str)` yang memakai ulang `execute_with_retry` (pooled `reqwest::Client`, timeout eksplisit, batas ukuran response, dan bounded retry) agar `check_for_update` dapat melakukan unauthenticated GET tanpa mengirim header `Authorization: Bearer ` kosong ke GitHub API.
- [src/cli/mod.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-28-update-check/src/cli/mod.rs) (`+14`): Menambahkan `Command::Update { check: bool }`, konstanta `ENV_UPDATE_CACHE_PATH` dan `ENV_NO_UPDATE_CHECK`, serta field `update_cache` di `RuntimePaths`.
- [src/cli/commands.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-28-update-check/src/cli/commands.rs) (`+55/-3`): Menambahkan handler `cmd_update` (refresh cache saat sukses) dan helper pasif `maybe_print_update_hint` (zero network call).
- [src/cli/output.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-28-update-check/src/cli/output.rs) (`+56`): Menambahkan `UpdatePayload`, `render_update` (text & JSON contract), dan `render_update_hint` (1 baris ke `stderr`).
- [tests/update_check.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-28-update-check/tests/update_check.rs) (baru): 8 pengujian unit & integrasi memakai mock lokal `tokio::net::TcpListener` dan `tempfile::TempDir` (nol akses internet asli).

## Architectural Rationale ("The Why")
- **Reuse `HttpClient` lewat `HttpClient::get`:** `src/infra/http.rs` sebelumnya hanya menyediakan `post_form` dan `get_bearer`. Menambahkan `get` (7 baris) menjaga satu pool koneksi, timeout, batas ukuran body 1 MiB, dan retry policy yang konsisten di seluruh aplikasi tanpa mengirim header bearer kosong yang ditolak GitHub API.
- **Hint pasif ke `stderr`:** Menulis 1 baris hint ke `stderr` menjaga `stdout` tetap bersih untuk pipeline Unix bahkan pada mode teks, sekaligus teredam total pada `--silent`, `--json`, dan `AGY_SWITCH_NO_UPDATE_CHECK=1`.
- **Override endpoint via env var opsional:** `UpdateEndpoints::from_env_or_default()` mendukung `AGY_SWITCH_UPDATE_NPM_URL` dan `AGY_SWITCH_UPDATE_GITHUB_URL` (mengikuti pola `OAuthCredentials::from_env_or_default`) sehingga binary `agy-switch` dapat diuji end-to-end dengan mock lokal `TcpListener`.
- **Zero-panic & exhaustive match:** Seluruh parsing `SemVer` memakai `Result<SemVer, AppError>`, tidak ada `unwrap`/`expect`/`panic!`/`unsafe` di kode produksi, dan seluruh match pada enum `UpdateSource` & `InstallMethod` bersifat exhaustive.

## Testing & Verification Evidence
- `cargo fmt --all -- --check`: PASS (exit 0)
- `cargo clippy --all-targets --all-features -- -D warnings`: PASS (exit 0, 0 warnings)
- `cargo test --all-features`: PASS (exit 0, **115 passed; 0 failed; 0 ignored**)
  - `tests/update_check.rs`: **8 passed; 0 failed**
    - `semver_parsing_and_numeric_ordering`
    - `install_method_detection_and_hints`
    - `update_cache_respects_24h_ttl_and_recovers_from_corruption`
    - `check_for_update_prefers_npm_when_available`
    - `check_for_update_falls_back_to_github_on_npm_404_and_503`
    - `check_for_update_returns_error_when_both_endpoints_fail`
    - `cli_update_check_json_writes_cache_and_matches_contract`
    - `passive_hint_respects_silent_json_and_env_disable`
  - Unit tests (`lib`): 40 passed
  - `agy_provider`: 11 passed
  - `claude_provider`: 9 passed
  - `cli`: 10 passed
  - `codex_provider`: 5 passed
  - `quota_guard`: 11 passed
  - `tui_state`: 11 passed
  - `vault_session`: 10 passed

## Security & Breaking Changes Check
- **Zero new dependencies:** `Cargo.toml` dan `Cargo.lock` tidak diubah.
- **Zero silent binary overwrite:** Perintah `update` / `update --check` bersifat read-only terhadap binary (hanya memperbarui file cache JSON `update_check.json`).
- **Saran tindak lanjut (di luar seam tiket ini):** `npm/agy-switch/bin/cli.js` dapat diperbarui di tiket terpisah agar selalu menyetel `AGY_SWITCH_INSTALL_METHOD=npm` saat menjalankan binary dari launcher npm.
- **Breaking changes:** Tidak ada.
