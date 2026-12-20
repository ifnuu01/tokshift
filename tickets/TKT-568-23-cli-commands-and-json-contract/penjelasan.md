# Penjelasan: TKT-568-23 — clap CLI Subcommands, Exit Codes & Backward-Compatible JSON

## 📌 Feature Overview
Menggantikan parser CLI manual menjadi boundary layer terstruktur berbasis `clap` 4 derive API untuk `agy-switch` v3:
- Global flags: `--provider <agy|claude|codex>` (`env = "AGY_SWITCH_PROVIDER"`), `--format <text|json>` + alias `--json`, `--silent` / `-s`, `--verbose` / `-v`, `--force`, `--ascii`, `--no-color` (juga menghormati `NO_COLOR` dan `std::io::IsTerminal`).
- Env overrides terisolasi untuk path dan kunci enkripsi: `AGY_SWITCH_VAULT_PATH`, `AGY_SWITCH_CONFIG_PATH`, `AGY_SWITCH_CACHE_PATH`, `AGY_SWITCH_EVENT_PATH`, `AGY_SWITCH_KEY_HEX`.
- Seluruh subcommand parity v2.1 lengkap dengan doc comment (`///`) untuk `--help`: *(no subcommand)*, `switch` (`to`), `best`, `next`, `status` (`list`, `ls`), `usage` (`quota`, `--all`), `add` (`--token`, `--browser`), `sync`, `remove` (`rm`, `del`, `delete`), `guard` (`--threshold`, `--dry-run`), `watch` (`--interval`, `--threshold`, `--dry-run`, `--once`), `vault check`, `config show`, `config path`.
- Shorthand angka langsung (`agy-switch 1`, `agy-switch 2 --json`) melalui normalisasi argumen sebelum `Cli::try_parse_from`.
- Output stdout/stderr terpisah ketat (`io::stdout().lock()` + `writeln!`, nol `println!`), `tracing` diarahkan ke `stderr`, `ExitCode::SUCCESS` / `ExitCode::FAILURE` dari `main()`.
- Kontrak JSON backward-compatible untuk `status --json` dan `usage --json` (`groups[]` dinamis sebagai source of truth, nol field statis `argon_weekly: 100.0`, nol kebocoran raw token).

## 🔍 Changes Breakdown
- **`Cargo.toml` & `Cargo.lock`**: Menambahkan `clap = { version = "4", features = ["derive", "env"] }`, `tracing-subscriber = { version = "0.3", features = ["env-filter"] }`, serta dev-dependencies `assert_cmd = "2"` dan `predicates = "3"`.
- **`src/lib.rs`**: Menambahkan `pub mod cli;`.
- **`src/main.rs`**: Entry point tipis dengan `#[tokio::main(flavor = "current_thread")]` yang memanggil `agy_switch::cli::run_entrypoint().await` dan mengembalikan `ExitCode`.
- **`src/cli/mod.rs`** (557 baris): Definisi `Cli`, `Command`, `VaultCommand`, `ConfigCommand`, `ProviderArg`, `OutputFormat`, `BrowserChoice`, `RuntimePaths`, `RuntimeKeyProvider`, `normalize_args`, `parse_duration_str`, `init_tracing`, `run_entrypoint`, dan 2 unit tests.
- **`src/cli/output.rs`** (476 baris): Helper writer `stdout`/`stderr`, pewarnaan ANSI bersyarat (`NO_COLOR` & `IsTerminal`), serta serializer JSON untuk `status`, `usage`, `switch`, `guard`, `vault check`, `config show`, `config path`, dan error schema `{ status: "error", kind, message }`.
- **`src/cli/commands.rs`** (702 baris): Handler seluruh subcommand di atas API publik `src/core/*`, `src/providers/agy.rs`, dan `src/infra/*` (tanpa memodifikasi layer core/provider/infra).
- **`tests/cli.rs`** (356 baris): 10 integration tests end-to-end menggunakan `assert_cmd` + `predicates` + `tempfile::TempDir`.

## 💡 Architectural Rationale ("The Why") & Rust Learning Notes
1. **`io::stdout().lock()` + `writeln!` alih-alih `println!`**: `println!` akan panic saat pipe ditutup oleh pembaca (mis. `agy-switch status | head -1`). Menulis ke locked handle dengan `writeln!` mengembalikan `io::Result` yang bisa ditangani rapi.
2. **`checked_sub(1)` untuk indeks 1-based dari user**: Menghindari integer underflow/panic saat pengguna menjalankan `agy-switch to 0`.
3. **Argumen shorthand angka dinormalisasi sebelum parsing `clap`**: Mengubah `agy-switch 2 --json` menjadi `agy-switch switch 2 --json` memungkinkan semua global flag bekerja baik sebelum maupun sesudah indeks angka tanpa membuat `external_subcommand` menelan flag tersebut.
4. **Per-item `#[allow(clippy::struct_excessive_bools, reason = "...")]`**: Digunakan secara spesifik pada struct `Cli` karena flag boolean CLI (`--json`, `--silent`, `--verbose`, `--force`, `--ascii`, `--no-color`) adalah antarmuka langsung `clap` derive.

## 💡 Improvements & Gaps Identified
1. **Perubahan Keamanan `switch --json` vs `agy-ide-switch/extension.js`**: Di v2.1, `agy-ide-switch/extension.js` memanggil `agy-switch switch <email> --json --source ide` dan mengharapkan `access_token`, `refresh_token`, serta `expiry_timestamp`. Demi keamanan (tidak membocorkan raw token ke JSON), `switch --json` di v3 menyembunyikan token secara default. Flag `--source` dan mekanisme integrasi IDE aman (IPC/re-read vault atau opt-in eksplisit) perlu diselaraskan pada tiket integrasi IDE berikutnya.
2. **Wiring TUI (`src/tui/*`)**: Saat ini pemanggilan tanpa subcommand dalam mode text menampilkan pesan stub (`TUI is not yet wired in this build; run \`agy-switch --help\` for CLI commands.`). Setelah TKT-684-24 di-merge ke `dev`, `commands::execute` tinggal memanggil `crate::tui::run_tui`.
3. **Mode `--browser none`**: Flag sudah tersedia di `clap` untuk parity CLI, dan mengembalikan error `unsupported` yang jelas hingga alur cetak URL interaktif di `AgyOAuthClient` diekspos.
4. **Ukuran file seam `src/cli/`**: Karena seam ketat hanya mengizinkan `mod.rs`, `commands.rs`, dan `output.rs`, `commands.rs` (702 baris) dan `mod.rs` (557 baris) sedikit melampaui target ~500 baris setelah formatting `cargo fmt`. Setelah merge, handler bisa dipecah lebih lanjut jika diperlukan (mis. `cli/guard_cmd.rs`).

## 🧪 Testing & Verification Evidence
Seluruh verifikasi lulus via Git Bash `C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`:
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: **PASS** (0 warnings)
- `cargo test --workspace --all-features`: **77 passed; 0 failed**
  - Unit tests (`src/lib.rs`): `35 passed; 0 failed` (termasuk `cli::tests::normalize_args_rewrites_numeric_shorthand`, `cli::tests::parse_duration_str_supports_common_formats`)
  - `tests/agy_provider.rs`: `11 passed; 0 failed`
  - `tests/cli.rs`: `10 passed; 0 failed`
  - `tests/quota_guard.rs`: `11 passed; 0 failed`
  - `tests/vault_session.rs`: `10 passed; 0 failed`
- `(skipping cargo audit: not installed)`

Snapshot `--help`:
```text
Cross-platform multi-account switcher for Antigravity, Claude Code, and Codex

Usage: agy-switch.exe [OPTIONS] [COMMAND]

Commands:
  switch  Switch to an account by 1-based index or email address
  best    Switch to the highest-scoring healthy account based on live/cached quota
  next    Rotate to the next healthy account in vault order
  status  Show vault accounts, active status, token health, and cached quotas
  usage   Display dynamic quota usage for one or all accounts
  add     Add or re-authenticate an account via OAuth browser flow or manual token
  sync    Sync accounts non-destructively from the local Antigravity IDE database
  remove  Remove an account from the vault by 1-based index or email address
  guard   Evaluate active quota against a threshold and fail over if needed
  watch   Run periodic background quota guard checks until Ctrl+C
  vault   Inspect encrypted vault storage integrity
  config  Inspect configuration values and file paths
  help    Print this message or the help of the given subcommand(s)
```

## 🛡️ Security & Zero-Suppression Check
- Zero `println!`, zero `unwrap`/`expect`/`panic!`/`todo!`/`unimplemented!`/`dbg!` di production code (`src/cli/*`, `src/main.rs`).
- Zero raw `access_token`, `refresh_token`, atau `id_token` di seluruh output JSON (`status`, `usage`, `switch`, `guard`, `vault check`, `config show`, `config path`, error).
- Error dalam mode `--json` mengeluarkan tepat satu objek JSON valid `{ "status": "error", "kind": "...", "message": "..." }` dengan exit code non-zero.
- Test `tests/cli.rs` terisolasi penuh memakai `tempfile::TempDir` + `AGY_SWITCH_*` env overrides sehingga tidak pernah menyentuh vault atau keychain asli pengguna.
