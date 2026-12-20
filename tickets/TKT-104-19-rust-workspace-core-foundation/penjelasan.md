# Penjelasan Implementasi: TKT-104-19 — Rust Project Scaffold, Lints & Core Domain Types

## 📌 Feature Overview
Scaffold fondasi crate Rust `agy-switch` v3 (`edition = "2024"`, MSRV `1.85`) yang mematuhi standar `rust-craft` secara ketat beserta seluruh tipe domain inti yang bebas dari ketergantungan OS, UI, maupun HTTP:
- Konfigurasi `Cargo.toml` dan `clippy.toml` dengan lint zero-panic dan profil release/dev optimal.
- `AppError` berbasis `thiserror` dengan cause chain terjaga dan mapping `kind(&self) -> &'static str` exhaustive.
- `ProviderKind` dan newtype tervalidasi `AccountId` (`parse, don't validate` + `#[serde(try_from = "String", into = "String")]`).
- `CredentialEnvelope` lossless berbasis `secrecy::SecretString`, helper serialisasi terkontrol `secret_serde`, dan `#[serde(flatten)] extra`.
- `TokenHealth` enum eksplisit untuk mencegah overwrite token mati.
- Struktur kuota 100% dinamis (`QuotaReport`, `QuotaGroup`, `QuotaBucket`, `QuotaWindow`) tanpa satu pun field model statis.
- `AppConfig` (`guard`, `scoring`, `quota`, `tui`) dengan `#[serde(default)]` dan validasi batas numerik ketat.
- Trait `AccountProvider` dan `ProviderCapabilities` (`QuotaSupport`, `OAuthSupport`, `IdeSyncSupport`).
- Stub minimal `src/main.rs` (`fn main() -> ExitCode`).

## 🔍 Changes Breakdown

| File | Perubahan | Ringkasan |
| :--- | :--- | :--- |
| [Cargo.toml](file:///C:/Users/rivol/orca/workspaces/Script/ticket-19-rust-foundation/Cargo.toml) | Created | Metadata v3.0.0 (`edition = "2024"`, `rust-version = "1.85"`), dependencies stabil, `[lints.rust]` / `[lints.clippy]` ketat, `[profile.release]` (`opt-level = "s"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true`), dan `[profile.dev.package."*"] opt-level = 2`. |
| [Cargo.lock](file:///C:/Users/rivol/orca/workspaces/Script/ticket-19-rust-foundation/Cargo.lock) | Created | Lockfile reproduktif (57 packages terkunci ke versi stabil yang kompatibel dengan Rust 1.85). |
| [clippy.toml](file:///C:/Users/rivol/orca/workspaces/Script/ticket-19-rust-foundation/clippy.toml) | Created | Mengizinkan `unwrap`/`expect`/`panic`/`dbg` hanya di tests. |
| [src/lib.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-19-rust-foundation/src/lib.rs) | Created | Entry point library yang mengekspor modul `core` dan `providers`. |
| [src/main.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-19-rust-foundation/src/main.rs) | Created | Stub minimal `fn main() -> ExitCode` dengan `anyhow::Result` dan `writeln!` ke locked stdout/stderr. |
| [src/core/mod.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-19-rust-foundation/src/core/mod.rs) | Created | Re-export tipe publik domain `config`, `error`, dan `model`. |
| [src/core/error.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-19-rust-foundation/src/core/error.rs) | Created | Enum `AppError` (`thiserror::Error`), `kind(&self) -> &'static str` exhaustive tanpa `_ =>`, dan 3 unit test. |
| [src/core/model.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-19-rust-foundation/src/core/model.rs) | Created | `ProviderKind`, `AccountId`, `secret_serde`, `CredentialEnvelope`, `TokenHealth`, `QuotaWindow`, `clamp_fraction`, `fraction_to_pct`, `QuotaBucket`, `QuotaGroup`, `QuotaReport`, dan 9 unit test. |
| [src/core/config.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-19-rust-foundation/src/core/config.rs) | Created | `AppConfig`, `GuardConfig`, `ScoringConfig`, `WindowWeights`, `QuotaConfig`, `TuiConfig`, validasi TOML/batas numerik, dan 5 unit test. |
| [src/providers/mod.rs](file:///C:/Users/rivol/orca/workspaces/Script/ticket-19-rust-foundation/src/providers/mod.rs) | Created | Enum `QuotaSupport`, `OAuthSupport`, `IdeSyncSupport`, struct `ProviderCapabilities`, trait `AccountProvider`, dan 1 unit test. |

### Alasan Setiap Dependency Baru
- `thiserror = "2"` (2.0.21): Mendefinisikan domain error enum terstruktur dengan cause chain (`#[from]`/`#[source]`).
- `anyhow = "1"` (1.0.105): Hanya digunakan di boundary binary (`src/main.rs`) untuk error propagation sederhana.
- `serde = { version = "1", features = ["derive"] }` (1.0.230): Serialisasi/deserialisasi tipe domain dan config.
- `serde_json = "1"` (1.0.157): Menyimpan field asing lossless pada `CredentialEnvelope::extra` (`Map<String, Value>`) dan menguji round-trip JSON.
- `secrecy = { version = "0.10", features = ["serde"] }` (0.10.3): Membungkus token rahasia sebagai `SecretString` agar output `Debug` selalu `[REDACTED]`.
- `chrono = { version = "0.4", features = ["serde"] }` (0.4.46): Timestamp UTC (`DateTime<Utc>`) terstandar RFC 3339 untuk `expiry`, `reset_at`, dan `fetched_at`.
- `toml = "1"` (1.2.3+spec-1.1.0, MSRV 1.85): Parsing `config.toml` versi stabil terbaru tanpa pre-release.

## 💡 Architectural Rationale ("The Why") & Rust Learning Notes
1. **`#[serde(try_from = "String", into = "String")]` pada `AccountId`:** Menggunakan `transparent` pada newtype berinvarian akan melewati fungsi validasi saat deserialisasi JSON/TOML. Dengan `try_from`, baik pemanggilan `AccountId::parse(...)` maupun `serde_json::from_str(...)` selalu menjamin data valid (*parse, don't validate*).
2. **Helper `secret_serde` eksplisit untuk `secrecy` 0.10:** Di `secrecy` 0.10, `SecretString` sengaja tidak mengimplementasikan `Serialize` secara default untuk mencegah kebocoran secret ke log atau payload tak terenkripsi. Helper `model::secret_serde` membuat titik serialisasi eksplisit dan terisolasi khusus untuk layer vault terenkripsi dan OS credential manager.
3. **Exhaustive `match` tanpa `_ =>`:** `AppError::kind()`, `ProviderKind::as_str()`, `TokenHealth` helpers, dan `ProviderCapabilities` helpers tidak memakai wildcard branch `_ =>`, sehingga compiler akan memaksa setiap penambahan variant baru ditangani di seluruh codebase.
4. **`BTreeMap` untuk `scoring.group_weights`:** Menjamin urutan key deterministik saat serialisasi/deserialisasi TOML atau snapshot testing.
5. **Catatan `thiserror::Error` `#[error(transparent)]`:** Variant `AppError::Json(#[from] serde_json::Error)` meneruskan `source()` langsung ke `serde_json::Error::source()` (yang mengembalikan `None` untuk syntax error karena ia adalah root cause). Variant `ReadFile { path, #[source] source }` mengembalikan `Some(&io::Error)` sebagai cause chain.

## 💡 Improvements & Gaps Identified
1. **`.gitignore` belum mengabaikan `target/`:** `.gitignore` saat ini belum memiliki entri `target/` (tidak diubah karena berada di luar blast radius TKT-104-19). Sebaiknya ditambahkan pada tiket berikutnya agar artifact build Rust tidak tidak sengaja ter-stage.
2. **Validasi `QuotaBucket` saat deserialisasi langsung:** `QuotaBucket::new(...)` sudah melakukan clamp `0.0..=1.0` dan derivasi `remaining_pct`. Untuk tiket parser kuota (`TKT-104-21` / `TKT-104-22`), pastikan konstruktor `QuotaBucket::new(...)` selalu dipakai (atau tambahkan `try_from` jika menerima JSON mentah eksternal).
3. **Eksekusi `scripts/check.sh` di Windows:** `bash` bawaan `PATH` pada host ini mengarah ke WSL `/bin/bash` (yang tidak mengenali path `C:/...`). Menjalankannya via Git Bash (`"C:\Program Files\Git\bin\bash.exe"`) berjalan mulus dan lulus semua gate.
4. **`cargo-audit` belum terpasang:** `check.sh` melewati `cargo audit` secara aman karena belum terinstal di mesin ini.

## 🧪 Testing & Verification Evidence

### `cargo fmt --all -- --check`
Lulus (exit code 0, tidak ada diff formatting).

### `cargo clippy --all-targets --all-features -- -D warnings`
Lulus dengan 0 warning (exit code 0).

### `cargo test --all-features` & `C:\Program Files\Git\bin\bash.exe C:/Users/rivol/.gemini/config/skills/rust-craft/scripts/check.sh`
```text
==> cargo fmt --check

==> cargo clippy --workspace --all-targets --all-features
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.30s

==> cargo test --workspace --all-features
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.30s
     Running unittests src\lib.rs (target\debug\build\agy-switch/a9fb14bcffecb640\out\agy_switch-a9fb14bcffecb640.exe)

running 18 tests
test core::error::tests::error_kind_codes_are_stable ... ok
test core::config::tests::empty_toml_loads_safe_defaults ... ok
test core::config::tests::threshold_pct_rejects_out_of_range_and_nan ... ok
test core::config::tests::negative_or_nan_scoring_weight_is_rejected ... ok
test core::error::tests::from_json_error_preserves_typed_error ... ok
test core::error::tests::read_file_preserves_source_chain ... ok
test core::model::tests::credential_envelope_round_trips_unknown_fields ... ok
test core::config::tests::cache_ttl_zero_is_rejected ... ok
test core::model::tests::account_id_normalizes_trim_and_lowercase ... ok
test core::model::tests::account_id_rejects_empty_whitespace_control_and_overlong ... ok
test core::model::tests::account_id_serde_enforces_validation ... ok
test core::model::tests::credential_envelope_redacts_secrets_in_debug ... ok
test core::model::tests::provider_kind_from_str_and_display ... ok
test core::model::tests::dynamic_quota_report_serializes_without_static_model_fields ... ok
test core::model::tests::quota_bucket_clamps_fraction_and_derives_pct ... ok
test core::config::tests::partial_toml_merges_with_defaults ... ok
test core::model::tests::token_health_state_helpers_match_contract ... ok
test providers::tests::provider_capabilities_reflect_supported_features ... ok

test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src\main.rs (target\debug\build\agy-switch/e52ad6e3fa8e2699\out\agy_switch-e52ad6e3fa8e2699.exe)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests agy_switch

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


(skipping cargo audit: not installed; install with: cargo install cargo-audit)

All checks passed.
```

## 🛡️ Security & Zero-Suppression Check
- **Zero panic/unsafe di kode produksi:** Pemindaian terhadap `src/*.rs`, `src/core/*.rs`, dan `src/providers/*.rs` memastikan **0** penggunaan `unwrap(`, `expect(`, `panic!`, `todo!`, `unimplemented!`, `dbg!`, maupun `unsafe` di kode produksi. Seluruh `.expect(...)` hanya berada di dalam modul `#[cfg(test)]`.
- **Zero suppression:** Tidak ada `#[allow(...)]` yang ditambahkan di kode produksi.
- **Secret redaction teruji:** Unit test `credential_envelope_redacts_secrets_in_debug` memverifikasi bahwa output `Debug` dari `CredentialEnvelope` memuat `REDACTED` dan tidak pernah memuat substring `access_token`, `refresh_token`, maupun `id_token`.
- **Legacy isolation:** Tidak ada file Go lama, `agy-ide-switch/`, `docs/`, atau tiket lain yang dimodifikasi.
