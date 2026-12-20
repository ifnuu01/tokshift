# Penjelasan Implementasi: TKT-791-25 — npm Optional-Deps Packaging, GitHub Actions CI & Docs

## 📌 Feature Overview

Implemented cross-platform `npm` distribution for `agy-switch` v3 using the **`optionalDependencies` platform package pattern** (zero `postinstall` script, zero runtime dependencies), along with a version-sync/staging script (`scripts/package-npm.mjs`), Node built-in launcher tests (`tests/npm_launcher.test.mjs`), GitHub Actions CI & multi-target release workflows (`.github/workflows/rust.yml`, `.github/workflows/release.yml`), `.gitignore` binary hygiene, and updated `README.md` documentation for v3.

## 🔍 Changes Breakdown

- **`npm/agy-switch/package.json`** (new): Root launcher package (`version: "3.0.0"`, `bin: { "agy-switch": "bin/cli.js" }`, `engines: { "node": ">=18" }`, `optionalDependencies` for all 5 platform packages at `"3.0.0"`, zero runtime dependencies, zero `postinstall`).
- **`npm/agy-switch/bin/cli.js`** (new): ~72-line zero-dependency Node.js launcher (CJS, Node >= 18) mapping `(process.platform, process.arch)` to the matching platform binary, supporting local checkout sibling resolution for post-`--stage` smoke tests, spawning with `stdio: 'inherit'`, propagating exact exit codes and signals, and printing actionable `stderr` errors with exit code `1` for unsupported platforms or missing optional dependencies.
- **5 Platform Packages** (new, all `version: "3.0.0"`, `files: ["bin/"]`, zero `postinstall`):
  - `npm/agy-switch-win32-x64/package.json` (`os: ["win32"]`, `cpu: ["x64"]`)
  - `npm/agy-switch-darwin-arm64/package.json` (`os: ["darwin"]`, `cpu: ["arm64"]`)
  - `npm/agy-switch-darwin-x64/package.json` (`os: ["darwin"]`, `cpu: ["x64"]`)
  - `npm/agy-switch-linux-x64-gnu/package.json` (`os: ["linux"]`, `cpu: ["x64"]`, `libc: ["glibc"]`)
  - `npm/agy-switch-linux-arm64-gnu/package.json` (`os: ["linux"]`, `cpu: ["arm64"]`, `libc: ["glibc"]`)
- **`scripts/package-npm.mjs`** (new):
  - `--check-versions`: Reads `[package].version` from `Cargo.toml` and verifies all 6 `npm/*/package.json` files and root `optionalDependencies` match (and fails if any `postinstall` script exists).
  - `--stage <target> [--bin <path>]`: Copies a built release binary into `npm/<platform-pkg>/bin/agy-switch[.exe]` and applies `chmod 0o755` on POSIX.
- **`tests/npm_launcher.test.mjs`** (new): Uses built-in `node:test` + `node:assert/strict` to verify all 5 platform mappings, unsupported `freebsd/x64` handling, missing optional dependency error path, CLI subprocess exit code `1` when optional dep is absent, and `scripts/package-npm.mjs --check-versions`.
- **`.github/workflows/rust.yml`** (new): Runs `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all-features`, `node scripts/package-npm.mjs --check-versions`, `node --test tests/npm_launcher.test.mjs`, and `cargo install cargo-audit --locked && cargo audit`.
- **`.github/workflows/release.yml`** (new): Triggered on `v*` tag push or `workflow_dispatch`; builds all 5 Rust targets (`x86_64-pc-windows-msvc`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`), stages binaries via `scripts/package-npm.mjs`, uploads artifacts, and publishes platform packages + root package with guarded `NPM_TOKEN` and `--provenance --access public`.
- **`.gitignore`** (modified): Added `npm/*/bin/agy-switch*` so staged native binaries are never committed (`target/` was already ignored).
- **`README.md`** (modified): Rewritten as concise v3 documentation covering `npm`/`npx` installation, cross-platform support, Dynamic Quota, Anti-Logout Session Preservation (*Capture-Before-Switch*, *Verify-Before-Activate*, *Lossless Envelope*), CLI & Ratatui TUI quick reference, multi-provider roadmap (`agy`, `claude`, `codex`), building from source with Rust, and a note that legacy Go v2.1 files remain untouched on `dev` until final cutover.

## 💡 Architectural Rationale ("The Why")

- **`optionalDependencies` instead of `postinstall`:** Matches the industry pattern (`esbuild`, `biome`, `turbo`). Works cleanly behind corporate proxies, `--ignore-scripts`, and offline registries with zero runtime compilation.
- **Native ARM64 runner (`ubuntu-24.04-arm`):** Avoids fragile cross-linker/OpenSSL/libsqlite3 setup for `aarch64-unknown-linux-gnu` in `release.yml`.
- **Unscoped package names (`agy-switch`, `agy-switch-*`):** Consistent with `Cargo.toml` (`name = "agy-switch"`) and `docs/V3_RUST_REWRITE_ANALYSIS.md`. Can be scoped later in one place if desired before first npm publish.

## 💡 Improvements & Gaps Identified

- **Local checkout smoke testing:** `npm/agy-switch/bin/cli.js` falls back to checking the sibling `npm/<pkg>/bin/` path only when `require.resolve` fails, enabling direct `node npm/agy-switch/bin/cli.js` smoke tests after `--stage` without affecting normal `node_modules` resolution or `--no-optional` error handling.
- **Forbidden `postinstall` guard:** `scripts/package-npm.mjs --check-versions` explicitly fails if a `postinstall` script is ever added to any of the 6 `npm/*/package.json` files.
- **Note on Python `PyYAML`:** Not installed locally; both workflow YAML files were validated structurally via PowerShell (0 tabs, even 2-space indentation, valid top-level GitHub Actions keys). Recommend running `actionlint` in CI or locally when available.

## 🧪 Testing & Verification Evidence

### 1. Release Build & Binary Size
- Command: `cargo build --release`
- Result: `Finished release profile [optimized] target(s) in 8m 06s` (exit code `0`)
- Binary: `target/release/agy-switch.exe` — **`4,608,000` bytes (`4.39 MB`)**

### 2. Version Sync & Launcher Tests
- `node scripts/package-npm.mjs --check-versions`:
  ```text
  OK: all 6 npm package.json files and optionalDependencies match Cargo.toml (3.0.0).
  ```
- `node --test tests/npm_launcher.test.mjs`:
  ```text
  ✔ platform resolution table maps all 5 supported targets (5.2846ms)
  ✔ unsupported platform returns null and actionable error (1.0912ms)
  ✔ missing optional dependency returns actionable error without throwing (0.6391ms)
  ✔ cli.js exits with code 1 and helpful stderr when optional package is missing (115.3919ms)
  ✔ scripts/package-npm.mjs --check-versions succeeds cleanly (121.6791ms)
  ℹ tests 5, pass 5, fail 0
  ```

### 3. Stage & Smoke Test (Windows x64)
- `node scripts/package-npm.mjs --stage x86_64-pc-windows-msvc --bin target/release/agy-switch.exe`:
  ```text
  Staged npm\agy-switch-win32-x64\bin\agy-switch.exe from target\release\agy-switch.exe
  ```
- `node npm/agy-switch/bin/cli.js --version`:
  ```text
  agy-switch 3.0.0
  ```
- `node npm/agy-switch/bin/cli.js --help`: Printed full v3 clap help (`switch`, `best`, `next`, `status`, `usage`, `add`, `sync`, `remove`, `guard`, `watch`, `vault`, `config`, global flags `--provider`, `--format`, `--json`, `--silent`, `--verbose`, `--force`, `--ascii`, `--no-color`).
- Staged binary and empty `bin/` directory were removed after verification.

### 4. Workflow YAML Check
- `.github/workflows/rust.yml`: OK (65 lines, top-level keys: `name`, `on`, `env`, `permissions`, `jobs`)
- `.github/workflows/release.yml`: OK (126 lines, top-level keys: `name`, `on`, `env`, `permissions`, `jobs`)

## 🛡️ Security & Zero-Suppression Check

- Zero `postinstall` scripts across all 6 `npm/*/package.json` files (enforced by `scripts/package-npm.mjs --check-versions`).
- Zero runtime dependencies in `npm/agy-switch/package.json`.
- Guarded `NPM_TOKEN` check in `release.yml` prevents failing tag builds before npm secrets are configured; publishes with `--provenance --access public`.
- No compiled binaries committed (`target/` and `npm/*/bin/agy-switch*` ignored in `.gitignore`; staged `.exe` deleted before commit).
- No prohibited files touched (`src/`, `Cargo.toml`, `Cargo.lock`, `clippy.toml`, legacy Go files, `agy-ide-switch/`, `docs/`).
