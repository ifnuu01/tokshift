# agy-ide-switch

**Native, Private, Zero-Telemetry Multi-Account Switcher for Antigravity IDE & CLI with Real-Time Quota Monitor**

An extension for switching Antigravity (`agy`) accounts from the IDE status bar and QuickPick menu, backed by the cross-platform `tokshift` v3 Rust CLI and real-time quota monitoring.

---

## Key Features

- **Cross-Platform OS Credential Integration**: Works on Windows (Credential Manager), macOS (Keychain), and Linux (Secret Service / freedesktop.org) using `tokshift` v3's encrypted `AES-256-GCM` vault.
- **Real-Time Status Bar Quota Widget**:
  - Displays the active account and Gemini quota: `$(zap) agy: user1 (Gemini: 52%)`.
  - **Dynamic Theme Coloring** (configurable thresholds):
    - **Critical** (`statusBarItem.errorForeground`): Quota $\le 10\%$ (`agy.quotaCriticalThreshold`).
    - **Warning** (`statusBarItem.warningForeground`): Quota $\le 30\%$ (`agy.quotaWarningThreshold`).
    - **Healthy** (`statusBarItem.prominentForeground`): Quota $> 30\%$.
  - Multi-line hover tooltip displaying dynamic v3 `groups[].buckets[]` metrics, lowest active limit, and last checked time.
- **QuickPick Quota Integration**:
  - Displays live quota percentages beside each account (`Ctrl+Shift+P` -> `Antigravity: Switch Account`).
  - Disambiguates granular bucket labels across model groups in item detail.
  - Includes quick actions to refresh quotas, add an account via browser OAuth, or sync accounts from IDE storage.
- **Zero Telemetry & Redacted v3 Payloads**:
  - No tracking or external network calls from the extension.
  - Under `tokshift` v3, `switch --json` intentionally redacts raw OAuth tokens (`access_token` / `refresh_token`) from CLI stdout. The extension never injects empty or redacted tokens into `setOAuthTokenInfo`; it relies on the OS credential store and triggers `antigravity.handleAuthRefresh`.
- **Auto-Sync Across CLI & IDE**:
  - Watches `~/.tokshift/active_switch.json` for external `agy` switches (provider-scoped so Claude/Codex switches do not overwrite or retrigger `agy` events) and polls on a configurable interval (`agy.pollIntervalSeconds`).

---

## How It Works

```text
[ IDE Status Bar / QuickPick ]
              │
              ▼
    tokshift v3 CLI / quota_cache.json
              │
   ┌──────────┴──────────┐
   ▼                     ▼
OS Keyring / Keychain  ~/.tokshift/active_switch.json
/ Secret Service       (provider-scoped agy event)
              │
              ▼
antigravity.handleAuthRefresh + window reload prompt
(or automatic reload when agy.autoReloadOnSwitch = true)
```

1. **Quota cache lookup**: Reads cached v3 quota metrics (`entries["agy:<email>"].report`, with legacy v2 fallback) from:
   - Windows: `%LOCALAPPDATA%\tokshift\quota_cache.json`
   - macOS: `~/Library/Application Support/tokshift/quota_cache.json`
   - Linux: `${XDG_DATA_HOME:-~/.local/share}/tokshift/quota_cache.json`
   - Override: `TOKSHIFT_CACHE_PATH`
   - Legacy fallbacks: `aisw/quota_cache.json` and `~/.gemini/antigravity-cli/quota_cache.json`.
2. **Binary resolution**: Locates `tokshift` across workspace builds, standard install directories, npm global platform packages (including Unix `npm_config_prefix`, `NPM_CONFIG_PREFIX`, and `NVM_BIN`), and `PATH`.
3. **Switching & reload flow**: Selecting an account runs `tokshift switch <email> --json --source ide`, updates the OS credential store, invokes `antigravity.handleAuthRefresh`, updates the status bar, and then:
   - Automatically runs `workbench.action.reloadWindow` if `agy.autoReloadOnSwitch` is `true`, **or**
   - Prompts you with a **Reload Window** action so the IDE language server picks up the new session and model catalog cleanly (without killing persistent main-process language servers).

---

## Commands

| Command ID | Palette Title | Description |
| --- | --- | --- |
| `agy.switchAccount` | `Antigravity: Switch Account` | Open QuickPick menu to switch accounts or trigger actions. |
| `agy.addAccount` | `Antigravity: Add New Account` | Open an integrated terminal running `tokshift add`. |
| `agy.syncAccounts` | `Antigravity: Sync Accounts from Vault` | Run `tokshift sync --json` to import IDE storage accounts. |
| `agy.refreshQuota` | `Antigravity: Refresh Quota Metrics` | Run `tokshift guard --dry-run --json` and refresh the status bar. |
| `agy.resyncSession` | `Antigravity: Resync IDE Session & Models` | Resync the active account with the IDE runtime and prompt (or auto-reload) to restore the model catalog. |

## Settings

| Setting | Default | Description |
| --- | --- | --- |
| `agy.pollIntervalSeconds` | `10` | Polling interval in seconds (minimum 3) for refreshing quota and active account state. |
| `agy.quotaWarningThreshold` | `30` | Quota percentage threshold (`<=`) for warning color and alert. |
| `agy.quotaCriticalThreshold` | `10` | Quota percentage threshold (`<=`) for critical error color and alert. |
| `agy.autoReloadOnSwitch` | `false` | Automatically reload the IDE window on account switch to restore the model catalog without prompting. |

---

## Testing

Run automated unit and integration tests:

```bash
npm test
# or
node --test test/*.test.js
```
