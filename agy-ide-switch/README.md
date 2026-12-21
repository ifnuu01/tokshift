# agy-ide-switch ⚡

**Native, Private, Zero-Telemetry Multi-Account Switcher for Antigravity IDE & CLI with Real-Time Quota Monitor**

An official extension for switching Google accounts on Antigravity IDE and Antigravity CLI (`agy`) simultaneously with a single click, featuring real-time status bar quota monitoring.

---

## 🌟 Key Features

- ⚡ **Unified Switching**: When you switch an account in the IDE status bar, both the **IDE GUI (Chat & Completions)** and the **CLI (`agy.exe` & Orca Panes)** switch instantly!
- 📊 **Real-Time Status Bar Quota Widget**:
  - Displays current active account and Gemini quota: `$(zap) agy: user1 (Gemini: 52%)`.
  - **Dynamic Theme Coloring**:
    - 🔴 **Red** (`statusBarItem.errorForeground`): Quota $\le 10\%$ (Critical alert).
    - 🟡 **Yellow** (`statusBarItem.warningForeground`): Quota $\le 30\%$ (Warning alert).
    - ⚪ **Prominent Foreground**: Quota $> 30\%$ (Healthy).
  - Detailed multi-line hover tooltip showing 5-hour limit, weekly limit, Claude/GPT limit, lowest active quota limit, and last updated timestamp.
- 🎯 **QuickPick Quota Integration**:
  - Displays live quota percentages directly next to each account item in the QuickPick menu (`Ctrl+Shift+P` -> `Switch Account`).
  - Lists granular bucket breakdown in item detail.
  - Action to trigger on-demand quota refresh (`Refresh Quota Metrics`).
- 🔒 **100% Private & Zero Telemetry**:
  - No tracking, no external network requests.
  - All token management is handled locally via the native Rust engine `tokshift` and OS keychain encryption (AES-256-GCM).
- 🔄 **Auto-Sync**: Automatically picks up changes made via CLI terminal (`tokshift 1` or background auto-switch guard).

---

## 📦 How It Works

```text
[ IDE Status Bar / QuickPick ]
              │
              ▼
   tokshift.exe / quota_cache.json
              │
   ┌──────────┴──────────┐
   ▼                     ▼
Windows Credential    Antigravity IDE
Manager (CLI / Orca)  Runtime (USS & LS)
```

1. Status bar reads cached quota metrics from `%LOCALAPPDATA%\tokshift\quota_cache.json` (or legacy `aisw` / `~/.gemini/antigravity-cli/quota_cache.json`) or native `tokshift` CLI.
2. Updates status bar text, color, and tooltip every polling interval (default 10s).
3. Alerts the user if quota drops below warning ($\le 30\%$) or critical ($\le 10\%$) threshold.
4. When selecting an account, calls native `tokshift.exe` to update Windows Credential Manager and applies fresh tokens to Antigravity IDE internal runtime (USS & Language Server) without restarting.

---

## 🧪 Testing

Run automated unit and integration tests:

```bash
npm test
# or
node --test test/*.test.js
```
