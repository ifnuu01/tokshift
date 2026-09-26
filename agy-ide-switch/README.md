# agy-ide-switch ⚡

**Native, Private, Zero-Telemetry Multi-Account Switcher for Antigravity IDE & CLI**

An official self-hosted extension for switching Google accounts on Antigravity IDE and Antigravity CLI (`agy`) simultaneously with a single click.

---

## 🌟 Key Features

- ⚡ **Unified Switching**: When you switch an account in the IDE status bar, both the **IDE GUI (Chat & Completions)** and the **CLI (`agy.exe` & Orca Panes)** switch instantly!
- 🔒 **100% Private & Zero Telemetry**:
  - No tracking, no model pricing analytics, no third-party network requests.
  - All token management is handled locally via the native Go engine `agy-switch` and Windows DPAPI encryption.
- 📱 **Status Bar Widget**: Shows active account in the bottom-right status bar (`⚡ agy: user@gmail.com`).
- 🎯 **QuickPick Integration**: Press `Ctrl+Shift+P` -> `Switch Account` to view and switch accounts.
- 🔄 **Auto-Sync**: Automatically picks up changes made via CLI terminal (`agy-switch 1`).

---

## 📦 How It Works

```text
[ IDE Status Bar / QuickPick ]
              │
              ▼
    agy-switch.exe (Go)
              │
   ┌──────────┴──────────┐
   ▼                     ▼
Windows Credential    Antigravity IDE
Manager (CLI / Orca)  Runtime (USS & LS)
```

1. Calls native `agy-switch.exe` to decrypt DPAPI vault, refresh tokens if expired, and write to Windows Credential Manager (`gemini:antigravity`).
2. Applies fresh tokens to Antigravity's internal `antigravityUnifiedStateSync` API and triggers `antigravity.handleAuthRefresh`.
3. Language Server and Chat editor switch instantly without needing window reload.
