# agy-switch ⚡

<p align="center">
  <b>Fast, Native Multi-Account Switcher for Google Antigravity CLI (<code>agy</code>) & Orca</b>
</p>

<p align="center">
  <img alt="Go Version" src="https://img.shields.io/badge/Go-1.21+-00ADD8?style=flat&logo=go" />
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Windows-0078D6?style=flat&logo=windows" />
  <img alt="License" src="https://img.shields.io/badge/License-MIT-green.svg" />
  <img alt="Zero Dependency" src="https://img.shields.io/badge/Dependencies-Zero-brightgreen" />
</p>

---

## 🌟 Overview

**`agy-switch`** is a lightning-fast, zero-dependency CLI tool for developers managing multiple Google accounts on **Google Antigravity CLI (`agy`)** and **Orca**.

Switching accounts usually requires logging out, opening browser authentication tabs, or constantly re-authenticating. `agy-switch` eliminates that friction:

- **Switch accounts in < 1 second** directly from your terminal or Orca pane.
- **Zero re-login**: Automatically imports and synchronizes accounts already logged in on **Antigravity IDE** (including AG Switchboard).
- **Native Windows Credential Manager integration**: Injects session tokens directly into the Win32 Credential Vault (`gemini:antigravity`) where `agy.exe` natively reads them.
- **Automatic token refresh**: Transparently renews expired OAuth tokens via Google OAuth endpoints.

---

## 📺 Preview

```text
╭──────────────────────────────────────────────────────────╮
│         ✦  AGY-SWITCH · ACCOUNT CONTROLLER  ✦         │
│     Fast Multi-Account Switcher for Antigravity & Orca  │
╰──────────────────────────────────────────────────────────╯
  Active CLI Account : ● user1@gmail.com
  Accounts in Vault  : 2 account(s)
  ──────────────────────────────────────────────────────────
  [1]  🟢  user1@gmail.com                  (ide) [ACTIVE CLI]
  [2]  ⚪  user2@gmail.com                  (ide)
  ──────────────────────────────────────────────────────────
  [a]  Add Account (Browser Login)
  [s]  Sync Accounts from Antigravity IDE
  [r]  Remove Account
  [q]  Quit
  ──────────────────────────────────────────────────────────
Select an option [1-2, a, s, r, q]: 2

Preparing account: user2@gmail.com...
[OAUTH] Refreshing access token via Google OAuth...

╭──────────────────────────────────────────────────────────╮
│  ✓  ACTIVE CLI ACCOUNT SWITCHED TO:                       │
│     user2@gmail.com                                      │
╰──────────────────────────────────────────────────────────╯
All 'agy' commands in terminal and Orca panes are now using this account.
```

---

## 🧠 Why `agy-switch`? (The Deep Dive)

### The Problem with Scripting `%USERPROFILE%`

Many developers attempt to isolate accounts using batch scripts like:

```cmd
set "USERPROFILE=%USERPROFILE%\agy_env\account2"
set "APPDATA=%USERPROFILE%\AppData\Roaming"
agy
```

**This does not work** because:

1. `agy.exe` (Go binary) does **not** store OAuth session tokens inside `%USERPROFILE%\.gemini`.
2. Instead, `agy.exe` stores tokens in **Windows Credential Manager** under:
   - **Target**: `LegacyGeneric:target=gemini:antigravity`
   - **User**: `antigravity`
   - **Payload**: JSON containing `access_token`, `refresh_token`, `id_token`, and `expiry`.
3. Windows Credential Manager is session-wide and ignores `%USERPROFILE%` variable overrides.
4. Tools like **Orca** launch `agy.exe` directly via internal PTY processes, bypassing custom batch launcher wrappers.

### How `agy-switch` Solves It

```mermaid
graph TD
    subgraph Antigravity IDE
        AGS[Antigravity IDE / AG Switchboard] -->|Encrypted Storage| VSCDB[(state.vscdb<br>DPAPI + AES-256-GCM)]
    end

    subgraph agy-switch
        VSCDB -->|1. Auto-Sync| SYNC[Sync Engine]
        OAUTH[2. Google OAuth add] --> VAULT[(accounts.json Vault<br>Encrypted via Windows DPAPI)]
        SYNC --> VAULT
        VAULT -->|3. Auto-Renew Token| REFRESH[OAuth Token Refresher]
        REFRESH -->|4. Win32 CredWriteW| WCM[(Windows Credential Manager<br>gemini:antigravity)]
    end

    subgraph CLI Execution
        WCM -->|Auto-Read| AGY[agy.exe]
        AGY --> ORCA[Orca Terminal Panes]
        AGY --> TERM[PowerShell / CMD / Git Bash]
    end
```

---

## ✨ Features

- ⚡ **Instant 1-Click / 1-Command Switching**: Run `agy-switch 1` or `agy-switch 2` to change accounts instantly.
- 🔄 **Two-Way Account Syncing**:
  - Accounts added in Antigravity IDE (e.g., via AG Switchboard) are automatically imported.
  - Accounts active in CLI (`gemini:antigravity`) or added via `agy-switch add` are seamlessly preserved.
- 🔒 **Encrypted at Rest via Windows DPAPI**: All tokens in the local vault are hardware/OS-bound encrypted using Win32 `CryptProtectData`. Plaintext tokens never hit the disk, protecting against infostealers and offline file theft.
- 🛡️ **OAuth 2.0 PKCE & CSRF State Verification**: Browser login strictly implements RFC 7636 (PKCE S256) and cryptographic state checking to block CSRF and authorization code interception.
- 🌐 **Browser-Based OAuth Login**: Run `agy-switch add` to authenticate any new Google account with official Antigravity OAuth client credentials via an automated local callback server.
- 🔑 **Token Paste Support**: Add accounts using existing refresh tokens via `agy-switch add --token <token>`.
- 🛡️ **Native Win32 Integration**: Uses `Advapi32.dll` (`CredReadW`, `CredWriteW`) and `Crypt32.dll` (DPAPI) without external dependencies.
- 🐳 **First-Class Orca Support**: Works with Orca agent panes out of the box.
- 🔒 **Zero Telemetry & 100% Private**: All credentials remain entirely on your local machine.

---

## 📦 Installation

### Option 1: Build from Source (Recommended)

**Prerequisites:**

- [Go 1.21+](https://golang.org/dl/) installed on your system.

```bash
# 1. Clone the repository
git clone https://github.com/your-username/agy-switch.git
cd agy-switch

# 2. Build the binary (or run build.bat on Windows)
go build -ldflags="-s -w" -o agy-switch.exe .

# 3. Copy to Antigravity CLI bin directory (already in PATH)
copy /Y agy-switch.exe "%LOCALAPPDATA%\agy\bin\"
```

Once copied to `%LOCALAPPDATA%\agy\bin\`, `agy-switch` is accessible from any terminal window.

---

## 🚀 Usage Guide

### 1. Interactive Menu

Simply run:

```bash
agy-switch
```

Use numbers `[1]`, `[2]`, etc. to switch accounts, `[a]` to add an account, or `[s]` to sync from IDE.

### 2. Fast Non-Interactive Commands

| Command                          | Description                                                |
| :------------------------------- | :--------------------------------------------------------- |
| `agy-switch 1`                   | Instantly activate Account 1 in CLI                        |
| `agy-switch 2`                   | Instantly activate Account 2 in CLI                        |
| `agy-switch <email>`             | Switch to account matching email address                   |
| `agy-switch status`              | View active CLI account and all registered accounts        |
| `agy-switch list`                | Alias for `status`                                         |
| `agy-switch add`                 | Add new account via Google OAuth browser login             |
| `agy-switch add --token <token>` | Add new account by pasting refresh token                   |
| `agy-switch sync`                | Force synchronization from Antigravity IDE (`state.vscdb`) |
| `agy-switch remove <1 \| email>` | Remove account from switcher vault                         |
| `agy-switch --help`              | Display command help                                       |

---

## 🐳 Orca Integration

Orca is an agent workspace that manages terminals and autonomous agents. When Orca triggers Antigravity, it executes `agy.exe` inside its PTY panes.

To switch accounts in Orca:

1. Open any terminal pane in Orca.
2. Run:
   ```bash
   agy-switch 2
   ```
3. Any new `agy` commands or newly opened Antigravity panes in Orca will immediately execute under the selected account.

---

## 🔒 Security & Privacy

- **Local Storage Only**: `agy-switch` never communicates with any third-party telemetry servers.
- **Official Google Endpoints**: The only network requests made are to Google's official OAuth endpoints (`oauth2.googleapis.com` and `www.googleapis.com`) for token refreshes and user profile lookup.
- **Secure File Permissions**: The local account vault (`%USERPROFILE%\.gemini\antigravity-cli\accounts.json`) is stored with restricted file permissions (`0600`).
- **Encrypted Ingestion**: Decryption of Antigravity IDE credentials uses Windows Data Protection API (DPAPI) and AES-256-GCM, matching Chromium's internal security standard.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
110f5f9f-d849-4ed0-8c32-da5954ab85b0
