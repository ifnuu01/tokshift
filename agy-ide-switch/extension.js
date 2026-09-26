const vscode = require('vscode');
const { execFile } = require('child_process');
const path = require('path');
const os = require('os');
const fs = require('fs');
const http = require('http');

let statusBarItem = null;
let syncTimer = null;
let currentAppliedEmail = null;

/**
 * Locate the agy-switch.exe binary
 */
function getBinaryPath() {
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const standardPath = path.join(localAppData, 'agy', 'bin', 'agy-switch.exe');
  if (fs.existsSync(standardPath)) {
    return standardPath;
  }
  const wsPath = path.join(__dirname, '..', 'agy-switch.exe');
  if (fs.existsSync(wsPath)) {
    return wsPath;
  }
  return 'agy-switch';
}

/**
 * Execute agy-switch with given arguments and return parsed JSON
 */
function runAgySwitch(args) {
  return new Promise((resolve, reject) => {
    const bin = getBinaryPath();
    execFile(bin, args, { windowsHide: true }, (err, stdout, stderr) => {
      if (err) {
        return reject(new Error(stderr || err.message));
      }
      try {
        const parsed = JSON.parse(stdout.trim());
        resolve(parsed);
      } catch (parseErr) {
        reject(new Error(`Failed to parse agy-switch output: ${stdout}`));
      }
    });
  });
}

// ==================== Protobuf Builders for USS ====================

function encodeVarint(value) {
  const bytes = [];
  if (value === 0) return Buffer.from([0]);
  while (value > 0x7F) {
    bytes.push((value & 0x7F) | 0x80);
    value = Math.floor(value / 128);
  }
  bytes.push(value & 0x7F);
  return Buffer.from(bytes);
}

function encodeTag(fieldNumber, wireType) {
  return encodeVarint((fieldNumber << 3) | wireType);
}

function encodeString(fieldNumber, value) {
  const buf = Buffer.from(value || '', 'utf-8');
  return Buffer.concat([encodeTag(fieldNumber, 2), encodeVarint(buf.length), buf]);
}

function encodeMessage(fieldNumber, buf) {
  return Buffer.concat([encodeTag(fieldNumber, 2), encodeVarint(buf.length), buf]);
}

function encodeVarintField(fieldNumber, value) {
  return Buffer.concat([encodeTag(fieldNumber, 0), encodeVarint(value)]);
}

/**
 * Build serialized protobuf UserStatus payload for Antigravity's USS IPC
 */
function buildUserStatusUpdate(name, email) {
  const displayName = name || (email ? email.split('@')[0] : 'User');
  const proto = Buffer.concat([
    encodeVarintField(2, 1),
    encodeString(3, displayName),
    encodeString(7, email || '')
  ]);
  const row = encodeString(1, proto.toString('base64'));
  const update = Buffer.concat([
    encodeString(1, 'userStatusSentinelKey'),
    encodeMessage(2, row)
  ]);
  return Buffer.concat([
    encodeString(1, 'uss-userStatus'),
    encodeMessage(5, update)
  ]).toString('base64');
}

// ==================== IDE Runtime Integration ====================

/**
 * Apply fresh token session to Antigravity IDE internal runtime (USS & Language Server)
 */
async function applyToIDERuntime(data) {
  if (!data || !data.email) return;

  const uss = vscode.antigravityUnifiedStateSync;
  if (uss) {
    // 1. Update visual profile & avatar in the IDE GUI
    try {
      if (typeof uss.pushSerializedUpdateIPC === 'function') {
        const payload = buildUserStatusUpdate(data.name, data.email);
        await uss.pushSerializedUpdateIPC(payload);
      }
    } catch (e) {
      console.warn('USS pushSerializedUpdateIPC error:', e);
    }

    // 2. Set OAuth tokens for IDE AI models & completions
    if (uss.OAuthPreferences && typeof uss.OAuthPreferences.setOAuthTokenInfo === 'function') {
      try {
        await uss.OAuthPreferences.setOAuthTokenInfo({
          accessToken: data.access_token,
          refreshToken: data.refresh_token,
          expiryDateSeconds: data.expiry_timestamp,
          tokenType: 'Bearer',
          isGcpTos: false
        });
      } catch (e) {
        console.warn('USS setOAuthTokenInfo error:', e);
      }
    }
  }

  // 3. Trigger IDE Session Event Handlers
  try {
    await vscode.commands.executeCommand('antigravity.handleAuthRefresh');
  } catch (e) {
    console.warn('handleAuthRefresh error:', e);
  }

  // 4. Notify Language Server
  notifyLanguageServer();

  currentAppliedEmail = data.email.toLowerCase();
}

/**
 * Send RegisterGdmUser RPC to active Language Server instances
 */
async function notifyLanguageServer() {
  try {
    const cmd = "Get-WmiObject Win32_Process | Where-Object { $_.CommandLine -like '*language_server_win*' } | Select-Object -ExpandProperty CommandLine";
    execFile('powershell', ['-NoProfile', '-Command', cmd], { windowsHide: true }, (err, stdout) => {
      if (err || !stdout) return;
      const lines = stdout.split('\n').map(l => l.trim()).filter(Boolean);
      for (const line of lines) {
        const portMatch = line.match(/--(?:extension_server_port|https_server_port)[=\s]+(\d+)/);
        const csrfMatch = line.match(/--(?:csrf_token|extension_server_csrf_token)[\s=]+([\w-]+)/);
        if (portMatch && csrfMatch) {
          const port = parseInt(portMatch[1], 10);
          const csrf = csrfMatch[1];
          const req = http.request({
            hostname: '127.0.0.1',
            port,
            path: '/exa.language_server_pb.LanguageServerService/RegisterGdmUser',
            method: 'POST',
            headers: {
              'Content-Type': 'application/proto',
              'Connect-Protocol-Version': '1',
              'x-codeium-csrf-token': csrf,
              'Content-Length': '0'
            },
            timeout: 3000
          }, () => {});
          req.on('error', () => {});
          req.end();
        }
      }
    });
  } catch {
    // Non-fatal
  }
}

/**
 * Update the status bar and sync IDE if CLI account was changed externally
 */
async function updateStatusBar(autoSyncIDE = false) {
  if (!statusBarItem) return;
  try {
    const data = await runAgySwitch(['status', '--json']);
    if (data && data.active) {
      statusBarItem.text = `$(zap) agy: ${data.active}`;
      statusBarItem.tooltip = `Antigravity Multi-Account Switcher (IDE & CLI)\nActive Account: ${data.active}\nClick to switch account`;
      statusBarItem.color = new vscode.ThemeColor('statusBarItem.prominentForeground');

      // Auto sync IDE runtime if CLI switched externally
      if (autoSyncIDE && currentAppliedEmail && data.active.toLowerCase() !== currentAppliedEmail) {
        try {
          const switchRes = await runAgySwitch(['switch', data.active, '--json']);
          if (switchRes && switchRes.status === 'ok') {
            await applyToIDERuntime(switchRes);
          }
        } catch {
          // ignore background sync error
        }
      }
    } else {
      statusBarItem.text = `$(zap) agy: (none)`;
      statusBarItem.tooltip = `Antigravity Multi-Account Switcher\nNo account detected\nClick to select or add account`;
      statusBarItem.color = new vscode.ThemeColor('statusBarItem.warningForeground');
    }
    statusBarItem.show();
  } catch (err) {
    statusBarItem.text = `$(zap) agy: (offline)`;
    statusBarItem.tooltip = `Antigravity Switcher: ${err.message}`;
    statusBarItem.show();
  }
}

/**
 * Show QuickPick menu for switching accounts
 */
async function handleSwitchAccount() {
  let statusData;
  try {
    statusData = await runAgySwitch(['status', '--json']);
  } catch (err) {
    vscode.window.showErrorMessage(`Failed to load accounts from agy-switch: ${err.message}`);
    return;
  }

  const items = [];
  const accounts = statusData.accounts || [];
  const activeEmail = statusData.active || '';

  // Accounts list
  for (const acc of accounts) {
    const isActive = acc.email.toLowerCase() === activeEmail.toLowerCase();
    items.push({
      label: isActive ? `$(check) ${acc.email}` : `$(account) ${acc.email}`,
      description: isActive ? 'Active (IDE & CLI)' : `(${acc.source || 'vault'})`,
      email: acc.email,
      isActive
    });
  }

  // Action separators and actions
  items.push({ kind: vscode.QuickPickItemKind.Separator });
  items.push({
    label: '$(add) Add New Google Account...',
    action: 'add'
  });
  items.push({
    label: '$(sync) Sync Accounts with Antigravity IDE Storage',
    action: 'sync'
  });

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: 'Select an Antigravity account to activate (IDE & CLI)',
    title: '⚡ Antigravity Multi-Account Switcher'
  });

  if (!selected) return;

  if (selected.action === 'add') {
    handleAddAccount();
    return;
  }

  if (selected.action === 'sync') {
    await vscode.window.withProgress({
      location: vscode.ProgressLocation.Notification,
      title: 'Syncing accounts with Antigravity IDE storage...'
    }, async () => {
      try {
        await runAgySwitch(['sync']);
        await updateStatusBar(false);
        vscode.window.showInformationMessage('✓ Accounts synced successfully.');
      } catch (e) {
        vscode.window.showErrorMessage(`Sync failed: ${e.message}`);
      }
    });
    return;
  }

  if (selected.email) {
    await vscode.window.withProgress({
      location: vscode.ProgressLocation.Notification,
      title: `Switching Antigravity account to ${selected.email}...`
    }, async () => {
      try {
        const switchRes = await runAgySwitch(['switch', selected.email, '--json']);
        if (switchRes.status !== 'ok') {
          throw new Error(switchRes.message || 'Unknown switch error');
        }

        // Apply to IDE internal runtime (USS & Language Server)
        await applyToIDERuntime(switchRes);

        // Update status bar
        await updateStatusBar(false);

        vscode.window.showInformationMessage(`✓ Switched Antigravity account to: ${selected.email} (IDE & CLI synced)`);
      } catch (err) {
        vscode.window.showErrorMessage(`Account switch failed: ${err.message}`);
      }
    });
  }
}

/**
 * Handle adding a new account via browser OAuth
 */
function handleAddAccount() {
  const terminal = vscode.window.createTerminal({
    name: 'agy-switch: Add Account'
  });
  terminal.show();
  terminal.sendText('agy-switch add');
}

/**
 * Extension activation entry point
 */
async function activate(context) {
  // Create status bar item
  statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBarItem.command = 'agy.switchAccount';
  context.subscriptions.push(statusBarItem);

  // Register commands
  context.subscriptions.push(
    vscode.commands.registerCommand('agy.switchAccount', handleSwitchAccount),
    vscode.commands.registerCommand('agy.addAccount', handleAddAccount),
    vscode.commands.registerCommand('agy.syncAccounts', async () => {
      await runAgySwitch(['sync']);
      await updateStatusBar(false);
    })
  );

  // Initial status bar update
  await updateStatusBar(false);

  // Read active account and initialize currentAppliedEmail
  try {
    const data = await runAgySwitch(['status', '--json']);
    if (data && data.active) {
      currentAppliedEmail = data.active.toLowerCase();
    }
  } catch {}

  // Periodic poll every 10 seconds to keep status bar and IDE synchronized if switched from terminal
  syncTimer = setInterval(() => {
    updateStatusBar(true);
  }, 10000);
}

/**
 * Extension deactivation
 */
function deactivate() {
  if (syncTimer) {
    clearInterval(syncTimer);
    syncTimer = null;
  }
}

module.exports = {
  activate,
  deactivate
};
