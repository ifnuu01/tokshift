const vscode = require('vscode');
const { execFile } = require('child_process');
const path = require('path');
const os = require('os');
const fs = require('fs');
const http = require('http');

const {
  formatUserDisplayName,
  getGeminiPercentage,
  getLowestLimit,
  formatStatusBarText,
  getStatusBarThemeColor,
  formatStatusTooltip,
  loadQuotaCacheFromDisk,
  formatQuickPickItem,
  getBinaryPath
} = require('./quota-helpers');

let statusBarItem = null;
let syncTimer = null;
let currentAppliedEmail = null;
let lastAlertLevel = null; // null | 'warning' | 'critical'
let switchFileWatcher = null;
let lastSwitchTimestamp = 0;
let switchDebounceTimer = null;
let customActiveSwitchPath = null;

function _setActiveSwitchPathForTest(p) {
  customActiveSwitchPath = p;
}

function getActiveSwitchPath() {
  if (customActiveSwitchPath) return customActiveSwitchPath;
  const home = process.env.USERPROFILE || process.env.HOME || os.homedir();
  return path.join(home, '.agy-switch', 'active_switch.json');
}

function getSwitchDir() {
  return path.dirname(getActiveSwitchPath());
}

/**
 * Execute agy-switch with given arguments and return parsed JSON
 * @param {string[]} args
 * @returns {Promise<any>}
 */
function runAgySwitch(args) {
  return new Promise((resolve, reject) => {
    const bin = getBinaryPath(__dirname);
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
  lastAlertLevel = null; // Reset alert state on account switch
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

// ==================== Quota Engine & Status Bar ====================

/**
 * Fetch quotas across all accounts from cache and CLI
 * @param {object} [statusData]
 * @returns {Promise<Record<string, object>>}
 */
async function fetchQuotas(statusData) {
  const quotaMap = {};

  // 1. Read from shared on-disk quota cache (fastest, < 1ms)
  const diskCache = loadQuotaCacheFromDisk();
  for (const [email, q] of Object.entries(diskCache)) {
    if (email && q) {
      quotaMap[email.toLowerCase()] = q;
    }
  }

  // 2. Try querying agy-switch usage --json if available
  try {
    const usageRes = await runAgySwitch(['usage', '--json']);
    if (usageRes && usageRes.status === 'ok') {
      if (usageRes.active && usageRes.quota) {
        quotaMap[usageRes.active.toLowerCase()] = usageRes.quota;
      }
      if (Array.isArray(usageRes.accounts)) {
        for (const a of usageRes.accounts) {
          if (a.email && a.quota) {
            quotaMap[a.email.toLowerCase()] = a.quota;
          }
        }
      }
    }
  } catch {
    // Subcommand usage might not be available yet; fallback gracefully
  }

  // 3. Fallback: If active account quota is not cached yet, try guard --dry-run --json
  if (statusData && statusData.active) {
    const activeLower = statusData.active.toLowerCase();
    if (!quotaMap[activeLower]) {
      try {
        const guardRes = await runAgySwitch(['guard', '--dry-run', '--json']);
        if (guardRes && (guardRes.status === 'ok' || guardRes.action) && typeof guardRes.current_lowest_limit === 'number') {
          quotaMap[activeLower] = {
            email: statusData.active,
            gemini_5h: guardRes.current_lowest_limit,
            lowest_limit: guardRes.current_lowest_limit,
            last_checked: new Date().toISOString()
          };
        }
      } catch {
        // Non-fatal fallback error
      }
    }
  }

  return quotaMap;
}

/**
 * Check quota limit against thresholds and alert user if breached without spamming
 * @param {string} email
 * @param {object|null} quota
 */
function checkAndTriggerQuotaAlert(email, quota) {
  if (!email || !quota) return;

  const lowest = getLowestLimit(quota);
  if (lowest === null || lowest === undefined || isNaN(lowest)) return;

  const config = vscode.workspace.getConfiguration('agy');
  const criticalThreshold = config.get('quotaCriticalThreshold', 10);
  const warningThreshold = config.get('quotaWarningThreshold', 30);
  const shortName = formatUserDisplayName(email);

  if (lowest <= criticalThreshold) {
    if (lastAlertLevel !== 'critical') {
      lastAlertLevel = 'critical';
      vscode.window.showErrorMessage(
        `⚠️ Antigravity Quota Critical: Account '${shortName}' quota is at ${lowest.toFixed(1)}%! Click status bar to switch accounts.`,
        'Switch Account'
      ).then(action => {
        if (action === 'Switch Account') {
          vscode.commands.executeCommand('agy.switchAccount');
        }
      });
    }
  } else if (lowest <= warningThreshold) {
    if (lastAlertLevel !== 'warning' && lastAlertLevel !== 'critical') {
      lastAlertLevel = 'warning';
      vscode.window.showWarningMessage(
        `⚡ Antigravity Quota Low: Account '${shortName}' quota is at ${lowest.toFixed(1)}%.`,
        'Switch Account'
      ).then(action => {
        if (action === 'Switch Account') {
          vscode.commands.executeCommand('agy.switchAccount');
        }
      });
    }
  } else {
    // Quota is healthy (> warning threshold), clear alert state
    lastAlertLevel = null;
  }
}

/**
 * Update the status bar item text, color, and tooltip with live quota metrics
 * @param {boolean} autoSyncIDE
 */
async function updateStatusBar(autoSyncIDE = false) {
  if (!statusBarItem) return;

  try {
    const statusData = await runAgySwitch(['status', '--json']);

    if (statusData && statusData.active) {
      const activeEmail = statusData.active;
      const quotaMap = await fetchQuotas(statusData);
      const activeQuota = quotaMap[activeEmail.toLowerCase()] || quotaMap[activeEmail] || null;

      // 1. Update text: $(zap) agy: user1 (Gemini: 52%)
      statusBarItem.text = formatStatusBarText(activeEmail, activeQuota);

      // 2. Update color: Red if <= 10%, Yellow if <= 30%, Default prominent otherwise
      const lowestLimit = getLowestLimit(activeQuota);
      const colorThemeKey = getStatusBarThemeColor(lowestLimit);
      statusBarItem.color = new vscode.ThemeColor(colorThemeKey);

      // 3. Update rich multi-line tooltip
      statusBarItem.tooltip = formatStatusTooltip(activeEmail, activeQuota);
      statusBarItem.show();

      // 4. Alert user if limit falls below threshold
      checkAndTriggerQuotaAlert(activeEmail, activeQuota);

      // 5. Auto sync IDE runtime if CLI account changed externally in terminal or Orca pane
      if (autoSyncIDE && currentAppliedEmail && activeEmail.toLowerCase() !== currentAppliedEmail) {
        try {
          const switchRes = await runAgySwitch(['switch', activeEmail, '--json']);
          if (switchRes && switchRes.status === 'ok') {
            await applyToIDERuntime(switchRes);
          }
        } catch {
          // ignore background sync error
        }
      }
    } else {
      statusBarItem.text = `$(zap) agy: (none)`;
      statusBarItem.tooltip = formatStatusTooltip(null, null);
      statusBarItem.color = new vscode.ThemeColor('statusBarItem.warningForeground');
      statusBarItem.show();
    }
  } catch (err) {
    statusBarItem.text = `$(zap) agy: (offline)`;
    statusBarItem.tooltip = `Antigravity Switcher: ${err.message}`;
    statusBarItem.color = new vscode.ThemeColor('statusBarItem.warningForeground');
    statusBarItem.show();
  }
}

// ==================== QuickPick Menu & User Actions ====================

/**
 * Show QuickPick menu for switching accounts with live quota percentages
 */
async function handleSwitchAccount() {
  let statusData;
  try {
    statusData = await runAgySwitch(['status', '--json']);
  } catch (err) {
    vscode.window.showErrorMessage(`Failed to load accounts from agy-switch: ${err.message}`);
    return;
  }

  // Fetch quotas for all vault accounts
  const quotaMap = await fetchQuotas(statusData);

  const items = [];
  const accounts = statusData.accounts || [];
  const activeEmail = statusData.active || '';

  // Accounts list with live quota percentage in description
  for (const acc of accounts) {
    const isActive = acc.email && activeEmail && acc.email.toLowerCase() === activeEmail.toLowerCase();
    const quota = acc.email ? (quotaMap[acc.email.toLowerCase()] || quotaMap[acc.email] || null) : null;
    items.push(formatQuickPickItem(acc, isActive, quota));
  }

  // Action separators and commands
  items.push({ kind: vscode.QuickPickItemKind.Separator });
  items.push({
    label: '$(refresh) Refresh Quota Metrics',
    description: 'Query live quota buckets for active account',
    action: 'refresh_quota'
  });
  items.push({
    label: '$(add) Add New Google Account...',
    description: 'Launch Google OAuth in browser',
    action: 'add'
  });
  items.push({
    label: '$(sync) Sync Accounts with Antigravity IDE Storage',
    description: 'Import accounts from state.vscdb',
    action: 'sync'
  });

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: 'Select an Antigravity account to activate (IDE & CLI)',
    title: '⚡ Antigravity Multi-Account Switcher & Quota Monitor',
    matchOnDescription: true,
    matchOnDetail: true
  });

  if (!selected) return;

  if (selected.action === 'refresh_quota') {
    await handleRefreshQuota();
    return;
  }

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
        const switchRes = await runAgySwitch(['switch', selected.email, '--json', '--source', 'ide']);
        if (switchRes.status !== 'ok') {
          throw new Error(switchRes.message || 'Unknown switch error');
        }

        // Apply to IDE internal runtime (USS & Language Server)
        await applyToIDERuntime(switchRes);

        // Update status bar with fresh account and quota
        await updateStatusBar(false);

        // Record switch timestamp so watcher does not trigger duplicate notification
        try {
          const switchFile = getActiveSwitchPath();
          if (fs.existsSync(switchFile)) {
            const data = JSON.parse(fs.readFileSync(switchFile, 'utf8'));
            if (data && typeof data.timestamp === 'number') {
              lastSwitchTimestamp = data.timestamp;
            }
          }
        } catch {}

        const config = vscode.workspace.getConfiguration('agy');
        const autoReload = config.get('autoReloadOnSwitch', false);

        if (autoReload) {
          await vscode.commands.executeCommand('workbench.action.reloadWindow');
        } else {
          const action = await vscode.window.showInformationMessage(
            `✓ Switched Antigravity account to: ${selected.email}. Reload window to restore model catalog?`,
            'Reload Window'
          );
          if (action === 'Reload Window') {
            await vscode.commands.executeCommand('workbench.action.reloadWindow');
          }
        }
      } catch (err) {
        vscode.window.showErrorMessage(`Account switch failed: ${err.message}`);
      }
    });
  }
}

/**
 * Resync IDE session and model catalog (Command Palette: Antigravity: Resync IDE Session & Models)
 */
async function handleResyncSession() {
  await vscode.window.withProgress({
    location: vscode.ProgressLocation.Notification,
    title: 'Resyncing Antigravity IDE session and model catalog...'
  }, async () => {
    try {
      // 1. Sync active account credentials with IDE runtime
      const statusData = await runAgySwitch(['status', '--json']);
      if (statusData && statusData.active) {
        try {
          const switchRes = await runAgySwitch(['switch', statusData.active, '--json']);
          if (switchRes && switchRes.status === 'ok') {
            await applyToIDERuntime(switchRes);
          }
        } catch {
          // Runtime apply fallback
        }
      }

      // 2. Update status bar immediately
      await updateStatusBar(false);

      // 3. Auto reload or show prompt with [Reload Window]
      const config = vscode.workspace.getConfiguration('agy');
      const autoReload = config.get('autoReloadOnSwitch', false);

      if (autoReload) {
        await vscode.commands.executeCommand('workbench.action.reloadWindow');
      } else {
        const action = await vscode.window.showInformationMessage(
          '✓ Antigravity IDE session resynced. Reload window now to restore model catalog?',
          'Reload Window'
        );
        if (action === 'Reload Window') {
          await vscode.commands.executeCommand('workbench.action.reloadWindow');
        }
      }
    } catch (err) {
      vscode.window.showErrorMessage(`Session resync failed: ${err.message}`);
    }
  });
}

/**
 * Handle external account switch detected via file watcher
 * @param {object} event { email: string, timestamp: number, source: string }
 */
async function handleExternalSwitchEvent(event) {
  if (!event || !event.email) return;

  // 1. Immediately update status bar (new account name and fresh quota)
  await updateStatusBar(false);

  // 2. Resync IDE internal runtime
  try {
    const switchRes = await runAgySwitch(['switch', event.email, '--json']);
    if (switchRes && switchRes.status === 'ok') {
      await applyToIDERuntime(switchRes);
    }
  } catch (e) {
    // Non-fatal
  }

  // 3. Fast window reload automatically or interactive prompt
  const config = vscode.workspace.getConfiguration('agy');
  const autoReload = config.get('autoReloadOnSwitch', false);

  if (autoReload) {
    await vscode.commands.executeCommand('workbench.action.reloadWindow');
  } else {
    const shortName = formatUserDisplayName(event.email);
    const action = await vscode.window.showInformationMessage(
      `⚡ Antigravity account switched to ${shortName} (${event.email}). Reload window to restore model catalog?`,
      'Reload Window'
    );
    if (action === 'Reload Window') {
      await vscode.commands.executeCommand('workbench.action.reloadWindow');
    }
  }
}

/**
 * Set up real-time file watcher on ~/.agy-switch/active_switch.json
 * @param {vscode.ExtensionContext} [context]
 */
function setupSwitchWatcher(context) {
  const switchFile = getActiveSwitchPath();
  const switchDir = getSwitchDir();

  try {
    if (!fs.existsSync(switchDir)) {
      fs.mkdirSync(switchDir, { recursive: true });
    }
  } catch {}

  // Seed lastSwitchTimestamp from existing file to avoid firing on initial activation
  try {
    if (fs.existsSync(switchFile)) {
      const data = JSON.parse(fs.readFileSync(switchFile, 'utf8'));
      if (data && typeof data.timestamp === 'number') {
        lastSwitchTimestamp = data.timestamp;
      }
    }
  } catch {}

  const checkEvent = async () => {
    try {
      if (!fs.existsSync(switchFile)) return;
      const raw = fs.readFileSync(switchFile, 'utf8');
      const event = JSON.parse(raw);
      if (!event || typeof event.timestamp !== 'number') return;
      if (event.timestamp <= lastSwitchTimestamp) return;

      lastSwitchTimestamp = event.timestamp;
      await handleExternalSwitchEvent(event);
    } catch {
      // transient read/parse error, ignore
    }
  };

  try {
    switchFileWatcher = fs.watch(switchDir, (eventType, filename) => {
      if (!filename || filename.toLowerCase().includes('active_switch')) {
        if (switchDebounceTimer) clearTimeout(switchDebounceTimer);
        switchDebounceTimer = setTimeout(checkEvent, 50);
      }
    });

    if (context && Array.isArray(context.subscriptions)) {
      context.subscriptions.push({
        dispose: () => {
          if (switchFileWatcher) {
            try { switchFileWatcher.close(); } catch {}
            switchFileWatcher = null;
          }
          if (switchDebounceTimer) {
            clearTimeout(switchDebounceTimer);
            switchDebounceTimer = null;
          }
        }
      });
    }
  } catch (err) {
    console.warn('Failed to initialize active_switch file watcher:', err);
  }
}

/**
 * Handle manual quota refresh
 */
async function handleRefreshQuota() {
  await vscode.window.withProgress({
    location: vscode.ProgressLocation.Notification,
    title: 'Refreshing Antigravity quota metrics...'
  }, async () => {
    try {
      // Trigger guard dry-run to refresh active account quota and update quota_cache.json
      await runAgySwitch(['guard', '--dry-run', '--json']);
      await updateStatusBar(false);
      vscode.window.showInformationMessage('✓ Antigravity quota metrics updated.');
    } catch (e) {
      // Still update status bar with existing cache
      await updateStatusBar(false);
      vscode.window.showWarningMessage(`Quota refresh completed with warning: ${e.message}`);
    }
  });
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

// ==================== Lifecycle Hooks ====================

/**
 * Extension activation entry point
 * @param {vscode.ExtensionContext} context
 */
async function activate(context) {
  // Create status bar item in bottom right
  statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBarItem.command = 'agy.switchAccount';
  context.subscriptions.push(statusBarItem);

  // Register extension commands
  context.subscriptions.push(
    vscode.commands.registerCommand('agy.switchAccount', handleSwitchAccount),
    vscode.commands.registerCommand('agy.refreshQuota', handleRefreshQuota),
    vscode.commands.registerCommand('agy.resyncSession', handleResyncSession),
    vscode.commands.registerCommand('agy.addAccount', handleAddAccount),
    vscode.commands.registerCommand('agy.syncAccounts', async () => {
      await runAgySwitch(['sync']);
      await updateStatusBar(false);
    })
  );

  // Setup real-time active_switch IPC watcher (< 100ms instant switch detection)
  setupSwitchWatcher(context);

  // Initial status bar update
  await updateStatusBar(false);

  // Read active account and initialize currentAppliedEmail
  try {
    const data = await runAgySwitch(['status', '--json']);
    if (data && data.active) {
      currentAppliedEmail = data.active.toLowerCase();
    }
  } catch {}

  // Periodic poll every N seconds (default 10s) to keep status bar quota and IDE synchronized
  const config = vscode.workspace.getConfiguration('agy');
  const pollIntervalSeconds = Math.max(3, config.get('pollIntervalSeconds', 10));

  syncTimer = setInterval(() => {
    updateStatusBar(true);
  }, pollIntervalSeconds * 1000);
}

/**
 * Extension deactivation
 */
function deactivate() {
  if (syncTimer) {
    clearInterval(syncTimer);
    syncTimer = null;
  }
  if (switchFileWatcher) {
    try {
      switchFileWatcher.close();
    } catch {}
    switchFileWatcher = null;
  }
  if (switchDebounceTimer) {
    clearTimeout(switchDebounceTimer);
    switchDebounceTimer = null;
  }
}

module.exports = {
  activate,
  deactivate,
  updateStatusBar,
  handleSwitchAccount,
  handleRefreshQuota,
  handleResyncSession,
  handleExternalSwitchEvent,
  setupSwitchWatcher,
  fetchQuotas,
  getActiveSwitchPath,
  _setActiveSwitchPathForTest
};
