const vscode = require('vscode');
const { execFile } = require('child_process');
const path = require('path');
const os = require('os');
const fs = require('fs');

const {
  formatUserDisplayName,
  getLowestLimit,
  formatStatusBarText,
  getStatusBarThemeColor,
  formatStatusTooltip,
  loadQuotaCacheFromDisk,
  formatQuickPickItem,
  getBinaryPath,
  buildExecInvocation,
  formatTerminalCommand
} = require('./quota-helpers');

let statusBarItem = null;
let syncTimer = null;
let currentAppliedEmail = null;
let lastAlertLevel = null; // null | 'warning' | 'critical'
let switchFileWatcher = null;
let lastSwitchState = { timestamp: 0, timestampRfc3339: null, email: null };
let switchDebounceTimer = null;
let customActiveSwitchPath = null;
let customQuotaCachePath = null;
// Tests replace the tokshift runner so they never touch the real binary, vault or credentials
let runAgySwitchOverride = null;

function _setRunAgySwitchForTest(fn) {
  runAgySwitchOverride = fn;
}

function _setActiveSwitchPathForTest(p) {
  customActiveSwitchPath = p;
}

function _setQuotaCachePathForTest(p) {
  customQuotaCachePath = p;
}

function getActiveSwitchPath() {
  if (customActiveSwitchPath) return customActiveSwitchPath;
  if (process.env.TOKSHIFT_EVENT_PATH && process.env.TOKSHIFT_EVENT_PATH.trim()) {
    return process.env.TOKSHIFT_EVENT_PATH.trim();
  }
  const home = process.env.USERPROFILE || process.env.HOME || os.homedir();
  return path.join(home, '.tokshift', 'active_switch.json');
}

function getSwitchDir() {
  return path.dirname(getActiveSwitchPath());
}

/**
 * Parse a structured JSON error message from stdout before falling back to stderr or err.message.
 * @param {Error} err
 * @param {string} [stdout]
 * @param {string} [stderr]
 * @returns {string}
 */
function extractCliErrorMessage(err, stdout, stderr) {
  const tryParseMessage = (raw) => {
    if (!raw || typeof raw !== 'string') return null;
    const trimmed = raw.trim();
    if (!trimmed) return null;
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed.message === 'string' && parsed.message.trim()) {
        return parsed.message.trim();
      }
    } catch {
      // Not JSON
    }
    return null;
  };

  const fromStdout = tryParseMessage(stdout);
  if (fromStdout) return fromStdout;

  const fromStderrJson = tryParseMessage(stderr);
  if (fromStderrJson) return fromStderrJson;

  if (stderr && typeof stderr === 'string' && stderr.trim()) {
    return stderr.trim();
  }

  return err && err.message ? err.message : 'Unknown tokshift error';
}

/**
 * Execute tokshift with given arguments and return parsed JSON
 * @param {string[]} args
 * @returns {Promise<any>}
 */
function runAgySwitch(args) {
  if (runAgySwitchOverride) return runAgySwitchOverride(args);
  return new Promise((resolve, reject) => {
    let invocation;
    try {
      const bin = getBinaryPath(__dirname);
      invocation = buildExecInvocation(bin, args);
    } catch (buildErr) {
      return reject(buildErr);
    }

    execFile(
      invocation.file,
      invocation.args,
      { maxBuffer: 4 * 1024 * 1024, ...invocation.options },
      (err, stdout, stderr) => {
        if (err) {
          return reject(new Error(extractCliErrorMessage(err, stdout, stderr)));
        }
        try {
          const parsed = JSON.parse(String(stdout || '').trim());
          resolve(parsed);
        } catch {
          reject(new Error(`Failed to parse tokshift output: ${stdout}`));
        }
      }
    );
  });
}

// ==================== Switch Event Tracking ====================

function parseRfc3339Parts(value) {
  if (!value || typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  const ms = Date.parse(trimmed);
  if (Number.isNaN(ms)) return null;
  const fracMatch = trimmed.match(/\.(\d+)/);
  const nanos = fracMatch ? fracMatch[1].slice(0, 9).padEnd(9, '0') : '000000000';
  return { ms, nanos };
}

/**
 * Compare two RFC3339 timestamps with sub-millisecond fractional precision.
 * Returns >0 if a > b, <0 if a < b, 0 if equal, or null if either is invalid.
 */
function compareRfc3339(a, b) {
  const pa = parseRfc3339Parts(a);
  const pb = parseRfc3339Parts(b);
  if (!pa || !pb) return null;
  // Compare whole seconds from ms, then full 9-digit fractional nanoseconds
  const secA = Math.floor(pa.ms / 1000);
  const secB = Math.floor(pb.ms / 1000);
  if (secA !== secB) return secA - secB;
  if (pa.nanos !== pb.nanos) return pa.nanos < pb.nanos ? -1 : 1;
  return 0;
}

/**
 * Determine whether an active_switch.json event is newer than the last handled event.
 * Handles same-second switches via `timestamp_rfc3339` and/or active email change.
 * @param {object} event
 * @param {{ timestamp: number, timestampRfc3339: string|null, email: string|null }} [prev]
 * @returns {boolean}
 */
function isNewSwitchEvent(event, prev = lastSwitchState) {
  if (!event || typeof event !== 'object') return false;
  if (event.provider && String(event.provider).toLowerCase() !== 'agy') return false;

  const hasTs = typeof event.timestamp === 'number' && Number.isFinite(event.timestamp);
  const prevTs = prev && typeof prev.timestamp === 'number' ? prev.timestamp : 0;
  const email = typeof event.email === 'string' && event.email.trim()
    ? event.email.trim().toLowerCase()
    : null;
  const prevEmail = prev && prev.email ? prev.email : null;
  const rfc = typeof event.timestamp_rfc3339 === 'string' && event.timestamp_rfc3339.trim()
    ? event.timestamp_rfc3339.trim()
    : null;
  const prevRfc = prev && prev.timestampRfc3339 ? prev.timestampRfc3339 : null;

  if (hasTs) {
    if (event.timestamp > prevTs) return true;
    if (event.timestamp < prevTs) return false;

    // Same numeric Unix second: compare RFC3339 precision first, then email change
    if (rfc && prevRfc) {
      const cmp = compareRfc3339(rfc, prevRfc);
      if (cmp !== null) {
        if (cmp > 0) return true;
        if (cmp < 0) return false;
        return Boolean(email && email !== prevEmail);
      }
    } else if (rfc && !prevRfc) {
      return Boolean(email && email !== prevEmail);
    }

    return Boolean(email && email !== prevEmail);
  }

  // No numeric timestamp: fall back to RFC3339 comparison
  if (rfc && prevRfc) {
    const cmp = compareRfc3339(rfc, prevRfc);
    if (cmp !== null) {
      if (cmp > 0) return true;
      if (cmp < 0) return false;
    }
  }
  return Boolean(email && email !== prevEmail);
}

function recordSwitchEvent(event) {
  if (!event || typeof event !== 'object') return;
  if (event.provider && String(event.provider).toLowerCase() !== 'agy') return;

  const hasTs = typeof event.timestamp === 'number' && Number.isFinite(event.timestamp);
  const rfc = typeof event.timestamp_rfc3339 === 'string' && event.timestamp_rfc3339.trim()
    ? event.timestamp_rfc3339.trim()
    : null;
  const email = typeof event.email === 'string' && event.email.trim()
    ? event.email.trim().toLowerCase()
    : null;

  if (hasTs && event.timestamp > lastSwitchState.timestamp) {
    lastSwitchState = {
      timestamp: event.timestamp,
      timestampRfc3339: rfc,
      email
    };
  } else if (hasTs && event.timestamp === lastSwitchState.timestamp) {
    let nextRfc = lastSwitchState.timestampRfc3339;
    if (rfc) {
      const cmp = nextRfc ? compareRfc3339(rfc, nextRfc) : 1;
      if (cmp === null || cmp >= 0) nextRfc = rfc;
    }
    lastSwitchState = {
      timestamp: event.timestamp,
      timestampRfc3339: nextRfc,
      email: email || lastSwitchState.email
    };
  } else if (!hasTs && rfc) {
    const cmp = lastSwitchState.timestampRfc3339
      ? compareRfc3339(rfc, lastSwitchState.timestampRfc3339)
      : 1;
    if (cmp === null || cmp >= 0) {
      lastSwitchState = {
        timestamp: lastSwitchState.timestamp,
        timestampRfc3339: rfc,
        email: email || lastSwitchState.email
      };
    }
  }
}

function recordSwitchFileState() {
  try {
    const switchFile = getActiveSwitchPath();
    if (fs.existsSync(switchFile)) {
      const data = JSON.parse(fs.readFileSync(switchFile, 'utf8'));
      recordSwitchEvent(data);
    }
  } catch {}
}

// ==================== IDE Runtime Integration ====================

/**
 * Reload the window so the IDE brings up this window's language server with the fresh session
 * and model catalog.
 *
 * Never kill language server processes directly: `taskkill /IM language_server_windows_x64.exe`
 * also killed the IDE main process's persistent language server, which the IDE does not restart.
 * The IDE then kept calling the dead port, so the profile stayed stale and "Models & Usage" never
 * loaded until the whole IDE process was quit.
 */
async function killLanguageServerAndReload() {
  await vscode.commands.executeCommand('workbench.action.reloadWindow');
}

function decodeJwtEmail(jwt) {
  if (!jwt || typeof jwt !== 'string') return null;
  const parts = jwt.split('.');
  if (parts.length < 2) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    if (payload && typeof payload.email === 'string' && payload.email.trim()) {
      return payload.email.trim().toLowerCase();
    }
  } catch {}
  return null;
}

async function getIDEActiveEmail(uss) {
  if (!uss || typeof uss !== 'object') return null;

  if (uss.UserStatus && typeof uss.UserStatus.getUserStatus === 'function') {
    try {
      const status = await uss.UserStatus.getUserStatus();
      const raw = (status && (status.email || (status.userStatus && status.userStatus.email))) || null;
      if (typeof raw === 'string' && raw.trim()) {
        return raw.trim().toLowerCase();
      }
    } catch {}
  }

  if (uss.OAuthPreferences && typeof uss.OAuthPreferences.getOAuthTokenInfo === 'function') {
    try {
      const info = await uss.OAuthPreferences.getOAuthTokenInfo();
      if (info && typeof info === 'object') {
        const direct = info.email || info.userEmail || info.accountEmail;
        if (typeof direct === 'string' && direct.trim()) {
          return direct.trim().toLowerCase();
        }
        const fromJwt = decodeJwtEmail(info.idToken || info.id_token);
        if (fromJwt) return fromJwt;
      }
    } catch {}
  }

  return null;
}

/**
 * Apply fresh token session to Antigravity IDE internal runtime (USS & Language Server).
 * Under tokshift v3, `switch --json` intentionally redacts raw OAuth tokens. Never call
 * `setOAuthTokenInfo` with undefined/empty tokens; rely on OS keyring + `handleAuthRefresh`.
 */
async function applyToIDERuntime(data) {
  if (!data || typeof data.email !== 'string' || !data.email.trim()) return;

  const hasValidTokens =
    typeof data.access_token === 'string' && data.access_token.trim().length > 0 &&
    typeof data.refresh_token === 'string' && data.refresh_token.trim().length > 0;

  const uss = vscode.antigravityUnifiedStateSync;
  if (hasValidTokens && uss && uss.OAuthPreferences && typeof uss.OAuthPreferences.setOAuthTokenInfo === 'function') {
    const payload = {
      accessToken: data.access_token,
      refreshToken: data.refresh_token,
      tokenType: 'Bearer',
      isGcpTos: false
    };
    if (typeof data.expiry_timestamp === 'number' && Number.isFinite(data.expiry_timestamp)) {
      payload.expiryDateSeconds = data.expiry_timestamp;
    }
    try {
      await uss.OAuthPreferences.setOAuthTokenInfo(payload);
    } catch (e) {
      console.warn('USS setOAuthTokenInfo error:', e);
    }
  }

  // The IDE's own auth refresh path picks up the updated OS keyring session in place
  try {
    await vscode.commands.executeCommand('antigravity.handleAuthRefresh');
  } catch {}

  currentAppliedEmail = data.email.trim().toLowerCase();
  lastAlertLevel = null; // Reset alert state on account switch
}

/**
 * Make the IDE use tokshift's active account by reconciling active emails.
 * Never compares redacted `refresh_token` fields from v3 `SwitchPayload`.
 * @param {string} activeEmail
 * @returns {Promise<boolean>} true when the IDE session was changed
 */
async function reconcileIDEWithActiveAccount(activeEmail) {
  if (!activeEmail || typeof activeEmail !== 'string' || !activeEmail.trim()) {
    return false;
  }

  const normalizedActive = activeEmail.trim().toLowerCase();
  const ideEmail = await getIDEActiveEmail(vscode.antigravityUnifiedStateSync);

  if (ideEmail) {
    if (ideEmail === normalizedActive) {
      currentAppliedEmail = normalizedActive;
      return false; // already in sync
    }
  } else if (!currentAppliedEmail || currentAppliedEmail === normalizedActive) {
    // IDE does not expose active email; avoid spurious switch/refresh on initial startup
    currentAppliedEmail = normalizedActive;
    return false;
  }

  // Source 'ide' keeps other IDE windows from treating this as an external switch.
  const switchRes = await runAgySwitch(['switch', activeEmail, '--json', '--source', 'ide']);
  if (!switchRes || switchRes.status !== 'ok') {
    return false;
  }

  await applyToIDERuntime(switchRes);
  recordSwitchFileState();
  return true;
}

// ==================== Quota Engine & Status Bar ====================

function getQuotaThresholds() {
  const config = vscode.workspace.getConfiguration('agy');
  return {
    warningThreshold: config.get('quotaWarningThreshold', 30),
    criticalThreshold: config.get('quotaCriticalThreshold', 10)
  };
}

/**
 * Fetch quotas across all accounts from disk cache, statusData, and CLI fallback.
 * Avoids redundant `usage --json` polling when `status --json` already supplies cached quota.
 * @param {object} [statusData]
 * @returns {Promise<Record<string, object>>}
 */
async function fetchQuotas(statusData) {
  const quotaMap = {};

  // 1. Read from shared on-disk quota cache (fastest, < 1ms)
  const diskCache = customQuotaCachePath !== null
    ? loadQuotaCacheFromDisk(customQuotaCachePath)
    : loadQuotaCacheFromDisk();
  for (const [email, q] of Object.entries(diskCache)) {
    if (email && q) {
      quotaMap[email.toLowerCase()] = q;
    }
  }

  // 2. Populate directly from v3 statusData.accounts[].quota
  let statusProvidedActiveQuota = false;
  const activeLower = statusData && typeof statusData.active === 'string' && statusData.active.trim()
    ? statusData.active.trim().toLowerCase()
    : null;

  if (statusData && Array.isArray(statusData.accounts)) {
    for (const acc of statusData.accounts) {
      if (acc && acc.email && acc.quota && typeof acc.quota === 'object') {
        const key = acc.email.trim().toLowerCase();
        quotaMap[key] = acc.quota;
        if (activeLower && key === activeLower) {
          statusProvidedActiveQuota = true;
        }
      }
    }
  }

  const hasActiveQuota = activeLower ? Boolean(quotaMap[activeLower]) : Object.keys(quotaMap).length > 0;

  // 3. Only query tokshift usage --json when quota is missing from statusData / cache
  if (!statusProvidedActiveQuota && !hasActiveQuota) {
    try {
      const usageRes = await runAgySwitch(['usage', '--json']);
      if (usageRes && usageRes.status === 'ok') {
        if (usageRes.active && usageRes.quota) {
          quotaMap[usageRes.active.toLowerCase()] = usageRes.quota;
        }
        if (Array.isArray(usageRes.accounts)) {
          for (const a of usageRes.accounts) {
            if (a && a.email && a.quota) {
              quotaMap[a.email.toLowerCase()] = a.quota;
            }
          }
        }
      }
    } catch {
      // Subcommand usage might not be available or may fail offline; fallback gracefully
    }
  }

  // 4. Fallback: If active account quota is still not available, try guard --dry-run --json
  if (activeLower && !quotaMap[activeLower]) {
    try {
      const guardRes = await runAgySwitch(['guard', '--dry-run', '--json']);
      if (guardRes && (guardRes.status === 'ok' || guardRes.action) && typeof guardRes.current_lowest_limit === 'number') {
        quotaMap[activeLower] = {
          email: statusData.active,
          lowest_limit: guardRes.current_lowest_limit,
          last_checked: new Date().toISOString()
        };
      }
    } catch {
      // Non-fatal fallback error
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

  const { warningThreshold, criticalThreshold } = getQuotaThresholds();
  const shortName = formatUserDisplayName(email);

  if (lowest <= criticalThreshold) {
    if (lastAlertLevel !== 'critical') {
      lastAlertLevel = 'critical';
      Promise.resolve(
        vscode.window.showErrorMessage(
          `⚠️ Antigravity Quota Critical: Account '${shortName}' quota is at ${lowest.toFixed(1)}%! Click status bar to switch accounts.`,
          'Switch Account'
        )
      ).then(action => {
        if (action === 'Switch Account') {
          vscode.commands.executeCommand('agy.switchAccount');
        }
      }).catch(() => {});
    }
  } else if (lowest <= warningThreshold) {
    if (lastAlertLevel !== 'warning' && lastAlertLevel !== 'critical') {
      lastAlertLevel = 'warning';
      Promise.resolve(
        vscode.window.showWarningMessage(
          `⚡ Antigravity Quota Low: Account '${shortName}' quota is at ${lowest.toFixed(1)}%.`,
          'Switch Account'
        )
      ).then(action => {
        if (action === 'Switch Account') {
          vscode.commands.executeCommand('agy.switchAccount');
        }
      }).catch(() => {});
    }
  } else {
    // Quota is healthy (> warning threshold), clear alert state
    lastAlertLevel = null;
  }
}

/**
 * Update the status bar item text, color, and tooltip with live quota metrics
 * @param {boolean} autoSyncIDE
 * @returns {Promise<object|null>} fetched statusData when available
 */
async function updateStatusBar(autoSyncIDE = false) {
  if (!statusBarItem) return null;

  try {
    const statusData = await runAgySwitch(['status', '--json']);

    if (statusData && statusData.active) {
      const activeEmail = statusData.active;
      const quotaMap = await fetchQuotas(statusData);
      const activeQuota = quotaMap[activeEmail.toLowerCase()] || quotaMap[activeEmail] || null;
      const thresholds = getQuotaThresholds();

      // 1. Update text: $(zap) agy: user1 (Gemini: 52%)
      statusBarItem.text = formatStatusBarText(activeEmail, activeQuota);

      // 2. Update color using configured warning/critical thresholds
      const lowestLimit = getLowestLimit(activeQuota);
      const colorThemeKey = getStatusBarThemeColor(lowestLimit, thresholds);
      statusBarItem.color = new vscode.ThemeColor(colorThemeKey);

      // 3. Update rich multi-line dynamic tooltip
      statusBarItem.tooltip = formatStatusTooltip(activeEmail, activeQuota);
      statusBarItem.show();

      // 4. Alert user if limit falls below threshold
      checkAndTriggerQuotaAlert(activeEmail, activeQuota);

      // 5. Auto sync IDE runtime if CLI account changed externally in terminal or Orca pane
      if (autoSyncIDE && currentAppliedEmail && activeEmail.toLowerCase() !== currentAppliedEmail) {
        try {
          const switchRes = await runAgySwitch(['switch', activeEmail, '--json', '--source', 'ide']);
          if (switchRes && switchRes.status === 'ok') {
            await applyToIDERuntime(switchRes);
            recordSwitchFileState();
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

    return statusData || null;
  } catch (err) {
    statusBarItem.text = `$(zap) agy: (offline)`;
    statusBarItem.tooltip = `Antigravity Switcher: ${err.message}`;
    statusBarItem.color = new vscode.ThemeColor('statusBarItem.warningForeground');
    statusBarItem.show();
    return null;
  }
}

// ==================== QuickPick Menu & User Actions ====================

/**
 * Sync accounts from Antigravity IDE storage via `tokshift sync --json` with error handling.
 */
async function handleSyncAccounts() {
  await vscode.window.withProgress({
    location: vscode.ProgressLocation.Notification,
    title: 'Syncing accounts with Antigravity IDE storage...'
  }, async () => {
    try {
      const syncRes = await runAgySwitch(['sync', '--json']);
      if (syncRes && syncRes.status && syncRes.status !== 'ok') {
        throw new Error(syncRes.message || 'Unknown sync error');
      }
      await updateStatusBar(false);
      if (syncRes && typeof syncRes.discovered === 'number') {
        const added = typeof syncRes.added === 'number' ? syncRes.added : 0;
        const updated = typeof syncRes.updated === 'number' ? syncRes.updated : 0;
        vscode.window.showInformationMessage(
          `✓ Accounts synced successfully (${syncRes.discovered} discovered, ${added} added, ${updated} updated).`
        );
      } else {
        vscode.window.showInformationMessage('✓ Accounts synced successfully.');
      }
    } catch (e) {
      vscode.window.showErrorMessage(`Sync failed: ${e.message}`);
    }
  });
}

/**
 * Show QuickPick menu for switching accounts with live quota percentages
 */
async function handleSwitchAccount() {
  let statusData;
  try {
    statusData = await runAgySwitch(['status', '--json']);
    if (!statusData || (statusData.status && statusData.status !== 'ok')) {
      throw new Error((statusData && statusData.message) || 'Invalid status response');
    }
  } catch (err) {
    vscode.window.showErrorMessage(`Failed to load accounts from tokshift: ${err.message}`);
    return;
  }

  // Fetch quotas for all vault accounts
  const quotaMap = await fetchQuotas(statusData);
  const thresholds = getQuotaThresholds();

  const items = [];
  const accounts = statusData.accounts || [];
  const activeEmail = statusData.active || '';

  // Accounts list with live quota percentage in description
  for (const acc of accounts) {
    const isActive = acc.email && activeEmail && acc.email.toLowerCase() === activeEmail.toLowerCase();
    const quota = acc.email ? (quotaMap[acc.email.toLowerCase()] || quotaMap[acc.email] || null) : null;
    items.push(formatQuickPickItem(acc, isActive, quota, thresholds));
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
    await handleSyncAccounts();
    return;
  }

  if (selected.email) {
    await vscode.window.withProgress({
      location: vscode.ProgressLocation.Notification,
      title: `Switching Antigravity account to ${selected.email}...`
    }, async () => {
      try {
        const switchRes = await runAgySwitch(['switch', selected.email, '--json', '--source', 'ide']);
        if (!switchRes || switchRes.status !== 'ok') {
          throw new Error((switchRes && switchRes.message) || 'Unknown switch error');
        }

        // Apply to IDE internal runtime (USS & Language Server)
        await applyToIDERuntime(switchRes);

        // Update status bar with fresh account and quota
        await updateStatusBar(false);

        // Record switch state so watcher does not trigger duplicate notification
        recordSwitchFileState();

        const config = vscode.workspace.getConfiguration('agy');
        const autoReload = config.get('autoReloadOnSwitch', false);

        if (autoReload) {
          await killLanguageServerAndReload();
        } else {
          const action = await vscode.window.showInformationMessage(
            `✓ Switched Antigravity account to: ${selected.email}. Reload window to restore model catalog?`,
            'Reload Window'
          );
          if (action === 'Reload Window') {
            await killLanguageServerAndReload();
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
          const switchRes = await runAgySwitch(['switch', statusData.active, '--json', '--source', 'ide']);
          if (switchRes && switchRes.status === 'ok') {
            await applyToIDERuntime(switchRes);
            recordSwitchFileState();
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
        await killLanguageServerAndReload();
      } else {
        const action = await vscode.window.showInformationMessage(
          '✓ Antigravity IDE session resynced. Reload window now to restore model catalog?',
          'Reload Window'
        );
        if (action === 'Reload Window') {
          await killLanguageServerAndReload();
        }
      }
    } catch (err) {
      vscode.window.showErrorMessage(`Session resync failed: ${err.message}`);
    }
  });
}

/**
 * Handle external account switch detected via file watcher
 * @param {object} event { email: string, timestamp: number, timestamp_rfc3339?: string, source: string, provider?: string }
 */
async function handleExternalSwitchEvent(event) {
  if (!event || !event.email) return;

  // Ignore events belonging to other providers (e.g. claude, codex)
  if (event.provider && String(event.provider).toLowerCase() !== 'agy') return;

  // Ignore events originated from this IDE instance
  if (event.source === 'ide') return;

  // Prevent re-processing identical or older events while allowing same-second switches
  if (!isNewSwitchEvent(event, lastSwitchState)) return;
  recordSwitchEvent(event);

  // 1. Immediately update status bar (new account name and fresh quota)
  await updateStatusBar(false);

  // 2. Fast window reload automatically or interactive prompt
  const config = vscode.workspace.getConfiguration('agy');
  const autoReload = config.get('autoReloadOnSwitch', false);

  if (autoReload) {
    await killLanguageServerAndReload();
  } else {
    const shortName = formatUserDisplayName(event.email);
    const action = await vscode.window.showInformationMessage(
      `⚡ Antigravity account switched to ${shortName} (${event.email}). Reload window to restore model catalog?`,
      'Reload Window'
    );
    if (action === 'Reload Window') {
      await killLanguageServerAndReload();
    }
  }
}

/**
 * Set up real-time file watcher on ~/.tokshift/active_switch.json
 * @param {vscode.ExtensionContext} [context]
 */
function setupSwitchWatcher(context) {
  if (switchFileWatcher) {
    try { switchFileWatcher.close(); } catch {}
    switchFileWatcher = null;
  }
  if (switchDebounceTimer) {
    clearTimeout(switchDebounceTimer);
    switchDebounceTimer = null;
  }

  const switchFile = getActiveSwitchPath();
  const switchDir = getSwitchDir();

  try {
    if (!fs.existsSync(switchDir)) {
      fs.mkdirSync(switchDir, { recursive: true });
    }
  } catch {}

  // Seed lastSwitchState from existing agy event to avoid firing on initial activation
  recordSwitchFileState();

  const checkEvent = async () => {
    try {
      if (!fs.existsSync(switchFile)) return;
      const raw = fs.readFileSync(switchFile, 'utf8');
      const event = JSON.parse(raw);
      if (!event || !event.email) return;
      if (event.provider && String(event.provider).toLowerCase() !== 'agy') return;
      if (!isNewSwitchEvent(event, lastSwitchState)) return;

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
 * Handle adding a new account via browser OAuth using the resolved tokshift binary.
 */
function handleAddAccount() {
  const terminal = vscode.window.createTerminal({
    name: 'tokshift: Add Account'
  });
  const bin = getBinaryPath(__dirname);
  const shell = vscode.env && vscode.env.shell ? vscode.env.shell : '';
  terminal.show();
  terminal.sendText(formatTerminalCommand(bin, ['add'], { shell }));
}

// ==================== Lifecycle Hooks ====================

/**
 * Extension activation entry point
 * @param {vscode.ExtensionContext} context
 */
async function activate(context) {
  if (syncTimer) {
    clearInterval(syncTimer);
    syncTimer = null;
  }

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
    vscode.commands.registerCommand('agy.syncAccounts', handleSyncAccounts)
  );

  // Setup real-time active_switch IPC watcher (< 100ms instant switch detection)
  setupSwitchWatcher(context);

  // Initial status bar update (reuse returned statusData for startup reconciliation)
  const initialStatus = await updateStatusBar(false);

  // Bring the IDE session in line with tokshift's active account.
  try {
    const data = initialStatus || await runAgySwitch(['status', '--json']);
    if (data && data.active) {
      const changed = await reconcileIDEWithActiveAccount(data.active);
      currentAppliedEmail = data.active.toLowerCase();
      if (changed) {
        vscode.window.showInformationMessage(`Antigravity IDE session synced to ${data.active} (tokshift active account).`);
        await updateStatusBar(false);
      }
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
  currentAppliedEmail = null;
  lastAlertLevel = null;
  lastSwitchState = { timestamp: 0, timestampRfc3339: null, email: null };
}

module.exports = {
  activate,
  deactivate,
  updateStatusBar,
  handleSwitchAccount,
  handleSyncAccounts,
  handleAddAccount,
  handleRefreshQuota,
  handleResyncSession,
  handleExternalSwitchEvent,
  killLanguageServerAndReload,
  setupSwitchWatcher,
  fetchQuotas,
  getActiveSwitchPath,
  reconcileIDEWithActiveAccount,
  applyToIDERuntime,
  extractCliErrorMessage,
  isNewSwitchEvent,
  _setActiveSwitchPathForTest,
  _setQuotaCachePathForTest,
  _setRunAgySwitchForTest
};
