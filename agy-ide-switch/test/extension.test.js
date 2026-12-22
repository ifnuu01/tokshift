const { test, describe, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const Module = require('module');
const path = require('path');
const fs = require('fs');
const os = require('os');

// Setup mock vscode environment before requiring extension.js
let mockStatusBarItem;
let registeredCommands = {};
let executedCommands = [];
let mockConfig = {};
let mockInfoResponse = null;
let mockQuickPickItems = null;
let mockQuickPickOptions = null;
let mockQuickPickResult = null;
let mockErrorMessage = null;
let mockWarningMessage = null;
let mockInfoMessage = null;
let mockTerminalCommands = [];

const mockVscode = {
  StatusBarAlignment: { Right: 2, Left: 1 },
  ThemeColor: class {
    constructor(id) {
      this.id = id;
    }
  },
  QuickPickItemKind: { Separator: -1, Default: 0 },
  ProgressLocation: { Notification: 15 },
  env: { shell: 'powershell.exe' },
  window: {
    createStatusBarItem: (alignment, priority) => {
      mockStatusBarItem = {
        alignment,
        priority,
        text: '',
        tooltip: '',
        color: null,
        command: null,
        visible: false,
        show() { this.visible = true; },
        hide() { this.visible = false; }
      };
      return mockStatusBarItem;
    },
    showQuickPick: async (items, options) => {
      mockQuickPickItems = items;
      mockQuickPickOptions = options;
      return mockQuickPickResult;
    },
    showErrorMessage: async (msg, ...items) => {
      mockErrorMessage = msg;
      return items[0];
    },
    showWarningMessage: async (msg, ...items) => {
      mockWarningMessage = msg;
      return items[0];
    },
    showInformationMessage: async (msg, ...items) => {
      mockInfoMessage = msg;
      if (mockInfoResponse !== null) {
        return mockInfoResponse;
      }
      return items[0];
    },
    createTerminal: () => ({
      show: () => {},
      sendText: (cmd) => { mockTerminalCommands.push(cmd); }
    }),
    withProgress: async (opts, task) => {
      return task({ report: () => {} });
    }
  },
  commands: {
    registerCommand: (id, handler) => {
      registeredCommands[id] = handler;
      return { dispose: () => { delete registeredCommands[id]; } };
    },
    executeCommand: async (cmd, ...args) => {
      executedCommands.push({ cmd, args });
    }
  },
  workspace: {
    getConfiguration: (section) => ({
      get: (key, def) => {
        if (section && mockConfig[`${section}.${key}`] !== undefined) {
          return mockConfig[`${section}.${key}`];
        }
        if (mockConfig[key] !== undefined) {
          return mockConfig[key];
        }
        return def;
      }
    })
  }
};

const origResolve = Module._resolveFilename;
Module._resolveFilename = function(request, parent, isMain, options) {
  if (request === 'vscode') return 'vscode';
  return origResolve.call(this, request, parent, isMain, options);
};

require.cache['vscode'] = {
  id: 'vscode',
  filename: 'vscode',
  loaded: true,
  exports: mockVscode
};

const ext = require('../extension');
const pkg = require('../package.json');

// Use a guaranteed non-existent cache path so tests never read developer disk state
const HERMETIC_CACHE_PATH = path.join(os.tmpdir(), 'tokshift-hermetic-nonexistent-cache.json');
ext._setQuotaCachePathForTest(HERMETIC_CACHE_PATH);

function makeV3Quota(email, geminiPct, lowestPct = geminiPct) {
  return {
    email,
    groups: [
      {
        id: 'gemini',
        name: 'Gemini Models',
        buckets: [
          {
            id: 'gemini-5h',
            label: '5-Hour Window',
            window: 'five_hour',
            remaining_fraction: geminiPct / 100,
            remaining_pct: geminiPct
          }
        ]
      }
    ],
    lowest_limit: lowestPct,
    weighted_pct: lowestPct,
    last_checked: new Date().toISOString()
  };
}

// Hermetic v3 tokshift mock: SwitchPayload intentionally redacts raw OAuth tokens
let fakeRuns = [];
let fakeStatusQuota = makeV3Quota('alpha@example.com', 80, 60);
let fakeSyncShouldFail = false;

function fakeRunAgySwitch(args) {
  fakeRuns.push(args);
  switch (args[0]) {
    case 'status':
      return Promise.resolve({
        status: 'ok',
        provider: 'agy',
        active: 'alpha@example.com',
        total: 2,
        accounts: [
          {
            index: 1,
            email: 'alpha@example.com',
            source: 'cli',
            active: true,
            token_health: { state: 'healthy', remaining_secs: 3600 },
            quota: fakeStatusQuota
          },
          {
            index: 2,
            email: 'beta@example.com',
            source: 'ide',
            active: false,
            token_health: { state: 'healthy', remaining_secs: 3600 },
            quota: makeV3Quota('beta@example.com', 25, 25)
          }
        ]
      });
    case 'switch': {
      const email = args[1];
      // Real v3 redacted SwitchPayload: no access_token, refresh_token, or expiry_timestamp
      return Promise.resolve({
        status: 'ok',
        provider: 'agy',
        email,
        token_health: { state: 'healthy', remaining_secs: 3600 },
        refreshed: false,
        forced: false,
        captured_previous: 'alpha@example.com',
        warnings: []
      });
    }
    case 'sync':
      if (fakeSyncShouldFail) {
        return Promise.reject(new Error('SQLite database locked'));
      }
      return Promise.resolve({
        status: 'ok',
        provider: 'agy',
        discovered: 2,
        added: 1,
        updated: 0,
        preserved: 1,
        skipped: 0
      });
    case 'usage':
      return Promise.resolve({
        status: 'ok',
        provider: 'agy',
        active: 'alpha@example.com',
        quota: makeV3Quota('alpha@example.com', 77, 55),
        accounts: []
      });
    case 'guard':
      return Promise.resolve({ status: 'ok', action: 'stay', current_lowest_limit: 55 });
    default:
      return Promise.resolve({ status: 'ok' });
  }
}
ext._setRunAgySwitchForTest(fakeRunAgySwitch);

function mockIDESession({ email, idToken } = {}) {
  const applied = [];
  mockVscode.antigravityUnifiedStateSync = {
    UserStatus: email ? { getUserStatus: async () => ({ email }) } : undefined,
    OAuthPreferences: {
      getOAuthTokenInfo: async () => (idToken ? { idToken } : null),
      setOAuthTokenInfo: async (info) => { applied.push(info); }
    }
  };
  return applied;
}

function resetMocks() {
  registeredCommands = {};
  executedCommands = [];
  mockConfig = {};
  mockInfoResponse = null;
  mockQuickPickItems = null;
  mockQuickPickOptions = null;
  mockQuickPickResult = null;
  mockErrorMessage = null;
  mockWarningMessage = null;
  mockInfoMessage = null;
  mockTerminalCommands = [];
  fakeRuns = [];
  fakeStatusQuota = makeV3Quota('alpha@example.com', 80, 60);
  fakeSyncShouldFail = false;
  delete mockVscode.antigravityUnifiedStateSync;
}

describe('Extension Integration Tests (v3)', () => {

  beforeEach(() => {
    resetMocks();
  });

  afterEach(() => {
    ext.deactivate();
  });

  test('activate registers all expected commands and creates status bar item', async () => {
    const subscriptions = [];
    await ext.activate({ subscriptions });

    assert.ok(mockStatusBarItem, 'Status bar item must be created');
    assert.equal(mockStatusBarItem.command, 'agy.switchAccount');
    assert.equal(mockStatusBarItem.alignment, 2);

    assert.ok(registeredCommands['agy.switchAccount'], 'agy.switchAccount registered');
    assert.ok(registeredCommands['agy.refreshQuota'], 'agy.refreshQuota registered');
    assert.ok(registeredCommands['agy.resyncSession'], 'agy.resyncSession registered');
    assert.ok(registeredCommands['agy.addAccount'], 'agy.addAccount registered');
    assert.ok(registeredCommands['agy.syncAccounts'], 'agy.syncAccounts registered');
    assert.ok(subscriptions.length >= 6, 'Context subscriptions must be registered');
  });

  test('updateStatusBar populates quota from v3 status --json without polling usage --json', async () => {
    await ext.activate({ subscriptions: [] });
    fakeRuns = [];

    await ext.updateStatusBar(false);

    assert.equal(mockStatusBarItem.text, '$(zap) agy: alpha (Gemini: 80%)');
    assert.equal(mockStatusBarItem.visible, true);
    assert.equal(mockStatusBarItem.color.id, 'statusBarItem.prominentForeground');
    assert.match(mockStatusBarItem.tooltip, /\[Gemini Models\]/);
    assert.match(mockStatusBarItem.tooltip, /80\.0%/);

    const usageCalled = fakeRuns.some(args => args[0] === 'usage');
    assert.equal(usageCalled, false, 'Must not poll usage --json when status --json provides cached quota');
  });

  test('fetchQuotas falls back to usage --json only when statusData and cache lack active quota', async () => {
    const quotas = await ext.fetchQuotas({
      status: 'ok',
      active: 'alpha@example.com',
      accounts: [{ email: 'alpha@example.com', quota: null }]
    });
    assert.ok(fakeRuns.some(args => args[0] === 'usage'), 'Must fall back to usage --json when quota is missing');
    assert.equal(quotas['alpha@example.com'].lowest_limit, 55);
  });

  test('updateStatusBar and QuickPick honor configured warning & critical thresholds', async () => {
    mockConfig['agy.quotaWarningThreshold'] = 90;
    mockConfig['agy.quotaCriticalThreshold'] = 70;
    fakeStatusQuota = makeV3Quota('alpha@example.com', 65, 65);

    await ext.activate({ subscriptions: [] });
    assert.equal(mockStatusBarItem.color.id, 'statusBarItem.errorForeground');

    await ext.handleSwitchAccount();
    const alphaItem = mockQuickPickItems.find(i => i.email === 'alpha@example.com');
    const betaItem = mockQuickPickItems.find(i => i.email === 'beta@example.com');
    assert.match(alphaItem.description, /⚠️ Critical/);
    assert.match(betaItem.description, /⚠️ Critical/);

    mockConfig['agy.quotaCriticalThreshold'] = 50;
    await ext.updateStatusBar(false);
    assert.equal(mockStatusBarItem.color.id, 'statusBarItem.warningForeground');
  });

  test('handleSwitchAccount formats QuickPick items with v3 quota percentages and actions', async () => {
    await ext.handleSwitchAccount();

    assert.ok(Array.isArray(mockQuickPickItems));
    const accountItems = mockQuickPickItems.filter(i => i.email);
    assert.equal(accountItems.length, 2);
    assert.match(accountItems[0].description, /Gemini: 80%/);
    assert.match(accountItems[0].detail, /5-Hour Window: 80\.0%/);
    assert.match(accountItems[1].description, /Gemini: 25% ⚡ Low/);

    const actions = mockQuickPickItems.filter(i => i.action).map(i => i.action);
    assert.ok(actions.includes('refresh_quota'));
    assert.ok(actions.includes('add'));
    assert.ok(actions.includes('sync'));
  });

  test('sync command and QuickPick action pass --json and catch errors', async () => {
    await ext.activate({ subscriptions: [] });
    fakeRuns = [];

    await registeredCommands['agy.syncAccounts']();
    const cmdSync = fakeRuns.find(args => args[0] === 'sync');
    assert.deepEqual(cmdSync, ['sync', '--json']);
    assert.match(mockInfoMessage, /1 added/);

    fakeRuns = [];
    mockQuickPickResult = { action: 'sync' };
    await ext.handleSwitchAccount();
    const qpSync = fakeRuns.find(args => args[0] === 'sync');
    assert.deepEqual(qpSync, ['sync', '--json']);

    fakeSyncShouldFail = true;
    await assert.doesNotReject(async () => {
      await registeredCommands['agy.syncAccounts']();
    });
    assert.match(mockErrorMessage, /SQLite database locked/);
  });

  test('extractCliErrorMessage prefers structured JSON stdout message before stderr', () => {
    const err = new Error('Command failed');
    const stdout = JSON.stringify({ status: 'error', kind: 'auth_required', message: 'Token revoked' });
    assert.equal(ext.extractCliErrorMessage(err, stdout, 'raw stderr noise'), 'Token revoked');
    assert.equal(ext.extractCliErrorMessage(err, 'not json', 'stderr message'), 'stderr message');
    assert.equal(ext.extractCliErrorMessage(err, '', ''), 'Command failed');
  });

  test('handleAddAccount invokes resolved binary command in terminal', () => {
    ext.handleAddAccount();
    assert.equal(mockTerminalCommands.length, 1);
    assert.match(mockTerminalCommands[0], /add$/);
  });

  test('deactivate cleans up cleanly', () => {
    ext.deactivate();
    assert.doesNotThrow(() => ext.deactivate());
  });

});

describe('Live Session Resync & Provider-Filtered Switch Watcher (v3)', () => {

  beforeEach(() => {
    resetMocks();
  });

  afterEach(() => {
    ext.deactivate();
    ext._setActiveSwitchPathForTest(null);
  });

  test('package.json contributes agy.resyncSession command and agy.autoReloadOnSwitch configuration', () => {
    const resyncCmd = pkg.contributes.commands.find(c => c.command === 'agy.resyncSession');
    assert.ok(resyncCmd);
    assert.equal(resyncCmd.title, 'Resync IDE Session & Models');
    assert.equal(resyncCmd.category, 'Antigravity');

    const autoReloadProp = pkg.contributes.configuration.properties['agy.autoReloadOnSwitch'];
    assert.ok(autoReloadProp);
    assert.equal(autoReloadProp.type, 'boolean');
    assert.equal(autoReloadProp.default, false);
  });

  test('handleResyncSession prompts reload when autoReloadOnSwitch is false', async () => {
    mockConfig['agy.autoReloadOnSwitch'] = false;
    mockInfoResponse = 'Reload Window';

    await ext.handleResyncSession();

    assert.match(mockInfoMessage, /resynced/i);
    assert.ok(executedCommands.some(c => c.cmd === 'workbench.action.reloadWindow'));
  });

  test('handleResyncSession reloads window directly when autoReloadOnSwitch is true', async () => {
    mockConfig['agy.autoReloadOnSwitch'] = true;

    await ext.handleResyncSession();

    assert.ok(executedCommands.some(c => c.cmd === 'workbench.action.reloadWindow'));
  });

  test('handleExternalSwitchEvent prompts with Reload Window for agy cli event', async () => {
    mockConfig['agy.autoReloadOnSwitch'] = false;
    mockInfoResponse = 'Reload Window';

    await ext.handleExternalSwitchEvent({
      email: 'cliswitch@example.com',
      timestamp: Math.floor(Date.now() / 1000),
      timestamp_rfc3339: new Date().toISOString(),
      source: 'cli',
      provider: 'agy'
    });

    assert.match(mockInfoMessage, /cliswitch/);
    assert.ok(executedCommands.some(c => c.cmd === 'workbench.action.reloadWindow'));
  });

  test('handleExternalSwitchEvent auto-reloads when autoReloadOnSwitch is true', async () => {
    mockConfig['agy.autoReloadOnSwitch'] = true;

    await ext.handleExternalSwitchEvent({
      email: 'cliswitch@example.com',
      timestamp: Math.floor(Date.now() / 1000),
      timestamp_rfc3339: new Date().toISOString(),
      source: 'cli',
      provider: 'agy'
    });

    assert.ok(executedCommands.some(c => c.cmd === 'workbench.action.reloadWindow'));
  });

  test('handleExternalSwitchEvent ignores ide source and non-agy providers', async () => {
    mockConfig['agy.autoReloadOnSwitch'] = false;

    await ext.handleExternalSwitchEvent({
      email: 'ideswitch@example.com',
      timestamp: Math.floor(Date.now() / 1000),
      source: 'ide',
      provider: 'agy'
    });
    assert.equal(mockInfoMessage, null);

    await ext.handleExternalSwitchEvent({
      email: 'claudeswitch@example.com',
      timestamp: Math.floor(Date.now() / 1000) + 10,
      source: 'cli',
      provider: 'claude'
    });
    assert.equal(mockInfoMessage, null);

    await ext.handleExternalSwitchEvent({
      email: 'codexswitch@example.com',
      timestamp: Math.floor(Date.now() / 1000) + 20,
      source: 'cli',
      provider: 'codex'
    });
    assert.equal(mockInfoMessage, null);
  });

  test('handles two switches within the same Unix second via timestamp_rfc3339 / email change', async () => {
    const sec = Math.floor(Date.now() / 1000);
    const e1 = {
      email: 'first@example.com',
      timestamp: sec,
      timestamp_rfc3339: '2026-12-22T04:00:00.100Z',
      source: 'cli',
      provider: 'agy'
    };
    const e2 = {
      email: 'second@example.com',
      timestamp: sec,
      timestamp_rfc3339: '2026-12-22T04:00:00.850Z',
      source: 'cli',
      provider: 'agy'
    };

    await ext.handleExternalSwitchEvent(e1);
    assert.match(mockInfoMessage, /first/);

    mockInfoMessage = null;
    await ext.handleExternalSwitchEvent(e1);
    assert.equal(mockInfoMessage, null, 'Exact duplicate event must be ignored');

    await ext.handleExternalSwitchEvent(e2);
    assert.match(mockInfoMessage, /second/, 'Same-second newer RFC3339 switch must not be dropped');
  });

  test('setupSwitchWatcher ignores non-agy events and detects same-second agy switch on disk', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-watch-v3-'));
    const testFile = path.join(tempDir, 'active_switch.json');
    const sec = Math.floor(Date.now() / 1000);

    fs.writeFileSync(testFile, JSON.stringify({
      email: 'seed@example.com',
      timestamp: sec,
      timestamp_rfc3339: '2026-12-22T04:00:01.100Z',
      source: 'cli',
      provider: 'agy'
    }), 'utf8');
    ext._setActiveSwitchPathForTest(testFile);
    ext.setupSwitchWatcher({ subscriptions: [] });

    try {
      // Write a claude switch event — must be ignored
      fs.writeFileSync(testFile, JSON.stringify({
        email: 'claude-user@example.com',
        timestamp: sec + 5,
        timestamp_rfc3339: '2026-12-22T04:00:06.000Z',
        source: 'cli',
        provider: 'claude'
      }), 'utf8');
      await new Promise(r => setTimeout(r, 120));
      assert.equal(mockInfoMessage, null, 'Watcher must ignore provider !== agy');

      // Write a same-second agy switch event — must trigger
      fs.writeFileSync(testFile, JSON.stringify({
        email: 'realtime-user@example.com',
        timestamp: sec,
        timestamp_rfc3339: '2026-12-22T04:00:01.900Z',
        source: 'cli',
        provider: 'agy'
      }), 'utf8');

      const startTime = Date.now();
      while (!mockInfoMessage && (Date.now() - startTime < 3000)) {
        await new Promise(r => setTimeout(r, 50));
      }
      assert.ok(mockInfoMessage, 'Watcher must detect same-second agy switch');
      assert.match(mockInfoMessage, /realtime-user/);
    } finally {
      ext.deactivate();
      ext._setActiveSwitchPathForTest(null);
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch {}
    }
  });

});

describe('IDE profile sync under v3 redacted SwitchPayload', () => {

  beforeEach(() => {
    resetMocks();
  });

  afterEach(() => {
    ext.deactivate();
  });

  test('never calls setOAuthTokenInfo with undefined tokens from v3 redacted SwitchPayload', async () => {
    const applied = mockIDESession({ email: 'someone-else@example.com' });

    await ext.activate({ subscriptions: [] });

    assert.equal(applied.length, 0, 'Must never wipe IDE OAuth tokens with undefined');
    assert.ok(executedCommands.some(c => c.cmd === 'antigravity.handleAuthRefresh'), 'Must trigger handleAuthRefresh');
    const switchRun = fakeRuns.find(a => a[0] === 'switch');
    assert.ok(switchRun && switchRun.includes('--source') && switchRun.includes('ide'));
  });

  test('activate leaves IDE alone when active email already matches', async () => {
    const applied = mockIDESession({ email: 'alpha@example.com' });

    await ext.activate({ subscriptions: [] });

    assert.equal(applied.length, 0);
    assert.equal(fakeRuns.some(a => a[0] === 'switch'), false);
  });

  test('activate avoids spurious switch when IDE exposes no active email', async () => {
    const applied = mockIDESession();

    await ext.activate({ subscriptions: [] });

    assert.equal(applied.length, 0);
    assert.equal(fakeRuns.some(a => a[0] === 'switch'), false);
  });

  test('applyToIDERuntime calls setOAuthTokenInfo only when valid non-empty tokens exist', async () => {
    const applied = mockIDESession({ email: 'alpha@example.com' });

    await ext.applyToIDERuntime({ email: 'alpha@example.com' });
    assert.equal(applied.length, 0);

    await ext.applyToIDERuntime({ email: 'alpha@example.com', access_token: '', refresh_token: 'rt' });
    assert.equal(applied.length, 0);

    await ext.applyToIDERuntime({
      email: 'alpha@example.com',
      access_token: 'valid-at',
      refresh_token: 'valid-rt',
      expiry_timestamp: 1800000000
    });
    assert.equal(applied.length, 1);
    assert.equal(applied[0].accessToken, 'valid-at');
    assert.equal(applied[0].refreshToken, 'valid-rt');
    assert.equal(applied[0].expiryDateSeconds, 1800000000);
  });

  test('reload never kills language server processes', async () => {
    await ext.killLanguageServerAndReload();
    assert.deepEqual(executedCommands.map(c => c.cmd), ['workbench.action.reloadWindow']);
  });

});
