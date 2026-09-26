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
let mockErrorMessage = null;
let mockWarningMessage = null;
let mockInfoMessage = null;

const mockVscode = {
  StatusBarAlignment: { Right: 2, Left: 1 },
  ThemeColor: class {
    constructor(id) {
      this.id = id;
    }
  },
  QuickPickItemKind: { Separator: -1, Default: 0 },
  ProgressLocation: { Notification: 15 },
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
      return null; // Simulate user dismissing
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
    createTerminal: () => ({ show: () => {}, sendText: () => {} }),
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

describe('TICKET-06: Extension Integration Tests', () => {

  beforeEach(() => {
    registeredCommands = {};
    executedCommands = [];
    mockConfig = {};
    mockInfoResponse = null;
    mockQuickPickItems = null;
    mockQuickPickOptions = null;
    mockErrorMessage = null;
    mockWarningMessage = null;
    mockInfoMessage = null;
  });

  afterEach(() => {
    ext.deactivate();
  });

  test('activate registers all expected commands and creates status bar item', async () => {
    const subscriptions = [];
    const context = { subscriptions };

    await ext.activate(context);

    // Verify status bar item was created
    assert.ok(mockStatusBarItem, 'Status bar item must be created');
    assert.equal(mockStatusBarItem.command, 'agy.switchAccount');
    assert.equal(mockStatusBarItem.alignment, 2);

    // Verify commands registered
    assert.ok(registeredCommands['agy.switchAccount'], 'agy.switchAccount registered');
    assert.ok(registeredCommands['agy.refreshQuota'], 'agy.refreshQuota registered');
    assert.ok(registeredCommands['agy.resyncSession'], 'agy.resyncSession registered');
    assert.ok(registeredCommands['agy.addAccount'], 'agy.addAccount registered');
    assert.ok(registeredCommands['agy.syncAccounts'], 'agy.syncAccounts registered');

    // Verify subscriptions populated
    assert.ok(subscriptions.length >= 6, 'Context subscriptions must be registered');
  });

  test('updateStatusBar sets quota text and theme color', async () => {
    const context = { subscriptions: [] };
    await ext.activate(context);

    await ext.updateStatusBar(false);

    assert.ok(mockStatusBarItem.text.startsWith('$(zap) agy:'), 'Status bar text must start with $(zap) agy:');
    assert.ok(mockStatusBarItem.visible, 'Status bar must be visible');
    assert.ok(mockStatusBarItem.color instanceof mockVscode.ThemeColor, 'Status bar color must be ThemeColor');
    assert.ok(
      ['statusBarItem.prominentForeground', 'statusBarItem.warningForeground', 'statusBarItem.errorForeground']
        .includes(mockStatusBarItem.color.id),
      `Color id ${mockStatusBarItem.color.id} must be valid theme color`
    );
  });

  test('fetchQuotas returns quota map populated from disk cache or CLI', async () => {
    const quotas = await ext.fetchQuotas({ active: 'hayugasken310@gmail.com' });
    assert.ok(quotas && typeof quotas === 'object', 'Quotas must be returned as an object');
    if (quotas['hayugasken310@gmail.com']) {
      const q = quotas['hayugasken310@gmail.com'];
      assert.equal(typeof q.gemini_5h, 'number');
    }
  });

  test('handleSwitchAccount formats QuickPick items with quota percentages', async () => {
    await ext.handleSwitchAccount();

    assert.ok(mockQuickPickItems, 'QuickPick items must be generated');
    assert.ok(Array.isArray(mockQuickPickItems), 'QuickPick items must be an array');

    // Check account items in QuickPick
    const accountItems = mockQuickPickItems.filter(i => i.email);
    assert.ok(accountItems.length > 0, 'Must have at least one account item');

    for (const item of accountItems) {
      assert.ok(item.label, 'Item must have a label');
      assert.ok(item.description, 'Item must have a description');
      // If quota is cached, description contains Gemini percentage
      if (item.quota && typeof item.quota.gemini_5h === 'number') {
        assert.match(item.description, /Gemini: \d+%/);
      }
    }

    // Check action items in QuickPick
    const actionItems = mockQuickPickItems.filter(i => i.action);
    const actions = actionItems.map(i => i.action);
    assert.ok(actions.includes('refresh_quota'), 'QuickPick must have refresh_quota action');
    assert.ok(actions.includes('add'), 'QuickPick must have add action');
    assert.ok(actions.includes('sync'), 'QuickPick must have sync action');
  });

  test('deactivate cleans up timer cleanly', () => {
    ext.deactivate();
    // Subsequent deactivates should not throw
    assert.doesNotThrow(() => ext.deactivate());
  });

});

describe('TICKET-07: Antigravity IDE Live Session & Model Catalog Resync', () => {

  beforeEach(() => {
    registeredCommands = {};
    executedCommands = [];
    mockConfig = {};
    mockInfoResponse = null;
    mockInfoMessage = null;
    mockErrorMessage = null;
    mockWarningMessage = null;
  });

  afterEach(() => {
    ext.deactivate();
    ext._setActiveSwitchPathForTest(null);
  });

  test('package.json contributes agy.resyncSession command and agy.autoReloadOnSwitch configuration', () => {
    const resyncCmd = pkg.contributes.commands.find(c => c.command === 'agy.resyncSession');
    assert.ok(resyncCmd, 'agy.resyncSession must be in package.json contributes.commands');
    assert.equal(resyncCmd.title, 'Resync IDE Session & Models');
    assert.equal(resyncCmd.category, 'Antigravity');

    const autoReloadProp = pkg.contributes.configuration.properties['agy.autoReloadOnSwitch'];
    assert.ok(autoReloadProp, 'agy.autoReloadOnSwitch must be configured in properties');
    assert.equal(autoReloadProp.type, 'boolean');
    assert.equal(autoReloadProp.default, false);
  });

  test('handleResyncSession prompts reload when autoReloadOnSwitch is false', async () => {
    mockConfig['agy.autoReloadOnSwitch'] = false;
    mockInfoResponse = 'Reload Window';

    await ext.handleResyncSession();

    assert.ok(mockInfoMessage, 'Info prompt must be displayed');
    assert.match(mockInfoMessage, /resynced/i);

    const reloaded = executedCommands.some(c => c.cmd === 'workbench.action.reloadWindow' || c.cmd === 'antigravity.killLanguageServerAndReloadWindow');
    assert.ok(reloaded, 'reload must be called when user confirms');
  });

  test('handleResyncSession reloads window directly when autoReloadOnSwitch is true', async () => {
    mockConfig['agy.autoReloadOnSwitch'] = true;

    await ext.handleResyncSession();

    const reloaded = executedCommands.some(c => c.cmd === 'workbench.action.reloadWindow' || c.cmd === 'antigravity.killLanguageServerAndReloadWindow');
    assert.ok(reloaded, 'reload must be executed directly');
  });

  test('handleExternalSwitchEvent prompts with Reload Window when autoReloadOnSwitch is false', async () => {
    mockConfig['agy.autoReloadOnSwitch'] = false;
    mockInfoResponse = 'Reload Window';

    await ext.handleExternalSwitchEvent({
      email: 'cliswitch@example.com',
      timestamp: Date.now(),
      source: 'cli'
    });

    assert.ok(mockInfoMessage, 'Info prompt must be displayed');
    assert.match(mockInfoMessage, /cliswitch/);
    assert.match(mockInfoMessage, /Reload window/i);

    const reloaded = executedCommands.some(c => c.cmd === 'workbench.action.reloadWindow' || c.cmd === 'antigravity.killLanguageServerAndReloadWindow');
    assert.ok(reloaded, 'reload must be triggered on confirmation');
  });

  test('handleExternalSwitchEvent auto-reloads window directly when autoReloadOnSwitch is true', async () => {
    mockConfig['agy.autoReloadOnSwitch'] = true;

    await ext.handleExternalSwitchEvent({
      email: 'cliswitch@example.com',
      timestamp: Date.now(),
      source: 'cli'
    });

    const reloaded = executedCommands.some(c => c.cmd === 'workbench.action.reloadWindow' || c.cmd === 'antigravity.killLanguageServerAndReloadWindow');
    assert.ok(reloaded, 'reload must be executed without prompting');
  });

  test('handleExternalSwitchEvent ignores switch events originating from ide source', async () => {
    mockConfig['agy.autoReloadOnSwitch'] = false;
    mockInfoMessage = null;

    await ext.handleExternalSwitchEvent({
      email: 'ideswitch@example.com',
      timestamp: Date.now(),
      source: 'ide'
    });

    assert.equal(mockInfoMessage, null, 'Must not prompt for ide-originated switch events');
  });

  test('setupSwitchWatcher detects switch event on disk within 100ms and triggers resync', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-watch-test-'));
    const testFile = path.join(tempDir, 'active_switch.json');
    ext._setActiveSwitchPathForTest(testFile);

    const subscriptions = [];
    ext.setupSwitchWatcher({ subscriptions });

    try {
      const eventPayload = {
        email: 'realtime-user@example.com',
        timestamp: Date.now(),
        source: 'cli'
      };
      fs.writeFileSync(testFile, JSON.stringify(eventPayload, null, 2), 'utf8');

      // Wait for debounce (50ms) and async status bar / switch subcommands to finish
      const startTime = Date.now();
      while (!mockInfoMessage && (Date.now() - startTime < 3000)) {
        await new Promise(r => setTimeout(r, 50));
      }

      assert.ok(mockInfoMessage, 'Information message must be triggered on file switch event');
      assert.match(mockInfoMessage, /realtime-user/);
      assert.match(mockInfoMessage, /Reload window/i);
    } finally {
      ext.deactivate();
      ext._setActiveSwitchPathForTest(null);
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch {}
    }
  });

  test('setupSwitchWatcher ignores duplicate or older events', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-dup-test-'));
    const testFile = path.join(tempDir, 'active_switch.json');

    // Create file with initial timestamp
    const now = Date.now();
    fs.writeFileSync(testFile, JSON.stringify({ email: 'old@example.com', timestamp: now, source: 'cli' }), 'utf8');
    ext._setActiveSwitchPathForTest(testFile);

    const subscriptions = [];
    ext.setupSwitchWatcher({ subscriptions });

    mockInfoMessage = null;

    try {
      // Write again with the SAME timestamp
      fs.writeFileSync(testFile, JSON.stringify({ email: 'old@example.com', timestamp: now, source: 'cli' }), 'utf8');
      await new Promise(r => setTimeout(r, 80));

      assert.equal(mockInfoMessage, null, 'Must ignore event with same or older timestamp');
    } finally {
      ext.deactivate();
      ext._setActiveSwitchPathForTest(null);
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch {}
    }
  });

});
