const { test, describe, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const Module = require('module');
const path = require('path');
const fs = require('fs');

// Setup mock vscode environment before requiring extension.js
let mockStatusBarItem;
let registeredCommands = {};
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
    executeCommand: async () => {}
  },
  workspace: {
    getConfiguration: () => ({
      get: (key, def) => def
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

describe('TICKET-06: Extension Integration Tests', () => {

  beforeEach(() => {
    registeredCommands = {};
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
    assert.ok(registeredCommands['agy.addAccount'], 'agy.addAccount registered');
    assert.ok(registeredCommands['agy.syncAccounts'], 'agy.syncAccounts registered');

    // Verify subscriptions populated
    assert.ok(subscriptions.length >= 5, 'Context subscriptions must be registered');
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
