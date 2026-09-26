const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const fs = require('fs');
const os = require('os');

const {
  formatUserDisplayName,
  getGeminiPercentage,
  getLowestLimit,
  formatStatusBarText,
  getStatusBarThemeColor,
  formatTimeAgo,
  formatStatusTooltip,
  loadQuotaCacheFromDisk,
  formatQuickPickItem,
  getBinaryPath
} = require('../quota-helpers');

describe('TICKET-06: Status Bar Quota Helpers', () => {

  describe('formatUserDisplayName', () => {
    test('extracts prefix before @', () => {
      assert.equal(formatUserDisplayName('user1@gmail.com'), 'user1');
      assert.equal(formatUserDisplayName('hayugasken310@gmail.com'), 'hayugasken310');
      assert.equal(formatUserDisplayName('john.doe@corporate.co.id'), 'john.doe');
    });

    test('handles non-email or missing values', () => {
      assert.equal(formatUserDisplayName('simpleUser'), 'simpleUser');
      assert.equal(formatUserDisplayName(''), 'User');
      assert.equal(formatUserDisplayName(null), 'User');
      assert.equal(formatUserDisplayName(undefined), 'User');
    });
  });

  describe('getGeminiPercentage & getLowestLimit', () => {
    test('extracts direct gemini_5h percentage', () => {
      const quota = {
        gemini_5h: 52.0,
        gemini_weekly: 75.0,
        lowest_limit: 52.0
      };
      assert.equal(getGeminiPercentage(quota), 52.0);
      assert.equal(getLowestLimit(quota), 52.0);
    });

    test('extracts percentage from nested groups & buckets', () => {
      const quota = {
        groups: [
          {
            name: 'Gemini Models',
            buckets: [
              {
                id: 'gemini-5h',
                window: '5h',
                percentage: 64.2
              },
              {
                id: 'gemini-weekly',
                window: 'weekly',
                percentage: 80.0
              }
            ]
          }
        ]
      };
      assert.equal(getGeminiPercentage(quota), 64.2);
    });

    test('handles remaining_fraction when percentage missing', () => {
      const quota = {
        groups: [
          {
            name: 'Gemini Models',
            buckets: [
              {
                id: 'gemini-5h',
                window: '5h',
                remaining_fraction: 0.523
              }
            ]
          }
        ]
      };
      assert.equal(getGeminiPercentage(quota), 52.3);
    });

    test('returns null when quota is missing or empty', () => {
      assert.equal(getGeminiPercentage(null), null);
      assert.equal(getGeminiPercentage({}), null);
      assert.equal(getLowestLimit(null), null);
    });
  });

  describe('formatStatusBarText (TICKET-06 Spec: $(zap) agy: user1 (Gemini: 52%))', () => {
    test('formats text with active account and gemini percentage', () => {
      const text = formatStatusBarText('user1@gmail.com', { gemini_5h: 52.0 });
      assert.equal(text, '$(zap) agy: user1 (Gemini: 52%)');
    });

    test('rounds floating point percentage to integer', () => {
      const text = formatStatusBarText('hayugasken310@gmail.com', { gemini_5h: 51.3 });
      assert.equal(text, '$(zap) agy: hayugasken310 (Gemini: 51%)');
    });

    test('falls back to username when quota is not available', () => {
      const text = formatStatusBarText('user1@gmail.com', null);
      assert.equal(text, '$(zap) agy: user1');
    });

    test('shows (none) when active email is missing', () => {
      assert.equal(formatStatusBarText(null, null), '$(zap) agy: (none)');
      assert.equal(formatStatusBarText('', null), '$(zap) agy: (none)');
    });
  });

  describe('getStatusBarThemeColor (Thresholds: <=10% Red, <=30% Yellow, else Default)', () => {
    test('returns errorForeground (Red) for limits <= 10%', () => {
      assert.equal(getStatusBarThemeColor(0), 'statusBarItem.errorForeground');
      assert.equal(getStatusBarThemeColor(5.0), 'statusBarItem.errorForeground');
      assert.equal(getStatusBarThemeColor(10.0), 'statusBarItem.errorForeground');
    });

    test('returns warningForeground (Yellow) for limits <= 30%', () => {
      assert.equal(getStatusBarThemeColor(10.1), 'statusBarItem.warningForeground');
      assert.equal(getStatusBarThemeColor(20.0), 'statusBarItem.warningForeground');
      assert.equal(getStatusBarThemeColor(30.0), 'statusBarItem.warningForeground');
    });

    test('returns prominentForeground for limits > 30%', () => {
      assert.equal(getStatusBarThemeColor(30.1), 'statusBarItem.prominentForeground');
      assert.equal(getStatusBarThemeColor(52.0), 'statusBarItem.prominentForeground');
      assert.equal(getStatusBarThemeColor(100.0), 'statusBarItem.prominentForeground');
    });

    test('defaults to prominentForeground when limit is unknown', () => {
      assert.equal(getStatusBarThemeColor(null), 'statusBarItem.prominentForeground');
      assert.equal(getStatusBarThemeColor(undefined), 'statusBarItem.prominentForeground');
    });
  });

  describe('formatStatusTooltip', () => {
    test('formats detailed tooltip with quota breakdown', () => {
      const quota = {
        gemini_5h: 74.5,
        gemini_weekly: 81.2,
        claude_5h: 100,
        lowest_limit: 74.5,
        last_checked: new Date('2026-09-26T16:00:00Z').toISOString()
      };
      const tooltip = formatStatusTooltip('user1@gmail.com', quota);
      assert.match(tooltip, /Active Account: user1@gmail\.com/);
      assert.match(tooltip, /Gemini \(5h Window\) : 74\.5%/);
      assert.match(tooltip, /Gemini \(Weekly\)    : 81\.2%/);
      assert.match(tooltip, /Lowest Active Limit: 74\.5%/);
    });

    test('formats fallback tooltip when logged out', () => {
      const tooltip = formatStatusTooltip(null, null);
      assert.match(tooltip, /No account detected/);
    });
  });

  describe('formatQuickPickItem (TICKET-06 Spec: Display quota in QuickPick)', () => {
    test('includes quota percentage in item description', () => {
      const acc = { email: 'user1@gmail.com', source: 'cli' };
      const quota = {
        gemini_5h: 52.0,
        gemini_weekly: 80.0,
        lowest_limit: 52.0,
        last_checked: new Date(Date.now() - 120000).toISOString()
      };
      const item = formatQuickPickItem(acc, true, quota);
      assert.equal(item.label, '$(check) user1@gmail.com');
      assert.equal(item.description, 'Active (IDE & CLI) • Gemini: 52%');
      assert.match(item.detail, /Gemini 5h: 52\.0%/);
      assert.match(item.detail, /Weekly: 80\.0%/);
      assert.match(item.detail, /Lowest: 52\.0%/);
      assert.match(item.detail, /Updated 2m ago/);
    });

    test('adds warning tag for critical quota (<= 10%)', () => {
      const acc = { email: 'user2@gmail.com', source: 'vault' };
      const quota = {
        gemini_5h: 8.0,
        lowest_limit: 8.0
      };
      const item = formatQuickPickItem(acc, false, quota);
      assert.equal(item.label, '$(account) user2@gmail.com');
      assert.match(item.description, /Gemini: 8% ⚠️ Critical/);
    });

    test('adds warning tag for low quota (<= 30%)', () => {
      const acc = { email: 'user3@gmail.com', source: 'ide' };
      const quota = {
        gemini_5h: 25.0,
        lowest_limit: 25.0
      };
      const item = formatQuickPickItem(acc, false, quota);
      assert.match(item.description, /Gemini: 25% ⚡ Low/);
    });

    test('handles account with no cached quota gracefully', () => {
      const acc = { email: 'user4@gmail.com', source: 'vault' };
      const item = formatQuickPickItem(acc, false, null);
      assert.equal(item.description, '(vault)');
      assert.equal(item.detail, undefined);
    });
  });

  describe('loadQuotaCacheFromDisk', () => {
    test('loads quota map correctly from disk structure', () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-cache-test-'));
      const testFile = path.join(tmpDir, 'quota_cache.json');
      const testData = {
        accounts: {
          'user1@gmail.com': {
            email: 'user1@gmail.com',
            gemini_5h: 52.0,
            lowest_limit: 52.0
          }
        },
        'user2@gmail.com': {
          email: 'user2@gmail.com',
          gemini_5h: 85.0,
          lowest_limit: 85.0
        }
      };
      fs.writeFileSync(testFile, JSON.stringify(testData, null, 2));

      const cache = loadQuotaCacheFromDisk(testFile);
      assert.ok(cache['user1@gmail.com']);
      assert.equal(cache['user1@gmail.com'].gemini_5h, 52.0);
      assert.ok(cache['user2@gmail.com']);
      assert.equal(cache['user2@gmail.com'].gemini_5h, 85.0);

      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    test('returns empty object when file does not exist', () => {
      const cache = loadQuotaCacheFromDisk(path.join(os.tmpdir(), 'non-existent-file.json'));
      assert.deepEqual(cache, {});
    });
  });

  describe('formatTimeAgo', () => {
    test('formats seconds, minutes, hours, days', () => {
      const now = Date.now();
      assert.equal(formatTimeAgo(new Date(now - 15000)), '15s ago');
      assert.equal(formatTimeAgo(new Date(now - 180000)), '3m ago');
      assert.equal(formatTimeAgo(new Date(now - 7200000)), '2h ago');
      assert.equal(formatTimeAgo(new Date(now - 172800000)), '2d ago');
    });

    test('handles invalid date', () => {
      assert.equal(formatTimeAgo('invalid'), '');
      assert.equal(formatTimeAgo(null), '');
    });
  });

});
