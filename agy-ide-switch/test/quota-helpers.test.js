const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { execFileSync } = require('child_process');

const {
  formatUserDisplayName,
  getBucketPercentage,
  getGeminiPercentage,
  getLowestLimit,
  formatStatusBarText,
  getStatusBarThemeColor,
  formatTimeAgo,
  formatStatusTooltip,
  getQuotaCachePaths,
  loadQuotaCacheFromDisk,
  formatQuickPickItem,
  getBinaryPath,
  buildExecInvocation,
  formatTerminalCommand
} = require('../quota-helpers');

describe('Status Bar Quota Helpers (v3)', () => {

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

  describe('getBucketPercentage, getGeminiPercentage & getLowestLimit', () => {
    test('prefers remaining_pct, then percentage, then remaining_fraction', () => {
      assert.equal(getBucketPercentage({ remaining_pct: 42.5, percentage: 99, remaining_fraction: 0.1 }), 42.5);
      assert.equal(getBucketPercentage({ percentage: 64.2, remaining_fraction: 0.1 }), 64.2);
      assert.equal(getBucketPercentage({ remaining_fraction: 0.523 }), 52.3);
      assert.equal(getBucketPercentage({}), null);
      assert.equal(getBucketPercentage(null), null);
    });

    test('extracts v3 five_hour window and remaining_pct from groups[]', () => {
      const quota = {
        email: 'user1@gmail.com',
        groups: [
          {
            id: 'gemini',
            name: 'Gemini Models',
            buckets: [
              { id: 'gemini-weekly', label: 'Weekly Limit', window: 'weekly', remaining_pct: 80.0, remaining_fraction: 0.8 },
              { id: 'gemini-five-hour', label: '5-Hour Window', window: 'five_hour', remaining_pct: 52.4, remaining_fraction: 0.524 }
            ]
          },
          {
            id: 'claude',
            name: 'Claude & GPT',
            buckets: [
              { id: 'claude-5h', label: '5-Hour Window', window: 'five_hour', remaining_pct: 19.5, remaining_fraction: 0.195 }
            ]
          }
        ]
      };
      assert.equal(getGeminiPercentage(quota), 52.4);
      assert.equal(getLowestLimit(quota), 19.5);
    });

    test('matches legacy 5h window and percentage field', () => {
      const quota = {
        groups: [
          {
            name: 'Gemini Models',
            buckets: [
              { id: 'gemini-5h', window: '5h', percentage: 64.2 },
              { id: 'gemini-weekly', window: 'weekly', percentage: 80.0 }
            ]
          }
        ]
      };
      assert.equal(getGeminiPercentage(quota), 64.2);
    });

    test('handles remaining_fraction when remaining_pct and percentage are missing', () => {
      const quota = {
        groups: [
          {
            name: 'Gemini Models',
            buckets: [
              { id: 'gemini-slot', window: 'five_hour', remaining_fraction: 0.523 }
            ]
          }
        ]
      };
      assert.equal(getGeminiPercentage(quota), 52.3);
    });

    test('falls back to legacy direct gemini_5h and lowest_limit fields', () => {
      const quota = { gemini_5h: 52.0, gemini_weekly: 75.0, lowest_limit: 52.0 };
      assert.equal(getGeminiPercentage(quota), 52.0);
      assert.equal(getLowestLimit(quota), 52.0);
    });

    test('returns null when quota is missing or empty', () => {
      assert.equal(getGeminiPercentage(null), null);
      assert.equal(getGeminiPercentage({}), null);
      assert.equal(getLowestLimit(null), null);
    });
  });

  describe('formatStatusBarText', () => {
    test('formats text with active account and v3 groups[] percentage', () => {
      const quota = {
        groups: [{
          id: 'gemini',
          name: 'Gemini Models',
          buckets: [{ id: 'g5h', label: 'Gemini 5h', window: 'five_hour', remaining_pct: 51.6 }]
        }]
      };
      assert.equal(formatStatusBarText('user1@gmail.com', quota), '$(zap) agy: user1 (Gemini: 52%)');
    });

    test('falls back to username when quota is not available', () => {
      assert.equal(formatStatusBarText('user1@gmail.com', null), '$(zap) agy: user1');
    });

    test('shows (none) when active email is missing', () => {
      assert.equal(formatStatusBarText(null, null), '$(zap) agy: (none)');
      assert.equal(formatStatusBarText('', null), '$(zap) agy: (none)');
    });
  });

  describe('getStatusBarThemeColor (default and configurable thresholds)', () => {
    test('uses default thresholds (<=10% error, <=30% warning, else prominent)', () => {
      assert.equal(getStatusBarThemeColor(0), 'statusBarItem.errorForeground');
      assert.equal(getStatusBarThemeColor(10.0), 'statusBarItem.errorForeground');
      assert.equal(getStatusBarThemeColor(10.1), 'statusBarItem.warningForeground');
      assert.equal(getStatusBarThemeColor(30.0), 'statusBarItem.warningForeground');
      assert.equal(getStatusBarThemeColor(30.1), 'statusBarItem.prominentForeground');
      assert.equal(getStatusBarThemeColor(null), 'statusBarItem.prominentForeground');
    });

    test('honors custom positional and object thresholds', () => {
      assert.equal(getStatusBarThemeColor(24, 50, 25), 'statusBarItem.errorForeground');
      assert.equal(getStatusBarThemeColor(40, 50, 25), 'statusBarItem.warningForeground');
      assert.equal(getStatusBarThemeColor(51, 50, 25), 'statusBarItem.prominentForeground');

      assert.equal(
        getStatusBarThemeColor(18, { warningThreshold: 40, criticalThreshold: 20 }),
        'statusBarItem.errorForeground'
      );
      assert.equal(
        getStatusBarThemeColor(35, { warningThreshold: 40, criticalThreshold: 20 }),
        'statusBarItem.warningForeground'
      );
      assert.equal(
        getStatusBarThemeColor(60, { warningThreshold: 40, criticalThreshold: 20 }),
        'statusBarItem.prominentForeground'
      );
    });
  });

  describe('formatStatusTooltip', () => {
    test('renders dynamic v3 groups[].buckets[] with custom windows', () => {
      const quota = {
        groups: [
          {
            id: 'gemini',
            name: 'Gemini Models',
            buckets: [
              { id: 'g-5h', label: 'Pro & Flash', window: 'five_hour', remaining_pct: 74.5 },
              { id: 'g-wk', label: 'Weekly Pool', window: 'weekly', remaining_pct: 81.2 }
            ]
          },
          {
            id: 'experimental',
            name: 'Experimental Models',
            buckets: [
              { id: 'exp-custom', label: 'Rolling Quota', window: 'rolling_2h', remaining_pct: 33.3 }
            ]
          }
        ],
        lowest_limit: 33.3,
        last_checked: new Date('2026-09-26T16:00:00Z').toISOString()
      };
      const tooltip = formatStatusTooltip('user1@gmail.com', quota);
      assert.match(tooltip, /Active Account: user1@gmail\.com/);
      assert.match(tooltip, /\[Gemini Models\]/);
      assert.match(tooltip, /• Pro & Flash \(5h\): 74\.5%/);
      assert.match(tooltip, /• Weekly Pool: 81\.2%/);
      assert.match(tooltip, /\[Experimental Models\]/);
      assert.match(tooltip, /• Rolling Quota \(rolling_2h\): 33\.3%/);
      assert.match(tooltip, /Lowest Active Limit: 33\.3%/);
    });

    test('retains fallback rendering for legacy flat quota fields', () => {
      const quota = {
        gemini_5h: 74.5,
        gemini_weekly: 81.2,
        lowest_limit: 74.5,
        last_checked: new Date('2026-09-26T16:00:00Z').toISOString()
      };
      const tooltip = formatStatusTooltip('user1@gmail.com', quota);
      assert.match(tooltip, /Gemini \(5h Window\) : 74\.5%/);
      assert.match(tooltip, /Gemini \(Weekly\)    : 81\.2%/);
    });

    test('formats fallback tooltip when logged out', () => {
      assert.match(formatStatusTooltip(null, null), /No account detected/);
    });
  });

  describe('formatQuickPickItem', () => {
    test('renders dynamic v3 groups[].buckets[] in detail and disambiguates duplicate labels', () => {
      const acc = { email: 'user1@gmail.com', source: 'cli' };
      const quota = {
        groups: [
          {
            id: 'gemini',
            name: 'Gemini',
            buckets: [
              { id: 'g5h', label: '5h', window: 'five_hour', remaining_pct: 52.0 },
              { id: 'gwk', label: 'Weekly', window: 'weekly', remaining_pct: 80.0 }
            ]
          },
          {
            id: 'claude',
            name: 'Claude',
            buckets: [
              { id: 'c5h', label: '5h', window: 'five_hour', remaining_pct: 41.0 }
            ]
          }
        ],
        lowest_limit: 41.0,
        last_checked: new Date(Date.now() - 120000).toISOString()
      };
      const item = formatQuickPickItem(acc, true, quota);
      assert.equal(item.label, '$(check) user1@gmail.com');
      assert.equal(item.description, 'Active (IDE & CLI) • Gemini: 52%');
      assert.match(item.detail, /Gemini 5h: 52\.0%/);
      assert.match(item.detail, /Gemini Weekly: 80\.0%/);
      assert.match(item.detail, /Claude 5h: 41\.0%/);
      assert.match(item.detail, /Lowest: 41\.0%/);
      assert.match(item.detail, /Updated 2m ago/);
    });

    test('applies custom warning and critical thresholds to QuickPick tags', () => {
      const acc = { email: 'user2@gmail.com', source: 'vault' };
      const quota = {
        groups: [{
          id: 'gemini',
          name: 'Gemini',
          buckets: [{ id: 'g5h', label: '5h', window: 'five_hour', remaining_pct: 22.0 }]
        }],
        lowest_limit: 22.0
      };
      const defaultItem = formatQuickPickItem(acc, false, quota);
      assert.match(defaultItem.description, /Gemini: 22% ⚡ Low/);

      const customCrit = formatQuickPickItem(acc, false, quota, { warningThreshold: 50, criticalThreshold: 25 });
      assert.match(customCrit.description, /Gemini: 22% ⚠️ Critical/);

      const customHealthy = formatQuickPickItem(acc, false, quota, { warningThreshold: 15, criticalThreshold: 5 });
      assert.equal(customHealthy.description, '(vault) • Gemini: 22%');
    });

    test('handles account with no cached quota gracefully', () => {
      const item = formatQuickPickItem({ email: 'user4@gmail.com', source: 'vault' }, false, null);
      assert.equal(item.description, '(vault)');
      assert.equal(item.detail, undefined);
    });
  });

  describe('getQuotaCachePaths & loadQuotaCacheFromDisk', () => {
    test('resolves platform-correct tokshift cache paths with legacy fallbacks', () => {
      const winPaths = getQuotaCachePaths({
        platform: 'win32',
        env: { LOCALAPPDATA: 'C:\\Users\\Dev\\AppData\\Local' },
        homedir: 'C:\\Users\\Dev'
      });
      assert.deepEqual(winPaths, [
        'C:\\Users\\Dev\\AppData\\Local\\tokshift\\quota_cache.json',
        'C:\\Users\\Dev\\AppData\\Local\\aisw\\quota_cache.json',
        'C:\\Users\\Dev\\.gemini\\antigravity-cli\\quota_cache.json'
      ]);

      const macPaths = getQuotaCachePaths({
        platform: 'darwin',
        env: {},
        homedir: '/Users/dev'
      });
      assert.deepEqual(macPaths, [
        '/Users/dev/Library/Application Support/tokshift/quota_cache.json',
        '/Users/dev/Library/Application Support/aisw/quota_cache.json',
        '/Users/dev/.gemini/antigravity-cli/quota_cache.json'
      ]);

      const linuxPaths = getQuotaCachePaths({
        platform: 'linux',
        env: {},
        homedir: '/home/dev'
      });
      assert.deepEqual(linuxPaths, [
        '/home/dev/.local/share/tokshift/quota_cache.json',
        '/home/dev/.local/share/aisw/quota_cache.json',
        '/home/dev/.gemini/antigravity-cli/quota_cache.json'
      ]);

      const xdgPaths = getQuotaCachePaths({
        platform: 'linux',
        env: { XDG_DATA_HOME: '/custom/share' },
        homedir: '/home/dev'
      });
      assert.equal(xdgPaths[0], '/custom/share/tokshift/quota_cache.json');

      const overridePaths = getQuotaCachePaths({
        platform: 'linux',
        env: { TOKSHIFT_CACHE_PATH: '/tmp/override_cache.json' },
        homedir: '/home/dev'
      });
      assert.deepEqual(overridePaths, ['/tmp/override_cache.json']);
    });

    test('parses v3 quota_cache.json entries["agy:<email>"].report and ignores other providers', () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-cache-v3-'));
      const testFile = path.join(tmpDir, 'quota_cache.json');
      const v3Data = {
        version: 1,
        entries: {
          'agy:user1@gmail.com': {
            cached_at: '2026-12-22T04:00:00Z',
            report: {
              provider: 'agy',
              account_id: 'user1@gmail.com',
              fetched_at: '2026-12-22T04:00:00Z',
              groups: [
                {
                  id: 'gemini',
                  name: 'Gemini Models',
                  buckets: [
                    { id: 'g-5h', label: '5-Hour', window: 'five_hour', remaining_fraction: 0.625, remaining_pct: 62.5 },
                    { id: 'g-wk', label: 'Weekly', window: 'weekly', remaining_fraction: 0.48, remaining_pct: 48.0 }
                  ]
                }
              ]
            }
          },
          'claude:user1@gmail.com': {
            cached_at: '2026-12-22T04:00:00Z',
            report: {
              provider: 'claude',
              account_id: 'user1@gmail.com',
              fetched_at: '2026-12-22T04:00:00Z',
              groups: [
                {
                  id: 'claude',
                  name: 'Claude',
                  buckets: [
                    { id: 'c-5h', label: '5-Hour', window: 'five_hour', remaining_fraction: 0.1, remaining_pct: 10.0 }
                  ]
                }
              ]
            }
          }
        }
      };
      fs.writeFileSync(testFile, JSON.stringify(v3Data, null, 2));

      try {
        const cache = loadQuotaCacheFromDisk(testFile);
        assert.deepEqual(Object.keys(cache), ['user1@gmail.com']);
        const entry = cache['user1@gmail.com'];
        assert.equal(entry.lowest_limit, 48.0);
        assert.equal(entry.last_checked, '2026-12-22T04:00:00Z');
        assert.equal(getGeminiPercentage(entry), 62.5);
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    test('remains compatible with legacy v2 disk cache layout', () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-cache-v2-'));
      const testFile = path.join(tmpDir, 'quota_cache.json');
      const testData = {
        accounts: {
          'user1@gmail.com': { email: 'user1@gmail.com', gemini_5h: 52.0, lowest_limit: 52.0 }
        },
        'user2@gmail.com': { email: 'user2@gmail.com', gemini_5h: 85.0, lowest_limit: 85.0 }
      };
      fs.writeFileSync(testFile, JSON.stringify(testData, null, 2));

      try {
        const cache = loadQuotaCacheFromDisk(testFile);
        assert.equal(cache['user1@gmail.com'].gemini_5h, 52.0);
        assert.equal(cache['user2@gmail.com'].gemini_5h, 85.0);
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    test('returns empty object when file does not exist', () => {
      assert.deepEqual(loadQuotaCacheFromDisk(path.join(os.tmpdir(), 'non-existent-file.json')), {});
    });
  });

  describe('getBinaryPath, buildExecInvocation & formatTerminalCommand', () => {
    test('prefers Rust target/release binary over legacy paths', () => {
      const winRelease = 'C:\\repo\\target\\release\\tokshift.exe';
      const winLegacy = 'C:\\Users\\Dev\\AppData\\Local\\agy\\bin\\tokshift.exe';
      const found = getBinaryPath('C:\\repo\\agy-ide-switch', {
        platform: 'win32',
        arch: 'x64',
        env: { LOCALAPPDATA: 'C:\\Users\\Dev\\AppData\\Local' },
        homedir: 'C:\\Users\\Dev',
        existsSync: p => p === winRelease || p === winLegacy
      });
      assert.equal(found, winRelease);

      const linuxRelease = '/repo/target/release/tokshift';
      const foundLinux = getBinaryPath('/repo/agy-ide-switch', {
        platform: 'linux',
        arch: 'x64',
        env: {},
        homedir: '/home/dev',
        existsSync: p => p === linuxRelease
      });
      assert.equal(foundLinux, linuxRelease);
    });

    test('resolves global npm native binary on Windows (nested and hoisted)', () => {
      const nestedNative = 'C:\\Users\\Dev\\AppData\\Roaming\\npm\\node_modules\\tokshift\\node_modules\\tokshift-win32-x64\\bin\\tokshift.exe';
      const foundNested = getBinaryPath('C:\\ext', {
        platform: 'win32',
        arch: 'x64',
        env: { APPDATA: 'C:\\Users\\Dev\\AppData\\Roaming', PATH: 'C:\\Users\\Dev\\AppData\\Roaming\\npm' },
        homedir: 'C:\\Users\\Dev',
        existsSync: p => p === nestedNative || p === 'C:\\Users\\Dev\\AppData\\Roaming\\npm\\tokshift.cmd'
      });
      assert.equal(foundNested, nestedNative);

      const hoistedNative = 'C:\\Users\\Dev\\AppData\\Roaming\\npm\\node_modules\\tokshift-win32-x64\\bin\\tokshift.exe';
      const foundHoisted = getBinaryPath('C:\\ext', {
        platform: 'win32',
        arch: 'x64',
        env: { APPDATA: 'C:\\Users\\Dev\\AppData\\Roaming' },
        homedir: 'C:\\Users\\Dev',
        existsSync: p => p === hoistedNative
      });
      assert.equal(foundHoisted, hoistedNative);
    });

    test('falls back to cli.js or .cmd shim on Windows PATH', () => {
      const cmdShim = 'C:\\npm-global\\tokshift.cmd';
      const cliJs = 'C:\\npm-global\\node_modules\\tokshift\\bin\\cli.js';
      const foundCli = getBinaryPath('C:\\ext', {
        platform: 'win32',
        arch: 'x64',
        env: { APPDATA: 'C:\\empty', PATH: 'C:\\npm-global' },
        homedir: 'C:\\Users\\Dev',
        existsSync: p => p === cmdShim || p === cliJs
      });
      assert.equal(foundCli, cliJs);

      const foundShim = getBinaryPath('C:\\ext', {
        platform: 'win32',
        arch: 'x64',
        env: { APPDATA: 'C:\\empty', PATH: 'C:\\npm-global' },
        homedir: 'C:\\Users\\Dev',
        existsSync: p => p === cmdShim
      });
      assert.equal(foundShim, cmdShim);
    });

    test('resolves Unix custom npm_config_prefix, NPM_CONFIG_PREFIX, and NVM_BIN before /usr/local', () => {
      const usrLocalNative = '/usr/local/lib/node_modules/tokshift-linux-x64-gnu/bin/tokshift';

      const lowerPrefixNative = '/opt/custom-npm/lib/node_modules/tokshift-linux-x64-gnu/bin/tokshift';
      assert.equal(
        getBinaryPath('/ext', {
          platform: 'linux',
          arch: 'x64',
          env: { npm_config_prefix: '/opt/custom-npm' },
          homedir: '/home/dev',
          existsSync: p => p === lowerPrefixNative || p === usrLocalNative
        }),
        lowerPrefixNative
      );

      const upperPrefixNested = '/srv/npm/lib/node_modules/tokshift/node_modules/tokshift-linux-x64-gnu/bin/tokshift';
      assert.equal(
        getBinaryPath('/ext', {
          platform: 'linux',
          arch: 'x64',
          env: { NPM_CONFIG_PREFIX: '/srv/npm' },
          homedir: '/home/dev',
          existsSync: p => p === upperPrefixNested || p === usrLocalNative
        }),
        upperPrefixNested
      );

      const nvmNative = '/home/dev/.nvm/versions/node/v22.0.0/lib/node_modules/tokshift-darwin-arm64/bin/tokshift';
      const macUsrLocal = '/usr/local/lib/node_modules/tokshift-darwin-arm64/bin/tokshift';
      assert.equal(
        getBinaryPath('/ext', {
          platform: 'darwin',
          arch: 'arm64',
          env: { NVM_BIN: '/home/dev/.nvm/versions/node/v22.0.0/bin' },
          homedir: '/home/dev',
          existsSync: p => p === nvmNative || p === macUsrLocal
        }),
        nvmNative
      );
    });

    test('executes a live Windows .cmd shim safely via buildExecInvocation', { skip: process.platform !== 'win32' }, () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tokshift cmd smoke '));
      const shimPath = path.join(tmpDir, 'tokshift.cmd');
      fs.writeFileSync(shimPath, '@echo off\r\necho {"status":"ok","arg1":"%~1","arg2":"%~2"}\r\n', 'utf8');
      try {
        const inv = buildExecInvocation(shimPath, ['status', '--json'], { platform: 'win32' });
        const stdout = execFileSync(inv.file, inv.args, { encoding: 'utf8', ...inv.options });
        assert.deepEqual(JSON.parse(stdout.trim()), { status: 'ok', arg1: 'status', arg2: '--json' });
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    test('buildExecInvocation runs native directly, .js via node, and .cmd safely without shell injection', () => {
      const nativeInv = buildExecInvocation('C:\\bin\\tokshift.exe', ['status', '--json'], { platform: 'win32' });
      assert.equal(nativeInv.file, 'C:\\bin\\tokshift.exe');
      assert.deepEqual(nativeInv.args, ['status', '--json']);

      const jsInv = buildExecInvocation('C:\\npm\\cli.js', ['status', '--json'], {
        platform: 'win32',
        env: { PATH: 'C:\\Program Files\\nodejs' },
        existsSync: p => p === 'C:\\Program Files\\nodejs\\node.exe'
      });
      assert.equal(jsInv.file, 'C:\\Program Files\\nodejs\\node.exe');
      assert.deepEqual(jsInv.args, ['C:\\npm\\cli.js', 'status', '--json']);

      const cmdInv = buildExecInvocation('C:\\npm\\tokshift.cmd', ['status', '--json'], {
        platform: 'win32',
        env: { ComSpec: 'C:\\Windows\\System32\\cmd.exe' }
      });
      assert.equal(cmdInv.file, 'C:\\Windows\\System32\\cmd.exe');
      assert.deepEqual(cmdInv.args, ['/d', '/s', '/c', '""C:\\npm\\tokshift.cmd" "status" "--json""']);
      assert.equal(cmdInv.options.windowsVerbatimArguments, true);

      for (const dangerous of ['a&whoami', 'a|dir', 'a>out', 'a^b', '%PATH%', 'a\nc']) {
        assert.throws(() => {
          buildExecInvocation('C:\\npm\\tokshift.cmd', ['switch', dangerous], { platform: 'win32' });
        }, /unsafe/i);
      }
    });

    test('formatTerminalCommand quotes paths safely per shell', () => {
      assert.equal(formatTerminalCommand('tokshift', ['add']), 'tokshift add');
      assert.equal(formatTerminalCommand('C:\\bin\\tokshift.exe', ['add'], { platform: 'win32' }), 'C:\\bin\\tokshift.exe add');
      assert.equal(
        formatTerminalCommand('C:\\Program Files\\tokshift\\tokshift.exe', ['add'], { platform: 'win32', shell: 'powershell.exe' }),
        "& 'C:\\Program Files\\tokshift\\tokshift.exe' add"
      );
      assert.equal(
        formatTerminalCommand('C:\\Program Files\\tokshift\\tokshift.exe', ['add'], { platform: 'win32', shell: 'cmd.exe' }),
        '"C:\\Program Files\\tokshift\\tokshift.exe" add'
      );
      assert.equal(
        formatTerminalCommand('/opt/my tools/cli.js', ['add'], { platform: 'linux' }),
        "node '/opt/my tools/cli.js' add"
      );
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
