const fs = require('fs');
const path = require('path');
const os = require('os');

const FIVE_HOUR_WINDOW_RE = /^(5h|five_hour)$/i;
const FIVE_HOUR_ID_RE = /(^|[-_])(5h|five_hour)($|[-_])/i;
const CMD_META_RE = /[\0\r\n&|<>^%!"]/;
const SAFE_UNQUOTED_BIN_RE = /^[A-Za-z0-9_.:/\\-]+$/;

const DEFAULT_WARNING_THRESHOLD = 30;
const DEFAULT_CRITICAL_THRESHOLD = 10;

const NPM_PLATFORM_PACKAGES = {
  'win32-x64': { pkg: 'tokshift-win32-x64', bin: ['bin', 'tokshift.exe'] },
  'darwin-arm64': { pkg: 'tokshift-darwin-arm64', bin: ['bin', 'tokshift'] },
  'darwin-x64': { pkg: 'tokshift-darwin-x64', bin: ['bin', 'tokshift'] },
  'linux-x64': { pkg: 'tokshift-linux-x64-gnu', bin: ['bin', 'tokshift'] },
  'linux-arm64': { pkg: 'tokshift-linux-arm64-gnu', bin: ['bin', 'tokshift'] }
};

/**
 * Format user display name from email (e.g. user1@gmail.com -> user1)
 * @param {string} email
 * @returns {string}
 */
function formatUserDisplayName(email) {
  if (!email || typeof email !== 'string') return 'User';
  const clean = email.trim();
  if (clean.includes('@')) {
    return clean.split('@')[0];
  }
  return clean;
}

/**
 * Extract numeric remaining percentage from a single quota bucket.
 * Prefers v3 `remaining_pct`, then `percentage`, then `remaining_fraction`.
 * @param {object|null} bucket
 * @returns {number|null}
 */
function getBucketPercentage(bucket) {
  if (!bucket || typeof bucket !== 'object') return null;
  if (typeof bucket.remaining_pct === 'number' && Number.isFinite(bucket.remaining_pct)) {
    return bucket.remaining_pct;
  }
  if (typeof bucket.percentage === 'number' && Number.isFinite(bucket.percentage)) {
    return bucket.percentage;
  }
  if (typeof bucket.remaining_fraction === 'number' && Number.isFinite(bucket.remaining_fraction)) {
    return Math.round(bucket.remaining_fraction * 1000) / 10;
  }
  return null;
}

/**
 * Compute the lowest remaining percentage across all dynamic groups[].buckets[].
 * @param {Array<object>|null|undefined} groups
 * @returns {number|null}
 */
function computeLowestBucketPct(groups) {
  if (!Array.isArray(groups) || groups.length === 0) return null;
  let lowest = null;
  for (const group of groups) {
    if (!group || !Array.isArray(group.buckets)) continue;
    for (const bucket of group.buckets) {
      const pct = getBucketPercentage(bucket);
      if (pct !== null && (lowest === null || pct < lowest)) {
        lowest = pct;
      }
    }
  }
  return lowest;
}

/**
 * Extract Gemini quota percentage from AccountQuota object
 * @param {object|null} quota
 * @returns {number|null}
 */
function getGeminiPercentage(quota) {
  if (!quota || typeof quota !== 'object') return null;

  if (typeof quota.gemini_5h === 'number' && Number.isFinite(quota.gemini_5h)) {
    return quota.gemini_5h;
  }
  if (typeof quota.gemini === 'number' && Number.isFinite(quota.gemini)) {
    return quota.gemini;
  }
  if (typeof quota.gemini_weekly === 'number' && Number.isFinite(quota.gemini_weekly)) {
    return quota.gemini_weekly;
  }

  // Search inside dynamic v3 groups
  if (Array.isArray(quota.groups)) {
    const geminiGroup = quota.groups.find(
      g => g && ((typeof g.name === 'string' && /gemini/i.test(g.name)) || (typeof g.id === 'string' && /gemini/i.test(g.id)))
    );
    if (geminiGroup && Array.isArray(geminiGroup.buckets) && geminiGroup.buckets.length > 0) {
      const b5h = geminiGroup.buckets.find(
        b => b && (
          (typeof b.window === 'string' && FIVE_HOUR_WINDOW_RE.test(b.window.trim())) ||
          (typeof b.id === 'string' && FIVE_HOUR_ID_RE.test(b.id))
        )
      );
      if (b5h) {
        const pct = getBucketPercentage(b5h);
        if (pct !== null) return pct;
      }
      const firstPct = getBucketPercentage(geminiGroup.buckets[0]);
      if (firstPct !== null) return firstPct;
    }
  }

  if (typeof quota.lowest_limit === 'number' && Number.isFinite(quota.lowest_limit)) {
    return quota.lowest_limit;
  }

  return computeLowestBucketPct(quota.groups);
}

/**
 * Extract lowest limit percentage across all quota buckets
 * @param {object|null} quota
 * @returns {number|null}
 */
function getLowestLimit(quota) {
  if (!quota || typeof quota !== 'object') return null;
  if (typeof quota.lowest_limit === 'number' && Number.isFinite(quota.lowest_limit)) {
    return quota.lowest_limit;
  }
  const fromGroups = computeLowestBucketPct(quota.groups);
  if (fromGroups !== null) {
    return fromGroups;
  }
  return getGeminiPercentage(quota);
}

/**
 * Format status bar text:
 * $(zap) agy: user1 (Gemini: 52%)
 * @param {string|null} email
 * @param {object|null} quota
 * @returns {string}
 */
function formatStatusBarText(email, quota) {
  if (!email) {
    return '$(zap) agy: (none)';
  }
  const name = formatUserDisplayName(email);
  const geminiPct = getGeminiPercentage(quota);
  if (geminiPct !== null && geminiPct !== undefined) {
    return `$(zap) agy: ${name} (Gemini: ${Math.round(geminiPct)}%)`;
  }
  return `$(zap) agy: ${name}`;
}

/**
 * Resolve warning and critical quota thresholds from positional args or an options object.
 * @param {number|{warningThreshold?: number, criticalThreshold?: number}} [warningOrOpts]
 * @param {number} [criticalArg]
 * @returns {{ warningThreshold: number, criticalThreshold: number }}
 */
function resolveThresholds(warningOrOpts, criticalArg) {
  let warningThreshold = DEFAULT_WARNING_THRESHOLD;
  let criticalThreshold = DEFAULT_CRITICAL_THRESHOLD;

  if (warningOrOpts && typeof warningOrOpts === 'object') {
    if (typeof warningOrOpts.warningThreshold === 'number' && Number.isFinite(warningOrOpts.warningThreshold)) {
      warningThreshold = warningOrOpts.warningThreshold;
    }
    if (typeof warningOrOpts.criticalThreshold === 'number' && Number.isFinite(warningOrOpts.criticalThreshold)) {
      criticalThreshold = warningOrOpts.criticalThreshold;
    }
  } else {
    if (typeof warningOrOpts === 'number' && Number.isFinite(warningOrOpts)) {
      warningThreshold = warningOrOpts;
    }
    if (typeof criticalArg === 'number' && Number.isFinite(criticalArg)) {
      criticalThreshold = criticalArg;
    }
  }

  return { warningThreshold, criticalThreshold };
}

/**
 * Determine status bar theme color identifier based on quota limit and thresholds.
 * - Red (statusBarItem.errorForeground) if <= criticalThreshold (default 10%)
 * - Yellow (statusBarItem.warningForeground) if <= warningThreshold (default 30%)
 * - Default prominent color otherwise
 * @param {number|null} limit
 * @param {number|{warningThreshold?: number, criticalThreshold?: number}} [warningOrOpts]
 * @param {number} [criticalArg]
 * @returns {string}
 */
function getStatusBarThemeColor(limit, warningOrOpts, criticalArg) {
  if (limit === null || limit === undefined || isNaN(limit)) {
    return 'statusBarItem.prominentForeground';
  }
  const { warningThreshold, criticalThreshold } = resolveThresholds(warningOrOpts, criticalArg);
  if (limit <= criticalThreshold) {
    return 'statusBarItem.errorForeground';
  }
  if (limit <= warningThreshold) {
    return 'statusBarItem.warningForeground';
  }
  return 'statusBarItem.prominentForeground';
}

/**
 * Format relative time (e.g. 5m ago, 2h ago)
 * @param {string|Date} date
 * @returns {string}
 */
function formatTimeAgo(date) {
  if (!date) return '';
  const now = Date.now();
  const t = new Date(date).getTime();
  if (isNaN(t) || t === 0) return '';
  const diffSec = Math.max(0, Math.floor((now - t) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHour = Math.floor(diffMin / 60);
  if (diffHour < 24) return `${diffHour}h ago`;
  const diffDay = Math.floor(diffHour / 24);
  return `${diffDay}d ago`;
}

/**
 * Map a v3 QuotaWindow identifier to a concise human-readable label.
 * @param {string|undefined|null} windowName
 * @returns {string}
 */
function formatWindowLabel(windowName) {
  if (!windowName || typeof windowName !== 'string') return '';
  const trimmed = windowName.trim();
  const lower = trimmed.toLowerCase();
  if (lower === 'five_hour' || lower === '5h') return '5h';
  if (lower === 'daily') return 'daily';
  if (lower === 'weekly') return 'weekly';
  return trimmed;
}

/**
 * Format multi-line status bar tooltip
 * @param {string} email
 * @param {object|null} quota
 * @returns {string}
 */
function formatStatusTooltip(email, quota) {
  if (!email) {
    return 'Antigravity Multi-Account Switcher\nNo account detected\nClick to select or add account';
  }

  const lines = [
    '⚡ Antigravity Multi-Account Switcher (IDE & CLI)',
    `Active Account: ${email}`,
    '────────────────────────'
  ];

  if (quota) {
    const hasGroups = Array.isArray(quota.groups) && quota.groups.some(g => g && Array.isArray(g.buckets) && g.buckets.length > 0);
    if (hasGroups) {
      for (const group of quota.groups) {
        if (!group || !Array.isArray(group.buckets) || group.buckets.length === 0) continue;
        const groupTitle = group.name || group.id || 'Quota';
        lines.push(`[${groupTitle}]`);
        for (const bucket of group.buckets) {
          const pct = getBucketPercentage(bucket);
          if (pct === null) continue;
          const label = (bucket.label || bucket.name || bucket.id || 'Bucket').trim();
          const winLabel = formatWindowLabel(bucket.window);
          const windowSuffix = winLabel && !label.toLowerCase().includes(winLabel.toLowerCase())
            ? ` (${winLabel})`
            : '';
          lines.push(`• ${label}${windowSuffix}: ${pct.toFixed(1)}%`);
        }
      }
    } else {
      if (typeof quota.gemini_5h === 'number') {
        lines.push(`• Gemini (5h Window) : ${quota.gemini_5h.toFixed(1)}%`);
      }
      if (typeof quota.gemini_weekly === 'number') {
        lines.push(`• Gemini (Weekly)    : ${quota.gemini_weekly.toFixed(1)}%`);
      }
      if (typeof quota.claude_5h === 'number') {
        lines.push(`• Claude & GPT (5h)  : ${quota.claude_5h.toFixed(1)}%`);
      }
      if (typeof quota.claude_weekly === 'number') {
        lines.push(`• Claude (Weekly)    : ${quota.claude_weekly.toFixed(1)}%`);
      }
    }

    const lowest = getLowestLimit(quota);
    if (typeof lowest === 'number' && Number.isFinite(lowest)) {
      lines.push(`• Lowest Active Limit: ${lowest.toFixed(1)}%`);
    }
    if (quota.last_checked) {
      const t = new Date(quota.last_checked);
      if (!isNaN(t.getTime())) {
        lines.push(`• Last Checked       : ${t.toLocaleTimeString()}`);
      }
    }
    lines.push('────────────────────────');
  }

  lines.push('Click to switch account or view quotas');
  return lines.join('\n');
}

/**
 * Resolve ordered platform-correct quota_cache.json candidate paths matching Rust `RuntimePaths`.
 * @param {{ platform?: string, env?: NodeJS.ProcessEnv, homedir?: string }} [options]
 * @returns {string[]}
 */
function getQuotaCachePaths(options = {}) {
  const platform = options.platform || process.platform;
  const env = options.env || process.env;
  const home = options.homedir || os.homedir();
  const p = platform === 'win32' ? path.win32 : path.posix;

  if (env.TOKSHIFT_CACHE_PATH && env.TOKSHIFT_CACHE_PATH.trim()) {
    return [env.TOKSHIFT_CACHE_PATH.trim()];
  }

  let dataLocalDir;
  if (platform === 'win32') {
    dataLocalDir = (env.LOCALAPPDATA && env.LOCALAPPDATA.trim()) || p.join(home, 'AppData', 'Local');
  } else if (platform === 'darwin') {
    dataLocalDir = p.join(home, 'Library', 'Application Support');
  } else {
    dataLocalDir = (env.XDG_DATA_HOME && env.XDG_DATA_HOME.trim()) || p.join(home, '.local', 'share');
  }

  return [
    p.join(dataLocalDir, 'tokshift', 'quota_cache.json'),
    p.join(dataLocalDir, 'aisw', 'quota_cache.json'),
    p.join(home, '.gemini', 'antigravity-cli', 'quota_cache.json')
  ];
}

/**
 * Load quota cache map from disk (supports v3 `entries["agy:<email>"].report` and legacy v2 formats).
 * @param {string} [customPath]
 * @param {{ platform?: string, env?: NodeJS.ProcessEnv, homedir?: string }} [options]
 * @returns {Record<string, object>}
 */
function loadQuotaCacheFromDisk(customPath, options = {}) {
  try {
    const candidates = customPath ? [customPath] : getQuotaCachePaths(options);
    const cachePath = candidates.find(candidate => {
      try {
        return fs.existsSync(candidate);
      } catch {
        return false;
      }
    });
    if (!cachePath) {
      return {};
    }

    const raw = fs.readFileSync(cachePath, 'utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') {
      return {};
    }

    const result = {};

    function normalizeAgyKey(rawKey) {
      if (!rawKey || typeof rawKey !== 'string') return null;
      const trimmed = rawKey.trim();
      const colonIdx = trimmed.indexOf(':');
      if (colonIdx !== -1) {
        const prefix = trimmed.slice(0, colonIdx).toLowerCase();
        if (prefix !== 'agy') return null;
        const remainder = trimmed.slice(colonIdx + 1).trim();
        return remainder ? remainder.toLowerCase() : null;
      }
      return trimmed.toLowerCase() || null;
    }

    function addEntry(k, v) {
      if (!v || typeof v !== 'object') return;

      // v3 format: { cached_at, report: { provider, account_id, groups, fetched_at } }
      if (v.report && typeof v.report === 'object') {
        const report = v.report;
        if (report.provider && String(report.provider).toLowerCase() !== 'agy') {
          return;
        }
        const keyFromEntry = normalizeAgyKey(k);
        if (k && String(k).includes(':') && !keyFromEntry) {
          return;
        }
        const email = (typeof report.account_id === 'string' && report.account_id.trim())
          ? report.account_id.trim().toLowerCase()
          : keyFromEntry;
        if (!email) return;

        const groups = Array.isArray(report.groups) ? report.groups : [];
        const lowestLimit = computeLowestBucketPct(groups);
        const normalized = {
          email,
          groups,
          last_checked: report.fetched_at || v.cached_at || null
        };
        if (lowestLimit !== null) {
          normalized.lowest_limit = lowestLimit;
        }
        result[email] = normalized;
        return;
      }

      // Legacy v2 format
      if (v.provider && String(v.provider).toLowerCase() !== 'agy') {
        return;
      }
      if (v.email || typeof v.gemini_5h === 'number' || typeof v.lowest_limit === 'number' || Array.isArray(v.groups)) {
        const key = (typeof v.email === 'string' && v.email.trim())
          ? v.email.trim().toLowerCase()
          : normalizeAgyKey(k);
        if (key) {
          result[key] = v;
        }
      }
    }

    // Direct keys at root (skip metadata keys like version/accounts/entries)
    for (const [k, v] of Object.entries(parsed)) {
      if (k !== 'accounts' && k !== 'entries' && k !== 'version') {
        addEntry(k, v);
      }
    }

    // Wrapped in accounts object
    if (parsed.accounts && typeof parsed.accounts === 'object') {
      for (const [k, v] of Object.entries(parsed.accounts)) {
        addEntry(k, v);
      }
    }

    // Wrapped in entries object (v3 canonical)
    if (parsed.entries && typeof parsed.entries === 'object') {
      for (const [k, v] of Object.entries(parsed.entries)) {
        addEntry(k, v);
      }
    }

    return result;
  } catch {
    return {};
  }
}

/**
 * Format a QuickPick item for an account including quota percentages
 * @param {object} acc Account object { email, source, name }
 * @param {boolean} isActive
 * @param {object|null} quota
 * @param {{warningThreshold?: number, criticalThreshold?: number}} [thresholds]
 * @returns {object} QuickPick item object
 */
function formatQuickPickItem(acc, isActive, quota, thresholds) {
  const { warningThreshold, criticalThreshold } = resolveThresholds(thresholds);
  const icon = isActive ? '$(check)' : '$(account)';
  const label = `${icon} ${acc.email}`;
  const geminiPct = getGeminiPercentage(quota);
  const lowestLimit = getLowestLimit(quota);

  // Build description containing quota percentage
  let description = '';
  const roleTag = isActive ? 'Active (IDE & CLI)' : `(${acc.source || 'vault'})`;

  if (geminiPct !== null && geminiPct !== undefined) {
    const rounded = Math.round(geminiPct);
    let quotaTag = `Gemini: ${rounded}%`;
    if (lowestLimit !== null && lowestLimit <= criticalThreshold) {
      quotaTag += ' ⚠️ Critical';
    } else if (lowestLimit !== null && lowestLimit <= warningThreshold) {
      quotaTag += ' ⚡ Low';
    }
    description = `${roleTag} • ${quotaTag}`;
  } else {
    description = roleTag;
  }

  // Build detail line with granular bucket info
  let detail;
  if (quota) {
    const details = [];
    const hasGroups = Array.isArray(quota.groups) && quota.groups.some(g => g && Array.isArray(g.buckets) && g.buckets.length > 0);
    if (hasGroups) {
      const labelCounts = new Map();
      for (const group of quota.groups) {
        if (!group || !Array.isArray(group.buckets)) continue;
        for (const bucket of group.buckets) {
          if (getBucketPercentage(bucket) === null) continue;
          const bLabel = (bucket.label || bucket.name || bucket.id || formatWindowLabel(bucket.window) || 'Bucket').trim();
          const key = bLabel.toLowerCase();
          labelCounts.set(key, (labelCounts.get(key) || 0) + 1);
        }
      }

      for (const group of quota.groups) {
        if (!group || !Array.isArray(group.buckets)) continue;
        const groupName = (group.name || group.id || '').trim();
        for (const bucket of group.buckets) {
          const pct = getBucketPercentage(bucket);
          if (pct === null) continue;
          const rawLabel = (bucket.label || bucket.name || bucket.id || formatWindowLabel(bucket.window) || 'Bucket').trim();
          const isDuplicateOrShort = (labelCounts.get(rawLabel.toLowerCase()) || 0) > 1 || /^(5h|daily|weekly|five_hour)$/i.test(rawLabel);
          const displayLabel = groupName && isDuplicateOrShort && !rawLabel.toLowerCase().includes(groupName.toLowerCase())
            ? `${groupName} ${rawLabel}`
            : rawLabel;
          details.push(`${displayLabel}: ${pct.toFixed(1)}%`);
        }
      }
    } else {
      if (typeof quota.gemini_5h === 'number') {
        details.push(`Gemini 5h: ${quota.gemini_5h.toFixed(1)}%`);
      }
      if (typeof quota.gemini_weekly === 'number') {
        details.push(`Weekly: ${quota.gemini_weekly.toFixed(1)}%`);
      }
      if (typeof quota.claude_5h === 'number' && quota.claude_5h < 100) {
        details.push(`Claude: ${quota.claude_5h.toFixed(1)}%`);
      }
    }

    if (typeof lowestLimit === 'number' && Number.isFinite(lowestLimit)) {
      details.push(`Lowest: ${lowestLimit.toFixed(1)}%`);
    }
    if (quota.last_checked) {
      const timeAgo = formatTimeAgo(quota.last_checked);
      if (timeAgo) {
        details.push(`Updated ${timeAgo}`);
      }
    }
    if (details.length > 0) {
      detail = details.join('  |  ');
    }
  }

  return {
    label,
    description,
    detail,
    email: acc.email,
    isActive,
    quota
  };
}

function defaultIsFile(filePath) {
  try {
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function resolveNpmNativeFromPrefix(nodeModulesDir, platformPkg, isFile, pathMod) {
  if (!nodeModulesDir || !platformPkg) return null;
  const hoisted = pathMod.join(nodeModulesDir, platformPkg.pkg, ...platformPkg.bin);
  if (isFile(hoisted)) return hoisted;
  const nested = pathMod.join(nodeModulesDir, 'tokshift', 'node_modules', platformPkg.pkg, ...platformPkg.bin);
  if (isFile(nested)) return nested;
  return null;
}

/**
 * Locate the tokshift binary across workspace builds, standard install dirs,
 * npm global platform packages, and PATH entries (Windows & Unix).
 * @param {string} [baseDir]
 * @param {{ platform?: string, arch?: string, env?: NodeJS.ProcessEnv, homedir?: string, existsSync?: (p: string) => boolean }} [options]
 * @returns {string}
 */
function getBinaryPath(baseDir, options = {}) {
  const dir = baseDir || __dirname;
  const platform = options.platform || process.platform;
  const arch = options.arch || process.arch;
  const env = options.env || process.env;
  const home = options.homedir || os.homedir();
  const isWin = platform === 'win32';
  const pathMod = isWin ? path.win32 : path.posix;
  const binName = isWin ? 'tokshift.exe' : 'tokshift';
  const isFile = typeof options.existsSync === 'function'
    ? (p => Boolean(options.existsSync(p)))
    : defaultIsFile;
  const platformPkg = NPM_PLATFORM_PACKAGES[`${platform}-${arch}`] || null;

  // 1. Workspace Rust release/debug builds, repo root binary, or staged npm package
  const wsCandidates = [
    pathMod.join(dir, '..', 'target', 'release', binName),
    pathMod.join(dir, '..', 'target', 'debug', binName),
    pathMod.join(dir, '..', binName)
  ];
  if (platformPkg) {
    wsCandidates.push(pathMod.join(dir, '..', 'npm', platformPkg.pkg, ...platformPkg.bin));
  }
  for (const candidate of wsCandidates) {
    if (isFile(candidate)) return candidate;
  }

  // 2. Standard platform installation paths
  const standardCandidates = [];
  if (isWin) {
    const localAppData = (env.LOCALAPPDATA && env.LOCALAPPDATA.trim()) || pathMod.join(home, 'AppData', 'Local');
    standardCandidates.push(
      pathMod.join(localAppData, 'tokshift', 'bin', 'tokshift.exe'),
      pathMod.join(localAppData, 'agy', 'bin', 'tokshift.exe'),
      pathMod.join(home, '.cargo', 'bin', 'tokshift.exe'),
      pathMod.join(home, '.local', 'bin', 'tokshift.exe')
    );
  } else {
    standardCandidates.push(
      pathMod.join(home, '.cargo', 'bin', 'tokshift'),
      pathMod.join(home, '.local', 'bin', 'tokshift')
    );
    if (platform === 'darwin') {
      standardCandidates.push('/opt/homebrew/bin/tokshift');
    }
    standardCandidates.push('/usr/local/bin/tokshift');
  }
  for (const candidate of standardCandidates) {
    if (isFile(candidate)) return candidate;
  }

  // 3. Global npm native platform package directories
  const npmNodeModulesDirs = [];
  if (isWin) {
    const appData = (env.APPDATA && env.APPDATA.trim()) || pathMod.join(home, 'AppData', 'Roaming');
    npmNodeModulesDirs.push(pathMod.join(appData, 'npm', 'node_modules'));
  } else {
    const npmPrefix = env.npm_config_prefix && env.npm_config_prefix.trim();
    if (npmPrefix) {
      npmNodeModulesDirs.push(pathMod.join(npmPrefix, 'lib', 'node_modules'));
    }
    const upperNpmPrefix = env.NPM_CONFIG_PREFIX && env.NPM_CONFIG_PREFIX.trim();
    if (upperNpmPrefix && upperNpmPrefix !== npmPrefix) {
      npmNodeModulesDirs.push(pathMod.join(upperNpmPrefix, 'lib', 'node_modules'));
    }
    const nvmBin = env.NVM_BIN && env.NVM_BIN.trim();
    if (nvmBin) {
      npmNodeModulesDirs.push(pathMod.join(nvmBin, '..', 'lib', 'node_modules'));
    }
    npmNodeModulesDirs.push(
      '/usr/local/lib/node_modules',
      '/opt/homebrew/lib/node_modules',
      pathMod.join(home, '.npm-global', 'lib', 'node_modules')
    );
  }
  for (const nmDir of npmNodeModulesDirs) {
    const native = resolveNpmNativeFromPrefix(nmDir, platformPkg, isFile, pathMod);
    if (native) return native;
  }

  // 4. PATH lookup (preferring native binary over npm .cmd/.bat shim on Windows)
  const rawPath = env.PATH || env.Path || '';
  const pathEntries = rawPath
    .split(isWin ? ';' : ':')
    .map(entry => entry.trim().replace(/^"(.*)"$/, '$1'))
    .filter(Boolean);

  if (isWin) {
    for (const entry of pathEntries) {
      const exe = pathMod.join(entry, 'tokshift.exe');
      if (isFile(exe)) return exe;
      const native = resolveNpmNativeFromPrefix(pathMod.join(entry, 'node_modules'), platformPkg, isFile, pathMod);
      if (native) return native;
    }
    for (const entry of pathEntries) {
      const cliJs = pathMod.join(entry, 'node_modules', 'tokshift', 'bin', 'cli.js');
      const cmdShim = pathMod.join(entry, 'tokshift.cmd');
      const batShim = pathMod.join(entry, 'tokshift.bat');
      if (isFile(cmdShim) || isFile(batShim)) {
        if (isFile(cliJs)) return cliJs;
        return isFile(cmdShim) ? cmdShim : batShim;
      }
    }
  } else {
    for (const entry of pathEntries) {
      const native = resolveNpmNativeFromPrefix(pathMod.join(entry, '..', 'lib', 'node_modules'), platformPkg, isFile, pathMod);
      if (native) return native;
      const bin = pathMod.join(entry, 'tokshift');
      if (isFile(bin)) return bin;
    }
  }

  // 5. Final fallback to PATH lookup
  return 'tokshift';
}

function resolveNodeExecutable(options = {}) {
  if (options.nodePath) {
    return { file: options.nodePath, envOverride: null };
  }
  const platform = options.platform || process.platform;
  const env = options.env || process.env;
  const isWin = platform === 'win32';
  const pathMod = isWin ? path.win32 : path.posix;
  const nodeName = isWin ? 'node.exe' : 'node';
  const isFile = typeof options.existsSync === 'function'
    ? (p => Boolean(options.existsSync(p)))
    : defaultIsFile;

  const rawPath = env.PATH || env.Path || '';
  const pathEntries = rawPath
    .split(isWin ? ';' : ':')
    .map(entry => entry.trim().replace(/^"(.*)"$/, '$1'))
    .filter(Boolean);

  for (const entry of pathEntries) {
    const candidate = pathMod.join(entry, nodeName);
    if (isFile(candidate)) {
      return { file: candidate, envOverride: null };
    }
  }

  // Fall back to process.execPath; set ELECTRON_RUN_AS_NODE=1 when hosted in Electron/VS Code
  const isElectron = Boolean(process.versions && process.versions.electron);
  return {
    file: process.execPath,
    envOverride: isElectron ? { ELECTRON_RUN_AS_NODE: '1' } : null
  };
}

/**
 * Build a safe execFile invocation descriptor for native binaries, `.js` scripts,
 * and Windows `.cmd`/`.bat` shims without allowing shell injection.
 * @param {string} binPath
 * @param {string[]} args
 * @param {{ platform?: string, env?: NodeJS.ProcessEnv, nodePath?: string, existsSync?: (p: string) => boolean }} [options]
 * @returns {{ file: string, args: string[], options: object }}
 */
function buildExecInvocation(binPath, args, options = {}) {
  if (!Array.isArray(args) || args.some(a => typeof a !== 'string')) {
    throw new Error('Command arguments must be an array of strings');
  }
  const platform = options.platform || process.platform;
  const env = options.env || process.env;
  const isWin = platform === 'win32';

  if (/\.js$/i.test(binPath)) {
    const nodeExec = resolveNodeExecutable(options);
    const execOptions = { windowsHide: true };
    if (nodeExec.envOverride) {
      execOptions.env = { ...env, ...nodeExec.envOverride };
    }
    return {
      file: nodeExec.file,
      args: [binPath, ...args],
      options: execOptions
    };
  }

  if (isWin && /\.(cmd|bat)$/i.test(binPath)) {
    if (CMD_META_RE.test(binPath)) {
      throw new Error('Refusing to execute .cmd/.bat shim with unsafe path characters');
    }
    for (const arg of args) {
      if (CMD_META_RE.test(arg)) {
        throw new Error('Refusing to pass unsafe shell metacharacters to .cmd/.bat shim');
      }
    }
    const quotedParts = [binPath, ...args].map(part => `"${part}"`);
    const cmdLine = `"${quotedParts.join(' ')}"`;
    const comSpec = (env.ComSpec && env.ComSpec.trim()) || 'cmd.exe';
    return {
      file: comSpec,
      args: ['/d', '/s', '/c', cmdLine],
      options: {
        windowsHide: true,
        windowsVerbatimArguments: true
      }
    };
  }

  return {
    file: binPath,
    args,
    options: { windowsHide: true }
  };
}

/**
 * Format a safe terminal command line for the resolved tokshift binary.
 * @param {string} binPath
 * @param {string[]} [args]
 * @param {{ platform?: string, shell?: string }} [options]
 * @returns {string}
 */
function formatTerminalCommand(binPath, args = [], options = {}) {
  const platform = options.platform || process.platform;
  const isWin = platform === 'win32';
  const shell = options.shell || '';
  const isPowerShell = isWin && /pwsh|powershell/i.test(shell);
  const safeArgs = Array.isArray(args) ? args : [];

  if (!binPath || binPath === 'tokshift') {
    return ['tokshift', ...safeArgs].join(' ');
  }

  const formatSingleArg = (value) => {
    if (SAFE_UNQUOTED_BIN_RE.test(value)) return value;
    if (isPowerShell) return `'${value.replace(/'/g, "''")}'`;
    if (isWin) return `"${value.replace(/"/g, '""')}"`;
    return `'${value.replace(/'/g, "'\\''")}'`;
  };

  const formattedArgs = safeArgs.map(formatSingleArg);

  if (/\.js$/i.test(binPath)) {
    const quotedScript = formatSingleArg(binPath);
    return ['node', quotedScript, ...formattedArgs].join(' ');
  }

  if (SAFE_UNQUOTED_BIN_RE.test(binPath)) {
    return [binPath, ...formattedArgs].join(' ');
  }

  if (isPowerShell) {
    return [`& '${binPath.replace(/'/g, "''")}'`, ...formattedArgs].join(' ');
  }
  if (isWin) {
    return [`"${binPath.replace(/"/g, '""')}"`, ...formattedArgs].join(' ');
  }
  return [`'${binPath.replace(/'/g, "'\\''")}'`, ...formattedArgs].join(' ');
}

module.exports = {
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
};
