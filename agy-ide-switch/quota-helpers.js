const fs = require('fs');
const path = require('path');
const os = require('os');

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
 * Extract Gemini quota percentage from AccountQuota object
 * @param {object|null} quota
 * @returns {number|null}
 */
function getGeminiPercentage(quota) {
  if (!quota || typeof quota !== 'object') return null;

  if (typeof quota.gemini_5h === 'number') {
    return quota.gemini_5h;
  }
  if (typeof quota.gemini === 'number') {
    return quota.gemini;
  }
  if (typeof quota.gemini_weekly === 'number') {
    return quota.gemini_weekly;
  }

  // Search inside groups
  if (Array.isArray(quota.groups)) {
    const geminiGroup = quota.groups.find(g => g && g.name && /gemini/i.test(g.name));
    if (geminiGroup && Array.isArray(geminiGroup.buckets) && geminiGroup.buckets.length > 0) {
      const b5h = geminiGroup.buckets.find(b => (b.window && /5h/i.test(b.window)) || (b.id && /5h/i.test(b.id)));
      if (b5h && typeof b5h.percentage === 'number') {
        return b5h.percentage;
      }
      if (b5h && typeof b5h.remaining_fraction === 'number') {
        return Math.round(b5h.remaining_fraction * 1000) / 10;
      }
      const first = geminiGroup.buckets[0];
      if (typeof first.percentage === 'number') return first.percentage;
      if (typeof first.remaining_fraction === 'number') return Math.round(first.remaining_fraction * 1000) / 10;
    }
  }

  if (typeof quota.lowest_limit === 'number') {
    return quota.lowest_limit;
  }

  return null;
}

/**
 * Extract lowest limit percentage across all quota buckets
 * @param {object|null} quota
 * @returns {number|null}
 */
function getLowestLimit(quota) {
  if (!quota || typeof quota !== 'object') return null;
  if (typeof quota.lowest_limit === 'number') {
    return quota.lowest_limit;
  }
  return getGeminiPercentage(quota);
}

/**
 * Format status bar text according to TICKET-06 specification:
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
 * Determine status bar theme color identifier based on quota limit
 * - Red (statusBarItem.errorForeground) if <= 10%
 * - Yellow (statusBarItem.warningForeground) if <= 30%
 * - Default prominent color otherwise
 * @param {number|null} limit
 * @returns {string}
 */
function getStatusBarThemeColor(limit) {
  if (limit === null || limit === undefined || isNaN(limit)) {
    return 'statusBarItem.prominentForeground';
  }
  if (limit <= 10) {
    return 'statusBarItem.errorForeground';
  }
  if (limit <= 30) {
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
    if (typeof quota.lowest_limit === 'number') {
      lines.push(`• Lowest Active Limit: ${quota.lowest_limit.toFixed(1)}%`);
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
 * Load quota cache map from disk
 * @param {string} [customPath]
 * @returns {Record<string, object>}
 */
function loadQuotaCacheFromDisk(customPath) {
  try {
    const home = os.homedir();
    const cachePath = customPath || path.join(home, '.gemini', 'antigravity-cli', 'quota_cache.json');
    if (!fs.existsSync(cachePath)) {
      return {};
    }
    const raw = fs.readFileSync(cachePath, 'utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') {
      return {};
    }

    const result = {};

    function addEntry(k, v) {
      if (!v || typeof v !== 'object') return;
      if (v.email || typeof v.gemini_5h === 'number' || typeof v.lowest_limit === 'number') {
        const key = (v.email || k).toLowerCase().trim();
        if (key) {
          result[key] = v;
        }
      }
    }

    // Direct keys at root
    for (const [k, v] of Object.entries(parsed)) {
      if (k !== 'accounts' && k !== 'entries') {
        addEntry(k, v);
      }
    }

    // Wrapped in accounts object
    if (parsed.accounts && typeof parsed.accounts === 'object') {
      for (const [k, v] of Object.entries(parsed.accounts)) {
        addEntry(k, v);
      }
    }

    // Wrapped in entries object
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
 * @returns {object} QuickPick item object
 */
function formatQuickPickItem(acc, isActive, quota) {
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
    if (lowestLimit !== null && lowestLimit <= 10) {
      quotaTag += ' ⚠️ Critical';
    } else if (lowestLimit !== null && lowestLimit <= 30) {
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
    if (typeof quota.gemini_5h === 'number') {
      details.push(`Gemini 5h: ${quota.gemini_5h.toFixed(1)}%`);
    }
    if (typeof quota.gemini_weekly === 'number') {
      details.push(`Weekly: ${quota.gemini_weekly.toFixed(1)}%`);
    }
    if (typeof quota.claude_5h === 'number' && quota.claude_5h < 100) {
      details.push(`Claude: ${quota.claude_5h.toFixed(1)}%`);
    }
    if (typeof quota.lowest_limit === 'number') {
      details.push(`Lowest: ${quota.lowest_limit.toFixed(1)}%`);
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

/**
 * Locate the agy-switch binary
 * @param {string} [baseDir]
 * @returns {string}
 */
function getBinaryPath(baseDir) {
  const dir = baseDir || __dirname;

  // 1. Prefer binary built in workspace root if present
  const wsPath = path.join(dir, '..', 'agy-switch.exe');
  if (fs.existsSync(wsPath)) {
    return wsPath;
  }

  // 2. Check standard installation path in %LOCALAPPDATA%\agy\bin
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const standardPath = path.join(localAppData, 'agy', 'bin', 'agy-switch.exe');
  if (fs.existsSync(standardPath)) {
    return standardPath;
  }

  // 3. Fallback to PATH lookup
  return 'agy-switch';
}

module.exports = {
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
};
