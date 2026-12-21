#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const PLATFORM_PACKAGES = {
  'win32-x64': { pkg: 'agy-switch-win32-x64', bin: 'bin/agy-switch.exe' },
  'darwin-arm64': { pkg: 'agy-switch-darwin-arm64', bin: 'bin/agy-switch' },
  'darwin-x64': { pkg: 'agy-switch-darwin-x64', bin: 'bin/agy-switch' },
  'linux-x64': { pkg: 'agy-switch-linux-x64-gnu', bin: 'bin/agy-switch' },
  'linux-arm64': { pkg: 'agy-switch-linux-arm64-gnu', bin: 'bin/agy-switch' },
};

function resolvePlatformPackage(platform = process.platform, arch = process.arch) {
  const key = `${platform}-${arch}`;
  return Object.hasOwn(PLATFORM_PACKAGES, key) ? PLATFORM_PACKAGES[key] : null;
}

function resolveBinaryPath(
  platform = process.platform,
  arch = process.arch,
  resolveFn = require.resolve,
  existsFn = fs.existsSync,
) {
  const entry = resolvePlatformPackage(platform, arch);
  if (!entry) {
    const supported = Object.keys(PLATFORM_PACKAGES).join(', ');
    return {
      error:
        `agy-switch: unsupported platform "${platform}-${arch}".\n` +
        `Supported targets: ${supported}.\n` +
        'You can still build from source with Rust: cargo install --path .',
    };
  }

  try {
    return { path: resolveFn(`${entry.pkg}/${entry.bin}`) };
  } catch {
    // Allow local checkout smoke tests after `scripts/package-npm.mjs --stage`.
    const localPath = path.resolve(__dirname, '..', '..', entry.pkg, entry.bin);
    if (existsFn(localPath)) {
      return { path: localPath };
    }
    return {
      error:
        `agy-switch: missing optional platform package "${entry.pkg}" for ${platform}-${arch}.\n` +
        'If you installed with --no-optional or --omit=optional, reinstall without those flags:\n' +
        '  npm install -g agy-switch',
    };
  }
}

function main() {
  const resolved = resolveBinaryPath();
  if (resolved.error) {
    process.stderr.write(`${resolved.error}\n`);
    process.exit(1);
  }

  const result = spawnSync(resolved.path, process.argv.slice(2), { stdio: 'inherit' });
  if (result.error) {
    process.stderr.write(`agy-switch: failed to launch binary (${resolved.path}): ${result.error.message}\n`);
    process.exit(1);
  }

  if (result.signal) {
    process.kill(process.pid, result.signal);
    return;
  }

  process.exit(result.status ?? 1);
}

if (require.main === module) {
  main();
}

module.exports = { PLATFORM_PACKAGES, resolvePlatformPackage, resolveBinaryPath };
