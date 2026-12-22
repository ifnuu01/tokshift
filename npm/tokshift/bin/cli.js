#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');

const PLATFORM_PACKAGES = {
  'win32-x64': { pkg: 'tokshift-win32-x64', bin: 'bin/tokshift.exe' },
  'darwin-arm64': { pkg: 'tokshift-darwin-arm64', bin: 'bin/tokshift' },
  'darwin-x64': { pkg: 'tokshift-darwin-x64', bin: 'bin/tokshift' },
  'linux-x64': { pkg: 'tokshift-linux-x64-gnu', bin: 'bin/tokshift' },
  'linux-arm64': { pkg: 'tokshift-linux-arm64-gnu', bin: 'bin/tokshift' },
};

function isLinuxMusl(
  platform = process.platform,
  reportFn = process.platform === 'linux' ? () => process.report?.getReport?.() : null,
) {
  if (platform !== 'linux' || typeof reportFn !== 'function') {
    return false;
  }
  try {
    const report = reportFn();
    if (!report || typeof report !== 'object' || !report.header || typeof report.header !== 'object') {
      return false;
    }
    return !report.header.glibcVersionRuntime;
  } catch {
    return false;
  }
}

function resolvePlatformPackage(platform = process.platform, arch = process.arch) {
  const key = `${platform}-${arch}`;
  return Object.hasOwn(PLATFORM_PACKAGES, key) ? PLATFORM_PACKAGES[key] : null;
}

function resolveBinaryPath(
  platform = process.platform,
  arch = process.arch,
  resolveFn = require.resolve,
  existsFn = fs.existsSync,
  muslCheckFn = () => isLinuxMusl(platform),
) {
  const entry = resolvePlatformPackage(platform, arch);
  if (!entry) {
    const supported = Object.keys(PLATFORM_PACKAGES).join(', ');
    return {
      error:
        `tokshift: unsupported platform "${platform}-${arch}".\n` +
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
    if (platform === 'linux' && muslCheckFn()) {
      return {
        error:
          `tokshift: unsupported Linux libc (musl) on ${platform}-${arch}.\n` +
          'Prebuilt Linux binaries currently require glibc (e.g. Debian, Ubuntu, Fedora).\n' +
          'You can still build from source with Rust: cargo install --path .',
      };
    }
    return {
      error:
        `tokshift: missing optional platform package "${entry.pkg}" for ${platform}-${arch}.\n` +
        'If you installed with --no-optional or --omit=optional, reinstall without those flags:\n' +
        '  npm install -g tokshift',
    };
  }
}

function main() {
  const resolved = resolveBinaryPath();
  if (resolved.error) {
    process.stderr.write(`${resolved.error}\n`);
    process.exit(1);
  }

  const ignoreSigint = () => {};
  process.on('SIGINT', ignoreSigint);

  const child = spawn(resolved.path, process.argv.slice(2), { stdio: 'inherit' });

  child.on('error', (err) => {
    process.off('SIGINT', ignoreSigint);
    const muslHint =
      err.code === 'ENOENT' && isLinuxMusl()
        ? '\nNote: prebuilt Linux binaries require glibc; musl environments must build from source (cargo install --path .).'
        : '';
    process.stderr.write(`tokshift: failed to launch binary (${resolved.path}): ${err.message}${muslHint}\n`);
    process.exit(1);
  });

  child.on('exit', (code, signal) => {
    process.off('SIGINT', ignoreSigint);
    if (signal) {
      process.kill(process.pid, signal);
      return;
    }
    process.exit(code ?? 1);
  });
}

if (require.main === module) {
  main();
}

module.exports = { PLATFORM_PACKAGES, isLinuxMusl, resolvePlatformPackage, resolveBinaryPath };
