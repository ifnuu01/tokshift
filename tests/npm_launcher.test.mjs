import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT_DIR, 'npm', 'agy-switch', 'bin', 'cli.js');
const PACKAGE_SCRIPT = path.join(ROOT_DIR, 'scripts', 'package-npm.mjs');

const require = createRequire(import.meta.url);
const { PLATFORM_PACKAGES, resolvePlatformPackage, resolveBinaryPath } = require(CLI_PATH);

test('platform resolution table maps all 5 supported targets', () => {
  const cases = [
    ['win32', 'x64', 'agy-switch-win32-x64', 'bin/agy-switch.exe'],
    ['darwin', 'arm64', 'agy-switch-darwin-arm64', 'bin/agy-switch'],
    ['darwin', 'x64', 'agy-switch-darwin-x64', 'bin/agy-switch'],
    ['linux', 'x64', 'agy-switch-linux-x64-gnu', 'bin/agy-switch'],
    ['linux', 'arm64', 'agy-switch-linux-arm64-gnu', 'bin/agy-switch'],
  ];

  assert.equal(Object.keys(PLATFORM_PACKAGES).length, cases.length);
  for (const [platform, arch, expectedPkg, expectedBin] of cases) {
    const entry = resolvePlatformPackage(platform, arch);
    assert.deepEqual(entry, { pkg: expectedPkg, bin: expectedBin });
  }
});

test('unsupported platform returns null and actionable error', () => {
  assert.equal(resolvePlatformPackage('freebsd', 'x64'), null);
  assert.equal(resolvePlatformPackage('constructor', 'toString'), null);
  const result = resolveBinaryPath('freebsd', 'x64');
  assert.equal(result.path, undefined);
  assert.match(result.error, /unsupported platform "freebsd-x64"/i);
  assert.match(result.error, /Supported targets:/);
});

test('prototype property keys are rejected by resolvePlatformPackage', () => {
  assert.equal(resolvePlatformPackage('__proto__', 'valueOf'), null);
  assert.equal(resolvePlatformPackage('hasOwnProperty', 'x64'), null);
});

test('missing optional dependency returns actionable error without throwing', () => {
  const alwaysThrow = () => {
    const err = new Error('Cannot find module');
    err.code = 'MODULE_NOT_FOUND';
    throw err;
  };
  const neverExists = () => false;

  const result = resolveBinaryPath('linux', 'x64', alwaysThrow, neverExists);
  assert.equal(result.path, undefined);
  assert.match(result.error, /missing optional platform package "agy-switch-linux-x64-gnu"/i);
  assert.match(result.error, /--no-optional/);
});

test('cli.js exits with code 1 and helpful stderr when optional package is missing', () => {
  let caught = null;
  try {
    execFileSync(process.execPath, [CLI_PATH, '--version'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    caught = err;
  }

  // Only assert missing-dep behavior when binary isn't currently staged locally.
  if (caught) {
    assert.equal(caught.status, 1);
    assert.match(caught.stderr, /missing optional platform package|unsupported platform/i);
  }
});

test('scripts/package-npm.mjs --check-versions succeeds cleanly', () => {
  const output = execFileSync(process.execPath, [PACKAGE_SCRIPT, '--check-versions'], {
    cwd: ROOT_DIR,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  assert.match(output, /^OK: all 6 npm package\.json files/m);
});
