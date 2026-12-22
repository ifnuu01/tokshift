import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT_DIR, 'npm', 'tokshift', 'bin', 'cli.js');
const PACKAGE_SCRIPT = path.join(ROOT_DIR, 'scripts', 'package-npm.mjs');

const require = createRequire(import.meta.url);
const { PLATFORM_PACKAGES, isLinuxMusl, resolvePlatformPackage, resolveBinaryPath } = require(CLI_PATH);

test('platform resolution table maps all 5 supported targets', () => {
  const cases = [
    ['win32', 'x64', 'tokshift-win32-x64', 'bin/tokshift.exe'],
    ['darwin', 'arm64', 'tokshift-darwin-arm64', 'bin/tokshift'],
    ['darwin', 'x64', 'tokshift-darwin-x64', 'bin/tokshift'],
    ['linux', 'x64', 'tokshift-linux-x64-gnu', 'bin/tokshift'],
    ['linux', 'arm64', 'tokshift-linux-arm64-gnu', 'bin/tokshift'],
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

  const result = resolveBinaryPath('linux', 'x64', alwaysThrow, neverExists, () => false);
  assert.equal(result.path, undefined);
  assert.match(result.error, /missing optional platform package "tokshift-linux-x64-gnu"/i);
  assert.match(result.error, /--no-optional/);
});

test('isLinuxMusl detects missing glibcVersionRuntime only on linux', () => {
  assert.equal(isLinuxMusl('linux', () => ({ header: {} })), true);
  assert.equal(isLinuxMusl('linux', () => ({ header: { glibcVersionRuntime: '' } })), true);
  assert.equal(isLinuxMusl('linux', () => ({ header: { glibcVersionRuntime: '2.39' } })), false);
  assert.equal(isLinuxMusl('win32', () => ({ header: {} })), false);
  assert.equal(isLinuxMusl('darwin', () => ({ header: {} })), false);
  assert.equal(isLinuxMusl('linux', () => { throw new Error('report unavailable'); }), false);
  assert.equal(isLinuxMusl('linux', () => null), false);
  assert.equal(isLinuxMusl('linux', () => ({})), false);
});

test('linux musl missing optional dependency reports unsupported musl instead of --no-optional', () => {
  const alwaysThrow = () => {
    const err = new Error('Cannot find module');
    err.code = 'MODULE_NOT_FOUND';
    throw err;
  };
  const neverExists = () => false;

  const result = resolveBinaryPath('linux', 'x64', alwaysThrow, neverExists, () => true);
  assert.equal(result.path, undefined);
  assert.match(result.error, /musl/i);
  assert.match(result.error, /glibc/i);
  assert.match(result.error, /cargo install --path \./);
  assert.doesNotMatch(result.error, /--no-optional/);
});

test('all 6 npm package manifests declare matching repository metadata and zero scripts', () => {
  const expectedUrl = 'git+https://github.com/ifnuu01/tokshift.git';
  const packages = ['tokshift', ...Object.values(PLATFORM_PACKAGES).map((entry) => entry.pkg)];
  assert.equal(packages.length, 6);

  for (const pkgName of packages) {
    const manifestPath = path.join(ROOT_DIR, 'npm', pkgName, 'package.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    assert.deepEqual(manifest.repository, {
      type: 'git',
      url: expectedUrl,
      directory: `npm/${pkgName}`,
    });
    assert.equal(manifest.scripts, undefined);
  }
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
    assert.match(caught.stderr, /missing optional platform package|unsupported platform|musl/i);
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
