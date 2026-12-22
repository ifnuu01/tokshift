#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CARGO_TOML = path.join(ROOT_DIR, 'Cargo.toml');
const NPM_DIR = path.join(ROOT_DIR, 'npm');

const ROOT_PKG = 'tokshift';
const EXPECTED_REPO_TYPE = 'git';
const EXPECTED_REPO_URL = 'git+https://github.com/ifnuu01/tokshift.git';

const TARGET_MAP = {
  'x86_64-pc-windows-msvc': { pkg: 'tokshift-win32-x64', bin: 'tokshift.exe', posixExec: false },
  'aarch64-apple-darwin': { pkg: 'tokshift-darwin-arm64', bin: 'tokshift', posixExec: true },
  'x86_64-apple-darwin': { pkg: 'tokshift-darwin-x64', bin: 'tokshift', posixExec: true },
  'x86_64-unknown-linux-gnu': { pkg: 'tokshift-linux-x64-gnu', bin: 'tokshift', posixExec: true },
  'aarch64-unknown-linux-gnu': { pkg: 'tokshift-linux-arm64-gnu', bin: 'tokshift', posixExec: true },
};

function readCargoVersion() {
  const content = fs.readFileSync(CARGO_TOML, 'utf8');
  const pkgSection = content.split(/^\[/m).find((s) => s.startsWith('package]'));
  if (!pkgSection) {
    throw new Error(`Could not find [package] section in ${CARGO_TOML}`);
  }
  const match = pkgSection.match(/^version\s*=\s*"([^"]+)"/m);
  if (!match) {
    throw new Error(`Could not find version field in [package] section of ${CARGO_TOML}`);
  }
  return match[1];
}

function readPackageJson(pkgDirName) {
  const filePath = path.join(NPM_DIR, pkgDirName, 'package.json');
  const data = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  return { filePath, data };
}

function checkVersions() {
  const expected = readCargoVersion();
  const mismatches = [];
  const allPackages = [ROOT_PKG, ...Object.values(TARGET_MAP).map((t) => t.pkg)];

  for (const pkgName of allPackages) {
    const { filePath, data } = readPackageJson(pkgName);
    const relPath = path.relative(ROOT_DIR, filePath);
    if (data.version !== expected) {
      mismatches.push(`${relPath}: version "${data.version}" !== Cargo.toml "${expected}"`);
    }
    if (
      data.scripts != null &&
      (typeof data.scripts !== 'object' ||
        Array.isArray(data.scripts) ||
        Object.keys(data.scripts).length > 0)
    ) {
      mismatches.push(`${relPath}: forbidden "scripts" entries detected`);
    }
    const repo = data.repository;
    const expectedDirectory = `npm/${pkgName}`;
    if (!repo || typeof repo !== 'object' || Array.isArray(repo)) {
      mismatches.push(`${relPath}: missing or invalid "repository" object`);
    } else {
      if (repo.type !== EXPECTED_REPO_TYPE) {
        mismatches.push(`${relPath}: repository.type "${repo.type}" !== "${EXPECTED_REPO_TYPE}"`);
      }
      if (repo.url !== EXPECTED_REPO_URL) {
        mismatches.push(`${relPath}: repository.url "${repo.url}" !== "${EXPECTED_REPO_URL}"`);
      }
      if (repo.directory !== expectedDirectory) {
        mismatches.push(`${relPath}: repository.directory "${repo.directory}" !== "${expectedDirectory}"`);
      }
    }
  }

  const { filePath: rootPath, data: rootData } = readPackageJson(ROOT_PKG);
  const relRoot = path.relative(ROOT_DIR, rootPath);
  const optDeps = rootData.optionalDependencies ?? {};
  for (const { pkg } of Object.values(TARGET_MAP)) {
    if (optDeps[pkg] !== expected) {
      mismatches.push(`${relRoot}: optionalDependencies["${pkg}"] is "${optDeps[pkg]}" !== "${expected}"`);
    }
  }

  if (mismatches.length > 0) {
    console.error(`Version check failed (Cargo.toml version = ${expected}):`);
    for (const msg of mismatches) {
      console.error(`  - ${msg}`);
    }
    process.exit(1);
  }

  console.log(`OK: all ${allPackages.length} npm package.json files, repository metadata, and optionalDependencies match Cargo.toml (${expected}).`);
}

function stageBinary(target, explicitBinPath) {
  if (!Object.hasOwn(TARGET_MAP, target)) {
    console.error(`Unknown target "${target}". Supported targets:\n  ${Object.keys(TARGET_MAP).join('\n  ')}`);
    process.exit(1);
  }
  const entry = TARGET_MAP[target];

  const sourcePath = explicitBinPath
    ? path.resolve(explicitBinPath)
    : path.join(ROOT_DIR, 'target', target, 'release', entry.bin);

  if (!fs.existsSync(sourcePath)) {
    console.error(`Source binary not found: ${sourcePath}`);
    process.exit(1);
  }

  const destDir = path.join(NPM_DIR, entry.pkg, 'bin');
  const destPath = path.join(destDir, entry.bin);
  fs.mkdirSync(destDir, { recursive: true });
  fs.copyFileSync(sourcePath, destPath);

  if (entry.posixExec && process.platform !== 'win32') {
    fs.chmodSync(destPath, 0o755);
  }

  console.log(`Staged ${path.relative(ROOT_DIR, destPath)} from ${path.relative(ROOT_DIR, sourcePath)}`);
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes('--check-versions')) {
    checkVersions();
    return;
  }

  const stageIdx = args.indexOf('--stage');
  if (stageIdx !== -1) {
    const target = args[stageIdx + 1];
    if (!target) {
      console.error('Usage: node scripts/package-npm.mjs --stage <target> [--bin <path>]');
      process.exit(1);
    }
    const binIdx = args.indexOf('--bin');
    const explicitBin = binIdx !== -1 ? args[binIdx + 1] : undefined;
    if (binIdx !== -1 && !explicitBin) {
      console.error('Error: --bin requires a path argument.');
      process.exit(1);
    }
    stageBinary(target, explicitBin);
    return;
  }

  console.error('Usage:');
  console.error('  node scripts/package-npm.mjs --check-versions');
  console.error('  node scripts/package-npm.mjs --stage <target> [--bin <path>]');
  process.exit(1);
}

main();
