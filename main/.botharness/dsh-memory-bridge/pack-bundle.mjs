#!/usr/bin/env node
/**
 * Zero-dependency standalone tarball packager for `dsh-memory-bridge`.
 *
 * Traces the exact transitive runtime ESM closure from the 7 bundle entrypoints,
 * enforces fail-closed dependency/hygiene checks, stages a self-contained package
 * layout in a temp directory, writes deterministic `bundle-manifest.json`, and
 * invokes `npm-cli.js pack` (no shell).
 */

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BUNDLE_DIR = HERE;
const BOTHARNESS_ROOT = path.resolve(BUNDLE_DIR, '..');

const ROOT_ENTRYPOINTS = [
  'index.mjs',
  'recall.mjs',
  'capture.mjs',
  'reflection.mjs',
  'tools.mjs',
  'recallplan.mjs',
  'cli.mjs',
];

const FORBIDDEN_PATH_PATTERNS = [
  /\.memory-experiments\//i,
  /(?:^|\/)test\//i,
  /(?:^|\/)runtime\//i,
  /asar-dump/i,
];

const SPECIFIER_RE = /(?:^|\r?\n)\s*(?:import|export)\s+(?:\{[\s\S]*?\}|\*\s+as\s+[A-Za-z0-9_$]+|[^'"\r\n;]*?)\s+from\s+['"]([^'"]+)['"]|(?:^|\r?\n)\s*import\s+['"]([^'"]+)['"]|(?<![A-Za-z0-9_$.])import\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
const ASSET_URL_RE = /new\s+URL\(\s*['"](\.[^'"]+\.(?:json|ya?ml))['"]\s*,\s*import\.meta\.url\s*\)/g;

const sha256Bytes = (buf) => createHash('sha256').update(buf).digest('hex');

function normalizeSlashes(p) {
  return p.replaceAll('\\', '/');
}

function assertCleanRelPath(relPosix) {
  if (relPosix.startsWith('..') || path.isAbsolute(relPosix)) {
    throw new Error(`pack-bundle: path escapes .botharness root: "${relPosix}"`);
  }
  for (const pat of FORBIDDEN_PATH_PATTERNS) {
    if (pat.test(relPosix)) {
      throw new Error(`pack-bundle: forbidden path in runtime closure: "${relPosix}" (matched ${pat})`);
    }
  }
}

export function traceRuntimeClosure({ bundleDir = BUNDLE_DIR, botharnessRoot = BOTHARNESS_ROOT } = {}) {
  const seen = new Set();
  const externals = [];
  const rootFiles = new Set(ROOT_ENTRYPOINTS.map((f) => normalizeSlashes(path.join(path.basename(bundleDir), f))));

  function walk(absFile) {
    const relFromRoot = normalizeSlashes(path.relative(botharnessRoot, absFile));
    assertCleanRelPath(relFromRoot);
    if (seen.has(relFromRoot)) return;
    if (!existsSync(absFile)) {
      throw new Error(`pack-bundle: missing imported module "${relFromRoot}" (${absFile})`);
    }
    seen.add(relFromRoot);

    const src = readFileSync(absFile, 'utf8');
    const re = new RegExp(SPECIFIER_RE.source, 'g');
    let m;
    while ((m = re.exec(src)) !== null) {
      const spec = m[1] || m[2] || m[3];
      if (!spec || spec.startsWith('node:')) continue;
      if (spec.startsWith('.')) {
        const nextAbs = path.resolve(path.dirname(absFile), spec);
        walk(nextAbs);
      } else {
        externals.push({ from: relFromRoot, specifier: spec });
      }
    }

    const assetRe = new RegExp(ASSET_URL_RE.source, 'g');
    let am;
    while ((am = assetRe.exec(src)) !== null) {
      const assetSpec = am[1];
      const assetAbs = path.resolve(path.dirname(absFile), assetSpec);
      const assetRel = normalizeSlashes(path.relative(botharnessRoot, assetAbs));
      assertCleanRelPath(assetRel);
      if (!existsSync(assetAbs)) {
        throw new Error(`pack-bundle: missing static asset "${assetRel}" referenced by "${relFromRoot}"`);
      }
      seen.add(assetRel);
    }
  }

  for (const entry of ROOT_ENTRYPOINTS) {
    walk(path.join(bundleDir, entry));
  }

  if (externals.length > 0) {
    const detail = externals.map((e) => `${e.specifier} (from ${e.from})`).join(', ');
    throw new Error(`pack-bundle: external non-node dependencies forbidden: ${detail}`);
  }

  const siblingFiles = [...seen]
    .filter((rel) => !rootFiles.has(rel))
    .sort();

  for (const rel of siblingFiles) {
    if (!rel.startsWith('memory-')) {
      throw new Error(`pack-bundle: unexpected non-memory-* dependency in closure: "${rel}"`);
    }
  }

  return { rootEntrypoints: [...ROOT_ENTRYPOINTS], siblingFiles };
}

function resolveNpmCliJs() {
  const nodeDir = path.dirname(process.execPath);
  const candidates = [
    path.join(nodeDir, 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    path.resolve(nodeDir, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  throw new Error(`pack-bundle: unable to locate npm-cli.js (tried: ${candidates.join(', ')})`);
}

function rewriteRootWrapper(src, filename) {
  const rewritten = src
    .replaceAll("'../memory-", "'./packages/memory-")
    .replaceAll('"../memory-', '"./packages/memory-');
  const re = new RegExp(SPECIFIER_RE.source, 'g');
  let m;
  while ((m = re.exec(rewritten)) !== null) {
    const spec = m[1] || m[2] || m[3];
    if (spec && spec.includes('..')) {
      throw new Error(`pack-bundle: unresolved parent import "${spec}" remained in root wrapper ${filename}`);
    }
  }
  return rewritten;
}

export function buildStandaloneBundle({
  bundleDir = BUNDLE_DIR,
  botharnessRoot = BOTHARNESS_ROOT,
  outDir = path.join(bundleDir, 'dist'),
} = {}) {
  const absOutDir = path.resolve(outDir);
  mkdirSync(absOutDir, { recursive: true });

  const pkg = JSON.parse(readFileSync(path.join(bundleDir, 'package.json'), 'utf8'));
  const { rootEntrypoints, siblingFiles } = traceRuntimeClosure({ bundleDir, botharnessRoot });
  const npmCliJs = resolveNpmCliJs();

  const stageDir = mkdtempSync(path.join(os.tmpdir(), 'mb-bundle-stage-'));
  try {
    const stagedRecords = [];
    const recordFile = (relPosix, buf) => {
      stagedRecords.push({
        path: relPosix,
        bytes: buf.length,
        sha256: sha256Bytes(buf),
      });
    };

    // 1. Copy root wrappers with rewritten imports into ./packages/memory-*
    for (const file of rootEntrypoints) {
      const orig = readFileSync(path.join(bundleDir, file), 'utf8');
      const updated = rewriteRootWrapper(orig, file);
      const buf = Buffer.from(updated, 'utf8');
      writeFileSync(path.join(stageDir, file), buf);
      recordFile(file, buf);
    }

    // 2. Copy static metadata files
    const repoRoot = path.resolve(botharnessRoot, '../..');
    const metadata = {
      'cordis.patch.yml': bundleDir,
      'README.md': bundleDir,
      'LICENSE': repoRoot,
      'THIRD_PARTY_NOTICES.md': repoRoot,
      'PRIVACY.md': repoRoot,
    };
    for (const [staticFile, sourceDir] of Object.entries(metadata)) {
      const srcPath = path.join(sourceDir, staticFile);
      const dstPath = path.join(stageDir, staticFile);
      copyFileSync(srcPath, dstPath);
      recordFile(staticFile, readFileSync(dstPath));
    }

    // 3. Copy traced sibling memory-* modules verbatim under ./packages/<relPath>
    for (const rel of siblingFiles) {
      const srcPath = path.join(botharnessRoot, rel);
      const dstRel = `packages/${rel}`;
      const dstPath = path.join(stageDir, dstRel);
      mkdirSync(path.dirname(dstPath), { recursive: true });
      copyFileSync(srcPath, dstPath);
      recordFile(dstRel, readFileSync(dstPath));
    }

    // 4. Write staged package.json with strict files whitelist
    const stagePkg = {
      name: pkg.name,
      version: pkg.version,
      license: pkg.license,
      private: true,
      type: pkg.type,
      description: pkg.description,
      main: pkg.main,
      bin: pkg.bin,
      exports: pkg.exports,
      files: [
        ...ROOT_ENTRYPOINTS,
        ...Object.keys(metadata),
        'bundle-manifest.json',
        'packages/**',
      ],
      engines: pkg.engines,
      dsh: pkg.dsh,
    };
    const stagePkgBuf = Buffer.from(`${JSON.stringify(stagePkg, null, 2)}\n`, 'utf8');
    writeFileSync(path.join(stageDir, 'package.json'), stagePkgBuf);
    recordFile('package.json', stagePkgBuf);

    // 5. Write deterministic bundle-manifest.json
    stagedRecords.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    const manifest = {
      schema_version: 1,
      name: pkg.name,
      version: pkg.version,
      file_count: stagedRecords.length,
      files: stagedRecords,
    };
    const manifestBuf = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    writeFileSync(path.join(stageDir, 'bundle-manifest.json'), manifestBuf);
    const manifestSha256 = sha256Bytes(manifestBuf);

    // 6. Invoke npm-cli.js pack without shell
    const packProc = spawnSync(
      process.execPath,
      [npmCliJs, 'pack', '--pack-destination', absOutDir, '--json'],
      {
        cwd: stageDir,
        encoding: 'utf8',
        windowsHide: true,
        timeout: 60000,
      },
    );
    if (packProc.status !== 0) {
      throw new Error(`pack-bundle: npm pack failed (exit ${packProc.status}): ${packProc.stderr || packProc.stdout}`);
    }
    const packInfo = JSON.parse(packProc.stdout);
    const entry = Array.isArray(packInfo) ? packInfo[0] : packInfo;
    const tarballName = entry?.filename;
    if (!tarballName) {
      throw new Error(`pack-bundle: npm pack --json did not return filename: ${packProc.stdout}`);
    }
    const tarballPath = path.join(absOutDir, tarballName);
    const tarballBuf = readFileSync(tarballPath);

    return {
      ok: true,
      name: pkg.name,
      version: pkg.version,
      tarball_path: tarballPath,
      tarball_bytes: tarballBuf.length,
      tarball_sha256: sha256Bytes(tarballBuf),
      bundled_files_count: stagedRecords.length + 1,
      manifest_sha256: manifestSha256,
    };
  } finally {
    rmSync(stageDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

function main(argv) {
  let outDir = path.join(BUNDLE_DIR, 'dist');
  let json = false;
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok === '--json') {
      json = true;
    } else if (tok === '--out') {
      const val = argv[i + 1];
      if (!val || val.startsWith('--')) {
        process.stderr.write('error: --out requires a directory path\n');
        return 2;
      }
      outDir = path.resolve(val);
      i += 1;
    } else if (tok === '--help' || tok === '-h') {
      process.stdout.write('Usage: node pack-bundle.mjs [--out <dir>] [--json]\n');
      return 0;
    } else {
      process.stderr.write(`error: unexpected argument "${tok}"\n`);
      return 2;
    }
  }
  try {
    const res = buildStandaloneBundle({ outDir });
    if (json) {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      process.stdout.write(
        `packed ${res.name}@${res.version} -> ${res.tarball_path} (${res.tarball_bytes} bytes, ${res.bundled_files_count} files, sha256=${res.tarball_sha256})\n`,
      );
    }
    return 0;
  } catch (err) {
    process.stderr.write(`error: ${err.message}\n`);
    return 1;
  }
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  const resolved = path.resolve(process.argv[1]);
  if (pathToFileURL(resolved).href === import.meta.url) return true;
  try {
    return pathToFileURL(realpathSync(resolved)).href === import.meta.url;
  } catch {
    return false;
  }
})();

if (isMain) {
  process.exitCode = main(process.argv.slice(2));
}
