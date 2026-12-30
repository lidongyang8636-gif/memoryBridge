import { resolveDefaultDshRoot } from '../../memory-recallplan/pack.mjs';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { buildStandaloneBundle } from '../pack-bundle.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BUNDLE_DIR = path.resolve(HERE, '..');
const DSH_BIN = path.join(resolveDefaultDshRoot(), 'lib/bin.js');

const ALL_PLUGIN_ROWS = [
  ['memory-bridge-pilot', 'dsh-memory-bridge/recall'],
  ['memory-bridge-capture', 'dsh-memory-bridge/capture'],
  ['memory-bridge-tools', 'dsh-memory-bridge/tools'],
  ['memory-bridge-reflection', 'dsh-memory-bridge/reflection'],
  ['memory-bridge-recallplan', 'dsh-memory-bridge/recallplan'],
];

function buildChildEnv(extra = {}) {
  const nodeDir = path.dirname(process.execPath);
  const corepackShims = path.join(nodeDir, 'node_modules', 'corepack', 'shims');
  const existingPath = process.env.PATH ?? '';
  return {
    ...process.env,
    PATH: [nodeDir, corepackShims, existingPath].filter(Boolean).join(path.delimiter),
    ...extra,
  };
}

test('1. dsh-memory-bridge package.json declares valid dsh.bundle.patch, bin, and exports', async () => {
  const pkg = JSON.parse(await readFile(path.join(BUNDLE_DIR, 'package.json'), 'utf8'));
  assert.equal(pkg.name, 'dsh-memory-bridge');
  assert.equal(pkg.version, '0.4.0');
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.private, true);
  assert.equal(pkg.dsh?.manifestVersion, 1);
  assert.equal(pkg.dsh?.bundle?.patch, './cordis.patch.yml');
  assert(existsSync(path.resolve(BUNDLE_DIR, pkg.dsh.bundle.patch)));
  assert(existsSync(path.resolve(BUNDLE_DIR, pkg.main)));
  assert(pkg.bin.memory.startsWith('./'), `bin.memory must start with ./, got ${pkg.bin.memory}`);
  assert(existsSync(path.resolve(BUNDLE_DIR, pkg.bin.memory)));

  for (const [subpath, target] of Object.entries(pkg.exports)) {
    assert(target.startsWith('./'), `export ${subpath} must start with ./, got ${target}`);
    const abs = path.resolve(BUNDLE_DIR, target);
    assert(existsSync(abs), `export ${subpath} target missing: ${abs}`);
    const mod = await import(pathToFileURL(abs).href);
    assert(mod && typeof mod === 'object');
  }
});

test('2. bundle entrypoints re-export all 5 plugin name/inject/apply contracts cleanly', async () => {
  const recall = await import(pathToFileURL(path.join(BUNDLE_DIR, 'recall.mjs')).href);
  const capture = await import(pathToFileURL(path.join(BUNDLE_DIR, 'capture.mjs')).href);
  const tools = await import(pathToFileURL(path.join(BUNDLE_DIR, 'tools.mjs')).href);
  const reflection = await import(pathToFileURL(path.join(BUNDLE_DIR, 'reflection.mjs')).href);
  const recallplan = await import(pathToFileURL(path.join(BUNDLE_DIR, 'recallplan.mjs')).href);
  const root = await import(pathToFileURL(path.join(BUNDLE_DIR, 'index.mjs')).href);

  assert.equal(recall.name, 'memory-bridge-pilot');
  assert.equal(typeof recall.apply, 'function');
  assert.equal(capture.name, 'memory-bridge-capture');
  assert.equal(typeof capture.apply, 'function');
  assert.equal(tools.name, 'memory-bridge-tools');
  assert.deepEqual(tools.inject, ['tools']);
  assert.equal(typeof tools.apply, 'function');
  assert.equal(reflection.name, 'memory-reflection');
  assert.equal(typeof reflection.apply, 'function');
  assert.equal(recallplan.name, 'recallplan-mount');
  assert.deepEqual(recallplan.inject, ['agents', 'llm', 'systemPrompt', 'sessions']);
  assert.equal(typeof recallplan.apply, 'function');
  assert.equal(typeof root.runMemoryCli, 'function');
  assert.equal(typeof root.runRecallPlanCli, 'function');
});

test('3. cordis.patch.yml disables all 5 plugin rows by default and references declared exports', async () => {
  const pkg = JSON.parse(await readFile(path.join(BUNDLE_DIR, 'package.json'), 'utf8'));
  const patchText = await readFile(path.join(BUNDLE_DIR, 'cordis.patch.yml'), 'utf8');
  for (const [id, name] of ALL_PLUGIN_ROWS) {
    const subpath = `./${name.slice('dsh-memory-bridge/'.length)}`;
    assert(Object.hasOwn(pkg.exports, subpath), `missing export ${subpath}`);
    const blockRe = new RegExp(`id:\\s*${id}\\b[\\s\\S]{0,120}?name:\\s*${name}\\b[\\s\\S]{0,80}?disabled:\\s*true`, 'm');
    assert(blockRe.test(patchText), `expected disabled default row for ${id} -> ${name}`);
  }
});

test('4. real DSH CLI --dump-config parses cordis.patch.yml with all 5 rows disabled', () => {
  const patchPath = path.join(BUNDLE_DIR, 'cordis.patch.yml');
  const proc = spawnSync(process.execPath, [DSH_BIN, '--profile', 'headless', '--patch', patchPath, '--dump-config'], {
    encoding: 'utf8',
    windowsHide: true,
    timeout: 60000,
    maxBuffer: 16 * 1024 * 1024,
  });
  assert.equal(proc.status, 0, `dsh --dump-config failed: ${proc.stderr}`);
  const out = proc.stdout ?? '';
  for (const [id] of ALL_PLUGIN_ROWS) {
    const re = new RegExp(`id:\\s*${id}\\b[\\s\\S]{0,140}?disabled:\\s*true`, 'm');
    assert(re.test(out), `expected ${id} disabled: true in effective DSH config`);
  }
});

test('5. real Node ESM package exports resolution and bin.memory execution via node_modules junction', async () => {
  const pkg = JSON.parse(await readFile(path.join(BUNDLE_DIR, 'package.json'), 'utf8'));
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'mb-bundle-resolve-'));
  try {
    const nmDir = path.join(tmp, 'node_modules');
    const linkPath = path.join(nmDir, 'dsh-memory-bridge');
    await mkdir(nmDir, { recursive: true });
    await symlink(BUNDLE_DIR, linkPath, 'junction');

    const probeCode = `
      const root = await import('dsh-memory-bridge');
      const recall = await import('dsh-memory-bridge/recall');
      const capture = await import('dsh-memory-bridge/capture');
      const tools = await import('dsh-memory-bridge/tools');
      const reflection = await import('dsh-memory-bridge/reflection');
      const recallplan = await import('dsh-memory-bridge/recallplan');
      const cli = await import('dsh-memory-bridge/cli');
      if (typeof root.runMemoryCli !== 'function') throw new Error('missing root.runMemoryCli');
      if (typeof root.runRecallPlanCli !== 'function') throw new Error('missing root.runRecallPlanCli');
      if (recall.name !== 'memory-bridge-pilot') throw new Error('bad recall.name');
      if (capture.name !== 'memory-bridge-capture') throw new Error('bad capture.name');
      if (tools.name !== 'memory-bridge-tools') throw new Error('bad tools.name');
      if (reflection.name !== 'memory-reflection') throw new Error('bad reflection.name');
      if (recallplan.name !== 'recallplan-mount') throw new Error('bad recallplan.name');
      if (typeof cli.runMemoryCli !== 'function') throw new Error('missing cli.runMemoryCli');
      console.log('EXPORTS_OK');
    `;
    const resolveProc = spawnSync(process.execPath, ['--input-type=module', '-e', probeCode], {
      cwd: tmp,
      encoding: 'utf8',
      windowsHide: true,
      timeout: 30000,
    });
    assert.equal(resolveProc.status, 0, `package export resolution failed: ${resolveProc.stderr}`);
    assert(resolveProc.stdout.includes('EXPORTS_OK'));

    const binProc = spawnSync(process.execPath, [path.join(linkPath, pkg.bin.memory), '--help'], {
      cwd: tmp,
      encoding: 'utf8',
      windowsHide: true,
      timeout: 30000,
    });
    assert.equal(binProc.status, 0, `bin.memory --help failed: ${binProc.stderr}`);
    assert(binProc.stdout.includes('proposals'));
    assert(binProc.stdout.includes('recallplan'));

    const rpHelp = spawnSync(process.execPath, [path.join(linkPath, pkg.bin.memory), 'recallplan', '--help'], {
      cwd: tmp,
      encoding: 'utf8',
      windowsHide: true,
      timeout: 30000,
    });
    assert.equal(rpHelp.status, 0, `bin.memory recallplan --help failed: ${rpHelp.stderr}`);
    assert(rpHelp.stdout.includes('verify-host-frame'));
    assert(rpHelp.stdout.includes('obs init'));
  } finally {
    await rm(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('6. standalone .tgz installs cleanly into isolated DSH_HOME with all 7 exports, CLI, and overrides', async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'mb-tarball-e2e-'));
  try {
    const tmpDist = path.join(tmp, 'dist');
    const tmpDshHome = path.join(tmp, 'dsh-home');
    const outsideCwd = path.join(tmp, 'outside');
    await mkdir(tmpDshHome, { recursive: true });
    await mkdir(outsideCwd, { recursive: true });

    const packRes = buildStandaloneBundle({ outDir: tmpDist });
    assert.equal(packRes.ok, true);
    assert.equal(packRes.version, '0.4.0');
    assert(existsSync(packRes.tarball_path));
    assert(packRes.bundled_files_count > 50, `expected >50 bundled files, got ${packRes.bundled_files_count}`);

    const env = buildChildEnv({ DSH_HOME: tmpDshHome });
    const addProc = spawnSync(
      process.execPath,
      [DSH_BIN, 'plugin', '--profile', 'bundle-e2e', 'add', packRes.tarball_path],
      {
        cwd: outsideCwd,
        env,
        encoding: 'utf8',
        windowsHide: true,
        timeout: 120000,
        maxBuffer: 16 * 1024 * 1024,
      },
    );
    assert.equal(addProc.status, 0, `dsh plugin add tarball failed: ${addProc.stdout}\n${addProc.stderr}`);

    // Default dump-config: all 5 rows disabled: true, no disabling warning
    const dumpProc = spawnSync(
      process.execPath,
      [DSH_BIN, '--profile', 'bundle-e2e', '--dump-config'],
      {
        cwd: outsideCwd,
        env,
        encoding: 'utf8',
        windowsHide: true,
        timeout: 60000,
        maxBuffer: 16 * 1024 * 1024,
      },
    );
    assert.equal(dumpProc.status, 0, `dsh --dump-config failed: ${dumpProc.stderr}`);
    assert(!/disabling profile plugin row/i.test(dumpProc.stderr ?? ''), `unexpected disable warn: ${dumpProc.stderr}`);
    assert(!/disabling profile plugin row/i.test(dumpProc.stdout ?? ''), `unexpected disable warn in stdout`);
    for (const [id] of ALL_PLUGIN_ROWS) {
      const re = new RegExp(`id:\\s*${id}\\b[\\s\\S]{0,160}?disabled:\\s*true`, 'm');
      assert(re.test(dumpProc.stdout ?? ''), `expected ${id} disabled: true in tarball dump-config`);
    }

    // Probe all 7 exports and bin.memory directly from installed profile node_modules (outside repo)
    const profileDir = path.join(tmpDshHome, 'profiles', 'bundle-e2e');
    const installedRoot = path.join(profileDir, 'node_modules', 'dsh-memory-bridge');
    const installedPackage = JSON.parse(await readFile(path.join(installedRoot, 'package.json'), 'utf8'));
    assert.equal(installedPackage.license, 'MIT');
    for (const document of ['LICENSE', 'THIRD_PARTY_NOTICES.md', 'PRIVACY.md']) {
      const original = await readFile(path.resolve(BUNDLE_DIR, '../../..', document));
      assert.deepEqual(await readFile(path.join(installedRoot, document)), original);
    }
    const probeCode = `
      const root = await import('dsh-memory-bridge');
      const recall = await import('dsh-memory-bridge/recall');
      const capture = await import('dsh-memory-bridge/capture');
      const tools = await import('dsh-memory-bridge/tools');
      const reflection = await import('dsh-memory-bridge/reflection');
      const recallplan = await import('dsh-memory-bridge/recallplan');
      const cli = await import('dsh-memory-bridge/cli');
      if (typeof root.runMemoryCli !== 'function') throw new Error('missing root.runMemoryCli');
      if (typeof root.runRecallPlanCli !== 'function') throw new Error('missing root.runRecallPlanCli');
      if (recall.name !== 'memory-bridge-pilot') throw new Error('bad recall');
      if (capture.name !== 'memory-bridge-capture') throw new Error('bad capture');
      if (tools.name !== 'memory-bridge-tools') throw new Error('bad tools');
      if (reflection.name !== 'memory-reflection') throw new Error('bad reflection');
      if (recallplan.name !== 'recallplan-mount') throw new Error('bad recallplan');
      if (typeof cli.runMemoryCli !== 'function') throw new Error('bad cli');
      console.log('TARBALL_EXPORTS_OK');
    `;
    const probeProc = spawnSync(process.execPath, ['--input-type=module', '-e', probeCode], {
      cwd: profileDir,
      env,
      encoding: 'utf8',
      windowsHide: true,
      timeout: 30000,
    });
    assert.equal(probeProc.status, 0, `tarball exports probe failed: ${probeProc.stderr}`);
    assert(probeProc.stdout.includes('TARBALL_EXPORTS_OK'));

    const installedCli = path.join(profileDir, 'node_modules', 'dsh-memory-bridge', 'cli.mjs');
    assert(existsSync(installedCli), `installed cli.mjs missing at ${installedCli}`);
    const cliHelp = spawnSync(process.execPath, [installedCli, '--help'], {
      cwd: outsideCwd,
      env,
      encoding: 'utf8',
      windowsHide: true,
      timeout: 30000,
    });
    assert.equal(cliHelp.status, 0, `installed cli --help failed: ${cliHelp.stderr}`);
    assert(cliHelp.stdout.includes('memory recallplan'));

    const cliHf = spawnSync(process.execPath, [installedCli, 'recallplan', 'verify-host-frame', '--json'], {
      cwd: outsideCwd,
      env,
      encoding: 'utf8',
      windowsHide: true,
      timeout: 30000,
    });
    assert.equal(cliHf.status, 0, `installed recallplan verify-host-frame failed: ${cliHf.stderr}`);
    assert.equal(JSON.parse(cliHf.stdout).ok, true);

    // Profile override enabling memory-bridge-recallplan + memory-bridge-reflection parses cleanly
    const overridePatch = path.join(tmp, 'override.patch.yml');
    const overrideYaml = [
      '- id: memory-bridge-recallplan',
      '  disabled: false',
      '  config:',
      '    lockRunDir: "F:/example/frozen-mount-run"',
      '    verifyHostFrame: true',
      '- id: memory-bridge-reflection',
      '  disabled: false',
      '  config: {}',
      '',
    ].join('\n');
    await writeFile(overridePatch, overrideYaml, 'utf8');
    const overrideDump = spawnSync(
      process.execPath,
      [DSH_BIN, '--profile', 'bundle-e2e', '--patch', overridePatch, '--dump-config'],
      {
        cwd: outsideCwd,
        env,
        encoding: 'utf8',
        windowsHide: true,
        timeout: 60000,
        maxBuffer: 16 * 1024 * 1024,
      },
    );
    assert.equal(overrideDump.status, 0, `override dump-config failed: ${overrideDump.stderr}`);
    assert(!/disabling profile plugin row/i.test(overrideDump.stderr ?? ''), `unexpected disable warn: ${overrideDump.stderr}`);
    assert(/id:\s*memory-bridge-recallplan[\s\S]{0,160}?disabled:\s*false/m.test(overrideDump.stdout ?? ''));
    assert(/id:\s*memory-bridge-reflection[\s\S]{0,160}?disabled:\s*false/m.test(overrideDump.stdout ?? ''));
  } finally {
    await rm(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
