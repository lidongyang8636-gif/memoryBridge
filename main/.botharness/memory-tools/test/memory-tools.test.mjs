import { resolveDefaultDshRoot } from '../../memory-recallplan/pack.mjs';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { createCapture, readCapturedEvents } from '../../memory-capture/capture.mjs';
import { sealSession } from '../../memory-capture/seal.mjs';
import { pointerId as computePointerId } from '../../memory-capture/unit.mjs';
import { rebuildForestV2Index } from '../../memory-forest/index.mjs';
import { normalizeForestManifest } from '../../memory-forest/manifest.mjs';
import { createIsolatedMaintenancePrincipal } from '../../memory-maintenance/capability.mjs';
import { createLeaseManager } from '../../memory-maintenance/lease.mjs';
import { commitManifestFromStore, loadCanonicalUnitsFromRepo, submitAndApplyMaintenance } from '../../memory-maintenance/loop.mjs';
import { deterministicId } from '../../memory-maintenance/request.mjs';
import { createRequestStore } from '../../memory-maintenance/store.mjs';
import { buildIndex } from '../../memory-recall/index.mjs';
import { apply as applyToolsPlugin, inject as pluginInject, name as pluginName } from '../plugin.mjs';
import {
  assertSupportedSubsetSchema,
  MEMORY_EXPAND_UNIT_OUTPUT_SCHEMA,
  MEMORY_EXPAND_UNIT_PARAMETERS_SCHEMA,
  MEMORY_READ_SOURCE_OUTPUT_SCHEMA,
  MEMORY_READ_SOURCE_PARAMETERS_SCHEMA,
  MEMORY_SEARCH_OUTPUT_SCHEMA,
  MEMORY_SEARCH_PARAMETERS_SCHEMA,
  TOOL_NAMES,
  validateSupportedJsonSchemaValue,
} from '../schemas.mjs';
import { createMemoryTools, registerMemoryTools } from '../tools.mjs';

const DSH_TOOLS_ENTRY = path.join(resolveDefaultDshRoot(), 'node_modules/@deepseek-ai/dsh-tools/lib/index.js');
const DSH_TOOLS_LIB_DIR = path.dirname(DSH_TOOLS_ENTRY);
const sha256Hex = (bytes) => createHash('sha256').update(bytes).digest('hex');

function git(cwd, args) {
  return execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'core.hooksPath=NUL', ...args], {
    cwd,
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
  }).toString('utf8').trim();
}

async function snapshotTree(root) {
  const out = [];
  async function walk(dir) {
    const entries = (await readdir(dir, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const rel = path.relative(root, full).replace(/\\/g, '/');
      if (entry.isDirectory()) await walk(full);
      else {
        const bytes = await readFile(full);
        out.push({ path: rel, bytes: bytes.length, sha256: sha256Hex(bytes) });
      }
    }
  }
  await walk(root);
  return out;
}

async function loadRealDshValidators() {
  const dshTools = await import(pathToFileURL(DSH_TOOLS_ENTRY).href);
  let assertToolDefinition = null;
  const libFiles = await readdir(DSH_TOOLS_LIB_DIR);
  const sharedFile = libFiles.find((f) => /^shared-.*\.js$/.test(f));
  if (sharedFile) {
    const sharedMod = await import(pathToFileURL(path.join(DSH_TOOLS_LIB_DIR, sharedFile)).href);
    const candidate = Object.values(sharedMod).find((fn) => typeof fn === 'function' && fn.name === 'assertToolDefinition');
    if (candidate) assertToolDefinition = candidate;
  }
  return {
    assertObjectJsonSchema: dshTools.assertObjectJsonSchema,
    assertSupportedJsonSchema: dshTools.assertSupportedJsonSchema,
    validateJsonSchemaValue: dshTools.validateJsonSchemaValue,
    projectToolSchema: dshTools.projectToolSchema,
    assertToolDefinition,
  };
}

function createFakeRegistry() {
  const map = new Map();
  return {
    map,
    register(tool) {
      if (map.has(tool.name)) throw new Error(`duplicate tool: ${tool.name}`);
      map.set(tool.name, tool);
      return () => map.delete(tool.name);
    },
    get(name) {
      return map.get(name);
    },
  };
}

function byName(tools) {
  return Object.fromEntries(tools.map((t) => [t.name, t]));
}

async function createRepoNode(forestRoot, { repoId, scope, writable = true, readers = ['*'], writers = ['*'], precedence = 100 }) {
  const nodeDir = path.join(forestRoot, repoId);
  const repoPath = path.join(nodeDir, 'repo');
  const sourceStore = path.join(nodeDir, 'source-store');
  await mkdir(repoPath, { recursive: true });
  await mkdir(sourceStore, { recursive: true });
  git(repoPath, ['init']);
  git(repoPath, ['config', 'user.name', 'Tools Test']);
  git(repoPath, ['config', 'user.email', 'tools@example.invalid']);
  await writeFile(path.join(repoPath, 'README.md'), `${repoId}\n`, 'utf8');
  git(repoPath, ['add', 'README.md']);
  git(repoPath, ['commit', '-m', `init ${repoId}`]);
  const store = createRequestStore({ dbPath: path.join(nodeDir, 'requests.sqlite') });
  const lease = createLeaseManager({ path: path.join(nodeDir, 'leases.sqlite') });
  const principal = await createIsolatedMaintenancePrincipal({
    repoPath,
    sourceStore,
    repoId,
    scope,
    agentId: `maintainer-${repoId}`,
    allowedRoots: [forestRoot],
  });
  return {
    nodeDir,
    repoPath,
    sourceStore,
    store,
    lease,
    principal,
    manifestEntry: {
      repo_id: repoId,
      path: repoPath,
      source_store: sourceStore,
      scope,
      writable,
      readers,
      writers,
      precedence,
      source_of_truth: 'canonical',
      conflict_policy: 'preserve',
    },
  };
}

async function seedUnit(node, { repoId, scope, sessionId, title, content, memoryId = null, contradicts = [], timestamp = '2026-12-25T10:00:00.000Z' }) {
  const cap = createCapture({
    root: node.nodeDir,
    storeEventTypes: ['user/message', 'assistant/message'],
    now: () => new Date(timestamp),
  });
  await cap.capture([{
    sessionId,
    type: 'user/message',
    seq: 1,
    time: timestamp,
    data: { turn: 1, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: content }] },
  }]);
  const sealed = await sealSession({ root: node.nodeDir, sessionId, flush: true });
  const row = (await readCapturedEvents(node.nodeDir, sessionId))[0];
  const c1Sync = await commitManifestFromStore({
    repoPath: node.repoPath,
    sourceStore: node.sourceStore,
    allowedRoots: [path.dirname(node.nodeDir)],
  });
  const res = await submitAndApplyMaintenance({
    repoPath: node.repoPath,
    sourceStore: node.sourceStore,
    repoId,
    scope,
    dbPath: null,
    store: node.store,
    lease: node.lease,
    principal: node.principal,
    manifestFiles: c1Sync.manifestFiles,
    sourceCommit: c1Sync.manifestCommit,
    changeKind: 'create',
    title,
    content,
    memoryId,
    contradicts,
    evidenceRef: {
      asset_id: row.asset_id,
      object_hash: row.object_hash,
      locator: `session:${sessionId}/turn:1/seq:1`,
    },
    sourceEpisodeRef: {
      capture_id: row.capture_id,
      segment_hash: sealed.segments[0].sha256,
      locator: `session:${sessionId}/turn:1/seq:1`,
    },
    recordedAt: timestamp,
  });
  assert.equal(res.status, 'applied', JSON.stringify(res));
  return { ...res, row, sealed, c1Sync };
}

async function setupFourRepoForest() {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-p8-tools-'));
  const userNode = await createRepoNode(root, {
    repoId: 'user-memory',
    scope: 'user',
    writable: true,
    readers: ['agent-project', 'agent-admin'],
    writers: ['agent-admin'],
    precedence: 100,
  });
  const projectNode = await createRepoNode(root, {
    repoId: 'project-memory',
    scope: 'project',
    writable: true,
    readers: ['agent-project', 'agent-admin'],
    writers: ['agent-project', 'agent-admin'],
    precedence: 200,
  });
  const sharedNode = await createRepoNode(root, {
    repoId: 'shared-skills',
    scope: 'shared',
    writable: false,
    readers: ['*'],
    writers: [],
    precedence: 150,
  });
  const privateNode = await createRepoNode(root, {
    repoId: 'private-vault',
    scope: 'user',
    writable: true,
    readers: ['agent-admin'],
    writers: ['agent-admin'],
    precedence: 300,
  });
  const manifest = normalizeForestManifest({
    schema_version: 1,
    forest_id: 'forest-p8-test',
    repositories: [
      userNode.manifestEntry,
      projectNode.manifestEntry,
      sharedNode.manifestEntry,
      privateNode.manifestEntry,
    ],
  });
  const dbPath = path.join(root, 'forest-index-v2.sqlite');
  const manifestPath = path.join(root, 'forest-manifest.json');
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  return {
    root,
    dbPath,
    manifestPath,
    manifest,
    nodes: {
      'user-memory': userNode,
      'project-memory': projectNode,
      'shared-skills': sharedNode,
      'private-vault': privateNode,
    },
    async cleanup() {
      for (const n of Object.values(this.nodes)) n.store.close();
      await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    },
  };
}

function assertValidOutput(dsh, schema, value) {
  assert.deepEqual(validateSupportedJsonSchemaValue(schema, value), []);
  assert.deepEqual(dsh.validateJsonSchemaValue(schema, value, 'value'), []);
}

async function buildSingleRepoV2Index(node, repoId, dbPath) {
  const headCommit = git(node.repoPath, ['rev-parse', 'HEAD']);
  const { records } = await loadCanonicalUnitsFromRepo({
    repoPath: node.repoPath,
    repoId,
    revision: headCommit,
  });
  const built = await buildIndex({
    dbPath,
    records,
    projection: { mode: 'segmenter', stopwordProfile: 'keep_neg' },
  });
  return { built, headCommit };
}

test('1. schemas satisfy DSH strict subset, real assertToolDefinition accepts all 3 tools, and plugin lifecycle is clean', async () => {
  const dsh = await loadRealDshValidators();
  const schemas = [
    MEMORY_SEARCH_PARAMETERS_SCHEMA,
    MEMORY_SEARCH_OUTPUT_SCHEMA,
    MEMORY_EXPAND_UNIT_PARAMETERS_SCHEMA,
    MEMORY_EXPAND_UNIT_OUTPUT_SCHEMA,
    MEMORY_READ_SOURCE_PARAMETERS_SCHEMA,
    MEMORY_READ_SOURCE_OUTPUT_SCHEMA,
  ];
  for (const s of schemas) {
    assertSupportedSubsetSchema(s);
    dsh.assertSupportedJsonSchema(s);
  }
  dsh.assertObjectJsonSchema(MEMORY_SEARCH_PARAMETERS_SCHEMA);
  dsh.assertObjectJsonSchema(MEMORY_EXPAND_UNIT_PARAMETERS_SCHEMA);
  dsh.assertObjectJsonSchema(MEMORY_READ_SOURCE_PARAMETERS_SCHEMA);

  assert.equal(pluginName, 'memory-bridge-tools');
  assert.deepEqual(pluginInject, ['tools']);

  const validConfig = {
    dbPath: 'E:/tmp/index.sqlite',
    sourceStore: 'E:/tmp/source-store',
    repoId: 'repo-main',
    repoPath: 'E:/tmp/repo',
    repoCommit: 'a'.repeat(40),
  };
  const tools = createMemoryTools(validConfig);
  assert.equal(tools.length, 3);
  assert.equal(typeof dsh.assertToolDefinition, 'function', 'real DSH assertToolDefinition must be resolved');
  for (const tool of tools) {
    dsh.assertToolDefinition(tool);
    const projected = dsh.projectToolSchema(tool);
    assert.equal(projected.name, tool.name);
    assert.equal(tool.host, 'independent');
    assert.equal(tool.isConcurrencySafe({}), true);
  }

  // Loud failures on missing ctx.tools, invalid configs, or mixed single-repo/forest fields
  assert.throws(() => applyToolsPlugin({}, validConfig), /ctx\.tools\.register/);
  assert.throws(() => createMemoryTools(null), /config must be an object/);
  assert.throws(() => createMemoryTools({ ...validConfig, repoCommit: 'short' }), /40-hex commit/);
  assert.throws(() => createMemoryTools({ ...validConfig, maxSearchTopK: 999 }), /between 0 and 50/);
  assert.throws(() => createMemoryTools({ ...validConfig, allowVerifyCitations: false, defaultVerifyCitations: true }), /defaultVerifyCitations/);
  assert.throws(() => createMemoryTools({ ...validConfig, requestedRepoIds: ['repo-main'] }), /cannot be combined with forest/);
  assert.throws(
    () => createMemoryTools({ forestManifestPath: 'E:/tmp/m.json', actor: 'a', dbPath: validConfig.dbPath, sourceStore: validConfig.sourceStore }),
    /cannot be combined with single-repo/,
  );
  assert.throws(
    () => createMemoryTools({ forestManifestPath: 'E:/tmp/m.json', actor: 'a', dbPath: validConfig.dbPath, scope: { repo_ids: ['repo-main'] } }),
    /cannot be combined with single-repo/,
  );

  // Register + idempotent dispose
  const reg = createFakeRegistry();
  const dispose = registerMemoryTools(reg, validConfig);
  assert.equal(reg.map.size, 3);
  assert(reg.get(TOOL_NAMES.search));
  assert(reg.get(TOOL_NAMES.expandUnit));
  assert(reg.get(TOOL_NAMES.readSource));
  dispose();
  assert.equal(reg.map.size, 0);
  dispose(); // idempotent

  // apply() returns working disposer
  const disposePlugin = applyToolsPlugin({ tools: reg }, validConfig);
  assert.equal(reg.map.size, 3);
  disposePlugin();
  assert.equal(reg.map.size, 0);
});

test('2. single-repo end-to-end is strictly read-only, clamps budgets/top_k, and passes real DSH output validation', async () => {
  const dsh = await loadRealDshValidators();
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-p8-single-'));
  const node = await createRepoNode(root, { repoId: 'repo-main', scope: 'project' });
  try {
    const seeded = await seedUnit(node, {
      repoId: 'repo-main',
      scope: 'project',
      sessionId: 's-single-1',
      title: '灰度端口配置',
      content: '当前灰度端口为 38471，用于验证 P8 只读工具面。' + '补充说明。'.repeat(20),
      memoryId: deterministicId('mru', { fixture: 'p8-single-1' }),
    });
    const dbPath = path.join(root, 'index-v2.sqlite');
    const { built, headCommit } = await buildSingleRepoV2Index(node, 'repo-main', dbPath);
    assert(built.index_revision);

    const tools = byName(createMemoryTools({
      dbPath,
      sourceStore: node.sourceStore,
      repoId: 'repo-main',
      repoPath: node.repoPath,
      repoCommit: headCommit,
      maxSearchTopK: 2,
      maxSearchSummaryBytes: 60,
      maxSearchTotalBytes: 2400,
      maxExpandBytes: 80,
      maxSourceBytes: 50,
      traceLogPath: null,
    }));

    const beforeStore = await snapshotTree(node.sourceStore);
    const beforeRepo = await snapshotTree(node.repoPath);
    const beforeDb = sha256Hex(await readFile(dbPath));

    const searchNoVerify = await tools.memory_search.execute({
      query: '灰度端口',
      top_k: 99,
      max_summary_bytes: 500,
      verify_citations: false,
    });
    assertValidOutput(dsh, MEMORY_SEARCH_OUTPUT_SCHEMA, searchNoVerify);
    assert.equal(searchNoVerify.status, 'ok');
    assert.equal(searchNoVerify.items.length, 1);
    assert.equal(searchNoVerify.returned_candidates, searchNoVerify.items.length);
    assert.equal(searchNoVerify.items[0].source_status, 'unknown');
    assert.deepEqual(searchNoVerify.items[0].citations, []);
    assert(searchNoVerify.items[0].summary_bytes <= 60);
    assert.equal(searchNoVerify.items[0].summary_truncated, true);
    assert(searchNoVerify.degraded.includes('top-k-clamped'));
    assert(searchNoVerify.degraded.includes('budget-clamped'));

    const searchVerified = await tools.memory_search.execute({
      query: '灰度端口',
      verify_citations: true,
    });
    assertValidOutput(dsh, MEMORY_SEARCH_OUTPUT_SCHEMA, searchVerified);
    assert.equal(searchVerified.items[0].source_status, 'verified');
    assert.equal(searchVerified.items[0].citations.length, 1);
    const ptrId = searchVerified.items[0].citations[0].pointer_id;

    const expanded = await tools.memory_expand_unit.execute({
      memory_id: seeded.unit.memory_id,
      max_bytes: 9999,
    });
    assertValidOutput(dsh, MEMORY_EXPAND_UNIT_OUTPUT_SCHEMA, expanded);
    assert.equal(expanded.status, 'ok');
    assert.equal(expanded.source_status, 'verified');
    assert(expanded.bytes <= 80);
    assert.equal(expanded.truncated, true);
    assert(expanded.degraded.includes('budget-clamped'));
    assert.equal(expanded.citations[0].pointer_id, ptrId);

    const source = await tools.memory_read_source.execute({
      pointer_id: ptrId,
      memory_id: seeded.unit.memory_id,
      max_bytes: 9999,
    });
    assertValidOutput(dsh, MEMORY_READ_SOURCE_OUTPUT_SCHEMA, source);
    assert.equal(source.status, 'verified');
    assert.equal(source.source_status, 'verified');
    assert(source.bytes <= 50);
    assert.equal(source.truncated, true);
    assert(source.degraded.includes('budget-clamped'));

    // Zero writes to source-store, Git repo, or SQLite index!
    assert.deepEqual(await snapshotTree(node.sourceStore), beforeStore);
    assert.deepEqual(await snapshotTree(node.repoPath), beforeRepo);
    assert.equal(sha256Hex(await readFile(dbPath)), beforeDb);
  } finally {
    node.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('3. Forest mode enforces strict multi-repo sourceStores isolation, blocks leaks, and collapses existence oracles', async () => {
  const dsh = await loadRealDshValidators();
  const f = await setupFourRepoForest();
  try {
    const userUnit = await seedUnit(f.nodes['user-memory'], {
      repoId: 'user-memory',
      scope: 'user',
      sessionId: 's-fu',
      title: '用户灰度端口',
      content: '用户灰度端口为 38471。',
      memoryId: deterministicId('mru', { fixture: 'p8-fu' }),
    });
    const projUnit = await seedUnit(f.nodes['project-memory'], {
      repoId: 'project-memory',
      scope: 'project',
      sessionId: 's-fp',
      title: '项目灰度端口',
      content: '项目灰度端口为 39512。',
      memoryId: deterministicId('mru', { fixture: 'p8-fp' }),
      contradicts: [userUnit.unit.memory_id],
    });
    const privUnit = await seedUnit(f.nodes['private-vault'], {
      repoId: 'private-vault',
      scope: 'user',
      sessionId: 's-fpriv',
      title: '私有灰度端口机密',
      content: '私有灰度端口 SECRET-49999。',
      memoryId: deterministicId('mru', { fixture: 'p8-fpriv' }),
      contradicts: [projUnit.unit.memory_id],
    });
    const privPtr = privUnit.unit.source_refs[0].pointer_id;

    await rebuildForestV2Index({ manifest: f.manifest, dbPath: f.dbPath });

    const projTools = byName(createMemoryTools({
      forestManifestPath: f.manifestPath,
      actor: 'agent-project',
      dbPath: f.dbPath,
    }));

    // Multi-repo search with verify_citations: true MUST verify BOTH repos via isolated sourceStores!
    const allSearch = await projTools.memory_search.execute({ query: '灰度端口', verify_citations: true });
    assertValidOutput(dsh, MEMORY_SEARCH_OUTPUT_SCHEMA, allSearch);
    assert.equal(allSearch.status, 'ok');
    assert.equal(allSearch.index_stale, false);
    assert.equal(allSearch.items.length, 2);
    assert(allSearch.items.every((i) => i.source_status === 'verified' && i.citations.length === 1));
    assert(!JSON.stringify(allSearch).includes('SECRET-49999'));
    assert(!JSON.stringify(allSearch).includes(privUnit.unit.memory_id));

    // Narrowing to unauthorized repo vs nonexistent repo produces IDENTICAL denied shape
    const denyPriv = await projTools.memory_search.execute({ query: '灰度端口', repo_ids: ['private-vault'] });
    const denyNone = await projTools.memory_search.execute({ query: '灰度端口', repo_ids: ['nonexistent-repo'] });
    assertValidOutput(dsh, MEMORY_SEARCH_OUTPUT_SCHEMA, denyPriv);
    assertValidOutput(dsh, MEMORY_SEARCH_OUTPUT_SCHEMA, denyNone);
    assert.equal(denyPriv.status, 'denied');
    assert.deepEqual(denyPriv, denyNone);

    // Mixed filter keeps authorized repo only
    const mixed = await projTools.memory_search.execute({ query: '灰度端口', repo_ids: ['user-memory', 'private-vault'] });
    assertValidOutput(dsh, MEMORY_SEARCH_OUTPUT_SCHEMA, mixed);
    assert.equal(mixed.status, 'ok');
    assert.deepEqual(mixed.authorized_repo_ids, ['user-memory']);
    assert.deepEqual(mixed.items.map((i) => i.repo_id), ['user-memory']);
    assert(mixed.degraded.includes('requested-repo-filtered'));

    // Expand hides unauthorized conflict & collapses not_found vs denied!
    const expProj = await projTools.memory_expand_unit.execute({ memory_id: projUnit.unit.memory_id });
    assertValidOutput(dsh, MEMORY_EXPAND_UNIT_OUTPUT_SCHEMA, expProj);
    assert.deepEqual(expProj.contradicts, [userUnit.unit.memory_id]);
    assert.equal(expProj.contradicted_outside_filter, false);

    const expPriv = await projTools.memory_expand_unit.execute({ memory_id: privUnit.unit.memory_id });
    const expMiss = await projTools.memory_expand_unit.execute({ memory_id: deterministicId('mru', { fixture: 'p8-missing' }) });
    assertValidOutput(dsh, MEMORY_EXPAND_UNIT_OUTPUT_SCHEMA, expPriv);
    assertValidOutput(dsh, MEMORY_EXPAND_UNIT_OUTPUT_SCHEMA, expMiss);
    assert.equal(expPriv.status, 'not_found_or_denied');
    assert.deepEqual({ ...expPriv, memory_id: 'X' }, { ...expMiss, memory_id: 'X' });

    // Read source blocks unauthorized pointer
    const readPriv = await projTools.memory_read_source.execute({ pointer_id: privPtr });
    assertValidOutput(dsh, MEMORY_READ_SOURCE_OUTPUT_SCHEMA, readPriv);
    assert.equal(readPriv.status, 'not_found_or_denied');
    assert.equal(readPriv.content, null);

    // Actor with only '*' public repo sees ONLY shared-skills, zero private/user/project content
    const publicOnlyTools = byName(createMemoryTools({
      forestManifestPath: f.manifestPath,
      actor: 'agent-stranger',
      dbPath: f.dbPath,
    }));
    const pubSearch = await publicOnlyTools.memory_search.execute({ query: '灰度端口' });
    assertValidOutput(dsh, MEMORY_SEARCH_OUTPUT_SCHEMA, pubSearch);
    assert.equal(pubSearch.status, 'ok');
    assert.deepEqual(pubSearch.authorized_repo_ids, ['shared-skills']);
    assert.equal(pubSearch.items.length, 0);

    // Zero-permission actor denied across all 3 tools when no repo grants '*'
    const restrictedManifest = normalizeForestManifest({
      ...f.manifest,
      repositories: f.manifest.repositories.map((r) => (
        r.repo_id === 'shared-skills' ? { ...r, readers: ['agent-project'] } : r
      )),
    });
    const restrictedManifestPath = path.join(f.root, 'forest-restricted.json');
    await writeFile(restrictedManifestPath, `${JSON.stringify(restrictedManifest, null, 2)}\n`, 'utf8');
    const strangerTools = byName(createMemoryTools({
      forestManifestPath: restrictedManifestPath,
      actor: 'agent-stranger',
      dbPath: f.dbPath,
    }));
    const s1 = await strangerTools.memory_search.execute({ query: '灰度端口' });
    const s2 = await strangerTools.memory_expand_unit.execute({ memory_id: projUnit.unit.memory_id });
    const s3 = await strangerTools.memory_read_source.execute({ pointer_id: privPtr });
    assertValidOutput(dsh, MEMORY_SEARCH_OUTPUT_SCHEMA, s1);
    assertValidOutput(dsh, MEMORY_EXPAND_UNIT_OUTPUT_SCHEMA, s2);
    assertValidOutput(dsh, MEMORY_READ_SOURCE_OUTPUT_SCHEMA, s3);
    assert.equal(s1.status, 'denied');
    assert.equal(s2.status, 'denied');
    assert.equal(s3.status, 'denied');

    // P1-1: single-repo mode against the shared 4-repo index MUST anchor scope.repo_ids to [config.repoId]
    const userHead = git(f.nodes['user-memory'].repoPath, ['rev-parse', 'HEAD']);
    const singleBase = {
      dbPath: f.dbPath,
      sourceStore: f.nodes['user-memory'].sourceStore,
      repoId: 'user-memory',
      repoPath: f.nodes['user-memory'].repoPath,
      repoCommit: userHead,
    };
    assert.throws(
      () => createMemoryTools({ ...singleBase, scope: { repo_ids: ['user-memory', 'private-vault'] } }),
      /must match \[config\.repoId\]/,
    );
    assert.throws(
      () => createMemoryTools({ ...singleBase, scope: { repo_ids: ['private-vault'] } }),
      /must match \[config\.repoId\]/,
    );
    assert.throws(
      () => createMemoryTools({ ...singleBase, scope: { repo_ids: [] } }),
      /must match \[config\.repoId\]/,
    );
    const anchoredTools = byName(createMemoryTools({ ...singleBase, scope: { repo_ids: ['user-memory'] } }));
    const ancSearch = await anchoredTools.memory_search.execute({ query: '灰度端口', verify_citations: true });
    assertValidOutput(dsh, MEMORY_SEARCH_OUTPUT_SCHEMA, ancSearch);
    assert.equal(ancSearch.status, 'ok');
    assert.deepEqual(ancSearch.authorized_repo_ids, ['user-memory']);
    assert.deepEqual(ancSearch.items.map((i) => i.repo_id), ['user-memory']);
    assert.equal(ancSearch.returned_candidates, ancSearch.items.length);
    assert(!JSON.stringify(ancSearch).includes('SECRET-49999'));
    const ancDenyPriv = await anchoredTools.memory_search.execute({ query: '灰度端口', repo_ids: ['private-vault'] });
    assert.equal(ancDenyPriv.status, 'denied');
    const ancExpPriv = await anchoredTools.memory_expand_unit.execute({ memory_id: privUnit.unit.memory_id });
    assert.equal(ancExpPriv.status, 'not_found_or_denied');
    assert.equal(ancExpPriv.body, null);

    // P3-1: returned_candidates matches items.length even when budget truncates ranked pool
    const truncSearch = await projTools.memory_search.execute({
      query: '灰度端口',
      top_k: 5,
      max_total_bytes: 360,
    });
    assertValidOutput(dsh, MEMORY_SEARCH_OUTPUT_SCHEMA, truncSearch);
    assert.equal(truncSearch.returned_candidates, truncSearch.items.length);
    assert.equal(truncSearch.truncated_by_budget, true);
    assert(toolsRenderIncludesItems(projTools.memory_search.output.render({}, truncSearch)[0].text, truncSearch));
  } finally {
    await f.cleanup();
  }
});

function toolsRenderIncludesItems(text, val) {
  return text.includes(`items=${val.returned_candidates}/${val.matched_pool_candidates}`);
}

test('4. Forest staleness honesty (R1 scope drift & P3-1 missing forest_repo_commits) holds across all 3 tools', async () => {
  const dsh = await loadRealDshValidators();
  const f = await setupFourRepoForest();
  try {
    const unit = await seedUnit(f.nodes['user-memory'], {
      repoId: 'user-memory',
      scope: 'user',
      sessionId: 's-stale-1',
      title: '用户端口策略',
      content: '用户端口策略 38471。',
      memoryId: deterministicId('mru', { fixture: 'p8-stale-1' }),
    });
    const ptrId = unit.unit.source_refs[0].pointer_id;
    const built = await rebuildForestV2Index({ manifest: f.manifest, dbPath: f.dbPath });

    const tools = byName(createMemoryTools({
      forestManifestPath: f.manifestPath,
      actor: 'agent-project',
      dbPath: f.dbPath,
    }));
    const fresh = await tools.memory_search.execute({ query: '端口策略' });
    const indexedRev = fresh.forest_revision;
    assert.equal(fresh.index_stale, false);
    assert(indexedRev);

    // R1: alter ONLY scope in manifest on disk without rebuilding index
    const scopeManifest = normalizeForestManifest({
      ...f.manifest,
      repositories: f.manifest.repositories.map((r) => (
        r.repo_id === 'user-memory' ? { ...r, scope: 'project' } : r
      )),
    });
    await writeFile(f.manifestPath, `${JSON.stringify(scopeManifest, null, 2)}\n`, 'utf8');

    const sSearch = await tools.memory_search.execute({ query: '端口策略' });
    const sExpand = await tools.memory_expand_unit.execute({ memory_id: unit.unit.memory_id });
    const sRead = await tools.memory_read_source.execute({ pointer_id: ptrId });
    for (const [schema, val] of [
      [MEMORY_SEARCH_OUTPUT_SCHEMA, sSearch],
      [MEMORY_EXPAND_UNIT_OUTPUT_SCHEMA, sExpand],
      [MEMORY_READ_SOURCE_OUTPUT_SCHEMA, sRead],
    ]) {
      assertValidOutput(dsh, schema, val);
      assert.equal(val.index_stale, true);
      assert.equal(val.forest_revision, indexedRev);
      assert(val.degraded.includes('forest-index-stale'));
    }

    // Restore manifest and test P3-1: delete forest_repo_commits row in copied DB
    await writeFile(f.manifestPath, `${JSON.stringify(f.manifest, null, 2)}\n`, 'utf8');
    const missingCommitsDb = path.join(f.root, 'missing-commits.sqlite');
    await copyFile(f.dbPath, missingCommitsDb);
    const mdb = new DatabaseSync(missingCommitsDb);
    try {
      mdb.prepare("DELETE FROM index_state WHERE key = 'forest_repo_commits'").run();
    } finally {
      mdb.close();
    }
    const mcTools = byName(createMemoryTools({
      forestManifestPath: f.manifestPath,
      actor: 'agent-project',
      dbPath: missingCommitsDb,
    }));
    const mSearch = await mcTools.memory_search.execute({ query: '端口策略' });
    const mExpand = await mcTools.memory_expand_unit.execute({ memory_id: unit.unit.memory_id });
    const mRead = await mcTools.memory_read_source.execute({ pointer_id: ptrId });
    for (const [schema, val] of [
      [MEMORY_SEARCH_OUTPUT_SCHEMA, mSearch],
      [MEMORY_EXPAND_UNIT_OUTPUT_SCHEMA, mExpand],
      [MEMORY_READ_SOURCE_OUTPUT_SCHEMA, mRead],
    ]) {
      assertValidOutput(dsh, schema, val);
      assert.equal(val.index_stale, true);
      assert.equal(val.forest_revision, null);
      assert.notEqual(val.forest_revision, built.forest_revision);
      assert(val.degraded.includes('forest-index-stale'));
    }
  } finally {
    await f.cleanup();
  }
});

test('5. tampered CAS, pending segment read-only safety, ambiguous pointer disambiguation, and AbortSignal', async () => {
  const dsh = await loadRealDshValidators();
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-p8-safety-'));
  const node = await createRepoNode(root, { repoId: 'repo-safe', scope: 'project' });
  try {
    const seeded = await seedUnit(node, {
      repoId: 'repo-safe',
      scope: 'project',
      sessionId: 's-safe-1',
      title: '安全校验测试',
      content: '安全校验原文 ALPHA-SECRET。',
      memoryId: deterministicId('mru', { fixture: 'p8-safe-1' }),
    });
    const dbPath = path.join(root, 'safe-v2.sqlite');
    const { headCommit } = await buildSingleRepoV2Index(node, 'repo-safe', dbPath);
    const tools = byName(createMemoryTools({
      dbPath,
      sourceStore: node.sourceStore,
      repoId: 'repo-safe',
      repoPath: node.repoPath,
      repoCommit: headCommit,
    }));

    // Pre-aborted signal rejects with AbortError before reading
    const ac = new AbortController();
    ac.abort();
    await assert.rejects(
      () => tools.memory_search.execute({ query: '安全校验' }, { signal: ac.signal }),
      (err) => err?.name === 'AbortError',
    );
    await assert.rejects(
      () => tools.memory_expand_unit.execute({ memory_id: seeded.unit.memory_id }, { signal: ac.signal }),
      (err) => err?.name === 'AbortError',
    );
    await assert.rejects(
      () => tools.memory_read_source.execute({ pointer_id: seeded.unit.source_refs[0].pointer_id }, { signal: ac.signal }),
      (err) => err?.name === 'AbortError',
    );

    // Tamper CAS object -> source_status unknown, no citations, no content!
    const digest = seeded.row.object_hash.replace(/^sha256:/, '');
    const objPath = path.join(node.sourceStore, 'objects', 'sha256', digest.slice(0, 2), digest.slice(2, 4), digest);
    const originalBytes = await readFile(objPath);
    await writeFile(objPath, Buffer.from('CORRUPTED-BYTES'), 'utf8');
    try {
      const tExp = await tools.memory_expand_unit.execute({ memory_id: seeded.unit.memory_id });
      const tRead = await tools.memory_read_source.execute({ pointer_id: seeded.unit.source_refs[0].pointer_id });
      assertValidOutput(dsh, MEMORY_EXPAND_UNIT_OUTPUT_SCHEMA, tExp);
      assertValidOutput(dsh, MEMORY_READ_SOURCE_OUTPUT_SCHEMA, tRead);
      assert.equal(tExp.source_status, 'unknown');
      assert.deepEqual(tExp.citations, []);
      assert(tExp.degraded.includes('tampered-object'));
      assert.equal(tRead.source_status, 'unknown');
      assert.equal(tRead.content, null);
      const rendered = tools.memory_read_source.output.render({}, tRead);
      assert(!rendered[0].text.includes('ALPHA-SECRET'));
    } finally {
      await writeFile(objPath, originalBytes);
    }

    // Pending segment recovery stays read-only
    const pendRoot = path.join(root, 'pend');
    const pendNode = await createRepoNode(pendRoot, { repoId: 'repo-pend', scope: 'project' });
    try {
      const pCap = createCapture({ root: pendNode.nodeDir, storeEventTypes: ['user/message'], now: () => new Date('2026-12-25T10:00:00.000Z') });
      await pCap.capture([{
        sessionId: 's-pend-1',
        type: 'user/message',
        seq: 1,
        time: '2026-12-25T10:00:00.000Z',
        data: { turn: 1, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'pending seg text' }] },
      }]);
      await sealSession({ root: pendNode.nodeDir, sessionId: 's-pend-1', flush: false });
      const pRow = (await readCapturedEvents(pendNode.nodeDir, 's-pend-1'))[0];
      const pC1 = await commitManifestFromStore({
        repoPath: pendNode.repoPath,
        sourceStore: pendNode.sourceStore,
        allowedRoots: [root],
      });
      await assert.rejects(() => sealSession({
        root: pendNode.nodeDir,
        sessionId: 's-pend-1',
        flush: true,
        fault: async (point) => { if (point === 'seal-after-rename') throw new Error('injected'); },
      }));
      const pendDb = path.join(pendRoot, 'pend.sqlite');
      const pRef = {
        kind: 'strong',
        capture_id: pRow.capture_id,
        asset_id: pRow.asset_id,
        object_hash: pRow.object_hash,
        locator: 'session:s-pend-1/turn:1/seq:1',
        repo_commit: pC1.manifestCommit,
        manifest_path: pC1.manifestFiles[0],
      };
      pRef.pointer_id = computePointerId(pRef);
      const pUnitId = deterministicId('mru', { fixture: 'p8-pend-unit' });
      const headPend = git(pendNode.repoPath, ['rev-parse', 'HEAD']);
      await buildIndex({
        dbPath: pendDb,
        records: [{
          memory_id: pUnitId,
          repo_id: 'repo-pend',
          kind: 'fact',
          scope: 'project',
          title: 'pending',
          body: 'pending seg text',
          recorded_at: '2026-12-25T10:00:00.000Z',
          session_ids: ['s-pend-1'],
          object_hashes: [pRef.object_hash],
          source_refs: [pRef],
          source_status: 'verified',
          repo_commit: headPend,
        }],
        projection: { mode: 'segmenter', stopwordProfile: 'keep_neg' },
      });
      const pTools = byName(createMemoryTools({
        dbPath: pendDb,
        sourceStore: pendNode.sourceStore,
        repoId: 'repo-pend',
        repoPath: pendNode.repoPath,
        repoCommit: headPend,
      }));
      const beforePend = await snapshotTree(pendNode.sourceStore);
      const pExp = await pTools.memory_expand_unit.execute({ memory_id: pUnitId });
      assert.deepEqual(await snapshotTree(pendNode.sourceStore), beforePend);
      assert.equal(pExp.source_status, 'unknown');
      assert(pExp.degraded.includes('segment-pending-recovery'));
    } finally {
      pendNode.store.close();
    }

    // Ambiguous pointer across two Units -> requires memory_id disambiguation
    const ambDb = path.join(root, 'amb.sqlite');
    await copyFile(dbPath, ambDb);
    const sharedPtr = seeded.unit.source_refs[0].pointer_id;
    const altRef = {
      ...seeded.unit.source_refs[0],
      pointer_id: sharedPtr,
      object_hash: `sha256:${'f'.repeat(64)}`,
    };
    const ambUnitId = deterministicId('mru', { fixture: 'p8-amb-2' });
    const adb = new DatabaseSync(ambDb);
    try {
      const orig = adb.prepare('SELECT * FROM metadata WHERE memory_id = ?').get(seeded.unit.memory_id);
      adb.prepare(`
        INSERT INTO metadata (memory_id, repo_id, kind, scope, title, body, recorded_at, session_ids, object_hashes, source_refs, source_status, repo_commit)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        ambUnitId,
        orig.repo_id,
        orig.kind,
        orig.scope,
        'alt',
        'alt body',
        orig.recorded_at,
        orig.session_ids,
        JSON.stringify([altRef.object_hash]),
        JSON.stringify([altRef]),
        orig.source_status,
        orig.repo_commit,
      );
    } finally {
      adb.close();
    }
    const ambTools = byName(createMemoryTools({
      dbPath: ambDb,
      sourceStore: node.sourceStore,
      repoId: 'repo-safe',
      repoPath: node.repoPath,
      repoCommit: headCommit,
    }));
    const ambRes = await ambTools.memory_read_source.execute({ pointer_id: sharedPtr });
    assertValidOutput(dsh, MEMORY_READ_SOURCE_OUTPUT_SCHEMA, ambRes);
    assert.equal(ambRes.status, 'ambiguous');
    assert.equal(ambRes.referring_memory_ids.length, 2);
    assert.equal(ambRes.content, null);
    const disambRes = await ambTools.memory_read_source.execute({ pointer_id: sharedPtr, memory_id: seeded.unit.memory_id });
    assertValidOutput(dsh, MEMORY_READ_SOURCE_OUTPUT_SCHEMA, disambRes);
    assert.equal(disambRes.status, 'verified');
  } finally {
    node.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('6. strict input validation rejects bad args, and render/presentationMeta stay pure without leaking content', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-p8-args-'));
  try {
    const tools = byName(createMemoryTools({
      dbPath: path.join(root, 'missing.sqlite'),
      sourceStore: path.join(root, 'ss'),
      repoId: 'repo-x',
      repoPath: root,
      repoCommit: 'c'.repeat(40),
    }));

    const badSearch = [
      null,
      {},
      { query: '   ' },
      { query: 'ok', extra: 1 },
      { query: 'ok', top_k: -1 },
      { query: 'ok', top_k: 1.5 },
      { query: 'ok', top_k: Number.NaN },
      { query: 'ok', max_summary_bytes: -1 },
      { query: 'ok', max_total_bytes: '100' },
      { query: 'ok', verify_citations: 'true' },
      { query: 'ok', repo_ids: [] },
      { query: 'ok', scopes: [''] },
      { query: 'ok', kinds: [123] },
    ];
    for (const arg of badSearch) {
      await assert.rejects(() => tools.memory_search.execute(arg), TypeError);
    }

    const badExpand = [null, {}, { memory_id: '' }, { memory_id: 'm1', max_bytes: -2 }, { memory_id: 'm1', extra: true }];
    for (const arg of badExpand) {
      await assert.rejects(() => tools.memory_expand_unit.execute(arg), TypeError);
    }

    const badRead = [null, {}, { pointer_id: '' }, { pointer_id: 'p1', memory_id: ' ' }, { pointer_id: 'p1', max_bytes: 2.5 }, { pointer_id: 'p1', extra: 1 }];
    for (const arg of badRead) {
      await assert.rejects(() => tools.memory_read_source.execute(arg), TypeError);
    }

    // Pure render & presentationMeta never leak unverified content or body text
    const unverifiedSource = {
      schema_version: 1,
      status: 'unknown',
      pointer_id: 'ptr_' + '0'.repeat(26),
      asset_id: 'a',
      locator: 'loc',
      object_hash: null,
      repo_commit: null,
      manifest_path: null,
      segment_hash: null,
      referring_memory_ids: [],
      content: 'DO-NOT-LEAK-RAW-SOURCE',
      bytes: 22,
      total_bytes: 22,
      truncated: false,
      source_status: 'unknown',
      forest_revision: null,
      index_stale: false,
      degraded: ['tampered-object'],
    };
    const rText = tools.memory_read_source.output.render({}, unverifiedSource)[0].text;
    assert(!rText.includes('DO-NOT-LEAK-RAW-SOURCE'));
    const rMeta = tools.memory_read_source.output.presentationMeta({}, unverifiedSource);
    assert(!JSON.stringify(rMeta).includes('DO-NOT-LEAK-RAW-SOURCE'));

    const expandedVal = {
      schema_version: 1,
      status: 'ok',
      memory_id: 'mru_1',
      repo_id: 'repo-x',
      scope: 'project',
      kind: 'fact',
      title: 't',
      body: 'PRIVATE-BODY-TEXT',
      bytes: 17,
      total_bytes: 17,
      truncated: false,
      source_status: 'verified',
      freshness: 'current',
      relation_status: 'unknown',
      supersedes: [],
      superseded_by: [],
      superseded_outside_filter: false,
      contradicts: [],
      contradicted_outside_filter: false,
      repo_commit: 'c'.repeat(40),
      forest_revision: null,
      index_stale: false,
      citations: [],
      degraded: [],
    };
    const eMeta = tools.memory_expand_unit.output.presentationMeta({}, expandedVal);
    assert(!JSON.stringify(eMeta).includes('PRIVATE-BODY-TEXT'));
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('7. traceLogPath records structured audit metadata only and never writes body or source content', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-p8-trace-'));
  const node = await createRepoNode(root, { repoId: 'repo-trace', scope: 'project' });
  try {
    const secretBody = 'TOP-SECRET-BODY-TOKEN-991827';
    const seeded = await seedUnit(node, {
      repoId: 'repo-trace',
      scope: 'project',
      sessionId: 's-trace-1',
      title: '审计测试',
      content: secretBody,
      memoryId: deterministicId('mru', { fixture: 'p8-trace-1' }),
    });
    const dbPath = path.join(root, 'trace-v2.sqlite');
    const traceLogPath = path.join(root, 'logs', 'tools-audit.jsonl');
    const { headCommit } = await buildSingleRepoV2Index(node, 'repo-trace', dbPath);
    const tools = byName(createMemoryTools({
      dbPath,
      sourceStore: node.sourceStore,
      repoId: 'repo-trace',
      repoPath: node.repoPath,
      repoCommit: headCommit,
      traceLogPath,
    }));

    await tools.memory_search.execute({ query: '审计测试', verify_citations: true });
    await tools.memory_expand_unit.execute({ memory_id: seeded.unit.memory_id });
    await tools.memory_read_source.execute({ pointer_id: seeded.unit.source_refs[0].pointer_id });

    const rawLog = await readFile(traceLogPath, 'utf8');
    assert(!rawLog.includes(secretBody));
    const lines = rawLog.trim().split(/\r?\n/).map((line) => JSON.parse(line));
    assert.equal(lines.length, 3);
    assert.deepEqual(lines.map((l) => l.tool_name), [
      TOOL_NAMES.search,
      TOOL_NAMES.expandUnit,
      TOOL_NAMES.readSource,
    ]);
    for (const line of lines) {
      assert.equal(typeof line.ts, 'string');
      assert.equal(typeof line.duration_ms, 'number');
      assert(Array.isArray(line.authorized_repo_ids));
      assert(Array.isArray(line.degraded));
    }
  } finally {
    node.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
