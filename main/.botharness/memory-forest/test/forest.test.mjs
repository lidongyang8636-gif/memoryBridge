import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createCapture, readCapturedEvents } from '../../memory-capture/capture.mjs';
import { sealSession } from '../../memory-capture/seal.mjs';
import { apply as applyPilot } from '../../memory-host-pilot/plugin.mjs';
import { createIsolatedMaintenancePrincipal } from '../../memory-maintenance/capability.mjs';
import { createLeaseManager } from '../../memory-maintenance/lease.mjs';
import { commitManifestFromStore, submitAndApplyMaintenance } from '../../memory-maintenance/loop.mjs';
import { deterministicId } from '../../memory-maintenance/request.mjs';
import { createRequestStore } from '../../memory-maintenance/store.mjs';
import { expandUnit, readSourceByPointer } from '../../memory-recall/expand.mjs';
import { runForestDoctor } from '../doctor.mjs';
import { readRepoHead, rebuildForestV2Index } from '../index.mjs';
import { computeForestRevision, extractRepoPolicies, normalizeForestManifest } from '../manifest.mjs';
import { authorizeForestRead, authorizeForestWrite, orderConflictingHits } from '../policy.mjs';
import { forestRecall, forestWrite } from '../service.mjs';
import { validateUnit } from '../../memory-capture/unit.mjs';

const PACKET_V2_SCHEMA_PATH = new URL('../../memory-service/schemas/context-packet-v2.schema.json', import.meta.url);
const sha256Hex = (bytes) => createHash('sha256').update(bytes).digest('hex');

function git(cwd, args) {
  return execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'core.hooksPath=NUL', ...args], {
    cwd,
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
  }).toString('utf8').trim();
}

function validateAgainstSchema(schema, value, rootSchema = schema, at = '$') {
  if (schema.$ref) {
    const refPath = schema.$ref.replace(/^#\//, '').split('/');
    let target = rootSchema;
    for (const part of refPath) target = target[part];
    return validateAgainstSchema(target, value, rootSchema, at);
  }
  const type = value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value;
  const types = Array.isArray(schema.type) ? schema.type : schema.type ? [schema.type] : [];
  if (types.length && !types.includes(type) && !(types.includes('integer') && Number.isSafeInteger(value))) {
    throw new Error(`${at}: expected ${types.join('|')}, got ${type}`);
  }
  if (schema.const !== undefined && value !== schema.const) throw new Error(`${at}: const mismatch`);
  if (schema.enum && !schema.enum.includes(value)) throw new Error(`${at}: enum mismatch (${value})`);
  if (type === 'string' && schema.pattern && !new RegExp(schema.pattern).test(value)) {
    throw new Error(`${at}: pattern mismatch (${value})`);
  }
  if (type === 'object') {
    for (const key of schema.required ?? []) {
      if (!(key in value)) throw new Error(`${at}.${key}: required`);
    }
    for (const [key, item] of Object.entries(value)) {
      if (schema.properties?.[key]) {
        validateAgainstSchema(schema.properties[key], item, rootSchema, `${at}.${key}`);
      } else if (schema.additionalProperties === false) {
        throw new Error(`${at}.${key}: unexpected field`);
      } else if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
        validateAgainstSchema(schema.additionalProperties, item, rootSchema, `${at}.${key}`);
      }
    }
  }
  if (type === 'array' && schema.items) {
    value.forEach((item, idx) => validateAgainstSchema(item, schema.items, rootSchema, `${at}[${idx}]`));
  }
}

async function snapshotTree(root) {
  const out = [];
  async function walk(dir) {
    const entries = (await readdir(dir, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const rel = path.relative(root, full).replaceAll(path.sep, '/');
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

async function createRepoNode(forestRoot, { repoId, scope, writable, readers, writers, precedence, conflictPolicy = 'preserve' }) {
  const nodeDir = path.join(forestRoot, repoId);
  const repoPath = path.join(nodeDir, 'repo');
  const sourceStore = path.join(nodeDir, 'source-store');
  await mkdir(repoPath, { recursive: true });
  await mkdir(sourceStore, { recursive: true });
  git(repoPath, ['init']);
  git(repoPath, ['config', 'user.name', 'Forest Test']);
  git(repoPath, ['config', 'user.email', 'forest@example.invalid']);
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
      conflict_policy: conflictPolicy,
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
  return res;
}

async function setupFourRepoForest() {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-p7-forest-'));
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
    forest_id: 'forest-test-main',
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

function createMockCtx() {
  const handlers = new Map();
  return {
    on(event, fn, opts) {
      const list = handlers.get(event) ?? [];
      if (opts?.prepend) list.unshift(fn);
      else list.push(fn);
      handlers.set(event, list);
    },
    async dispatchPreStep(payload, baseDecision) {
      const list = handlers.get('agent/pre-step') ?? [];
      let idx = 0;
      const run = async () => {
        if (idx >= list.length) return baseDecision;
        return list[idx++](payload, run);
      };
      return run();
    },
  };
}

function createFakeSession(id) {
  const events = [];
  let surfaceNodes = [];
  return {
    id,
    surface: {
      get nodes() { return surfaceNodes; },
      set nodes(next) { surfaceNodes = next; },
    },
    appendEvent(type, data) {
      const seq = events.length;
      const ev = { seq, type, data };
      events.push(ev);
      if (type === 'user/message') surfaceNodes.push(seq);
      return ev;
    },
    replaceSurface(seqList) {
      surfaceNodes = [...seqList];
    },
    snapshotEvents() {
      return events.slice();
    },
  };
}

test('1. forest manifest validation enforces path aliases, uniqueness, writability, and deterministic forest_revision', () => {
  const baseRepo = {
    repo_id: 'repo-a',
    path: 'E:/forest/repo-a',
    source_store: 'E:/forest/store-a',
    scope: 'project',
    writable: true,
    readers: ['agent-1'],
    writers: ['agent-1'],
  };
  const ok = normalizeForestManifest({
    schema_version: 1,
    forest_id: 'main-forest',
    repositories: [baseRepo],
  });
  assert.equal(ok.repositories.length, 1);

  assert.throws(
    () => normalizeForestManifest({ schema_version: 1, forest_id: 'f', repositories: [{ ...baseRepo, path: 'relative/path' }] }),
    /absolute path/,
  );
  assert.throws(
    () => normalizeForestManifest({
      schema_version: 1,
      forest_id: 'f',
      repositories: [
        baseRepo,
        { ...baseRepo, repo_id: 'repo-b', path: 'e:\\FOREST\\repo-a', source_store: 'E:/forest/store-b' },
      ],
    }),
    /duplicate repository path/,
  );
  assert.throws(
    () => normalizeForestManifest({
      schema_version: 1,
      forest_id: 'f',
      repositories: [{ ...baseRepo, source_of_truth: 'projection', writable: true }],
    }),
    /non-canonical repository cannot be writable/,
  );
  assert.throws(
    () => normalizeForestManifest({
      schema_version: 1,
      forest_id: 'f',
      repositories: [{ ...baseRepo, writable: false, writers: ['agent-1'] }],
    }),
    /read-only repository cannot declare writers/,
  );

  const r1 = computeForestRevision({ forestId: 'f', repoCommits: { b: '2'.repeat(40), a: '1'.repeat(40) } });
  const r2 = computeForestRevision({ forestId: 'f', repoCommits: { a: '1'.repeat(40), b: '2'.repeat(40) } });
  assert.equal(r1, r2);
  assert.match(r1, /^for_[0-9a-f]{24}$/);

  const ord = orderConflictingHits(
    [
      { memory_id: 'm1', repo_id: 'user-memory', contradicts: ['m2'] },
      { memory_id: 'm2', repo_id: 'project-memory', contradicts: ['m1'] },
    ],
    { 'user-memory': 100, 'project-memory': 200 },
  );
  assert.deepEqual(ord.map((h) => h.memory_id), ['m2', 'm1']);
});

test('2. 4-repo forest read/write authorization blocks unauthorized reads and read-only/private writes', async () => {
  const f = await setupFourRepoForest();
  try {
    await seedUnit(f.nodes['user-memory'], {
      repoId: 'user-memory',
      scope: 'user',
      sessionId: 's-u1',
      title: '用户默认灰度端口',
      content: '用户偏好灰度端口设为 38471。',
      memoryId: deterministicId('mru', { fixture: 'user-port-1' }),
    });
    const sharedUnit = await seedUnit(f.nodes['shared-skills'], {
      repoId: 'shared-skills',
      scope: 'shared',
      sessionId: 's-s1',
      title: '共享只读规范',
      content: '共享规范：灰度变更必须保留旧端口说明。',
      memoryId: deterministicId('mru', { fixture: 'shared-rule-1' }),
    });
    const privUnit = await seedUnit(f.nodes['private-vault'], {
      repoId: 'private-vault',
      scope: 'user',
      sessionId: 's-p1',
      title: '私有密钥说明',
      content: '私有秘密：灰度令牌 SECRET-99999 不可泄露。',
      memoryId: deterministicId('mru', { fixture: 'private-secret-1' }),
    });
    void sharedUnit;

    const built = await rebuildForestV2Index({ manifest: f.manifest, dbPath: f.dbPath });
    assert.equal(built.count, 3);

    // agent-project requests ALL 4 repos including private-vault -> private-vault denied, zero leak!
    const recall = await forestRecall({
      manifest: f.manifest,
      actor: 'agent-project',
      query: '灰度端口 秘密 SECRET-99999 规范',
      requestedRepoIds: ['user-memory', 'project-memory', 'shared-skills', 'private-vault'],
      dbPath: f.dbPath,
    });
    assert.equal(recall.status, 'ok');
    assert.deepEqual(recall.allowed_repo_ids, ['project-memory', 'shared-skills', 'user-memory']);
    assert.deepEqual(recall.denied_repos.map((d) => d.repo_id), ['private-vault']);
    assert(!recall.packet.content.includes('SECRET-99999'));
    assert(!recall.packet.content.includes(privUnit.unit.memory_id));
    assert.equal(recall.episodes.hits.length, 2);

    // Write policy denials touch ZERO new requests / leases
    const sharedReqBefore = f.nodes['shared-skills'].store.listRequests().length;
    const roWrite = await forestWrite({
      manifest: f.manifest,
      actor: 'maintainer-shared-skills',
      repoId: 'shared-skills',
      scope: 'shared',
      dbPath: f.dbPath,
      store: f.nodes['shared-skills'].store,
      lease: f.nodes['shared-skills'].lease,
      principal: f.nodes['shared-skills'].principal,
      manifestFiles: [],
      title: 'bad',
      content: 'should fail',
      evidenceRef: { asset_id: 'a', object_hash: 'sha256:' + '0'.repeat(64), locator: 'session:s/seq:1' },
      sourceEpisodeRef: { capture_id: 'c', locator: 'session:s/seq:1' },
    });
    assert.equal(roWrite.status, 'denied');
    assert.equal(roWrite.reason, 'repository-read-only');
    assert.equal(f.nodes['shared-skills'].store.listRequests().length, sharedReqBefore);

    const userWriteAuth = authorizeForestWrite({ manifest: f.manifest, actor: 'agent-project', repoId: 'user-memory', scope: 'user' });
    assert.equal(userWriteAuth.status, 'deny');
    assert.equal(userWriteAuth.reason, 'writer-unauthorized');

    const privReadAuth = authorizeForestRead({ manifest: f.manifest, actor: 'agent-project', requestedRepoIds: ['private-vault'] });
    assert.deepEqual(privReadAuth.allowedRepoIds, []);
    assert.deepEqual(privReadAuth.deniedRepoIds, ['private-vault']);

    // Authorized write to project-memory via forestWrite requires actor === principal.agent_id
    const pNode = f.nodes['project-memory'];
    const pCap = createCapture({ root: pNode.nodeDir, storeEventTypes: ['user/message'], now: () => new Date('2026-12-25T10:10:00.000Z') });
    await pCap.capture([{
      sessionId: 's-proj-w1',
      type: 'user/message',
      seq: 1,
      time: '2026-12-25T10:10:00.000Z',
      data: { turn: 1, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '项目灰度端口为 39512。' }] },
    }]);
    const pSealed = await sealSession({ root: pNode.nodeDir, sessionId: 's-proj-w1', flush: true });
    const pRow = (await readCapturedEvents(pNode.nodeDir, 's-proj-w1'))[0];
    const pC1 = await commitManifestFromStore({ repoPath: pNode.repoPath, sourceStore: pNode.sourceStore, allowedRoots: [f.root] });
    const agentProjectPrincipal = await createIsolatedMaintenancePrincipal({
      repoPath: pNode.repoPath,
      sourceStore: pNode.sourceStore,
      repoId: 'project-memory',
      scope: 'project',
      agentId: 'agent-project',
      allowedRoots: [f.root],
    });
    const okWrite = await forestWrite({
      manifest: f.manifest,
      actor: 'agent-project',
      repoId: 'project-memory',
      scope: 'project',
      dbPath: f.dbPath,
      store: pNode.store,
      lease: pNode.lease,
      principal: agentProjectPrincipal,
      manifestFiles: pC1.manifestFiles,
      sourceCommit: pC1.manifestCommit,
      changeKind: 'create',
      title: '项目灰度端口',
      content: '项目灰度端口为 39512。',
      evidenceRef: { asset_id: pRow.asset_id, object_hash: pRow.object_hash, locator: 'session:s-proj-w1/turn:1/seq:1' },
      sourceEpisodeRef: { capture_id: pRow.capture_id, segment_hash: pSealed.segments[0].sha256, locator: 'session:s-proj-w1/turn:1/seq:1' },
      recordedAt: '2026-12-25T10:10:00.000Z',
    });
    assert.equal(okWrite.status, 'applied');
    assert.equal(okWrite.index_state, 'fresh');
    assert.notEqual(okWrite.forest_revision, built.forest_revision);

    // P2-7: actor !== principal.agent_id MUST be denied before touching store/lease/Git
    const pReqBefore = pNode.store.listRequests().length;
    const mismatchWrite = await forestWrite({
      manifest: f.manifest,
      actor: 'agent-project',
      repoId: 'project-memory',
      scope: 'project',
      dbPath: f.dbPath,
      store: pNode.store,
      lease: pNode.lease,
      principal: pNode.principal, // maintainer-project-memory !== agent-project
      manifestFiles: pC1.manifestFiles,
      sourceCommit: pC1.manifestCommit,
      changeKind: 'create',
      title: 'mismatch',
      content: 'should be denied',
      evidenceRef: { asset_id: pRow.asset_id, object_hash: pRow.object_hash, locator: 'session:s-proj-w1/turn:1/seq:1' },
      sourceEpisodeRef: { capture_id: pRow.capture_id, segment_hash: pSealed.segments[0].sha256, locator: 'session:s-proj-w1/turn:1/seq:1' },
    });
    assert.equal(mismatchWrite.status, 'denied');
    assert.equal(mismatchWrite.reason, 'actor-principal-mismatch');
    assert.equal(pNode.store.listRequests().length, pReqBefore);

    // Test roWrite also checks actor === principal.agent_id by matching principal
    const roPrincipal = await createIsolatedMaintenancePrincipal({
      repoPath: f.nodes['shared-skills'].repoPath,
      sourceStore: f.nodes['shared-skills'].sourceStore,
      repoId: 'shared-skills',
      scope: 'shared',
      agentId: 'agent-project',
      allowedRoots: [f.root],
    });
    const roWriteMatched = await forestWrite({
      manifest: f.manifest,
      actor: 'agent-project',
      repoId: 'shared-skills',
      scope: 'shared',
      dbPath: f.dbPath,
      store: f.nodes['shared-skills'].store,
      lease: f.nodes['shared-skills'].lease,
      principal: roPrincipal,
      manifestFiles: [],
      title: 'bad',
      content: 'should fail',
      evidenceRef: { asset_id: 'a', object_hash: 'sha256:' + '0'.repeat(64), locator: 'session:s/seq:1' },
      sourceEpisodeRef: { capture_id: 'c', locator: 'session:s/seq:1' },
    });
    assert.equal(roWriteMatched.status, 'denied');
    assert.equal(roWriteMatched.reason, 'repository-read-only');
    assert.equal(f.nodes['shared-skills'].store.listRequests().length, sharedReqBefore);
  } finally {
    await f.cleanup();
  }
});

test('3. cross-repo conflicts preserve both units, order by precedence, validate Packet v2 schema, and hide unauthorized conflicts', async () => {
  const f = await setupFourRepoForest();
  const schemaV2 = JSON.parse(await readFile(PACKET_V2_SCHEMA_PATH, 'utf8'));
  try {
    const userUnit = await seedUnit(f.nodes['user-memory'], {
      repoId: 'user-memory',
      scope: 'user',
      sessionId: 's-cu',
      title: '用户灰度端口偏好',
      content: '灰度端口偏好为 38471。',
      memoryId: deterministicId('mru', { fixture: 'conflict-user-1' }),
    });
    const projUnit = await seedUnit(f.nodes['project-memory'], {
      repoId: 'project-memory',
      scope: 'project',
      sessionId: 's-cp',
      title: '项目灰度端口要求',
      content: '项目灰度端口要求为 39512。',
      memoryId: deterministicId('mru', { fixture: 'conflict-proj-1' }),
      contradicts: [userUnit.unit.memory_id],
    });
    // Unauthorized private-vault unit also contradicts project-memory -> MUST NOT leak to agent-project!
    const privConflict = await seedUnit(f.nodes['private-vault'], {
      repoId: 'private-vault',
      scope: 'user',
      sessionId: 's-cpriv',
      title: '私有灰度端口冲突',
      content: '灰度端口私有覆写 49999。',
      memoryId: deterministicId('mru', { fixture: 'conflict-priv-1' }),
      contradicts: [projUnit.unit.memory_id],
    });

    await rebuildForestV2Index({ manifest: f.manifest, dbPath: f.dbPath });
    const recall = await forestRecall({
      manifest: f.manifest,
      actor: 'agent-project',
      query: '灰度端口',
      dbPath: f.dbPath,
    });
    assert.equal(recall.status, 'ok');
    assert.equal(recall.episodes.hits.length, 2);
    // Higher precedence (project-memory: 200) ordered BEFORE user-memory (100), BOTH preserved!
    assert.deepEqual(
      recall.episodes.hits.map((h) => h.memory_id),
      [projUnit.unit.memory_id, userUnit.unit.memory_id],
    );
    assert.equal(recall.packet.version_bound.forest_revision, recall.forest_revision);
    assert(recall.packet.content.includes(`conflicts_with: ${userUnit.unit.memory_id} (policy=preserve; both retained)`));
    assert(recall.packet.content.includes(`conflicts_with: ${projUnit.unit.memory_id} (policy=preserve; both retained)`));
    assert(recall.packet.content.includes('repo_id=project-memory; scope=project; precedence=200'));
    assert(recall.packet.content.includes('repo_id=user-memory; scope=user; precedence=100'));
    // Zero leak of unauthorized private-vault conflict!
    assert(!recall.packet.content.includes(privConflict.unit.memory_id));
    assert(!recall.packet.content.includes('49999'));
    assert.deepEqual(recall.episodes.hits[0].contradicts, [userUnit.unit.memory_id]);
    assert.equal('contradicted_outside_filter' in recall.episodes.hits[0], false);
    // Strict JSON Schema validation (including version_bound.forest_revision and retrieval_engine v2-projection fields)
    validateAgainstSchema(schemaV2, recall.packet);
  } finally {
    await f.cleanup();
  }
});

test('4. multi-repo expandUnit/readSourceByPointer stay read-only, and plugin Forest mode preserves conflicts across compaction', async () => {
  const f = await setupFourRepoForest();
  try {
    const userUnit = await seedUnit(f.nodes['user-memory'], {
      repoId: 'user-memory',
      scope: 'user',
      sessionId: 's-eu',
      title: '用户端口规则',
      content: '灰度端口用户默认 38471。',
      memoryId: deterministicId('mru', { fixture: 'exp-user-1' }),
    });
    const projUnit = await seedUnit(f.nodes['project-memory'], {
      repoId: 'project-memory',
      scope: 'project',
      sessionId: 's-ep',
      title: '项目端口规则',
      content: '灰度端口项目强制 39512。',
      memoryId: deterministicId('mru', { fixture: 'exp-proj-1' }),
      contradicts: [userUnit.unit.memory_id],
    });
    const built = await rebuildForestV2Index({ manifest: f.manifest, dbPath: f.dbPath });

    const beforeSnaps = {};
    for (const [id, node] of Object.entries(f.nodes)) {
      beforeSnaps[id] = await snapshotTree(node.sourceStore);
    }

    const expScope = { repo_ids: ['user-memory', 'project-memory'], scopes: ['user', 'project'] };
    const expandedUser = await expandUnit({
      memoryId: userUnit.unit.memory_id,
      scope: expScope,
      dbPath: f.dbPath,
      sourceStores: built.source_stores,
      memoryRepos: built.memory_repos,
      repoCommits: built.repo_commits,
    });
    assert.equal(expandedUser.status, 'ok');
    assert.equal(expandedUser.source_status, 'verified');
    assert.deepEqual(expandedUser.contradicts, [projUnit.unit.memory_id]);

    const rawProj = await readSourceByPointer({
      pointerId: projUnit.unit.source_refs[0].pointer_id,
      scope: expScope,
      dbPath: f.dbPath,
      sourceStores: built.source_stores,
      memoryRepos: built.memory_repos,
    });
    assert.equal(rawProj.status, 'verified');
    assert(rawProj.content.includes('39512'));

    // plugin.mjs Forest mode + post-compact remount preserves cross-repo conflicts and stays within budget
    const traceLogPath = path.join(f.root, 'forest-pilot-trace.jsonl');
    const ctx = createMockCtx();
    applyPilot(ctx, {
      forestManifestPath: f.manifestPath,
      actor: 'agent-project',
      dbPath: f.dbPath,
      mountPolicy: 'session-start-and-post-compact',
      budgetBytes: 4000,
      topK: 5,
      traceLogPath,
    });

    const session = createFakeSession('sess-forest-pilot-1');
    const agent = { id: session.id, session };
    const t1 = await ctx.dispatchPreStep(
      { agent, turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '灰度端口规则是什么？', source: { kind: 'user' } }] },
    );
    const t1Text = t1.messages[1].content[0].text;
    assert(t1Text.includes(`conflicts_with: ${userUnit.unit.memory_id}`));
    assert(t1Text.includes(projUnit.unit.source_refs[0].pointer_id));
    assert(t1Text.includes(userUnit.unit.source_refs[0].pointer_id));
    const snap1 = session.appendEvent('user/message', t1.messages[1]);

    session.appendEvent('compaction/start', { compactionId: 'cmp_f1' });
    session.appendEvent('compaction/summary', {
      compactionId: 'cmp_f1',
      summary: [{ type: 'text', text: 'Neutral summary.' }],
      shadowedSeqs: [snap1.seq],
    });
    const cp = session.appendEvent('user/message', { role: 'user', content: 'cp', source: { kind: 'compact-checkpoint' } });
    session.replaceSurface([cp.seq]);
    session.appendEvent('compaction/end', { compactionId: 'cmp_f1' });

    const t2 = await ctx.dispatchPreStep(
      { agent, turn: 2, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '刚才两条呢？', source: { kind: 'user' } }] },
    );
    const t2Text = t2.messages[1].content[0].text;
    assert(t2Text.includes(`conflicts_with: ${userUnit.unit.memory_id}`));
    assert(t2Text.includes(`conflicts_with: ${projUnit.unit.memory_id}`));
    assert(Buffer.byteLength(t2Text, 'utf8') <= 4000);

    const authRepos = f.manifest.repositories.filter((r) => ['project-memory', 'shared-skills', 'user-memory'].includes(r.repo_id));
    const expectedAuthRevision = computeForestRevision({
      forestId: 'forest-test-main',
      repoCommits: {
        'project-memory': built.repo_commits['project-memory'],
        'shared-skills': built.repo_commits['shared-skills'],
        'user-memory': built.repo_commits['user-memory'],
      },
      repoPolicies: extractRepoPolicies(authRepos),
    });
    const traces = (await readFile(traceLogPath, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(traces[1].trigger, 'post-compact');
    assert.equal(traces[1].forest_id, 'forest-test-main');
    // Scoped forest_revision MUST exclude unauthorized private-vault so its commit churn never leaks!
    assert.equal(traces[1].forest_revision, expectedAuthRevision);
    assert.notEqual(traces[1].forest_revision, built.forest_revision);
    assert.deepEqual(traces[1].allowed_repo_ids, ['project-memory', 'shared-skills', 'user-memory']);
    assert.deepEqual(traces[1].denied_repo_ids, ['private-vault']);

    // Verify all 4 source-stores remain strictly unmodified (100% read-only)
    for (const [id, node] of Object.entries(f.nodes)) {
      assert.deepEqual(await snapshotTree(node.sourceStore), beforeSnaps[id]);
    }
  } finally {
    await f.cleanup();
  }
});

test('5. read-only runForestDoctor detects healthy forest, stale-index, broken-pointer, and cross-repo duplicate memory_id', async () => {
  const f = await setupFourRepoForest();
  try {
    const u1 = await seedUnit(f.nodes['user-memory'], {
      repoId: 'user-memory',
      scope: 'user',
      sessionId: 's-du',
      title: '用户基准',
      content: '用户基准值 100。',
      memoryId: deterministicId('mru', { fixture: 'doc-user-1' }),
    });
    const p1 = await seedUnit(f.nodes['project-memory'], {
      repoId: 'project-memory',
      scope: 'project',
      sessionId: 's-dp',
      title: '项目冲突',
      content: '项目冲突值 200。',
      memoryId: deterministicId('mru', { fixture: 'doc-proj-1' }),
      contradicts: [u1.unit.memory_id],
    });
    await rebuildForestV2Index({ manifest: f.manifest, dbPath: f.dbPath });

    // Healthy forest
    const healthy = await runForestDoctor({ manifest: f.manifest, dbPath: f.dbPath });
    assert.equal(healthy.ok, true, JSON.stringify(healthy.issues));
    assert.equal(healthy.counts.units, 2);
    assert.equal(healthy.counts.verified_pointers, 2);
    assert.equal(healthy.counts.broken_pointers, 0);
    assert.equal(healthy.counts.unresolved_conflicts, 1);

    // Out-of-band commit in user-memory -> stale-index
    const uHead = readRepoHead(f.nodes['user-memory'].repoPath);
    const nextHead = git(f.nodes['user-memory'].repoPath, ['commit-tree', `${uHead}^{tree}`, '-p', uHead, '-m', 'drift']);
    git(f.nodes['user-memory'].repoPath, ['update-ref', 'HEAD', nextHead, uHead]);
    const stale = await runForestDoctor({ manifest: f.manifest, dbPath: f.dbPath });
    assert.equal(stale.ok, false);
    assert(stale.issues.some((i) => i.kind === 'stale-index'));

    // Tamper CAS object in project-memory -> broken-pointer
    const hex = p1.unit.source_refs[0].object_hash.replace(/^sha256:/, '');
    const objFile = path.join(f.nodes['project-memory'].sourceStore, 'objects', 'sha256', hex.slice(0, 2), hex.slice(2, 4), hex);
    const origBytes = await readFile(objFile);
    await writeFile(objFile, 'CORRUPTED', 'utf8');
    const broken = await runForestDoctor({ manifest: f.manifest, dbPath: f.dbPath });
    assert.equal(broken.ok, false);
    assert(broken.issues.some((i) => i.kind === 'broken-pointer' && i.repo_id === 'project-memory'));
    await writeFile(objFile, origBytes);

    // Cross-repo duplicate memory_id -> detected by both doctor and rebuildForestV2Index
    await seedUnit(f.nodes['shared-skills'], {
      repoId: 'shared-skills',
      scope: 'shared',
      sessionId: 's-dup',
      title: '重复 ID',
      content: '重复 memory_id 测试。',
      memoryId: u1.unit.memory_id,
    });
    const dupDoc = await runForestDoctor({ manifest: f.manifest, dbPath: null });
    assert.equal(dupDoc.ok, false);
    assert(dupDoc.issues.some((i) => i.kind === 'duplicate-memory-id' && i.memory_id === u1.unit.memory_id));
    await assert.rejects(
      () => rebuildForestV2Index({ manifest: f.manifest, dbPath: f.dbPath }),
      /duplicate memory_id across forest repositories/,
    );
  } finally {
    await f.cleanup();
  }
});

test('6. P1-1 stale forest index honesty, P2-1 policy-bound revision, P2-2 empty requestedRepoIds, and P1-2/P3 manifest guards', async () => {
  // P1-2: unsupported conflict_policy values fail closed
  const baseRepo = {
    repo_id: 'repo-p12',
    path: 'E:/p12/repo',
    source_store: 'E:/p12/store',
    scope: 'project',
    writable: true,
    readers: ['agent'],
    writers: ['agent'],
  };
  assert.throws(
    () => normalizeForestManifest({ schema_version: 1, forest_id: 'f', repositories: [{ ...baseRepo, conflict_policy: 'require_review' }] }),
    /unsupported conflict_policy "require_review"/,
  );
  assert.throws(
    () => normalizeForestManifest({ schema_version: 1, forest_id: 'f', repositories: [{ ...baseRepo, conflict_policy: 'supersede' }] }),
    /unsupported conflict_policy "supersede"/,
  );

  // P3: nested repo / source_store paths rejected
  assert.throws(
    () => normalizeForestManifest({
      schema_version: 1,
      forest_id: 'f',
      repositories: [{ ...baseRepo, source_store: 'E:/p12/repo/nested-store' }],
    }),
    /nested or overlapping paths/,
  );

  const f = await setupFourRepoForest();
  try {
    await seedUnit(f.nodes['user-memory'], {
      repoId: 'user-memory',
      scope: 'user',
      sessionId: 's-st-u',
      title: '用户灰度端口',
      content: '用户灰度端口为 38471。',
      memoryId: deterministicId('mru', { fixture: 'stale-u1' }),
    });
    const built = await rebuildForestV2Index({ manifest: f.manifest, dbPath: f.dbPath });

    // P2-2: requestedRepoIds: [] behaves like null (unfiltered), NOT deny-all
    const emptyReq = authorizeForestRead({ manifest: f.manifest, actor: 'agent-project', requestedRepoIds: [] });
    const nullReq = authorizeForestRead({ manifest: f.manifest, actor: 'agent-project', requestedRepoIds: null });
    assert.deepEqual(emptyReq.allowedRepoIds, nullReq.allowedRepoIds);

    // Capture indexed 3-repo revision before out-of-band commit
    const freshRecall = await forestRecall({
      manifest: f.manifest,
      actor: 'agent-project',
      query: '灰度端口',
      dbPath: f.dbPath,
    });
    assert.equal(freshRecall.index_stale, false);
    assert.equal(freshRecall.packet.version_bound.bound, true);
    const indexedRevBefore = freshRecall.packet.version_bound.forest_revision;

    // P1-1: commit new Unit to project-memory WITHOUT rebuilding index -> honest bound=false + forest-index-stale
    await seedUnit(f.nodes['project-memory'], {
      repoId: 'project-memory',
      scope: 'project',
      sessionId: 's-st-p',
      title: '新增项目端口',
      content: '项目新增灰度端口 39512。',
      memoryId: deterministicId('mru', { fixture: 'stale-p1' }),
    });
    const staleRecall = await forestRecall({
      manifest: f.manifest,
      actor: 'agent-project',
      query: '灰度端口',
      dbPath: f.dbPath,
    });
    assert.equal(staleRecall.index_stale, true);
    assert.equal(staleRecall.packet.version_bound.bound, false);
    assert.equal(staleRecall.packet.version_bound.forest_revision, indexedRevBefore);
    assert.notEqual(staleRecall.live_forest_revision, indexedRevBefore);
    assert(staleRecall.packet.degraded.some((d) => d.reason === 'forest-index-stale'));

    // Rebuild index -> bound=true again
    const rebuilt = await rebuildForestV2Index({ manifest: f.manifest, dbPath: f.dbPath });
    assert.notEqual(rebuilt.forest_revision, built.forest_revision);
    const afterRebuild = await forestRecall({
      manifest: f.manifest,
      actor: 'agent-project',
      query: '灰度端口',
      dbPath: f.dbPath,
    });
    assert.equal(afterRebuild.index_stale, false);
    assert.equal(afterRebuild.packet.version_bound.bound, true);

    // P2-1: changing precedence changes BOTH forest_revision and plan_id, and marks stale
    const alteredManifest = normalizeForestManifest({
      ...f.manifest,
      repositories: f.manifest.repositories.map((r) => (
        r.repo_id === 'user-memory' ? { ...r, precedence: 500 } : r
      )),
    });
    const policyRecall = await forestRecall({
      manifest: alteredManifest,
      actor: 'agent-project',
      query: '灰度端口',
      dbPath: f.dbPath,
    });
    assert.equal(policyRecall.index_stale, true);
    assert.equal(policyRecall.packet.version_bound.bound, false);
    assert.notEqual(policyRecall.live_forest_revision, afterRebuild.live_forest_revision);
    assert.notEqual(policyRecall.plan.plan_id, afterRebuild.plan.plan_id);
    const policyDoctor = await runForestDoctor({ manifest: alteredManifest, dbPath: f.dbPath });
    assert.equal(policyDoctor.ok, false);
    assert(policyDoctor.issues.some((i) => i.kind === 'stale-index' && i.detail === 'forest-policy-drift'));

    // R1: changing ONLY a repo's scope (without rebuilding index) MUST mark bound=false + forest-index-stale
    const scopeAlteredManifest = normalizeForestManifest({
      ...f.manifest,
      repositories: f.manifest.repositories.map((r) => (
        r.repo_id === 'user-memory' ? { ...r, scope: 'project' } : r
      )),
    });
    const scopeRecall = await forestRecall({
      manifest: scopeAlteredManifest,
      actor: 'agent-project',
      query: '灰度端口',
      dbPath: f.dbPath,
    });
    assert.equal(scopeRecall.index_stale, true);
    assert.equal(scopeRecall.packet.version_bound.bound, false);
    assert(scopeRecall.packet.degraded.some((d) => d.reason === 'forest-index-stale'));
    assert.equal(
      scopeRecall.packet.version_bound.forest_revision,
      afterRebuild.packet.version_bound.forest_revision,
    );
    assert.notEqual(scopeRecall.live_forest_revision, scopeRecall.packet.version_bound.forest_revision);
    const scopeDoctor = await runForestDoctor({ manifest: scopeAlteredManifest, dbPath: f.dbPath });
    assert.equal(scopeDoctor.ok, false);
    assert(scopeDoctor.issues.some((i) => i.kind === 'stale-index' && i.detail === 'forest-policy-drift'));

    // R1 variant: legacy index missing forest_repo_policies MUST mark bound=false + forest-index-stale
    const legacyNoPoliciesDb = path.join(path.dirname(f.dbPath), 'legacy-no-policies.sqlite');
    await copyFile(f.dbPath, legacyNoPoliciesDb);
    {
      const ldb = new DatabaseSync(legacyNoPoliciesDb);
      try {
        ldb.prepare("DELETE FROM index_state WHERE key = 'forest_repo_policies'").run();
      } finally {
        ldb.close();
      }
    }
    const legacyRecall = await forestRecall({
      manifest: f.manifest,
      actor: 'agent-project',
      query: '灰度端口',
      dbPath: legacyNoPoliciesDb,
    });
    assert.equal(legacyRecall.index_stale, true);
    assert.equal(legacyRecall.packet.version_bound.bound, false);
    assert(legacyRecall.packet.degraded.some((d) => d.reason === 'forest-index-stale'));
    assert.notEqual(legacyRecall.packet.version_bound.forest_revision, legacyRecall.live_forest_revision);

    // P3-1: missing forest_repo_commits MUST NOT leak full-DB forest_revision
    const missingCommitsDb = path.join(path.dirname(f.dbPath), 'missing-commits.sqlite');
    await copyFile(f.dbPath, missingCommitsDb);
    {
      const mdb = new DatabaseSync(missingCommitsDb);
      try {
        mdb.prepare("DELETE FROM index_state WHERE key = 'forest_repo_commits'").run();
      } finally {
        mdb.close();
      }
    }
    const missingCommitsRecall = await forestRecall({
      manifest: f.manifest,
      actor: 'agent-project',
      query: '灰度端口',
      dbPath: missingCommitsDb,
    });
    assert.equal(missingCommitsRecall.index_stale, true);
    assert.equal(missingCommitsRecall.packet.version_bound.bound, false);
    assert.equal(missingCommitsRecall.packet.version_bound.forest_revision, null);
    assert.notEqual(missingCommitsRecall.packet.version_bound.forest_revision, rebuilt.forest_revision);
    assert(missingCommitsRecall.packet.degraded.some((d) => d.reason === 'forest-index-stale'));
  } finally {
    await f.cleanup();
  }
});

test('7. P2-3 pre-topK conflict ordering & truthful Packet v2 retention, P2-4 atomic rebuild fallback, P2-5 relation validation, P2-6 strict sourceStores, and P3 .git file', async () => {
  const f = await setupFourRepoForest();
  try {
    // P2-5: validateUnit & submitAndApplyMaintenance reject bad contradicts/supersedes
    const dummyRef = {
      kind: 'strong',
      capture_id: 'cap_1',
      asset_id: 'asset_1',
      object_hash: `sha256:${'a'.repeat(64)}`,
      locator: 'session:s/seq:1',
    };
    const { pointerId: mkPtr } = await import('../../memory-capture/unit.mjs');
    const validRef = { ...dummyRef, pointer_id: mkPtr(dummyRef) };
    const selfId = deterministicId('mru', { fixture: 'self-rel-1' });
    assert.throws(
      () => validateUnit({
        memory_id: selfId,
        repo_id: 'repo-a',
        kind: 'fact',
        scope: 'project',
        title: 'self',
        body: 'x',
        recorded_at: '2026-12-25T00:00:00.000Z',
        valid_time: { from: '2026-12-25T00:00:00.000Z', to: null },
        credibility: 'direct_observation',
        source_refs: [validRef],
        contradicts: [selfId],
      }),
      /cannot reference itself/,
    );
    await assert.rejects(
      () => submitAndApplyMaintenance({
        repoPath: f.nodes['project-memory'].repoPath,
        sourceStore: f.nodes['project-memory'].sourceStore,
        repoId: 'project-memory',
        scope: 'project',
        store: f.nodes['project-memory'].store,
        lease: f.nodes['project-memory'].lease,
        principal: f.nodes['project-memory'].principal,
        manifestFiles: ['source-manifest/2026-12.jsonl'],
        changeKind: 'create',
        title: 'bad contradicts',
        content: 'should reject',
        contradicts: 'mru_01STRINGNOTARRAY0000000000',
        evidenceRef: { asset_id: 'a', object_hash: dummyRef.object_hash, locator: 'session:s/seq:1' },
        sourceEpisodeRef: { capture_id: 'c', locator: 'session:s/seq:1' },
      }),
      /contradicts must be an array/,
    );

    // P2-3: low-score high-precedence conflicting unit pulled ahead of lower-precedence unit with topK=1,
    // and Packet v2 truthfully prints "not in packet" instead of "both retained"!
    const lowPrecUnit = await seedUnit(f.nodes['user-memory'], {
      repoId: 'user-memory',
      scope: 'user',
      sessionId: 's-p23-u',
      title: '部署目标端口部署目标',
      content: '部署目标端口部署目标部署目标 38471。',
      memoryId: deterministicId('mru', { fixture: 'p23-low' }),
    });
    const highPrecUnit = await seedUnit(f.nodes['project-memory'], {
      repoId: 'project-memory',
      scope: 'project',
      sessionId: 's-p23-p',
      title: '部署补充',
      content: '补充：部署目标端口改为 39512。',
      memoryId: deterministicId('mru', { fixture: 'p23-high' }),
      contradicts: [lowPrecUnit.unit.memory_id],
    });
    const built = await rebuildForestV2Index({ manifest: f.manifest, dbPath: f.dbPath });

    const top1 = await forestRecall({
      manifest: f.manifest,
      actor: 'agent-project',
      query: '部署目标端口',
      topK: 1,
      budgetBytes: 4000,
      dbPath: f.dbPath,
    });
    assert.equal(top1.episodes.hits.length, 1);
    assert.equal(top1.episodes.hits[0].memory_id, highPrecUnit.unit.memory_id);
    assert(top1.packet.content.includes('(policy=preserve; not in packet)'));
    assert(!top1.packet.content.includes('both retained'));
    assert.equal(top1.packet.bytes, Buffer.byteLength(top1.packet.content, 'utf8'));

    // P2-6: strict sourceStores map never falls back to single sourceStore when repo is omitted from map
    const expMissingStore = await expandUnit({
      memoryId: highPrecUnit.unit.memory_id,
      scope: { repo_ids: ['project-memory'], scopes: ['project'] },
      dbPath: f.dbPath,
      sourceStore: f.nodes['project-memory'].sourceStore,
      sourceStores: { 'user-memory': f.nodes['user-memory'].sourceStore }, // intentionally omits project-memory
      memoryRepos: built.memory_repos,
      repoCommits: built.repo_commits,
    });
    assert.equal(expMissingStore.source_status, 'unknown');
    assert(expMissingStore.degraded.includes('source-store-unbound'));

    // P2-4: sibling repo corruption during forestWrite rebuild keeps C2 applied + old index intact!
    const pNode = f.nodes['project-memory'];
    const pCap = createCapture({ root: pNode.nodeDir, storeEventTypes: ['user/message'], now: () => new Date('2026-12-25T10:30:00.000Z') });
    await pCap.capture([{
      sessionId: 's-p24-w',
      type: 'user/message',
      seq: 1,
      time: '2026-12-25T10:30:00.000Z',
      data: { turn: 1, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '原子重建测试 41234。' }] },
    }]);
    const pSealed = await sealSession({ root: pNode.nodeDir, sessionId: 's-p24-w', flush: true });
    const pRow = (await readCapturedEvents(pNode.nodeDir, 's-p24-w'))[0];
    const pC1 = await commitManifestFromStore({ repoPath: pNode.repoPath, sourceStore: pNode.sourceStore, allowedRoots: [f.root] });
    const agentProjectPrincipal = await createIsolatedMaintenancePrincipal({
      repoPath: pNode.repoPath,
      sourceStore: pNode.sourceStore,
      repoId: 'project-memory',
      scope: 'project',
      agentId: 'agent-project',
      allowedRoots: [f.root],
    });
    // Temporarily break shared-skills rebuild by duplicating lowPrecUnit's memory_id in shared-skills
    await seedUnit(f.nodes['shared-skills'], {
      repoId: 'shared-skills',
      scope: 'shared',
      sessionId: 's-p24-dup',
      title: '冲突复制 ID',
      content: '触发重建失败。',
      memoryId: lowPrecUnit.unit.memory_id,
    });
    const behindRes = await forestWrite({
      manifest: f.manifest,
      actor: 'agent-project',
      repoId: 'project-memory',
      scope: 'project',
      dbPath: f.dbPath,
      store: pNode.store,
      lease: pNode.lease,
      principal: agentProjectPrincipal,
      manifestFiles: pC1.manifestFiles,
      sourceCommit: pC1.manifestCommit,
      changeKind: 'create',
      title: '原子重建测试',
      content: '原子重建测试 41234。',
      evidenceRef: { asset_id: pRow.asset_id, object_hash: pRow.object_hash, locator: 'session:s-p24-w/turn:1/seq:1' },
      sourceEpisodeRef: { capture_id: pRow.capture_id, segment_hash: pSealed.segments[0].sha256, locator: 'session:s-p24-w/turn:1/seq:1' },
      recordedAt: '2026-12-25T10:30:00.000Z',
    });
    assert.equal(behindRes.status, 'applied');
    assert.equal(behindRes.index_state, 'index.behind');
    assert(behindRes.index_rebuild_error.includes('duplicate memory_id'));
    // Old index remains intact and queryable (zero no-index window!)
    const stillReadable = await forestRecall({
      manifest: f.manifest,
      actor: 'agent-project',
      query: '部署目标端口',
      dbPath: f.dbPath,
    });
    assert.equal(stillReadable.status, 'ok');
    assert.equal(stillReadable.index_stale, true);

    // P3: runForestDoctor accepts worktree-style .git file (does not falsely flag missing-repo)
    const wtDir = path.join(f.root, 'wt-repo');
    await mkdir(wtDir, { recursive: true });
    await writeFile(path.join(wtDir, '.git'), `gitdir: ${path.join(f.nodes['user-memory'].repoPath, '.git')}\n`, 'utf8');
    const wtManifest = normalizeForestManifest({
      schema_version: 1,
      forest_id: 'wt-forest',
      repositories: [{
        repo_id: 'wt-user',
        path: wtDir,
        source_store: f.nodes['user-memory'].sourceStore,
        scope: 'user',
        writable: false,
        readers: ['agent-project'],
      }],
    });
    const wtDoc = await runForestDoctor({ manifest: wtManifest, dbPath: null });
    assert(!wtDoc.issues.some((i) => i.kind === 'missing-repo'));
  } finally {
    await f.cleanup();
  }
});
