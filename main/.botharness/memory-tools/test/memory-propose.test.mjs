import { resolveDefaultDshRoot } from '../../memory-recallplan/pack.mjs';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { createCapture, readCapturedEvents } from '../../memory-capture/capture.mjs';
import { sealSession } from '../../memory-capture/seal.mjs';
import { rebuildForestV2Index } from '../../memory-forest/index.mjs';
import { normalizeForestManifest } from '../../memory-forest/manifest.mjs';
import { createIsolatedMaintenancePrincipal } from '../../memory-maintenance/capability.mjs';
import { createLeaseManager } from '../../memory-maintenance/lease.mjs';
import { commitManifestFromStore, loadCanonicalUnitsFromRepo, submitAndApplyMaintenance } from '../../memory-maintenance/loop.mjs';
import { applyPendingProposal, createProposalQueue, rejectPendingProposal } from '../../memory-maintenance/proposal.mjs';
import { deterministicId } from '../../memory-maintenance/request.mjs';
import { createRequestStore } from '../../memory-maintenance/store.mjs';
import { buildIndex } from '../../memory-recall/index.mjs';
import {
  assertSupportedSubsetSchema,
  MEMORY_PROPOSE_OUTPUT_SCHEMA,
  MEMORY_PROPOSE_PARAMETERS_SCHEMA,
  TOOL_NAMES,
  validateSupportedJsonSchemaValue,
} from '../schemas.mjs';
import { createMemoryTools } from '../tools.mjs';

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
  const libFiles = await readdir(DSH_TOOLS_LIB_DIR);
  const sharedFile = libFiles.find((f) => /^shared-.*\.js$/.test(f));
  let assertToolDefinition = null;
  if (sharedFile) {
    const sharedMod = await import(pathToFileURL(path.join(DSH_TOOLS_LIB_DIR, sharedFile)).href);
    assertToolDefinition = Object.values(sharedMod).find((fn) => typeof fn === 'function' && fn.name === 'assertToolDefinition') ?? null;
  }
  assert.equal(typeof assertToolDefinition, 'function', 'real DSH assertToolDefinition must be resolved');
  return {
    assertObjectJsonSchema: dshTools.assertObjectJsonSchema,
    assertSupportedJsonSchema: dshTools.assertSupportedJsonSchema,
    validateJsonSchemaValue: dshTools.validateJsonSchemaValue,
    projectToolSchema: dshTools.projectToolSchema,
    assertToolDefinition,
  };
}

function assertValidOutput(dsh, schema, value) {
  assert.deepEqual(validateSupportedJsonSchemaValue(schema, value), []);
  assert.deepEqual(dsh.validateJsonSchemaValue(schema, value, 'value'), []);
}

function byName(tools) {
  return Object.fromEntries(tools.map((t) => [t.name, t]));
}

async function createRepoNode(root, { repoId, scope, writable = true, readers = ['*'], writers = ['*'], precedence = 100, agentId = null }) {
  const nodeDir = path.join(root, repoId);
  const repoPath = path.join(nodeDir, 'repo');
  const sourceStore = path.join(nodeDir, 'source-store');
  await mkdir(repoPath, { recursive: true });
  await mkdir(sourceStore, { recursive: true });
  git(repoPath, ['init']);
  git(repoPath, ['config', 'user.name', 'Propose Test']);
  git(repoPath, ['config', 'user.email', 'propose@example.invalid']);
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
    agentId: agentId ?? `maintainer-${repoId}`,
    allowedRoots: [root],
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

async function seedUnit(node, { repoId, scope, sessionId, title, content, memoryId = null, contradicts = [], timestamp = '2026-12-26T02:00:00.000Z' }) {
  const cap = createCapture({ root: node.nodeDir, storeEventTypes: ['user/message'], now: () => new Date(timestamp) });
  await cap.capture([{
    sessionId,
    type: 'user/message',
    seq: 1,
    time: timestamp,
    data: { turn: 1, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: content }] },
  }]);
  const sealed = await sealSession({ root: node.nodeDir, sessionId, flush: true });
  const row = (await readCapturedEvents(node.nodeDir, sessionId))[0];
  const c1 = await commitManifestFromStore({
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
    manifestFiles: c1.manifestFiles,
    sourceCommit: c1.manifestCommit,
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
  return { ...res, row, sealed, c1 };
}

async function buildSingleV2Index(node, repoId, dbPath) {
  const head = git(node.repoPath, ['rev-parse', 'HEAD']);
  const { records } = await loadCanonicalUnitsFromRepo({ repoPath: node.repoPath, repoId, revision: head });
  await buildIndex({ dbPath, records, projection: { mode: 'segmenter', stopwordProfile: 'keep_neg' } });
  return head;
}

test('1. opt-in memory_propose preserves 3-tool default, passes real DSH validation, and enforces config isolation', async () => {
  const dsh = await loadRealDshValidators();
  assertSupportedSubsetSchema(MEMORY_PROPOSE_PARAMETERS_SCHEMA);
  assertSupportedSubsetSchema(MEMORY_PROPOSE_OUTPUT_SCHEMA);
  dsh.assertObjectJsonSchema(MEMORY_PROPOSE_PARAMETERS_SCHEMA);
  dsh.assertSupportedJsonSchema(MEMORY_PROPOSE_OUTPUT_SCHEMA);

  const base = {
    dbPath: 'E:/tmp/p9/index.sqlite',
    sourceStore: 'E:/tmp/p9/source-store',
    repoId: 'repo-main',
    repoPath: 'E:/tmp/p9/repo',
    repoCommit: 'a'.repeat(40),
  };
  assert.equal(createMemoryTools(base).length, 3);

  const tools4 = createMemoryTools({
    ...base,
    enableProposeTool: true,
    writable: true,
    proposalDbPath: 'E:/tmp/p9/proposals.sqlite',
  });
  assert.equal(tools4.length, 4);
  const proposeTool = tools4.find((t) => t.name === TOOL_NAMES.propose);
  assert(proposeTool);
  dsh.assertToolDefinition(proposeTool);
  assert.equal(dsh.projectToolSchema(proposeTool).name, TOOL_NAMES.propose);
  assert.equal(proposeTool.isConcurrencySafe({}), false);

  // Config safety guards
  assert.throws(
    () => createMemoryTools({ ...base, enableProposeTool: true, writable: false, proposalDbPath: 'E:/tmp/p9/proposals.sqlite' }),
    /requires writable: true/,
  );
  assert.throws(
    () => createMemoryTools({ ...base, enableProposeTool: true, writable: true }),
    /proposalDbPath is required/,
  );
  assert.throws(
    () => createMemoryTools({ ...base, enableProposeTool: true, writable: true, proposalDbPath: base.dbPath }),
    /distinct from config\.dbPath/,
  );
  assert.throws(
    () => createMemoryTools({ ...base, enableProposeTool: true, writable: true, proposalDbPath: 'E:/tmp/p9/repo/proposals.sqlite' }),
    /outside repository and source-store/,
  );
  assert.throws(
    () => createMemoryTools({ ...base, enableProposeTool: true, writable: true, proposalDbPath: 'E:/tmp/p9/source-store/proposals.sqlite' }),
    /outside repository and source-store/,
  );
  assert.throws(
    () => createMemoryTools({ forestManifestPath: 'E:/tmp/p9/m.json', actor: 'a', dbPath: base.dbPath, writable: true }),
    /cannot be combined with single-repo config\.writable/,
  );
});

test('2. single-repo captured_event propose stays zero-write on canonical stores, replays idempotently, and applies via maintainer', async () => {
  const dsh = await loadRealDshValidators();
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-p9-single-'));
  const node = await createRepoNode(root, { repoId: 'repo-main', scope: 'project' });
  const dbPath = path.join(root, 'index-v2.sqlite');
  const proposalDbPath = path.join(root, 'proposals.sqlite');
  try {
    // Capture an unsealed event in session s-cap-1
    const cap = createCapture({ root: node.nodeDir, storeEventTypes: ['user/message'], now: () => new Date('2026-12-26T02:10:00.000Z') });
    await cap.capture([{
      sessionId: 's-cap-1',
      type: 'user/message',
      seq: 7,
      time: '2026-12-26T02:10:00.000Z',
      data: { turn: 1, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '新项目发布端口定为 41008。' }] },
    }]);
    const headBefore = await buildSingleV2Index(node, 'repo-main', dbPath);

    const tools = byName(createMemoryTools({
      dbPath,
      sourceStore: node.sourceStore,
      repoId: 'repo-main',
      repoPath: node.repoPath,
      repoCommit: headBefore,
      enableProposeTool: true,
      writable: true,
      proposalDbPath,
    }));

    const beforeRepo = await snapshotTree(node.repoPath);
    const beforeStore = await snapshotTree(node.sourceStore);
    const beforeIdx = sha256Hex(await readFile(dbPath));

    const propRes = await tools.memory_propose.execute({
      change_kind: 'create',
      title: '发布端口',
      content: '新项目发布端口定为 41008。',
      source_session_id: 's-cap-1',
      source_seq: 7,
      rationale: '用户明确指定发布端口',
    });
    assertValidOutput(dsh, MEMORY_PROPOSE_OUTPUT_SCHEMA, propRes);
    assert.equal(propRes.status, 'pending');
    assert.equal(propRes.replayed, false);
    assert.equal(propRes.evidence_mode, 'captured_event');

    // Idempotent replay returns identical proposal_id
    const replayRes = await tools.memory_propose.execute({
      change_kind: 'create',
      title: '发布端口',
      content: '新项目发布端口定为 41008。',
      source_session_id: 's-cap-1',
      source_seq: 7,
    });
    assertValidOutput(dsh, MEMORY_PROPOSE_OUTPUT_SCHEMA, replayRes);
    assert.equal(replayRes.status, 'pending');
    assert.equal(replayRes.replayed, true);
    assert.equal(replayRes.proposal_id, propRes.proposal_id);

    // Strictly ZERO writes to Git repo, CAS source-store, or retrieval index during propose!
    assert.deepEqual(await snapshotTree(node.repoPath), beforeRepo);
    assert.deepEqual(await snapshotTree(node.sourceStore), beforeStore);
    assert.equal(sha256Hex(await readFile(dbPath)), beforeIdx);

    // Without autoSeal, maintainer reports needs_seal_or_c1 and keeps proposal pending
    const queue = createProposalQueue({ dbPath: proposalDbPath });
    try {
      const waitRes = await applyPendingProposal({
        proposalQueue: queue,
        proposalId: propRes.proposal_id,
        repoPath: node.repoPath,
        sourceStore: node.sourceStore,
        dbPath,
        store: node.store,
        lease: node.lease,
        principal: node.principal,
        allowedRoots: [root],
        autoSeal: false,
      });
      assert.equal(waitRes.status, 'needs_seal_or_c1');
      assert.equal(queue.getProposal(propRes.proposal_id).status, 'pending');

      // Maintainer applies with autoSeal=true -> seals, commits C1, writes C2, rebuilds index
      const applied = await applyPendingProposal({
        proposalQueue: queue,
        proposalId: propRes.proposal_id,
        repoPath: node.repoPath,
        sourceStore: node.sourceStore,
        dbPath,
        store: node.store,
        lease: node.lease,
        principal: node.principal,
        allowedRoots: [root],
        autoSeal: true,
      });
      assert.equal(applied.status, 'applied', JSON.stringify(applied));
      assert.equal(queue.getProposal(propRes.proposal_id).status, 'applied');
      const newHead = git(node.repoPath, ['rev-parse', 'HEAD']);

      const readTools = byName(createMemoryTools({
        dbPath,
        sourceStore: node.sourceStore,
        repoId: 'repo-main',
        repoPath: node.repoPath,
        repoCommit: newHead,
      }));
      const found = await readTools.memory_search.execute({ query: '发布端口', verify_citations: true });
      assert.equal(found.items.length, 1);
      assert.equal(found.items[0].source_status, 'verified');
      assert.equal(found.items[0].citations.length, 1);
      const src = await readTools.memory_read_source.execute({ pointer_id: found.items[0].citations[0].pointer_id });
      assert.equal(src.status, 'verified');
      assert(src.content.includes('41008'));
    } finally {
      queue.close();
    }
  } finally {
    node.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('3. Forest mode enforces write auth, hides unauthorized contradicts, and applies pointer-based supersede cleanly', async () => {
  const dsh = await loadRealDshValidators();
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-p9-forest-'));
  const userNode = await createRepoNode(root, { repoId: 'user-memory', scope: 'user', writable: true, readers: ['agent-project'], writers: ['agent-admin'], precedence: 100 });
  const projNode = await createRepoNode(root, { repoId: 'project-memory', scope: 'project', writable: true, readers: ['agent-project'], writers: ['agent-project'], precedence: 200, agentId: 'agent-project' });
  const sharedNode = await createRepoNode(root, { repoId: 'shared-skills', scope: 'shared', writable: false, readers: ['*'], writers: [], precedence: 150 });
  const privNode = await createRepoNode(root, { repoId: 'private-vault', scope: 'user', writable: true, readers: ['agent-admin'], writers: ['agent-admin'], precedence: 300 });
  const manifest = normalizeForestManifest({
    schema_version: 1,
    forest_id: 'forest-p9-propose',
    repositories: [userNode.manifestEntry, projNode.manifestEntry, sharedNode.manifestEntry, privNode.manifestEntry],
  });
  const manifestPath = path.join(root, 'forest-manifest.json');
  const dbPath = path.join(root, 'forest-v2.sqlite');
  const proposalDbPath = path.join(root, 'forest-proposals.sqlite');
  try {
    const oldUnit = await seedUnit(projNode, {
      repoId: 'project-memory',
      scope: 'project',
      sessionId: 's-old',
      title: '旧灰度端口',
      content: '项目旧灰度端口 38471。',
      memoryId: deterministicId('mru', { fixture: 'p9-old-proj' }),
    });
    const privUnit = await seedUnit(privNode, {
      repoId: 'private-vault',
      scope: 'user',
      sessionId: 's-priv',
      title: '私有单元',
      content: '私有 SECRET-99999。',
      memoryId: deterministicId('mru', { fixture: 'p9-priv-1' }),
    });
    await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    await rebuildForestV2Index({ manifest, dbPath });

    const tools = byName(createMemoryTools({
      forestManifestPath: manifestPath,
      actor: 'agent-project',
      dbPath,
      enableProposeTool: true,
      proposalDbPath,
    }));

    const ptrId = oldUnit.unit.source_refs[0].pointer_id;
    // Denied write to shared-skills, user-memory, private-vault, nonexistent -> IDENTICAL denied shape
    for (const badRepo of ['shared-skills', 'user-memory', 'private-vault', 'nonexistent-repo']) {
      const denied = await tools.memory_propose.execute({
        change_kind: 'create',
        repo_id: badRepo,
        title: 't',
        content: 'c',
        source_pointer_id: ptrId,
      });
      assertValidOutput(dsh, MEMORY_PROPOSE_OUTPUT_SCHEMA, denied);
      assert.equal(denied.status, 'denied');
      assert.deepEqual(denied.degraded, ['write-denied']);
    }

    // Contradicts pointing at unauthorized private-vault vs nonexistent -> IDENTICAL invalid_target
    const cPriv = await tools.memory_propose.execute({
      change_kind: 'create',
      repo_id: 'project-memory',
      title: '探针',
      content: 'c',
      contradicts: [privUnit.unit.memory_id],
      source_pointer_id: ptrId,
    });
    const cMiss = await tools.memory_propose.execute({
      change_kind: 'create',
      repo_id: 'project-memory',
      title: '探针',
      content: 'c',
      contradicts: [deterministicId('mru', { fixture: 'p9-nonexist-mru' })],
      source_pointer_id: ptrId,
    });
    assertValidOutput(dsh, MEMORY_PROPOSE_OUTPUT_SCHEMA, cPriv);
    assert.equal(cPriv.status, 'invalid_target');
    assert.deepEqual(cPriv, cMiss);

    // Explicit negative case: pointer-mode proposal on top of an existing C2 HEAD fails closed
    const ptrOnC2Prop = await tools.memory_propose.execute({
      change_kind: 'create',
      repo_id: 'project-memory',
      title: '复用旧 C1 负例',
      content: '不应在既有 C2 头上直接复用旧 C1。',
      source_pointer_id: ptrId,
    });
    assertValidOutput(dsh, MEMORY_PROPOSE_OUTPUT_SCHEMA, ptrOnC2Prop);
    assert.equal(ptrOnC2Prop.status, 'pending');
    assert.equal(ptrOnC2Prop.evidence_mode, 'pointer');

    // Capture a fresh event for the valid supersede proposal (C1 -> C2 preserves commit.mjs invariant)
    const capNew = createCapture({ root: projNode.nodeDir, storeEventTypes: ['user/message'], now: () => new Date('2026-12-26T02:30:00.000Z') });
    await capNew.capture([{
      sessionId: 's-new',
      type: 'user/message',
      seq: 1,
      time: '2026-12-26T02:30:00.000Z',
      data: { turn: 1, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '项目新灰度端口 39512，旧端口 38471 作废。' }] },
    }]);

    // Valid supersede proposal in project-memory backed by fresh captured_event s-new
    const supProp = await tools.memory_propose.execute({
      change_kind: 'supersede',
      repo_id: 'project-memory',
      title: '新灰度端口',
      content: '项目新灰度端口 39512，旧端口 38471 作废。',
      target_memory_ids: [oldUnit.unit.memory_id],
      supersedes: [oldUnit.unit.memory_id],
      source_session_id: 's-new',
      source_seq: 1,
    });
    assertValidOutput(dsh, MEMORY_PROPOSE_OUTPUT_SCHEMA, supProp);
    assert.equal(supProp.status, 'pending');
    assert.equal(supProp.evidence_mode, 'captured_event');

    const queue = createProposalQueue({ dbPath: proposalDbPath });
    try {
      // pointer-mode on C2 HEAD is blocked fail-closed with c1-manifest-commit-required
      const blockedPtr = await applyPendingProposal({
        proposalQueue: queue,
        proposalId: ptrOnC2Prop.proposal_id,
        manifest,
        actor: 'agent-project',
        dbPath,
        store: projNode.store,
        lease: projNode.lease,
        principal: projNode.principal,
        allowedRoots: [root],
      });
      assert.equal(blockedPtr.status, 'blocked');
      assert.equal(blockedPtr.reason, 'c1-manifest-commit-required');

      // P2-1 regression: replaying a blocked proposal returns real terminal status (NOT pending!)
      const blockedReplay = await tools.memory_propose.execute({
        change_kind: 'create',
        repo_id: 'project-memory',
        title: '复用旧 C1 负例',
        content: '不应在既有 C2 头上直接复用旧 C1。',
        source_pointer_id: ptrId,
      });
      assertValidOutput(dsh, MEMORY_PROPOSE_OUTPUT_SCHEMA, blockedReplay);
      assert.equal(blockedReplay.status, 'blocked');
      assert.equal(blockedReplay.replayed, true);
      assert.equal(blockedReplay.proposal_id, ptrOnC2Prop.proposal_id);
      assert(blockedReplay.degraded.includes('proposal-already-blocked'));
      const blockedRender = tools.memory_propose.output.render({}, blockedReplay)[0].text;
      assert(!blockedRender.includes('queued for maintainer review'));
      assert(blockedRender.includes('replayed terminal proposal (status=blocked)'));

      // Mismatched actor vs principal rejected
      const mismatch = await applyPendingProposal({
        proposalQueue: queue,
        proposalId: supProp.proposal_id,
        manifest,
        actor: 'agent-admin',
        dbPath,
        store: projNode.store,
        lease: projNode.lease,
        principal: projNode.principal,
        allowedRoots: [root],
      });
      assert.equal(mismatch.status, 'denied');
      assert.equal(mismatch.reason, 'actor-principal-mismatch');

      // Authorized apply seals s-new, commits C1 -> C2, rebuilds Forest index, preserves supersedes relation
      const applied = await applyPendingProposal({
        proposalQueue: queue,
        proposalId: supProp.proposal_id,
        manifest,
        actor: 'agent-project',
        dbPath,
        store: projNode.store,
        lease: projNode.lease,
        principal: projNode.principal,
        allowedRoots: [root],
        autoSeal: true,
      });
      assert.equal(applied.status, 'applied', JSON.stringify(applied));
      assert.equal(applied.index_state, 'fresh');
      assert.match(applied.c1, /^[a-f0-9]{40}$/);
      assert.match(applied.c2, /^[a-f0-9]{40}$/);
      assert.equal(applied.c2, git(projNode.repoPath, ['rev-parse', 'HEAD']));
      const appliedRec = queue.getProposal(supProp.proposal_id);
      assert.equal(appliedRec.c1_commit, applied.c1);
      assert.equal(appliedRec.c2_commit, applied.c2);

      const oldExp = await tools.memory_expand_unit.execute({ memory_id: oldUnit.unit.memory_id });
      const newExp = await tools.memory_expand_unit.execute({ memory_id: applied.unit.memory_id });
      assert.equal(oldExp.relation_status, 'superseded');
      assert.deepEqual(oldExp.superseded_by, [applied.unit.memory_id]);
      assert.equal(newExp.relation_status, 'supersedes');
      assert.deepEqual(newExp.supersedes, [oldUnit.unit.memory_id]);
      assert.equal(newExp.source_status, 'verified');
      const newSrc = await tools.memory_read_source.execute({ pointer_id: newExp.citations[0].pointer_id });
      assert.equal(newSrc.status, 'verified');
      assert(newSrc.locator.includes('session:s-new'));
      assert(newSrc.content.includes('39512'));
    } finally {
      queue.close();
    }
  } finally {
    for (const n of [userNode, projNode, sharedNode, privNode]) n.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('4. optimistic concurrency blocks drifted proposals and rejected proposals cannot be applied', async () => {
  const dsh = await loadRealDshValidators();
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-p9-drift-'));
  const node = await createRepoNode(root, { repoId: 'repo-drift', scope: 'project' });
  const dbPath = path.join(root, 'drift-v2.sqlite');
  const proposalDbPath = path.join(root, 'drift-proposals.sqlite');
  try {
    const u1 = await seedUnit(node, {
      repoId: 'repo-drift',
      scope: 'project',
      sessionId: 's-d1',
      title: '初始配置',
      content: '初始配置值 100。',
      memoryId: deterministicId('mru', { fixture: 'p9-drift-u1' }),
    });
    const head1 = await buildSingleV2Index(node, 'repo-drift', dbPath);
    const tools = byName(createMemoryTools({
      dbPath,
      sourceStore: node.sourceStore,
      repoId: 'repo-drift',
      repoPath: node.repoPath,
      repoCommit: head1,
      enableProposeTool: true,
      writable: true,
      proposalDbPath,
    }));

    const pDrift = await tools.memory_propose.execute({
      change_kind: 'create',
      title: '待应用提案',
      content: '提案值 200。',
      source_pointer_id: u1.unit.source_refs[0].pointer_id,
    });
    const pReject = await tools.memory_propose.execute({
      change_kind: 'create',
      title: '待拒绝提案',
      content: '拒绝值 300。',
      source_pointer_id: u1.unit.source_refs[0].pointer_id,
    });

    // Reject BEFORE advancing HEAD, then verify P2-1 replay returns rejected (NOT pending!)
    const preQueue = createProposalQueue({ dbPath: proposalDbPath });
    try {
      const rej = rejectPendingProposal({
        proposalQueue: preQueue,
        proposalId: pReject.proposal_id,
        reviewer: 'human-lead',
        reason: 'not-needed',
      });
      assert.equal(rej.status, 'rejected');
    } finally {
      preQueue.close();
    }
    const rejReplay = await tools.memory_propose.execute({
      change_kind: 'create',
      title: '待拒绝提案',
      content: '拒绝值 300。',
      source_pointer_id: u1.unit.source_refs[0].pointer_id,
    });
    assertValidOutput(dsh, MEMORY_PROPOSE_OUTPUT_SCHEMA, rejReplay);
    assert.equal(rejReplay.status, 'rejected');
    assert.equal(rejReplay.replayed, true);
    assert.equal(rejReplay.proposal_id, pReject.proposal_id);
    assert(rejReplay.degraded.includes('proposal-already-rejected'));
    assert(!tools.memory_propose.output.render({}, rejReplay)[0].text.includes('queued for maintainer review'));

    // Advance HEAD out-of-band before applying pDrift
    await seedUnit(node, {
      repoId: 'repo-drift',
      scope: 'project',
      sessionId: 's-d2',
      title: '并发写入',
      content: '并发新值 999。',
      memoryId: deterministicId('mru', { fixture: 'p9-drift-u2' }),
    });

    // P3-5: single-repo memory_propose detects HEAD drift vs configured repoCommit
    const staleProp = await tools.memory_propose.execute({
      change_kind: 'create',
      title: '过期头提案',
      content: '基于新头检查 stale。',
      source_pointer_id: u1.unit.source_refs[0].pointer_id,
    });
    assertValidOutput(dsh, MEMORY_PROPOSE_OUTPUT_SCHEMA, staleProp);
    assert.equal(staleProp.index_stale, true);
    assert(staleProp.degraded.includes('repo-head-drift'));

    const queue = createProposalQueue({ dbPath: proposalDbPath });
    try {
      const blocked = await applyPendingProposal({
        proposalQueue: queue,
        proposalId: pDrift.proposal_id,
        repoPath: node.repoPath,
        sourceStore: node.sourceStore,
        dbPath,
        store: node.store,
        lease: node.lease,
        principal: node.principal,
        allowedRoots: [root],
      });
      assert.equal(blocked.status, 'blocked');
      assert.equal(blocked.reason, 'base-revision-drift');
      assert.equal(queue.getProposal(pDrift.proposal_id).status, 'blocked');

      // Re-applying rejected proposal stays rejected and does NOT write
      const afterRej = await applyPendingProposal({
        proposalQueue: queue,
        proposalId: pReject.proposal_id,
        repoPath: node.repoPath,
        sourceStore: node.sourceStore,
        dbPath,
        store: node.store,
        lease: node.lease,
        principal: node.principal,
        allowedRoots: [root],
      });
      assert.equal(afterRej.status, 'rejected');
      assert.equal(afterRej.replayed, true);

      // P3-3 regression: corrupt JSON line in committed manifest transitions proposal to blocked cleanly
      const capCorrupt = createCapture({ root: node.nodeDir, storeEventTypes: ['user/message'], now: () => new Date('2026-12-26T02:40:00.000Z') });
      await capCorrupt.capture([{
        sessionId: 's-corrupt',
        type: 'user/message',
        seq: 1,
        time: '2026-12-26T02:40:00.000Z',
        data: { turn: 1, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'corrupt manifest test' }] },
      }]);
      const corruptManifestDir = path.join(node.repoPath, 'source-manifest');
      await mkdir(corruptManifestDir, { recursive: true });
      await writeFile(path.join(corruptManifestDir, '2099-01.jsonl'), '{bad json line\n', 'utf8');
      git(node.repoPath, ['add', 'source-manifest/2099-01.jsonl']);
      git(node.repoPath, ['commit', '-m', 'inject corrupt manifest line']);

      const corruptProp = await tools.memory_propose.execute({
        change_kind: 'create',
        title: '坏清单容错测试',
        content: '不应抛未捕获异常。',
        source_session_id: 's-corrupt',
        source_seq: 1,
      });
      assert.equal(corruptProp.status, 'pending');
      const corruptApplied = await applyPendingProposal({
        proposalQueue: queue,
        proposalId: corruptProp.proposal_id,
        repoPath: node.repoPath,
        sourceStore: node.sourceStore,
        dbPath,
        store: node.store,
        lease: node.lease,
        principal: node.principal,
        allowedRoots: [root],
        autoSeal: true,
      });
      assert.equal(corruptApplied.status, 'blocked');
      assert.equal(corruptApplied.reason, 'committed-manifest-corrupt');
      assert.equal(corruptApplied.corrupt_file, 'source-manifest/2099-01.jsonl');
      assert.equal(queue.getProposal(corruptProp.proposal_id).status, 'blocked');
    } finally {
      queue.close();
    }
  } finally {
    node.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('5. tampered evidence is refused, queue_full limits new proposals while allowing replay, and AbortSignal aborts', async () => {
  const dsh = await loadRealDshValidators();
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-p9-limit-'));
  const node = await createRepoNode(root, { repoId: 'repo-limit', scope: 'project' });
  const dbPath = path.join(root, 'limit-v2.sqlite');
  const proposalDbPath = path.join(root, 'limit-proposals.sqlite');
  try {
    const u1 = await seedUnit(node, {
      repoId: 'repo-limit',
      scope: 'project',
      sessionId: 's-l1',
      title: '基线证据',
      content: '证据原文 555。',
      memoryId: deterministicId('mru', { fixture: 'p9-limit-u1' }),
    });
    const head = await buildSingleV2Index(node, 'repo-limit', dbPath);
    const tools = byName(createMemoryTools({
      dbPath,
      sourceStore: node.sourceStore,
      repoId: 'repo-limit',
      repoPath: node.repoPath,
      repoCommit: head,
      enableProposeTool: true,
      writable: true,
      proposalDbPath,
      maxPendingProposals: 1,
    }));

    // AbortSignal
    const ac = new AbortController();
    ac.abort();
    await assert.rejects(
      () => tools.memory_propose.execute({
        change_kind: 'create',
        title: 't',
        content: 'c',
        source_pointer_id: u1.unit.source_refs[0].pointer_id,
      }, { signal: ac.signal }),
      (err) => err?.name === 'AbortError',
    );

    // Enqueue 1 proposal (hits maxPendingProposals=1)
    const p1 = await tools.memory_propose.execute({
      change_kind: 'create',
      title: '第一条',
      content: '内容一',
      source_pointer_id: u1.unit.source_refs[0].pointer_id,
    });
    assert.equal(p1.status, 'pending');

    // Replay of p1 STILL allowed even when full
    const p1Replay = await tools.memory_propose.execute({
      change_kind: 'create',
      title: '第一条',
      content: '内容一',
      source_pointer_id: u1.unit.source_refs[0].pointer_id,
    });
    assert.equal(p1Replay.status, 'pending');
    assert.equal(p1Replay.replayed, true);

    // New distinct proposal hits queue_full
    const p2 = await tools.memory_propose.execute({
      change_kind: 'create',
      title: '第二条',
      content: '内容二',
      source_pointer_id: u1.unit.source_refs[0].pointer_id,
    });
    assertValidOutput(dsh, MEMORY_PROPOSE_OUTPUT_SCHEMA, p2);
    assert.equal(p2.status, 'queue_full');

    // Tamper CAS object -> both pointer and captured_event return unverified_evidence
    const digest = u1.row.object_hash.replace(/^sha256:/, '');
    const objPath = path.join(node.sourceStore, 'objects', 'sha256', digest.slice(0, 2), digest.slice(2, 4), digest);
    const origBytes = await readFile(objPath);
    await writeFile(objPath, Buffer.from('TAMPERED'), 'utf8');
    try {
      const tPtr = await tools.memory_propose.execute({
        change_kind: 'create',
        title: '篡改指针',
        content: 'x',
        source_pointer_id: u1.unit.source_refs[0].pointer_id,
      });
      const tEv = await tools.memory_propose.execute({
        change_kind: 'create',
        title: '篡改事件',
        content: 'x',
        source_session_id: 's-l1',
        source_seq: 1,
      });
      assertValidOutput(dsh, MEMORY_PROPOSE_OUTPUT_SCHEMA, tPtr);
      assertValidOutput(dsh, MEMORY_PROPOSE_OUTPUT_SCHEMA, tEv);
      assert.equal(tPtr.status, 'unverified_evidence');
      assert.equal(tEv.status, 'unverified_evidence');
    } finally {
      await writeFile(objPath, origBytes);
    }
  } finally {
    node.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('6. strict propose arg validation and audit/meta hygiene (zero content/rationale leaks)', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-p9-args-'));
  const node = await createRepoNode(root, { repoId: 'repo-args', scope: 'project' });
  const dbPath = path.join(root, 'args-v2.sqlite');
  const proposalDbPath = path.join(root, 'args-proposals.sqlite');
  const traceLogPath = path.join(root, 'logs', 'propose-trace.jsonl');
  try {
    const u1 = await seedUnit(node, {
      repoId: 'repo-args',
      scope: 'project',
      sessionId: 's-a1',
      title: '基线',
      content: '基线内容',
      memoryId: deterministicId('mru', { fixture: 'p9-args-u1' }),
    });
    const head = await buildSingleV2Index(node, 'repo-args', dbPath);
    const tools = byName(createMemoryTools({
      dbPath,
      sourceStore: node.sourceStore,
      repoId: 'repo-args',
      repoPath: node.repoPath,
      repoCommit: head,
      enableProposeTool: true,
      writable: true,
      proposalDbPath,
      maxProposalContentBytes: 32,
      traceLogPath,
    }));

    const ptr = u1.unit.source_refs[0].pointer_id;
    const badArgs = [
      null,
      {},
      { change_kind: 'delete', title: 't', content: 'c', source_pointer_id: ptr },
      { change_kind: 'create', title: 't', content: 'c', target_memory_ids: [u1.unit.memory_id], source_pointer_id: ptr },
      { change_kind: 'supersede', title: 't', content: 'c', source_pointer_id: ptr },
      { change_kind: 'create', title: 't', content: 'c' },
      { change_kind: 'create', title: 't', content: 'c', source_pointer_id: ptr, source_session_id: 's-a1', source_seq: 1 },
      { change_kind: 'create', title: 't', content: 'c', source_session_id: 's-a1' },
      { change_kind: 'create', title: 't', content: 'A'.repeat(40), source_pointer_id: ptr },
      { change_kind: 'create', title: 'T'.repeat(260), content: 'c', source_pointer_id: ptr },
      { change_kind: 'create', title: 't', content: 'c', rationale: 'R'.repeat(1030), source_pointer_id: ptr },
      {
        change_kind: 'create',
        title: 't',
        content: 'c',
        contradicts: Array.from({ length: 33 }, (_, i) => deterministicId('mru', { fixture: `p9-lim-${i}` })),
        source_pointer_id: ptr,
      },
      { change_kind: 'create', title: 't', content: 'c', object_hash: 'sha256:00', source_pointer_id: ptr },
    ];
    for (const arg of badArgs) {
      await assert.rejects(() => tools.memory_propose.execute(arg), TypeError);
    }

    const secretContent = 'SECRET-BODY-90210';
    const secretRationale = 'SECRET-WHY-88112';
    const ok = await tools.memory_propose.execute({
      change_kind: 'create',
      title: '隐私检查',
      content: secretContent,
      rationale: secretRationale,
      source_pointer_id: ptr,
    });
    assert.equal(ok.status, 'pending');

    const meta = tools.memory_propose.output.presentationMeta({}, ok);
    assert(!JSON.stringify(meta).includes(secretContent));
    assert(!JSON.stringify(meta).includes(secretRationale));
    const trace = await readFile(traceLogPath, 'utf8');
    assert(!trace.includes(secretContent));
    assert(!trace.includes(secretRationale));
  } finally {
    node.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
