import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createCapture, readCapturedEvents } from '../../memory-capture/capture.mjs';
import { sealSession } from '../../memory-capture/seal.mjs';
import { rebuildForestV2Index } from '../../memory-forest/index.mjs';
import { normalizeForestManifest } from '../../memory-forest/manifest.mjs';
import { createIsolatedMaintenancePrincipal } from '../../memory-maintenance/capability.mjs';
import { createLeaseManager } from '../../memory-maintenance/lease.mjs';
import { commitManifestFromStore, submitAndApplyMaintenance } from '../../memory-maintenance/loop.mjs';
import { deterministicId } from '../../memory-maintenance/request.mjs';
import { createRequestStore } from '../../memory-maintenance/store.mjs';
import { createMemoryTools } from '../../memory-tools/tools.mjs';
import { runMemoryCli } from '../cli.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(HERE, '../cli.mjs');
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

async function invokeCli(argv) {
  let stdout = '';
  let stderr = '';
  const code = await runMemoryCli(argv, {
    stdout: (s) => { stdout += s; },
    stderr: (s) => { stderr += s; },
  });
  return { code, stdout, stderr };
}

function invokeCliSubprocess(argv) {
  const proc = spawnSync(process.execPath, [CLI_PATH, ...argv], {
    encoding: 'utf8',
    windowsHide: true,
    timeout: 60000,
  });
  return {
    code: proc.status,
    stdout: proc.stdout ?? '',
    stderr: proc.stderr ?? '',
  };
}

async function createRepoNode(root, { repoId, scope, writable = true, readers = ['*'], writers = ['*'], precedence = 100 }) {
  const nodeDir = path.join(root, repoId);
  const repoPath = path.join(nodeDir, 'repo');
  const sourceStore = path.join(nodeDir, 'source-store');
  await mkdir(repoPath, { recursive: true });
  await mkdir(sourceStore, { recursive: true });
  git(repoPath, ['init']);
  git(repoPath, ['config', 'user.name', 'CLI Test']);
  git(repoPath, ['config', 'user.email', 'cli@example.invalid']);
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

async function seedUnit(node, { repoId, scope, sessionId, title, content, memoryId, contradicts = [], timestamp = '2026-12-26T05:00:00.000Z' }) {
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
  return { ...res, row };
}

test('1. help exits 0 and invalid args/mixed modes exit 2', async () => {
  const h = await invokeCli(['--help']);
  assert.equal(h.code, 0);
  assert(h.stdout.includes('doctor'));
  assert(h.stdout.includes('proposals'));

  for (const bad of [
    ['bogus-cmd'],
    ['doctor'],
    ['doctor', '--manifest', 'a.json', '--repo', 'r'],
    ['rebuild-index', '--manifest', 'a.json'],
    ['verify-pointers', '--repo', 'r', '--repo-id', 'x'],
    ['proposals', 'unknown', '--proposal-db', 'p.sqlite'],
  ]) {
    const res = await invokeCli(bad);
    assert.equal(res.code, 2, `expected exit 2 for ${JSON.stringify(bad)}, got ${res.code}: ${res.stderr}`);
    assert(res.stderr.includes('error:'));
  }
});

test('2. read-only doctor (with capture-gaps), verify-pointers, and check-conflicts make zero writes and detect tamper', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cli-ro-'));
  const userNode = await createRepoNode(root, { repoId: 'user-memory', scope: 'user', readers: ['agent-a'], writers: ['agent-a'], precedence: 100 });
  const projNode = await createRepoNode(root, { repoId: 'project-memory', scope: 'project', readers: ['agent-a'], writers: ['agent-a'], precedence: 200 });
  try {
    const u1 = await seedUnit(userNode, {
      repoId: 'user-memory',
      scope: 'user',
      sessionId: 's-cli-u1',
      title: '用户端口',
      content: '端口 38471。',
      memoryId: deterministicId('mru', { fixture: 'cli-u1' }),
    });
    await seedUnit(projNode, {
      repoId: 'project-memory',
      scope: 'project',
      sessionId: 's-cli-p1',
      title: '项目端口',
      content: '端口 39512。',
      memoryId: deterministicId('mru', { fixture: 'cli-p1' }),
      contradicts: [u1.unit.memory_id],
    });
    const manifest = normalizeForestManifest({
      schema_version: 1,
      forest_id: 'cli-forest',
      repositories: [userNode.manifestEntry, projNode.manifestEntry],
    });
    const manifestPath = path.join(root, 'manifest.json');
    const dbPath = path.join(root, 'forest-v2.sqlite');
    await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    await rebuildForestV2Index({ manifest, dbPath });

    const beforeU = await snapshotTree(userNode.nodeDir);
    const beforeP = await snapshotTree(projNode.nodeDir);
    const beforeDb = sha256Hex(await readFile(dbPath));

    const docRes = await invokeCli(['doctor', '--manifest', manifestPath, '--db', dbPath, '--capture-gaps', '--json']);
    assert.equal(docRes.code, 0, docRes.stdout + docRes.stderr);
    const docJson = JSON.parse(docRes.stdout);
    assert.equal(docJson.ok, true);
    assert.equal(docJson.capture_doctors.length, 2);

    const vpRes = await invokeCli(['verify-pointers', '--manifest', manifestPath, '--json']);
    assert.equal(vpRes.code, 0, vpRes.stdout);
    assert.equal(JSON.parse(vpRes.stdout).verified_pointers, 2);

    const cfOk = await invokeCli(['check-conflicts', '--manifest', manifestPath, '--json']);
    assert.equal(cfOk.code, 0);
    assert.equal(JSON.parse(cfOk.stdout).conflict_count, 1);

    const cfFail = await invokeCli(['check-conflicts', '--manifest', manifestPath, '--fail-on-conflicts', '--json']);
    assert.equal(cfFail.code, 1);
    assert.equal(JSON.parse(cfFail.stdout).ok, false);

    // Zero writes verified
    assert.deepEqual(await snapshotTree(userNode.nodeDir), beforeU);
    assert.deepEqual(await snapshotTree(projNode.nodeDir), beforeP);
    assert.equal(sha256Hex(await readFile(dbPath)), beforeDb);

    // Tamper CAS object -> verify-pointers & doctor exit 1
    const digest = u1.row.object_hash.replace(/^sha256:/, '');
    const objPath = path.join(userNode.sourceStore, 'objects', 'sha256', digest.slice(0, 2), digest.slice(2, 4), digest);
    const orig = await readFile(objPath);
    await writeFile(objPath, Buffer.from('BROKEN'), 'utf8');
    try {
      const vpBad = await invokeCli(['verify-pointers', '--manifest', manifestPath, '--json']);
      assert.equal(vpBad.code, 1);
      assert.equal(JSON.parse(vpBad.stdout).broken_pointers, 1);

      const docBad = await invokeCli(['doctor', '--manifest', manifestPath, '--db', dbPath, '--json']);
      assert.equal(docBad.code, 1);
      assert.equal(JSON.parse(docBad.stdout).ok, false);
    } finally {
      await writeFile(objPath, orig);
    }
  } finally {
    userNode.store.close();
    projNode.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('3. rebuild-index works for both Forest and single-repo modes and restores doctor ok=true', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cli-rebuild-'));
  const node = await createRepoNode(root, { repoId: 'repo-rb', scope: 'project', readers: ['agent-a'], writers: ['agent-a'] });
  try {
    await seedUnit(node, {
      repoId: 'repo-rb',
      scope: 'project',
      sessionId: 's-rb1',
      title: '重建测试',
      content: '重建测试内容 777。',
      memoryId: deterministicId('mru', { fixture: 'cli-rb1' }),
    });
    const manifest = normalizeForestManifest({
      schema_version: 1,
      forest_id: 'rb-forest',
      repositories: [node.manifestEntry],
    });
    const manifestPath = path.join(root, 'manifest.json');
    const forestDb = path.join(root, 'forest.sqlite');
    const singleDb = path.join(root, 'single.sqlite');
    await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

    const rbForest = await invokeCli(['rebuild-index', '--manifest', manifestPath, '--db', forestDb, '--json']);
    assert.equal(rbForest.code, 0, rbForest.stderr);
    assert(JSON.parse(rbForest.stdout).forest_revision);

    const docAfter = await invokeCli(['doctor', '--manifest', manifestPath, '--db', forestDb, '--json']);
    assert.equal(docAfter.code, 0, docAfter.stdout);
    assert.equal(JSON.parse(docAfter.stdout).ok, true);

    const rbSingle = await invokeCli(['rebuild-index', '--repo', node.repoPath, '--repo-id', 'repo-rb', '--db', singleDb, '--mode', 'ngram2', '--json']);
    assert.equal(rbSingle.code, 0, rbSingle.stderr);
    assert.equal(JSON.parse(rbSingle.stdout).projection_mode, 'ngram2');
    assert.equal(JSON.parse(rbSingle.stdout).record_count, 1);
  } finally {
    node.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('4. subprocess CLI proposals list/reject/apply completes full P9-1 maintainer loop', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cli-prop-'));
  const node = await createRepoNode(root, { repoId: 'project-memory', scope: 'project', readers: ['agent-p'], writers: ['agent-p'] });
  try {
    const cap = createCapture({ root: node.nodeDir, storeEventTypes: ['user/message'], now: () => new Date('2026-12-26T05:20:00.000Z') });
    await cap.capture([
      {
        sessionId: 's-cli-prop',
        type: 'user/message',
        seq: 1,
        time: '2026-12-26T05:20:00.000Z',
        data: { turn: 1, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '被拒提案原文。' }] },
      },
      {
        sessionId: 's-cli-prop',
        type: 'user/message',
        seq: 2,
        time: '2026-12-26T05:20:01.000Z',
        data: { turn: 1, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '正式采用端口 43210。' }] },
      },
    ]);
    const manifest = normalizeForestManifest({
      schema_version: 1,
      forest_id: 'cli-prop-forest',
      repositories: [node.manifestEntry],
    });
    const manifestPath = path.join(root, 'manifest.json');
    const dbPath = path.join(root, 'forest.sqlite');
    const proposalDbPath = path.join(root, 'proposals.sqlite');
    const reqDbPath = path.join(root, 'cli-requests.sqlite');
    const leaseDbPath = path.join(root, 'cli-leases.sqlite');
    await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    await rebuildForestV2Index({ manifest, dbPath });

    const tools = createMemoryTools({
      forestManifestPath: manifestPath,
      actor: 'agent-p',
      dbPath,
      enableProposeTool: true,
      proposalDbPath,
    });
    const proposeTool = tools.find((t) => t.name === 'memory_propose');
    const pRej = await proposeTool.execute({
      change_kind: 'create',
      repo_id: 'project-memory',
      title: '要拒绝的提案',
      content: 'SECRET-CONTENT-NOT-IN-DEFAULT-LIST',
      source_session_id: 's-cli-prop',
      source_seq: 1,
    });
    const pOk = await proposeTool.execute({
      change_kind: 'create',
      repo_id: 'project-memory',
      title: '正式端口',
      content: '正式采用端口 43210。',
      source_session_id: 's-cli-prop',
      source_seq: 2,
    });
    assert.equal(pRej.status, 'pending');
    assert.equal(pOk.status, 'pending');

    // list via real subprocess (default excludes content; includes target_memory_ids/supersedes/base_memory_revision)
    const listed = invokeCliSubprocess(['proposals', 'list', '--proposal-db', proposalDbPath, '--json']);
    assert.equal(listed.code, 0, listed.stderr);
    assert(!listed.stdout.includes('SECRET-CONTENT-NOT-IN-DEFAULT-LIST'));
    const listedJson = JSON.parse(listed.stdout);
    assert.equal(listedJson.count, 2);
    for (const row of listedJson.proposals) {
      assert.deepEqual(row.target_memory_ids, []);
      assert.deepEqual(row.supersedes, []);
      assert.equal(row.base_memory_revision, 'none');
    }

    // reject pRej
    const rejected = invokeCliSubprocess([
      'proposals', 'reject', '--proposal-db', proposalDbPath, '--id', pRej.proposal_id, '--reviewer', 'lead', '--reason', 'nope', '--json',
    ]);
    assert.equal(rejected.code, 0, rejected.stderr);
    assert.equal(JSON.parse(rejected.stdout).status, 'rejected');

    // apply pOk with --auto-seal and --db rebuild
    const applied = invokeCliSubprocess([
      'proposals', 'apply',
      '--proposal-db', proposalDbPath,
      '--id', pOk.proposal_id,
      '--manifest', manifestPath,
      '--actor', 'agent-p',
      '--requests-db', reqDbPath,
      '--lease-db', leaseDbPath,
      '--allowed-root', root,
      '--db', dbPath,
      '--auto-seal',
      '--json',
    ]);
    assert.equal(applied.code, 0, applied.stdout + applied.stderr);
    const appJson = JSON.parse(applied.stdout);
    assert.equal(appJson.status, 'applied');
    assert.equal(appJson.index_state, 'fresh');
    assert.match(appJson.c1, /^[a-f0-9]{40}$/);
    assert.match(appJson.c2, /^[a-f0-9]{40}$/);
    assert.equal(appJson.c2, git(node.repoPath, ['rev-parse', 'HEAD']));

    const listedApplied = invokeCliSubprocess([
      'proposals', 'list', '--proposal-db', proposalDbPath, '--status', 'applied', '--json',
    ]);
    assert.equal(listedApplied.code, 0, listedApplied.stderr);
    const appliedListJson = JSON.parse(listedApplied.stdout);
    assert.equal(appliedListJson.count, 1);
    assert.equal(appliedListJson.proposals[0].c1_commit, appJson.c1);
    assert.equal(appliedListJson.proposals[0].c2_commit, appJson.c2);
    assert.deepEqual(appliedListJson.proposals[0].target_memory_ids, []);
    assert.deepEqual(appliedListJson.proposals[0].supersedes, []);
    assert.equal(appliedListJson.proposals[0].base_memory_revision, 'none');

    // Enqueue a supersede proposal and verify proposals list exposes target_memory_ids,
    // supersedes, and base_memory_revision with zero sidecar writes.
    const pSup = await proposeTool.execute({
      change_kind: 'supersede',
      repo_id: 'project-memory',
      title: '端口更新提案',
      content: '端口改为 43211。',
      target_memory_ids: [appJson.memory_id],
      supersedes: [appJson.memory_id],
      source_session_id: 's-cli-prop',
      source_seq: 2,
    });
    assert.equal(pSup.status, 'pending');
    const propDir = path.dirname(proposalDbPath);
    const beforeSupListTree = await snapshotTree(propDir);
    const listedPendingSup = invokeCliSubprocess([
      'proposals', 'list', '--proposal-db', proposalDbPath, '--status', 'pending', '--json',
    ]);
    assert.equal(listedPendingSup.code, 0, listedPendingSup.stderr);
    const pendingSupJson = JSON.parse(listedPendingSup.stdout);
    assert.equal(pendingSupJson.count, 1);
    assert.deepEqual(pendingSupJson.proposals[0].target_memory_ids, [appJson.memory_id]);
    assert.deepEqual(pendingSupJson.proposals[0].supersedes, [appJson.memory_id]);
    assert.equal(pendingSupJson.proposals[0].base_memory_revision, pSup.base_memory_revision);
    assert.match(pendingSupJson.proposals[0].base_memory_revision, /^sha256:[a-f0-9]{64}$/);
    const afterSupListTree = await snapshotTree(propDir);
    assert.deepEqual(afterSupListTree, beforeSupListTree);

    // Also verify human output includes supersedes=[...]
    const listedPendingHuman = invokeCliSubprocess([
      'proposals', 'list', '--proposal-db', proposalDbPath, '--status', 'pending',
    ]);
    assert.equal(listedPendingHuman.code, 0, listedPendingHuman.stderr);
    assert.match(listedPendingHuman.stdout, new RegExp(`supersedes=\\[${appJson.memory_id}\\]`));

    // Verify healthy after CLI apply
    const docFinal = invokeCliSubprocess(['doctor', '--manifest', manifestPath, '--db', dbPath, '--json']);
    assert.equal(docFinal.code, 0, docFinal.stdout);
    assert.equal(JSON.parse(docFinal.stdout).ok, true);
  } finally {
    node.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('5. CLI proposals apply fails closed on unauthorized actor and drifted HEAD', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cli-fail-'));
  const node = await createRepoNode(root, { repoId: 'project-memory', scope: 'project', readers: ['agent-p'], writers: ['agent-p'] });
  try {
    const cap = createCapture({ root: node.nodeDir, storeEventTypes: ['user/message'], now: () => new Date('2026-12-26T05:30:00.000Z') });
    await cap.capture([{
      sessionId: 's-cli-fail',
      type: 'user/message',
      seq: 1,
      time: '2026-12-26T05:30:00.000Z',
      data: { turn: 1, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '漂移测试。' }] },
    }]);
    const manifest = normalizeForestManifest({
      schema_version: 1,
      forest_id: 'cli-fail-forest',
      repositories: [node.manifestEntry],
    });
    const manifestPath = path.join(root, 'manifest.json');
    const dbPath = path.join(root, 'forest.sqlite');
    const proposalDbPath = path.join(root, 'proposals.sqlite');
    await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    await rebuildForestV2Index({ manifest, dbPath });

    const tools = createMemoryTools({
      forestManifestPath: manifestPath,
      actor: 'agent-p',
      dbPath,
      enableProposeTool: true,
      proposalDbPath,
    });
    const prop = await tools.find((t) => t.name === 'memory_propose').execute({
      change_kind: 'create',
      repo_id: 'project-memory',
      title: '越权与漂移测试',
      content: '漂移测试。',
      source_session_id: 's-cli-fail',
      source_seq: 1,
    });

    // Unauthorized actor exits 1
    const unauth = await invokeCli([
      'proposals', 'apply',
      '--proposal-db', proposalDbPath,
      '--id', prop.proposal_id,
      '--manifest', manifestPath,
      '--actor', 'agent-stranger',
      '--requests-db', path.join(root, 'r1.sqlite'),
      '--lease-db', path.join(root, 'l1.sqlite'),
      '--allowed-root', root,
      '--json',
    ]);
    assert.equal(unauth.code, 1);
    assert.equal(JSON.parse(unauth.stdout).status, 'denied');

    // Advance HEAD out-of-band -> exits 1 with blocked/base-revision-drift
    await writeFile(path.join(node.repoPath, 'DRIFT.txt'), 'drift\n', 'utf8');
    git(node.repoPath, ['add', 'DRIFT.txt']);
    git(node.repoPath, ['commit', '-m', 'external drift']);

    const drifted = await invokeCli([
      'proposals', 'apply',
      '--proposal-db', proposalDbPath,
      '--id', prop.proposal_id,
      '--manifest', manifestPath,
      '--actor', 'agent-p',
      '--requests-db', path.join(root, 'r2.sqlite'),
      '--lease-db', path.join(root, 'l2.sqlite'),
      '--allowed-root', root,
      '--auto-seal',
      '--json',
    ]);
    assert.equal(drifted.code, 1);
    assert.equal(JSON.parse(drifted.stdout).status, 'blocked');
    assert.equal(JSON.parse(drifted.stdout).reason, 'base-revision-drift');
  } finally {
    node.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('6. proposals list/reject/apply never create missing DBs or side-effect stores, and list preserves DB hash', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cli-ro-db-'));
  try {
    const missingDir = path.join(root, 'does-not-exist');
    const missingProposalDb = path.join(missingDir, 'proposals.sqlite');
    const missingReqDb = path.join(root, 'never-req.sqlite');
    const missingLeaseDb = path.join(root, 'never-lease.sqlite');
    const dummyManifest = path.join(root, 'dummy-manifest.json');

    const listMissing = await invokeCli(['proposals', 'list', '--proposal-db', missingProposalDb, '--json']);
    assert.equal(listMissing.code, 1);
    assert.deepEqual(JSON.parse(listMissing.stdout), {
      command: 'proposals list',
      ok: false,
      status: 'not_found',
      db_exists: false,
      count: 0,
      proposals: [],
    });
    assert.equal(existsSync(missingDir), false);
    assert.equal(existsSync(missingProposalDb), false);

    const rejMissing = await invokeCli([
      'proposals', 'reject', '--proposal-db', missingProposalDb, '--id', 'prop_missing', '--reviewer', 'lead', '--json',
    ]);
    assert.equal(rejMissing.code, 1);
    assert.equal(JSON.parse(rejMissing.stdout).status, 'not_found');
    assert.equal(JSON.parse(rejMissing.stdout).db_exists, false);
    assert.equal(existsSync(missingDir), false);

    const appMissing = await invokeCli([
      'proposals', 'apply',
      '--proposal-db', missingProposalDb,
      '--id', 'prop_missing',
      '--manifest', dummyManifest,
      '--actor', 'agent-p',
      '--requests-db', missingReqDb,
      '--lease-db', missingLeaseDb,
      '--allowed-root', root,
      '--json',
    ]);
    assert.equal(appMissing.code, 1);
    assert.equal(JSON.parse(appMissing.stdout).status, 'not_found');
    assert.equal(JSON.parse(appMissing.stdout).db_exists, false);
    assert.equal(existsSync(missingDir), false);
    assert.equal(existsSync(missingReqDb), false);
    assert.equal(existsSync(missingLeaseDb), false);

    // Real DB with one rejected proposal: list preserves bytes, unknown ID and terminal apply skip req/lease creation
    const node = await createRepoNode(root, { repoId: 'project-memory', scope: 'project', readers: ['agent-p'], writers: ['agent-p'] });
    try {
      const cap = createCapture({ root: node.nodeDir, storeEventTypes: ['user/message'], now: () => new Date('2026-12-26T05:40:00.000Z') });
      await cap.capture([{
        sessionId: 's-cli-ro-db',
        type: 'user/message',
        seq: 1,
        time: '2026-12-26T05:40:00.000Z',
        data: { turn: 1, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '只读核查。' }] },
      }]);
      const manifest = normalizeForestManifest({
        schema_version: 1,
        forest_id: 'cli-ro-db-forest',
        repositories: [node.manifestEntry],
      });
      const manifestPath = path.join(root, 'manifest.json');
      const dbPath = path.join(root, 'forest.sqlite');
      const proposalDir = path.join(root, 'proposal-store');
      await mkdir(proposalDir, { recursive: true });
      const proposalDbPath = path.join(proposalDir, 'proposals.sqlite');
      await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
      await rebuildForestV2Index({ manifest, dbPath });

      const tools = createMemoryTools({
        forestManifestPath: manifestPath,
        actor: 'agent-p',
        dbPath,
        enableProposeTool: true,
        proposalDbPath,
      });
      const prop = await tools.find((t) => t.name === 'memory_propose').execute({
        change_kind: 'create',
        repo_id: 'project-memory',
        title: '终态不建库',
        content: '只读核查。',
        source_session_id: 's-cli-ro-db',
        source_seq: 1,
      });
      const rejOk = await invokeCli([
        'proposals', 'reject', '--proposal-db', proposalDbPath, '--id', prop.proposal_id, '--reviewer', 'lead', '--reason', 'closed', '--json',
      ]);
      assert.equal(rejOk.code, 0);

      const beforeProposalTree = await snapshotTree(proposalDir);
      const listOk = await invokeCli(['proposals', 'list', '--proposal-db', proposalDbPath, '--json']);
      assert.equal(listOk.code, 0);
      const listJson = JSON.parse(listOk.stdout);
      assert.equal(listJson.db_exists, true);
      assert.equal(listJson.count, 1);
      const afterProposalTree = await snapshotTree(proposalDir);
      assert.deepEqual(afterProposalTree, beforeProposalTree);
      assert.equal(afterProposalTree.some((f) => f.path.endsWith('-shm') || f.path.endsWith('-wal')), false);

      // Unrelated SQLite DB (missing proposals table) returns invalid_proposal_db with zero writes
      const unrelatedDir = path.join(root, 'unrelated-db');
      await mkdir(unrelatedDir, { recursive: true });
      const unrelatedDbPath = path.join(unrelatedDir, 'other.sqlite');
      const unrelatedDb = new DatabaseSync(unrelatedDbPath);
      unrelatedDb.exec('CREATE TABLE unrelated (id TEXT);');
      unrelatedDb.close();
      const beforeUnrelatedTree = await snapshotTree(unrelatedDir);

      const listInvalid = await invokeCli(['proposals', 'list', '--proposal-db', unrelatedDbPath, '--json']);
      assert.equal(listInvalid.code, 1);
      assert.deepEqual(JSON.parse(listInvalid.stdout), {
        command: 'proposals list',
        ok: false,
        status: 'invalid_proposal_db',
        db_exists: true,
        count: 0,
        proposals: [],
      });
      const rejInvalid = await invokeCli([
        'proposals', 'reject', '--proposal-db', unrelatedDbPath, '--id', 'prop_x', '--reviewer', 'lead', '--json',
      ]);
      assert.equal(rejInvalid.code, 1);
      assert.equal(JSON.parse(rejInvalid.stdout).ok, false);
      assert.equal(JSON.parse(rejInvalid.stdout).status, 'invalid_proposal_db');
      assert.equal(JSON.parse(rejInvalid.stdout).db_exists, true);
      const appInvalid = await invokeCli([
        'proposals', 'apply',
        '--proposal-db', unrelatedDbPath,
        '--id', 'prop_x',
        '--manifest', manifestPath,
        '--actor', 'agent-p',
        '--requests-db', missingReqDb,
        '--lease-db', missingLeaseDb,
        '--allowed-root', root,
        '--json',
      ]);
      assert.equal(appInvalid.code, 1);
      assert.equal(JSON.parse(appInvalid.stdout).ok, false);
      assert.equal(JSON.parse(appInvalid.stdout).status, 'invalid_proposal_db');
      assert.equal(JSON.parse(appInvalid.stdout).db_exists, true);
      assert.deepEqual(await snapshotTree(unrelatedDir), beforeUnrelatedTree);
      assert.equal(existsSync(missingReqDb), false);
      assert.equal(existsSync(missingLeaseDb), false);

      const unknownApply = await invokeCli([
        'proposals', 'apply',
        '--proposal-db', proposalDbPath,
        '--id', 'prop_unknown',
        '--manifest', manifestPath,
        '--actor', 'agent-p',
        '--requests-db', missingReqDb,
        '--lease-db', missingLeaseDb,
        '--allowed-root', root,
        '--json',
      ]);
      assert.equal(unknownApply.code, 1);
      assert.equal(JSON.parse(unknownApply.stdout).status, 'not_found');
      assert.equal(JSON.parse(unknownApply.stdout).db_exists, true);
      assert.equal(existsSync(missingReqDb), false);
      assert.equal(existsSync(missingLeaseDb), false);

      const termApply = await invokeCli([
        'proposals', 'apply',
        '--proposal-db', proposalDbPath,
        '--id', prop.proposal_id,
        '--manifest', manifestPath,
        '--actor', 'agent-p',
        '--requests-db', missingReqDb,
        '--lease-db', missingLeaseDb,
        '--allowed-root', root,
        '--json',
      ]);
      assert.equal(termApply.code, 1);
      const termJson = JSON.parse(termApply.stdout);
      assert.equal(termJson.status, 'rejected');
      assert.equal(termJson.replayed, true);
      assert.equal(termJson.reason, 'closed');
      assert.equal(existsSync(missingReqDb), false);
      assert.equal(existsSync(missingLeaseDb), false);

      // Single-repo doctor rejects --source-store not named "source-store" with exit 2
      const badStore = await invokeCli(['doctor', '--repo', node.repoPath, '--source-store', path.join(root, 'custom-cas')]);
      assert.equal(badStore.code, 2);
    } finally {
      node.store.close();
    }
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('7. memory diff reports added/removed/modified units and manifest_changes read-only', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cli-diff-'));
  const node = await createRepoNode(root, { repoId: 'diff-repo', scope: 'project', readers: ['agent-d'], writers: ['agent-d'] });
  try {
    const rev0 = git(node.repoPath, ['rev-parse', 'HEAD']);
    const u1 = await seedUnit(node, {
      repoId: 'diff-repo',
      scope: 'project',
      sessionId: 's-diff-1',
      title: '第一条记忆',
      content: '第一条内容 100。',
      memoryId: deterministicId('mru', { fixture: 'cli-diff-1' }),
      timestamp: '2026-12-30T01:00:00.000Z',
    });
    const rev1 = git(node.repoPath, ['rev-parse', 'HEAD']);
    const u2 = await seedUnit(node, {
      repoId: 'diff-repo',
      scope: 'project',
      sessionId: 's-diff-2',
      title: '第二条记忆',
      content: '第二条内容 200。',
      memoryId: deterministicId('mru', { fixture: 'cli-diff-2' }),
      timestamp: '2026-12-30T01:01:00.000Z',
    });
    const rev2 = git(node.repoPath, ['rev-parse', 'HEAD']);

    const beforeTree = await snapshotTree(node.nodeDir);

    // Same commit -> identical, exit 0 even with --fail-on-diff
    const sameRes = await invokeCli(['diff', '--repo', node.repoPath, '--repo-id', 'diff-repo', '--from', rev1, '--to', rev1, '--fail-on-diff', '--json']);
    assert.equal(sameRes.code, 0, sameRes.stdout + sameRes.stderr);
    const sameJson = JSON.parse(sameRes.stdout);
    assert.equal(sameJson.identical, true);
    assert.equal(sameJson.unchanged_count, 1);

    // rev1 -> rev2 shows u2 added and manifest_changes non-empty
    const diffRes = await invokeCli(['diff', '--repo', node.repoPath, '--repo-id', 'diff-repo', '--from', rev1, '--to', rev2, '--json']);
    assert.equal(diffRes.code, 0, diffRes.stdout + diffRes.stderr);
    const diffJson = JSON.parse(diffRes.stdout);
    assert.equal(diffJson.identical, false);
    assert.equal(diffJson.unchanged_count, 1);
    assert.deepEqual(diffJson.added.map((u) => u.memory_id), [u2.unit.memory_id]);
    assert.deepEqual(diffJson.removed, []);
    assert.deepEqual(diffJson.modified, []);
    assert.ok(diffJson.manifest_changes.length >= 1);

    // --fail-on-diff returns exit 1 when differences exist
    const failRes = await invokeCli(['diff', '--repo', node.repoPath, '--repo-id', 'diff-repo', '--from', rev0, '--to', rev2, '--fail-on-diff', '--json']);
    assert.equal(failRes.code, 1);
    const failJson = JSON.parse(failRes.stdout);
    assert.equal(failJson.added.length, 2);

    // Reverse diff shows removals
    const revRes = await invokeCli(['diff', '--repo', node.repoPath, '--repo-id', 'diff-repo', '--from', rev2, '--to', rev1, '--json']);
    assert.equal(revRes.code, 0);
    assert.deepEqual(JSON.parse(revRes.stdout).removed.map((u) => u.memory_id), [u2.unit.memory_id]);
    assert.equal(JSON.parse(revRes.stdout).unchanged_count, 1);

    // Invalid rev returns exit 1; strictly read-only verified
    const badRev = await invokeCli(['diff', '--repo', node.repoPath, '--repo-id', 'diff-repo', '--from', 'nonexistent-ref-xyz', '--json']);
    assert.equal(badRev.code, 1);
    assert.deepEqual(await snapshotTree(node.nodeDir), beforeTree);
    assert.ok(u1.unit.memory_id);
  } finally {
    node.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('8. memory export & import round-trip preserves C1/C2 commits, conflicts, CAS verification, and blocks tamper', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cli-expimp-'));
  const userNode = await createRepoNode(root, { repoId: 'user-memory', scope: 'user', readers: ['agent-a'], writers: ['agent-a'], precedence: 100 });
  const projNode = await createRepoNode(root, { repoId: 'project-memory', scope: 'project', readers: ['agent-a'], writers: ['agent-a'], precedence: 200 });
  try {
    const u1 = await seedUnit(userNode, {
      repoId: 'user-memory',
      scope: 'user',
      sessionId: 's-exp-u1',
      title: '用户端口',
      content: '端口 38471。',
      memoryId: deterministicId('mru', { fixture: 'cli-exp-u1' }),
    });
    await seedUnit(projNode, {
      repoId: 'project-memory',
      scope: 'project',
      sessionId: 's-exp-p1',
      title: '项目端口',
      content: '端口 39512。',
      memoryId: deterministicId('mru', { fixture: 'cli-exp-p1' }),
      contradicts: [u1.unit.memory_id],
    });
    const manifest = normalizeForestManifest({
      schema_version: 1,
      forest_id: 'exp-forest',
      repositories: [userNode.manifestEntry, projNode.manifestEntry],
    });
    const manifestPath = path.join(root, 'manifest.json');
    await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

    const userHead = git(userNode.repoPath, ['rev-parse', 'HEAD']);
    const projHead = git(projNode.repoPath, ['rev-parse', 'HEAD']);
    const beforeU = await snapshotTree(userNode.nodeDir);
    const beforeP = await snapshotTree(projNode.nodeDir);

    const exportDir = path.join(root, 'export-bundle');
    const expRes = await invokeCli(['export', '--manifest', manifestPath, '--out', exportDir, '--json']);
    assert.equal(expRes.code, 0, expRes.stdout + expRes.stderr);
    const expJson = JSON.parse(expRes.stdout);
    assert.equal(expJson.ok, true);
    assert.equal(expJson.repo_count, 2);
    assert.equal(expJson.total_units, 2);
    assert.equal(expJson.verified_pointers, 2);
    assert.equal(expJson.unverified_pointers.length, 0);

    // Source repos strictly untouched
    assert.deepEqual(await snapshotTree(userNode.nodeDir), beforeU);
    assert.deepEqual(await snapshotTree(projNode.nodeDir), beforeP);

    // Tamper 1 byte in exported CAS object -> import fails with tampered_export & zero writes to dest
    const digest = u1.row.object_hash.replace(/^sha256:/, '');
    const exportedCasPath = path.join(exportDir, 'repos', 'user-memory', 'source-store', 'objects', 'sha256', digest.slice(0, 2), digest.slice(2, 4), digest);
    const origCas = await readFile(exportedCasPath);
    const badCas = Buffer.from(origCas);
    badCas[0] ^= 0xff;
    await writeFile(exportedCasPath, badCas);
    const destTamper = path.join(root, 'restored-tamper');
    const impBad = await invokeCli(['import', '--from', exportDir, '--dest', destTamper, '--json']);
    assert.equal(impBad.code, 1);
    assert.equal(JSON.parse(impBad.stdout).status, 'tampered_export');
    assert.equal(existsSync(destTamper), false);
    await writeFile(exportedCasPath, origCas);

    // Dry-run succeeds with zero writes to dest
    const destDir = path.join(root, 'restored-forest');
    const impDry = await invokeCli(['import', '--from', exportDir, '--dest', destDir, '--dry-run', '--json']);
    assert.equal(impDry.code, 0, impDry.stdout + impDry.stderr);
    assert.equal(JSON.parse(impDry.stdout).status, 'dry_run_ok');
    assert.equal(existsSync(destDir), false);

    // Full import with derived index rebuild
    const restoredDb = path.join(root, 'restored-index.sqlite');
    const impOk = await invokeCli(['import', '--from', exportDir, '--dest', destDir, '--db', restoredDb, '--json']);
    assert.equal(impOk.code, 0, impOk.stdout + impOk.stderr);
    const impJson = JSON.parse(impOk.stdout);
    assert.equal(impJson.ok, true);
    assert.equal(impJson.status, 'imported');
    assert.equal(impJson.verified_pointers, 2);
    assert.equal(impJson.broken_pointers, 0);
    assert.equal(impJson.index_rebuilt, true);
    assert.equal(git(path.join(destDir, 'user-memory', 'repo'), ['rev-parse', 'HEAD']), userHead);
    assert.equal(git(path.join(destDir, 'project-memory', 'repo'), ['rev-parse', 'HEAD']), projHead);

    // Verify restored Forest passes doctor --capture-gaps, verify-pointers, and preserves conflict edge
    const restoredManifest = impJson.manifest_path;
    const docRes = await invokeCli(['doctor', '--manifest', restoredManifest, '--db', restoredDb, '--capture-gaps', '--json']);
    assert.equal(docRes.code, 0, docRes.stdout + docRes.stderr);
    assert.equal(JSON.parse(docRes.stdout).ok, true);

    const vpRes = await invokeCli(['verify-pointers', '--manifest', restoredManifest, '--json']);
    assert.equal(vpRes.code, 0, vpRes.stdout + vpRes.stderr);
    assert.equal(JSON.parse(vpRes.stdout).verified_pointers, 2);

    const cfRes = await invokeCli(['check-conflicts', '--manifest', restoredManifest, '--json']);
    assert.equal(cfRes.code, 0);
    assert.equal(JSON.parse(cfRes.stdout).conflict_count, 1);

    // Re-importing into non-empty dest fails closed
    const impNonEmpty = await invokeCli(['import', '--from', exportDir, '--dest', destDir, '--json']);
    assert.equal(impNonEmpty.code, 1);
    assert.equal(JSON.parse(impNonEmpty.stdout).status, 'dest_not_empty');

    // Exporting a repo with tampered CAS object fails closed by default; --allow-unverified exports it
    const srcCasPath = path.join(userNode.sourceStore, 'objects', 'sha256', digest.slice(0, 2), digest.slice(2, 4), digest);
    const origSrcCas = await readFile(srcCasPath);
    await writeFile(srcCasPath, Buffer.from('TAMPERED-SRC'), 'utf8');
    try {
      const expFailDir = path.join(root, 'export-fail');
      const expFail = await invokeCli(['export', '--manifest', manifestPath, '--out', expFailDir, '--json']);
      assert.equal(expFail.code, 1);
      assert.equal(JSON.parse(expFail.stdout).status, 'unverified_pointers');
      assert.equal(existsSync(expFailDir), false);

      const expAllowDir = path.join(root, 'export-allow-unverified');
      const expAllow = await invokeCli(['export', '--manifest', manifestPath, '--out', expAllowDir, '--allow-unverified', '--json']);
      assert.equal(expAllow.code, 0, expAllow.stdout + expAllow.stderr);
      assert.ok(JSON.parse(expAllow.stdout).unverified_pointers.length >= 1);

      // Import refuses unverified export bundle unless --allow-unverified is passed
      const impRefused = await invokeCli(['import', '--from', expAllowDir, '--dest', path.join(root, 'restored-unverified'), '--json']);
      assert.equal(impRefused.code, 1);
      assert.equal(JSON.parse(impRefused.stdout).status, 'unverified_export');
    } finally {
      await writeFile(srcCasPath, origSrcCas);
    }
  } finally {
    userNode.store.close();
    projNode.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('9. memory rollback creates forward commit preserving append-only source-manifest and passes guardrails', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cli-rollback-'));
  const node = await createRepoNode(root, { repoId: 'project-memory', scope: 'project', readers: ['agent-a'], writers: ['agent-a'] });
  try {
    const u1 = await seedUnit(node, {
      repoId: 'project-memory',
      scope: 'project',
      sessionId: 's-rb-u1',
      title: '保留记忆',
      content: '第一条保留内容 111。',
      memoryId: deterministicId('mru', { fixture: 'cli-rb-u1' }),
      timestamp: '2026-12-30T02:00:00.000Z',
    });
    const commitA = git(node.repoPath, ['rev-parse', 'HEAD']);
    const u2 = await seedUnit(node, {
      repoId: 'project-memory',
      scope: 'project',
      sessionId: 's-rb-u2',
      title: '回滚掉的记忆',
      content: '第二条将被回滚 222。',
      memoryId: deterministicId('mru', { fixture: 'cli-rb-u2' }),
      timestamp: '2026-12-30T02:01:00.000Z',
    });
    const commitB = git(node.repoPath, ['rev-parse', 'HEAD']);
    const manifestB = await readFile(path.join(node.repoPath, 'source-manifest', '2026-12.jsonl'), 'utf8');

    const manifest = normalizeForestManifest({
      schema_version: 1,
      forest_id: 'rb-cli-forest',
      repositories: [node.manifestEntry],
    });
    const manifestPath = path.join(root, 'manifest.json');
    const dbPath = path.join(root, 'forest.sqlite');
    await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    await rebuildForestV2Index({ manifest, dbPath });

    // Unauthorized actor denied
    const denied = await invokeCli([
      'rollback', '--manifest', manifestPath, '--repo-id', 'project-memory',
      '--to', commitA, '--actor', 'intruder', '--allowed-root', root, '--json',
    ]);
    assert.equal(denied.code, 1);
    assert.equal(JSON.parse(denied.stdout).status, 'denied');

    // Dry-run previews removing u2 with zero writes
    const dryRes = await invokeCli([
      'rollback', '--manifest', manifestPath, '--repo-id', 'project-memory',
      '--to', commitA, '--actor', 'agent-a', '--allowed-root', root, '--dry-run', '--json',
    ]);
    assert.equal(dryRes.code, 0, dryRes.stdout + dryRes.stderr);
    const dryJson = JSON.parse(dryRes.stdout);
    assert.equal(dryJson.status, 'dry_run_ok');
    assert.deepEqual(dryJson.diff.removed.map((u) => u.memory_id), [u2.unit.memory_id]);
    assert.equal(git(node.repoPath, ['rev-parse', 'HEAD']), commitB);

    // Dirty memories/ worktree fails closed
    const dirtyFile = path.join(node.repoPath, 'memories', 'dirty.md');
    await writeFile(dirtyFile, 'temp', 'utf8');
    const dirtyRes = await invokeCli([
      'rollback', '--manifest', manifestPath, '--repo-id', 'project-memory',
      '--to', commitA, '--actor', 'agent-a', '--allowed-root', root, '--json',
    ]);
    assert.equal(dirtyRes.code, 1);
    assert.equal(JSON.parse(dirtyRes.stdout).status, 'dirty_worktree');
    await rm(dirtyFile, { force: true });

    // Execute forward rollback commit C
    const rbRes = await invokeCli([
      'rollback', '--manifest', manifestPath, '--repo-id', 'project-memory',
      '--to', commitA, '--actor', 'agent-a', '--allowed-root', root,
      '--reason', 'revert-bad-unit', '--db', dbPath, '--json',
    ]);
    assert.equal(rbRes.code, 0, rbRes.stdout + rbRes.stderr);
    const rbJson = JSON.parse(rbRes.stdout);
    assert.equal(rbJson.ok, true);
    assert.equal(rbJson.status, 'rolled_back');
    assert.equal(rbJson.index_rebuilt, true);
    const commitC = rbJson.rollback_commit;
    assert.notEqual(commitC, commitA);
    assert.notEqual(commitC, commitB);
    // Non-destructive: parent of C is B
    assert.equal(git(node.repoPath, ['rev-parse', `${commitC}^1`]), commitB);
    assert.equal(git(node.repoPath, ['status', '--porcelain', '--', 'memories']), '');
    // source-manifest remains strictly append-only (identical to B)
    assert.equal(await readFile(path.join(node.repoPath, 'source-manifest', '2026-12.jsonl'), 'utf8'), manifestB);

    // Only u1 remains active; doctor and verify-pointers pass
    const docRes = await invokeCli(['doctor', '--manifest', manifestPath, '--db', dbPath, '--capture-gaps', '--json']);
    assert.equal(docRes.code, 0, docRes.stdout + docRes.stderr);
    assert.equal(JSON.parse(docRes.stdout).forest.counts.units, 1);
    const vpRes = await invokeCli(['verify-pointers', '--manifest', manifestPath, '--json']);
    assert.equal(vpRes.code, 0, vpRes.stdout + vpRes.stderr);
    assert.equal(JSON.parse(vpRes.stdout).verified_pointers, 1);

    // Subsequent unit commit still succeeds (append-only manifest invariant intact!)
    await seedUnit(node, {
      repoId: 'project-memory',
      scope: 'project',
      sessionId: 's-rb-u3',
      title: '回滚后新增',
      content: '回滚后新增内容 333。',
      memoryId: deterministicId('mru', { fixture: 'cli-rb-u3' }),
      timestamp: '2026-12-30T02:02:00.000Z',
    });

    // Non-ancestor target fails closed
    const emptyTree = execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'core.hooksPath=NUL', 'mktree'], {
      cwd: node.repoPath,
      input: '',
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    }).toString('utf8').trim();
    const orphanCommit = git(node.repoPath, ['commit-tree', emptyTree, '-m', 'orphan']);
    const nonAnc = await invokeCli([
      'rollback', '--manifest', manifestPath, '--repo-id', 'project-memory',
      '--to', orphanCommit, '--actor', 'agent-a', '--allowed-root', root, '--json',
    ]);
    assert.equal(nonAnc.code, 1);
    assert.equal(JSON.parse(nonAnc.stdout).status, 'not_an_ancestor');
    assert.ok(u1.unit.memory_id);
  } finally {
    node.store.close();
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('10. subprocess help exposes diff, export, import, and rollback commands', () => {
  const proc = invokeCliSubprocess(['--help']);
  assert.equal(proc.code, 0, proc.stderr);
  for (const word of ['diff', 'export', 'import', 'rollback']) {
    assert.ok(proc.stdout.includes(`memory ${word}`), `missing "memory ${word}" in help`);
  }
  const badDiff = invokeCliSubprocess(['diff', '--repo', 'r']);
  assert.equal(badDiff.code, 2);
  const badExp = invokeCliSubprocess(['export', '--out', 'o']);
  assert.equal(badExp.code, 2);
  const badImp = invokeCliSubprocess(['import', '--from', 'f']);
  assert.equal(badImp.code, 2);
  const badRb = invokeCliSubprocess(['rollback', '--to', 'HEAD']);
  assert.equal(badRb.code, 2);
});

test('11. recallplan subcommand forwards help and verify-host-frame cleanly', async () => {
  const helpRes = await invokeCli(['recallplan', '--help']);
  assert.equal(helpRes.code, 0, helpRes.stderr);
  assert.ok(helpRes.stdout.includes('recallplan freeze'));
  assert.ok(helpRes.stdout.includes('recallplan obs init'));

  const hfRes = await invokeCli(['recallplan', 'verify-host-frame', '--json']);
  assert.equal(hfRes.code, 0, hfRes.stderr);
  const hfJson = JSON.parse(hfRes.stdout);
  assert.equal(hfJson.ok, true);
  assert.equal(hfJson.dsh_version, '0.3.0-rc.5');

  const topHelp = invokeCliSubprocess(['--help']);
  assert.equal(topHelp.code, 0, topHelp.stderr);
  assert.ok(topHelp.stdout.includes('memory recallplan'));
});
