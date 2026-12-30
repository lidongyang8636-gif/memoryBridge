import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { cp, mkdtemp, mkdir, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { createCapture } from '../../memory-capture/capture.mjs';
import { readCasObject, verifySourceRef } from '../../memory-capture/proof.mjs';
import { sealSession } from '../../memory-capture/seal.mjs';
import { pointerId } from '../../memory-capture/unit.mjs';
import { fetchRecall } from '../fetch.mjs';
import { buildIndex } from '../index.mjs';
import { planRecall } from '../plan.mjs';

const runtimeRoot = tmpdir();
const sha256Hex = bytes => createHash('sha256').update(bytes).digest('hex');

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
      const rel = path.relative(root, full).replaceAll(path.sep, '/');
      if (entry.isDirectory()) {
        await walk(full);
      } else {
        const bytes = await readFile(full);
        out.push({ path: rel, sha256: sha256Hex(bytes), size: bytes.length });
      }
    }
  }
  await walk(root);
  return out;
}

async function initManifestRepo(repoDir, manifestFilePath) {
  await mkdir(path.join(repoDir, 'source-manifest'), { recursive: true });
  git(repoDir, ['init']);
  git(repoDir, ['config', 'user.name', 'Test User']);
  git(repoDir, ['config', 'user.email', 'test@example.com']);
  const manifestName = path.basename(manifestFilePath);
  const relManifest = `source-manifest/${manifestName}`;
  await cp(manifestFilePath, path.join(repoDir, relManifest));
  git(repoDir, ['add', relManifest]);
  git(repoDir, ['commit', '-m', 'C1 manifest']);
  return {
    repoCommit: git(repoDir, ['rev-parse', 'HEAD']),
    manifestPath: relManifest,
  };
}

function makeStrongRef({ accepted, manifestPath, repoCommit, segmentHash = null }) {
  const locator = `session:${accepted.sessionId}/turn:${accepted.data.turn}/seq:${accepted.seq}`;
  const base = {
    kind: 'strong',
    capture_id: accepted.capture_id,
    asset_id: accepted.asset_id,
    object_hash: accepted.object_hash,
    locator,
    repo_commit: repoCommit,
    manifest_path: manifestPath,
    ...(segmentHash ? { segment_hash: segmentHash } : {}),
  };
  return { ...base, pointer_id: pointerId(base) };
}

async function createCapturedFixture({ sessionId = 'sess-batch1', flush = true } = {}) {
  const root = await mkdtemp(path.join(runtimeRoot, 'cas-ro-'));
  const sourceStore = path.join(root, 'source-store');
  const repoDir = path.join(root, 'repo');
  const capture = createCapture({ root, now: () => new Date('2026-12-23T12:00:00.000Z') });
  const [accepted] = await capture.capture([{
    sessionId,
    type: 'tool/result',
    seq: 1,
    time: '2026-12-23T12:00:00.000Z',
    data: { turn: 0, ok: true, value: 'verified-payload-alpha' },
  }]);
  const sealed = await sealSession({ root, sessionId, flush });
  const manifestFilePath = path.join(sourceStore, 'source-manifest', '2026-12.jsonl');
  const { repoCommit, manifestPath } = await initManifestRepo(repoDir, manifestFilePath);
  const seg = sealed.segments[0];
  const hex = accepted.object_hash.slice('sha256:'.length);
  const objectFilePath = path.join(sourceStore, 'objects', 'sha256', hex.slice(0, 2), hex.slice(2, 4), hex);
  return {
    root,
    sourceStore,
    repoDir,
    sessionId,
    accepted,
    repoCommit,
    manifestPath,
    segmentHash: flush ? seg.sha256 : null,
    objectFilePath,
    hex,
  };
}

function makeRecord({ id, repoCommit, title, body, objectHashes, sourceRefs }) {
  return {
    memory_id: id,
    repo_id: 'repo-main',
    scope: 'project',
    kind: 'fact',
    title,
    body,
    session_ids: ['sess-batch1'],
    recorded_at: '2026-12-23T12:00:00.000Z',
    repo_commit: repoCommit,
    source_status: 'verified',
    object_hashes: objectHashes,
    source_refs: sourceRefs,
  };
}

test('1. read-only recall does not mutate pending segment metadata and reports segment-pending-recovery', async () => {
  const f = await createCapturedFixture({ sessionId: 'sess-pending', flush: false });
  try {
    await assert.rejects(
      () => sealSession({
        root: f.root,
        sessionId: f.sessionId,
        flush: true,
        fault: async (point) => {
          if (point === 'seal-after-rename') throw new Error('injected-fault');
        },
      }),
      /injected-fault/,
    );
    const metaDir = path.join(f.sourceStore, 'segments', f.sessionId);
    assert.equal((await readdir(metaDir)).includes('000000.pending.json'), true);

    const ref = makeStrongRef({
      accepted: f.accepted,
      manifestPath: f.manifestPath,
      repoCommit: f.repoCommit,
    });
    const dbPath = path.join(f.root, 'index.sqlite');
    const built = await buildIndex({
      dbPath,
      records: [makeRecord({
        id: 'mru_pending_01',
        repoCommit: f.repoCommit,
        title: 'pending recovery item',
        body: 'alpha pending recovery payload',
        objectHashes: [f.accepted.object_hash],
        sourceRefs: [ref],
      })],
    });
    const plan = await planRecall({
      scope: { repo_ids: ['repo-main'] },
      query: 'alpha pending',
      top_k: 5,
      budget_bytes: 2000,
      index_revision: built.index_revision,
      repo_commits: { 'repo-main': f.repoCommit },
      noMatch: { enabled: false },
    });

    const beforeTree = await snapshotTree(f.sourceStore);
    const result = await fetchRecall({
      plan,
      dbPath,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
    });
    const afterTree = await snapshotTree(f.sourceStore);

    const proof = await verifySourceRef({
      repoPath: f.repoDir,
      sourceStore: f.sourceStore,
      ref,
      readOnly: true,
    });
    assert.equal(proof.status, 'unknown');
    assert.equal(proof.reason, 'segment-open-or-locator-unresolved');
    assert.equal(proof.pending_recovery, true);

    assert.deepEqual(afterTree, beforeTree);
    assert.equal((await readdir(metaDir)).includes('000000.pending.json'), true);
    assert.equal(result.hits.length, 1);
    assert.equal(result.hits[0].source_status, 'unknown');
    assert.equal(result.degraded.some(d => d.reason === 'segment-pending-recovery'), true);
  } finally {
    await rm(f.root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('2. CAS bucket direct lookup rejects misplaced files, malformed/traversal hashes, and symlink escapes', async () => {
  const root = await mkdtemp(path.join(runtimeRoot, 'cas-bucket-'));
  try {
    const sourceStore = path.join(root, 'source-store');
    const content = Buffer.from('misplaced-object-bytes');
    const hex = sha256Hex(content);
    const validHash = `sha256:${hex}`;

    // Place matching bytes ONLY at wrong path (NOT objects/sha256/<h0..1>/<h2..3>/<hex>)
    const wrongPath = path.join(sourceStore, 'objects', 'sha256', 'wrong', hex);
    await mkdir(path.dirname(wrongPath), { recursive: true });
    await writeFile(wrongPath, content);

    const dbPath = path.join(root, 'index.sqlite');
    const built = await buildIndex({
      dbPath,
      records: [
        {
          memory_id: 'mru_misplaced',
          repo_id: 'r',
          scope: 'project',
          kind: 'fact',
          title: 'cascheck misplaced',
          body: 'cascheck misplaced object body',
          session_ids: ['s1'],
          recorded_at: '2026-12-23T12:00:00.000Z',
          repo_commit: 'a'.repeat(40),
          source_status: 'verified',
          object_hashes: [validHash],
          source_refs: [],
        },
        {
          memory_id: 'mru_traversal',
          repo_id: 'r',
          scope: 'project',
          kind: 'fact',
          title: 'cascheck traversal',
          body: 'cascheck traversal object body',
          session_ids: ['s1'],
          recorded_at: '2026-12-23T12:00:00.000Z',
          repo_commit: 'a'.repeat(40),
          source_status: 'verified',
          object_hashes: ['sha256:../../secret', '../escape'],
          source_refs: [],
        },
      ],
    });
    const plan = await planRecall({
      scope: { repo_ids: ['r'] },
      query: 'cascheck',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: built.index_revision,
      repo_commits: { r: 'a'.repeat(40) },
      noMatch: { enabled: false },
    });
    const res = await fetchRecall({ plan, dbPath, sourceStore });
    assert.equal(res.hits.length, 2);
    assert.equal(res.hits.every(h => h.source_status === 'unknown'), true);
    assert.equal(res.degraded.some(d => d.reason === 'missing-object'), true);
    assert.equal(res.degraded.some(d => d.reason === 'invalid-object-hash'), true);

    // Optional symlink escape subcheck (skip only if host denies symlink creation)
    const outsideFile = path.join(root, 'outside-secret.bin');
    const outsideBytes = Buffer.from('outside-secret-payload');
    const outsideHex = sha256Hex(outsideBytes);
    await writeFile(outsideFile, outsideBytes);
    const symlinkBucket = path.join(sourceStore, 'objects', 'sha256', outsideHex.slice(0, 2), outsideHex.slice(2, 4), outsideHex);
    await mkdir(path.dirname(symlinkBucket), { recursive: true });
    let symlinkCreated = false;
    try {
      await symlink(outsideFile, symlinkBucket);
      symlinkCreated = true;
    } catch (err) {
      if (err.code !== 'EPERM' && err.code !== 'ENOTSUP') throw err;
    }
    if (symlinkCreated) {
      const dbPathSym = path.join(root, 'index-sym.sqlite');
      const builtSym = await buildIndex({
        dbPath: dbPathSym,
        records: [{
          memory_id: 'mru_symlink',
          repo_id: 'r',
          scope: 'project',
          kind: 'fact',
          title: 'cascheck symlink',
          body: 'cascheck symlink escape body',
          session_ids: ['s1'],
          recorded_at: '2026-12-23T12:00:00.000Z',
          repo_commit: 'a'.repeat(40),
          source_status: 'verified',
          object_hashes: [`sha256:${outsideHex}`],
          source_refs: [],
        }],
      });
      const planSym = await planRecall({
        scope: { repo_ids: ['r'] },
        query: 'cascheck',
        top_k: 5,
        budget_bytes: 4000,
        index_revision: builtSym.index_revision,
        repo_commits: { r: 'a'.repeat(40) },
        noMatch: { enabled: false },
      });
      const resSym = await fetchRecall({ plan: planSym, dbPath: dbPathSym, sourceStore });
      assert.equal(resSym.hits[0].source_status, 'unknown');
      assert.equal(resSym.degraded.some(d => d.reason === 'unsafe-object-path'), true);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('3. zero objects/sha256 scan, per-request read/hash cache, no cross-request cache, and no semantic conflation', async (t) => {
  const f = await createCapturedFixture({ sessionId: 'sess-cache', flush: true });
  try {
    // Seed 150 unrelated decoy CAS files
    for (let i = 0; i < 150; i += 1) {
      const h = sha256Hex(Buffer.from(`decoy-${i}`));
      const p = path.join(f.sourceStore, 'objects', 'sha256', h.slice(0, 2), h.slice(2, 4), h);
      await mkdir(path.dirname(p), { recursive: true });
      await writeFile(p, `decoy-${i}`);
    }

    const validRef = makeStrongRef({
      accepted: f.accepted,
      manifestPath: f.manifestPath,
      repoCommit: f.repoCommit,
      segmentHash: f.segmentHash,
    });
    const unboundRef = makeStrongRef({
      accepted: f.accepted,
      manifestPath: f.manifestPath,
      repoCommit: 'f'.repeat(40),
      segmentHash: f.segmentHash,
    });

    const dbPath = path.join(f.root, 'index.sqlite');
    const built = await buildIndex({
      dbPath,
      records: [
        makeRecord({
          id: 'mru_01',
          repoCommit: f.repoCommit,
          title: 'cachetest first',
          body: 'cachetest shared object first unit',
          objectHashes: [f.accepted.object_hash],
          sourceRefs: [validRef],
        }),
        makeRecord({
          id: 'mru_02',
          repoCommit: f.repoCommit,
          title: 'cachetest second',
          body: 'cachetest shared object second unit',
          objectHashes: [f.accepted.object_hash],
          sourceRefs: [validRef],
        }),
        makeRecord({
          id: 'mru_03',
          repoCommit: f.repoCommit,
          title: 'cachetest unbound',
          body: 'cachetest shared object unbound c1 unit',
          objectHashes: [f.accepted.object_hash],
          sourceRefs: [unboundRef],
        }),
      ],
    });
    const plan = await planRecall({
      scope: { repo_ids: ['repo-main'] },
      query: 'cachetest',
      top_k: 10,
      budget_bytes: 4000,
      index_revision: built.index_revision,
      repo_commits: { 'repo-main': f.repoCommit },
      noMatch: { enabled: false },
    });

    const readdirSpy = t.mock.method(fs.promises, 'readdir');
    const readFileSpy = t.mock.method(fs.promises, 'readFile');
    const res1 = await fetchRecall({
      plan,
      dbPath,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
    });
    const objectTreeReaddirs = readdirSpy.mock.calls.filter((call) => {
      const target = String(call.arguments[0] ?? '').replaceAll('\\', '/');
      return target.includes('objects/sha256');
    });
    const sharedObjectReads = readFileSpy.mock.calls.filter((call) => {
      const target = String(call.arguments[0] ?? '').replaceAll('\\', '/');
      return target.endsWith(`/${f.hex}`);
    });
    readdirSpy.mock.restore();
    readFileSpy.mock.restore();

    const byId1 = new Map(res1.hits.map(h => [h.memory_id, h]));
    assert.equal(byId1.get('mru_01').source_status, 'verified');
    assert.equal(byId1.get('mru_02').source_status, 'verified');
    // Semantic non-conflation: weak CAS hit must never upgrade an unbound C1 ref
    assert.equal(byId1.get('mru_03').source_status, 'unknown');
    assert.equal(objectTreeReaddirs.length, 0);
    assert.equal(sharedObjectReads.length, 1);

    // No cross-request caching: tamper the CAS object and call fetchRecall again
    await writeFile(f.objectFilePath, 'tampered-bytes');
    const res2 = await fetchRecall({
      plan,
      dbPath,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
    });
    const byId2 = new Map(res2.hits.map(h => [h.memory_id, h]));
    assert.equal(byId2.get('mru_01').source_status, 'unknown');
    assert.equal(byId2.get('mru_02').source_status, 'unknown');
    assert.equal(res2.degraded.some(d => d.reason === 'tampered-object' || d.reason === 'object-hash-mismatch'), true);
  } finally {
    await rm(f.root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('4. budget-excluded candidate does not trigger CAS/proof reads or leak degraded reasons', async () => {
  const f = await createCapturedFixture({ sessionId: 'sess-budget', flush: true });
  try {
    const validRef = makeStrongRef({
      accepted: f.accepted,
      manifestPath: f.manifestPath,
      repoCommit: f.repoCommit,
      segmentHash: f.segmentHash,
    });
    const missingHex = 'c'.repeat(64);
    const missingHash = `sha256:${missingHex}`;
    const body1 = 'budgetcheck alpha only one fits';
    const body2 = 'budgetcheck beta missing object should be skipped';
    const dbPath = path.join(f.root, 'index.sqlite');
    const built = await buildIndex({
      dbPath,
      records: [
        makeRecord({
          id: 'mru_01',
          repoCommit: f.repoCommit,
          title: 'budgetcheck first',
          body: body1,
          objectHashes: [f.accepted.object_hash],
          sourceRefs: [validRef],
        }),
        makeRecord({
          id: 'mru_02',
          repoCommit: f.repoCommit,
          title: 'budgetcheck second',
          body: body2,
          objectHashes: [missingHash],
          sourceRefs: [],
        }),
      ],
    });
    const plan = await planRecall({
      scope: { repo_ids: ['repo-main'] },
      query: 'budgetcheck',
      top_k: 5,
      budget_bytes: Buffer.byteLength(body1),
      index_revision: built.index_revision,
      repo_commits: { 'repo-main': f.repoCommit },
      noMatch: { enabled: false },
    });
    const res = await fetchRecall({
      plan,
      dbPath,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
    });
    assert.equal(res.hits.length, 1);
    assert.equal(res.hits[0].memory_id, 'mru_01');
    assert.equal(res.degraded.some(d => d.reason === 'budget-truncated'), true);
    assert.equal(res.degraded.some(d => d.reason === 'missing-object'), false);
  } finally {
    await rm(f.root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('5. readCasObject classifies non-boundary I/O errors (e.g. EACCES) as unknown/object-read-failed', async (t) => {
  const root = await mkdtemp(path.join(runtimeRoot, 'cas-ioerr-'));
  try {
    const sourceStore = path.join(root, 'source-store');
    await mkdir(sourceStore, { recursive: true });
    const hex = sha256Hex(Buffer.from('permission-denied-object'));
    const realRealpath = fs.promises.realpath.bind(fs.promises);
    const spy = t.mock.method(fs.promises, 'realpath', async (target, options) => {
      if (String(target).endsWith(hex)) {
        throw Object.assign(new Error('permission denied'), { code: 'EACCES' });
      }
      return realRealpath(target, options);
    });
    const result = await readCasObject({ sourceStore, hash: `sha256:${hex}` });
    spy.mock.restore();
    assert.equal(result.status, 'unknown');
    assert.equal(result.reason, 'object-read-failed');
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
