import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cp, mkdtemp, mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { createCapture } from '../../memory-capture/capture.mjs';
import { sealSession } from '../../memory-capture/seal.mjs';
import { pointerId as computePointerId } from '../../memory-capture/unit.mjs';
import { expandUnit, readSourceByPointer, searchUnits } from '../expand.mjs';
import { fetchRecall } from '../fetch.mjs';
import { buildIndex, openIndex } from '../index.mjs';
import { buildPacket } from '../packet.mjs';
import { planRecall } from '../plan.mjs';
import { rankByTokenIdf } from '../rank.mjs';
import { retrievalEngineForPlan, tokenizerLabelFor } from '../retrieval-engine.mjs';
import {
  buildProjectionFtsQuery,
  normalizeProjectionConfig,
  projectSearchText,
  tokenizeText,
} from '../tokenize.mjs';

const runtimeRoot = tmpdir();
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
      const rel = path.relative(root, full).replaceAll(path.sep, '/');
      if (entry.isDirectory()) await walk(full);
      else {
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
  const relManifest = `source-manifest/${path.basename(manifestFilePath)}`;
  await cp(manifestFilePath, path.join(repoDir, relManifest));
  git(repoDir, ['add', relManifest]);
  git(repoDir, ['commit', '-m', 'C1 manifest']);
  return { repoCommit: git(repoDir, ['rev-parse', 'HEAD']), manifestPath: relManifest };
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
  return { ...base, pointer_id: computePointerId(base) };
}

async function setupVerifiedFixture() {
  const root = await mkdtemp(path.join(runtimeRoot, 'batch4-'));
  const sourceStore = path.join(root, 'source-store');
  const repoDir = path.join(root, 'memory-repo');

  const capture = createCapture({ root, now: () => new Date('2026-12-24T00:00:00.000Z') });
  const [acc1, acc2, acc3] = await capture.capture([
    {
      sessionId: 's-b4',
      type: 'tool/result',
      seq: 1,
      time: '2026-12-24T00:00:00.000Z',
      data: { turn: 1, ok: true, value: '北大西洋公约于1949年签订。' },
    },
    {
      sessionId: 's-b4',
      type: 'tool/result',
      seq: 2,
      time: '2026-12-24T00:01:00.000Z',
      data: { turn: 2, ok: true, value: 'base_memory_revision 漂移时转 blocked（T7），reason=base-drift，不自动 rebase。' },
    },
    {
      sessionId: 's-b4',
      type: 'tool/result',
      seq: 3,
      time: '2026-12-24T00:02:00.000Z',
      data: { turn: 3, ok: true, value: '索引重建失败时返回 applied 且 index_state=index.behind，不回滚已提交 canonical。' },
    },
  ]);
  const sealed = await sealSession({ root, sessionId: 's-b4', flush: true });
  const manifestFilePath = path.join(sourceStore, 'source-manifest', '2026-12.jsonl');
  const manifestInfo = await initManifestRepo(repoDir, manifestFilePath);
  const segHash = sealed.segments[0].sha256;

  const records = [
    {
      memory_id: 'mru_nato',
      repo_id: 'repo-main',
      scope: 'project',
      kind: 'fact',
      title: '北大西洋公约签订时间',
      body: '北大西洋公约于1949年签订。',
      session_ids: ['s-b4'],
      recorded_at: '2026-12-24T00:00:00Z',
      repo_commit: manifestInfo.repoCommit,
      source_status: 'verified',
      object_hashes: [acc1.object_hash],
      source_refs: [makeStrongRef({ accepted: acc1, ...manifestInfo, segmentHash: segHash })],
    },
    {
      memory_id: 'mru_drift',
      repo_id: 'repo-main',
      scope: 'project',
      kind: 'decision',
      title: 'base_memory_revision 冲突规则',
      body: '若 base_memory_revision 不匹配，请求转 blocked（T7），reason 为 base-drift:base_memory_revision，绝不自动 rebase，not allowed。',
      session_ids: ['s-b4'],
      recorded_at: '2026-12-24T00:01:00Z',
      repo_commit: manifestInfo.repoCommit,
      source_status: 'verified',
      object_hashes: [acc2.object_hash],
      source_refs: [makeStrongRef({ accepted: acc2, ...manifestInfo, segmentHash: segHash })],
    },
    {
      memory_id: 'mru_index_behind',
      repo_id: 'repo-main',
      scope: 'project',
      kind: 'decision',
      title: '索引重建失败 [注入测试]\n第二行',
      body: '只有索引重建失败时，items[].result=applied，index_state=index.behind，不回滚已提交的 canonical。'.repeat(4),
      session_ids: ['s-b4'],
      recorded_at: '2026-12-24T00:02:00Z',
      repo_commit: manifestInfo.repoCommit,
      source_status: 'verified',
      object_hashes: [acc3.object_hash],
      source_refs: [makeStrongRef({ accepted: acc3, ...manifestInfo, segmentHash: segHash })],
    },
    {
      memory_id: 'mru_other_repo',
      repo_id: 'repo-secret',
      scope: 'private',
      kind: 'fact',
      title: '隔离的北大西洋公约记录',
      body: '北大西洋公约 secrets must never leak across repo scope. base_memory_revision secret.',
      session_ids: ['s-secret'],
      recorded_at: '2026-12-24T00:03:00Z',
      repo_commit: manifestInfo.repoCommit,
      source_status: 'verified',
      object_hashes: [acc1.object_hash],
      source_refs: [makeStrongRef({ accepted: acc1, ...manifestInfo, segmentHash: segHash })],
    },
    {
      memory_id: 'mru_other_session',
      repo_id: 'repo-main',
      scope: 'project',
      kind: 'fact',
      title: '其他会话的北大西洋公约',
      body: '另一个会话中的北大西洋公约记录。',
      session_ids: ['s-other'],
      recorded_at: '2026-12-20T00:00:00Z',
      repo_commit: manifestInfo.repoCommit,
      source_status: 'verified',
      object_hashes: [acc1.object_hash],
      source_refs: [makeStrongRef({ accepted: acc1, ...manifestInfo, segmentHash: segHash })],
    },
  ];

  const dbPathV1 = path.join(root, 'index-v1.sqlite');
  const dbPathV2 = path.join(root, 'index-v2.sqlite');
  const builtV1 = await buildIndex({ dbPath: dbPathV1, records });
  const builtV2 = await buildIndex({ dbPath: dbPathV2, records, projection: true });

  return { root, sourceStore, repoDir, manifestInfo, records, dbPathV1, dbPathV2, builtV1, builtV2 };
}

test('1. tokenizeText / projectSearchText / buildProjectionFtsQuery preserve Chinese terms, ASCII identifiers, and negation safely', () => {
  assert.deepEqual(normalizeProjectionConfig(false), null);
  assert.deepEqual(normalizeProjectionConfig(undefined), null);
  assert.deepEqual(normalizeProjectionConfig(true), { mode: 'segmenter', stopwordProfile: 'keep_neg' });
  assert.throws(() => normalizeProjectionConfig({ mode: 'bad' }), TypeError);
  assert.throws(() => normalizeProjectionConfig({ stopwordProfile: 'bad' }), TypeError);

  const zhTokens = tokenizeText('北大西洋公约是哪一年签订的？');
  assert(zhTokens.includes('北大西洋'), `expected 北大西洋 in ${JSON.stringify(zhTokens)}`);
  assert(zhTokens.includes('公约'), `expected 公约 in ${JSON.stringify(zhTokens)}`);
  assert(zhTokens.includes('签订'), `expected 签订 in ${JSON.stringify(zhTokens)}`);

  const enTokens = tokenizeText('base_memory_revision and index.behind base-drift not only');
  assert(enTokens.includes('base_memory_revision'));
  assert(enTokens.includes('index.behind'));
  assert(enTokens.includes('base-drift'));
  assert(enTokens.includes('not'));
  assert(enTokens.includes('only'));
  assert(!enTokens.includes('and'));

  const negZh = tokenizeText('不自动 rebase，也没有罪名，仅允许只读');
  assert(negZh.includes('不'));
  assert(negZh.includes('也没有'), `expected 也没有 in ${JSON.stringify(negZh)}`);
  assert(negZh.includes('仅'));
  assert(tokenizeText('没 签').includes('没'));

  const projected = projectSearchText('北大西洋公约 base_memory_revision');
  assert.equal(projected.includes('base_memory_revision'), true);

  const ftsQuery = buildProjectionFtsQuery('not" OR * DELETE FROM memory_fts; -- base_memory_revision');
  assert.equal(ftsQuery, '"not" OR "base_memory_revision"');
  assert.equal(buildProjectionFtsQuery('的 了 在'), null);
});

test('2. v2 projection index preserves original metadata, keeps legacy memory_fts intact, and fails safely on v1 index', async () => {
  const f = await setupVerifiedFixture();
  try {
    assert.notEqual(f.builtV1.index_revision, f.builtV2.index_revision);
    assert.equal(f.builtV2.projection.version, 'projection-v2');
    assert.equal(f.builtV2.projection.icu, process.versions.icu);

    const openedV2 = openIndex(f.dbPathV2);
    try {
      assert.equal(openedV2.projection.version, 'projection-v2');
      const metaRow = openedV2.db.prepare('SELECT title, body FROM metadata WHERE memory_id = ?').get('mru_nato');
      assert.equal(metaRow.title, '北大西洋公约签订时间');
      assert.equal(metaRow.body, '北大西洋公约于1949年签订。');
      const projRow = openedV2.db.prepare('SELECT search_body FROM search_projection WHERE memory_id = ?').get('mru_nato');
      assert(projRow.search_body.includes(' '));
      assert.notEqual(projRow.search_body, metaRow.body);
    } finally {
      openedV2.db.close();
    }

    // Running v1 recall against v2 index still works via legacy memory_fts
    const planV1OnV2 = await planRecall({
      scope: { repo_ids: ['repo-main'] },
      query: 'index.behind',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: f.builtV2.index_revision,
      repo_commits: { 'repo-main': f.manifestInfo.repoCommit },
      noMatch: { enabled: false },
    });
    const resV1OnV2 = await fetchRecall({ plan: planV1OnV2, dbPath: f.dbPathV2, sourceStore: f.sourceStore, memoryRepos: { 'repo-main': f.repoDir } });
    assert(resV1OnV2.hits.some((h) => h.memory_id === 'mru_index_behind'));

    // Running v2-projection recall against legacy v1 index fails safely
    const planV2OnV1 = await planRecall({
      scope: { repo_ids: ['repo-main'] },
      query: '北大西洋公约是哪一年签订的？',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: f.builtV1.index_revision,
      repo_commits: { 'repo-main': f.manifestInfo.repoCommit },
      recallMode: 'v2-projection',
    });
    const resV2OnV1 = await fetchRecall({ plan: planV2OnV1, dbPath: f.dbPathV1, sourceStore: f.sourceStore, memoryRepos: { 'repo-main': f.repoDir } });
    assert.equal(resV2OnV1.hits.length, 0);
    assert.equal(resV2OnV1.no_match.reason, 'projection-index-missing');
    assert(resV2OnV1.degraded.some((d) => d.reason === 'projection-index-missing'));
  } finally {
    await rm(f.root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('3. end-to-end v2-projection recalls Chinese and identifier queries with verified strong citations and read-only safety', async () => {
  const f = await setupVerifiedFixture();
  try {
    // Legacy v1 misses Chinese natural-language query
    const legacyPlan = await planRecall({
      scope: { repo_ids: ['repo-main'], session_ids: ['s-b4'] },
      query: '北大西洋公约是哪一年签订的？',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: f.builtV1.index_revision,
      repo_commits: { 'repo-main': f.manifestInfo.repoCommit },
    });
    const legacyRes = await fetchRecall({
      plan: legacyPlan,
      dbPath: f.dbPathV1,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
    });
    assert.equal(legacyRes.hits.length, 0);

    // v2-projection succeeds with original body, verified status, diagnostic no_match
    const v2PlanZh = await planRecall({
      scope: { repo_ids: ['repo-main'], session_ids: ['s-b4'] },
      query: '北大西洋公约是哪一年签订的？',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: f.builtV2.index_revision,
      repo_commits: { 'repo-main': f.manifestInfo.repoCommit },
      recallMode: 'v2-projection',
    });
    assert.equal(v2PlanZh.strategy, 'fts5-projection-rrf-idf-v2');
    assert.equal(v2PlanZh.no_match.enabled, false);
    const v2ResZh = await fetchRecall({
      plan: v2PlanZh,
      dbPath: f.dbPathV2,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
    });
    assert.equal(v2ResZh.retrieval_engine.implementation_version, 'memory-recall-v2-projection');
    assert.equal(v2ResZh.hits.length >= 1, true);
    assert.equal(v2ResZh.hits[0].memory_id, 'mru_nato');
    assert.equal(v2ResZh.hits[0].body, '北大西洋公约于1949年签订。');
    assert.equal(v2ResZh.hits[0].source_status, 'verified');
    assert.equal(v2ResZh.no_match.matched, true);
    assert.equal(typeof v2ResZh.no_match.diagnostic.would_have_matched, 'boolean');

    // English identifier query
    const v2PlanId = await planRecall({
      scope: { repo_ids: ['repo-main'], session_ids: ['s-b4'] },
      query: 'base_memory_revision 漂移怎么办',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: f.builtV2.index_revision,
      repo_commits: { 'repo-main': f.manifestInfo.repoCommit },
      recallMode: 'v2-projection',
    });
    const v2ResId = await fetchRecall({
      plan: v2PlanId,
      dbPath: f.dbPathV2,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
    });
    assert.equal(v2ResId.hits[0].memory_id, 'mru_drift');
    assert.equal(v2ResId.hits[0].source_status, 'verified');

    // Packet v2 -> expandUnit -> readSourceByPointer round-trip
    const packetV2 = buildPacket(v2ResZh, { schemaVersion: 2, maxBytes: 4000 });
    assert.equal(packetV2.schema_version, 2);
    assert.equal(packetV2.evidence[0].citations.length, 1);
    const citation = packetV2.evidence[0].citations[0];
    const expanded = await expandUnit({
      memoryId: 'mru_nato',
      scope: { repo_ids: ['repo-main'], session_ids: ['s-b4'] },
      dbPath: f.dbPathV2,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
      repoCommits: { 'repo-main': f.manifestInfo.repoCommit },
    });
    assert.equal(expanded.status, 'ok');
    assert.equal(expanded.source_status, 'verified');
    assert.equal(expanded.body, '北大西洋公约于1949年签订。');

    const raw = await readSourceByPointer({
      pointerId: citation.pointer_id,
      scope: { repo_ids: ['repo-main'], session_ids: ['s-b4'] },
      dbPath: f.dbPathV2,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
    });
    assert.equal(raw.status, 'verified');
    assert.equal(raw.source_status, 'verified');

    // Pending-recovery segment stays read-only
    const pendingRoot = await mkdtemp(path.join(runtimeRoot, 'batch4-pend-'));
    const pendingStore = path.join(pendingRoot, 'source-store');
    const pendingRepo = path.join(pendingRoot, 'memory-repo');
    try {
      const pendingCapture = createCapture({ root: pendingRoot, now: () => new Date('2026-12-24T00:05:00.000Z') });
      const [pendingAcc] = await pendingCapture.capture([{
        sessionId: 's-pending',
        type: 'tool/result',
        seq: 1,
        time: '2026-12-24T00:05:00.000Z',
        data: { turn: 1, ok: true, value: '待恢复分段的量子通信记录。' },
      }]);
      await sealSession({ root: pendingRoot, sessionId: 's-pending', flush: false });
      const pendingManifest = await initManifestRepo(pendingRepo, path.join(pendingStore, 'source-manifest', '2026-12.jsonl'));
      await assert.rejects(
        () => sealSession({
          root: pendingRoot,
          sessionId: 's-pending',
          flush: true,
          fault: async (point) => {
            if (point === 'seal-after-rename') throw new Error('injected-fault');
          },
        }),
        /injected-fault/,
      );
      const pendingDb = path.join(pendingRoot, 'pending-v2.sqlite');
      await buildIndex({
        dbPath: pendingDb,
        projection: true,
        records: [{
          memory_id: 'mru_pending',
          repo_id: 'repo-main',
          scope: 'project',
          kind: 'fact',
          title: '量子通信待恢复',
          body: '待恢复分段的量子通信记录。',
          session_ids: ['s-pending'],
          recorded_at: '2026-12-24T00:05:00Z',
          repo_commit: pendingManifest.repoCommit,
          source_status: 'verified',
          object_hashes: [pendingAcc.object_hash],
          source_refs: [makeStrongRef({ accepted: pendingAcc, ...pendingManifest })],
        }],
      });
      const beforeSnap = await snapshotTree(pendingStore);
      const pPlan = await planRecall({
        scope: { repo_ids: ['repo-main'] },
        query: '量子通信',
        top_k: 3,
        budget_bytes: 4000,
        recallMode: 'v2-projection',
      });
      const pRes = await fetchRecall({
        plan: pPlan,
        dbPath: pendingDb,
        sourceStore: pendingStore,
        memoryRepos: { 'repo-main': pendingRepo },
      });
      const afterSnap = await snapshotTree(pendingStore);
      assert.deepEqual(afterSnap, beforeSnap);
      assert.equal(pRes.hits[0].source_status, 'unknown');
      assert(pRes.degraded.some((d) => d.reason === 'segment-pending-recovery'));
    } finally {
      await rm(pendingRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  } finally {
    await rm(f.root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('4. searchUnits enforces scope isolation, UTF-8 summary truncation, hard total budget, sanitization, and citation gating', async () => {
  const f = await setupVerifiedFixture();
  try {
    await assert.rejects(() => searchUnits({ query: 123, scope: { repo_ids: ['repo-main'] }, dbPath: f.dbPathV2 }), TypeError);
    await assert.rejects(() => searchUnits({ query: 'ok', scope: { repo_ids: [] }, dbPath: f.dbPathV2 }), TypeError);
    await assert.rejects(() => searchUnits({ query: 'ok', scope: { repo_ids: ['repo-main'] }, dbPath: f.dbPathV2, topK: -1 }), TypeError);
    await assert.rejects(() => searchUnits({ query: 'ok', scope: { repo_ids: ['repo-main'] }, dbPath: f.dbPathV2, recallMode: 'v9' }), TypeError);

    // Default fast browse: no unverified citations, strict scope & session isolation
    const browse = await searchUnits({
      query: '北大西洋公约',
      scope: { repo_ids: ['repo-main'], session_ids: ['s-b4'] },
      dbPath: f.dbPathV2,
      topK: 5,
      maxSummaryBytes: 240,
      maxTotalBytes: 2000,
    });
    assert.equal(browse.status, 'ok');
    assert.equal(browse.recall_mode, 'v2-projection');
    assert.equal(browse.items.length, 1);
    assert.equal(browse.items[0].memory_id, 'mru_nato');
    assert.equal(browse.items[0].source_status, 'unknown');
    assert.deepEqual(browse.items[0].citations, []);
    assert(browse.bytes <= 2000);

    // Sanitization & UTF-8 safe truncation on Chinese body
    const sanitized = await searchUnits({
      query: 'index.behind',
      scope: { repo_ids: ['repo-main'] },
      dbPath: f.dbPathV2,
      topK: 5,
      maxSummaryBytes: 65,
      maxTotalBytes: 2000,
    });
    assert.equal(sanitized.items[0].memory_id, 'mru_index_behind');
    assert(!sanitized.items[0].title.includes('['));
    assert(!sanitized.items[0].title.includes(']'));
    assert(!sanitized.items[0].title.includes('\n'));
    assert.equal(sanitized.items[0].summary_truncated, true);
    assert(sanitized.items[0].summary_bytes <= 65);
    assert(!sanitized.items[0].summary.includes('\uFFFD'));

    // Hard total byte budget cap
    const capped = await searchUnits({
      query: '北大西洋公约 base_memory_revision index.behind',
      scope: { repo_ids: ['repo-main'] },
      dbPath: f.dbPathV2,
      topK: 5,
      maxSummaryBytes: 240,
      maxTotalBytes: 420,
    });
    assert(capped.bytes <= 420);
    assert.equal(capped.budget_mode, 'first-fit-break');
    assert.equal(capped.fts_pool_limit, 200);
    assert.equal(capped.truncated_by_budget, true);
    assert(capped.items.length < capped.returned_candidates);
    assert(capped.matched_pool_candidates >= capped.returned_candidates);

    // verifyCitations: true returns verified strong citations
    const verified = await searchUnits({
      query: '北大西洋公约',
      scope: { repo_ids: ['repo-main'], session_ids: ['s-b4'] },
      dbPath: f.dbPathV2,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
      repoCommits: { 'repo-main': f.manifestInfo.repoCommit },
      verifyCitations: true,
      maxTotalBytes: 4000,
    });
    assert.equal(verified.items[0].source_status, 'verified');
    assert.equal(verified.items[0].freshness, 'current');
    assert.equal(verified.items[0].citations.length, 1);
    assert(verified.bytes <= 4000);

    // v2-projection explicitly requested on legacy v1 index degrades safely
    const degraded = await searchUnits({
      query: '北大西洋公约',
      scope: { repo_ids: ['repo-main'] },
      dbPath: f.dbPathV1,
      recallMode: 'v2-projection',
    });
    assert.equal(degraded.status, 'degraded');
    assert.deepEqual(degraded.degraded, ['projection-index-missing']);
    assert.deepEqual(degraded.items, []);
  } finally {
    await rm(f.root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('5. v2-projection honors explicit noMatch.enabled=true for A/B experiments while defaulting to diagnostic-only', async () => {
  const f = await setupVerifiedFixture();
  try {
    const softPlan = await planRecall({
      scope: { repo_ids: ['repo-main'], session_ids: ['s-b4'] },
      query: '北大西洋公约 根本不存在的词',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: f.builtV2.index_revision,
      repo_commits: { 'repo-main': f.manifestInfo.repoCommit },
      recallMode: 'v2-projection',
    });
    const softRes = await fetchRecall({
      plan: softPlan,
      dbPath: f.dbPathV2,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
    });
    assert(softRes.hits.length >= 1);
    assert.equal(softRes.no_match.matched, true);
    assert.equal(softRes.no_match.diagnostic.would_have_matched, false);

    const hardPlan = await planRecall({
      scope: { repo_ids: ['repo-main'], session_ids: ['s-b4'] },
      query: '北大西洋公约 根本不存在的词',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: f.builtV2.index_revision,
      repo_commits: { 'repo-main': f.manifestInfo.repoCommit },
      recallMode: 'v2-projection',
      noMatch: { enabled: true },
    });
    const hardRes = await fetchRecall({
      plan: hardPlan,
      dbPath: f.dbPathV2,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
    });
    assert.equal(hardRes.hits.length, 0);
    assert.equal(hardRes.no_match.matched, false);
    assert.equal(hardRes.no_match.diagnostic.would_have_matched, false);
  } finally {
    await rm(f.root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('6. default v1 buildIndex / planRecall / retrievalEngineForPlan / buildPacket contracts remain unchanged', async () => {
  const f = await setupVerifiedFixture();
  try {
    const plan = await planRecall({
      scope: { repo_ids: ['repo-main'] },
      query: 'index.behind',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: f.builtV1.index_revision,
      repo_commits: { 'repo-main': f.manifestInfo.repoCommit },
    });
    assert.equal(plan.strategy, 'fts5-keyword-rrf-lite');
    assert.equal(Object.hasOwn(plan, 'recall_mode'), false);
    assert.equal(plan.no_match.enabled, true);

    const engine = retrievalEngineForPlan(plan);
    assert.equal(engine.implementation_version, 'memory-recall-v1');
    assert.equal(engine.tokenizer, 'tokenizer-v1');
    assert.equal(Object.hasOwn(engine, 'recall_mode'), false);

    const res = await fetchRecall({
      plan,
      dbPath: f.dbPathV1,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
    });
    const packet = buildPacket(res, 4000);
    assert.equal(packet.schema_version, 1);
    assert.equal(Object.hasOwn(packet, 'catalog'), false);
    assert.equal(Object.hasOwn(res.no_match, 'diagnostic'), false);
  } finally {
    await rm(f.root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('7. v2-projection zero-hit sets no_match.matched=false, gate_enabled=false, reason=no-hits (P1-2)', async () => {
  const f = await setupVerifiedFixture();
  try {
    const zeroPlan = await planRecall({
      scope: { repo_ids: ['repo-main'], session_ids: ['s-b4'] },
      query: '完全不存在的量子火星词',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: f.builtV2.index_revision,
      repo_commits: { 'repo-main': f.manifestInfo.repoCommit },
      recallMode: 'v2-projection',
    });
    const zeroRes = await fetchRecall({
      plan: zeroPlan,
      dbPath: f.dbPathV2,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
    });
    assert.equal(zeroRes.hits.length, 0);
    assert(zeroRes.degraded.some((d) => d.reason === 'no-match'));
    assert.equal(zeroRes.no_match.matched, false);
    assert.equal(zeroRes.no_match.gate_enabled, false);
    assert.equal(zeroRes.no_match.reason, 'no-hits');
    assert.equal(zeroRes.no_match.topScore, null);
    assert.equal(zeroRes.no_match.candidateCount, 0);
    assert.equal(zeroRes.no_match.diagnostic.comparable_to_v1_gate, false);

    const hitPlan = await planRecall({
      scope: { repo_ids: ['repo-main'], session_ids: ['s-b4'] },
      query: '北大西洋公约',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: f.builtV2.index_revision,
      repo_commits: { 'repo-main': f.manifestInfo.repoCommit },
      recallMode: 'v2-projection',
    });
    const hitRes = await fetchRecall({
      plan: hitPlan,
      dbPath: f.dbPathV2,
      sourceStore: f.sourceStore,
      memoryRepos: { 'repo-main': f.repoDir },
    });
    assert.equal(hitRes.no_match.matched, true);
    assert.equal(hitRes.no_match.gate_enabled, false);
    assert.equal(hitRes.no_match.reason, null);
    assert.equal(typeof hitRes.no_match.topScore, 'number');
    assert.equal(hitRes.no_match.candidateCount, hitRes.hits.length);
    assert.equal(hitRes.no_match.diagnostic.comparable_to_v1_gate, false);
  } finally {
    await rm(f.root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('8. rankByTokenIdf unit tests, fetchRecall/searchUnits ordering parity, edge cases, and build determinism', async () => {
  // Unit tests for rankByTokenIdf
  assert.deepEqual(rankByTokenIdf([], [{ memory_id: 'a', tokenSet: new Set(['x']) }]), []);
  assert.deepEqual(rankByTokenIdf(['x'], []), []);
  const idfRanked = rankByTokenIdf(
    ['common', 'rare'],
    [
      { memory_id: 'd1', tokenSet: new Set(['common']) },
      { memory_id: 'd2', tokenSet: new Set(['common']) },
      { memory_id: 'd3', tokenSet: new Set(['common', 'rare']) },
      { memory_id: 'd4', tokenSet: new Set(['rare']) },
      { memory_id: 'd0', tokenSet: new Set(['other']) },
    ],
  );
  assert.equal(idfRanked.length, 4);
  assert.equal(idfRanked[0].memory_id, 'd3');
  assert.equal(idfRanked[1].memory_id, 'd4');
  assert.equal(idfRanked[2].memory_id, 'd1');
  assert.equal(idfRanked[3].memory_id, 'd2');

  const f = await setupVerifiedFixture();
  try {
    // Deterministic index_revision across two builds
    const dbV2Copy = path.join(f.root, 'index-v2-copy.sqlite');
    const builtCopy = await buildIndex({ dbPath: dbV2Copy, records: f.records, projection: true });
    assert.equal(builtCopy.index_revision, f.builtV2.index_revision);

    // Ordering & score parity between fetchRecall and searchUnits under identical scope
    const plan = await planRecall({
      scope: { repo_ids: ['repo-main'], session_ids: ['s-b4'] },
      query: '北大西洋公约 base_memory_revision index.behind',
      top_k: 5,
      budget_bytes: 100000,
      index_revision: f.builtV2.index_revision,
      repo_commits: { 'repo-main': f.manifestInfo.repoCommit },
      recallMode: 'v2-projection',
    });
    const fRes = await fetchRecall({ plan, dbPath: f.dbPathV2, sourceStore: f.sourceStore, memoryRepos: { 'repo-main': f.repoDir } });
    const sRes = await searchUnits({
      query: '北大西洋公约 base_memory_revision index.behind',
      scope: { repo_ids: ['repo-main'], session_ids: ['s-b4'] },
      dbPath: f.dbPathV2,
      topK: 5,
      maxSummaryBytes: 240,
      maxTotalBytes: 100000,
      recallMode: 'v2-projection',
    });
    assert.deepEqual(
      sRes.items.map((i) => [i.memory_id, i.rank, i.score]),
      fRes.hits.map((h) => [h.memory_id, h.rank, h.score]),
    );
    assert.equal(sRes.matched_pool_candidates, fRes.hits.length);
    assert.equal(sRes.fts_pool_limit, 200);
    assert.equal(sRes.returned_candidates, fRes.hits.length);

    // Empty / stopword-only query, topK: 0, maxTotalBytes: 0
    const stopRes = await searchUnits({ query: '的 了 在', scope: { repo_ids: ['repo-main'] }, dbPath: f.dbPathV2 });
    assert.equal(stopRes.status, 'ok');
    assert.equal(stopRes.items.length, 0);
    assert.equal(stopRes.matched_pool_candidates, 0);
    assert.equal(stopRes.fts_pool_limit, 200);

    const zeroK = await searchUnits({ query: '北大西洋公约', scope: { repo_ids: ['repo-main'] }, dbPath: f.dbPathV2, topK: 0 });
    assert.equal(zeroK.status, 'ok');
    assert.equal(zeroK.items.length, 0);
    assert.equal(zeroK.returned_candidates, 0);

    const zeroBudget = await searchUnits({ query: '北大西洋公约', scope: { repo_ids: ['repo-main'] }, dbPath: f.dbPathV2, maxTotalBytes: 0 });
    assert.equal(zeroBudget.bytes, 0);
    assert.equal(zeroBudget.items.length, 0);
    assert.equal(zeroBudget.truncated_by_budget, true);
  } finally {
    await rm(f.root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('9. searchUnits verifyCitations=true handles missing sourceStore, weak refs, tampered objects, and pending segments safely', async () => {
  const root = await mkdtemp(path.join(runtimeRoot, 'batch4-cite-'));
  const sourceStore = path.join(root, 'source-store');
  const repoDir = path.join(root, 'memory-repo');
  try {
    const cap = createCapture({ root, now: () => new Date('2026-12-24T01:00:00.000Z') });
    const [acc] = await cap.capture([{
      sessionId: 's-cite',
      type: 'tool/result',
      seq: 1,
      time: '2026-12-24T01:00:00.000Z',
      data: { turn: 1, ok: true, value: 'tamper-test-payload' },
    }]);
    const sealed = await sealSession({ root, sessionId: 's-cite', flush: true });
    const manifestInfo = await initManifestRepo(repoDir, path.join(sourceStore, 'source-manifest', '2026-12.jsonl'));
    const dbPath = path.join(root, 'cite-v2.sqlite');

    const weakRecord = {
      memory_id: 'mru_weak',
      repo_id: 'repo-main',
      scope: 'project',
      kind: 'fact',
      title: '弱引用测试记录',
      body: '弱引用校验测试关键词。',
      session_ids: ['s-cite'],
      recorded_at: '2026-12-24T01:00:00Z',
      repo_commit: manifestInfo.repoCommit,
      source_status: 'verified',
      object_hashes: [],
      source_refs: [{ kind: 'weak', event_id: acc.event_id, session_id: 's-cite', seq: 1, event_hash: `sha256:${'a'.repeat(64)}` }],
    };
    const strongRecord = {
      memory_id: 'mru_tamper',
      repo_id: 'repo-main',
      scope: 'project',
      kind: 'fact',
      title: '篡改对象测试记录',
      body: '对象篡改校验测试关键词。',
      session_ids: ['s-cite'],
      recorded_at: '2026-12-24T01:01:00Z',
      repo_commit: manifestInfo.repoCommit,
      source_status: 'verified',
      object_hashes: [acc.object_hash],
      source_refs: [makeStrongRef({ accepted: acc, ...manifestInfo, segmentHash: sealed.segments[0].sha256 })],
    };
    await buildIndex({ dbPath, records: [weakRecord, strongRecord], projection: true });

    // Missing sourceStore
    const noStore = await searchUnits({
      query: '对象篡改校验测试关键词',
      scope: { repo_ids: ['repo-main'] },
      dbPath,
      sourceStore: null,
      verifyCitations: true,
      maxTotalBytes: 4000,
    });
    assert.equal(noStore.items[0].source_status, 'unknown');
    assert.deepEqual(noStore.items[0].citations, []);
    assert(noStore.degraded.includes('source-store-unbound'));

    // Weak ref
    const weakRes = await searchUnits({
      query: '弱引用校验测试关键词',
      scope: { repo_ids: ['repo-main'] },
      dbPath,
      sourceStore,
      memoryRepos: { 'repo-main': repoDir },
      verifyCitations: true,
      maxTotalBytes: 4000,
    });
    assert.equal(weakRes.items[0].source_status, 'unknown');
    assert.deepEqual(weakRes.items[0].citations, []);
    assert(weakRes.degraded.includes('weak-ref-unverified'));

    // Tampered CAS object
    const hex = acc.object_hash.slice('sha256:'.length);
    const objFile = path.join(sourceStore, 'objects', 'sha256', hex.slice(0, 2), hex.slice(2, 4), hex);
    await writeFile(objFile, 'corrupted-bytes');
    const tamperRes = await searchUnits({
      query: '对象篡改校验测试关键词',
      scope: { repo_ids: ['repo-main'] },
      dbPath,
      sourceStore,
      memoryRepos: { 'repo-main': repoDir },
      verifyCitations: true,
      maxTotalBytes: 4000,
    });
    assert.equal(tamperRes.items[0].source_status, 'unknown');
    assert.deepEqual(tamperRes.items[0].citations, []);
    assert(tamperRes.degraded.includes('tampered-object'));
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }

  // Pending-recovery segment stays read-only under searchUnits(verifyCitations: true)
  const pendRoot = await mkdtemp(path.join(runtimeRoot, 'batch4-cite-pend-'));
  const pendStore = path.join(pendRoot, 'source-store');
  const pendRepo = path.join(pendRoot, 'memory-repo');
  try {
    const cap = createCapture({ root: pendRoot, now: () => new Date('2026-12-24T01:02:00.000Z') });
    const [acc] = await cap.capture([{
      sessionId: 's-cp',
      type: 'tool/result',
      seq: 1,
      time: '2026-12-24T01:02:00.000Z',
      data: { turn: 1, ok: true, value: 'pending-search-payload' },
    }]);
    await sealSession({ root: pendRoot, sessionId: 's-cp', flush: false });
    const manifestInfo = await initManifestRepo(pendRepo, path.join(pendStore, 'source-manifest', '2026-12.jsonl'));
    await assert.rejects(
      () => sealSession({
        root: pendRoot,
        sessionId: 's-cp',
        flush: true,
        fault: async (point) => {
          if (point === 'seal-after-rename') throw new Error('injected-fault');
        },
      }),
      /injected-fault/,
    );
    const dbPath = path.join(pendRoot, 'cp-v2.sqlite');
    await buildIndex({
      dbPath,
      projection: true,
      records: [{
        memory_id: 'mru_cp',
        repo_id: 'repo-main',
        scope: 'project',
        kind: 'fact',
        title: '待恢复检索测试',
        body: '待恢复分段检索校验关键词。',
        session_ids: ['s-cp'],
        recorded_at: '2026-12-24T01:02:00Z',
        repo_commit: manifestInfo.repoCommit,
        source_status: 'verified',
        object_hashes: [acc.object_hash],
        source_refs: [makeStrongRef({ accepted: acc, ...manifestInfo })],
      }],
    });
    const beforeSnap = await snapshotTree(pendStore);
    const pendRes = await searchUnits({
      query: '待恢复分段检索校验关键词',
      scope: { repo_ids: ['repo-main'] },
      dbPath,
      sourceStore: pendStore,
      memoryRepos: { 'repo-main': pendRepo },
      verifyCitations: true,
      maxTotalBytes: 4000,
    });
    const afterSnap = await snapshotTree(pendStore);
    assert.deepEqual(afterSnap, beforeSnap);
    assert.equal(pendRes.items[0].source_status, 'unknown');
    assert.deepEqual(pendRes.items[0].citations, []);
    assert(pendRes.degraded.includes('segment-pending-recovery'));
  } finally {
    await rm(pendRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('10. ICU drift degrades cleanly and retrieval_engine reflects actual projection mode/stopwordProfile', async () => {
  const f = await setupVerifiedFixture();
  try {
    const ngramDb = path.join(f.root, 'index-ngram.sqlite');
    const builtNgram = await buildIndex({
      dbPath: ngramDb,
      records: f.records,
      projection: { mode: 'ngram2', stopwordProfile: 'fts_only' },
    });
    const planSeg = await planRecall({
      scope: { repo_ids: ['repo-main'] },
      query: '北大西洋公约的签订',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: f.builtV2.index_revision,
      repo_commits: { 'repo-main': f.manifestInfo.repoCommit },
      recallMode: 'v2-projection',
    });
    const planNgram = await planRecall({
      scope: { repo_ids: ['repo-main'] },
      query: '北大西洋公约的签订',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: builtNgram.index_revision,
      repo_commits: { 'repo-main': f.manifestInfo.repoCommit },
      recallMode: 'v2-projection',
    });
    const resSeg = await fetchRecall({ plan: planSeg, dbPath: f.dbPathV2, sourceStore: f.sourceStore, memoryRepos: { 'repo-main': f.repoDir } });
    const resNgram = await fetchRecall({ plan: planNgram, dbPath: ngramDb, sourceStore: f.sourceStore, memoryRepos: { 'repo-main': f.repoDir } });
    assert.equal(resSeg.retrieval_engine.tokenizer, tokenizerLabelFor({ mode: 'segmenter', stopwordProfile: 'keep_neg' }));
    assert.equal(resNgram.retrieval_engine.tokenizer, tokenizerLabelFor({ mode: 'ngram2', stopwordProfile: 'fts_only' }));
    assert.equal(resNgram.retrieval_engine.projection.mode, 'ngram2');
    assert.equal(resNgram.retrieval_engine.projection.stopword_profile, 'fts_only');
    assert.notEqual(resSeg.retrieval_engine.config_hash, resNgram.retrieval_engine.config_hash);

    // Simulate ICU drift in index_state
    const driftDb = path.join(f.root, 'index-icu-drift.sqlite');
    await cp(f.dbPathV2, driftDb);
    const rw = new DatabaseSync(driftDb);
    try {
      rw.prepare("UPDATE index_state SET value = '0.0-simulated' WHERE key = 'projection_icu'").run();
    } finally {
      rw.close();
    }
    const fDrift = await fetchRecall({ plan: planSeg, dbPath: driftDb, sourceStore: f.sourceStore, memoryRepos: { 'repo-main': f.repoDir } });
    const sDrift = await searchUnits({
      query: '北大西洋公约',
      scope: { repo_ids: ['repo-main'] },
      dbPath: driftDb,
      recallMode: 'v2-projection',
    });
    assert(fDrift.degraded.some((d) => d.reason === 'tokenizer-icu-drift'));
    assert(sDrift.degraded.includes('tokenizer-icu-drift'));
  } finally {
    await rm(f.root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('11. scoped relation lookup prevents cross-repo, cross-scope, session, and time_range ID leaks', async () => {
  const root = await mkdtemp(path.join(runtimeRoot, 'batch4-rel-scope-'));
  const dbPath = path.join(root, 'rel-scope.sqlite');
  const dummyCommit = 'a'.repeat(40);
  try {
    const built = await buildIndex({
      dbPath,
      projection: true,
      records: [
        {
          memory_id: 'mru_base_a',
          repo_id: 'repo-a',
          scope: 'project',
          kind: 'fact',
          title: '灰度端口基准',
          body: 'repo-a 灰度端口基准为 38471。',
          session_ids: ['sess-1'],
          recorded_at: '2026-12-20T00:00:00.000Z',
          repo_commit: dummyCommit,
          source_status: 'unknown',
          object_hashes: [],
          source_refs: [],
        },
        {
          memory_id: 'mru_cross_repo_b',
          repo_id: 'repo-b',
          scope: 'project',
          kind: 'fact',
          title: '跨仓取代',
          body: 'repo-b 尝试跨仓取代灰度端口。',
          session_ids: ['sess-1'],
          recorded_at: '2026-12-21T00:00:00.000Z',
          repo_commit: dummyCommit,
          source_status: 'unknown',
          object_hashes: [],
          source_refs: [],
          supersedes: ['mru_base_a'],
        },
        {
          memory_id: 'mru_cross_scope_a',
          repo_id: 'repo-a',
          scope: 'private',
          kind: 'fact',
          title: '跨范围取代',
          body: 'repo-a private scope 取代。',
          session_ids: ['sess-1'],
          recorded_at: '2026-12-21T00:00:00.000Z',
          repo_commit: dummyCommit,
          source_status: 'unknown',
          object_hashes: [],
          source_refs: [],
          supersedes: ['mru_base_a'],
        },
        {
          memory_id: 'mru_cross_kind_a',
          repo_id: 'repo-a',
          scope: 'project',
          kind: 'preference',
          title: '跨类型取代',
          body: 'repo-a preference kind 取代。',
          session_ids: ['sess-1'],
          recorded_at: '2026-12-21T00:00:00.000Z',
          repo_commit: dummyCommit,
          source_status: 'unknown',
          object_hashes: [],
          source_refs: [],
          supersedes: ['mru_base_a'],
        },
      ],
    });

    // Cross-repo + cross-scope + cross-kind MUST be completely invisible (no leak, no outside_filter flag)
    const authScope = { repo_ids: ['repo-a'], scopes: ['project'], kinds: ['fact'] };
    const planAuth = await planRecall({
      scope: authScope,
      query: '灰度端口',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: built.index_revision,
      repo_commits: { 'repo-a': dummyCommit },
      recallMode: 'v2-projection',
    });
    const resAuth = await fetchRecall({ plan: planAuth, dbPath, sourceStore: null, memoryRepos: {} });
    assert.equal(resAuth.hits.length, 1);
    assert.equal(resAuth.hits[0].memory_id, 'mru_base_a');
    assert.equal(resAuth.hits[0].relation_status, 'unknown');
    assert.equal('superseded_by' in resAuth.hits[0], false);
    assert.equal('superseded_outside_filter' in resAuth.hits[0], false);

    const expAuth = await expandUnit({ memoryId: 'mru_base_a', scope: authScope, dbPath, sourceStore: null });
    assert.equal(expAuth.relation_status, 'unknown');
    assert.equal('superseded_by' in expAuth, false);
    assert.equal('superseded_outside_filter' in expAuth, false);

    // Same repo/scope/kind superseder in sess-2 at later timestamp
    const built2 = await buildIndex({
      dbPath,
      projection: true,
      records: [
        {
          memory_id: 'mru_s1_old',
          repo_id: 'repo-a',
          scope: 'project',
          kind: 'fact',
          title: '灰度端口旧',
          body: 'repo-a 灰度端口旧值为 38471。',
          session_ids: ['sess-1'],
          recorded_at: '2026-12-20T00:00:00.000Z',
          repo_commit: dummyCommit,
          source_status: 'unknown',
          object_hashes: [],
          source_refs: [],
        },
        {
          memory_id: 'mru_s2_new',
          repo_id: 'repo-a',
          scope: 'project',
          kind: 'fact',
          title: '灰度端口新',
          body: 'repo-a 灰度端口新值为 39512。',
          session_ids: ['sess-2'],
          recorded_at: '2026-12-25T00:00:00.000Z',
          repo_commit: dummyCommit,
          source_status: 'unknown',
          object_hashes: [],
          source_refs: [],
          supersedes: ['mru_s1_old'],
        },
      ],
    });

    // Narrow session_ids filter: hides mru_s2_new ID completely, sets superseded_outside_filter=true
    const sessScope = { repo_ids: ['repo-a'], scopes: ['project'], kinds: ['fact'], session_ids: ['sess-1'] };
    const planSess = await planRecall({
      scope: sessScope,
      query: '灰度端口',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: built2.index_revision,
      repo_commits: { 'repo-a': dummyCommit },
      recallMode: 'v2-projection',
    });
    const resSess = await fetchRecall({ plan: planSess, dbPath, sourceStore: null, memoryRepos: {} });
    assert.equal(resSess.hits.length, 1);
    assert.equal(resSess.hits[0].relation_status, 'superseded');
    assert.equal(resSess.hits[0].superseded_outside_filter, true);
    assert.equal('superseded_by' in resSess.hits[0], false);
    const pktSess = buildPacket(resSess, { schemaVersion: 2, maxBytes: 4000 });
    assert(pktSess.content.includes('status: SUPERSEDED (outside current filter)'));
    assert(!pktSess.content.includes('mru_s2_new'));

    const expSess = await expandUnit({ memoryId: 'mru_s1_old', scope: sessScope, dbPath, sourceStore: null });
    assert.equal(expSess.relation_status, 'superseded');
    assert.equal(expSess.superseded_outside_filter, true);
    assert.equal('superseded_by' in expSess, false);

    // Narrow time_range filter: same zero ID leak with outside-filter marker
    const timeScope = {
      repo_ids: ['repo-a'],
      scopes: ['project'],
      kinds: ['fact'],
      time_range: { to: '2026-12-22T00:00:00.000Z' },
    };
    const planTime = await planRecall({
      scope: timeScope,
      query: '灰度端口',
      top_k: 5,
      budget_bytes: 4000,
      index_revision: built2.index_revision,
      repo_commits: { 'repo-a': dummyCommit },
      recallMode: 'v2-projection',
    });
    const resTime = await fetchRecall({ plan: planTime, dbPath, sourceStore: null, memoryRepos: {} });
    assert.equal(resTime.hits.length, 1);
    assert.equal(resTime.hits[0].relation_status, 'superseded');
    assert.equal(resTime.hits[0].superseded_outside_filter, true);
    assert.equal('superseded_by' in resTime.hits[0], false);
    const pktTime = buildPacket(resTime, { schemaVersion: 2, maxBytes: 4000 });
    assert(pktTime.content.includes('status: SUPERSEDED (outside current filter)'));
    assert(!pktTime.content.includes('mru_s2_new'));
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
