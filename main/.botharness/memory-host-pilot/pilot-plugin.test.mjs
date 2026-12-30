import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cp, mkdtemp, mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createCapture } from '../memory-capture/capture.mjs';
import { sealSession } from '../memory-capture/seal.mjs';
import { pointerId as computePointerId } from '../memory-capture/unit.mjs';
import { buildIndex } from '../memory-recall/index.mjs';
import { apply, extractContentText, name as pluginName } from './plugin.mjs';
import {
  classifyCompactionError,
  selectTurnTraces,
  summarizePersistedSession,
} from './test-support.mjs';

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

function createMockCtx() {
  const handlers = new Map();
  return {
    on(event, fn, opts) {
      const list = handlers.get(event) ?? [];
      if (opts?.prepend) list.unshift(fn);
      else list.push(fn);
      handlers.set(event, list);
      return () => {
        const cur = handlers.get(event) ?? [];
        const idx = cur.indexOf(fn);
        if (idx >= 0) cur.splice(idx, 1);
      };
    },
    async dispatchPreStep(payload, baseDecision) {
      const list = handlers.get('agent/pre-step') ?? [];
      let idx = 0;
      const run = async () => {
        if (idx >= list.length) return baseDecision;
        const fn = list[idx++];
        return fn(payload, run);
      };
      return run();
    },
  };
}

test('1. apply fails loudly on missing or invalid config', () => {
  const ctx = createMockCtx();
  assert.throws(() => apply(ctx, null), TypeError);
  assert.throws(() => apply(ctx, {}), TypeError);
  assert.throws(() => apply(ctx, {
    dbPath: 'a.sqlite',
    sourceStore: 'store',
    repoId: 'r1',
    repoPath: 'repo',
    repoCommit: 'not-a-commit',
  }), TypeError);
  assert.throws(() => apply(ctx, {
    dbPath: 'a.sqlite',
    sourceStore: 'store',
    repoId: 'r1',
    repoPath: 'repo',
    repoCommit: 'a'.repeat(40),
    schemaVersion: 1,
    catalogBudgetBytes: 100,
  }), TypeError);
});

test('2. agent/pre-step injects verified Packet v2 once per turn, logs trace, stays read-only, and handles no-match cleanly', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-pilot-plugin-'));
  const sourceStore = path.join(root, 'source-store');
  const repoDir = path.join(root, 'repo');
  const dbPath = path.join(root, 'index-v2.sqlite');
  const traceLogPath = path.join(root, 'trace.jsonl');
  try {
    const capture = createCapture({ root, now: () => new Date('2026-12-24T12:00:00.000Z') });
    const [acc] = await capture.capture([{
      sessionId: 'sess-1',
      type: 'tool/result',
      seq: 1,
      time: '2026-12-24T12:00:00.000Z',
      data: { turn: 0, ok: true, value: 'memoryBridge 灰度端口为 38471。' },
    }]);
    const sealed = await sealSession({ root, sessionId: 'sess-1', flush: true });
    await mkdir(path.join(repoDir, 'source-manifest'), { recursive: true });
    git(repoDir, ['init']);
    git(repoDir, ['config', 'user.name', 'Test User']);
    git(repoDir, ['config', 'user.email', 'test@example.com']);
    await cp(path.join(sourceStore, 'source-manifest', '2026-12.jsonl'), path.join(repoDir, 'source-manifest', '2026-12.jsonl'));
    git(repoDir, ['add', 'source-manifest/2026-12.jsonl']);
    git(repoDir, ['commit', '-m', 'C1 manifest']);
    const c1 = git(repoDir, ['rev-parse', 'HEAD']);

    const refBase = {
      kind: 'strong',
      capture_id: acc.capture_id,
      asset_id: acc.asset_id,
      object_hash: acc.object_hash,
      locator: `session:${acc.sessionId}/turn:${acc.data.turn}/seq:${acc.seq}`,
      repo_commit: c1,
      manifest_path: 'source-manifest/2026-12.jsonl',
      segment_hash: sealed.segments[0].sha256,
    };
    const strongRef = { ...refBase, pointer_id: computePointerId(refBase) };

    await buildIndex({
      dbPath,
      projection: true,
      records: [{
        memory_id: 'mru_canary_port',
        repo_id: 'repo-pilot',
        scope: 'project',
        kind: 'fact',
        title: '灰度端口配置',
        body: 'memoryBridge 灰度端口为 38471。',
        session_ids: ['sess-1'],
        recorded_at: '2026-12-24T12:00:00Z',
        repo_commit: c1,
        source_status: 'verified',
        object_hashes: [acc.object_hash],
        source_refs: [strongRef],
      }],
    });

    const beforeSnap = await snapshotTree(sourceStore);
    const ctx = createMockCtx();
    apply(ctx, {
      dbPath,
      sourceStore,
      repoId: 'repo-pilot',
      repoPath: repoDir,
      repoCommit: c1,
      traceLogPath,
      redactRules: [{ match: 'F:\\unrelated', replace: '<WORK_DIR>' }],
    });

    // step === 1, enter -> injects verified Packet v2 with strong citations
    const res1 = await ctx.dispatchPreStep(
      { sessionId: 'sess-2', turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: [{ type: 'text', text: '灰度端口是多少？' }] }] },
    );
    assert.equal(res1.messages.length, 2);
    const injected = res1.messages[1];
    assert.equal(injected.role, 'user');
    assert.equal(injected.source.kind, `plugin:${pluginName}`);
    assert(injected.content[0].text.includes('38471'));
    assert(injected.content[0].text.includes(strongRef.pointer_id));

    // Duplicate same sessionId:turn -> no second injection
    const resDup = await ctx.dispatchPreStep(
      { sessionId: 'sess-2', turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '灰度端口是多少？' }] },
    );
    assert.equal(resDup.messages.length, 1);

    // step === 2 -> pass through untouched
    const resStep2 = await ctx.dispatchPreStep(
      { sessionId: 'sess-2', turn: 2, step: 2 },
      { kind: 'enter', messages: [{ role: 'user', content: '灰度端口是多少？' }] },
    );
    assert.equal(resStep2.messages.length, 1);

    // reject decision -> pass through untouched
    const resReject = await ctx.dispatchPreStep(
      { sessionId: 'sess-2', turn: 3, step: 1 },
      { kind: 'reject', messages: [{ role: 'user', content: '灰度端口是多少？' }] },
    );
    assert.equal(resReject.kind, 'reject');
    assert.equal(resReject.messages.length, 1);

    // Non-matching query -> injects 94B header cleanly, hits_count=0, no_match.matched=false
    const resNoMatch = await ctx.dispatchPreStep(
      { sessionId: 'sess-2', turn: 4, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '完全不存在的火星密码' }] },
    );
    assert.equal(resNoMatch.messages.length, 2);
    assert.equal(Buffer.byteLength(resNoMatch.messages[1].content[0].text, 'utf8'), 94);

    // Trailing DSH runtime-context <system-reminder> and plugin messages are skipped when extracting query
    const reminderText = '<system-reminder>\nCurrent working directory: F:\\unrelated\n</system-reminder>';
    const resWithReminder = await ctx.dispatchPreStep(
      { sessionId: 'sess-2', turn: 5, step: 1 },
      {
        kind: 'enter',
        messages: [
          { role: 'user', content: [{ type: 'text', text: '灰度端口是多少？' }], source: { kind: 'user' } },
          { role: 'user', content: [{ type: 'text', text: reminderText }], source: { kind: 'runtime-context' } },
          { role: 'user', content: [{ type: 'text', text: 'prior plugin snapshot' }], source: { kind: 'plugin:other' } },
        ],
      },
    );
    assert.equal(resWithReminder.messages.length, 4);
    assert(resWithReminder.messages[3].content[0].text.includes('38471'));

    // Verify source-store is byte-for-byte unchanged (strict read-only)
    const afterSnap = await snapshotTree(sourceStore);
    assert.deepEqual(afterSnap, beforeSnap);

    // Verify trace JSONL
    const traceLines = (await readFile(traceLogPath, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(traceLines.length, 3);
    assert.equal(traceLines[0].hits_count, 1);
    assert.equal(traceLines[0].verified_citations.length, 1);
    assert.equal(traceLines[0].verified_citations[0].pointer_id, strongRef.pointer_id);
    assert.equal(traceLines[0].mode, 'inject');
    assert.equal(traceLines[0].injected, true);
    assert.equal(traceLines[0].packet_sha256, sha256Hex(Buffer.from(injected.content[0].text, 'utf8')));
    assert.equal(traceLines[0].runtime_context_count, 0);
    assert.equal(traceLines[0].runtime_context_bytes, 0);
    assert.equal(traceLines[0].runtime_context_sha256, null);
    assert.equal(traceLines[0].runtime_context_redacted_text, null);
    assert.equal(traceLines[1].hits_count, 0);
    assert.equal(traceLines[1].no_match.matched, false);
    assert.equal(traceLines[1].no_match.reason, 'no-hits');
    assert.equal(traceLines[2].mode, 'inject');
    assert.equal(traceLines[2].injected, true);
    assert.equal(traceLines[2].query, '灰度端口是多少？');
    assert.equal(traceLines[2].hits_count, 1);
    assert.equal(traceLines[2].runtime_context_count, 1);
    assert.equal(traceLines[2].runtime_context_bytes, Buffer.byteLength(reminderText, 'utf8'));
    assert.equal(traceLines[2].runtime_context_sha256, sha256Hex(Buffer.from(reminderText, 'utf8')));
    assert.equal(traceLines[2].runtime_context_redacted_text, '<system-reminder>\nCurrent working directory: <WORK_DIR>\n</system-reminder>');
    assert.equal(traceLines[2].runtime_context_redacted_sha256, sha256Hex(Buffer.from(traceLines[2].runtime_context_redacted_text, 'utf8')));
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('3. observeOnly mode records redacted runtime_context symmetrically without injecting or touching memory-recall', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-pilot-observe-'));
  const traceLogPath = path.join(root, 'observe-trace.jsonl');
  try {
    const badCtx = createMockCtx();
    assert.throws(() => apply(badCtx, { observeOnly: true }), TypeError);
    assert.throws(() => apply(badCtx, { observeOnly: 'yes', traceLogPath }), TypeError);

    const ctx = createMockCtx();
    apply(ctx, {
      observeOnly: true,
      traceLogPath,
      redactRules: [{ match: 'C:\\temp\\work-dir', replace: '<WORK_DIR>' }],
    });

    const reminderText = '<system-reminder>\nCurrent working directory: C:\\temp\\work-dir\n</system-reminder>';
    const baseDecision = {
      kind: 'enter',
      messages: [
        { role: 'user', content: [{ type: 'text', text: '灰度端口是多少？' }], source: { kind: 'user' } },
        { role: 'user', content: [{ type: 'text', text: reminderText }], source: { kind: 'runtime-context' } },
      ],
    };
    const res1 = await ctx.dispatchPreStep({ sessionId: 'sess-ctrl', turn: 1, step: 1 }, baseDecision);
    assert.equal(res1, baseDecision);
    assert.equal(res1.messages.length, 2);

    // Duplicate sessionId:turn is deduplicated
    const resDup = await ctx.dispatchPreStep({ sessionId: 'sess-ctrl', turn: 1, step: 1 }, baseDecision);
    assert.equal(resDup, baseDecision);

    const lines = (await readFile(traceLogPath, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.length, 1);
    assert.equal(lines[0].mode, 'observe-only');
    assert.equal(lines[0].injected, false);
    assert.equal(lines[0].query, '灰度端口是多少？');
    assert.equal(lines[0].runtime_context_count, 1);
    assert.equal(lines[0].runtime_context_bytes, Buffer.byteLength(reminderText, 'utf8'));
    assert.equal(lines[0].runtime_context_sha256, sha256Hex(Buffer.from(reminderText, 'utf8')));
    assert.equal(lines[0].runtime_context_redacted_text, '<system-reminder>\nCurrent working directory: <WORK_DIR>\n</system-reminder>');
    assert.equal(lines[0].runtime_context_redacted_sha256, sha256Hex(Buffer.from(lines[0].runtime_context_redacted_text, 'utf8')));
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('4. resolves real DSH agent.id contract and never merges distinct calls when sessionId is missing', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-pilot-session-'));
  const sourceStore = path.join(root, 'source-store');
  const repoDir = path.join(root, 'repo');
  const dbPath = path.join(root, 'index-v2.sqlite');
  const obsTrace = path.join(root, 'observe.jsonl');
  const injTrace = path.join(root, 'inject.jsonl');
  try {
    // Part A: real DSH contract (agent.id === agent.session.id, no agent.sessionId)
    const obsCtx = createMockCtx();
    apply(obsCtx, { observeOnly: true, traceLogPath: obsTrace });

    await obsCtx.dispatchPreStep(
      { agent: { id: 'session-alpha', session: { id: 'session-alpha' } }, turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: 'first session query', source: { kind: 'user' } }] },
    );
    await obsCtx.dispatchPreStep(
      { agent: { id: 'session-beta', session: { id: 'session-beta' } }, turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: 'second session query', source: { kind: 'user' } }] },
    );
    // Duplicate session-alpha turn 1 must be deduplicated
    await obsCtx.dispatchPreStep(
      { agent: { id: 'session-alpha', session: { id: 'session-alpha' } }, turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: 'duplicate alpha turn 1', source: { kind: 'user' } }] },
    );
    // Part B (observeOnly): two calls missing sessionId/agent.id must NOT collapse into default 'session'
    await obsCtx.dispatchPreStep(
      { turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: 'missing id call one', source: { kind: 'user' } }] },
    );
    await obsCtx.dispatchPreStep(
      { turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: 'missing id call two', source: { kind: 'user' } }] },
    );

    const obsLines = (await readFile(obsTrace, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(obsLines.length, 4);
    assert.equal(obsLines[0].session_key, 'session-alpha');
    assert.equal(obsLines[0].dedup_mode, 'session-turn');
    assert.equal(obsLines[1].session_key, 'session-beta');
    assert.equal(obsLines[1].dedup_mode, 'session-turn');
    assert.equal(obsLines[2].session_key, null);
    assert.equal(obsLines[2].dedup_mode, 'none-missing-session-id');
    assert.equal(obsLines[2].query, 'missing id call one');
    assert.equal(obsLines[3].session_key, null);
    assert.equal(obsLines[3].dedup_mode, 'none-missing-session-id');
    assert.equal(obsLines[3].query, 'missing id call two');

    // Part B (inject): two distinct calls missing sessionId/agent.id must both inject; re-entering already-injected messages stays idempotent
    const capture = createCapture({ root, now: () => new Date('2026-12-24T12:00:00.000Z') });
    const [acc] = await capture.capture([{
      sessionId: 'sess-s',
      type: 'tool/result',
      seq: 1,
      time: '2026-12-24T12:00:00.000Z',
      data: { turn: 0, ok: true, value: 'session isolation port 49152.' },
    }]);
    const sealed = await sealSession({ root, sessionId: 'sess-s', flush: true });
    await mkdir(path.join(repoDir, 'source-manifest'), { recursive: true });
    git(repoDir, ['init']);
    git(repoDir, ['config', 'user.name', 'Test User']);
    git(repoDir, ['config', 'user.email', 'test@example.com']);
    await cp(path.join(sourceStore, 'source-manifest', '2026-12.jsonl'), path.join(repoDir, 'source-manifest', '2026-12.jsonl'));
    git(repoDir, ['add', 'source-manifest/2026-12.jsonl']);
    git(repoDir, ['commit', '-m', 'C1']);
    const c1 = git(repoDir, ['rev-parse', 'HEAD']);
    const refBase = {
      kind: 'strong',
      capture_id: acc.capture_id,
      asset_id: acc.asset_id,
      object_hash: acc.object_hash,
      locator: `session:${acc.sessionId}/turn:${acc.data.turn}/seq:${acc.seq}`,
      repo_commit: c1,
      manifest_path: 'source-manifest/2026-12.jsonl',
      segment_hash: sealed.segments[0].sha256,
    };
    const strongRef = { ...refBase, pointer_id: computePointerId(refBase) };
    await buildIndex({
      dbPath,
      projection: true,
      records: [{
        memory_id: 'mru_iso',
        repo_id: 'repo-iso',
        scope: 'project',
        kind: 'fact',
        title: 'isolation',
        body: 'session isolation port 49152.',
        session_ids: ['sess-s'],
        recorded_at: '2026-12-24T12:00:00Z',
        repo_commit: c1,
        source_status: 'verified',
        object_hashes: [acc.object_hash],
        source_refs: [strongRef],
      }],
    });

    const injCtx = createMockCtx();
    apply(injCtx, {
      dbPath,
      sourceStore,
      repoId: 'repo-iso',
      repoPath: repoDir,
      repoCommit: c1,
      traceLogPath: injTrace,
    });
    const r1 = await injCtx.dispatchPreStep(
      { turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: 'isolation port one' }] },
    );
    assert.equal(r1.messages.length, 2);
    // Re-entering messages that already contain the plugin snapshot is idempotent
    const r1Reenter = await injCtx.dispatchPreStep(
      { turn: 1, step: 1 },
      { kind: 'enter', messages: r1.messages },
    );
    assert.equal(r1Reenter.messages.length, 2);
    // Second independent call missing sessionId still runs and injects
    const r2 = await injCtx.dispatchPreStep(
      { turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: 'isolation port two' }] },
    );
    assert.equal(r2.messages.length, 2);

    const injLines = (await readFile(injTrace, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(injLines.length, 2);
    assert.equal(injLines[0].session_key, null);
    assert.equal(injLines[0].dedup_mode, 'message-idempotent-only');
    assert.equal(injLines[1].session_key, null);
    assert.equal(injLines[1].dedup_mode, 'message-idempotent-only');
    assert.equal(injLines[0].query, 'isolation port one');
    assert.equal(injLines[1].query, 'isolation port two');
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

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

test('5. session-start-and-post-compact remounts verified shadowed units once per compactionId across restarts', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-pilot-compact-'));
  const sourceStore = path.join(root, 'source-store');
  const repoDir = path.join(root, 'repo');
  const dbPath = path.join(root, 'index-v2.sqlite');
  const traceLogPath = path.join(root, 'compact-trace.jsonl');
  try {
    const capture = createCapture({ root, now: () => new Date('2026-12-25T00:30:00.000Z') });
    const [acc] = await capture.capture([{
      sessionId: 'sess-c1',
      type: 'tool/result',
      seq: 1,
      time: '2026-12-25T00:30:00.000Z',
      data: { turn: 0, ok: true, value: '灰度端口 38471，回退开关 recall_v2_shadow_fallback。' },
    }]);
    const sealed = await sealSession({ root, sessionId: 'sess-c1', flush: true });
    await mkdir(path.join(repoDir, 'source-manifest'), { recursive: true });
    git(repoDir, ['init']);
    git(repoDir, ['config', 'user.name', 'Test User']);
    git(repoDir, ['config', 'user.email', 'test@example.com']);
    await cp(path.join(sourceStore, 'source-manifest', '2026-12.jsonl'), path.join(repoDir, 'source-manifest', '2026-12.jsonl'));
    git(repoDir, ['add', 'source-manifest/2026-12.jsonl']);
    git(repoDir, ['commit', '-m', 'C1']);
    const c1 = git(repoDir, ['rev-parse', 'HEAD']);
    const refBase = {
      kind: 'strong',
      capture_id: acc.capture_id,
      asset_id: acc.asset_id,
      object_hash: acc.object_hash,
      locator: `session:${acc.sessionId}/turn:${acc.data.turn}/seq:${acc.seq}`,
      repo_commit: c1,
      manifest_path: 'source-manifest/2026-12.jsonl',
      segment_hash: sealed.segments[0].sha256,
    };
    const strongRef = { ...refBase, pointer_id: computePointerId(refBase) };
    await buildIndex({
      dbPath,
      projection: true,
      records: [{
        memory_id: 'mru_compact_fact1',
        repo_id: 'repo-c',
        scope: 'project',
        kind: 'fact',
        title: '灰度端口',
        body: '灰度端口 38471，回退开关 recall_v2_shadow_fallback。',
        session_ids: ['sess-c1'],
        recorded_at: '2026-12-25T00:30:00Z',
        repo_commit: c1,
        source_status: 'verified',
        object_hashes: [acc.object_hash],
        source_refs: [strongRef],
      }],
    });

    const pluginCfg = {
      dbPath,
      sourceStore,
      repoId: 'repo-c',
      repoPath: repoDir,
      repoCommit: c1,
      mountPolicy: 'session-start-and-post-compact',
      traceLogPath,
    };

    const invalidCtx = createMockCtx();
    assert.throws(() => apply(invalidCtx, { ...pluginCfg, mountPolicy: 'bogus' }), TypeError);
    assert.throws(() => apply(invalidCtx, { ...pluginCfg, postCompactRemount: 'yes' }), TypeError);

    const ctx1 = createMockCtx();
    apply(ctx1, pluginCfg);
    const session = createFakeSession('session-compact-1');
    const agent = { id: session.id, session };

    // Turn 1: session-start injects Packet v2 and stores memory-bridge-meta
    const t1 = await ctx1.dispatchPreStep(
      { agent, turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '灰度端口是多少？', source: { kind: 'user' } }] },
    );
    assert.equal(t1.messages.length, 2);
    const snap1 = t1.messages[1];
    session.appendEvent('user/message', { role: 'user', content: '灰度端口是多少？', source: { kind: 'user' } });
    const snap1Ev = session.appendEvent('user/message', snap1);

    // Turn 2: surface intact -> skip injection
    const t2 = await ctx1.dispatchPreStep(
      { agent, turn: 2, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '中性消息，不含关键词', source: { kind: 'user' } }] },
    );
    assert.equal(t2.messages.length, 1);

    // Failed compaction/end (with error) must NOT trigger remount
    session.appendEvent('compaction/start', { compactionId: 'cmp_failed' });
    session.appendEvent('compaction/end', { compactionId: 'cmp_failed', error: { message: 'boom' } });
    const t2b = await ctx1.dispatchPreStep(
      { agent, turn: 3, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '依然跳过', source: { kind: 'user' } }] },
    );
    assert.equal(t2b.messages.length, 1);

    // Successful compaction shadows snap1Ev and replaces surface with checkpoint
    session.appendEvent('compaction/start', { compactionId: 'cmp_ok_1' });
    session.appendEvent('compaction/summary', {
      compactionId: 'cmp_ok_1',
      summary: [{ type: 'text', text: 'Earlier turn discussed port configuration.' }],
      shadowedSeqs: [0, snap1Ev.seq],
    });
    const cpEv = session.appendEvent('user/message', {
      role: 'user',
      content: 'checkpoint summary',
      source: { kind: 'compact-checkpoint' },
    });
    session.replaceSurface([cpEv.seq]);
    session.appendEvent('compaction/end', { compactionId: 'cmp_ok_1' });

    // Control arm (postCompactRemount: false) must report skip-remount-disabled, not skip-surface-intact
    const ctrlTracePath = path.join(root, 'compact-ctrl-trace.jsonl');
    const ctxCtrl = createMockCtx();
    apply(ctxCtrl, { ...pluginCfg, postCompactRemount: false, traceLogPath: ctrlTracePath });
    const tCtrl = await ctxCtrl.dispatchPreStep(
      { agent, turn: 4, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '请把刚才那条规则的精确 pointer_id 再列一遍', source: { kind: 'user' } }] },
    );
    assert.equal(tCtrl.messages.length, 1);
    const ctrlLines = (await readFile(ctrlTracePath, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(ctrlLines.length, 1);
    assert.equal(ctrlLines[0].trigger, 'skip-remount-disabled');
    assert.equal(ctrlLines[0].injected, false);

    // Turn 4 (no matching query keywords!) triggers post-compact remount via expandUnit re-verification
    const t3 = await ctx1.dispatchPreStep(
      { agent, turn: 4, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '请把刚才那条规则的精确 pointer_id 再列一遍', source: { kind: 'user' } }] },
    );
    assert.equal(t3.messages.length, 2);
    assert(t3.messages[1].content[0].text.includes(strongRef.pointer_id));
    assert(t3.messages[1].content[0].text.includes('38471'));
    const remountEv = session.appendEvent('user/message', t3.messages[1]);

    // Simulate process restart (--session-id resume) with a fresh plugin instance
    const ctxRestart = createMockCtx();
    apply(ctxRestart, pluginCfg);
    const t4 = await ctxRestart.dispatchPreStep(
      { agent, turn: 5, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '收尾确认', source: { kind: 'user' } }] },
    );
    assert.equal(t4.messages.length, 1);
    assert(remountEv.seq > 0);

    const lines = (await readFile(traceLogPath, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.length, 5);
    assert.equal(lines[0].trigger, 'session-start');
    assert.equal(lines[0].injected, true);
    assert.equal(lines[1].trigger, 'skip-surface-intact');
    assert.equal(lines[1].injected, false);
    assert.equal(lines[2].trigger, 'skip-surface-intact');
    assert.equal(lines[2].injected, false);
    assert.equal(lines[3].trigger, 'post-compact');
    assert.equal(lines[3].injected, true);
    assert.equal(lines[3].recall_query_used_summary, true);
    assert(lines[3].compaction.latest_compaction_summary_chars > 0);
    assert.equal(
      lines[3].compaction.latest_compaction_summary_sha256,
      sha256Hex(Buffer.from('Earlier turn discussed port configuration.', 'utf8')),
    );
    assert.deepEqual(lines[3].remount_shadowed_verified, ['mru_compact_fact1']);
    assert.deepEqual(lines[3].remount_shadowed_rejected, []);
    assert.equal(lines[3].verified_citations[0].pointer_id, strongRef.pointer_id);
    assert.equal(lines[4].trigger, 'skip-surface-intact');
    assert.equal(lines[4].injected, false);
    assert.equal(lines[4].compaction.remounted_for_latest_compaction_before, true);
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('6. post-compact remount re-verifies CAS objects and refuses to emit citations after tampering', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-pilot-tamper-'));
  const sourceStore = path.join(root, 'source-store');
  const repoDir = path.join(root, 'repo');
  const dbPath = path.join(root, 'index-v2.sqlite');
  const traceLogPath = path.join(root, 'tamper-trace.jsonl');
  try {
    const capture = createCapture({ root, now: () => new Date('2026-12-25T00:30:00.000Z') });
    const [acc] = await capture.capture([{
      sessionId: 'sess-t1',
      type: 'tool/result',
      seq: 1,
      time: '2026-12-25T00:30:00.000Z',
      data: { turn: 0, ok: true, value: 'secret lease 99 seconds.' },
    }]);
    const sealed = await sealSession({ root, sessionId: 'sess-t1', flush: true });
    await mkdir(path.join(repoDir, 'source-manifest'), { recursive: true });
    git(repoDir, ['init']);
    git(repoDir, ['config', 'user.name', 'Test User']);
    git(repoDir, ['config', 'user.email', 'test@example.com']);
    await cp(path.join(sourceStore, 'source-manifest', '2026-12.jsonl'), path.join(repoDir, 'source-manifest', '2026-12.jsonl'));
    git(repoDir, ['add', 'source-manifest/2026-12.jsonl']);
    git(repoDir, ['commit', '-m', 'C1']);
    const c1 = git(repoDir, ['rev-parse', 'HEAD']);
    const refBase = {
      kind: 'strong',
      capture_id: acc.capture_id,
      asset_id: acc.asset_id,
      object_hash: acc.object_hash,
      locator: `session:${acc.sessionId}/turn:${acc.data.turn}/seq:${acc.seq}`,
      repo_commit: c1,
      manifest_path: 'source-manifest/2026-12.jsonl',
      segment_hash: sealed.segments[0].sha256,
    };
    const strongRef = { ...refBase, pointer_id: computePointerId(refBase) };
    await buildIndex({
      dbPath,
      projection: true,
      records: [{
        memory_id: 'mru_tamper',
        repo_id: 'repo-t',
        scope: 'project',
        kind: 'fact',
        title: 'lease',
        body: 'secret lease 99 seconds.',
        session_ids: ['sess-t1'],
        recorded_at: '2026-12-25T00:30:00Z',
        repo_commit: c1,
        source_status: 'verified',
        object_hashes: [acc.object_hash],
        source_refs: [strongRef],
      }],
    });

    const ctx = createMockCtx();
    apply(ctx, {
      dbPath,
      sourceStore,
      repoId: 'repo-t',
      repoPath: repoDir,
      repoCommit: c1,
      mountPolicy: 'session-start-and-post-compact',
      traceLogPath,
    });
    const session = createFakeSession('session-tamper-1');
    const agent = { id: session.id, session };

    const t1 = await ctx.dispatchPreStep(
      { agent, turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: 'lease 99', source: { kind: 'user' } }] },
    );
    const snap1Ev = session.appendEvent('user/message', t1.messages[1]);

    // Tamper the CAS object on disk before compaction remount
    const hex = acc.object_hash.replace(/^sha256:/, '');
    const casPath = path.join(sourceStore, 'objects', 'sha256', hex.slice(0, 2), hex.slice(2, 4), hex);
    await writeFile(casPath, 'TAMPERED-CONTENT', 'utf8');
    const tamperedSnap = await snapshotTree(sourceStore);

    session.appendEvent('compaction/start', { compactionId: 'cmp_tamper' });
    session.appendEvent('compaction/summary', {
      compactionId: 'cmp_tamper',
      summary: [{ type: 'text', text: 'lease' }],
      shadowedSeqs: [snap1Ev.seq],
    });
    const cpEv = session.appendEvent('user/message', { role: 'user', content: 'cp', source: { kind: 'compact-checkpoint' } });
    session.replaceSurface([cpEv.seq]);
    session.appendEvent('compaction/end', { compactionId: 'cmp_tamper' });

    const t2 = await ctx.dispatchPreStep(
      { agent, turn: 2, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: 'lease pointer?', source: { kind: 'user' } }] },
    );
    assert.equal(t2.messages.length, 2);
    assert(!t2.messages[1].content[0].text.includes(strongRef.pointer_id));

    const afterSnap = await snapshotTree(sourceStore);
    assert.deepEqual(afterSnap, tamperedSnap);

    const lines = (await readFile(traceLogPath, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines[1].trigger, 'post-compact');
    assert.equal(lines[1].recall_query_used_summary, true);
    assert.deepEqual(lines[1].remount_shadowed_verified, []);
    assert.equal(lines[1].remount_shadowed_rejected.length, 1);
    assert.equal(lines[1].remount_shadowed_rejected[0].memory_id, 'mru_tamper');
    assert.equal(lines[1].verified_citations.length, 0);
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('7. ContentBlock[] summary extraction, chained compactions aggregation, and visible-surface exclusion', async () => {
  assert.equal(extractContentText('plain string'), 'plain string');
  assert.equal(extractContentText([
    { type: 'thinking', thinking: 'ignored' },
    { type: 'text', text: 'first block' },
    { type: 'text', text: 'second block' },
  ]), 'first block\nsecond block');
  assert.equal(extractContentText([]), '');
  assert.equal(extractContentText(null), '');

  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-pilot-chain-'));
  const sourceStore = path.join(root, 'source-store');
  const repoDir = path.join(root, 'repo');
  const dbPath = path.join(root, 'index-v2.sqlite');
  const traceLogPath = path.join(root, 'chain-trace.jsonl');
  try {
    const capture = createCapture({ root, now: () => new Date('2026-12-25T02:00:00.000Z') });
    const accepted = await capture.capture([
      {
        sessionId: 'sess-chain',
        type: 'tool/result',
        seq: 1,
        time: '2026-12-25T02:00:00.000Z',
        data: { turn: 0, ok: true, value: '灰度端口为 38471。' },
      },
      {
        sessionId: 'sess-chain',
        type: 'tool/result',
        seq: 2,
        time: '2026-12-25T02:00:01.000Z',
        data: { turn: 0, ok: true, value: 'lease TTL 为 47 秒。' },
      },
    ]);
    const sealed = await sealSession({ root, sessionId: 'sess-chain', flush: true });
    await mkdir(path.join(repoDir, 'source-manifest'), { recursive: true });
    git(repoDir, ['init']);
    git(repoDir, ['config', 'user.name', 'Test User']);
    git(repoDir, ['config', 'user.email', 'test@example.com']);
    await cp(path.join(sourceStore, 'source-manifest', '2026-12.jsonl'), path.join(repoDir, 'source-manifest', '2026-12.jsonl'));
    git(repoDir, ['add', 'source-manifest/2026-12.jsonl']);
    git(repoDir, ['commit', '-m', 'C1']);
    const c1 = git(repoDir, ['rev-parse', 'HEAD']);

    const refs = accepted.map((acc) => {
      const refBase = {
        kind: 'strong',
        capture_id: acc.capture_id,
        asset_id: acc.asset_id,
        object_hash: acc.object_hash,
        locator: `session:${acc.sessionId}/turn:${acc.data.turn}/seq:${acc.seq}`,
        repo_commit: c1,
        manifest_path: 'source-manifest/2026-12.jsonl',
        segment_hash: sealed.segments[0].sha256,
      };
      return { ...refBase, pointer_id: computePointerId(refBase) };
    });

    await buildIndex({
      dbPath,
      projection: true,
      records: [
        {
          memory_id: 'mru_c_fact1',
          repo_id: 'repo-ch',
          scope: 'project',
          kind: 'fact',
          title: '灰度端口',
          body: '灰度端口为 38471。',
          session_ids: ['sess-chain'],
          recorded_at: '2026-12-25T02:00:00Z',
          repo_commit: c1,
          source_status: 'verified',
          object_hashes: [accepted[0].object_hash],
          source_refs: [refs[0]],
        },
        {
          memory_id: 'mru_c_fact2',
          repo_id: 'repo-ch',
          scope: 'project',
          kind: 'fact',
          title: '租约超时',
          body: 'lease TTL 为 47 秒。',
          session_ids: ['sess-chain'],
          recorded_at: '2026-12-25T02:00:01Z',
          repo_commit: c1,
          source_status: 'verified',
          object_hashes: [accepted[1].object_hash],
          source_refs: [refs[1]],
        },
      ],
    });

    const pluginCfg = {
      dbPath,
      sourceStore,
      repoId: 'repo-ch',
      repoPath: repoDir,
      repoCommit: c1,
      mountPolicy: 'session-start-and-post-compact',
      traceLogPath,
    };

    const ctx = createMockCtx();
    apply(ctx, pluginCfg);
    const session = createFakeSession('session-chain-1');
    const agent = { id: session.id, session };

    // Turn 1 mounts S1 with both units
    const t1 = await ctx.dispatchPreStep(
      { agent, turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '灰度端口和 lease TTL 分别是多少？', source: { kind: 'user' } }] },
    );
    assert.equal(t1.messages.length, 2);
    session.appendEvent('user/message', { role: 'user', content: '灰度端口和 lease TTL 分别是多少？', source: { kind: 'user' } });
    const s1Ev = session.appendEvent('user/message', t1.messages[1]);

    // Compaction 1 shadows S1 -> CP1
    session.appendEvent('compaction/start', { compactionId: 'cmp_chain_1' });
    session.appendEvent('compaction/summary', {
      compactionId: 'cmp_chain_1',
      summary: [{ type: 'text', text: 'First checkpoint summarizing discussion.' }],
      shadowedSeqs: [0, s1Ev.seq],
    });
    const cp1Ev = session.appendEvent('user/message', { role: 'user', content: 'cp1', source: { kind: 'compact-checkpoint' } });
    session.replaceSurface([cp1Ev.seq]);
    session.appendEvent('compaction/end', { compactionId: 'cmp_chain_1' });

    // Compaction 2 shadows ONLY CP1 (does not list s1Ev.seq!) -> CP2
    session.appendEvent('compaction/start', { compactionId: 'cmp_chain_2' });
    session.appendEvent('compaction/summary', {
      compactionId: 'cmp_chain_2',
      summary: [{ type: 'thinking', thinking: 'internal' }, { type: 'text', text: 'Second checkpoint after neutral chat.' }],
      shadowedSeqs: [cp1Ev.seq],
    });
    const cp2Ev = session.appendEvent('user/message', { role: 'user', content: 'cp2', source: { kind: 'compact-checkpoint' } });
    session.replaceSurface([cp2Ev.seq]);
    session.appendEvent('compaction/end', { compactionId: 'cmp_chain_2' });

    // Zero-keyword anaphoric prompt after chained compaction
    const t2 = await ctx.dispatchPreStep(
      { agent, turn: 2, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '刚才那两条是什么？', source: { kind: 'user' } }] },
    );
    assert.equal(t2.messages.length, 2);
    const remountText = t2.messages[1].content[0].text;
    assert(remountText.includes(refs[0].pointer_id));
    assert(remountText.includes(refs[1].pointer_id));

    const lines = (await readFile(traceLogPath, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines[1].trigger, 'post-compact');
    assert.deepEqual(lines[1].compaction.aggregated_compaction_ids, ['cmp_chain_1', 'cmp_chain_2']);
    assert.equal(lines[1].recall_query_used_summary, true);
    assert.equal(lines[1].compaction.latest_compaction_summary_sha256, sha256Hex(Buffer.from('Second checkpoint after neutral chat.', 'utf8')));
    assert.deepEqual([...lines[1].remount_shadowed_verified].sort(), ['mru_c_fact1', 'mru_c_fact2']);

    // Partial-compaction sub-check: S2 keeps mru_c_fact2 visible on surface while S1 (with both) is shadowed
    const partialTrace = path.join(root, 'partial-trace.jsonl');
    const partialSession = createFakeSession('session-partial-1');
    const partialAgent = { id: partialSession.id, session: partialSession };
    const pS1 = partialSession.appendEvent('user/message', {
      role: 'user',
      content: [{ type: 'text', text: '[mru_c_fact1 | ...]' }],
      source: {
        kind: `plugin:${pluginName}`,
        form: 'snapshot',
        sections: [{ name: 'memory-bridge-meta', text: JSON.stringify({ trigger: 'session-start', compaction_id: null, delivered_memory_ids: ['mru_c_fact1', 'mru_c_fact2'] }) }],
      },
    });
    const pS2 = partialSession.appendEvent('user/message', {
      role: 'user',
      content: [{ type: 'text', text: '[mru_c_fact2 | ...]' }],
      source: {
        kind: `plugin:${pluginName}`,
        form: 'snapshot',
        sections: [{ name: 'memory-bridge-meta', text: JSON.stringify({ trigger: 'session-start', compaction_id: null, delivered_memory_ids: ['mru_c_fact2'] }) }],
      },
    });
    partialSession.appendEvent('compaction/start', { compactionId: 'cmp_partial_1' });
    partialSession.appendEvent('compaction/summary', {
      compactionId: 'cmp_partial_1',
      summary: [{ type: 'text', text: 'Only older snapshot shadowed; lease TTL 47 seconds.' }],
      shadowedSeqs: [pS1.seq],
    });
    const pCp = partialSession.appendEvent('user/message', { role: 'user', content: 'cp', source: { kind: 'compact-checkpoint' } });
    partialSession.replaceSurface([pCp.seq, pS2.seq]);
    partialSession.appendEvent('compaction/end', { compactionId: 'cmp_partial_1' });

    const partialCtx = createMockCtx();
    apply(partialCtx, { ...pluginCfg, traceLogPath: partialTrace });
    const pRes = await partialCtx.dispatchPreStep(
      { agent: partialAgent, turn: 2, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '刚才那条呢？', source: { kind: 'user' } }] },
    );
    assert.equal(pRes.messages.length, 2);
    const pLines = (await readFile(partialTrace, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.deepEqual(pLines[0].compaction.visible_surface_memory_ids, ['mru_c_fact2']);
    assert.deepEqual(pLines[0].remount_shadowed_verified, ['mru_c_fact1']);
    assert.deepEqual(pLines[0].delivered_memory_ids, ['mru_c_fact1']);
    assert(pRes.messages[1].content[0].text.includes(refs[0].pointer_id));
    assert(!pRes.messages[1].content[0].text.includes(refs[1].pointer_id));
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('8. topK=0 suppresses shadowed expansion and delivers empty packet across restart', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-pilot-topk0-'));
  const sourceStore = path.join(root, 'source-store');
  const repoDir = path.join(root, 'repo');
  const dbPath = path.join(root, 'index-v2.sqlite');
  const traceLogPath = path.join(root, 'topk0-trace.jsonl');
  try {
    const capture = createCapture({ root, now: () => new Date('2026-12-25T03:00:00.000Z') });
    const [acc] = await capture.capture([{
      sessionId: 'sess-k0',
      type: 'tool/result',
      seq: 1,
      time: '2026-12-25T03:00:00.000Z',
      data: { turn: 0, ok: true, value: '灰度端口 38471 不得在 topK=0 时泄露。' },
    }]);
    const sealed = await sealSession({ root, sessionId: 'sess-k0', flush: true });
    await mkdir(path.join(repoDir, 'source-manifest'), { recursive: true });
    git(repoDir, ['init']);
    git(repoDir, ['config', 'user.name', 'Test User']);
    git(repoDir, ['config', 'user.email', 'test@example.com']);
    await cp(path.join(sourceStore, 'source-manifest', '2026-12.jsonl'), path.join(repoDir, 'source-manifest', '2026-12.jsonl'));
    git(repoDir, ['add', 'source-manifest/2026-12.jsonl']);
    git(repoDir, ['commit', '-m', 'C1']);
    const c1 = git(repoDir, ['rev-parse', 'HEAD']);
    const refBase = {
      kind: 'strong',
      capture_id: acc.capture_id,
      asset_id: acc.asset_id,
      object_hash: acc.object_hash,
      locator: `session:${acc.sessionId}/turn:${acc.data.turn}/seq:${acc.seq}`,
      repo_commit: c1,
      manifest_path: 'source-manifest/2026-12.jsonl',
      segment_hash: sealed.segments[0].sha256,
    };
    const strongRef = { ...refBase, pointer_id: computePointerId(refBase) };
    await buildIndex({
      dbPath,
      projection: true,
      records: [{
        memory_id: 'mru_topk0',
        repo_id: 'repo-k0',
        scope: 'project',
        kind: 'fact',
        title: '灰度端口',
        body: '灰度端口 38471 不得在 topK=0 时泄露。',
        session_ids: ['sess-k0'],
        recorded_at: '2026-12-25T03:00:00Z',
        repo_commit: c1,
        source_status: 'verified',
        object_hashes: [acc.object_hash],
        source_refs: [strongRef],
      }],
    });
    const beforeSnap = await snapshotTree(sourceStore);

    const ctx1 = createMockCtx();
    apply(ctx1, {
      dbPath,
      sourceStore,
      repoId: 'repo-k0',
      repoPath: repoDir,
      repoCommit: c1,
      topK: 5,
      mountPolicy: 'session-start-and-post-compact',
      traceLogPath,
    });
    const session = createFakeSession('session-k0-1');
    const agent = { id: session.id, session };

    const t1 = await ctx1.dispatchPreStep(
      { agent, turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '灰度端口？', source: { kind: 'user' } }] },
    );
    const snap1Ev = session.appendEvent('user/message', t1.messages[1]);

    session.appendEvent('compaction/start', { compactionId: 'cmp_k0' });
    session.appendEvent('compaction/summary', {
      compactionId: 'cmp_k0',
      summary: [{ type: 'text', text: 'canary port summary' }],
      shadowedSeqs: [snap1Ev.seq],
    });
    const cpEv = session.appendEvent('user/message', { role: 'user', content: 'cp', source: { kind: 'compact-checkpoint' } });
    session.replaceSurface([cpEv.seq]);
    session.appendEvent('compaction/end', { compactionId: 'cmp_k0' });

    // Simulated restart with topK: 0
    const ctx2 = createMockCtx();
    apply(ctx2, {
      dbPath,
      sourceStore,
      repoId: 'repo-k0',
      repoPath: repoDir,
      repoCommit: c1,
      topK: 0,
      mountPolicy: 'session-start-and-post-compact',
      traceLogPath,
    });
    const t2 = await ctx2.dispatchPreStep(
      { agent, turn: 2, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '刚才那个呢？', source: { kind: 'user' } }] },
    );
    assert.equal(t2.messages.length, 2);
    const outText = t2.messages[1].content[0].text;
    assert.equal(Buffer.byteLength(outText, 'utf8'), 94);
    assert(!outText.includes(strongRef.pointer_id));
    assert(!outText.includes('38471'));

    const lines = (await readFile(traceLogPath, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.length, 2);
    assert.equal(lines[1].trigger, 'post-compact');
    assert.equal(lines[1].hits_count, 0);
    assert.deepEqual(lines[1].remount_shadowed_verified, []);
    assert.deepEqual(lines[1].remount_shadowed_rejected, []);
    assert.deepEqual(lines[1].delivered_memory_ids, []);
    assert.deepEqual(lines[1].verified_citations, []);
    assert.equal(lines[1].packet_bytes, 94);

    const afterSnap = await snapshotTree(sourceStore);
    assert.deepEqual(afterSnap, beforeSnap);
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('9. same-turn mid-step compaction (step > 1) remounts and deduplicates by session + compactionId', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-pilot-step2-'));
  const sourceStore = path.join(root, 'source-store');
  const repoDir = path.join(root, 'repo');
  const dbPath = path.join(root, 'index-v2.sqlite');
  const traceLogPath = path.join(root, 'step2-trace.jsonl');
  try {
    const capture = createCapture({ root, now: () => new Date('2026-12-25T04:00:00.000Z') });
    const [acc] = await capture.capture([{
      sessionId: 'sess-st',
      type: 'tool/result',
      seq: 1,
      time: '2026-12-25T04:00:00.000Z',
      data: { turn: 0, ok: true, value: '灰度端口为 38471，供同轮压缩回补测试。' },
    }]);
    const sealed = await sealSession({ root, sessionId: 'sess-st', flush: true });
    await mkdir(path.join(repoDir, 'source-manifest'), { recursive: true });
    git(repoDir, ['init']);
    git(repoDir, ['config', 'user.name', 'Test User']);
    git(repoDir, ['config', 'user.email', 'test@example.com']);
    await cp(path.join(sourceStore, 'source-manifest', '2026-12.jsonl'), path.join(repoDir, 'source-manifest', '2026-12.jsonl'));
    git(repoDir, ['add', 'source-manifest/2026-12.jsonl']);
    git(repoDir, ['commit', '-m', 'C1']);
    const c1 = git(repoDir, ['rev-parse', 'HEAD']);
    const refBase = {
      kind: 'strong',
      capture_id: acc.capture_id,
      asset_id: acc.asset_id,
      object_hash: acc.object_hash,
      locator: `session:${acc.sessionId}/turn:${acc.data.turn}/seq:${acc.seq}`,
      repo_commit: c1,
      manifest_path: 'source-manifest/2026-12.jsonl',
      segment_hash: sealed.segments[0].sha256,
    };
    const strongRef = { ...refBase, pointer_id: computePointerId(refBase) };
    await buildIndex({
      dbPath,
      projection: true,
      records: [{
        memory_id: 'mru_step_fact1',
        repo_id: 'repo-st',
        scope: 'project',
        kind: 'fact',
        title: '灰度端口',
        body: '灰度端口为 38471，供同轮压缩回补测试。',
        session_ids: ['sess-st'],
        recorded_at: '2026-12-25T04:00:00Z',
        repo_commit: c1,
        source_status: 'verified',
        object_hashes: [acc.object_hash],
        source_refs: [strongRef],
      }],
    });

    const ctx = createMockCtx();
    apply(ctx, {
      dbPath,
      sourceStore,
      repoId: 'repo-st',
      repoPath: repoDir,
      repoCommit: c1,
      mountPolicy: 'session-start-and-post-compact',
      traceLogPath,
    });
    const session = createFakeSession('session-step-1');
    const agent = { id: session.id, session };

    // Turn 1 Step 1: session-start mounts S1 and records turnKey
    const s1 = await ctx.dispatchPreStep(
      { agent, turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '灰度端口是多少？', source: { kind: 'user' } }] },
    );
    assert.equal(s1.messages.length, 2);
    const snap1Ev = session.appendEvent('user/message', s1.messages[1]);

    // Turn 1 Step 2 with NO compaction: pass through untouched
    const s2NoCompact = await ctx.dispatchPreStep(
      { agent, turn: 1, step: 2 },
      { kind: 'enter', messages: [{ role: 'tool', content: 'tool output' }] },
    );
    assert.equal(s2NoCompact.messages.length, 1);

    // Mid-turn compaction cmp_step2 shadows S1
    session.appendEvent('compaction/start', { compactionId: 'cmp_step2' });
    session.appendEvent('compaction/summary', {
      compactionId: 'cmp_step2',
      summary: [{ type: 'text', text: 'Mid-turn checkpoint summary.' }],
      shadowedSeqs: [snap1Ev.seq],
    });
    const cp1Ev = session.appendEvent('user/message', { role: 'user', content: 'cp1 text', source: { kind: 'compact-checkpoint' } });
    session.replaceSurface([cp1Ev.seq]);
    session.appendEvent('compaction/end', { compactionId: 'cmp_step2' });

    // Turn 1 Step 2 AFTER compaction triggers post-compact remount; compact-checkpoint skipped from query
    const s2Compact = await ctx.dispatchPreStep(
      { agent, turn: 1, step: 2 },
      {
        kind: 'enter',
        messages: [
          { role: 'user', content: 'cp1 text', source: { kind: 'compact-checkpoint' } },
          { role: 'tool', content: 'tool output' },
        ],
      },
    );
    assert.equal(s2Compact.messages.length, 3);
    assert(s2Compact.messages[2].content[0].text.includes(strongRef.pointer_id));

    // Turn 1 Step 3 with SAME cmp_step2 (even before appending snapshot event) must NOT remount again
    const s3SameCmp = await ctx.dispatchPreStep(
      { agent, turn: 1, step: 3 },
      { kind: 'enter', messages: [{ role: 'tool', content: 'next tool output' }] },
    );
    assert.equal(s3SameCmp.messages.length, 1);

    // Second compaction cmp_step4 on Turn 1 Step 4 DOES trigger a fresh remount
    session.appendEvent('compaction/start', { compactionId: 'cmp_step4' });
    session.appendEvent('compaction/summary', {
      compactionId: 'cmp_step4',
      summary: [{ type: 'text', text: 'Second mid-turn checkpoint.' }],
      shadowedSeqs: [cp1Ev.seq],
    });
    const cp2Ev = session.appendEvent('user/message', { role: 'user', content: 'cp2 text', source: { kind: 'compact-checkpoint' } });
    session.replaceSurface([cp2Ev.seq]);
    session.appendEvent('compaction/end', { compactionId: 'cmp_step4' });

    const s4NewCmp = await ctx.dispatchPreStep(
      { agent, turn: 1, step: 4 },
      { kind: 'enter', messages: [{ role: 'user', content: 'cp2 text', source: { kind: 'compact-checkpoint' } }] },
    );
    assert.equal(s4NewCmp.messages.length, 2);
    assert(s4NewCmp.messages[1].content[0].text.includes(strongRef.pointer_id));

    const lines = (await readFile(traceLogPath, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.length, 3);
    assert.equal(lines[0].trigger, 'session-start');
    assert.equal(lines[1].trigger, 'post-compact');
    assert.equal(lines[1].step, 2);
    assert.equal(lines[1].dedup_mode, 'session-compaction');
    assert.equal(lines[1].query, '');
    assert.equal(lines[1].recall_query_used_summary, true);
    assert.deepEqual(lines[1].remount_shadowed_verified, ['mru_step_fact1']);
    assert.equal(lines[2].trigger, 'post-compact');
    assert.equal(lines[2].step, 4);
    assert.deepEqual(lines[2].compaction.aggregated_compaction_ids, ['cmp_step2', 'cmp_step4']);
    assert.deepEqual(lines[2].remount_shadowed_verified, ['mru_step_fact1']);
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('10. runner helpers correlate multi-step traces by session+turn+step and sanitize compaction/end errors', () => {
  const sid = 'session-multi-step-1';
  const traces = [
    { session_key: sid, turn: 1, step: 1, trigger: 'session-start' },
    { session_key: sid, turn: 1, step: 2, trigger: 'post-compact' },
    { session_key: sid, turn: 2, step: 1, trigger: 'skip-surface-intact' },
    { session_key: sid, turn: 3, step: 1, trigger: 'post-compact' },
    { session_key: sid, turn: 4, step: 1, trigger: 'post-compact' },
    { session_key: 'other-session', turn: 3, step: 1, trigger: 'wrong-session' },
  ];
  assert.deepEqual(
    selectTurnTraces(traces, sid, 1).map((t) => `${t.turn}.${t.step}:${t.trigger}`),
    ['1.1:session-start', '1.2:post-compact'],
  );
  assert.deepEqual(
    selectTurnTraces(traces, sid, 3).map((t) => `${t.turn}.${t.step}:${t.trigger}`),
    ['3.1:post-compact'],
  );
  assert.deepEqual(
    selectTurnTraces(traces, sid, 4).map((t) => `${t.turn}.${t.step}:${t.trigger}`),
    ['4.1:post-compact'],
  );

  const syntheticPathError = 'failed reading C:\\secret\\private\\user\\file.txt: EACCES';
  const tokenSizeError = 'summary is not smaller than the shadowed content (288 estimated framed tokens >= 235)';
  const jsonl = [
    { seq: 10, type: 'compaction/start', data: { compactionId: 'cmp_path', turn: 2 } },
    { seq: 11, type: 'compaction/end', data: { compactionId: 'cmp_path', turn: 2, error: syntheticPathError } },
    { seq: 12, type: 'compaction/start', data: { compactionId: 'cmp_size', turn: 3 } },
    { seq: 13, type: 'compaction/end', data: { compactionId: 'cmp_size', turn: 3, error: tokenSizeError } },
  ].map((e) => JSON.stringify(e)).join('\n');

  const summarized = summarizePersistedSession(jsonl);
  const projectionJson = JSON.stringify(summarized.projection_events);
  assert(!projectionJson.includes('C:\\\\secret'));
  assert(!projectionJson.includes('private'));
  assert(!projectionJson.includes('file.txt'));
  assert(!projectionJson.includes(tokenSizeError));

  const endPathEv = summarized.projection_events.find((e) => e.compaction_id === 'cmp_path' && e.type === 'compaction/end');
  assert.equal(endPathEv.ok, false);
  assert.equal(endPathEv.error_category, 'compaction-error');
  assert.equal(endPathEv.error_chars, syntheticPathError.length);
  assert.equal(endPathEv.error_sha256, classifyCompactionError(syntheticPathError).error_sha256);
  assert.equal('error' in endPathEv, false);

  const endSizeEv = summarized.projection_events.find((e) => e.compaction_id === 'cmp_size' && e.type === 'compaction/end');
  assert.equal(endSizeEv.ok, false);
  assert.equal(endSizeEv.error_category, 'summary-not-smaller-than-shadowed');
  assert.deepEqual(endSizeEv.error_metrics, { summary_estimated_tokens: 288, shadowed_tokens: 235 });
  assert.equal('error' in endSizeEv, false);
});

test('11. create -> supersede -> recall -> compact -> remount preserves relation markers and enforces total snapshot budget', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-pilot-rel-compact-'));
  const sourceStore = path.join(root, 'source-store');
  const repoDir = path.join(root, 'repo');
  const dbPath = path.join(root, 'index-v2.sqlite');
  const attributionLogPath = path.join(root, 'attribution.jsonl');
  const traceLogPath = path.join(root, 'rel-compact-trace.jsonl');
  try {
    const capture = createCapture({ root, now: () => new Date('2026-12-25T07:00:00.000Z') });
    const accepted = await capture.capture([
      {
        sessionId: 'sess-rc-1',
        type: 'tool/result',
        seq: 1,
        time: '2026-12-25T07:00:00.000Z',
        data: { turn: 0, ok: true, value: 'repo-rc 灰度端口为 38471，旧版本规则说明。' },
      },
      {
        sessionId: 'sess-rc-2',
        type: 'tool/result',
        seq: 1,
        time: '2026-12-25T07:05:00.000Z',
        data: { turn: 0, ok: true, value: 'repo-rc 灰度端口已变更为 39512，旧端口 38471 作废。' },
      },
    ]);
    const s1 = await sealSession({ root, sessionId: 'sess-rc-1', flush: true });
    const s2 = await sealSession({ root, sessionId: 'sess-rc-2', flush: true });
    await mkdir(path.join(repoDir, 'source-manifest'), { recursive: true });
    git(repoDir, ['init']);
    git(repoDir, ['config', 'user.name', 'Test User']);
    git(repoDir, ['config', 'user.email', 'test@example.com']);
    await cp(path.join(sourceStore, 'source-manifest', '2026-12.jsonl'), path.join(repoDir, 'source-manifest', '2026-12.jsonl'));
    git(repoDir, ['add', 'source-manifest/2026-12.jsonl']);
    git(repoDir, ['commit', '-m', 'C1']);
    const c1 = git(repoDir, ['rev-parse', 'HEAD']);

    const makeRef = (acc, segHash) => {
      const base = {
        kind: 'strong',
        capture_id: acc.capture_id,
        asset_id: acc.asset_id,
        object_hash: acc.object_hash,
        locator: `session:${acc.sessionId}/turn:${acc.data.turn}/seq:${acc.seq}`,
        repo_commit: c1,
        manifest_path: 'source-manifest/2026-12.jsonl',
        segment_hash: segHash,
      };
      return { ...base, pointer_id: computePointerId(base) };
    };
    const refU1 = makeRef(accepted[0], s1.segments[0].sha256);
    const refU2 = makeRef(accepted[1], s2.segments[0].sha256);

    await buildIndex({
      dbPath,
      projection: true,
      records: [
        {
          memory_id: 'mru_rc_u1',
          repo_id: 'repo-rc',
          scope: 'project',
          kind: 'fact',
          title: '灰度端口旧规',
          body: 'repo-rc 灰度端口为 38471，旧版本规则说明。',
          session_ids: ['sess-rc-1'],
          recorded_at: '2026-12-25T07:00:00Z',
          repo_commit: c1,
          source_status: 'verified',
          object_hashes: [accepted[0].object_hash],
          source_refs: [refU1],
        },
        {
          memory_id: 'mru_rc_u2',
          repo_id: 'repo-rc',
          scope: 'project',
          kind: 'fact',
          title: '灰度端口新规',
          body: 'repo-rc 灰度端口已变更为 39512，旧端口 38471 作废。',
          session_ids: ['sess-rc-2'],
          recorded_at: '2026-12-25T07:05:00Z',
          repo_commit: c1,
          source_status: 'verified',
          object_hashes: [accepted[1].object_hash],
          source_refs: [refU2],
          supersedes: ['mru_rc_u1'],
        },
      ],
    });

    const beforeSnap = await snapshotTree(sourceStore);
    const ctx = createMockCtx();
    apply(ctx, {
      dbPath,
      sourceStore,
      repoId: 'repo-rc',
      repoPath: repoDir,
      repoCommit: c1,
      topK: 5,
      budgetBytes: 4000,
      mountPolicy: 'session-start-and-post-compact',
      attributionLogPath,
      traceLogPath,
    });

    const session = createFakeSession('session-rc-live');
    const agent = { id: session.id, session };

    // Turn 1: initial recall shows supersedes + SUPERSEDED by
    const t1 = await ctx.dispatchPreStep(
      { agent, turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: 'repo-rc 灰度端口是多少？', source: { kind: 'user' } }] },
    );
    const t1Text = t1.messages[1].content[0].text;
    assert(t1Text.includes('supersedes: mru_rc_u1'));
    assert(t1Text.includes('status: SUPERSEDED by mru_rc_u2'));
    const snap1Ev = session.appendEvent('user/message', t1.messages[1]);

    // Write prior attribution log for Turn 1 citing both Units
    await writeFile(attributionLogPath, `${JSON.stringify({
      timestamp: '2026-12-25T07:06:00.000Z',
      session_id: session.id,
      turn_id: 1,
      response_id: 'resp_rc_1',
      assistant_seq: 2,
      delivered_memory_ids: ['mru_rc_u2', 'mru_rc_u1'],
      cited_pointer_ids: [refU2.pointer_id, refU1.pointer_id],
      cited_memory_ids: ['mru_rc_u2', 'mru_rc_u1'],
      cited_pairs: [
        { memory_id: 'mru_rc_u2', pointer_id: refU2.pointer_id },
        { memory_id: 'mru_rc_u1', pointer_id: refU1.pointer_id },
      ],
    })}\n`, 'utf8');

    // Compact shadows Turn 1 snapshot
    session.appendEvent('compaction/start', { compactionId: 'cmp_rc_1' });
    session.appendEvent('compaction/summary', {
      compactionId: 'cmp_rc_1',
      summary: [{ type: 'text', text: 'Neutral summary without port numbers.' }],
      shadowedSeqs: [snap1Ev.seq],
    });
    const cp1 = session.appendEvent('user/message', { role: 'user', content: 'cp1', source: { kind: 'compact-checkpoint' } });
    session.replaceSurface([cp1.seq]);
    session.appendEvent('compaction/end', { compactionId: 'cmp_rc_1' });

    // Turn 2: post-compact remount preserves supersedes/SUPERSEDED by AND appends footer within budgetBytes
    const t2 = await ctx.dispatchPreStep(
      { agent, turn: 2, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '刚才那个呢？', source: { kind: 'user' } }] },
    );
    const t2Text = t2.messages[1].content[0].text;
    assert(t2Text.includes('supersedes: mru_rc_u1'), `missing supersedes line:\n${t2Text}`);
    assert(t2Text.includes('status: SUPERSEDED by mru_rc_u2'), `missing SUPERSEDED by line:\n${t2Text}`);
    assert(t2Text.includes('[verified-prior-citations]'), `missing footer:\n${t2Text}`);
    assert(t2Text.includes(`mru_rc_u2:${refU2.pointer_id}`));
    assert(t2Text.includes(`mru_rc_u1:${refU1.pointer_id}`));
    const t2Bytes = Buffer.byteLength(t2Text, 'utf8');
    assert(t2Bytes <= 4000, `snapshot exceeded budget: ${t2Bytes}`);

    const traces = (await readFile(traceLogPath, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(traces.length, 2);
    assert.equal(traces[1].trigger, 'post-compact');
    assert.equal(traces[1].snapshot_bytes, t2Bytes);
    assert.equal(traces[1].snapshot_sha256, sha256Hex(Buffer.from(t2Text, 'utf8')));
    assert.equal(traces[1].citation_history_appended, true);
    assert(traces[1].citation_history_bytes > 0);
    assert.deepEqual(await snapshotTree(sourceStore), beforeSnap);

    // Tight-budget check: footer must NEVER push total snapshot_bytes past cfg.budgetBytes
    const tightBudget = t2Bytes - 20;
    const tightTrace = path.join(root, 'tight-trace.jsonl');
    const tightCtx = createMockCtx();
    apply(tightCtx, {
      dbPath,
      sourceStore,
      repoId: 'repo-rc',
      repoPath: repoDir,
      repoCommit: c1,
      topK: 5,
      budgetBytes: tightBudget,
      mountPolicy: 'session-start-and-post-compact',
      attributionLogPath,
      traceLogPath: tightTrace,
    });
    const tightRes = await tightCtx.dispatchPreStep(
      { agent, turn: 3, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: 'tight budget check', source: { kind: 'user' } }] },
    );
    const tightText = tightRes.messages[1].content[0].text;
    const tightActualBytes = Buffer.byteLength(tightText, 'utf8');
    assert(tightActualBytes <= tightBudget, `tight snapshot exceeded budget: ${tightActualBytes} > ${tightBudget}`);
    const tightTraces = (await readFile(tightTrace, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(tightTraces[0].snapshot_bytes, tightActualBytes);
    assert.equal(tightTraces[0].snapshot_sha256, sha256Hex(Buffer.from(tightText, 'utf8')));
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
