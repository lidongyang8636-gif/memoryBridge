import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cp, mkdtemp, mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createCapture, readCapturedEvents } from '../memory-capture/capture.mjs';
import { sealSession } from '../memory-capture/seal.mjs';
import { pointerId as computePointerId } from '../memory-capture/unit.mjs';
import { buildIndex } from '../memory-recall/index.mjs';
import {
  apply as applyCapture,
  extractPointerIds,
  name as capturePluginName,
  readAttributionLog,
} from './capture-plugin.mjs';
import { apply as applyPilot, name as pilotPluginName } from './plugin.mjs';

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
    registeredEvents: [],
    on(event, fn, opts) {
      this.registeredEvents.push({ event, opts });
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
    emitSessionEvent(session, event) {
      for (const fn of handlers.get('session/event') ?? []) {
        fn(session, event);
      }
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

test('1. capture-plugin uses only global session/event, captures real 2-arg events, seals, and stores CAS for user/assistant messages', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cap-plugin-'));
  const attributionLogPath = path.join(root, 'attribution.jsonl');
  const traceLogPath = path.join(root, 'capture-trace.jsonl');
  try {
    const ctx = createMockCtx();
    const handle = applyCapture(ctx, {
      stateDir: root,
      attributionLogPath,
      traceLogPath,
    });
    assert.equal(capturePluginName, 'memory-bridge-capture');
    assert.deepEqual(
      ctx.registeredEvents.map((e) => ({ event: e.event, global: Boolean(e.opts?.global) })),
      [
        { event: 'session/event', global: true },
        { event: 'dispose', global: false },
      ],
    );

    const session = { id: 'sess-real-1' };
    const emitted = [
      { seq: 0, type: 'turn/start', time: '2026-12-25T05:00:00.000Z', data: { turn: 1 } },
      {
        seq: 1,
        type: 'user/message',
        time: '2026-12-25T05:00:01.000Z',
        data: { turn: 1, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: '灰度端口是 38471。' }] },
      },
      {
        seq: 2,
        type: 'assistant/message',
        time: '2026-12-25T05:00:02.000Z',
        data: { turn: 1, message: { id: 'msg_a1', content: [{ type: 'text', text: '已记住灰度端口 38471。' }] } },
      },
      { seq: 3, type: 'turn/end', time: '2026-12-25T05:00:03.000Z', data: { turn: 1 } },
    ];
    for (const ev of emitted) ctx.emitSessionEvent(session, ev);
    const sealed = await handle.seal('sess-real-1');
    assert(sealed.segments.length >= 1);
    assert(sealed.segments.every((s) => s.state === 'sealed' && s.valid));

    const captured = await readCapturedEvents(root, 'sess-real-1');
    assert.equal(captured.length, emitted.length);
    assert.deepEqual(
      captured.map((r) => ({ seq: r.seq, type: r.type })),
      emitted.map((e) => ({ seq: e.seq, type: e.type })),
    );
    const userRow = captured.find((r) => r.seq === 1);
    const assistantRow = captured.find((r) => r.seq === 2);
    assert.match(userRow.asset_id, /^asset_/);
    assert.match(userRow.object_hash, /^sha256:/);
    assert.match(assistantRow.asset_id, /^asset_/);
    assert.match(assistantRow.object_hash, /^sha256:/);

    const manifestPath = path.join(root, 'source-store', 'source-manifest', '2026-12.jsonl');
    const manifestRows = (await readFile(manifestPath, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(manifestRows.length, 2);
    assert.equal(manifestRows[0].captureId, userRow.capture_id);
    assert.equal(manifestRows[1].captureId, assistantRow.capture_id);
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('2. deterministic citation attribution intersects 5 delivered pointers with cited answer text and filters fabricated pointers', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cap-attr-'));
  const attributionLogPath = path.join(root, 'attribution.jsonl');
  try {
    const ptrs = [1, 2, 3, 4, 5].map((i) => computePointerId({ asset_id: `asset_${i}`, locator: `session:s0/turn:0/seq:${i}` }));
    const fabricated = 'ptr_00000000000000000000000000';
    assert.deepEqual(extractPointerIds(`cite ${ptrs[0]} and ${ptrs[0]} and ${fabricated}`), [ptrs[0], fabricated]);

    const ctx = createMockCtx();
    const handle = applyCapture(ctx, { stateDir: root, attributionLogPath });
    const session = { id: 'sess-attr-1' };
    // No turn/start with numeric data.turn — user/message increments currentTurn to 1
    ctx.emitSessionEvent(session, {
      seq: 0,
      type: 'user/message',
      time: 1766638860000,
      data: { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'question?' }] },
    });
    ctx.emitSessionEvent(session, {
      seq: 1,
      type: 'user/message',
      time: 1766638861000,
      data: {
        role: 'user',
        source: {
          kind: `plugin:${pilotPluginName}`,
          form: 'snapshot',
          sections: [
            {
              name: 'memory-bridge-meta',
              text: JSON.stringify({
                trigger: 'session-start',
                compaction_id: null,
                delivered_memory_ids: ['mru_1', 'mru_2', 'mru_3', 'mru_4', 'mru_5'],
                delivered_pointers: ptrs.map((p, idx) => ({ memory_id: `mru_${idx + 1}`, pointer_id: p })),
              }),
            },
          ],
        },
        content: [{ type: 'text', text: 'packet body' }],
      },
    });
    ctx.emitSessionEvent(session, {
      seq: 2,
      type: 'assistant/message',
      time: 1766638862000,
      data: {
        message: {
          id: 'resp_turn1_1',
          content: [{ type: 'text', text: `Adopt ${ptrs[0]} and ${ptrs[2]}; ignore bogus ${fabricated}.` }],
        },
      },
    });
    // Trigger dispose handler directly to prove Cordis shutdown drains pending writes
    await Promise.all((ctx.registeredEvents.filter((e) => e.event === 'dispose').length > 0 ? [handle.drain()] : []));
    const disposeHandlers = [];
    const dispCtx = createMockCtx();
    const dispHandle = applyCapture({
      on(ev, fn, opts) {
        if (ev === 'dispose') disposeHandlers.push(fn);
        return dispCtx.on(ev, fn, opts);
      },
    }, { stateDir: path.join(root, 'disp-store'), attributionLogPath: path.join(root, 'disp-attr.jsonl') });
    dispCtx.emitSessionEvent({ id: 'sess-disp' }, {
      seq: 0,
      type: 'user/message',
      time: 1766638870000,
      data: { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'dispose drain check' }] },
    });
    assert.equal(disposeHandlers.length, 1);
    await disposeHandlers[0]();
    const dispRows = await readCapturedEvents(path.join(root, 'disp-store'), 'sess-disp');
    assert.equal(dispRows.length, 1);
    await dispHandle.drain();

    const records = readAttributionLog(attributionLogPath, 'sess-attr-1');
    assert.equal(records.length, 1);
    assert.equal(records[0].turn_id, 1);
    assert.equal(records[0].response_id, 'resp_turn1_1');
    assert.deepEqual(records[0].delivered_memory_ids, ['mru_1', 'mru_2', 'mru_3', 'mru_4', 'mru_5']);
    assert.deepEqual(records[0].cited_pointer_ids, [ptrs[0], ptrs[2]]);
    assert.deepEqual(records[0].cited_memory_ids, ['mru_1', 'mru_3']);
    assert.deepEqual(records[0].cited_pairs, [
      { memory_id: 'mru_1', pointer_id: ptrs[0] },
      { memory_id: 'mru_3', pointer_id: ptrs[2] },
    ]);
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('3. post-compact remount appends verified-prior-citations footer and drops tampered cited units', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cap-remount-'));
  const sourceStore = path.join(root, 'source-store');
  const repoDir = path.join(root, 'repo');
  const dbPath = path.join(root, 'index-v2.sqlite');
  const attributionLogPath = path.join(root, 'attribution.jsonl');
  const traceLogPath = path.join(root, 'pilot-trace.jsonl');
  try {
    const capture = createCapture({ root, now: () => new Date('2026-12-25T05:10:00.000Z') });
    const accepted = await capture.capture([
      { sessionId: 'sess-s1', type: 'tool/result', seq: 1, time: '2026-12-25T05:10:00.000Z', data: { turn: 0, ok: true, value: '灰度端口 38471。' } },
      { sessionId: 'sess-s1', type: 'tool/result', seq: 2, time: '2026-12-25T05:10:01.000Z', data: { turn: 0, ok: true, value: '字体回退顺序为 YaHei。' } },
    ]);
    const sealed = await sealSession({ root, sessionId: 'sess-s1', flush: true });
    await mkdir(path.join(repoDir, 'source-manifest'), { recursive: true });
    git(repoDir, ['init']);
    git(repoDir, ['config', 'user.name', 'Test User']);
    git(repoDir, ['config', 'user.email', 'test@example.com']);
    await cp(path.join(sourceStore, 'source-manifest', '2026-12.jsonl'), path.join(repoDir, 'source-manifest', '2026-12.jsonl'));
    git(repoDir, ['add', 'source-manifest/2026-12.jsonl']);
    git(repoDir, ['commit', '-m', 'C1']);
    const c1 = git(repoDir, ['rev-parse', 'HEAD']);

    const refs = accepted.map((acc) => {
      const base = {
        kind: 'strong',
        capture_id: acc.capture_id,
        asset_id: acc.asset_id,
        object_hash: acc.object_hash,
        locator: `session:${acc.sessionId}/turn:${acc.data.turn}/seq:${acc.seq}`,
        repo_commit: c1,
        manifest_path: 'source-manifest/2026-12.jsonl',
        segment_hash: sealed.segments[0].sha256,
      };
      return { ...base, pointer_id: computePointerId(base) };
    });

    await buildIndex({
      dbPath,
      projection: true,
      records: [
        {
          memory_id: 'mru_attr_u1',
          repo_id: 'repo-attr',
          scope: 'project',
          kind: 'fact',
          title: '灰度端口',
          body: '灰度端口 38471。',
          session_ids: ['sess-s1'],
          recorded_at: '2026-12-25T05:10:00Z',
          repo_commit: c1,
          source_status: 'verified',
          object_hashes: [accepted[0].object_hash],
          source_refs: [refs[0]],
        },
        {
          memory_id: 'mru_attr_u2',
          repo_id: 'repo-attr',
          scope: 'project',
          kind: 'fact',
          title: '字体记录',
          body: '字体回退顺序为 YaHei。',
          session_ids: ['sess-s1'],
          recorded_at: '2026-12-25T05:10:01Z',
          repo_commit: c1,
          source_status: 'verified',
          object_hashes: [accepted[1].object_hash],
          source_refs: [refs[1]],
        },
      ],
    });

    const beforeSnap = await snapshotTree(sourceStore);
    const ctx = createMockCtx();
    const capHandle = applyCapture(ctx, { stateDir: path.join(root, 'cap-only'), attributionLogPath });
    applyPilot(ctx, {
      dbPath,
      sourceStore,
      repoId: 'repo-attr',
      repoPath: repoDir,
      repoCommit: c1,
      mountPolicy: 'session-start-and-post-compact',
      attributionLogPath,
      traceLogPath,
    });

    const session = createFakeSession('session-attr-compact');
    const agent = { id: session.id, session };

    // Turn 1: mount both units, emit answer citing ONLY Unit 1
    ctx.emitSessionEvent(session, { seq: 0, type: 'turn/start', time: '2026-12-25T05:11:00.000Z', data: { turn: 1 } });
    const t1 = await ctx.dispatchPreStep(
      { agent, turn: 1, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '灰度端口和字体？', source: { kind: 'user' } }] },
    );
    const snap1Ev = session.appendEvent('user/message', t1.messages[1]);
    ctx.emitSessionEvent(session, { seq: 1, type: 'user/message', time: '2026-12-25T05:11:01.000Z', data: t1.messages[1] });
    ctx.emitSessionEvent(session, {
      seq: 2,
      type: 'assistant/message',
      time: '2026-12-25T05:11:02.000Z',
      data: { message: { id: 'resp_1', content: [{ type: 'text', text: `答案来自 ${refs[0].pointer_id}` }] } },
    });
    await capHandle.drain();

    // Compact shadows snap1Ev
    session.appendEvent('compaction/start', { compactionId: 'cmp_attr_1' });
    session.appendEvent('compaction/summary', {
      compactionId: 'cmp_attr_1',
      summary: [{ type: 'text', text: 'First turn completed.' }],
      shadowedSeqs: [snap1Ev.seq],
    });
    const cp1 = session.appendEvent('user/message', { role: 'user', content: 'cp1', source: { kind: 'compact-checkpoint' } });
    session.replaceSurface([cp1.seq]);
    session.appendEvent('compaction/end', { compactionId: 'cmp_attr_1' });

    // Turn 2: post-compact remount includes [verified-prior-citations] ONLY for Unit 1
    const t2 = await ctx.dispatchPreStep(
      { agent, turn: 2, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '刚才那条呢？', source: { kind: 'user' } }] },
    );
    const t2Snap = t2.messages[1].content[0].text;
    assert(t2Snap.includes('[verified-prior-citations]'));
    assert(t2Snap.includes(`mru_attr_u1:${refs[0].pointer_id}`));
    assert(!t2Snap.includes(`mru_attr_u2:${refs[1].pointer_id}`));
    assert.deepEqual(await snapshotTree(sourceStore), beforeSnap);

    // Tamper Unit 1 CAS object before second compaction -> Unit 1 must be excluded from BOTH citations and footer
    const hex = accepted[0].object_hash.replace(/^sha256:/, '');
    await writeFile(path.join(sourceStore, 'objects', 'sha256', hex.slice(0, 2), hex.slice(2, 4), hex), 'TAMPERED', 'utf8');
    session.appendEvent('compaction/start', { compactionId: 'cmp_attr_2' });
    session.appendEvent('compaction/summary', {
      compactionId: 'cmp_attr_2',
      summary: [{ type: 'text', text: 'Second compaction.' }],
      shadowedSeqs: [cp1.seq],
    });
    const cp2 = session.appendEvent('user/message', { role: 'user', content: 'cp2', source: { kind: 'compact-checkpoint' } });
    session.replaceSurface([cp2.seq]);
    session.appendEvent('compaction/end', { compactionId: 'cmp_attr_2' });

    const t3 = await ctx.dispatchPreStep(
      { agent, turn: 3, step: 1 },
      { kind: 'enter', messages: [{ role: 'user', content: '再看刚才那条？', source: { kind: 'user' } }] },
    );
    const t3Snap = t3.messages[1].content[0].text;
    assert(!t3Snap.includes('[verified-prior-citations]'));
    assert(!t3Snap.includes(refs[0].pointer_id));
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('4. session.snapshotEvents backfill closes --session-id resume seq gaps without duplicating attribution records', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cap-backfill-'));
  const attributionLogPath = path.join(root, 'attribution.jsonl');
  const traceLogPath = path.join(root, 'trace.jsonl');
  try {
    const ptr = computePointerId({ asset_id: 'asset_bf1', locator: 'session:s0/turn:0/seq:1' });
    const events = [
      { seq: 0, type: 'turn/start', time: 1766640000000, data: { turn: 1 } },
      {
        seq: 1,
        type: 'user/message',
        time: 1766640001000,
        data: {
          role: 'user',
          source: {
            kind: `plugin:${pilotPluginName}`,
            form: 'snapshot',
            sections: [{
              name: 'memory-bridge-meta',
              text: JSON.stringify({
                trigger: 'session-start',
                compaction_id: null,
                delivered_memory_ids: ['mru_bf1'],
                delivered_pointers: [{ memory_id: 'mru_bf1', pointer_id: ptr }],
              }),
            }],
          },
          content: [{ type: 'text', text: 'snapshot' }],
        },
      },
      {
        seq: 2,
        type: 'assistant/message',
        time: 1766640002000,
        data: { turn: 1, message: { id: 'resp_t1', content: [{ type: 'text', text: `cited ${ptr}` }] } },
      },
      // seq 3 was missed during resume bootstrap
      { seq: 3, type: 'turn/end', time: 1766640003000, data: { turn: 1 } },
      { seq: 4, type: 'agent/inbox/spliced', time: 1766640004000, data: { reason: 'resume' } },
      { seq: 5, type: 'assistant/message', time: 1766640005000, data: { turn: 2, message: { id: 'resp_t2', content: [{ type: 'text', text: `re-cited ${ptr}` }] } } },
    ];
    const session = {
      id: 'sess-bf-1',
      snapshotEvents: () => events.slice(),
    };

    // Process 1 captured seq 0..2 normally
    const ctx1 = createMockCtx();
    const h1 = applyCapture(ctx1, { stateDir: root, attributionLogPath, traceLogPath });
    for (const ev of events.slice(0, 3)) {
      ctx1.emitSessionEvent({ id: session.id }, ev);
    }
    await h1.drain();

    // Process 2 resumes and only receives live event seq 5 (missing seq 3 & 4!)
    const ctx2 = createMockCtx();
    const h2 = applyCapture(ctx2, { stateDir: root, attributionLogPath, traceLogPath });
    ctx2.emitSessionEvent(session, events[4]);
    ctx2.emitSessionEvent(session, events[5]);
    await h2.drain();

    const captured = await readCapturedEvents(root, 'sess-bf-1');
    assert.deepEqual(captured.map((r) => r.seq), [0, 1, 2, 3, 4, 5]);
    assert.deepEqual(captured.map((r) => r.type), events.map((e) => e.type));

    // Only resp_t1 (from Process 1) and resp_t2 (from Process 2) logged — NO duplicate resp_t1!
    const attrs = readAttributionLog(attributionLogPath, 'sess-bf-1');
    assert.deepEqual(attrs.map((a) => a.response_id), ['resp_t1', 'resp_t2']);
    assert.deepEqual(attrs[1].cited_pointer_ids, [ptr]);
    assert.deepEqual(attrs[1].cited_memory_ids, ['mru_bf1']);
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('5. explicit delivered_pointers: [] disables regex fallback even when body text contains valid ptr_', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cap-empty-meta-'));
  const attributionLogPath = path.join(root, 'attribution.jsonl');
  try {
    const ptrInBody = computePointerId({ asset_id: 'asset_body_only', locator: 'session:s0/turn:0/seq:1' });
    const ctx = createMockCtx();
    const handle = applyCapture(ctx, { stateDir: root, attributionLogPath });
    const session = { id: 'sess-empty-meta' };
    ctx.emitSessionEvent(session, {
      seq: 0,
      type: 'user/message',
      time: 1766641000000,
      data: { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'q?' }] },
    });
    ctx.emitSessionEvent(session, {
      seq: 1,
      type: 'user/message',
      time: 1766641001000,
      data: {
        role: 'user',
        source: {
          kind: `plugin:${pilotPluginName}`,
          form: 'snapshot',
          sections: [
            {
              name: 'memory-bridge-meta',
              text: JSON.stringify({
                trigger: 'session-start',
                compaction_id: null,
                delivered_memory_ids: ['mru_unverified'],
                delivered_pointers: [],
              }),
            },
          ],
        },
        content: [{ type: 'text', text: `[mru_unverified] body mentions ${ptrInBody}` }],
      },
    });
    ctx.emitSessionEvent(session, {
      seq: 2,
      type: 'assistant/message',
      time: 1766641002000,
      data: { turn: 1, message: { id: 'resp_empty_meta', content: [{ type: 'text', text: `echo ${ptrInBody}` }] } },
    });
    await handle.drain();
    const attrs = readAttributionLog(attributionLogPath, 'sess-empty-meta');
    assert.equal(attrs.length, 1);
    assert.deepEqual(attrs[0].cited_pointer_ids, []);
    assert.deepEqual(attrs[0].cited_memory_ids, []);
    assert.deepEqual(attrs[0].cited_pairs, []);
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('6. shared pointer_id across two Units preserves both memory_ids and marks ambiguity', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cap-shared-ptr-'));
  const attributionLogPath = path.join(root, 'attribution.jsonl');
  try {
    const sharedPtr = computePointerId({ asset_id: 'asset_shared', locator: 'session:s0/turn:0/seq:1' });
    const ctx = createMockCtx();
    const handle = applyCapture(ctx, { stateDir: root, attributionLogPath });
    const session = { id: 'sess-shared' };
    ctx.emitSessionEvent(session, {
      seq: 0,
      type: 'user/message',
      time: 1766642000000,
      data: { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'q?' }] },
    });
    ctx.emitSessionEvent(session, {
      seq: 1,
      type: 'user/message',
      time: 1766642001000,
      data: {
        role: 'user',
        source: {
          kind: `plugin:${pilotPluginName}`,
          form: 'snapshot',
          sections: [
            {
              name: 'memory-bridge-meta',
              text: JSON.stringify({
                trigger: 'session-start',
                compaction_id: null,
                delivered_memory_ids: ['mru_b', 'mru_a'],
                delivered_pointers: [
                  { memory_id: 'mru_b', pointer_id: sharedPtr },
                  { memory_id: 'mru_a', pointer_id: sharedPtr },
                ],
              }),
            },
          ],
        },
        content: [{ type: 'text', text: 'snapshot' }],
      },
    });
    ctx.emitSessionEvent(session, {
      seq: 2,
      type: 'assistant/message',
      time: 1766642002000,
      data: { turn: 1, message: { id: 'resp_shared', content: [{ type: 'text', text: `cited ${sharedPtr}` }] } },
    });
    await handle.drain();
    const attrs = readAttributionLog(attributionLogPath, 'sess-shared');
    assert.equal(attrs.length, 1);
    assert.deepEqual(attrs[0].cited_pointer_ids, [sharedPtr]);
    assert.deepEqual(attrs[0].cited_memory_ids, ['mru_a', 'mru_b']);
    assert.deepEqual(attrs[0].cited_pairs, [
      { memory_id: 'mru_a', pointer_id: sharedPtr },
      { memory_id: 'mru_b', pointer_id: sharedPtr },
    ]);
    assert.deepEqual(attrs[0].ambiguous_pointer_ids, [sharedPtr]);
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('7. duplicate assistant/message delivery writes strictly one attribution record', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cap-dedup-attr-'));
  const attributionLogPath = path.join(root, 'attribution.jsonl');
  try {
    const ptr = computePointerId({ asset_id: 'asset_dedup', locator: 'session:s0/turn:0/seq:1' });
    const ctx = createMockCtx();
    const handle = applyCapture(ctx, { stateDir: root, attributionLogPath });
    const session = { id: 'sess-dedup' };
    ctx.emitSessionEvent(session, {
      seq: 0,
      type: 'user/message',
      time: 1766643000000,
      data: { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'q?' }] },
    });
    ctx.emitSessionEvent(session, {
      seq: 1,
      type: 'user/message',
      time: 1766643001000,
      data: {
        role: 'user',
        source: {
          kind: `plugin:${pilotPluginName}`,
          form: 'snapshot',
          sections: [
            {
              name: 'memory-bridge-meta',
              text: JSON.stringify({
                trigger: 'session-start',
                compaction_id: null,
                delivered_memory_ids: ['mru_dedup'],
                delivered_pointers: [{ memory_id: 'mru_dedup', pointer_id: ptr }],
              }),
            },
          ],
        },
        content: [{ type: 'text', text: 'snapshot' }],
      },
    });
    const assistantEv = {
      seq: 2,
      type: 'assistant/message',
      time: 1766643002000,
      data: { turn: 1, message: { id: 'resp_dup', content: [{ type: 'text', text: `cited ${ptr}` }] } },
    };
    ctx.emitSessionEvent(session, assistantEv);
    ctx.emitSessionEvent(session, assistantEv);
    await handle.drain();
    const attrs = readAttributionLog(attributionLogPath, 'sess-dedup');
    assert.equal(attrs.length, 1);
    assert.equal(attrs[0].assistant_seq, 2);
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('8. mid-session gap backfill after syncedFromSnapshot updates turn and deliveredPointerMap', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-cap-midgap-'));
  const attributionLogPath = path.join(root, 'attribution.jsonl');
  try {
    const ptrT2 = computePointerId({ asset_id: 'asset_t2', locator: 'session:s0/turn:0/seq:2' });
    const events = [
      { seq: 0, type: 'turn/start', time: 1766644000000, data: { turn: 1 } },
      // seq 1..2 skipped in live delivery after syncedFromSnapshot is already true
      { seq: 1, type: 'turn/start', time: 1766644001000, data: { turn: 2 } },
      {
        seq: 2,
        type: 'user/message',
        time: 1766644002000,
        data: {
          role: 'user',
          source: {
            kind: `plugin:${pilotPluginName}`,
            form: 'snapshot',
            sections: [
              {
                name: 'memory-bridge-meta',
                text: JSON.stringify({
                  trigger: 'post-compact',
                  compaction_id: 'cmp_mid',
                  delivered_memory_ids: ['mru_t2'],
                  delivered_pointers: [{ memory_id: 'mru_t2', pointer_id: ptrT2 }],
                }),
              },
            ],
          },
          content: [{ type: 'text', text: 'mid-session snapshot' }],
        },
      },
      {
        seq: 3,
        type: 'assistant/message',
        time: 1766644003000,
        data: { message: { id: 'resp_mid_t2', content: [{ type: 'text', text: `using ${ptrT2}` }] } },
      },
    ];
    const session = { id: 'sess-midgap', snapshotEvents: () => events.slice() };
    const ctx = createMockCtx();
    const handle = applyCapture(ctx, { stateDir: root, attributionLogPath });
    ctx.emitSessionEvent(session, events[0]); // sets syncedFromSnapshot = true, lastSeenSeq = 0, currentTurn = 1
    ctx.emitSessionEvent(session, events[3]); // seq gap: 3 > 0 + 1 -> must backfill seq 1 & 2 and track turn=2 + ptrT2!
    await handle.drain();

    const captured = await readCapturedEvents(root, 'sess-midgap');
    assert.deepEqual(captured.map((r) => r.seq), [0, 1, 2, 3]);
    const attrs = readAttributionLog(attributionLogPath, 'sess-midgap');
    assert.equal(attrs.length, 1);
    assert.equal(attrs[0].turn_id, 2);
    assert.deepEqual(attrs[0].cited_pointer_ids, [ptrT2]);
    assert.deepEqual(attrs[0].cited_memory_ids, ['mru_t2']);
    assert.deepEqual(attrs[0].cited_pairs, [{ memory_id: 'mru_t2', pointer_id: ptrT2 }]);
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
