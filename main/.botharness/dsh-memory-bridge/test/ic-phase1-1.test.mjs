/**
 * Integration Closure 1.0 — Phase 1.1 permanent seam regression suite (IC-01a..IC-06b).
 *
 * Uses REAL in-memory DSH 0.3.0-rc.5 (Cordis, SessionStore, AgentRegistry, AgentLoop,
 * SystemPrompt, LlmRuntime, scripted LlmAdapter) with zero external network calls and
 * zero imports from `.memory-experiments/`.
 */

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  apply as applyRecallPlan,
  createLedgerWriter,
  extractRegressionCandidate,
  freezeMountPlan,
  initObservationWindow,
  loadDshRuntime,
  readHierarchicalLedger,
  readLedger,
  recordWindowEvent,
  summarizeObservationWindow,
  traceDelegation,
} from '../../memory-recallplan/index.mjs';
import { ERROR_CATEGORIES } from '../../memory-reflection/classifier.mjs';
import { createRecoveryTracker } from '../../memory-reflection/distill.mjs';
import { createReflectionController } from '../../memory-reflection/plugin.mjs';
import { matchesAppliesTo, parseAppliesToHeader } from '../../memory-reflection/retrieval.mjs';
import { apply as applyPilot } from '../../memory-host-pilot/plugin.mjs';

const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex');

function createSyntheticFrozenMount(root, { requestId = 'req-seam-1', role = 'reviewer-lead', stage = 'evidence-review' } = {}) {
  const packsRoot = path.join(root, 'packs');
  const packDir = path.join(packsRoot, 'seam-pack');
  mkdirSync(packDir, { recursive: true });
  const skillBuf = Buffer.from([
    '---',
    'name: seam-pack',
    'description: Reviewer-only synthetic pack for IC Phase 1.1 seam replays.',
    'metadata:',
    '  revision: "2"',
    '---',
    '',
    '# Seam Pack',
    '',
    'Reviewer-only guidance.',
    '',
  ].join('\n'), 'utf8');
  const coreBuf = Buffer.from('REVIEWER_ONLY_MARKER: verify provenance and receipt before approval.\n', 'utf8');
  writeFileSync(path.join(packDir, 'SKILL.md'), skillBuf);
  writeFileSync(path.join(packDir, 'core.md'), coreBuf);

  const manifest = {
    schema_version: 1,
    pack_id: 'seam-pack',
    revision: '2',
    authority: 'reviewed-documents',
    files: [
      { path: 'SKILL.md', role: 'index', required: true, raw_bytes: skillBuf.length, raw_sha256: sha256Hex(skillBuf) },
      { path: 'core.md', role: 'core', required: true, raw_bytes: coreBuf.length, raw_sha256: sha256Hex(coreBuf) },
    ],
  };
  const manifestBuf = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  writeFileSync(path.join(packDir, 'manifest.json'), manifestBuf);

  const signoff = {
    schema_version: 1,
    pack_id: 'seam-pack',
    revision: '2',
    signer: 'seam-signer',
    signed_at: '2026-12-30T13:00:00.000Z',
    manifest_sha256: sha256Hex(manifestBuf),
    allowed_roles: [role],
    allowed_stages: [stage],
    allowed_channels: ['runtime-context'],
    host_required_allowed: false,
    covered_files: {
      'SKILL.md': sha256Hex(skillBuf),
      'core.md': sha256Hex(coreBuf),
    },
  };
  const signoffPath = path.join(root, 'seam-pack@2.signoff.json');
  writeFileSync(signoffPath, `${JSON.stringify(signoff, null, 2)}\n`, 'utf8');

  const lockRunDir = path.join(root, 'frozen-lock');
  const plan = {
    schema_version: 1,
    request_id: requestId,
    role,
    stage,
    activation: 'task-start',
    pack_id: 'seam-pack',
    revision: '2',
    pack_required: true,
    parts: ['core.md'],
    references: [],
    delivery: {
      kind: 'runtime-context',
      name: 'recallplan:seam-pack',
      order: 10,
      interpolate: false,
      host_required: false,
      runtime_context_providers: ['recallplan:seam-pack'],
    },
    budget: {
      core_target_bytes: 512,
      mount_max_bytes: 2048,
      request_visible_max_bytes: 4096,
      request_visible_metric: 'host_visible',
      overflow_policy: 'block',
      omit_order: 'references-array-greedy',
    },
  };
  const frozen = freezeMountPlan({
    packsRoot,
    signoffPath,
    plan,
    runId: 'seam-freeze',
    requestId,
    outDir: lockRunDir,
    verifyHostFrame: true,
  });
  assert.equal(frozen.status, 'locked');
  return { packsRoot, signoffPath, lockRunDir, lockHash: frozen.lock_content_sha256 };
}

async function bootRealDshHost() {
  const dsh = await loadDshRuntime();
  const rootCtx = new dsh.Context();
  const fibers = [
    rootCtx.plugin(dsh.SessionStore),
    rootCtx.plugin(dsh.PersistedSessionDataPlugin),
    rootCtx.plugin(dsh.SessionProjectionRegistry),
    rootCtx.plugin(dsh.SystemPrompt, {
      includeHarnessIdentity: false,
      includeRuntimeContext: true,
      personaPrefix: '',
      personaSuffix: '',
    }),
    rootCtx.plugin(dsh.ToolsService),
    rootCtx.plugin(dsh.NativeToolRegistryPlugin, { allow: [] }),
    rootCtx.plugin(dsh.LlmRuntime),
    rootCtx.plugin(dsh.TokenMeter, {}),
    rootCtx.plugin(dsh.AgentRegistry),
    rootCtx.plugin(dsh.AgentLoop, { maxParallelToolCalls: 1 }),
  ];
  for (const f of fibers) {
    if (f && typeof f.await === 'function') await f.await();
  }

  const captured = [];
  class ScriptedAdapter extends dsh.LlmAdapter {
    providerInfo(p) { return { id: p, name: p }; }
    async resolveModel(p, m) {
      return { provider: p, id: m, name: m, context: { contextWindow: 8192 }, defaultMaxTokens: 512 };
    }
    async *stream(options) {
      const texts = (options.messages ?? []).map((msg) => (
        Array.isArray(msg?.content)
          ? msg.content.filter((b) => b?.type === 'text').map((b) => b.text).join('\n')
          : String(msg?.content ?? '')
      ));
      captured.push({
        sessionId: options.sessionId ?? null,
        isAgentLoop: dsh.isAgentLoopRequest(options),
        fullText: texts.join('\n\n'),
        markerCount: (texts.join('\n\n').match(/REVIEWER_ONLY_MARKER/g) ?? []).length,
      });
      yield { type: 'block-start', index: 0, blockType: 'text' };
      yield { type: 'text-delta', index: 0, text: 'ok' };
      yield { type: 'block-end', index: 0, block: { type: 'text', text: 'ok' } };
      yield { type: 'usage', usage: { inputTokens: 10, outputTokens: 2, totalTokens: 12 } };
      yield { type: 'finish', reason: { kind: 'stop' } };
    }
  }
  const disposeAdapter = rootCtx.llm.registerAdapter(['scripted'], new ScriptedAdapter());
  const handles = [];

  return {
    dsh,
    rootCtx,
    captured,
    async createAgent(sessionId, extra = {}) {
      const h = await rootCtx.agents.create({
        sessionId: dsh.SessionId(sessionId),
        agentOptions: { provider: 'scripted', model: 'scripted-m' },
        ...extra,
      });
      handles.push(h);
      return h;
    },
    async sendTurn(agent, text) {
      const before = captured.length;
      agent.followup(dsh.createUserMessage({ content: [{ type: 'text', text }], source: { kind: 'user' } }));
      await agent.whenIdle();
      return captured.slice(before).filter((r) => r.isAgentLoop && r.sessionId === agent.id);
    },
    async dispose() {
      for (const h of handles.splice(0)) {
        try { await h.dispose(); } catch { /* ignore */ }
      }
      try { disposeAdapter(); } catch { /* ignore */ }
      for (const f of fibers.splice(0).reverse()) {
        try {
          if (typeof f?.dispose === 'function') await f.dispose();
          else if (typeof f?._unload === 'function') await f._unload();
        } catch { /* ignore */ }
      }
    },
  };
}

test('IC-03a & IC-03b (real DSH 0.3.0-rc.5): fresh roles, wrong stage, mid-session switch, inherited history, and incomplete bindings', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic03ab-'));
  const host = await bootRealDshHost();
  try {
    const fx = createSyntheticFrozenMount(root, { requestId: 'req-ic03ab', role: 'reviewer-lead', stage: 'evidence-review' });
    const ledgerDir = path.join(root, 'ledgers');
    const dynamicBindings = new Map();

    host.rootCtx.plugin({ name: 'recallplan-mount', inject: ['agents', 'llm', 'systemPrompt', 'sessions'], apply: applyRecallPlan }, {
      lockRunDir: fx.lockRunDir,
      packsRoot: fx.packsRoot,
      signoffPath: fx.signoffPath,
      ledgerDir,
      runId: 'run-ic03ab',
      residualContextPolicy: 'block',
      resolveBinding: ({ agent }) => dynamicBindings.get(agent.id) ?? null,
    });

    // 1. Normal reviewer-lead/evidence-review -> 1 copy
    dynamicBindings.set('sess-rev', { request_id: 'req-ic03ab', task_id: 't1', role: 'reviewer-lead', stage: 'evidence-review' });
    const revHandle = await host.createAgent('sess-rev');
    const revReqs = await host.sendTurn(revHandle.agent, 'review turn 1');
    assert.equal(revReqs.length, 1);
    assert.equal(revReqs[0].markerCount, 1);

    // 2. Fresh writer/implement -> 0 copies (legal none.out_of_scope)
    dynamicBindings.set('sess-writer', { request_id: 'req-ic03ab', task_id: 't2', role: 'writer', stage: 'implement' });
    const writerHandle = await host.createAgent('sess-writer');
    const writerReqs = await host.sendTurn(writerHandle.agent, 'write code');
    assert.equal(writerReqs.length, 1);
    assert.equal(writerReqs[0].markerCount, 0);

    // 3. Right role, wrong stage -> 0 copies
    dynamicBindings.set('sess-wrong-stage', { request_id: 'req-ic03ab', task_id: 't3', role: 'reviewer-lead', stage: 'implement' });
    const wrongStageHandle = await host.createAgent('sess-wrong-stage');
    const wrongStageReqs = await host.sendTurn(wrongStageHandle.agent, 'wrong stage');
    assert.equal(wrongStageReqs.length, 1);
    assert.equal(wrongStageReqs[0].markerCount, 0);

    // 4. Reviewer switches mid-session to writer/implement -> blocked.residual_context, 0 LLM requests!
    dynamicBindings.set('sess-rev', { request_id: 'req-ic03ab', task_id: 't1b', role: 'writer', stage: 'implement' });
    const switchedReqs = await host.sendTurn(revHandle.agent, 'now write code on same session');
    assert.equal(switchedReqs.length, 0, 'mid-session switch with residual reviewer Core MUST block with 0 LLM requests');

    // 5. Writer inherits reviewer session events (seed) -> blocked.residual_context, 0 LLM requests!
    const inheritedEvents = revHandle.agent.session.snapshotEvents();
    const inheritedHandle = await host.createAgent('sess-inherited', {
      seed: inheritedEvents,
    });
    // Wait: set binding before creating agent so agent/created sees writer!
    await inheritedHandle.dispose();
    dynamicBindings.set('sess-inherited-2', { request_id: 'req-ic03ab', task_id: 't5', role: 'writer', stage: 'implement' });
    const inh2Handle = await host.createAgent('sess-inherited-2', {
      seed: inheritedEvents,
    });
    const inhReqs = await host.sendTurn(inh2Handle.agent, 'writer inheriting reviewer history');
    assert.equal(inhReqs.length, 0, 'inherited reviewer Core for writer MUST block with 0 LLM requests');

    const proj = readHierarchicalLedger(ledgerDir, { requestId: 'req-ic03ab' });
    assert.ok(proj.events.some((e) => e.agent_id === 'sess-writer' && e.event_type === 'mount.skipped_unmatched_role' && e.admission === 'none.out_of_scope' && e.copy_count === 0));
    assert.ok(proj.events.some((e) => e.agent_id === 'sess-rev' && e.event_type === 'mount.blocked' && e.reason === 'blocked.residual_context'));
    assert.ok(proj.events.some((e) => e.agent_id === 'sess-inherited-2' && e.event_type === 'mount.blocked' && e.reason === 'blocked.residual_context'));
  } finally {
    await host.dispose();
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-03b (real DSH 0.3.0-rc.5): requireExecutionBinding rejects {} and partial bindings', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic03b-'));
  const host = await bootRealDshHost();
  try {
    const fx = createSyntheticFrozenMount(root, { requestId: 'req-ic03b' });
    const ledgerDir = path.join(root, 'ledgers');
    const bindings = new Map([
      ['sess-empty', {}],
      ['sess-partial', { request_id: 'req-only' }],
    ]);

    host.rootCtx.plugin({ name: 'recallplan-mount', inject: ['agents', 'llm', 'systemPrompt', 'sessions'], apply: applyRecallPlan }, {
      lockRunDir: fx.lockRunDir,
      packsRoot: fx.packsRoot,
      signoffPath: fx.signoffPath,
      ledgerDir,
      runId: 'run-ic03b',
      requireExecutionBinding: true,
      resolveBinding: ({ agent }) => bindings.get(agent.id) ?? null,
    });

    await assert.rejects(() => host.createAgent('sess-empty'), /blocked\.incomplete_binding/);
    await assert.rejects(() => host.createAgent('sess-partial'), /blocked\.incomplete_binding/);
    assert.equal(host.captured.length, 0);

    const proj = readHierarchicalLedger(ledgerDir);
    assert.ok(proj.events.some((e) => e.agent_id === 'sess-empty' && e.admission === 'blocked.incomplete_binding'));
    assert.ok(proj.events.some((e) => e.agent_id === 'sess-partial' && e.admission === 'blocked.incomplete_binding'));
  } finally {
    await host.dispose();
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-04a & IC-04b: unknown/opaque targets rejected and full target conjunction preserves verified scope', () => {
  const tracker = createRecoveryTracker({ classBToolPatterns: ['test_board'] });
  const fp = { fingerprintId: 'fp_1122334455667788', normalizedText: 'bad param' };
  const cls = { category: ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT, code: 'CONSTRAINT', subtype: 'constraint_or_input' };

  // 1. file=/tmp/a -> file=/tmp/b MUST NOT produce same_target_recovery
  const a1 = { id: 'ic04a-file' };
  tracker.recordFailure({ agent: a1, toolName: 'test_board', classification: cls, fingerprint: fp, exactKey: 'f1', args: { file: '/tmp/a', mode: 'basic', frequency: 100 }, callId: 'cf1' });
  const rFile = tracker.recordSuccess({ agent: a1, toolName: 'test_board', exactKey: 'f2', args: { file: '/tmp/b', mode: 'basic', frequency: 120 }, callId: 'cf2' });
  assert.equal(rFile.recorded, false);
  assert.equal(rFile.reason, 'target-identity-mismatch');
  assert.equal(tracker.drainCandidates(a1).length, 0);

  // 2. boardId=alpha -> boardId=beta MUST NOT produce same_target_recovery
  const a2 = { id: 'ic04a-camel' };
  tracker.recordFailure({ agent: a2, toolName: 'test_board', classification: cls, fingerprint: fp, exactKey: 'b1', args: { boardId: 'alpha', mode: 'basic', frequency: 100 }, callId: 'cb1' });
  const rCamel = tracker.recordSuccess({ agent: a2, toolName: 'test_board', exactKey: 'b2', args: { boardId: 'beta', mode: 'basic', frequency: 120 }, callId: 'cb2' });
  assert.equal(rCamel.recorded, false);
  assert.equal(rCamel.reason, 'target-identity-mismatch');
  assert.equal(tracker.drainCandidates(a2).length, 0);

  // 3. Zero target keys -> unknown-target-identity
  const a3 = { id: 'ic04a-none' };
  tracker.recordFailure({ agent: a3, toolName: 'test_board', classification: cls, fingerprint: fp, exactKey: 'n1', args: { mode: 'basic', frequency: 100 }, callId: 'cn1' });
  const rNone = tracker.recordSuccess({ agent: a3, toolName: 'test_board', exactKey: 'n2', args: { mode: 'basic', frequency: 120 }, callId: 'cn2' });
  assert.equal(rNone.recorded, false);
  assert.equal(rNone.reason, 'unknown-target-identity');
  assert.equal(tracker.drainCandidates(a3).length, 0);

  // 4. IC-04b: board=alpha, env=lab -> MUST conjoin BOTH in applies_to; env=prod MUST NOT match
  const a4 = { id: 'ic04b-scope' };
  tracker.recordFailure({ agent: a4, toolName: 'test_board', classification: cls, fingerprint: fp, exactKey: 's1', args: { board: 'alpha', env: 'lab', frequency: 100 }, callId: 'cs1' });
  const rScope = tracker.recordSuccess({ agent: a4, toolName: 'test_board', exactKey: 's2', args: { board: 'alpha', env: 'lab', frequency: 120 }, callId: 'cs2' });
  assert.equal(rScope.recorded, true);
  assert.ok(rScope.candidate.content.includes('arg.board=alpha'));
  assert.ok(rScope.candidate.content.includes('arg.env=lab'));
  const parsed = parseAppliesToHeader(rScope.candidate.content);
  assert.equal(matchesAppliesTo(parsed.clauses, { toolName: 'test_board', args: { board: 'alpha', env: 'lab' } }).matched, true);
  assert.equal(matchesAppliesTo(parsed.clauses, { toolName: 'test_board', args: { board: 'alpha', env: 'prod' } }).matched, false);
});

test('IC-05a: indeterminate retrieval (missing DB / snapshot-too-large) fails closed when onInternalError=fail-closed', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic05a-'));
  try {
    const repoDir = path.join(root, 'repo');
    const sourceStore = path.join(root, 'source-store');
    mkdirSync(repoDir, { recursive: true });
    mkdirSync(sourceStore, { recursive: true });

    // Missing DB -> indeterminate -> deny!
    const ctrlMissing = createReflectionController({
      memory: {
        dbPath: path.join(root, 'does-not-exist.sqlite'),
        sourceStore,
        repoId: 'r1',
        repoPath: repoDir,
        repoCommit: 'a'.repeat(40),
        classBPreExecute: { enabled: true, toolPatterns: ['commit_*'], onInternalError: 'fail-closed' },
      },
    });
    let downstreamCalls = 0;
    const outMissing = await ctrlMissing.handlePreExecute(
      { agent: { id: 'a1' }, name: 'commit_change', arguments: { target: 't1' }, callId: 'c1', parent: undefined },
      async () => { downstreamCalls += 1; return { kind: 'allow' }; },
    );
    assert.equal(outMissing.kind, 'deny');
    assert.equal(outMissing.info.code, 'MEMORY_CONSTRAINT_INDETERMINATE');
    assert.equal(outMissing.info.epistemic_state, 'indeterminate');
    assert.equal(downstreamCalls, 0);

    // Oversized DB -> snapshot-too-large -> indeterminate -> deny!
    const bigDb = path.join(root, 'big.sqlite');
    writeFileSync(bigDb, Buffer.alloc(1024 * 1024 + 64, 0));
    const ctrlBig = createReflectionController({
      memory: {
        dbPath: bigDb,
        sourceStore,
        repoId: 'r1',
        repoPath: repoDir,
        repoCommit: 'a'.repeat(40),
        maxSnapshotBytes: 1024 * 1024,
        classBPreExecute: { enabled: true, toolPatterns: ['commit_*'], onInternalError: 'fail-closed' },
      },
    });
    const outBig = await ctrlBig.handlePreExecute(
      { agent: { id: 'a2' }, name: 'commit_change', arguments: { target: 't1' }, callId: 'c2', parent: undefined },
      async () => { downstreamCalls += 1; return { kind: 'allow' }; },
    );
    assert.equal(outBig.kind, 'deny');
    assert.equal(outBig.info.code, 'MEMORY_CONSTRAINT_INDETERMINATE');
    assert.equal(outBig.info.retrieval_status, 'snapshot-too-large');
    assert.equal(downstreamCalls, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-02a & IC-01a: crash-tail reject/quarantine, ownership guard, and real observeOnly Pilot trace identity', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic02a-'));
  try {
    const ledgerFile = path.join(root, 'events.jsonl');
    const w1 = createLedgerWriter({ filePath: ledgerFile, runId: 'run-1', requestId: 'req-1' });
    w1.append('mount.registered', { step: 1 });

    // Ownership mismatch rejected
    const wrongOwner = createLedgerWriter({ filePath: ledgerFile, runId: 'run-OTHER', requestId: 'req-OTHER' });
    assert.throws(() => wrongOwner.append('mount.registered', { step: 2 }), /ownership mismatch/);

    // Simulate crash leaving partial JSON tail
    writeFileSync(ledgerFile, `${readFileSync(ledgerFile, 'utf8')}{"partial_crash":tru`, 'utf8');

    // Default reject refuses to append onto torn tail
    assert.throws(() => w1.append('mount.verified', { step: 2 }), /truncated trailing line/);

    // Quarantine mode isolates torn tail, writes ledger.tail_quarantined, and stays strictly readable
    const wq = createLedgerWriter({ filePath: ledgerFile, runId: 'run-1', requestId: 'req-1', onTruncatedTail: 'quarantine' });
    wq.append('mount.verified', { step: 2 });
    const parsed = readLedger(ledgerFile);
    assert.equal(parsed.tail_truncated, false);
    assert.deepEqual(parsed.events.map((e) => e.event_type), ['mount.registered', 'ledger.tail_quarantined', 'mount.verified']);
    assert.deepEqual(parsed.events.map((e) => e.event_seq), [1, 2, 3]);

    // IC-01a: Pilot observeOnly actually writes request_id & task_id to disk trace
    const pilotTrace = path.join(root, 'pilot-obs.jsonl');
    let preStepFn = null;
    applyPilot({ on(ev, fn) { if (ev === 'agent/pre-step') preStepFn = fn; } }, {
      observeOnly: true,
      traceLogPath: pilotTrace,
      requestId: 'req-real-obs',
      taskId: 'task-real-obs',
    });
    await preStepFn(
      { agent: { id: 'p-1', session: { id: 'p-1', header: { id: 'p-1' }, surface: { nodes: [] }, snapshotEvents: () => [] } }, turn: 1, step: 1 },
      async () => ({ kind: 'enter', messages: [{ role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'hi' }] }] }),
    );
    const traceLine = JSON.parse(readFileSync(pilotTrace, 'utf8').trim());
    assert.equal(traceLine.mode, 'observe-only');
    assert.equal(traceLine.request_id, 'req-real-obs');
    assert.equal(traceLine.task_id, 'task-real-obs');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-06a & IC-06b: mount dedup, close conflict guard, backed acceptance, and contaminated historical window verification', () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic06ab-'));
  try {
    const winDir = path.join(root, 'win');
    const lockV2 = '2'.repeat(64);
    const lockV1 = '1'.repeat(64);
    initObservationWindow({ windowDir: winDir, windowId: 'win-ic06ab', packId: 'seam-pack', revision: '2', lockContentSha256: lockV2 });

    recordWindowEvent({
      windowDir: winDir,
      event: { event_type: 'delegation.opened', request_id: 'req-good', task_summary: 'ok', pack_id: 'seam-pack', revision: '2', lock_content_sha256: lockV2 },
    });
    const mEv = { event_type: 'mount.observed', request_id: 'req-good', mount_run_id: 'mr-1', rendered_bytes: 500, copy_count: 1, reconciliation_ok: true, total_tokens: 100 };
    const m1 = recordWindowEvent({ windowDir: winDir, event: mEv });
    const m2 = recordWindowEvent({ windowDir: winDir, event: mEv });
    assert.equal(m2.idempotent_replay, true);
    assert.equal(m2.event_seq, m1.event_seq);

    // Unbacked independent_acceptance_id rejected at write time
    assert.throws(
      () => recordWindowEvent({
        windowDir: winDir,
        event: { event_type: 'delegation.closed', request_id: 'req-good', final_state: 'delivered', independent_acceptance_id: 'fake-adj' },
      }),
      /unbacked-acceptance-id/,
    );

    // Close delivered -> conflicting close without correction_reference rejected; allowed with correction_reference
    recordWindowEvent({
      windowDir: winDir,
      event: { event_type: 'delegation.closed', request_id: 'req-good', final_state: 'delivered' },
    });
    assert.throws(
      () => recordWindowEvent({
        windowDir: winDir,
        event: { event_type: 'delegation.closed', request_id: 'req-good', final_state: 'cancelled' },
      }),
      /correction_reference/,
    );
    const corr = recordWindowEvent({
      windowDir: winDir,
      event: { event_type: 'delegation.closed', request_id: 'req-good', final_state: 'cancelled', correction_reference: 'human-corr-01' },
    });
    assert.ok(corr.supersedes_event_id);

    // IC-06b: synthesize a contaminated historical window with:
    // - @1 delegation inside @2 window
    // - duplicate mount.observed
    // - unbacked independent_acceptance_id
    const histDir = path.join(root, 'hist');
    initObservationWindow({ windowDir: histDir, windowId: 'win-hist', packId: 'seam-pack', revision: '2', lockContentSha256: lockV2 });
    const histEvents = [
      { delegation_request_id: 'req-stale', task_summary: 'v1', pack_id: 'seam-pack', revision: '1', lock_content_sha256: lockV1, run_id: 'win-hist', request_id: 'win-hist', event_seq: 1, occurred_at: '2026-12-30T00:00:01Z', event_type: 'delegation.opened' },
      { delegation_request_id: 'req-stale', mount_run_id: 'mr-s', rendered_bytes: 300, copy_count: 1, reconciliation_ok: true, total_tokens: 999, run_id: 'win-hist', request_id: 'win-hist', event_seq: 2, occurred_at: '2026-12-30T00:00:02Z', event_type: 'mount.observed' },
      { delegation_request_id: 'req-v2', task_summary: 'v2', pack_id: 'seam-pack', revision: '2', lock_content_sha256: lockV2, run_id: 'win-hist', request_id: 'win-hist', event_seq: 3, occurred_at: '2026-12-30T00:00:03Z', event_type: 'delegation.opened' },
      { delegation_request_id: 'req-v2', mount_run_id: 'mr-v2', rendered_bytes: 600, copy_count: 1, reconciliation_ok: true, total_tokens: 100, run_id: 'win-hist', request_id: 'win-hist', event_seq: 4, occurred_at: '2026-12-30T00:00:04Z', event_type: 'mount.observed' },
      { delegation_request_id: 'req-v2', mount_run_id: 'mr-v2', rendered_bytes: 600, copy_count: 1, reconciliation_ok: true, total_tokens: 100, run_id: 'win-hist', request_id: 'win-hist', event_seq: 5, occurred_at: '2026-12-30T00:00:05Z', event_type: 'mount.observed' },
      { delegation_request_id: 'req-v2', final_state: 'delivered', independent_acceptance_id: 'ghost-adj', run_id: 'win-hist', request_id: 'win-hist', event_seq: 6, occurred_at: '2026-12-30T00:00:06Z', event_type: 'delegation.closed' },
    ];
    writeFileSync(path.join(histDir, 'events.jsonl'), `${histEvents.map((e) => JSON.stringify(e)).join('\n')}\n`, 'utf8');

    const rep = summarizeObservationWindow(histDir);
    assert.deepEqual(rep.version_mismatch_delegations, ['req-stale']);
    assert.equal(rep.denominator.total_delegations, 1);
    assert.equal(rep.denominator.independently_accepted_count, 0);
    assert.equal(rep.unverified_acceptance_claims.length, 1);
    assert.equal(rep.unverified_acceptance_claims[0].claimed_acceptance_id, 'ghost-adj');
    assert.equal(rep.machine_side_O.total_tokens, 100);
    assert.equal(rep.machine_side_O.duplicate_mount_observations_skipped, 1);
    assert.equal(traceDelegation(histDir, 'req-stale').version_matches_window, false);
    assert.throws(
      () => extractRegressionCandidate({ windowDir: histDir, requestId: 'req-stale', outPath: path.join(root, 'stale-cand.json') }),
      /pack-binding-mismatch/,
    );
    assert.equal(existsSync(path.join(root, 'stale-cand.json')), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
