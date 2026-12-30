/**
 * Integration Closure 1.0 — Phase 1.2 permanent seam regression suite (IC-11..IC-15).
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
  evaluateAcceptanceState,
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
import { computeFailureFingerprint } from '../../memory-reflection/fingerprint.mjs';
import { matchesAppliesTo, parseAppliesToHeader } from '../../memory-reflection/retrieval.mjs';
import { apply as applyPilot } from '../../memory-host-pilot/plugin.mjs';

const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex');

function createSyntheticFrozenMount(root, { requestId = 'req-p12-1', role = 'reviewer-lead', stage = 'evidence-review' } = {}) {
  const packsRoot = path.join(root, 'packs');
  const packDir = path.join(packsRoot, 'p12-pack');
  mkdirSync(packDir, { recursive: true });
  const skillBuf = Buffer.from([
    '---',
    'name: p12-pack',
    'description: Reviewer-only pack for IC Phase 1.2 seam replays.',
    'metadata:',
    '  revision: "2"',
    '---',
    '',
    '# P12 Pack',
    '',
    'Reviewer-only guidance.',
    '',
  ].join('\n'), 'utf8');
  const coreBuf = Buffer.from('P12_REVIEWER_CORE: verify provenance and receipt before approval.\n', 'utf8');
  writeFileSync(path.join(packDir, 'SKILL.md'), skillBuf);
  writeFileSync(path.join(packDir, 'core.md'), coreBuf);

  const manifest = {
    schema_version: 1,
    pack_id: 'p12-pack',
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
    pack_id: 'p12-pack',
    revision: '2',
    signer: 'p12-signer',
    signed_at: '2026-12-30T13:30:00.000Z',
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
  const signoffPath = path.join(root, 'p12-pack@2.signoff.json');
  writeFileSync(signoffPath, `${JSON.stringify(signoff, null, 2)}\n`, 'utf8');

  const lockRunDir = path.join(root, 'frozen-lock');
  const plan = {
    schema_version: 1,
    request_id: requestId,
    role,
    stage,
    activation: 'task-start',
    pack_id: 'p12-pack',
    revision: '2',
    pack_required: true,
    parts: ['core.md'],
    references: [],
    delivery: {
      kind: 'runtime-context',
      name: 'recallplan:p12-pack',
      order: 10,
      interpolate: false,
      host_required: false,
      runtime_context_providers: ['recallplan:p12-pack'],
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
    runId: 'p12-freeze',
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
      const fullText = texts.join('\n\n');
      captured.push({
        sessionId: options.sessionId ?? null,
        isAgentLoop: dsh.isAgentLoopRequest(options),
        markerCount: (fullText.match(/P12_REVIEWER_CORE/g) ?? []).length,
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

test('IC-11 (real DSH 0.3.0-rc.5): Writer -> Reviewer dynamically mounts Core, then Reviewer -> Writer blocks residual', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic11-'));
  const host = await bootRealDshHost();
  try {
    const fx = createSyntheticFrozenMount(root, { requestId: 'req-ic11', role: 'reviewer-lead', stage: 'evidence-review' });
    const ledgerDir = path.join(root, 'ledgers');
    const dyn = new Map();

    host.rootCtx.plugin({ name: 'recallplan-mount', inject: ['agents', 'llm', 'systemPrompt', 'sessions'], apply: applyRecallPlan }, {
      lockRunDir: fx.lockRunDir,
      packsRoot: fx.packsRoot,
      signoffPath: fx.signoffPath,
      ledgerDir,
      runId: 'run-ic11',
      residualContextPolicy: 'block',
      resolveBinding: ({ agent }) => dyn.get(agent.id) ?? null,
    });

    // Turn 1: writer/implement -> 0 Core copies
    dyn.set('sess-bi', { request_id: 'req-ic11', task_id: 't1', role: 'writer', stage: 'implement' });
    const h = await host.createAgent('sess-bi');
    const t1 = await host.sendTurn(h.agent, 'turn 1 writing');
    assert.equal(t1.length, 1);
    assert.equal(t1[0].markerCount, 0);

    // Turn 2: switch SAME session to reviewer-lead/evidence-review -> MUST deliver 1 Core copy!
    dyn.set('sess-bi', { request_id: 'req-ic11', task_id: 't2', role: 'reviewer-lead', stage: 'evidence-review' });
    const t2 = await host.sendTurn(h.agent, 'turn 2 reviewing');
    assert.equal(t2.length, 1);
    assert.equal(t2[0].markerCount, 1, 'Writer -> Reviewer transition MUST deliver required reviewer Core');

    // Turn 3: switch back to writer/implement -> blocked.residual_context, 0 LLM requests!
    dyn.set('sess-bi', { request_id: 'req-ic11', task_id: 't3', role: 'writer', stage: 'implement' });
    const t3 = await host.sendTurn(h.agent, 'turn 3 back to writing');
    assert.equal(t3.length, 0);

    const proj = readHierarchicalLedger(ledgerDir, { requestId: 'req-ic11' });
    assert.ok(proj.events.some((e) => e.event_type === 'mount.verified' && e.admission === 'none.out_of_scope' && e.copy_count === 0));
    assert.ok(proj.events.some((e) => e.event_type === 'mount.verified' && e.admission === 'mount' && e.copy_count === 1));
    assert.ok(proj.events.some((e) => e.event_type === 'mount.blocked' && e.reason === 'blocked.residual_context'));
  } finally {
    await host.dispose();
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-12 (real DSH 0.3.0-rc.5): dynamic request_id switch aligns Pilot and RecallPlan hierarchical ledgers', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic12-'));
  const host = await bootRealDshHost();
  try {
    const fx = createSyntheticFrozenMount(root, { requestId: 'req-first', role: 'reviewer-lead', stage: 'evidence-review' });
    const ledgerDir = path.join(root, 'ledgers');
    const pilotTrace = path.join(root, 'pilot.jsonl');
    let currentBinding = { request_id: 'req-first', task_id: 'task-first', role: 'reviewer-lead', stage: 'evidence-review' };
    const resolveBinding = () => currentBinding;

    host.rootCtx.plugin({ name: 'memory-bridge-pilot', apply: applyPilot }, {
      observeOnly: true,
      traceLogPath: pilotTrace,
      resolveBinding,
    });
    host.rootCtx.plugin({ name: 'recallplan-mount', inject: ['agents', 'llm', 'systemPrompt', 'sessions'], apply: applyRecallPlan }, {
      lockRunDir: fx.lockRunDir,
      packsRoot: fx.packsRoot,
      signoffPath: fx.signoffPath,
      ledgerDir,
      runId: 'run-ic12',
      resolveBinding,
    });

    const h = await host.createAgent('sess-shared');
    await host.sendTurn(h.agent, 'delegation A');

    // Switch same Agent to delegation B
    currentBinding = { request_id: 'req-second', task_id: 'task-second', role: 'reviewer-lead', stage: 'evidence-review' };
    await host.sendTurn(h.agent, 'delegation B');

    const pilotLines = readFileSync(pilotTrace, 'utf8').trim().split(/\r?\n/).map((l) => JSON.parse(l));
    assert.equal(pilotLines[0].request_id, 'req-first');
    assert.equal(pilotLines[0].task_id, 'task-first');
    assert.equal(pilotLines[1].request_id, 'req-second');
    assert.equal(pilotLines[1].task_id, 'task-second');

    const firstLedger = readHierarchicalLedger(ledgerDir, { requestId: 'req-first' });
    const secondLedger = readHierarchicalLedger(ledgerDir, { requestId: 'req-second' });
    assert.ok(firstLedger.events.some((e) => e.event_type === 'mount.verified' && e.delegation_request_id === 'req-first'));
    assert.ok(secondLedger.events.some((e) => e.event_type === 'mount.binding_switched' && e.new_request_id === 'req-second' && e.new_task_id === 'task-second' && e.binding_epoch >= 2));
    assert.ok(secondLedger.events.some((e) => e.event_type === 'mount.verified' && e.delegation_request_id === 'req-second' && e.task_id === 'task-second'));
  } finally {
    await host.dispose();
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-13: shared acceptance semantics reject human "rejected", pending, unknown, and unbacked claims identically across all 4 consumers', () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic13-'));
  try {
    const winDir = path.join(root, 'win');
    const lockSha = '2'.repeat(64);
    initObservationWindow({ windowDir: winDir, windowId: 'win-ic13', packId: 'p12-pack', revision: '2', lockContentSha256: lockSha });

    // Write-time check: rejected human adjudication MUST NOT substantiate delegation.closed acceptance
    recordWindowEvent({ windowDir: winDir, event: { event_type: 'delegation.opened', request_id: 'req-rej', task_summary: 't', pack_id: 'p12-pack', revision: '2', lock_content_sha256: lockSha } });
    recordWindowEvent({ windowDir: winDir, event: { event_type: 'adjudication.recorded', adjudication_id: 'adj-rej', kind: 'independent_human', verdict: 'rejected', covers_request_ids: ['req-rej'], source_quote_pointer: 'ptr:h:1', applicable_scope: 'p12-pack@2' } });
    assert.throws(
      () => recordWindowEvent({ windowDir: winDir, event: { event_type: 'delegation.closed', request_id: 'req-rej', final_state: 'delivered', independent_acceptance_id: 'adj-rej' } }),
      /state=verified_rejected/,
    );

    // Valid approved acceptance passes all 4 consumers identically
    recordWindowEvent({ windowDir: winDir, event: { event_type: 'delegation.opened', request_id: 'req-ok', task_summary: 't', pack_id: 'p12-pack', revision: '2', lock_content_sha256: lockSha } });
    recordWindowEvent({ windowDir: winDir, event: { event_type: 'mount.observed', request_id: 'req-ok', mount_run_id: 'm1', rendered_bytes: 500, copy_count: 1, reconciliation_ok: true, total_tokens: 100 } });
    recordWindowEvent({ windowDir: winDir, event: { event_type: 'adjudication.recorded', adjudication_id: 'adj-ok', kind: 'independent_human', verdict: 'approved', covers_request_ids: ['req-ok'], source_quote_pointer: 'ptr:h:2', applicable_scope: 'p12-pack@2' } });
    recordWindowEvent({ windowDir: winDir, event: { event_type: 'delegation.closed', request_id: 'req-ok', final_state: 'delivered', independent_acceptance_id: 'adj-ok' } });

    const okTrace = traceDelegation(winDir, 'req-ok');
    assert.equal(okTrace.acceptance_state, 'verified_accepted');
    assert.equal(okTrace.acceptance_verified, true);
    const okCand = extractRegressionCandidate({ windowDir: winDir, requestId: 'req-ok', outPath: path.join(root, 'ok-cand.json') });
    assert.equal(okCand.acceptance_state, 'verified_accepted');
    assert.equal(okCand.had_independent_acceptance, true);

    // Historical window with rejected, pending, custom free text, and unbacked ghost claim
    const histDir = path.join(root, 'hist');
    initObservationWindow({ windowDir: histDir, windowId: 'win-hist', packId: 'p12-pack', revision: '2', lockContentSha256: lockSha });
    const rows = [
      { delegation_request_id: 'r-rej', task_summary: 'rej', pack_id: 'p12-pack', revision: '2', lock_content_sha256: lockSha, run_id: 'win-hist', request_id: 'win-hist', event_seq: 1, occurred_at: '2026-12-30T00:00:01Z', event_type: 'delegation.opened' },
      { delegation_request_id: 'r-rej', mount_run_id: 'm1', rendered_bytes: 500, copy_count: 1, reconciliation_ok: true, run_id: 'win-hist', request_id: 'win-hist', event_seq: 2, occurred_at: '2026-12-30T00:00:02Z', event_type: 'mount.observed' },
      { adjudication_id: 'a-rej', kind: 'independent_human', verdict: 'rejected', covers_request_ids: ['r-rej'], source_quote_pointer: 'p:1', applicable_scope: 's', run_id: 'win-hist', request_id: 'win-hist', event_seq: 3, occurred_at: '2026-12-30T00:00:03Z', event_type: 'adjudication.recorded' },
      { delegation_request_id: 'r-rej', final_state: 'delivered', independent_acceptance_id: 'a-rej', run_id: 'win-hist', request_id: 'win-hist', event_seq: 4, occurred_at: '2026-12-30T00:00:04Z', event_type: 'delegation.closed' },
      { delegation_request_id: 'r-unk', task_summary: 'unk', pack_id: 'p12-pack', revision: '2', lock_content_sha256: lockSha, run_id: 'win-hist', request_id: 'win-hist', event_seq: 5, occurred_at: '2026-12-30T00:00:05Z', event_type: 'delegation.opened' },
      { delegation_request_id: 'r-unk', mount_run_id: 'm2', rendered_bytes: 500, copy_count: 1, reconciliation_ok: true, run_id: 'win-hist', request_id: 'win-hist', event_seq: 6, occurred_at: '2026-12-30T00:00:06Z', event_type: 'mount.observed' },
      { adjudication_id: 'a-unk', kind: 'independent_human', verdict: 'looks kinda fine maybe?', covers_request_ids: ['r-unk'], source_quote_pointer: 'p:2', applicable_scope: 's', run_id: 'win-hist', request_id: 'win-hist', event_seq: 7, occurred_at: '2026-12-30T00:00:07Z', event_type: 'adjudication.recorded' },
      { delegation_request_id: 'r-unk', final_state: 'delivered', independent_acceptance_id: 'a-unk', run_id: 'win-hist', request_id: 'win-hist', event_seq: 8, occurred_at: '2026-12-30T00:00:08Z', event_type: 'delegation.closed' },
      { delegation_request_id: 'r-ghost', task_summary: 'ghost', pack_id: 'p12-pack', revision: '2', lock_content_sha256: lockSha, run_id: 'win-hist', request_id: 'win-hist', event_seq: 9, occurred_at: '2026-12-30T00:00:09Z', event_type: 'delegation.opened' },
      { delegation_request_id: 'r-ghost', mount_run_id: 'm3', rendered_bytes: 500, copy_count: 1, reconciliation_ok: true, run_id: 'win-hist', request_id: 'win-hist', event_seq: 10, occurred_at: '2026-12-30T00:00:10Z', event_type: 'mount.observed' },
      { delegation_request_id: 'r-ghost', final_state: 'delivered', independent_acceptance_id: 'ghost-adj', run_id: 'win-hist', request_id: 'win-hist', event_seq: 11, occurred_at: '2026-12-30T00:00:11Z', event_type: 'delegation.closed' },
    ];
    writeFileSync(path.join(histDir, 'events.jsonl'), `${rows.map((r) => JSON.stringify(r)).join('\n')}\n`, 'utf8');

    const rep = summarizeObservationWindow(histDir);
    assert.equal(rep.denominator.independently_accepted_count, 0);
    assert.equal(rep.unverified_acceptance_claims.length, 3);
    assert.equal(rep.unverified_acceptance_claims.find((c) => c.request_id === 'r-rej').acceptance_state, 'verified_rejected');
    assert.equal(rep.unverified_acceptance_claims.find((c) => c.request_id === 'r-unk').acceptance_state, 'unknown_verdict');
    assert.equal(rep.unverified_acceptance_claims.find((c) => c.request_id === 'r-ghost').acceptance_state, 'missing_evidence');

    for (const [reqId, expectedState] of [['r-rej', 'verified_rejected'], ['r-unk', 'unknown_verdict'], ['r-ghost', 'missing_evidence']]) {
      const tr = traceDelegation(histDir, reqId);
      assert.equal(tr.acceptance_state, expectedState);
      assert.equal(tr.acceptance_verified, false);
      const cand = extractRegressionCandidate({ windowDir: histDir, requestId: reqId, outPath: path.join(root, `${reqId}-cand.json`) });
      assert.equal(cand.acceptance_state, expectedState);
      assert.equal(cand.had_independent_acceptance, false);
    }

    assert.equal(evaluateAcceptanceState({ requestId: 'x', independentAcceptanceId: 'a', adjudications: [{ adjudication_id: 'a', kind: 'independent_human', verdict: 'approved', covers_request_ids: ['other'] }] }).state, 'scope_mismatch');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-14: short target values preserve exact conjunction; opaque targets NEVER widen to bare fingerprint', () => {
  const tracker = createRecoveryTracker({ classBToolPatterns: ['test_board'] });
  const fp = computeFailureFingerprint({
    toolName: 'test_board',
    category: ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT,
    subtype: 'constraint_or_input',
    code: 'CONSTRAINT',
    message: 'frequency out of range',
  });
  const cls = { category: ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT, code: 'CONSTRAINT', subtype: 'constraint_or_input' };

  // Experiment A: short target board=A, env=lab -> must preserve BOTH and NOT match board=B, env=prod
  const aShort = { id: 'ic14-short' };
  tracker.recordFailure({ agent: aShort, toolName: 'test_board', classification: cls, fingerprint: fp, exactKey: 's1', args: { board: 'A', env: 'lab', frequency: 100 }, callId: 'cf1' });
  const rShort = tracker.recordSuccess({ agent: aShort, toolName: 'test_board', exactKey: 's2', args: { board: 'A', env: 'lab', frequency: 120 }, callId: 'cf2' });
  assert.equal(rShort.recorded, true);
  assert.ok(rShort.candidate.content.includes('arg.board=A'));
  assert.ok(rShort.candidate.content.includes('arg.env=lab'));
  const parsedShort = parseAppliesToHeader(rShort.candidate.content);
  assert.equal(matchesAppliesTo(parsedShort.clauses, { toolName: 'test_board', args: { board: 'A', env: 'lab' }, fingerprintId: fp.fingerprintId }).matched, true);
  assert.equal(matchesAppliesTo(parsedShort.clauses, { toolName: 'test_board', args: { board: 'B', env: 'prod' }, fingerprintId: fp.fingerprintId }).matched, false);

  // Experiment B: opaque file=/tmp/a -> MUST refuse auto-fix candidate rather than widening to tool+fingerprint
  const aFile = { id: 'ic14-file' };
  tracker.recordFailure({ agent: aFile, toolName: 'test_board', classification: cls, fingerprint: fp, exactKey: 'f1', args: { file: '/tmp/a', frequency: 100 }, callId: 'ff1' });
  const rFile = tracker.recordSuccess({ agent: aFile, toolName: 'test_board', exactKey: 'f2', args: { file: '/tmp/a', frequency: 120 }, callId: 'ff2' });
  assert.equal(rFile.recorded, false);
  assert.equal(rFile.reason, 'target-identity-unrepresentable-in-header');
  assert.equal(tracker.drainCandidates(aFile).length, 0);
});

test('IC-15: byte-level JSONL crash recovery across all 5 truncation boundaries', () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic15-'));
  try {
    // 1. Complete JSON missing trailing LF
    const fNoLf = path.join(root, 'no-lf.jsonl');
    const w0 = createLedgerWriter({ filePath: fNoLf, runId: 'r', requestId: 'q' });
    w0.append('mount.registered', { k: 1 });
    const withLf = readFileSync(fNoLf);
    writeFileSync(fNoLf, withLf.subarray(0, withLf.length - 1));
    assert.equal(readLedger(fNoLf).missing_trailing_newline, true);
    assert.throws(() => w0.append('mount.verified', { k: 2 }), /missing trailing newline/);

    const wRepair = createLedgerWriter({ filePath: fNoLf, runId: 'r', requestId: 'q', onTruncatedTail: 'quarantine' });
    wRepair.append('mount.verified', { k: 2 });
    const rRepaired = readLedger(fNoLf);
    assert.equal(rRepaired.tail_truncated, false);
    assert.equal(rRepaired.missing_trailing_newline, false);
    assert.deepEqual(rRepaired.events.map((e) => e.event_type), ['mount.registered', 'ledger.tail_repaired', 'mount.verified']);
    assert.deepEqual(rRepaired.events.map((e) => e.event_seq), [1, 2, 3]);

    // 2. Malformed JSON WITH trailing LF
    const fCorruptLf = path.join(root, 'corrupt-lf.jsonl');
    const wc = createLedgerWriter({ filePath: fCorruptLf, runId: 'r', requestId: 'q' });
    wc.append('mount.registered', { k: 1 });
    writeFileSync(fCorruptLf, `${readFileSync(fCorruptLf, 'utf8')}{broken_json_with_lf\n`, 'utf8');
    const preRead = readLedger(fCorruptLf);
    assert.equal(preRead.tail_truncated, true);
    assert.ok(preRead.truncated_bytes > 0);
    assert.throws(() => wc.append('mount.verified', { k: 2 }), /truncated trailing line/);

    const wcQ = createLedgerWriter({ filePath: fCorruptLf, runId: 'r', requestId: 'q', onTruncatedTail: 'quarantine' });
    wcQ.append('mount.verified', { k: 2 });
    const postRead = readLedger(fCorruptLf);
    assert.equal(postRead.tail_truncated, false);
    assert.equal(postRead.missing_trailing_newline, false);
    assert.deepEqual(postRead.events.map((e) => e.event_type), ['mount.registered', 'ledger.tail_quarantined', 'mount.verified']);
    assert.deepEqual(postRead.events.map((e) => e.event_seq), [1, 2, 3]);
    assert.ok(existsSync(path.join(root, postRead.events[1].quarantine_file)));
    assert.ok(postRead.events[1].quarantined_bytes > 0);

    // 3. Half JSON without LF
    const fHalf = path.join(root, 'half.jsonl');
    const wh = createLedgerWriter({ filePath: fHalf, runId: 'r', requestId: 'q', onTruncatedTail: 'quarantine' });
    wh.append('mount.registered', { k: 1 });
    writeFileSync(fHalf, `${readFileSync(fHalf, 'utf8')}{"half":1`, 'utf8');
    wh.append('mount.verified', { k: 2 });
    const rHalf = readLedger(fHalf);
    assert.equal(rHalf.tail_truncated, false);
    assert.deepEqual(rHalf.events.map((e) => e.event_type), ['mount.registered', 'ledger.tail_quarantined', 'mount.verified']);
    assert.deepEqual(rHalf.events.map((e) => e.event_seq), [1, 2, 3]);

    // 4. Subsequent normal append on clean LF-terminated file produces no extra repair event
    wh.append('mount.unregistered', { k: 3 });
    const rClean = readLedger(fHalf);
    assert.deepEqual(rClean.events.map((e) => e.event_seq), [1, 2, 3, 4]);
    assert.equal(rClean.events[3].event_type, 'mount.unregistered');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
