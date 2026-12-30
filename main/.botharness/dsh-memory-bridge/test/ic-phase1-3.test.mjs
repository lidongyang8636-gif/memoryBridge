/**
 * Integration Closure 1.0 — Phase 1.3 permanent seam regression suite (IC-16..IC-19).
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
  readObservationWindow,
  recordWindowEvent,
  summarizeObservationWindow,
  traceDelegation,
} from '../../memory-recallplan/index.mjs';

const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex');

function createSyntheticFrozenMount(root, { requestId = 'req-p13-1', role = 'reviewer-lead', stage = 'evidence-review' } = {}) {
  const packsRoot = path.join(root, 'packs');
  const packDir = path.join(packsRoot, 'p13-pack');
  mkdirSync(packDir, { recursive: true });
  const skillBuf = Buffer.from([
    '---',
    'name: p13-pack',
    'description: Reviewer-only pack for IC Phase 1.3 seam replays.',
    'metadata:',
    '  revision: "2"',
    '---',
    '',
    '# P13 Pack',
    '',
    'Reviewer-only guidance.',
    '',
  ].join('\n'), 'utf8');
  const coreBuf = Buffer.from('P13_REVIEWER_CORE: verify provenance and receipt before approval.\n', 'utf8');
  writeFileSync(path.join(packDir, 'SKILL.md'), skillBuf);
  writeFileSync(path.join(packDir, 'core.md'), coreBuf);

  const manifest = {
    schema_version: 1,
    pack_id: 'p13-pack',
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
    pack_id: 'p13-pack',
    revision: '2',
    signer: 'p13-signer',
    signed_at: '2026-12-30T15:00:00.000Z',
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
  const signoffPath = path.join(root, 'p13-pack@2.signoff.json');
  writeFileSync(signoffPath, `${JSON.stringify(signoff, null, 2)}\n`, 'utf8');

  const lockRunDir = path.join(root, 'frozen-lock');
  const plan = {
    schema_version: 1,
    request_id: requestId,
    role,
    stage,
    activation: 'task-start',
    pack_id: 'p13-pack',
    revision: '2',
    pack_required: true,
    parts: ['core.md'],
    references: [],
    delivery: {
      kind: 'runtime-context',
      name: 'recallplan:p13-pack',
      order: 10,
      interpolate: false,
      host_required: false,
      runtime_context_providers: ['recallplan:p13-pack'],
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
    runId: 'p13-freeze',
    requestId,
    outDir: lockRunDir,
    verifyHostFrame: true,
  });
  assert.equal(frozen.status, 'locked');
  return { packsRoot, signoffPath, lockRunDir, lockHash: frozen.lock_content_sha256 };
}

async function bootRealDshHost({ includeRuntimeContext = true } = {}) {
  const dsh = await loadDshRuntime();
  const rootCtx = new dsh.Context();
  const fibers = [
    rootCtx.plugin(dsh.SessionStore),
    rootCtx.plugin(dsh.PersistedSessionDataPlugin),
    rootCtx.plugin(dsh.SessionProjectionRegistry),
    rootCtx.plugin(dsh.SystemPrompt, {
      includeHarnessIdentity: false,
      includeRuntimeContext,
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
        markerCount: (fullText.match(/P13_REVIEWER_CORE/g) ?? []).length,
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

test('IC-16: R5 delegation.closed correction OCC & replay prevent resurrecting superseded decisions', () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic16-'));
  try {
    const winDir = path.join(root, 'win');
    const lockSha = '2'.repeat(64);
    initObservationWindow({ windowDir: winDir, windowId: 'win-ic16', packId: 'p13-pack', revision: '2', lockContentSha256: lockSha });

    recordWindowEvent({
      windowDir: winDir,
      event: { event_type: 'delegation.opened', request_id: 'req-occ', task_summary: 'occ test', pack_id: 'p13-pack', revision: '2', lock_content_sha256: lockSha },
    });
    recordWindowEvent({
      windowDir: winDir,
      event: { event_type: 'mount.observed', request_id: 'req-occ', mount_run_id: 'm1', rendered_bytes: 500, copy_count: 1, reconciliation_ok: true, total_tokens: 100 },
    });
    recordWindowEvent({
      windowDir: winDir,
      event: { event_type: 'adjudication.recorded', adjudication_id: 'adj-ok', kind: 'independent_human', verdict: 'approved', covers_request_ids: ['req-occ'], source_quote_pointer: 'ptr:h:1', applicable_scope: 'p13-pack@2' },
    });

    const close1 = recordWindowEvent({
      windowDir: winDir,
      event: { event_type: 'delegation.closed', request_id: 'req-occ', final_state: 'pending' },
    });

    const corr2 = recordWindowEvent({
      windowDir: winDir,
      event: {
        event_type: 'delegation.closed',
        request_id: 'req-occ',
        final_state: 'delivered',
        independent_acceptance_id: 'adj-ok',
        correction_reference: 'review-2',
        operation_id: 'op-close-2',
        expected_previous_event_id: close1.event_id,
      },
    });
    assert.equal(corr2.supersedes_event_id, close1.event_id);

    recordWindowEvent({
      windowDir: winDir,
      event: { event_type: 'adjudication.recorded', adjudication_id: 'adj-ov', kind: 'independent_human', verdict: 'overturned', covers_request_ids: ['req-occ'], source_quote_pointer: 'ptr:h:2', applicable_scope: 'p13-pack@2' },
    });

    const corr3 = recordWindowEvent({
      windowDir: winDir,
      event: {
        event_type: 'delegation.closed',
        request_id: 'req-occ',
        final_state: 'cancelled',
        correction_reference: 'review-3',
        operation_id: 'op-close-3',
        expected_previous_event_id: corr2.event_id,
      },
    });
    assert.equal(corr3.supersedes_event_id, corr2.event_id);

    const countBeforeReplay = readObservationWindow(winDir).events.length;

    // Replay old correction WITH operation_id -> idempotent replay, ZERO new events, stays cancelled
    const replayWithOp = recordWindowEvent({
      windowDir: winDir,
      event: {
        event_type: 'delegation.closed',
        request_id: 'req-occ',
        final_state: 'delivered',
        independent_acceptance_id: 'adj-ok',
        correction_reference: 'review-2',
        operation_id: 'op-close-2',
        expected_previous_event_id: close1.event_id,
      },
    });
    assert.equal(replayWithOp.idempotent_replay, true);
    assert.equal(replayWithOp.event_id, corr2.event_id);

    // Replay old correction WITHOUT operation_id -> still matched by correction_reference, ZERO new events
    const replayNoOp = recordWindowEvent({
      windowDir: winDir,
      event: {
        event_type: 'delegation.closed',
        request_id: 'req-occ',
        final_state: 'delivered',
        independent_acceptance_id: 'adj-ok',
        correction_reference: 'review-2',
      },
    });
    assert.equal(replayNoOp.idempotent_replay, true);
    assert.equal(replayNoOp.event_id, corr2.event_id);

    assert.equal(readObservationWindow(winDir).events.length, countBeforeReplay);

    // Report, trace, and candidate MUST all agree final_state=cancelled and accepted=false
    const rep = summarizeObservationWindow(winDir);
    assert.equal(rep.denominator.total_delegations, 1);
    assert.equal(rep.denominator.by_final_state.cancelled, 1);
    assert.equal(rep.denominator.by_final_state.delivered, 0);
    assert.equal(rep.denominator.independently_accepted_count, 0);

    const tr = traceDelegation(winDir, 'req-occ');
    assert.equal(tr.final_state, 'cancelled');
    assert.equal(tr.acceptance_verified, false);

    const cand = extractRegressionCandidate({ windowDir: winDir, requestId: 'req-occ', outPath: path.join(root, 'cand.json') });
    assert.equal(cand.final_state, 'cancelled');
    assert.equal(cand.had_independent_acceptance, false);

    // Stale expected_previous_event_id on a brand-new correction -> MUST throw
    assert.throws(
      () => recordWindowEvent({
        windowDir: winDir,
        event: {
          event_type: 'delegation.closed',
          request_id: 'req-occ',
          final_state: 'reworked',
          correction_reference: 'review-4',
          operation_id: 'op-close-4',
          expected_previous_event_id: corr2.event_id,
        },
      }),
      /stale expected_previous_event_id/,
    );

    // Conflicting payload for same operation_id -> MUST throw
    assert.throws(
      () => recordWindowEvent({
        windowDir: winDir,
        event: {
          event_type: 'delegation.closed',
          request_id: 'req-occ',
          final_state: 'reworked',
          correction_reference: 'review-2',
          operation_id: 'op-close-2',
          expected_previous_event_id: close1.event_id,
        },
      }),
      /operation_id conflict/,
    );

    // Conflicting payload for same correction_reference -> MUST throw
    assert.throws(
      () => recordWindowEvent({
        windowDir: winDir,
        event: {
          event_type: 'delegation.closed',
          request_id: 'req-occ',
          final_state: 'reworked',
          correction_reference: 'review-2',
        },
      }),
      /correction_reference conflict/,
    );

    // requireOcc: true rejects superseding without operation_id / expected_previous_event_id
    assert.throws(
      () => recordWindowEvent({
        windowDir: winDir,
        requireOcc: true,
        event: {
          event_type: 'delegation.closed',
          request_id: 'req-occ',
          final_state: 'reworked',
          correction_reference: 'review-5',
        },
      }),
      /requireOcc=true/,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-17 (real DSH 0.3.0-rc.5): required pack blocked when host suppresses optional runtime-context (0 LLM calls)', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic17-'));
  const hostA = await bootRealDshHost({ includeRuntimeContext: true });
  const hostB = await bootRealDshHost({ includeRuntimeContext: false });
  try {
    const fx = createSyntheticFrozenMount(root, { requestId: 'req-ic17', role: 'reviewer-lead', stage: 'evidence-review' });

    // Case A & B on hostA (includeRuntimeContext: true + dynamic suppressRuntimeContext)
    const ledgerDirA = path.join(root, 'ledgers-a');
    hostA.rootCtx.plugin({ name: 'recallplan-mount', inject: ['agents', 'llm', 'systemPrompt', 'sessions'], apply: applyRecallPlan }, {
      lockRunDir: fx.lockRunDir,
      packsRoot: fx.packsRoot,
      signoffPath: fx.signoffPath,
      ledgerDir: ledgerDirA,
      runId: 'run-ic17-a',
      expectedRole: 'reviewer-lead',
      expectedStage: 'evidence-review',
    });

    // Case A: suppressed before Turn 1 -> 0 LLM calls, NO evidence_mismatch; lift suppression -> Turn 2 delivers 1 copy
    const hA = await hostA.createAgent('sess-ic17-a');
    const disposeSuppressA = hA.agent.ctx.systemPrompt.suppressRuntimeContext();
    const tA1 = await hostA.sendTurn(hA.agent, 'suppressed turn 1');
    assert.equal(tA1.length, 0, 'Suppressed required pack before Turn 1 MUST spend 0 LLM calls');

    const projA1 = readHierarchicalLedger(ledgerDirA, { requestId: 'req-ic17' });
    assert.ok(projA1.events.some((e) => e.event_type === 'mount.blocked' && e.reason === 'blocked.required_pack_not_delivered'));
    assert.equal(projA1.events.some((e) => e.event_type === 'mount.evidence_mismatch'), false);

    disposeSuppressA();
    const tA2 = await hostA.sendTurn(hA.agent, 'unsuppressed turn 2');
    assert.equal(tA2.length, 1, 'After suppression lifted, Turn 2 MUST succeed');
    assert.equal(tA2[0].markerCount, 1);

    // Case B: mid-session suppression after Turn 1 succeeded -> Turn 2 blocked with cleared surface, 0 LLM calls
    const disposeSuppressB = hA.agent.ctx.systemPrompt.suppressRuntimeContext();
    const tA3 = await hostA.sendTurn(hA.agent, 'mid-session suppressed turn 3');
    assert.equal(tA3.length, 0, 'Mid-session suppression of required pack MUST spend 0 LLM calls');
    disposeSuppressB();

    const projA3 = readHierarchicalLedger(ledgerDirA, { requestId: 'req-ic17' });
    assert.ok(projA3.events.some((e) => e.event_type === 'mount.verified' && e.copy_count === 1));
    assert.ok(projA3.events.some((e) => e.event_type === 'mount.blocked' && e.reason === 'blocked.required_pack_not_delivered' && e.surface_state === 'cleared'));

    // Case C: host boots with global includeRuntimeContext: false -> 0 LLM calls
    const ledgerDirB = path.join(root, 'ledgers-b');
    hostB.rootCtx.plugin({ name: 'recallplan-mount', inject: ['agents', 'llm', 'systemPrompt', 'sessions'], apply: applyRecallPlan }, {
      lockRunDir: fx.lockRunDir,
      packsRoot: fx.packsRoot,
      signoffPath: fx.signoffPath,
      ledgerDir: ledgerDirB,
      runId: 'run-ic17-b',
      expectedRole: 'reviewer-lead',
      expectedStage: 'evidence-review',
    });

    const hB = await hostB.createAgent('sess-ic17-b');
    const tB1 = await hostB.sendTurn(hB.agent, 'global suppressed turn 1');
    assert.equal(tB1.length, 0, 'Global includeRuntimeContext=false MUST block required pack with 0 LLM calls');

    const projB = readHierarchicalLedger(ledgerDirB, { requestId: 'req-ic17' });
    assert.ok(projB.events.some((e) => e.event_type === 'mount.blocked' && e.reason === 'blocked.required_pack_not_delivered'));
    assert.equal(projB.events.some((e) => e.event_type === 'mount.evidence_mismatch'), false);
  } finally {
    await hostA.dispose();
    await hostB.dispose();
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-18: unified ledger transaction handles R5 missing-LF, corrupt-LF, and ledger trailing blank lines', () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic18-'));
  try {
    const lockSha = '2'.repeat(64);

    // 1. R5 events.jsonl missing trailing LF
    const wNoLf = path.join(root, 'r5-nolf');
    initObservationWindow({ windowDir: wNoLf, windowId: 'win-nolf', packId: 'p13-pack', revision: '2', lockContentSha256: lockSha });
    recordWindowEvent({
      windowDir: wNoLf,
      event: { event_type: 'delegation.opened', request_id: 'req-1', task_summary: 't', pack_id: 'p13-pack', revision: '2', lock_content_sha256: lockSha },
    });
    const evPathNoLf = path.join(wNoLf, 'events.jsonl');
    const bufNoLf = readFileSync(evPathNoLf);
    writeFileSync(evPathNoLf, bufNoLf.subarray(0, bufNoLf.length - 1));

    assert.throws(() => readObservationWindow(wNoLf), /missing trailing newline/);
    assert.throws(
      () => recordWindowEvent({
        windowDir: wNoLf,
        event: { event_type: 'mount.observed', request_id: 'req-1', mount_run_id: 'm1', rendered_bytes: 100, copy_count: 1, reconciliation_ok: true },
      }),
      /missing trailing newline/,
    );
    const repaired = recordWindowEvent({
      windowDir: wNoLf,
      onTruncatedTail: 'quarantine',
      event: { event_type: 'mount.observed', request_id: 'req-1', mount_run_id: 'm1', rendered_bytes: 100, copy_count: 1, reconciliation_ok: true },
    });
    assert.equal(repaired.event_seq, 3);
    const readNoLf = readObservationWindow(wNoLf);
    assert.deepEqual(readNoLf.events.map((e) => e.event_type), ['delegation.opened', 'ledger.tail_repaired', 'mount.observed']);
    assert.equal(summarizeObservationWindow(wNoLf).denominator.total_delegations, 1);

    // 2. R5 events.jsonl with malformed trailing JSON + LF
    const wCorrupt = path.join(root, 'r5-corrupt');
    initObservationWindow({ windowDir: wCorrupt, windowId: 'win-corrupt', packId: 'p13-pack', revision: '2', lockContentSha256: lockSha });
    recordWindowEvent({
      windowDir: wCorrupt,
      event: { event_type: 'delegation.opened', request_id: 'req-2', task_summary: 't', pack_id: 'p13-pack', revision: '2', lock_content_sha256: lockSha },
    });
    const evPathCorrupt = path.join(wCorrupt, 'events.jsonl');
    writeFileSync(evPathCorrupt, `${readFileSync(evPathCorrupt, 'utf8')}{broken_r5_tail\n`, 'utf8');

    assert.throws(() => readObservationWindow(wCorrupt), /truncated tail/);
    assert.throws(
      () => recordWindowEvent({
        windowDir: wCorrupt,
        event: { event_type: 'mount.observed', request_id: 'req-2', mount_run_id: 'm2', rendered_bytes: 100, copy_count: 1, reconciliation_ok: true },
      }),
      /truncated trailing line/,
    );
    recordWindowEvent({
      windowDir: wCorrupt,
      onTruncatedTail: 'quarantine',
      event: { event_type: 'mount.observed', request_id: 'req-2', mount_run_id: 'm2', rendered_bytes: 100, copy_count: 1, reconciliation_ok: true },
    });
    const readCorrupt = readObservationWindow(wCorrupt);
    assert.deepEqual(readCorrupt.events.map((e) => e.event_type), ['delegation.opened', 'ledger.tail_quarantined', 'mount.observed']);
    assert.ok(existsSync(path.join(wCorrupt, readCorrupt.events[1].quarantine_file)));

    // 3. ledger.mjs trailing blank lines (\n\n and \n\r\n)
    for (const [label, suffix] of [['lf', '\n'], ['crlf', '\r\n']]) {
      const fBlank = path.join(root, `blank-${label}.jsonl`);
      const wReject = createLedgerWriter({ filePath: fBlank, runId: 'r', requestId: 'q' });
      wReject.append('mount.registered', { step: 1 });
      const cleanBuf = readFileSync(fBlank);
      writeFileSync(fBlank, Buffer.concat([cleanBuf, Buffer.from(suffix, 'utf8')]));

      const pre = readLedger(fBlank);
      assert.equal(pre.has_trailing_blank_line, true);
      assert.equal(pre.trailing_blank_bytes, suffix.length);
      assert.equal(pre.clean_prefix_bytes, cleanBuf.length);
      assert.throws(() => wReject.append('mount.verified', { step: 2 }), /trailing blank line/);

      const wRepair = createLedgerWriter({ filePath: fBlank, runId: 'r', requestId: 'q', onTruncatedTail: 'quarantine' });
      wRepair.append('mount.verified', { step: 2 });
      const post = readLedger(fBlank);
      assert.equal(post.has_trailing_blank_line, false);
      assert.equal(post.trailing_blank_bytes, 0);
      assert.deepEqual(post.events.map((e) => e.event_type), ['mount.registered', 'ledger.tail_repaired', 'mount.verified']);
      assert.deepEqual(post.events.map((e) => e.event_seq), [1, 2, 3]);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-19 (real DSH 0.3.0-rc.5): dynamic actor, contract_revision, activation_epoch, and operation_id handoff with explicit clear', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic19-'));
  const host = await bootRealDshHost({ includeRuntimeContext: true });
  try {
    const fx = createSyntheticFrozenMount(root, { requestId: 'req-id', role: 'reviewer-lead', stage: 'evidence-review' });
    const ledgerDir = path.join(root, 'ledgers');
    let currentBinding = {
      request_id: 'req-id',
      task_id: 'task-id',
      role: 'reviewer-lead',
      stage: 'evidence-review',
      actor: 'alice',
      contract_revision: 'rev-1',
      activation_epoch: 1,
    };

    host.rootCtx.plugin({ name: 'recallplan-mount', inject: ['agents', 'llm', 'systemPrompt', 'sessions'], apply: applyRecallPlan }, {
      lockRunDir: fx.lockRunDir,
      packsRoot: fx.packsRoot,
      signoffPath: fx.signoffPath,
      ledgerDir,
      runId: 'run-ic19',
      resolveBinding: () => currentBinding,
    });

    // Turn 1: alice, rev-1, epoch 1
    const h = await host.createAgent('sess-ic19');
    const t1 = await host.sendTurn(h.agent, 'turn 1 alice');
    assert.equal(t1.length, 1);

    // Turn 2: actor alice -> bob
    currentBinding = { ...currentBinding, actor: 'bob' };
    const t2 = await host.sendTurn(h.agent, 'turn 2 bob');
    assert.equal(t2.length, 1);

    // Turn 3: contract_revision rev-1 -> rev-2, activation_epoch 1 -> 2 (must recompute operation_id)
    currentBinding = { ...currentBinding, contract_revision: 'rev-2', activation_epoch: 2 };
    const t3 = await host.sendTurn(h.agent, 'turn 3 rev2 epoch2');
    assert.equal(t3.length, 1);

    // Turn 4: omit actor and contract_revision -> MUST explicitly clear to null (zero stale carry-over!)
    currentBinding = {
      request_id: 'req-id',
      task_id: 'task-id',
      role: 'reviewer-lead',
      stage: 'evidence-review',
      activation_epoch: 2,
    };
    const t4 = await host.sendTurn(h.agent, 'turn 4 cleared');
    assert.equal(t4.length, 1);

    const proj = readHierarchicalLedger(ledgerDir, { requestId: 'req-id' });
    const switched = proj.events.filter((e) => e.event_type === 'mount.binding_switched');
    const verified = proj.events.filter((e) => e.event_type === 'mount.verified');
    assert.equal(switched.length, 3);
    assert.equal(verified.length, 4);

    // Turn 1 verified
    assert.equal(verified[0].actor, 'alice');
    assert.equal(verified[0].contract_revision, 'rev-1');
    assert.equal(verified[0].activation_epoch, 1);
    const opId1 = verified[0].operation_id;

    // Turn 2 switch: alice -> bob
    assert.equal(switched[0].previous_actor, 'alice');
    assert.equal(switched[0].new_actor, 'bob');
    assert.equal(switched[0].binding_epoch, 2);
    assert.equal(verified[1].actor, 'bob');
    assert.equal(verified[1].operation_id, opId1);

    // Turn 3 switch: rev-1 -> rev-2, epoch 1 -> 2, new operation_id
    assert.equal(switched[1].previous_contract_revision, 'rev-1');
    assert.equal(switched[1].new_contract_revision, 'rev-2');
    assert.equal(switched[1].previous_activation_epoch, 1);
    assert.equal(switched[1].new_activation_epoch, 2);
    assert.notEqual(switched[1].new_operation_id, switched[1].previous_operation_id);
    assert.equal(verified[2].contract_revision, 'rev-2');
    assert.equal(verified[2].activation_epoch, 2);
    assert.equal(verified[2].operation_id, switched[1].new_operation_id);

    // Turn 4 switch: explicit clear of actor and contract_revision
    assert.equal(switched[2].previous_actor, 'bob');
    assert.equal(switched[2].new_actor, null);
    assert.equal(switched[2].previous_contract_revision, 'rev-2');
    assert.equal(switched[2].new_contract_revision, null);
    assert.equal(verified[3].actor, undefined);
    assert.equal(verified[3].contract_revision, undefined);
    assert.equal(verified[3].activation_epoch, 2);
    assert.equal(verified[3].operation_id, switched[1].new_operation_id);
  } finally {
    await host.dispose();
    rmSync(root, { recursive: true, force: true });
  }
});
