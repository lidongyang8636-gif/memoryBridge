/**
 * Integration Closure 1.0 — Phase 1 deterministic 0-LLM regression suite (IC-01..IC-06).
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  apply as applyRecallPlan,
  createLedgerWriter,
  freezeMountPlan,
  initObservationWindow,
  readHierarchicalLedger,
  readLedger,
  readObservationWindow,
  recordWindowEvent,
  extractRegressionCandidate,
  summarizeObservationWindow,
  traceDelegation,
} from '../../memory-recallplan/index.mjs';
import { ERROR_CATEGORIES } from '../../memory-reflection/classifier.mjs';
import { EVIDENCE_TIERS, createRecoveryTracker } from '../../memory-reflection/distill.mjs';
import { createReflectionController } from '../../memory-reflection/plugin.mjs';
import { apply as applyPilot } from '../../memory-host-pilot/plugin.mjs';
import { apply as applyCapture } from '../../memory-host-pilot/capture-plugin.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RECALLPLAN_WINDOW_URL = pathToFileURL(path.resolve(HERE, '../../memory-recallplan/r5/window.mjs')).href;
const LEDGER_URL = pathToFileURL(path.resolve(HERE, '../../memory-recallplan/ledger.mjs')).href;
const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex');

function createSyntheticFrozenMount(root, { requestId = 'req-ic-001', role = 'reviewer-lead', stage = 'evidence-review' } = {}) {
  const packsRoot = path.join(root, 'packs');
  const packDir = path.join(packsRoot, 'ic-pack');
  mkdirSync(packDir, { recursive: true });
  const skillBuf = Buffer.from([
    '---',
    'name: ic-pack',
    'description: Synthetic pack for Integration Closure Phase 1.',
    'metadata:',
    '  revision: "2"',
    '---',
    '',
    '# IC Pack',
    '',
    'Domain reference for reviewer-lead only.',
    '',
  ].join('\n'), 'utf8');
  const coreBuf = Buffer.from('Reviewer rule: verify provenance and receipt before approval.\n', 'utf8');
  writeFileSync(path.join(packDir, 'SKILL.md'), skillBuf);
  writeFileSync(path.join(packDir, 'core.md'), coreBuf);

  const manifest = {
    schema_version: 1,
    pack_id: 'ic-pack',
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
    pack_id: 'ic-pack',
    revision: '2',
    signer: 'ic-signer',
    signed_at: '2026-12-30T12:00:00.000Z',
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
  const signoffPath = path.join(root, 'ic-pack@2.signoff.json');
  writeFileSync(signoffPath, `${JSON.stringify(signoff, null, 2)}\n`, 'utf8');

  const lockRunDir = path.join(root, 'frozen-lock');
  const plan = {
    schema_version: 1,
    request_id: requestId,
    role,
    stage,
    activation: 'task-start',
    pack_id: 'ic-pack',
    revision: '2',
    pack_required: true,
    parts: ['core.md'],
    references: [],
    delivery: {
      kind: 'runtime-context',
      name: 'recallplan:ic-pack',
      order: 10,
      interpolate: false,
      host_required: false,
      runtime_context_providers: ['recallplan:ic-pack'],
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
    runId: 'ic-freeze-run',
    requestId,
    outDir: lockRunDir,
    verifyHostFrame: true,
  });
  assert.equal(frozen.status, 'locked');
  return { packsRoot, signoffPath, lockRunDir, lockHash: frozen.lock_content_sha256 };
}

function makeMockHost() {
  const listeners = new Map();
  const cleanups = [];
  const ctx = {
    on(event, fn) {
      if (!listeners.has(event)) listeners.set(event, []);
      listeners.get(event).push(fn);
      return () => {
        const list = listeners.get(event);
        if (!list) return;
        const idx = list.indexOf(fn);
        if (idx >= 0) list.splice(idx, 1);
      };
    },
    effect(fn) {
      const dispose = fn();
      if (typeof dispose === 'function') cleanups.push(dispose);
    },
    async emitSerial(event, payload) {
      for (const fn of listeners.get(event) ?? []) {
        await fn(payload);
      }
    },
    dispose() {
      while (cleanups.length > 0) cleanups.pop()();
    },
  };
  return ctx;
}

function makeMockAgent(id) {
  const contextEntries = [];
  const agentListeners = new Map();
  return {
    id,
    contextEntries,
    session: {
      id,
      seq: 0,
      header: { id },
      surface: { nodes: [] },
      eventAt: () => null,
      snapshotEvents: () => [],
    },
    ctx: {
      systemPrompt: {
        context(entry) {
          contextEntries.push(entry);
          return () => {
            const idx = contextEntries.indexOf(entry);
            if (idx >= 0) contextEntries.splice(idx, 1);
          };
        },
      },
      on(event, fn) {
        if (!agentListeners.has(event)) agentListeners.set(event, []);
        agentListeners.get(event).push(fn);
        return () => {};
      },
    },
  };
}

test('IC-01 & IC-02 & IC-03: unified request_id, hierarchical + shared multi-agent ledgers, and per-agent role/stage admission', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic01-03-'));
  try {
    const fx = createSyntheticFrozenMount(root, {
      requestId: 'req-human-origin-42',
      role: 'reviewer-lead',
      stage: 'evidence-review',
    });

    // Mode A: hierarchical ledgerDir + per-agent bindings (reviewer mounts, writer gets legal none)
    const ledgerDir = path.join(root, 'ledgers');
    const hostA = makeMockHost();
    applyRecallPlan(hostA, {
      lockRunDir: fx.lockRunDir,
      packsRoot: fx.packsRoot,
      signoffPath: fx.signoffPath,
      ledgerDir,
      runId: 'run-multi-01',
      bindingsByAgentId: {
        'agent-reviewer': {
          request_id: 'req-human-origin-42',
          task_id: 'task-rev',
          actor: 'alice',
          role: 'reviewer-lead',
          stage: 'evidence-review',
        },
        'agent-writer': {
          request_id: 'req-human-origin-42',
          task_id: 'task-write',
          actor: 'bob',
          role: 'writer',
          stage: 'implement',
        },
      },
    });

    const agentReviewer = makeMockAgent('agent-reviewer');
    const agentWriter = makeMockAgent('agent-writer');
    await hostA.emitSerial('agent/created', { agent: agentReviewer, source: 'new' });
    await hostA.emitSerial('agent/created', { agent: agentWriter, source: 'new' });

    assert.equal(agentReviewer.contextEntries.length, 1, 'reviewer-lead must receive 1 Core mount');
    assert.equal(agentWriter.contextEntries.length, 0, 'writer must receive 0 Core copies (legal none)');

    await hostA.emitSerial('agent/disposed', { agent: agentReviewer });
    await hostA.emitSerial('agent/disposed', { agent: agentWriter });
    hostA.dispose();

    const projected = readHierarchicalLedger(ledgerDir, { requestId: 'req-human-origin-42' });
    assert.equal(projected.files_read, 2);
    assert.ok(projected.events.every((e) => e.request_id === 'req-human-origin-42'));
    assert.ok(projected.events.every((e) => /^evt_[a-f0-9]{24}$/.test(e.event_id)));
    assert.ok(projected.events.some((e) => e.agent_id === 'agent-reviewer' && e.event_type === 'mount.registered'));
    assert.ok(projected.events.some((e) => e.agent_id === 'agent-writer' && e.event_type === 'mount.skipped_unmatched_role' && e.admission === 'none.out_of_scope' && e.copy_count === 0));

    // Mode B: legacy single ledgerPath with sequential multi-agent writes stays strictly monotonic
    // AND automatically inherits request_id from mount.run.json ("req-human-origin-42")
    const legacyLedgerPath = path.join(root, 'legacy-events.jsonl');
    const hostB = makeMockHost();
    applyRecallPlan(hostB, {
      lockRunDir: fx.lockRunDir,
      packsRoot: fx.packsRoot,
      signoffPath: fx.signoffPath,
      ledgerPath: legacyLedgerPath,
      runId: 'run-legacy-01',
    });
    const a1 = makeMockAgent('legacy-a');
    const a2 = makeMockAgent('legacy-b');
    await hostB.emitSerial('agent/created', { agent: a1, source: 'new' });
    await hostB.emitSerial('agent/created', { agent: a2, source: 'new' });
    await hostB.emitSerial('agent/disposed', { agent: a1 });
    await hostB.emitSerial('agent/disposed', { agent: a2 });
    hostB.dispose();

    const leg = readLedger(legacyLedgerPath);
    assert.equal(leg.tail_truncated, false);
    assert.equal(leg.request_id, 'req-human-origin-42', 'legacy ledger must inherit mount.run.json request_id');
    assert.ok(leg.events.length >= 4);
    for (let i = 1; i < leg.events.length; i += 1) {
      assert.ok(leg.events[i].event_seq > leg.events[i - 1].event_seq);
    }

    // Concurrent multi-worker appends to the SAME ledger file stay strictly monotonic
    const concLedger = path.join(root, 'concurrent-events.jsonl');
    await Promise.all(Array.from({ length: 6 }, (_, i) => new Promise((resolve, reject) => {
      const code = `
        import { createLedgerWriter } from ${JSON.stringify(LEDGER_URL)};
        const w = createLedgerWriter({ filePath: ${JSON.stringify(concLedger)}, runId: 'conc-run', requestId: 'req-conc' });
        w.append('mount.observed', { worker: ${i} });
      `;
      const p = spawn(process.execPath, ['--input-type=module', '-e', code], { windowsHide: true });
      let stderr = '';
      p.stderr.on('data', (d) => { stderr += d; });
      p.on('close', (codeExit) => (codeExit === 0 ? resolve() : reject(new Error(stderr || `exit ${codeExit}`))));
    })));
    const concParsed = readLedger(concLedger);
    assert.equal(concParsed.events.length, 6);
    assert.deepEqual(concParsed.events.map((e) => e.event_seq), [1, 2, 3, 4, 5, 6]);

    // Optional unified request_id / task_id accepted by Reflection & Capture & Pilot config
    const reflEvents = [];
    const refl = createReflectionController({
      requestId: 'req-human-origin-42',
      taskId: 'task-rev',
      onObservation: (rec) => reflEvents.push(rec),
    });
    refl.handleToolResult({ callId: 'c1', name: 'read_file' }, { isError: false });
    assert.equal(reflEvents[0].request_id, 'req-human-origin-42');
    assert.equal(reflEvents[0].task_id, 'task-rev');

    const pilotTracePath = path.join(root, 'pilot.jsonl');
    const pilotHost = makeMockHost();
    const pilotCfg = {
      observeOnly: true,
      traceLogPath: pilotTracePath,
      requestId: 'req-human-origin-42',
      taskId: 'task-rev',
    };
    const pilotHandlers = [];
    applyPilot({
      on(ev, fn) {
        if (ev === 'agent/pre-step') pilotHandlers.push(fn);
      },
    }, pilotCfg);
    assert.equal(pilotHandlers.length, 1);
    await pilotHandlers[0](
      { agent: { id: 'pilot-sess-1', session: { id: 'pilot-sess-1', header: { id: 'pilot-sess-1' }, surface: { nodes: [] }, snapshotEvents: () => [] } }, turn: 1, step: 1 },
      async () => ({ kind: 'enter', messages: [{ role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'check' }] }] }),
    );
    const pilotLine = JSON.parse(readFileSync(pilotTracePath, 'utf8').trim().split(/\r?\n/)[0]);
    assert.equal(pilotLine.request_id, 'req-human-origin-42');
    assert.equal(pilotLine.task_id, 'task-rev');
    const capTrace = path.join(root, 'cap-trace.jsonl');
    const capHost = makeMockHost();
    let capHandle = null;
    applyCapture(capHost, {
      stateDir: path.join(root, 'cap-state'),
      traceLogPath: capTrace,
      requestId: 'req-human-origin-42',
      taskId: 'task-rev',
      onReady: (h) => { capHandle = h; },
    });
    await capHost.emitSerial('session/event', {
      session: { id: 'sess-ic', snapshotEvents: () => [] },
      event: { seq: 1, type: 'user/message', data: { content: [{ type: 'text', text: 'hello' }] } },
    });
    await capHandle.drain();
    const capLine = JSON.parse(readFileSync(capTrace, 'utf8').trim().split(/\r?\n/)[0]);
    assert.equal(capLine.request_id, 'req-human-origin-42');
    assert.equal(capLine.task_id, 'task-rev');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-04: cross-target recovery produces 0 bogus candidates; same-target recovery sets evidenceTier', () => {
  assert.ok(EVIDENCE_TIERS.includes('same_target_recovery'));
  const tracker = createRecoveryTracker({ classBToolPatterns: ['test_board'] });
  const agent = { id: 'ic04-agent' };

  // Failure on boardAlpha
  tracker.recordFailure({
    agent,
    toolName: 'test_board',
    classification: { category: ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT, code: 'CONSTRAINT', subtype: 'constraint_or_input' },
    fingerprint: { fingerprintId: 'fp_0123456789abcdef', normalizedText: 'frequency out of range' },
    exactKey: 'k1',
    args: { board: 'boardAlpha', mode: 'basic', frequency: 100 },
    callId: 'f1',
  });

  // Success on DIFFERENT boardBeta -> must NOT match boardAlpha failure
  const cross = tracker.recordSuccess({
    agent,
    toolName: 'test_board',
    exactKey: 'k2',
    args: { board: 'boardBeta', mode: 'basic', frequency: 120 },
    callId: 's1',
  });
  assert.equal(cross.recorded, false);
  assert.equal(cross.reason, 'target-identity-mismatch');
  assert.equal(tracker.drainCandidates(agent).length, 0);

  // Success on SAME boardAlpha -> matches cleanly with evidenceTier=same_target_recovery
  const same = tracker.recordSuccess({
    agent,
    toolName: 'test_board',
    exactKey: 'k3',
    args: { board: 'boardAlpha', mode: 'basic', frequency: 120 },
    callId: 's2',
  });
  assert.equal(same.recorded, true);
  assert.equal(same.candidate.evidenceTier, 'same_target_recovery');
  assert.deepEqual(same.candidate.targetIdentity, { board: 'boardAlpha' });
  assert.equal(same.candidate.verifiedFixParams.board, undefined);
  assert.equal(same.candidate.verifiedFixParams.frequency, 120);
  assert.ok(same.candidate.content.includes('Evidence Tier: same_target_recovery'));
  assert.ok(same.candidate.content.includes('Target Identity: {"board":"boardAlpha"}'));
});

test('IC-06: R5 concurrent writes, pack revision enforcement, idempotent dedup, orphan guard, and telemetry coverage', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic06-'));
  try {
    const winDir = path.join(root, 'r5-win');
    const lockV2 = '2'.repeat(64);
    const lockV1 = '1'.repeat(64);
    initObservationWindow({
      windowDir: winDir,
      windowId: 'win-ic06',
      packId: 'ic-pack',
      revision: '2',
      lockContentSha256: lockV2,
    });

    // 6 parallel Node worker processes registering 6 distinct delegations
    await Promise.all(Array.from({ length: 6 }, (_, i) => new Promise((resolve, reject) => {
      const code = `
        import { recordWindowEvent } from ${JSON.stringify(RECALLPLAN_WINDOW_URL)};
        recordWindowEvent({
          windowDir: ${JSON.stringify(winDir)},
          event: {
            event_type: 'delegation.opened',
            request_id: 'req-w-${i}',
            task_summary: 'Worker ${i} review',
            pack_id: 'ic-pack',
            revision: '2',
            lock_content_sha256: ${JSON.stringify(lockV2)},
          },
        });
      `;
      const p = spawn(process.execPath, ['--input-type=module', '-e', code], { windowsHide: true });
      let stderr = '';
      p.stderr.on('data', (d) => { stderr += d; });
      p.on('close', (codeExit) => (codeExit === 0 ? resolve() : reject(new Error(stderr || `exit ${codeExit}`))));
    })));
    const readWin = readObservationWindow(winDir);
    assert.equal(readWin.events.length, 6);
    assert.deepEqual(readWin.events.map((e) => e.event_seq), [1, 2, 3, 4, 5, 6]);

    // Reject @1 mixed into @2 window
    assert.throws(
      () => recordWindowEvent({
        windowDir: winDir,
        event: {
          event_type: 'delegation.opened',
          request_id: 'req-wrong-rev',
          task_summary: 'Stale rev',
          pack_id: 'ic-pack',
          revision: '1',
          lock_content_sha256: lockV1,
        },
      }),
      /pack binding mismatch/,
    );

    // Reject orphan lifecycle event without opened
    assert.throws(
      () => recordWindowEvent({
        windowDir: winDir,
        event: {
          event_type: 'delegation.closed',
          request_id: 'req-never-opened',
          final_state: 'delivered',
        },
      }),
      /orphan event/,
    );

    // Idempotent duplicate message_id counts once; conflicting payload throws
    const msg = {
      event_type: 'message.dispatched',
      request_id: 'req-w-0',
      message_id: 'msg-dup-1',
      delivery_outcome: 'delivered',
      receipt_present: true,
      summary: 'sent',
    };
    const m1 = recordWindowEvent({ windowDir: winDir, event: msg });
    const m2 = recordWindowEvent({ windowDir: winDir, event: msg });
    assert.equal(m2.idempotent_replay, true);
    assert.equal(m2.event_seq, m1.event_seq);
    assert.throws(
      () => recordWindowEvent({ windowDir: winDir, event: { ...msg, delivery_outcome: 'failed' } }),
      /conflict for message_id/,
    );

    // Missing mount.observed blocks extractRegressionCandidate
    recordWindowEvent({
      windowDir: winDir,
      event: { event_type: 'delegation.closed', request_id: 'req-w-0', final_state: 'delivered' },
    });
    assert.throws(
      () => extractRegressionCandidate({
        windowDir: winDir,
        requestId: 'req-w-0',
        outPath: path.join(root, 'bad-cand.json'),
      }),
      /missing-mount-observation/,
    );
    assert.equal(existsSync(path.join(root, 'bad-cand.json')), false);

    // Missing telemetry is recorded as null & counted in telemetry_coverage (not disguised as 0)
    recordWindowEvent({
      windowDir: winDir,
      event: {
        event_type: 'mount.observed',
        request_id: 'req-w-1',
        mount_run_id: 'mr-1',
        rendered_bytes: 628,
        copy_count: 1,
        reconciliation_ok: true,
      },
    });
    const rep = summarizeObservationWindow(winDir);
    assert.equal(rep.denominator.total_delegations, 6);
    assert.equal(rep.human_side_T.total_messages, 1);
    assert.equal(rep.machine_side_O.telemetry_coverage.tokens_missing_count, 1);
    assert.equal(rep.machine_side_O.telemetry_coverage.tokens_observed_count, 0);
    assert.equal(rep.machine_side_O.telemetry_coverage.cost_missing_count, 1);
    assert.equal(traceDelegation(winDir, 'req-w-1').mount_observations[0].total_tokens, null);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
