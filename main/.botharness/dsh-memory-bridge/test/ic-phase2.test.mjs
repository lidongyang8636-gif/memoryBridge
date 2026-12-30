/**
 * Integration Closure 1.0 — Phase 2 permanent seam & E2E regression suite (IC-07..IC-10).
 *
 * Uses REAL in-memory DSH 0.3.0-rc.5 (Cordis, SessionStore, AgentRegistry, AgentLoop,
 * SystemPrompt, ToolsService, LlmRuntime, scripted LlmAdapter) and real SQLite/CAS
 * memory stores with zero external network calls and zero `.memory-experiments/` imports.
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createCapture } from '../../memory-capture/capture.mjs';
import { sealSession } from '../../memory-capture/seal.mjs';
import { pointerId as computePointerId } from '../../memory-capture/unit.mjs';
import { apply as applyCapture } from '../../memory-host-pilot/capture-plugin.mjs';
import { apply as applyPilot } from '../../memory-host-pilot/plugin.mjs';
import { buildIndex } from '../../memory-recall/index.mjs';
import {
  approveCandidateGate,
  apply as applyRecallPlan,
  createLedgerWriter,
  extractRegressionCandidate,
  freezeMountPlan,
  initObservationWindow,
  loadDshRuntime,
  projectRuntimeToR5,
  readHierarchicalLedger,
  recordWindowEvent,
  runRecallPlanCli,
  summarizeObservationWindow,
  verifyCandidatePromotionGate,
} from '../../memory-recallplan/index.mjs';
import { apply as applyReflection } from '../../memory-reflection/plugin.mjs';
import { apply as applyTools } from '../../memory-tools/plugin.mjs';

const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex');

function git(cwd, args) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

async function createMemoryFixture(root) {
  const sourceStore = path.join(root, 'source-store');
  const repoDir = path.join(root, 'repo');
  const dbPath = path.join(root, 'index-v2.sqlite');
  const capture = createCapture({ root, now: () => new Date('2026-12-30T12:00:00.000Z') });
  const [acc] = await capture.capture([{
    sessionId: 'sess-src-p2',
    type: 'tool/result',
    seq: 1,
    time: '2026-12-30T12:00:00.000Z',
    data: { turn: 0, ok: true, value: '灰度端口 38471，回退开关 recall_v2_shadow_fallback。' },
  }]);
  const sealed = await sealSession({ root, sessionId: 'sess-src-p2', flush: true });
  mkdirSync(path.join(repoDir, 'source-manifest'), { recursive: true });
  git(repoDir, ['init']);
  git(repoDir, ['config', 'user.name', 'Test User']);
  git(repoDir, ['config', 'user.email', 'test@example.com']);
  cpSync(
    path.join(sourceStore, 'source-manifest', '2026-12.jsonl'),
    path.join(repoDir, 'source-manifest', '2026-12.jsonl'),
  );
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
      memory_id: 'mru_p2_compact_1',
      repo_id: 'repo-p2',
      scope: 'project',
      kind: 'fact',
      title: '灰度端口',
      body: '灰度端口 38471，回退开关 recall_v2_shadow_fallback。',
      session_ids: ['sess-src-p2'],
      recorded_at: '2026-12-30T12:00:00Z',
      repo_commit: c1,
      source_status: 'verified',
      object_hashes: [acc.object_hash],
      source_refs: [strongRef],
    }],
  });
  return { sourceStore, repoDir, dbPath, repoId: 'repo-p2', repoCommit: c1, strongRef };
}

function createFrozenPackFixture(root, { requestId = 'req-p2-1', role = 'reviewer-lead', stage = 'evidence-review' } = {}) {
  const packsRoot = path.join(root, 'packs');
  const packDir = path.join(packsRoot, 'p2-pack');
  mkdirSync(packDir, { recursive: true });
  const skillBuf = Buffer.from([
    '---',
    'name: p2-pack',
    'description: Pack for IC Phase 2 end-to-end verification.',
    'metadata:',
    '  revision: "2"',
    '---',
    '',
    '# P2 Pack',
    '',
    'Verified guidance for Phase 2.',
    '',
  ].join('\n'), 'utf8');
  const coreBuf = Buffer.from('P2_CORE_MARKER: verify provenance, receipts, and release gate.\n', 'utf8');
  writeFileSync(path.join(packDir, 'SKILL.md'), skillBuf);
  writeFileSync(path.join(packDir, 'core.md'), coreBuf);

  const manifest = {
    schema_version: 1,
    pack_id: 'p2-pack',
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
    pack_id: 'p2-pack',
    revision: '2',
    signer: 'p2-signer',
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
  const signoffPath = path.join(root, 'p2-pack@2.signoff.json');
  writeFileSync(signoffPath, `${JSON.stringify(signoff, null, 2)}\n`, 'utf8');

  const lockRunDir = path.join(root, 'frozen-lock');
  const plan = {
    schema_version: 1,
    request_id: requestId,
    role,
    stage,
    activation: 'task-start',
    pack_id: 'p2-pack',
    revision: '2',
    pack_required: true,
    parts: ['core.md'],
    references: [],
    delivery: {
      kind: 'runtime-context',
      name: 'recallplan:p2-pack',
      order: 10,
      interpolate: false,
      host_required: false,
      runtime_context_providers: ['recallplan:p2-pack'],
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
    runId: 'p2-freeze',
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
      const msgs = options.messages ?? [];
      const texts = msgs.map((msg) => (
        Array.isArray(msg?.content)
          ? msg.content.filter((b) => b?.type === 'text').map((b) => b.text).join('\n')
          : String(msg?.content ?? '')
      ));
      const fullText = texts.join('\n\n');
      const sourceKinds = msgs.map((m) => m?.source?.kind ?? null);
      captured.push({
        sessionId: options.sessionId ?? null,
        isAgentLoop: dsh.isAgentLoopRequest(options),
        coreCount: (fullText.match(/P2_CORE_MARKER/g) ?? []).length,
        hasPilotPacket: sourceKinds.includes('plugin:memory-bridge-pilot'),
        hasReflectionPolicy: msgs.some(
          (m) => m?.source?.kind === 'plugin:memory-reflection'
            && m?.source?.form === 'snapshot'
            && Array.isArray(m?.source?.sections)
            && m.source.sections.some((s) => s?.name === 'memory-reflection:precheck-policy'),
        ),
        hasPortFact: fullText.includes('38471'),
        sourceKinds,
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

function appendRealCompaction(session, compactionId) {
  const nodes = [...(session.surface?.nodes ?? [])].filter((seq) => session.eventAt(seq)?.type !== 'system/message');
  assert.ok(nodes.length > 0, 'expected non-empty non-system session surface before compaction');
  const startSeq = nodes[0];
  const endSeq = nodes[nodes.length - 1];
  session.append('compaction/start', { compactionId });
  session.append('compaction/summary', {
    compactionId,
    summary: [{ type: 'text', text: 'Earlier turn discussed port configuration and release checks.' }],
    shadowedSeqs: nodes,
  });
  session.append('user/message', {
    role: 'user',
    content: [{ type: 'text', text: `Compaction checkpoint ${compactionId}.` }],
    source: { kind: 'compact-checkpoint' },
  }, {
    surfaceOp: { op: 'replace', startSeq, endSeq },
    sourceEventSeqs: nodes,
  });
  session.append('compaction/end', { compactionId });
}

test('IC-07a (real DSH 0.3.0-rc.5): 3-channel joint recovery after compaction (Core + Packet v2 + Reflection policy)', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic07a-'));
  const host = await bootRealDshHost();
  try {
    const mem = await createMemoryFixture(root);
    const fx = createFrozenPackFixture(root, { requestId: 'req-ic07a', role: 'reviewer-lead', stage: 'evidence-review' });
    const ledgerDir = path.join(root, 'ledgers');
    const pilotTrace = path.join(root, 'pilot.jsonl');

    // Register RecallPlan (outermost via prepend: true), Pilot, and Reflection
    host.rootCtx.plugin({ name: 'recallplan-mount', inject: ['agents', 'llm', 'systemPrompt', 'sessions'], apply: applyRecallPlan }, {
      lockRunDir: fx.lockRunDir,
      packsRoot: fx.packsRoot,
      signoffPath: fx.signoffPath,
      ledgerDir,
      runId: 'run-ic07a',
      expectedRole: 'reviewer-lead',
      expectedStage: 'evidence-review',
      expectMemoryBridgePacket: true,
      enforceReleaseGate: true,
    });
    host.rootCtx.plugin({ name: 'memory-bridge-pilot', apply: applyPilot }, {
      dbPath: mem.dbPath,
      sourceStore: mem.sourceStore,
      repoId: mem.repoId,
      repoPath: mem.repoDir,
      repoCommit: mem.repoCommit,
      mountPolicy: 'session-start-and-post-compact',
      postCompactRemount: true,
      traceLogPath: pilotTrace,
      requestId: 'req-ic07a',
    });
    host.rootCtx.plugin({ name: 'memory-reflection', apply: applyReflection }, {
      enablePreStepReset: false,
      memory: {
        dbPath: mem.dbPath,
        sourceStore: mem.sourceStore,
        repoId: mem.repoId,
        repoPath: mem.repoDir,
        repoCommit: mem.repoCommit,
        classBPreExecute: {
          enabled: true,
          toolPatterns: ['commit_*'],
          emitHostPolicySnapshot: true,
        },
      },
    });

    const h = await host.createAgent('sess-ic07a');
    const t1 = await host.sendTurn(h.agent, '灰度端口是多少？');
    assert.equal(t1.length, 1);
    assert.equal(t1[0].coreCount, 1, 'Turn 1 must carry Core');
    assert.equal(t1[0].hasPilotPacket, true, 'Turn 1 must carry verified Packet v2');
    assert.equal(t1[0].hasPortFact, true, 'Turn 1 must carry verified port fact');
    assert.equal(t1[0].hasReflectionPolicy, true, 'Turn 1 must carry Reflection policy snapshot');

    // Compact session surface, shadowing ALL Turn 1 nodes (Core + Pilot Packet + Reflection policy)
    appendRealCompaction(h.agent.session, 'cmp_ic07a_1');

    // Turn 2 (neutral text without port keywords) must jointly recover ALL 3 channels
    const t2 = await host.sendTurn(h.agent, '请继续收尾确认');
    assert.equal(t2.length, 1, 'Release gate MUST allow Turn 2 after 3-channel joint recovery');
    assert.equal(t2[0].coreCount, 1, 'Turn 2 must recover Core');
    assert.equal(t2[0].hasPilotPacket, true, 'Turn 2 must recover Packet v2 via post-compact remount');
    assert.equal(t2[0].hasPortFact, true, 'Turn 2 must recover verified port fact');
    assert.equal(t2[0].hasReflectionPolicy, true, 'Turn 2 must recover Reflection policy snapshot');

    const proj = readHierarchicalLedger(ledgerDir, { requestId: 'req-ic07a' });
    assert.ok(proj.events.some((e) => e.event_type === 'mount.remounted'));
    const verified = proj.events.filter((e) => e.event_type === 'mount.verified');
    assert.ok(verified.length >= 2);
    assert.equal(verified[verified.length - 1].release_allowed, true);
    assert.equal(verified[verified.length - 1].coexistence_state, 'both_present');
  } finally {
    await host.dispose();
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-07b (real DSH 0.3.0-rc.5): active enforceReleaseGate blocks missing Pilot Packet and P8 unavailability (0 LLM calls)', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic07b-'));
  const hostNoPilot = await bootRealDshHost();
  const hostP8 = await bootRealDshHost();
  try {
    const mem = await createMemoryFixture(root);
    const fx = createFrozenPackFixture(root, { requestId: 'req-ic07b', role: 'reviewer-lead', stage: 'evidence-review' });

    // Case A: expectMemoryBridgePacket=true, enforceReleaseGate=true, NO Pilot -> 0 LLM calls
    const ledgerDirA = path.join(root, 'ledgers-a');
    hostNoPilot.rootCtx.plugin({ name: 'recallplan-mount', inject: ['agents', 'llm', 'systemPrompt', 'sessions'], apply: applyRecallPlan }, {
      lockRunDir: fx.lockRunDir,
      packsRoot: fx.packsRoot,
      signoffPath: fx.signoffPath,
      ledgerDir: ledgerDirA,
      runId: 'run-ic07b-a',
      expectedRole: 'reviewer-lead',
      expectedStage: 'evidence-review',
      expectMemoryBridgePacket: true,
      enforceReleaseGate: true,
    });
    const hA = await hostNoPilot.createAgent('sess-ic07b-a');
    const tA1 = await hostNoPilot.sendTurn(hA.agent, '灰度端口是多少？');
    assert.equal(tA1.length, 0, 'Missing Pilot Packet MUST block with 0 LLM calls when enforceReleaseGate=true');
    const projA = readHierarchicalLedger(ledgerDirA, { requestId: 'req-ic07b' });
    assert.ok(projA.events.some(
      (e) => e.event_type === 'mount.blocked'
        && e.reason === 'blocked.release_not_allowed'
        && e.coexistence_state === 'core_present_packet_absent'
        && e.release_allowed === false,
    ));

    // Case B: Pilot present, p8EvidenceAvailable toggles false -> true
    let p8Ok = false;
    const ledgerDirB = path.join(root, 'ledgers-b');
    hostP8.rootCtx.plugin({ name: 'recallplan-mount', inject: ['agents', 'llm', 'systemPrompt', 'sessions'], apply: applyRecallPlan }, {
      lockRunDir: fx.lockRunDir,
      packsRoot: fx.packsRoot,
      signoffPath: fx.signoffPath,
      ledgerDir: ledgerDirB,
      runId: 'run-ic07b-b',
      expectedRole: 'reviewer-lead',
      expectedStage: 'evidence-review',
      expectMemoryBridgePacket: true,
      enforceReleaseGate: true,
      p8EvidenceAvailable: () => p8Ok,
    });
    hostP8.rootCtx.plugin({ name: 'memory-bridge-pilot', apply: applyPilot }, {
      dbPath: mem.dbPath,
      sourceStore: mem.sourceStore,
      repoId: mem.repoId,
      repoPath: mem.repoDir,
      repoCommit: mem.repoCommit,
      mountPolicy: 'session-start-and-post-compact',
      postCompactRemount: true,
    });

    const hB = await hostP8.createAgent('sess-ic07b-b');
    const tB1 = await hostP8.sendTurn(hB.agent, '灰度端口是多少？');
    assert.equal(tB1.length, 0, 'Unavailable P8 MUST block with 0 LLM calls');

    p8Ok = true;
    const tB2 = await hostP8.sendTurn(hB.agent, '灰度端口是多少？');
    assert.equal(tB2.length, 1, 'After P8 recovers, Turn 2 MUST succeed');
    assert.equal(tB2[0].hasPilotPacket, true);

    const projB = readHierarchicalLedger(ledgerDirB, { requestId: 'req-ic07b' });
    assert.ok(projB.events.some(
      (e) => e.event_type === 'mount.blocked'
        && e.reason === 'blocked.release_not_allowed'
        && e.coexistence_state === 'p8_unavailable',
    ));
    assert.ok(projB.events.some((e) => e.event_type === 'mount.verified' && e.release_allowed === true));
  } finally {
    await hostNoPilot.dispose();
    await hostP8.dispose();
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-08: projectRuntimeToR5 & CLI obs project-runtime enforce version isolation, null telemetry, and idempotency', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic08-'));
  try {
    const lockV2 = '2'.repeat(64);
    const lockV1 = '1'.repeat(64);
    const ledgerDir = path.join(root, 'ledgers');

    const wV2 = createLedgerWriter({
      filePath: path.join(ledgerDir, 'req-v2', 'run-v2', 'agent-1', 'events.jsonl'),
      runId: 'run-v2',
      requestId: 'req-v2',
    });
    wV2.append('mount.registered', { delegation_request_id: 'req-v2', task_id: 'task-v2', lock_content_sha256: lockV2 });
    wV2.append('mount.verified', { delegation_request_id: 'req-v2', task_id: 'task-v2', lock_content_sha256: lockV2, host_visible_bytes: 512, copy_count: 1 });

    const wV1 = createLedgerWriter({
      filePath: path.join(ledgerDir, 'req-v1', 'run-v1', 'agent-1', 'events.jsonl'),
      runId: 'run-v1',
      requestId: 'req-v1',
    });
    wV1.append('mount.verified', { delegation_request_id: 'req-v1', task_id: 'task-v1', lock_content_sha256: lockV1, host_visible_bytes: 300, copy_count: 1 });

    const pilotTrace = path.join(root, 'pilot.jsonl');
    writeFileSync(pilotTrace, [
      JSON.stringify({ request_id: 'req-v2', mode: 'inject', injected: true, hits_count: 1 }),
      JSON.stringify({ request_id: 'req-v2', mode: 'inject', injected: false, hits_count: 0 }),
    ].join('\n') + '\n', 'utf8');

    const reflectionTrace = path.join(root, 'reflection.jsonl');
    writeFileSync(reflectionTrace, [
      JSON.stringify({ request_id: 'req-v2', emitted: true, category: 'recoverable_constraint' }),
      JSON.stringify({ request_id: 'req-v2', emitted: false, category: null }),
    ].join('\n') + '\n', 'utf8');

    const winDir = path.join(root, 'r5-win');
    initObservationWindow({ windowDir: winDir, windowId: 'win-ic08', packId: 'p2-pack', revision: '2', lockContentSha256: lockV2 });

    const r1 = projectRuntimeToR5({
      windowDir: winDir,
      ledgerDir,
      pilotTracePath: pilotTrace,
      reflectionTracePath: reflectionTrace,
    });
    assert.equal(r1.ok, true);
    assert.equal(r1.delegations_projected, 1);
    assert.equal(r1.opened_written, 1);
    assert.equal(r1.mounts_written, 1);
    assert.equal(r1.skipped_version_mismatch.length, 1);
    assert.equal(r1.skipped_version_mismatch[0].request_id, 'req-v1');

    // Second run via CLI must be 100% idempotent
    let cliOut = '';
    const cliCode = await runRecallPlanCli(
      ['obs', 'project-runtime', '--window', winDir, '--ledger-dir', ledgerDir, '--pilot-trace', pilotTrace, '--reflection-trace', reflectionTrace, '--json'],
      { stdout: (s) => { cliOut += s; }, stderr: () => {} },
    );
    assert.equal(cliCode, 0);
    const r2 = JSON.parse(cliOut);
    assert.equal(r2.opened_written, 0);
    assert.equal(r2.opened_replayed, 1);
    assert.equal(r2.mounts_written, 0);
    assert.equal(r2.mounts_replayed, 1);

    const rep = summarizeObservationWindow(winDir);
    assert.equal(rep.denominator.total_delegations, 1);
    assert.equal(rep.machine_side_O.total_retrieval_ops, 2);
    assert.equal(rep.machine_side_O.total_recovery_ops, 1);
    assert.equal(rep.machine_side_O.telemetry_coverage.tokens_observed_count, 0);
    assert.equal(rep.machine_side_O.telemetry_coverage.tokens_missing_count, 1);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-09: strict candidate promotion gate blocks auto-reviewers, single-reviewer bypass, and unverified acceptance', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic09-'));
  try {
    const winDir = path.join(root, 'win');
    const lockSha = '2'.repeat(64);
    initObservationWindow({ windowDir: winDir, windowId: 'win-ic09', packId: 'p2-pack', revision: '2', lockContentSha256: lockSha });

    // Accepted delegation
    recordWindowEvent({ windowDir: winDir, event: { event_type: 'delegation.opened', request_id: 'req-acc', task_summary: 'accepted', pack_id: 'p2-pack', revision: '2', lock_content_sha256: lockSha } });
    recordWindowEvent({ windowDir: winDir, event: { event_type: 'mount.observed', request_id: 'req-acc', mount_run_id: 'm1', rendered_bytes: 500, copy_count: 1, reconciliation_ok: true } });
    recordWindowEvent({ windowDir: winDir, event: { event_type: 'adjudication.recorded', adjudication_id: 'adj-acc', kind: 'independent_human', verdict: 'approved', covers_request_ids: ['req-acc'], source_quote_pointer: 'ptr:h:1', applicable_scope: 'p2-pack@2' } });
    recordWindowEvent({ windowDir: winDir, event: { event_type: 'delegation.closed', request_id: 'req-acc', final_state: 'delivered', independent_acceptance_id: 'adj-acc' } });

    // Cancelled (unaccepted) delegation
    recordWindowEvent({ windowDir: winDir, event: { event_type: 'delegation.opened', request_id: 'req-can', task_summary: 'cancelled', pack_id: 'p2-pack', revision: '2', lock_content_sha256: lockSha } });
    recordWindowEvent({ windowDir: winDir, event: { event_type: 'mount.observed', request_id: 'req-can', mount_run_id: 'm2', rendered_bytes: 500, copy_count: 1, reconciliation_ok: true } });
    recordWindowEvent({ windowDir: winDir, event: { event_type: 'delegation.closed', request_id: 'req-can', final_state: 'cancelled' } });

    const candAccPath = path.join(root, 'cand-acc.json');
    const candCanPath = path.join(root, 'cand-can.json');
    extractRegressionCandidate({ windowDir: winDir, requestId: 'req-acc', outPath: candAccPath });
    extractRegressionCandidate({ windowDir: winDir, requestId: 'req-can', outPath: candCanPath });

    // Auto-reviewer forbidden by approveCandidateGate
    assert.throws(
      () => approveCandidateGate({ candidatePath: candAccPath, gate: 'source_provenance', reviewer: 'agent', reference: 'auto-1' }),
      /auto-reviewer-forbidden/,
    );

    // Direct JSON tampering with auto-reviewer caught by verifyCandidatePromotionGate
    const rawAuto = JSON.parse(readFileSync(candAccPath, 'utf8'));
    rawAuto.review_gate.source_provenance = { status: 'approved', reviewer: 'auto', reference: 'auto-ref' };
    const candAutoPath = path.join(root, 'cand-auto.json');
    writeFileSync(candAutoPath, `${JSON.stringify(rawAuto, null, 2)}\n`, 'utf8');
    const autoCheck = verifyCandidatePromotionGate(candAutoPath);
    assert.equal(autoCheck.promotable, false);
    assert.ok(autoCheck.policy_failures.includes('auto-reviewer-forbidden'));

    // Single human approves all 3 gates -> passes default, FAILS requireDistinctReviewers
    approveCandidateGate({ candidatePath: candAccPath, gate: 'source_provenance', reviewer: 'alice', reference: 'ref-1' });
    approveCandidateGate({ candidatePath: candAccPath, gate: 'authorization', reviewer: 'alice', reference: 'ref-2' });
    approveCandidateGate({ candidatePath: candAccPath, gate: 'criteria', reviewer: 'alice', reference: 'ref-3' });
    assert.equal(verifyCandidatePromotionGate(candAccPath).promotable, true);
    const singleStrict = verifyCandidatePromotionGate(candAccPath, { requireDistinctReviewers: true });
    assert.equal(singleStrict.promotable, false);
    assert.ok(singleStrict.policy_failures.includes('insufficient-distinct-reviewers'));

    // Second distinct human reviewer approves authorization -> passes BOTH strict flags + CLI
    approveCandidateGate({ candidatePath: candAccPath, gate: 'authorization', reviewer: 'bob', reference: 'ref-2b' });
    let cliOut = '';
    const code = await runRecallPlanCli(
      ['obs', 'verify-candidate', '--candidate', candAccPath, '--require-distinct-reviewers', '--require-verified-acceptance', '--json'],
      { stdout: (s) => { cliOut += s; }, stderr: () => {} },
    );
    assert.equal(code, 0);
    const parsedCli = JSON.parse(cliOut);
    assert.equal(parsedCli.promotable, true);
    assert.equal(parsedCli.reviewers_distinct, 2);
    assert.equal(parsedCli.acceptance_verified, true);

    // Cancelled candidate fails requireVerifiedAcceptance even with 2 distinct reviewers
    approveCandidateGate({ candidatePath: candCanPath, gate: 'source_provenance', reviewer: 'alice', reference: 'r1' });
    approveCandidateGate({ candidatePath: candCanPath, gate: 'authorization', reviewer: 'bob', reference: 'r2' });
    approveCandidateGate({ candidatePath: candCanPath, gate: 'criteria', reviewer: 'alice', reference: 'r3' });
    const canStrict = verifyCandidatePromotionGate(candCanPath, {
      requireDistinctReviewers: true,
      requireVerifiedAcceptance: true,
    });
    assert.equal(canStrict.promotable, false);
    assert.ok(canStrict.policy_failures.includes('unverified-acceptance'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('IC-10 (real DSH 0.3.0-rc.5): full 5-plugin cross-session E2E -> R5 projection -> human acceptance -> strict promotion', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mb-ic10-'));
  const host = await bootRealDshHost();
  try {
    const mem = await createMemoryFixture(root);
    const fx = createFrozenPackFixture(root, { requestId: 'req-e2e-1', role: 'reviewer-lead', stage: 'evidence-review' });
    const ledgerDir = path.join(root, 'ledgers');
    const captureStateDir = path.join(root, 'capture-state');
    const pilotTrace = path.join(root, 'pilot.jsonl');
    const reflTrace = path.join(root, 'reflection.jsonl');

    let currentBinding = { request_id: 'req-e2e-1', task_id: 'e2e-t1', role: 'reviewer-lead', stage: 'evidence-review', actor: 'alice' };
    const resolveBinding = () => currentBinding;

    // Boot ALL 5 plugins simultaneously
    host.rootCtx.plugin({ name: 'recallplan-mount', inject: ['agents', 'llm', 'systemPrompt', 'sessions'], apply: applyRecallPlan }, {
      lockRunDir: fx.lockRunDir,
      packsRoot: fx.packsRoot,
      signoffPath: fx.signoffPath,
      ledgerDir,
      runId: 'run-e2e',
      expectMemoryBridgePacket: true,
      enforceReleaseGate: true,
      resolveBinding,
    });
    host.rootCtx.plugin({ name: 'memory-bridge-pilot', apply: applyPilot }, {
      dbPath: mem.dbPath,
      sourceStore: mem.sourceStore,
      repoId: mem.repoId,
      repoPath: mem.repoDir,
      repoCommit: mem.repoCommit,
      mountPolicy: 'session-start-and-post-compact',
      postCompactRemount: true,
      traceLogPath: pilotTrace,
      resolveBinding,
    });
    host.rootCtx.plugin({ name: 'memory-bridge-capture', apply: applyCapture }, {
      stateDir: captureStateDir,
      resolveBinding,
    });
    host.rootCtx.plugin({ name: 'memory-bridge-tools', inject: ['tools'], apply: applyTools }, {
      dbPath: mem.dbPath,
      sourceStore: mem.sourceStore,
      repoId: mem.repoId,
      repoPath: mem.repoDir,
      repoCommit: mem.repoCommit,
    });
    host.rootCtx.plugin({ name: 'memory-reflection', apply: applyReflection }, {
      traceLogPath: reflTrace,
      resolveBinding,
      memory: {
        dbPath: mem.dbPath,
        sourceStore: mem.sourceStore,
        repoId: mem.repoId,
        repoPath: mem.repoDir,
        repoCommit: mem.repoCommit,
        classBPreExecute: { enabled: true, toolPatterns: ['commit_*'], emitHostPolicySnapshot: true },
      },
    });

    // Session 1 (req-e2e-1)
    const h1 = await host.createAgent('sess-e2e-1');
    const s1 = await host.sendTurn(h1.agent, '灰度端口是多少？');
    assert.equal(s1.length, 1);
    assert.equal(s1[0].coreCount, 1);
    assert.equal(s1[0].hasPilotPacket, true);
    assert.equal(s1[0].hasReflectionPolicy, true);
    await h1.dispose();

    // Session 2 (req-e2e-2)
    currentBinding = { request_id: 'req-e2e-2', task_id: 'e2e-t2', role: 'reviewer-lead', stage: 'evidence-review', actor: 'bob' };
    const h2 = await host.createAgent('sess-e2e-2');
    const s2 = await host.sendTurn(h2.agent, '灰度端口是多少？');
    assert.equal(s2.length, 1);
    assert.equal(s2[0].coreCount, 1);
    assert.equal(s2[0].hasPilotPacket, true);
    assert.equal(s2[0].hasReflectionPolicy, true);

    // Project both runtime delegations into R5 window
    const winDir = path.join(root, 'r5-e2e');
    initObservationWindow({ windowDir: winDir, windowId: 'win-e2e', packId: 'p2-pack', revision: '2', lockContentSha256: fx.lockHash });
    const projRes = projectRuntimeToR5({
      windowDir: winDir,
      ledgerDir,
      pilotTracePath: pilotTrace,
      reflectionTracePath: reflTrace,
    });
    assert.equal(projRes.delegations_projected, 2);

    // Human adjudication + close for req-e2e-1 -> extract -> 2 distinct reviewers -> strict promotion PASS
    recordWindowEvent({
      windowDir: winDir,
      event: { event_type: 'adjudication.recorded', adjudication_id: 'adj-e2e-1', kind: 'independent_human', verdict: 'approved', covers_request_ids: ['req-e2e-1'], source_quote_pointer: 'ptr:h:e2e1', applicable_scope: 'p2-pack@2' },
    });
    recordWindowEvent({
      windowDir: winDir,
      event: { event_type: 'delegation.closed', request_id: 'req-e2e-1', final_state: 'delivered', independent_acceptance_id: 'adj-e2e-1' },
    });
    const rep = summarizeObservationWindow(winDir);
    assert.equal(rep.denominator.total_delegations, 2);
    assert.equal(rep.denominator.independently_accepted_count, 1);

    const candPath = path.join(root, 'e2e-cand.json');
    extractRegressionCandidate({ windowDir: winDir, requestId: 'req-e2e-1', outPath: candPath });
    approveCandidateGate({ candidatePath: candPath, gate: 'source_provenance', reviewer: 'alice', reference: 'rev-e2e-1' });
    approveCandidateGate({ candidatePath: candPath, gate: 'authorization', reviewer: 'bob', reference: 'rev-e2e-2' });
    approveCandidateGate({ candidatePath: candPath, gate: 'criteria', reviewer: 'alice', reference: 'rev-e2e-3' });

    const finalGate = verifyCandidatePromotionGate(candPath, {
      requireDistinctReviewers: true,
      requireVerifiedAcceptance: true,
    });
    assert.equal(finalGate.promotable, true);
    assert.equal(finalGate.reviewers_distinct, 2);
    assert.equal(finalGate.acceptance_verified, true);
    assert.equal(existsSync(captureStateDir), true);
  } finally {
    await host.dispose();
    rmSync(root, { recursive: true, force: true });
  }
});
