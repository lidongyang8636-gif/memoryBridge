import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createCapture, readCapturedEvents } from '../../memory-capture/capture.mjs';
import { runMemoryCli } from '../../memory-cli/cli.mjs';
import { readRepoHead, rebuildForestV2Index } from '../../memory-forest/index.mjs';
import { normalizeForestManifest } from '../../memory-forest/manifest.mjs';
import { createProposalQueue } from '../../memory-maintenance/proposal.mjs';
import { createMemoryTools } from '../../memory-tools/tools.mjs';
import {
  apply,
  createReflectionController,
  fitConstraintNotice,
  normalizeDistillationConfig,
  normalizeMemoryConfig,
  retrieveVerifiedConstraints,
} from '../index.mjs';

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
        out.push({ path: rel, bytes: bytes.length, sha256: sha256Hex(bytes) });
      }
    }
  }
  await walk(root);
  return out;
}

async function runCliJson(args) {
  let out = '';
  let err = '';
  const code = await runMemoryCli([...args, '--json'], {
    stdout: (s) => { out += s; },
    stderr: (s) => { err += s; },
  });
  let parsed = null;
  try {
    parsed = JSON.parse(out.trim());
  } catch {
    parsed = null;
  }
  return { code, out, err, json: parsed };
}

async function initRepoNode(forestRoot, { repoId, scope, readers, writers, precedence }) {
  const nodeDir = path.join(forestRoot, repoId);
  const repoPath = path.join(nodeDir, 'repo');
  const sourceStore = path.join(nodeDir, 'source-store');
  await mkdir(repoPath, { recursive: true });
  await mkdir(sourceStore, { recursive: true });
  git(repoPath, ['init']);
  git(repoPath, ['config', 'user.name', 'R4 Test']);
  git(repoPath, ['config', 'user.email', 'r4@example.invalid']);
  await writeFile(path.join(repoPath, 'README.md'), `${repoId}\n`, 'utf8');
  git(repoPath, ['add', 'README.md']);
  git(repoPath, ['commit', '-m', `init ${repoId}`]);
  return {
    nodeDir,
    repoPath,
    sourceStore,
    manifestEntry: {
      repo_id: repoId,
      path: repoPath,
      source_store: sourceStore,
      scope,
      writable: true,
      readers,
      writers,
      precedence,
      source_of_truth: 'canonical',
      conflict_policy: 'preserve',
    },
  };
}

async function setupR4Env() {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-r4-refl-'));
  const stateDir = path.join(root, 'state');
  const opsDir = path.join(root, 'ops');
  await mkdir(stateDir, { recursive: true });
  await mkdir(opsDir, { recursive: true });

  const projectNode = await initRepoNode(stateDir, {
    repoId: 'project-memory',
    scope: 'project',
    readers: ['agent', 'admin'],
    writers: ['agent', 'admin'],
    precedence: 200,
  });
  const privateNode = await initRepoNode(stateDir, {
    repoId: 'private-vault',
    scope: 'user',
    readers: ['admin'],
    writers: ['admin'],
    precedence: 300,
  });

  const manifest = normalizeForestManifest({
    schema_version: 1,
    forest_id: 'forest-r4-test',
    repositories: [projectNode.manifestEntry, privateNode.manifestEntry],
  });
  const manifestPath = path.join(stateDir, 'forest-manifest.json');
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  const dbPath = path.join(stateDir, 'forest.sqlite');
  await rebuildForestV2Index({ manifest, dbPath });

  const proposalDbPath = path.join(opsDir, 'proposals.sqlite');
  const requestsDbPath = path.join(opsDir, 'requests.sqlite');
  const leaseDbPath = path.join(opsDir, 'leases.sqlite');
  const capture = createCapture({
    root: projectNode.nodeDir,
    storeEventTypes: ['user/message', 'assistant/message', 'tool/result'],
  });

  return {
    root,
    stateDir,
    opsDir,
    projectNode,
    privateNode,
    manifest,
    manifestPath,
    dbPath,
    proposalDbPath,
    requestsDbPath,
    leaseDbPath,
    capture,
    cleanup: () => rm(root, { recursive: true, force: true }),
  };
}

async function captureToolResult(fx, { sessionId, seq, callId, isError, text, turn = 1 }) {
  await fx.capture.capture([{
    sessionId,
    type: 'tool/result',
    seq,
    time: new Date().toISOString(),
    data: {
      turn,
      step: seq,
      message: {
        role: 'tool',
        source: { kind: 'tool', callId },
        toolCallId: callId,
        content: [{ type: 'text', text }],
        isError,
      },
    },
  }]);
}

function makeExec({ agent, name, args, callId }) {
  return { agent, name, arguments: args, callId, parent: undefined };
}

function makeErrorResult(message, info = undefined) {
  return Object.freeze({
    isError: true,
    error: Object.freeze(info ? { message, info } : { message }),
    content: Object.freeze([{ type: 'text', text: message }]),
  });
}

function makeOkResult(text = '{"ok":true,"status":"verified"}') {
  return Object.freeze({
    isError: false,
    content: Object.freeze([{ type: 'text', text }]),
  });
}

function listProposalsSafe(dbPath) {
  try {
    const q = createProposalQueue({ dbPath });
    try {
      return q.listProposals();
    } finally {
      q.close();
    }
  } catch {
    return [];
  }
}

test('R4-1. Fail-loud distillation config, opt-in hook registration, and unauthorized Forest actor denial', async () => {
  const fx = await setupR4Env();
  try {
    assert.equal(normalizeDistillationConfig(undefined, null), null);
    assert.equal(normalizeDistillationConfig(null, null), null);
    assert.throws(() => normalizeDistillationConfig({ proposalDbPath: fx.proposalDbPath }, null), /requires config\.memory/);

    const memCfg = normalizeMemoryConfig({
      forestManifestPath: fx.manifestPath,
      actor: 'agent',
      dbPath: fx.dbPath,
    });
    assert.throws(() => normalizeDistillationConfig({
      proposalDbPath: fx.dbPath,
      repoId: 'project-memory',
      actor: 'agent',
    }, memCfg), /distinct from memory\.dbPath/);
    assert.throws(() => normalizeDistillationConfig({
      proposalDbPath: fx.proposalDbPath,
      repoId: 'project-memory',
      actor: 'agent',
      unknownKey: true,
    }, memCfg), /unknown config\.distillation key/);

    // Single-repo path isolation
    const singleMem = normalizeMemoryConfig({
      dbPath: fx.dbPath,
      sourceStore: fx.projectNode.sourceStore,
      repoId: 'project-memory',
      repoPath: fx.projectNode.repoPath,
      repoCommit: readRepoHead(fx.projectNode.repoPath),
    });
    assert.throws(() => normalizeDistillationConfig({
      proposalDbPath: path.join(fx.projectNode.repoPath, 'proposals.sqlite'),
    }, singleMem), /outside memory\.repoPath/);
    assert.throws(() => normalizeDistillationConfig({
      proposalDbPath: path.join(fx.projectNode.sourceStore, 'proposals.sqlite'),
    }, singleMem), /outside memory\.sourceStore/);

    // Default apply() does NOT register agent/turn-stopping
    const defaultEvents = [];
    const d1 = apply({ on(ev) { defaultEvents.push(ev); return () => {}; } }, { memory: { forestManifestPath: fx.manifestPath, actor: 'agent', dbPath: fx.dbPath } });
    assert.deepEqual(defaultEvents, ['tools/post-execute', 'tools/result', 'agent/pre-step']);
    d1();

    // Distillation enabled registers agent/turn-stopping
    const r4Events = [];
    const d2 = apply({ on(ev) { r4Events.push(ev); return () => {}; } }, {
      memory: { forestManifestPath: fx.manifestPath, actor: 'agent', dbPath: fx.dbPath },
      distillation: { proposalDbPath: fx.proposalDbPath, repoId: 'project-memory', actor: 'agent' },
    });
    assert.equal(r4Events.includes('agent/turn-stopping'), true);
    d2();

    // Unauthorized Forest actor returns denied and writes 0 proposals
    const ctrl = createReflectionController({
      memory: { forestManifestPath: fx.manifestPath, actor: 'agent', dbPath: fx.dbPath },
      distillation: { proposalDbPath: fx.proposalDbPath, repoId: 'project-memory', actor: 'guest', evidenceWaitMs: 100 },
    });
    const sessionId = 'sess-r4-unauth';
    const agent = { id: sessionId, session: { header: { id: sessionId } } };
    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_verify_config', args: { target: 'board_seg7_rev3', polarity: 'active_high' }, callId: 'u1' }),
      makeErrorResult('Constraint precheck failed'),
      async () => ({ kind: 'accept' }),
    );
    await captureToolResult(fx, { sessionId, seq: 1, callId: 'u2', isError: false, text: 'verified' });
    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_verify_config', args: { target: 'board_seg7_rev3', polarity: 'active_low' }, callId: 'u2' }),
      makeOkResult(),
      async () => ({ kind: 'accept' }),
    );
    const turnRes = await ctrl.handleTurnStopping({ agent, turn: 1 });
    assert.equal(turnRes.status, 'denied');
    assert.equal(turnRes.enqueued.length, 0);
    assert.equal(listProposalsSafe(fx.proposalDbPath).length, 0);
  } finally {
    await fx.cleanup();
  }
});

test('R4-2. Zero-hallucination gate: unresolved, permanent 403, auth 401, and identical-args flake enqueue 0 proposals', async () => {
  const fx = await setupR4Env();
  try {
    const ctrl = createReflectionController({
      memory: { forestManifestPath: fx.manifestPath, actor: 'agent', dbPath: fx.dbPath },
      distillation: { proposalDbPath: fx.proposalDbPath, repoId: 'project-memory', actor: 'agent', evidenceWaitMs: 100 },
    });
    const sessionId = 'sess-r4-nohall';
    const agent = { id: sessionId, session: { header: { id: sessionId } } };

    // 1. Unresolved recoverable failure
    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_unresolved', args: { target: 't1', mode: 'bad' }, callId: 'nh1' }),
      makeErrorResult('Constraint mismatch'),
      async () => ({ kind: 'accept' }),
    );
    // 2. Permanent 403 followed by ok
    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_perm', args: { target: 't2', op: 'read' }, callId: 'nh2' }),
      makeErrorResult('HTTP 403 Forbidden', { code: 'E_FORBIDDEN_403' }),
      async () => ({ kind: 'accept' }),
    );
    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_perm', args: { target: 't2', op: 'query' }, callId: 'nh3' }),
      makeOkResult(),
      async () => ({ kind: 'accept' }),
    );
    // 3. Auth 401 followed by ok
    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_auth', args: { target: 't3', scope: 'a' }, callId: 'nh4' }),
      makeErrorResult('HTTP 401 Unauthorized', { code: 'E_AUTH_401' }),
      async () => ({ kind: 'accept' }),
    );
    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_auth', args: { target: 't3', scope: 'b' }, callId: 'nh5' }),
      makeOkResult(),
      async () => ({ kind: 'accept' }),
    );
    // 4. Identical-args transient flake retry
    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_flake', args: { target: 't4', mode: 'same' }, callId: 'nh6' }),
      makeErrorResult('ETIMEDOUT transient'),
      async () => ({ kind: 'accept' }),
    );
    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_flake', args: { target: 't4', mode: 'same' }, callId: 'nh7' }),
      makeOkResult(),
      async () => ({ kind: 'accept' }),
    );

    const turnRes = await ctrl.handleTurnStopping({ agent, turn: 1 });
    assert.equal(turnRes.status, 'noop');
    assert.equal(turnRes.enqueued.length, 0);
    assert.equal(listProposalsSafe(fx.proposalDbPath).length, 0);
  } finally {
    await fx.cleanup();
  }
});

test('R4-3. Secret/path hygiene: sensitive changed args fail closed; error-text secrets redacted', async () => {
  const fx = await setupR4Env();
  const tracePath = path.join(os.tmpdir(), `mb-r4-trace-${Date.now()}.jsonl`);
  try {
    const ctrl = createReflectionController({
      memory: { forestManifestPath: fx.manifestPath, actor: 'agent', dbPath: fx.dbPath },
      distillation: { proposalDbPath: fx.proposalDbPath, repoId: 'project-memory', actor: 'agent', evidenceWaitMs: 200 },
      traceLogPath: tracePath,
    });
    const sessionId = 'sess-r4-secret';
    const agent = { id: sessionId, session: { header: { id: sessionId } } };

    // Sensitive changed arg only -> fail closed (0 proposals)
    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_secret_tool', args: { target: 'svc_a', apiKey: 'sk-old-1234567890abcd' }, callId: 'sec1' }),
      makeErrorResult('Bad key'),
      async () => ({ kind: 'accept' }),
    );
    await captureToolResult(fx, { sessionId, seq: 1, callId: 'sec2', isError: false, text: 'ok' });
    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_secret_tool', args: { target: 'svc_a', apiKey: 'sk-new-9876543210wxyz' }, callId: 'sec2' }),
      makeOkResult(),
      async () => ({ kind: 'accept' }),
    );
    const r1 = await ctrl.handleTurnStopping({ agent, turn: 1 });
    assert.equal(r1.enqueued.length, 0);

    // Safe param fix where error text contains secret -> redacted in title, content, and trace
    const leaked = 'sk-live-AbCdEf1234567890XyZ';
    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_verify_config', args: { target: 'board_seg7_rev3', polarity: 'active_high' }, callId: 'sec3' }),
      makeErrorResult(`Constraint mismatch with secret ${leaked}`),
      async () => ({ kind: 'accept' }),
    );
    await captureToolResult(fx, { sessionId, seq: 2, callId: 'sec4', isError: false, text: 'ok' });
    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_verify_config', args: { target: 'board_seg7_rev3', polarity: 'active_low' }, callId: 'sec4' }),
      makeOkResult(),
      async () => ({ kind: 'accept' }),
    );
    const r2 = await ctrl.handleTurnStopping({ agent, turn: 2 });
    assert.equal(r2.enqueued.length, 1);

    const props = listProposalsSafe(fx.proposalDbPath);
    assert.equal(props.length, 1);
    assert.equal(props[0].title.includes(leaked), false);
    assert.equal(props[0].content.includes(leaked), false);
    assert.match(props[0].content, /<REDACTED>/);
    const traceRaw = await readFile(tracePath, 'utf8');
    assert.equal(traceRaw.includes(leaked), false);
    assert.equal(traceRaw.includes('active_low'), false);
  } finally {
    await rm(tracePath, { force: true });
    await fx.cleanup();
  }
});

test('R4-4..R4-5 & R4-7..R4-8. Full lifecycle: create -> apply -> verify-pointers -> R2\' hit -> dup skip -> supersede -> stale dropped + commitToolMap + stateDir read-only', async () => {
  const fx = await setupR4Env();
  try {
    const distCfg = {
      proposalDbPath: fx.proposalDbPath,
      repoId: 'project-memory',
      actor: 'agent',
      commitToolMap: { r4_verify_config: ['r4_deploy_commit'] },
      classBToolPatterns: ['r4_verify_*', 'r4_deploy_*'],
      evidenceWaitMs: 300,
    };
    const ctrl = createReflectionController({
      memory: {
        forestManifestPath: fx.manifestPath,
        actor: 'agent',
        dbPath: fx.dbPath,
        classBPreExecute: { enabled: true, toolPatterns: ['r4_deploy_*'] },
      },
      distillation: distCfg,
    });

    // --- Session 1: Discover v1 fix -> enqueue `create` (verify stateDir strictly read-only!) ---
    const s1 = 'sess-r4-s1';
    const a1 = { id: s1, session: { header: { id: s1 } } };
    await captureToolResult(fx, { sessionId: s1, seq: 1, callId: 's1_fail', isError: true, text: 'Error: mismatch' });
    await ctrl.handlePostExecute(
      makeExec({ agent: a1, name: 'r4_verify_config', args: { target: 'board_seg7_rev3', polarity: 'active_high', bit_order: 'abcdefg_lsb' }, callId: 's1_fail' }),
      makeErrorResult('Constraint precheck failed for board_seg7_rev3'),
      async () => ({ kind: 'accept' }),
    );
    await captureToolResult(fx, { sessionId: s1, seq: 2, callId: 's1_ok', isError: false, text: '{"ok":true,"status":"verified"}' });
    await ctrl.handlePostExecute(
      makeExec({ agent: a1, name: 'r4_verify_config', args: { target: 'board_seg7_rev3', polarity: 'active_low', bit_order: 'gfedcba_msb' }, callId: 's1_ok' }),
      makeOkResult(),
      async () => ({ kind: 'accept' }),
    );
    const stateBeforeDistill = await snapshotTree(fx.stateDir);
    const t1 = await ctrl.handleTurnStopping({ agent: a1, turn: 1 });
    const stateAfterDistill = await snapshotTree(fx.stateDir);
    assert.deepEqual(stateAfterDistill, stateBeforeDistill, 'R4-7: stateDir MUST remain strictly read-only during distillation');

    assert.equal(t1.status, 'ok');
    assert.equal(t1.enqueued.length, 1);
    assert.equal(t1.enqueued[0].change_kind, 'create');
    assert.equal(t1.enqueued[0].risk_class, 'B');
    const prop1Id = t1.enqueued[0].proposal_id;
    const prop1 = listProposalsSafe(fx.proposalDbPath).find((p) => p.proposal_id === prop1Id);
    // R4-8: P2-1 commitToolMap OR line emitted + structured JSON (no bare k=v in body)
    assert.match(prop1.content, /^applies_to: tool=r4_verify_config, arg\.target=board_seg7_rev3$/m);
    assert.match(prop1.content, /^applies_to: tool=r4_deploy_commit, arg\.target=board_seg7_rev3$/m);
    assert.match(prop1.content, /Verified Fix JSON: \{"bit_order":"gfedcba_msb","polarity":"active_low"\}/);

    // Apply prop1 via real memory-cli
    const apply1 = await runCliJson([
      'proposals', 'apply',
      '--proposal-db', fx.proposalDbPath,
      '--id', prop1Id,
      '--manifest', fx.manifestPath,
      '--actor', 'admin',
      '--requests-db', fx.requestsDbPath,
      '--lease-db', fx.leaseDbPath,
      '--allowed-root', fx.root,
      '--db', fx.dbPath,
      '--auto-seal',
    ]);
    assert.equal(apply1.code, 0, apply1.out + apply1.err);
    assert.equal(apply1.json.status, 'applied');
    assert.ok(apply1.json.c1 && apply1.json.c2);
    const mru1 = apply1.json.memory_id;
    assert.ok(mru1);

    const vp1 = await runCliJson(['verify-pointers', '--manifest', fx.manifestPath]);
    assert.equal(vp1.code, 0, vp1.out + vp1.err);

    // R2' delivers mru1 on verify AND triggers opt-in pre-execute on deploy_commit, rejects ops/query
    const memCfg = normalizeMemoryConfig({ forestManifestPath: fx.manifestPath, actor: 'agent', dbPath: fx.dbPath });
    const hitVerify = await retrieveVerifiedConstraints({
      memoryConfig: memCfg,
      query: 'r4_verify_config board_seg7_rev3',
      matchContext: { toolName: 'r4_verify_config', args: { target: 'board_seg7_rev3' }, errorMessage: 'mismatch' },
    });
    assert.equal(hitVerify.status, 'hit');
    assert.equal(hitVerify.hits[0].memory_id, mru1);
    assert.ok(hitVerify.hits[0].pointer_id.startsWith('ptr_'));

    const denyDeploy = await ctrl.handlePreExecute(
      makeExec({ agent: { id: 'deploy_chk' }, name: 'r4_deploy_commit', args: { target: 'board_seg7_rev3' }, callId: 'dc1' }),
      async () => ({ kind: 'allow' }),
    );
    assert.equal(denyDeploy.kind, 'deny');
    assert.match(denyDeploy.reason, new RegExp(mru1));

    const opsMiss = await retrieveVerifiedConstraints({
      memoryConfig: memCfg,
      query: 'r4_ops_tool board_seg7_rev3',
      matchContext: { toolName: 'r4_ops_tool', args: { target: 'board_seg7_rev3' }, errorMessage: 'board_seg7_rev3' },
    });
    assert.equal(opsMiss.hits.length, 0);

    // Duplicate suppression: same fix recovered again -> already-covered (0 new proposals)
    const s2 = 'sess-r4-s2';
    const a2 = { id: s2, session: { header: { id: s2 } } };
    await ctrl.handlePostExecute(
      makeExec({ agent: a2, name: 'r4_verify_config', args: { target: 'board_seg7_rev3', polarity: 'active_high', bit_order: 'abcdefg_lsb' }, callId: 's2_fail' }),
      makeErrorResult('Constraint precheck failed for board_seg7_rev3'),
      async () => ({ kind: 'accept' }),
    );
    await captureToolResult(fx, { sessionId: s2, seq: 1, callId: 's2_ok', isError: false, text: 'verified' });
    await ctrl.handlePostExecute(
      makeExec({ agent: a2, name: 'r4_verify_config', args: { target: 'board_seg7_rev3', polarity: 'active_low', bit_order: 'gfedcba_msb' }, callId: 's2_ok' }),
      makeOkResult(),
      async () => ({ kind: 'accept' }),
    );
    const t2 = await ctrl.handleTurnStopping({ agent: a2, turn: 1 });
    assert.equal(t2.enqueued.length, 0);
    assert.equal(t2.skipped[0].reason, 'already-covered');

    // --- Session 3: Spec revised (v2) -> MUST emit `supersede` targeting mru1 ---
    const s3 = 'sess-r4-s3';
    const a3 = { id: s3, session: { header: { id: s3 } } };
    await ctrl.handlePostExecute(
      makeExec({ agent: a3, name: 'r4_verify_config', args: { target: 'board_seg7_rev3', polarity: 'active_high', bit_order: 'abcdefg_lsb' }, callId: 's3_fail' }),
      makeErrorResult('Constraint precheck failed for board_seg7_rev3'),
      async () => ({ kind: 'accept' }),
    );
    await captureToolResult(fx, { sessionId: s3, seq: 1, callId: 's3_ok', isError: false, text: 'verified v2' });
    await ctrl.handlePostExecute(
      makeExec({ agent: a3, name: 'r4_verify_config', args: { target: 'board_seg7_rev3', polarity: 'active_low', bit_order: 'gfedcba_lsb' }, callId: 's3_ok' }),
      makeOkResult(),
      async () => ({ kind: 'accept' }),
    );
    const t3 = await ctrl.handleTurnStopping({ agent: a3, turn: 1 });
    assert.equal(t3.status, 'ok');
    assert.equal(t3.enqueued.length, 1);
    assert.equal(t3.enqueued[0].change_kind, 'supersede');
    assert.deepEqual(t3.enqueued[0].target_memory_ids, [mru1]);
    const prop2Id = t3.enqueued[0].proposal_id;

    const apply2 = await runCliJson([
      'proposals', 'apply',
      '--proposal-db', fx.proposalDbPath,
      '--id', prop2Id,
      '--manifest', fx.manifestPath,
      '--actor', 'admin',
      '--requests-db', fx.requestsDbPath,
      '--lease-db', fx.leaseDbPath,
      '--allowed-root', fx.root,
      '--db', fx.dbPath,
      '--auto-seal',
    ]);
    assert.equal(apply2.code, 0, apply2.out + apply2.err);
    const mru2 = apply2.json.memory_id;
    assert.notEqual(mru2, mru1);

    const conflicts = await runCliJson(['check-conflicts', '--manifest', fx.manifestPath, '--fail-on-conflicts']);
    assert.equal(conflicts.code, 0, conflicts.out + conflicts.err);
    const vp2 = await runCliJson(['verify-pointers', '--manifest', fx.manifestPath]);
    assert.equal(vp2.code, 0, vp2.out + vp2.err);

    // R2' MUST return ONLY mru2 (superseded mru1 dropped!)
    const afterSup = await retrieveVerifiedConstraints({
      memoryConfig: memCfg,
      query: 'r4_verify_config board_seg7_rev3',
      matchContext: { toolName: 'r4_verify_config', args: { target: 'board_seg7_rev3' }, errorMessage: 'mismatch' },
    });
    assert.equal(afterSup.status, 'hit');
    assert.deepEqual(afterSup.hits.map((h) => h.memory_id), [mru2]);
    assert.ok(afterSup.hits[0].verified_fix_json);
    assert.deepEqual(JSON.parse(afterSup.hits[0].verified_fix_json), {
      bit_order: 'gfedcba_lsb',
      polarity: 'active_low',
    });
    assert.equal(afterSup.hits[0].summary.includes('gfedcba_msb'), false);
    assert.equal(afterSup.hits[0].verified_fix_json.includes('gfedcba_msb'), false);
  } finally {
    await fx.cleanup();
  }
});

test('R4-6. Tampered CAS evidence fails closed with 0 proposals enqueued', async () => {
  const fx = await setupR4Env();
  try {
    const ctrl = createReflectionController({
      memory: { forestManifestPath: fx.manifestPath, actor: 'agent', dbPath: fx.dbPath },
      distillation: { proposalDbPath: fx.proposalDbPath, repoId: 'project-memory', actor: 'agent', evidenceWaitMs: 100 },
    });
    const sessionId = 'sess-r4-tamper';
    const agent = { id: sessionId, session: { header: { id: sessionId } } };
    await captureToolResult(fx, { sessionId, seq: 1, callId: 't_ok', isError: false, text: 'verified' });
    const row = (await readCapturedEvents(fx.projectNode.nodeDir, sessionId))[0];
    const hex = row.object_hash.replace(/^sha256:/, '');
    const casPath = path.join(fx.projectNode.sourceStore, 'objects', 'sha256', hex.slice(0, 2), hex.slice(2, 4), hex);
    const buf = Buffer.from(await readFile(casPath));
    buf[0] ^= 0xff;
    await writeFile(casPath, buf);

    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_verify_config', args: { target: 'board_seg7_rev3', polarity: 'active_high' }, callId: 't_fail' }),
      makeErrorResult('Constraint mismatch'),
      async () => ({ kind: 'accept' }),
    );
    await ctrl.handlePostExecute(
      makeExec({ agent, name: 'r4_verify_config', args: { target: 'board_seg7_rev3', polarity: 'active_low' }, callId: 't_ok' }),
      makeOkResult(),
      async () => ({ kind: 'accept' }),
    );
    const turnRes = await ctrl.handleTurnStopping({ agent, turn: 1 });
    assert.equal(turnRes.enqueued.length, 0);
    assert.equal(turnRes.skipped[0].reason, 'evidence-unverified');
    assert.equal(listProposalsSafe(fx.proposalDbPath).length, 0);
  } finally {
    await fx.cleanup();
  }
});

test('R4-9. P2-1 honest truncation marker, unbroken Verified Fix JSON, and tight-budget skip', async () => {
  const fx = await setupR4Env();
  try {
    const tools = createMemoryTools({
      forestManifestPath: fx.manifestPath,
      actor: 'agent',
      dbPath: fx.dbPath,
      enableProposeTool: true,
      proposalDbPath: fx.proposalDbPath,
    });
    const proposeTool = tools.find((t) => t.name === 'memory_propose');

    // (a) Multi-line body > 220B -> line-packed summary + honest ` …[truncated]` marker
    await captureToolResult(fx, { sessionId: 'sess-r4-p21', seq: 1, callId: 'p21_a', isError: false, text: 'multiline verified' });
    const multiBody = [
      'applies_to: tool=r4_verify_multi, arg.target=board_multi_rev1',
      'Line one complete constraint note about polarity alignment for header pin bank A.',
      'Line two complete constraint note about clock edge sampling latency margin on bank B.',
      'Line three overflow constraint note that must be dropped rather than cut silently without marker.',
      'Line four trailing constraint note that also exceeds the two hundred twenty byte summary cap.',
    ].join('\n');
    const pMulti = await proposeTool.execute({
      change_kind: 'create',
      repo_id: 'project-memory',
      title: 'Multi-line truncation check',
      content: multiBody,
      source_session_id: 'sess-r4-p21',
      source_seq: 1,
    });
    assert.equal(pMulti.status, 'pending');
    const applyMulti = await runCliJson([
      'proposals', 'apply',
      '--proposal-db', fx.proposalDbPath,
      '--id', pMulti.proposal_id,
      '--manifest', fx.manifestPath,
      '--actor', 'admin',
      '--requests-db', fx.requestsDbPath,
      '--lease-db', fx.leaseDbPath,
      '--allowed-root', fx.root,
      '--db', fx.dbPath,
      '--auto-seal',
    ]);
    assert.equal(applyMulti.code, 0, applyMulti.out + applyMulti.err);

    // (b) Long Verified Fix JSON (> 220B, ~280B across 5 params) fits intact in maxTotalBytes: 1000
    await captureToolResult(fx, { sessionId: 'sess-r4-p21', seq: 2, callId: 'p21_b', isError: false, text: 'long fix verified' });
    const longFixParams = {
      bank_a_clock_mode: 'ddr_center_aligned_rising_edge_v2',
      bank_b_drive_strength: 'medium_impedance_fifty_ohm_balanced',
      bit_order_profile: 'gfedcba_msb_inverted_strobe_enabled',
      polarity_configuration: 'active_low_open_drain_pullup_internal',
      timing_guard_window: 'four_cycles_setup_three_cycles_hold_ok',
    };
    const longFixJson = JSON.stringify(longFixParams);
    assert.ok(Buffer.byteLength(longFixJson, 'utf8') > 220, `expected > 220B fix JSON, got ${Buffer.byteLength(longFixJson, 'utf8')}`);
    const longFixBody = [
      'applies_to: tool=r4_verify_longfix, arg.target=board_longfix_rev1',
      `Verified Fix JSON: ${longFixJson}`,
      '[verified_lesson] tool: r4_verify_longfix | fingerprint: fp_0123456789abcdef | risk_class: B',
      'Constraint: verify exact five-parameter board initialization profile before committing.',
    ].join('\n');
    const pLong = await proposeTool.execute({
      change_kind: 'create',
      repo_id: 'project-memory',
      title: 'Long JSON check',
      content: longFixBody,
      source_session_id: 'sess-r4-p21',
      source_seq: 2,
    });
    assert.equal(pLong.status, 'pending');
    const applyLong = await runCliJson([
      'proposals', 'apply',
      '--proposal-db', fx.proposalDbPath,
      '--id', pLong.proposal_id,
      '--manifest', fx.manifestPath,
      '--actor', 'admin',
      '--requests-db', fx.requestsDbPath,
      '--lease-db', fx.leaseDbPath,
      '--allowed-root', fx.root,
      '--db', fx.dbPath,
      '--auto-seal',
    ]);
    assert.equal(applyLong.code, 0, applyLong.out + applyLong.err);

    const memCfg = normalizeMemoryConfig({
      forestManifestPath: fx.manifestPath,
      actor: 'agent',
      dbPath: fx.dbPath,
      maxTotalBytes: 1000,
      maxSummaryBytes: 220,
    });

    const multiRes = await retrieveVerifiedConstraints({
      memoryConfig: memCfg,
      query: 'r4_verify_multi board_multi_rev1',
      matchContext: { toolName: 'r4_verify_multi', args: { target: 'board_multi_rev1' }, errorMessage: 'mismatch' },
    });
    assert.equal(multiRes.status, 'hit');
    assert.equal(multiRes.hits[0].summary_truncated, true);
    assert.equal(multiRes.hits[0].summary.endsWith(' …[truncated]'), true);
    assert.ok(Buffer.byteLength(multiRes.hits[0].summary, 'utf8') <= 220);
    assert.ok(multiRes.hits[0].summary.includes('Line two complete constraint note about clock edge sampling latency margin on bank B.'));
    assert.equal(multiRes.hits[0].summary.includes('Line three'), false);

    const longRes = await retrieveVerifiedConstraints({
      memoryConfig: memCfg,
      query: 'r4_verify_longfix board_longfix_rev1',
      matchContext: { toolName: 'r4_verify_longfix', args: { target: 'board_longfix_rev1' }, errorMessage: 'mismatch' },
    });
    assert.equal(longRes.status, 'hit');
    assert.equal(longRes.hits[0].verified_fix_json_too_large, false);
    assert.ok(longRes.hits[0].verified_fix_json);
    assert.deepEqual(JSON.parse(longRes.hits[0].verified_fix_json), longFixParams);

    const fittedOk = fitConstraintNotice({
      emitKind: 'constraint_hint',
      toolName: 'r4_verify_longfix',
      classification: { category: 'recoverable_constraint', code: 'E_MISMATCH', subtype: 'constraint' },
      fingerprint: { fingerprintId: 'fp_0123456789abcdef', normalizedText: 'mismatch' },
      constraints: longRes.hits,
      maxNoticeBytes: 1000,
    });
    assert.ok(fittedOk.notice);
    assert.equal(fittedOk.deliveredConstraints.length, 1);
    const noticeText = fittedOk.notice.content[0].text;
    assert.ok(Buffer.byteLength(noticeText, 'utf8') <= 1000);
    assert.ok(noticeText.includes(`Verified Fix JSON: ${longFixJson}`));

    // (c) maxTotalBytes: 384 too small for complete Verified Fix JSON -> skip cleanly (never slice JSON)
    const fittedTight = fitConstraintNotice({
      emitKind: 'constraint_hint',
      toolName: 'r4_verify_longfix',
      classification: { category: 'recoverable_constraint', code: 'E_MISMATCH', subtype: 'constraint' },
      fingerprint: { fingerprintId: 'fp_0123456789abcdef', normalizedText: 'mismatch' },
      constraints: longRes.hits,
      maxNoticeBytes: 384,
    });
    assert.equal(fittedTight.notice, null);
    assert.deepEqual(fittedTight.deliveredConstraints, []);
  } finally {
    await fx.cleanup();
  }
});

test('R4-10. P2-2 deliverable-aware superseded fallback across A -> B -> C chain', async () => {
  const fx = await setupR4Env();
  try {
    const tools = createMemoryTools({
      forestManifestPath: fx.manifestPath,
      actor: 'agent',
      dbPath: fx.dbPath,
      enableProposeTool: true,
      proposalDbPath: fx.proposalDbPath,
    });
    const proposeTool = tools.find((t) => t.name === 'memory_propose');

    const applyProposal = async (propId) => {
      const res = await runCliJson([
        'proposals', 'apply',
        '--proposal-db', fx.proposalDbPath,
        '--id', propId,
        '--manifest', fx.manifestPath,
        '--actor', 'admin',
        '--requests-db', fx.requestsDbPath,
        '--lease-db', fx.leaseDbPath,
        '--allowed-root', fx.root,
        '--db', fx.dbPath,
        '--auto-seal',
      ]);
      assert.equal(res.code, 0, res.out + res.err);
      return res.json.memory_id;
    };

    const sessionId = 'sess-r4-chain';
    const casPathForSeq = async (seq) => {
      const captured = await readCapturedEvents(fx.projectNode.nodeDir, sessionId);
      const row = captured.find((r) => r.seq === seq);
      const hex = row.object_hash.replace(/^sha256:/, '');
      return path.join(fx.projectNode.sourceStore, 'objects', 'sha256', hex.slice(0, 2), hex.slice(2, 4), hex);
    };

    await captureToolResult(fx, { sessionId, seq: 1, callId: 'c_a', isError: false, text: 'chain version A' });
    const propA = await proposeTool.execute({
      change_kind: 'create',
      repo_id: 'project-memory',
      title: 'Chain A',
      content: 'applies_to: tool=r4_verify_chain, arg.target=board_chain_rev1\nVerified Fix JSON: {"rev":"A"}',
      source_session_id: sessionId,
      source_seq: 1,
    });
    const mruA = await applyProposal(propA.proposal_id);

    await captureToolResult(fx, { sessionId, seq: 2, callId: 'c_b', isError: false, text: 'chain version B' });
    const propB = await proposeTool.execute({
      change_kind: 'supersede',
      repo_id: 'project-memory',
      title: 'Chain B',
      content: 'applies_to: tool=r4_verify_chain, arg.target=board_chain_rev1\nVerified Fix JSON: {"rev":"B"}',
      target_memory_ids: [mruA],
      supersedes: [mruA],
      source_session_id: sessionId,
      source_seq: 2,
    });
    const mruB = await applyProposal(propB.proposal_id);

    await captureToolResult(fx, { sessionId, seq: 3, callId: 'c_c', isError: false, text: 'chain version C' });
    const propC = await proposeTool.execute({
      change_kind: 'supersede',
      repo_id: 'project-memory',
      title: 'Chain C',
      content: 'applies_to: tool=r4_verify_chain, arg.target=board_chain_rev1\nVerified Fix JSON: {"rev":"C"}',
      target_memory_ids: [mruB],
      supersedes: [mruB],
      source_session_id: sessionId,
      source_seq: 3,
    });
    const mruC = await applyProposal(propC.proposal_id);

    const memCfg = normalizeMemoryConfig({
      forestManifestPath: fx.manifestPath,
      actor: 'agent',
      dbPath: fx.dbPath,
    });
    const query = 'r4_verify_chain board_chain_rev1';
    const matchContext = { toolName: 'r4_verify_chain', args: { target: 'board_chain_rev1' }, errorMessage: 'mismatch' };

    // 1. All 3 valid -> only [C], no superseded-replacement-unavailable
    const allValid = await retrieveVerifiedConstraints({ memoryConfig: memCfg, query, matchContext });
    assert.equal(allValid.status, 'hit');
    assert.deepEqual(allValid.hits.map((h) => h.memory_id), [mruC]);
    assert.equal(allValid.hits[0].superseded_replacement_unavailable, false);
    assert.equal(allValid.degraded.includes('superseded-replacement-unavailable'), false);

    // 2. Tamper C CAS -> only [B] with degraded superseded-replacement-unavailable
    const casC = await casPathForSeq(3);
    const origC = Buffer.from(await readFile(casC));
    const badC = Buffer.from(origC);
    badC[0] ^= 0xff;
    await writeFile(casC, badC);

    const onlyB = await retrieveVerifiedConstraints({ memoryConfig: memCfg, query, matchContext });
    assert.equal(onlyB.status, 'hit');
    assert.deepEqual(onlyB.hits.map((h) => h.memory_id), [mruB]);
    assert.equal(onlyB.hits[0].superseded_replacement_unavailable, true);
    assert.equal(onlyB.degraded.includes('superseded-replacement-unavailable'), true);

    // 3. Tamper B CAS too -> A retained as fallback with degraded superseded-replacement-unavailable
    const casB = await casPathForSeq(2);
    const origB = Buffer.from(await readFile(casB));
    const badB = Buffer.from(origB);
    badB[0] ^= 0xff;
    await writeFile(casB, badB);

    const onlyA = await retrieveVerifiedConstraints({ memoryConfig: memCfg, query, matchContext });
    assert.equal(onlyA.status, 'hit');
    assert.deepEqual(onlyA.hits.map((h) => h.memory_id), [mruA]);
    assert.equal(onlyA.hits[0].superseded_replacement_unavailable, true);
    assert.equal(onlyA.degraded.includes('superseded-replacement-unavailable'), true);

    // 4. Restore B (C still tampered) and pass excludeMemoryIds: Set([B]) -> A dropped (no stale fallback!)
    await writeFile(casB, origB);
    const excludedB = await retrieveVerifiedConstraints({
      memoryConfig: memCfg,
      query,
      matchContext,
      excludeMemoryIds: new Set([mruB]),
    });
    assert.equal(excludedB.status, 'all-delivered');
    assert.deepEqual(excludedB.hits, []);
  } finally {
    await fx.cleanup();
  }
});
