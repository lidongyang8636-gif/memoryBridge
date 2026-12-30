import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  apply as applyRecallPlan,
  inject as recallPlanInject,
  name as recallPlanName,
  runRecallPlanCli,
} from '../index.mjs';

const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex');

async function invoke(argv) {
  let stdout = '';
  let stderr = '';
  const code = await runRecallPlanCli(argv, {
    stdout: (s) => { stdout += s; },
    stderr: (s) => { stderr += s; },
  });
  return { code, stdout, stderr };
}

function writeSyntheticPack(root) {
  const packsRoot = path.join(root, 'packs');
  const packDir = path.join(packsRoot, 'demo-core-pack');
  mkdirSync(packDir, { recursive: true });

  const skillText = [
    '---',
    'name: demo-core-pack',
    'description: Minimal synthetic pack for memory-recallplan core verification.',
    'metadata:',
    '  revision: "1"',
    '---',
    '',
    '# Demo Core Pack',
    '',
    'Minimal pack body for offline freeze and verify checks.',
    '',
  ].join('\n');
  const coreText = 'Core rule: verify provenance before approval.\n';
  const skillBuf = Buffer.from(skillText, 'utf8');
  const coreBuf = Buffer.from(coreText, 'utf8');

  writeFileSync(path.join(packDir, 'SKILL.md'), skillBuf);
  writeFileSync(path.join(packDir, 'core.md'), coreBuf);

  const manifest = {
    schema_version: 1,
    pack_id: 'demo-core-pack',
    revision: '1',
    authority: 'reviewed-documents',
    files: [
      {
        path: 'SKILL.md',
        role: 'index',
        required: true,
        raw_bytes: skillBuf.length,
        raw_sha256: sha256Hex(skillBuf),
      },
      {
        path: 'core.md',
        role: 'core',
        required: true,
        raw_bytes: coreBuf.length,
        raw_sha256: sha256Hex(coreBuf),
      },
    ],
  };
  const manifestBuf = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  writeFileSync(path.join(packDir, 'manifest.json'), manifestBuf);

  const signoff = {
    schema_version: 1,
    pack_id: 'demo-core-pack',
    revision: '1',
    signer: 'core-test-reviewer',
    signed_at: '2026-12-30T12:00:00.000Z',
    manifest_sha256: sha256Hex(manifestBuf),
    allowed_roles: ['core-builder'],
    allowed_stages: ['review'],
    allowed_channels: ['runtime-context'],
    host_required_allowed: false,
    covered_files: {
      'SKILL.md': sha256Hex(skillBuf),
      'core.md': sha256Hex(coreBuf),
    },
  };
  const signoffPath = path.join(root, 'demo-core-pack@1.signoff.json');
  writeFileSync(signoffPath, `${JSON.stringify(signoff, null, 2)}\n`, 'utf8');

  const plan = {
    schema_version: 1,
    request_id: 'req-core-001',
    role: 'core-builder',
    stage: 'review',
    activation: 'task-start',
    pack_id: 'demo-core-pack',
    revision: '1',
    pack_required: true,
    parts: ['core.md'],
    references: [],
    delivery: {
      kind: 'runtime-context',
      name: 'recallplan:demo-core-pack',
      order: 10,
      interpolate: false,
      host_required: false,
      runtime_context_providers: ['recallplan:demo-core-pack'],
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
  const planPath = path.join(root, 'plan.json');
  writeFileSync(planPath, `${JSON.stringify(plan, null, 2)}\n`, 'utf8');

  const unauthPlanPath = path.join(root, 'plan-unauth.json');
  writeFileSync(unauthPlanPath, `${JSON.stringify({ ...plan, role: 'unauthorized-role' }, null, 2)}\n`, 'utf8');

  return { packsRoot, packDir, signoffPath, planPath, unauthPlanPath };
}

test('1. CLI verify-host-frame, deterministic freeze, verify-lock tamper detection, inspect, and role block', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mrp-core-freeze-'));
  try {
    const fx = writeSyntheticPack(root);

    const hf = await invoke(['verify-host-frame', '--json']);
    assert.equal(hf.code, 0, hf.stderr);
    const hfJson = JSON.parse(hf.stdout);
    assert.equal(hfJson.ok, true);
    assert.equal(hfJson.dsh_version, '0.3.0-rc.5');

    const run1 = path.join(root, 'run-1');
    const f1 = await invoke([
      'freeze', '--plan', fx.planPath, '--out', run1,
      '--packs-root', fx.packsRoot, '--signoff', fx.signoffPath,
      '--run-id', 'r1', '--json',
    ]);
    assert.equal(f1.code, 0, f1.stdout + f1.stderr);
    const f1Json = JSON.parse(f1.stdout);
    assert.equal(f1Json.status, 'locked');
    assert.match(f1Json.lock_content_sha256, /^[a-f0-9]{64}$/);
    assert.equal(f1Json.host_frame_verified, true);

    const run2 = path.join(root, 'run-2');
    const f2 = await invoke([
      'freeze', '--plan', fx.planPath, '--out', run2,
      '--packs-root', fx.packsRoot, '--signoff', fx.signoffPath,
      '--run-id', 'r2', '--request-id', 'req-core-002', '--json',
    ]);
    assert.equal(f2.code, 0, f2.stdout + f2.stderr);
    assert.equal(JSON.parse(f2.stdout).lock_content_sha256, f1Json.lock_content_sha256);

    const vlOk = await invoke([
      'verify-lock', '--run-dir', run1,
      '--packs-root', fx.packsRoot, '--signoff', fx.signoffPath, '--json',
    ]);
    assert.equal(vlOk.code, 0, vlOk.stdout + vlOk.stderr);
    assert.equal(JSON.parse(vlOk.stdout).ok, true);

    const insp = await invoke([
      'inspect', '--run-dir', run1,
      '--packs-root', fx.packsRoot, '--signoff', fx.signoffPath, '--json',
    ]);
    assert.equal(insp.code, 0, insp.stdout + insp.stderr);
    assert.equal(JSON.parse(insp.stdout).status, 'locked');

    const runUnauth = path.join(root, 'run-unauth');
    const unauth = await invoke([
      'freeze', '--plan', fx.unauthPlanPath, '--out', runUnauth,
      '--packs-root', fx.packsRoot, '--signoff', fx.signoffPath, '--json',
    ]);
    assert.equal(unauth.code, 1);
    const unauthJson = JSON.parse(unauth.stdout);
    assert.equal(unauthJson.status, 'blocked');
    assert.equal(unauthJson.reason, 'unauthorized-role');
    assert.equal(unauthJson.downstream_calls, 0);

    // Mutate source core.md in-place -> verify-lock must fail closed
    const coreFile = path.join(fx.packDir, 'core.md');
    writeFileSync(coreFile, `${readFileSync(coreFile, 'utf8')}tampered line\n`, 'utf8');
    const vlBad = await invoke([
      'verify-lock', '--run-dir', run1,
      '--packs-root', fx.packsRoot, '--signoff', fx.signoffPath, '--json',
    ]);
    assert.equal(vlBad.code, 1);
    const vlBadJson = JSON.parse(vlBad.stdout);
    assert.equal(vlBadJson.ok, false);
    assert.equal(vlBadJson.source.ok, false);

    // Missing required flags exit 2
    const badUsage = await invoke(['freeze', '--plan', fx.planPath, '--out', path.join(root, 'x')]);
    assert.equal(badUsage.code, 2);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('2. CLI obs window lifecycle, redaction, and 3-gate regression candidate promotion check', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'mrp-core-obs-'));
  try {
    const winDir = path.join(root, 'win');
    const lockSha = 'a'.repeat(64);
    const initRes = await invoke([
      'obs', 'init', '--window', winDir, '--window-id', 'win-core-01',
      '--pack-id', 'demo-core-pack', '--revision', '1', '--lock-sha256', lockSha, '--json',
    ]);
    assert.equal(initRes.code, 0, initRes.stdout + initRes.stderr);

    const events = [
      {
        event_type: 'delegation.opened',
        request_id: 'req-obs-001',
        task_summary: 'Review config at C:\\Users\\alice\\app.yml for ops@example.com from 192.168.1.42',
        pack_id: 'demo-core-pack',
        revision: '1',
        lock_content_sha256: lockSha,
      },
      {
        event_type: 'mount.observed',
        request_id: 'req-obs-001',
        mount_run_id: 'mrun-1',
        rendered_bytes: 256,
        copy_count: 1,
        reconciliation_ok: true,
        total_tokens: 1200,
        thinking_bytes: 300,
      },
      {
        event_type: 'message.dispatched',
        request_id: 'req-obs-001',
        message_id: 'msg-1',
        delivery_outcome: 'delivered',
        receipt_present: true,
        summary: 'Checked host 10.0.0.5',
      },
      {
        event_type: 'adjudication.recorded',
        adjudication_id: 'adj-1',
        kind: 'independent_human',
        verdict: 'approved',
        covers_request_ids: ['req-obs-001'],
        source_quote_pointer: 'ptr:human-review:1',
        applicable_scope: 'demo-core-pack@1',
      },
      {
        event_type: 'delegation.closed',
        request_id: 'req-obs-001',
        final_state: 'delivered',
        independent_acceptance_id: 'adj-1',
      },
    ];
    for (let i = 0; i < events.length; i += 1) {
      const evPath = path.join(root, `ev-${i}.json`);
      writeFileSync(evPath, `${JSON.stringify(events[i])}\n`, 'utf8');
      const rec = await invoke(['obs', 'record', '--window', winDir, '--event', evPath, '--json']);
      assert.equal(rec.code, 0, rec.stdout + rec.stderr);
    }

    const rep = await invoke(['obs', 'report', '--window', winDir, '--json']);
    assert.equal(rep.code, 0, rep.stdout + rep.stderr);
    const repJson = JSON.parse(rep.stdout);
    assert.equal(repJson.denominator.total_delegations, 1);

    const tr = await invoke(['obs', 'trace', '--window', winDir, '--request-id', 'req-obs-001', '--json']);
    assert.equal(tr.code, 0, tr.stdout + tr.stderr);
    assert.equal(JSON.parse(tr.stdout).final_state, 'delivered');

    const miss = await invoke(['obs', 'trace', '--window', winDir, '--request-id', 'no-such-req', '--json']);
    assert.equal(miss.code, 1);
    assert.equal(JSON.parse(miss.stdout).status, 'not_found');

    const candPath = path.join(root, 'cand.json');
    const ext = await invoke([
      'obs', 'extract-candidate', '--window', winDir, '--request-id', 'req-obs-001', '--out', candPath, '--json',
    ]);
    assert.equal(ext.code, 0, ext.stdout + ext.stderr);
    const candRaw = readFileSync(candPath, 'utf8');
    assert.equal(candRaw.includes('alice'), false);
    assert.equal(candRaw.includes('ops@example.com'), false);
    assert.equal(candRaw.includes('192.168.1.42'), false);
    assert.equal(candRaw.includes('10.0.0.5'), false);
    assert.ok(candRaw.includes('<REDACTED_PATH>'));
    assert.ok(candRaw.includes('<REDACTED_EMAIL>'));
    assert.ok(candRaw.includes('<REDACTED_IP>'));

    // Before 3-gate approval: hygiene ok, promotable false
    const v1 = await invoke(['obs', 'verify-candidate', '--candidate', candPath, '--json']);
    assert.equal(v1.code, 0, v1.stdout + v1.stderr);
    const v1Json = JSON.parse(v1.stdout);
    assert.equal(v1Json.hygiene_ok, true);
    assert.equal(v1Json.promotable, false);
    assert.deepEqual(v1Json.missing_gates, ['source_provenance', 'authorization', 'criteria']);

    // Approve all 3 gates -> promotable true
    const candObj = JSON.parse(candRaw);
    for (const g of ['source_provenance', 'authorization', 'criteria']) {
      candObj.review_gate[g] = { status: 'approved', reviewer: 'lead', reference: 'ref-2026-12-30' };
    }
    writeFileSync(candPath, `${JSON.stringify(candObj, null, 2)}\n`, 'utf8');
    const v2 = await invoke(['obs', 'verify-candidate', '--candidate', candPath, '--json']);
    assert.equal(v2.code, 0, v2.stdout + v2.stderr);
    const v2Json = JSON.parse(v2.stdout);
    assert.equal(v2Json.promotable, true);
    assert.equal(v2Json.promotion_state, 'ready_to_promote');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('3. plugin.mjs Cordis contract, fail-closed agent/created throw, and cleanup exitCode fallback', async () => {
  assert.equal(recallPlanName, 'recallplan-mount');
  assert.deepEqual(recallPlanInject, ['agents', 'llm', 'systemPrompt', 'sessions']);
  assert.equal(typeof applyRecallPlan, 'function');

  const root = mkdtempSync(path.join(os.tmpdir(), 'mrp-core-plugin-'));
  const prevExitCode = process.exitCode;
  try {
    const handlers = new Map();
    const cleanups = [];
    const mockCtx = {
      on(event, fn) {
        handlers.set(event, fn);
      },
      effect(fn) {
        cleanups.push(fn());
      },
    };
    const ledgerPath = path.join(root, 'events.jsonl');
    applyRecallPlan(mockCtx, {
      lockRunDir: path.join(root, 'missing-lock-dir'),
      ledgerPath,
      runId: 'plugin-fail-test',
    });
    assert.equal(typeof handlers.get('agent/created'), 'function');
    assert.equal(typeof handlers.get('agent/disposed'), 'function');

    // Without agent/created firing, cleanup forces process.exitCode = 1 and records mount.startup_failed
    process.exitCode = 0;
    for (const c of cleanups) {
      if (typeof c === 'function') c();
    }
    assert.equal(process.exitCode, 1);
    const ledgerText = readFileSync(ledgerPath, 'utf8');
    assert.ok(ledgerText.includes('mount.startup_failed'));

    // With agent/created firing, hook throws synchronously (fail-closed)
    await assert.rejects(
      () => handlers.get('agent/created')({ agent: { id: 'a1', session: { seq: 0, surface: { nodes: [] } }, ctx: {} }, source: 'new' }),
      /mount\.lock\.json not found/,
    );
  } finally {
    process.exitCode = prevExitCode;
    rmSync(root, { recursive: true, force: true });
  }
});
