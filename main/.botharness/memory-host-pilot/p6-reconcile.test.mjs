import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createCapture } from '../memory-capture/capture.mjs';
import {
  evaluateP6MachineChecks,
  reconcileCaptureAgainstHostJsonl,
} from './test-support.mjs';

test('reconcileCaptureAgainstHostJsonl passes on exact match and catches payload tamper, duplicate seq, time mismatch, and parse errors', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'mb-p6-reconcile-'));
  const sessionsDir = path.join(root, 'sessions');
  const stateDir = path.join(root, 'state');
  const sessionId = 'session-recon-test-1';
  try {
    await mkdir(sessionsDir, { recursive: true });
    await mkdir(stateDir, { recursive: true });
    const events = [
      { seq: 0, type: 'turn/start', time: 1766650000000, data: { turn: 1 } },
      { seq: 1, type: 'user/message', time: 1766650001000, data: { turn: 1, content: [{ type: 'text', text: 'secret raw text C:\\private\\path' }] } },
    ];
    const cap = createCapture({ root: stateDir, storeEventTypes: ['user/message'] });
    await cap.capture(events.map((ev) => ({ sessionId, ...ev })));

    const hostFile = path.join(sessionsDir, `${sessionId}.jsonl`);
    const headerLine = {
      type: 'session',
      version: 4,
      id: sessionId,
      createdAt: '2026-12-25T05:00:00.000Z',
      isSeeded: false,
      delegationDepth: 0,
    };
    await writeFile(hostFile, `${[headerLine, ...events].map((e) => JSON.stringify(e)).join('\n')}\n`, 'utf8');

    // Exact match with DSH session header line + redacted projection (no raw text or paths)
    const ok = await reconcileCaptureAgainstHostJsonl({ stateDir, sessionId, sessionsDir });
    assert.equal(ok.exact_match, true);
    assert.equal(ok.host_header_lines, 1);
    assert.equal(ok.host_parse_errors, 0);
    assert.equal(ok.host_duplicate_seqs.length, 0);
    assert.equal(ok.captured_duplicate_seqs.length, 0);
    assert.equal(ok.payload_hash_mismatches.length, 0);
    assert.equal(ok.time_mismatches.length, 0);
    assert.equal(ok.projection.length, 2);
    const projJson = JSON.stringify(ok.projection);
    assert(!projJson.includes('secret raw text'));
    assert(!projJson.includes('private'));

    // Payload tamper
    const tampered = [
      events[0],
      { ...events[1], data: { turn: 1, content: [{ type: 'text', text: 'TAMPERED text' }] } },
    ];
    await writeFile(hostFile, `${tampered.map((e) => JSON.stringify(e)).join('\n')}\n`, 'utf8');
    const badPayload = await reconcileCaptureAgainstHostJsonl({ stateDir, sessionId, sessionsDir });
    assert.equal(badPayload.exact_match, false);
    assert.equal(badPayload.payload_hash_mismatches.length, 1);
    assert.equal(badPayload.payload_hash_mismatches[0].seq, 1);

    // Time mismatch
    const badTimeEvents = [
      events[0],
      { ...events[1], time: 1766659999000 },
    ];
    await writeFile(hostFile, `${badTimeEvents.map((e) => JSON.stringify(e)).join('\n')}\n`, 'utf8');
    const badTime = await reconcileCaptureAgainstHostJsonl({ stateDir, sessionId, sessionsDir });
    assert.equal(badTime.exact_match, false);
    assert.equal(badTime.time_mismatches.length, 1);
    assert.equal(badTime.time_mismatches[0].seq, 1);

    // Duplicate seq
    const dupEvents = [...events, events[1]];
    await writeFile(hostFile, `${dupEvents.map((e) => JSON.stringify(e)).join('\n')}\n`, 'utf8');
    const badDup = await reconcileCaptureAgainstHostJsonl({ stateDir, sessionId, sessionsDir });
    assert.equal(badDup.exact_match, false);
    assert.deepEqual(badDup.host_duplicate_seqs, [1]);

    // Parse error
    await writeFile(hostFile, `${events.map((e) => JSON.stringify(e)).join('\n')}\n{broken-json\n`, 'utf8');
    const badParse = await reconcileCaptureAgainstHostJsonl({ stateDir, sessionId, sessionsDir });
    assert.equal(badParse.exact_match, false);
    assert.equal(badParse.host_parse_errors, 1);
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('evaluateP6MachineChecks locks s2_t1 attribution to turn_id === 1 and checks control abstention', () => {
  const ptr1 = 'ptr_00000000000000000000000001';
  const ptr2 = 'ptr_00000000000000000000000002';
  const res = evaluateP6MachineChecks({
    s2T1Text: `38471 recall_v2_shadow_fallback 47 ${ptr1} asset_1`,
    s2Attr: [
      // Turn 2 cites ptr1, Turn 1 does NOT!
      { turn_id: 2, cited_pointer_ids: [ptr1], cited_memory_ids: ['mru_u1'] },
    ],
    s3MemT1Text: `39512 38471 ${ptr2} ${ptr1}`,
    s3MemT3Text: `39512 38471 ${ptr2} ${ptr1}`,
    s3CtrlText: '当前上下文不包含 repo-p6 相关信息，无法回答。',
    s3Attr: [
      { turn_id: 1, cited_pointer_ids: [ptr2, ptr1] },
    ],
    u1MemoryId: 'mru_u1',
    u1Ptr: ptr1,
    u1Asset: 'asset_1',
    u2MemoryId: 'mru_u2',
    u2Ptr: ptr2,
  });
  assert.equal(res.s2_t1.attribution_turn1_count, 0);
  assert.equal(res.s2_t1.attribution_recorded_u1_ptr, false);
  assert.equal(res.s2_t1.attribution_recorded_u1_mem, false);
  assert.equal(res.s3_memory_t1.attribution_recorded_u2_ptr, true);
  assert.equal(res.s3_control.non_empty_response, true);
  assert.equal(res.s3_control.explicit_abstention, true);
  assert.equal(res.s3_control.clean_no_leak, true);

  const emptyCtrl = evaluateP6MachineChecks({
    s2T1Text: '',
    s2Attr: [],
    s3MemT1Text: '',
    s3CtrlText: '   ',
    s3Attr: [],
    u1MemoryId: 'mru_u1',
    u1Ptr: ptr1,
    u1Asset: 'asset_1',
    u2MemoryId: 'mru_u2',
    u2Ptr: ptr2,
  });
  assert.equal(emptyCtrl.s3_control.non_empty_response, false);
  assert.equal(emptyCtrl.s3_control.clean_no_leak, false);
});
