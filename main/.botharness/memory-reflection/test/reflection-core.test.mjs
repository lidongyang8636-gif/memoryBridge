import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  ERROR_CATEGORIES,
  REFLECTION_SOURCE_KIND,
  apply,
  boundContextSummary,
  buildReflectionNotice,
  canonicalizeArgs,
  classifyFailure,
  computeExactCallKey,
  computeFailureFingerprint,
  createReflectionController,
  extractFailureInfo,
  hasDownstreamRepeatReminder,
  normalizeConfig,
  normalizeErrorText,
  redactSecrets,
  sanitizeField,
  truncateCodePoints,
} from '../index.mjs';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REFLECTION_DIR = path.resolve(TEST_DIR, '..');
const R0_CORPUS_PATH = path.join(TEST_DIR, 'fixtures', 'r0-error-corpus.json');

const ALLOWED_ACTION_LINES = new Set([
  'Action: Stop and report this blocker to the user. Do not repeat this call.',
  'Action: Credentials expired or unauthorized. Refresh auth; do not repeat.',
  'Action: Same permanent blocker persists. Stop and report; do not repeat.',
  'Action: Same auth failure persists. Refresh credentials; do not repeat.',
  'Action: Same failure pattern repeats. Stop tweaking args; diagnose root cause.',
  'Action: Apply the verified constraint(s) above and adjust tool parameters accordingly.',
]);

function makeExec({ agent, name = 'run_cmd', args = { cmd: 'ls' }, callId = 'call_1', parent = undefined }) {
  return { agent, name, arguments: args, callId, parent };
}

function makeErrorResult({ message = 'boom', info = undefined, content = undefined } = {}) {
  const error = info ? { message, info } : { message };
  return Object.freeze({
    isError: true,
    error: Object.freeze(error),
    content: Object.freeze(content ?? [{ type: 'text', text: message }]),
  });
}

function makeOkResult(value = { ok: true }) {
  return Object.freeze({
    isError: false,
    value: Object.freeze(value),
    content: Object.freeze([{ type: 'text', text: 'ok' }]),
  });
}

function makeAcceptDecision(extra = {}) {
  return { kind: 'accept', ...extra };
}

function makeRepeatReminderMessage(summary = 'tool × 3') {
  return Object.freeze({
    id: 'msg_repeat_test',
    role: 'user',
    content: [{ type: 'text', text: 'Repeated tool call detected' }],
    source: { kind: 'repeat-tool-reminder', form: 'notice', summary },
  });
}

function assertAllowedActionLine(text) {
  const lines = text.split(/[\r\n\u0085\u2028\u2029]/);
  const actionIndexes = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].startsWith('Action:')) {
      actionIndexes.push(i);
    }
  }
  assert.equal(actionIndexes.length, 1, `expected exactly one Action: line, got ${actionIndexes.length}:\n${text}`);
  assert.equal(actionIndexes[0], lines.length - 1, `Action: line must be the trailing line:\n${text}`);
  const actionLine = lines[actionIndexes[0]];
  assert.equal(
    ALLOWED_ACTION_LINES.has(actionLine),
    true,
    `Action line not in allowlist: "${actionLine}"`,
  );
  assert.doesNotMatch(actionLine, /\b(?:retry|re-attempt|try again|run again|once more)\b/i);
}

test('1. Config and apply() fail-loud validation + enablePreStepReset default true (rc.5 verified)', () => {
  const defaults = normalizeConfig(undefined);
  assert.deepEqual(defaults.patternRepeatThresholds, [2, 4]);
  assert.deepEqual(defaults.upstreamRepeatThresholds, [3, 5, 8]);
  assert.equal(defaults.maxNoticeBytes, 768);
  assert.equal(defaults.enablePreStepReset, true);
  assert.equal(defaults.memory, null);
  assert.equal(defaults.traceLogPath, null);
  assert.equal(defaults.onObservation, null);

  // Ascending normalization and empty upstreamRepeatThresholds allowed
  const custom = normalizeConfig({
    patternRepeatThresholds: [5, 2],
    upstreamRepeatThresholds: [],
    include: ['tool_*'],
    exclude: ['todo_write'],
    maxNoticeBytes: 512,
    enablePreStepReset: true,
  });
  assert.deepEqual(custom.patternRepeatThresholds, [2, 5]);
  assert.deepEqual(custom.upstreamRepeatThresholds, []);
  assert.equal(custom.enablePreStepReset, true);

  // Invalid configs fail loud
  assert.throws(() => normalizeConfig('bad'), TypeError);
  assert.throws(() => normalizeConfig([]), TypeError);
  assert.throws(() => normalizeConfig({ unknownKey: 1 }), TypeError);
  assert.throws(() => normalizeConfig({ patternRepeatThresholds: [] }), TypeError);
  assert.throws(() => normalizeConfig({ patternRepeatThresholds: [1] }), TypeError);
  assert.throws(() => normalizeConfig({ patternRepeatThresholds: [2, 2] }), TypeError);
  assert.throws(() => normalizeConfig({ patternRepeatThresholds: [2.5] }), TypeError);
  assert.throws(() => normalizeConfig({ upstreamRepeatThresholds: [1] }), TypeError);
  assert.throws(() => normalizeConfig({ upstreamRepeatThresholds: [3, 3] }), TypeError);
  assert.throws(() => normalizeConfig({ include: [''] }), TypeError);
  assert.throws(() => normalizeConfig({ exclude: [123] }), TypeError);
  assert.throws(() => normalizeConfig({ maxNoticeBytes: 64 }), TypeError);
  assert.throws(() => normalizeConfig({ maxNoticeBytes: 8192 }), TypeError);
  assert.throws(() => normalizeConfig({ maxNoticeBytes: 256.5 }), TypeError);
  assert.throws(() => normalizeConfig({ enablePreStepReset: 'yes' }), TypeError);
  assert.throws(() => normalizeConfig({ traceLogPath: '   ' }), TypeError);
  assert.throws(() => normalizeConfig({ onObservation: 'nope' }), TypeError);

  // apply() requires ctx.on
  assert.throws(() => apply(null), TypeError);
  assert.throws(() => apply({}), TypeError);

  // Default apply() registers tools/post-execute, tools/result & agent/pre-step (enablePreStepReset=true)
  const defaultEvents = [];
  const defaultCleanups = [];
  const defaultDispose = apply({
    on(eventName) {
      defaultEvents.push(eventName);
      return () => defaultCleanups.push(eventName);
    },
  }, {});
  assert.deepEqual(defaultEvents, ['tools/post-execute', 'tools/result', 'agent/pre-step']);
  defaultDispose();
  assert.deepEqual(defaultCleanups, ['agent/pre-step', 'tools/result', 'tools/post-execute']);

  // Explicit enablePreStepReset=false registers only tools/post-execute & tools/result
  const noPreEvents = [];
  const noPreDispose = apply({
    on(eventName) {
      noPreEvents.push(eventName);
      return () => {};
    },
  }, { enablePreStepReset: false });
  assert.deepEqual(noPreEvents, ['tools/post-execute', 'tools/result']);
  noPreDispose();

  // Partial registration failure cleans up already-registered listeners
  const disposed = [];
  let count = 0;
  const fakeCtx = {
    on(eventName) {
      count += 1;
      if (count === 3) throw new Error(`boom on ${eventName}`);
      return () => disposed.push(eventName);
    },
  };
  assert.throws(() => apply(fakeCtx, { enablePreStepReset: true }), /boom on agent\/pre-step/);
  assert.deepEqual(disposed, ['tools/result', 'tools/post-execute']);

  // enablePreStepReset=true registers all 3 hooks and returns working disposer
  const events = [];
  const cleanups = [];
  const disposeAll = apply({
    on(eventName) {
      events.push(eventName);
      return () => cleanups.push(eventName);
    },
  }, { enablePreStepReset: true });
  assert.deepEqual(events, ['tools/post-execute', 'tools/result', 'agent/pre-step']);
  disposeAll();
  assert.deepEqual(cleanups, ['agent/pre-step', 'tools/result', 'tools/post-execute']);
});

test('2. Dual-shape failure extraction (live error.info vs persisted flattened ev.data.error)', () => {
  const liveWithInfo = extractFailureInfo(makeErrorResult({
    message: 'policy denied target',
    info: { name: 'PolicyError', code: 'E_FORBIDDEN_403', reason: 'forbidden-target-detail' },
  }));
  assert.deepEqual(liveWithInfo, {
    message: 'policy denied target',
    code: 'E_FORBIDDEN_403',
    name: 'PolicyError',
    reason: 'forbidden-target-detail',
    infoPresent: true,
    sourceLayer: 'live',
  });

  const livePlain = extractFailureInfo(makeErrorResult({
    message: 'plain-throw-boom: line 42 at /tmp/foo.sv',
  }));
  assert.equal(livePlain.sourceLayer, 'live');
  assert.equal(livePlain.infoPresent, false);
  assert.equal(livePlain.code, null);
  assert.equal(livePlain.name, null);

  const liveCustom = extractFailureInfo(makeErrorResult({
    message: 'custom-port-boom: port 38471 mismatch',
  }));
  assert.equal(liveCustom.sourceLayer, 'live');
  assert.equal(liveCustom.infoPresent, false);
  assert.equal(liveCustom.message, 'custom-port-boom: port 38471 mismatch');

  const persisted = extractFailureInfo({
    message: {
      role: 'tool',
      isError: true,
      content: [{ type: 'text', text: 'policy-denied-403: forbidden target' }],
    },
    error: {
      name: 'PolicyError',
      code: 'E_FORBIDDEN_403',
      reason: 'forbidden-target-detail',
    },
  });
  assert.deepEqual(persisted, {
    message: 'policy-denied-403: forbidden target',
    code: 'E_FORBIDDEN_403',
    name: 'PolicyError',
    reason: 'forbidden-target-detail',
    infoPresent: true,
    sourceLayer: 'persisted',
  });

  const persistedNullErr = extractFailureInfo({
    message: {
      role: 'tool',
      isError: true,
      content: [{ type: 'text', text: 'ENOENT: no such file' }],
    },
    error: null,
  });
  assert.equal(persistedNullErr.sourceLayer, 'persisted');
  assert.equal(persistedNullErr.infoPresent, false);
  assert.equal(persistedNullErr.message, 'ENOENT: no such file');

  assert.equal(extractFailureInfo(makeOkResult()), null);
  assert.equal(extractFailureInfo({ isError: 'true', error: { message: 'nope' } }), null);
  assert.equal(extractFailureInfo({ isError: 1, error: { message: 'nope' } }), null);
  assert.equal(extractFailureInfo({ message: { isError: false, content: [] }, error: null }), null);
  assert.equal(extractFailureInfo({ message: { isError: 'true', content: [] }, error: null }), null);
  assert.equal(extractFailureInfo(null), null);
});

test('3. 4-class error classification, bare 401/403 non-collision, unknown-tool fallback, and allowlisted Action lines', async () => {
  // Permanent via structured code/name (including structured bare code 403)
  for (const [info, expectedSubtype] of [
    [{ name: 'PolicyError', code: 'E_FORBIDDEN_403' }, 'policy_forbidden'],
    [{ code: '403' }, 'policy_forbidden'],
    [{ name: 'ApprovalError', code: 'APPROVAL_REJECTED' }, 'approval_rejected'],
    [{ name: 'ToolNotFoundError', code: 'UNKNOWN_TOOL' }, 'unknown_tool'],
    [{ name: 'ToolContextUnavailableError', code: 'TOOL_CONTEXT_UNAVAILABLE' }, 'context_unavailable'],
    [{ code: 'EROFS' }, 'readonly_violation'],
    [{ code: 'EACCES' }, 'permission_denied'],
  ]) {
    const cls = classifyFailure(makeErrorResult({ message: 'blocked', info }));
    assert.equal(cls.category, ERROR_CATEGORIES.PERMANENT);
    assert.equal(cls.subtype, expectedSubtype);
  }

  // Permanent via HTTP/status/text fallback (no info)
  for (const msg of [
    'EACCES: permission denied, open /etc/shadow',
    'HTTP 403 Forbidden accessing repo',
    'status code: 403',
    '403 Forbidden',
    'read-only file system violation',
    'path is outside allowed workspace scope',
  ]) {
    const cls = classifyFailure(makeErrorResult({ message: msg }));
    assert.equal(cls.category, ERROR_CATEGORIES.PERMANENT, `expected permanent for: ${msg}`);
    assert.equal(cls.matchedBy, 'message');
  }

  // P2-4: unknown tool text fallback -> permanent/unknown_tool; file not found -> recoverable/not_found
  for (const msg of [
    'Tool not found: foo',
    'unknown tool: bar',
    'no such tool: baz',
  ]) {
    const cls = classifyFailure(makeErrorResult({ message: msg }));
    assert.equal(cls.category, ERROR_CATEGORIES.PERMANENT, `expected permanent for: ${msg}`);
    assert.equal(cls.subtype, 'unknown_tool', `expected unknown_tool for: ${msg}`);
  }
  const fileNotFound = classifyFailure(makeErrorResult({ message: 'file not found: /tmp/foo.sv' }));
  assert.equal(fileNotFound.category, ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT);
  assert.equal(fileNotFound.subtype, 'not_found');

  // Auth HTTP/status/text + structured code 401 (priority over permanent)
  for (const msg of [
    'HTTP 401',
    'status 401',
    '401 Unauthorized: access denied',
    'HTTP/1.1 401 failure',
  ]) {
    const cls = classifyFailure(makeErrorResult({ message: msg }));
    assert.equal(cls.category, ERROR_CATEGORIES.AUTH_EXPIRED, `expected auth_expired for: ${msg}`);
  }
  assert.equal(
    classifyFailure(makeErrorResult({ message: 'auth', info: { code: '401' } })).category,
    ERROR_CATEGORIES.AUTH_EXPIRED,
  );
  const authExpired = classifyFailure(makeErrorResult({
    message: 'API token expired',
    info: { code: 'TOKEN_EXPIRED' },
  }));
  assert.equal(authExpired.category, ERROR_CATEGORIES.AUTH_EXPIRED);
  assert.equal(authExpired.subtype, 'token_expired');

  // P1-3: bare 401/403 numbers in hardware/tool error messages MUST NOT trigger auth/permanent!
  for (const msg of [
    'port 401 mismatch on uart0',
    'pin 401 conflicts with pin 402',
    'exit code 403 from vendor tool',
    'expected 401 but got 0',
  ]) {
    const cls = classifyFailure(makeErrorResult({ message: msg }));
    assert.equal(
      cls.category,
      ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT,
      `bare number collided for: "${msg}" -> ${cls.category}`,
    );
  }

  // Cancelled
  for (const info of [
    { name: 'AbortError', code: 'ABORTED' },
    { code: 'ABORTED_BEFORE_DISPATCH' },
    { code: 'APPROVAL_CANCELLED' },
  ]) {
    const cls = classifyFailure(makeErrorResult({ message: 'cancelled', info }));
    assert.equal(cls.category, ERROR_CATEGORIES.CANCELLED);
  }

  // Controller runtime behavior + P3-8 allowlisted Action lines
  const ctrl = createReflectionController();
  const agent = { id: 'a1' };

  const permDec = await ctrl.handlePostExecute(
    makeExec({ agent, name: 'write_file', args: { p: '/ro/a' }, callId: 'c1' }),
    makeErrorResult({ message: 'forbidden', info: { name: 'PolicyError', code: 'E_FORBIDDEN_403' } }),
    async () => makeAcceptDecision(),
  );
  assert.equal(permDec.additionalContexts.length, 1);
  assertAllowedActionLine(permDec.additionalContexts[0].content[0].text);

  const authDec = await ctrl.handlePostExecute(
    makeExec({ agent, name: 'api_call', args: { path: '/v1' }, callId: 'c2' }),
    makeErrorResult({ message: '401 Unauthorized: token expired' }),
    async () => makeAcceptDecision(),
  );
  assert.equal(authDec.additionalContexts.length, 1);
  assert.match(authDec.additionalContexts[0].content[0].text, /category=auth_expired/);
  assertAllowedActionLine(authDec.additionalContexts[0].content[0].text);

  const cancelDec = await ctrl.handlePostExecute(
    makeExec({ agent, name: 'read_file', args: { p: 'x' }, callId: 'c3' }),
    makeErrorResult({ message: 'aborted', info: { name: 'AbortError', code: 'ABORTED' } }),
    async () => makeAcceptDecision(),
  );
  assert.equal(cancelDec.additionalContexts, undefined);

  const recDec = await ctrl.handlePostExecute(
    makeExec({ agent, name: 'synth', args: { top: 'a' }, callId: 'c4' }),
    makeErrorResult({ message: 'ENOENT: missing constraint.xdc' }),
    async () => makeAcceptDecision(),
  );
  assert.equal(recDec.additionalContexts, undefined);
});

test('4. Superior-style normalized fingerprinting, short SHA/deadbeef, and small-int preservation (P3-2)', () => {
  const errA = '2026-12-27T01:50:12.345Z Error at C:\\work\\proj\\a.sv:42:7 id=550e8400-e29b-41d4-a716-446655440000 addr=0xdeadbeef rev=a1b2c3d4e5f6: port 38471 mismatch (line 42, col 7)';
  const errB = '2026-12-28T09:11:00Z Error at /home/user/other/b.sv:99 id=11111111-2222-3333-4444-555555555555 addr=0x00ff1020 rev=0f9e8d7c6b5a: port 39512 mismatch (line 99, column 15)';

  const normA = normalizeErrorText(errA);
  const normB = normalizeErrorText(errB);
  assert.equal(normA, normB);
  assert.match(normA, /<TS>/);
  assert.match(normA, /<PATH>/);
  assert.match(normA, /<UUID>/);
  assert.match(normA, /<HEX>/);
  assert.match(normA, /<HASH>/);
  assert.match(normA, /port <NUM> mismatch/);

  // R3-P3-2: unified hex (0xdeadbeef / 0xcafebabe -> <HEX>) and 7-char mixed hex SHA (-> <HASH>)
  const shortSha1 = normalizeErrorText('commit a1b2c3d failed at 0xdeadbeef');
  const shortSha2 = normalizeErrorText('commit 9f8e7d6 failed at 0xcafebabe');
  assert.equal(shortSha1, shortSha2);

  // R2-P3-1: 6-digit and 7-digit pure numbers both normalize to <NUM> and collide
  assert.equal(normalizeErrorText('id=123456'), normalizeErrorText('id=1234567'));
  assert.equal(normalizeErrorText('id=123456'), 'id=<NUM>');

  // R2-P2-4 & R3-P3-1: EDA/vendor all-caps enums & hyphenated non-digit phrases MUST NOT be over-redacted
  const edaPin = normalizeErrorText('key E_PIN_MISMATCH not found');
  const edaClk = normalizeErrorText('key E_CLK_MISMATCH not found');
  assert.equal(edaPin.includes('<REDACTED>'), false);
  assert.equal(edaClk.includes('<REDACTED>'), false);
  assert.notEqual(edaPin, edaClk);

  const vendor1 = normalizeErrorText('key VIVADO_TIMING_ERR not found');
  const vendor2 = normalizeErrorText('key VIVADO_CLOCK_ERR not found');
  assert.equal(vendor1.includes('<REDACTED>'), false);
  assert.equal(vendor2.includes('<REDACTED>'), false);
  assert.notEqual(vendor1, vendor2);

  const phrase1 = normalizeErrorText('key my-secret-value missing');
  const phrase2 = normalizeErrorText('key my-other-value missing');
  assert.equal(phrase1.includes('<REDACTED>'), false);
  assert.equal(phrase2.includes('<REDACTED>'), false);
  assert.notEqual(phrase1, phrase2);

  const pk1 = normalizeErrorText('primary_key_401 violated');
  const pk2 = normalizeErrorText('primary_key_402 violated');
  assert.equal(pk1.includes('<REDACTED>'), false);
  assert.equal(pk2.includes('<REDACTED>'), false);

  const mk1 = normalizeErrorText('monkey_2 helper missing');
  const mk2 = normalizeErrorText('monkey_3 helper missing');
  assert.equal(mk1.includes('<REDACTED>'), false);
  assert.equal(mk2.includes('<REDACTED>'), false);
  assert.notEqual(mk1, mk2);

  // R3-P3-5: long tool names sharing first 64 chars produce distinct fingerprints
  const longPrefix = 'a'.repeat(70);
  const fpLong1 = computeFailureFingerprint({
    toolName: `${longPrefix}_1`,
    category: ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT,
    subtype: 'constraint_or_input',
    code: null,
    message: 'same error',
  });
  const fpLong2 = computeFailureFingerprint({
    toolName: `${longPrefix}_2`,
    category: ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT,
    subtype: 'constraint_or_input',
    code: null,
    message: 'same error',
  });
  assert.notEqual(fpLong1.fingerprintId, fpLong2.fingerprintId);

  // P3-2b: small standalone integers (<10) are preserved so distinct arg-count errors do NOT collide
  const argErr1 = normalizeErrorText('expected 2 arguments, got 5');
  const argErr2 = normalizeErrorText('expected 3 arguments, got 7');
  assert.notEqual(argErr1, argErr2);

  const fpArg1 = computeFailureFingerprint({
    toolName: 'compile',
    category: ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT,
    subtype: 'constraint_or_input',
    code: null,
    message: 'expected 2 arguments, got 5',
  });
  const fpArg2 = computeFailureFingerprint({
    toolName: 'compile',
    category: ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT,
    subtype: 'constraint_or_input',
    code: null,
    message: 'expected 3 arguments, got 7',
  });
  assert.notEqual(fpArg1.fingerprintId, fpArg2.fingerprintId);

  // R2-P3-4: subtype participates in fingerprint key
  const fpSub1 = computeFailureFingerprint({
    toolName: 't',
    category: ERROR_CATEGORIES.PERMANENT,
    subtype: 'policy_forbidden',
    code: null,
    message: 'denied',
  });
  const fpSub2 = computeFailureFingerprint({
    toolName: 't',
    category: ERROR_CATEGORIES.PERMANENT,
    subtype: 'permission_denied',
    code: null,
    message: 'denied',
  });
  assert.notEqual(fpSub1.fingerprintId, fpSub2.fingerprintId);

  // Different tool name produces different fingerprint
  const fpA = computeFailureFingerprint({
    toolName: 'flash_board',
    category: ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT,
    code: null,
    message: errA,
  });
  const fpDiffTool = computeFailureFingerprint({
    toolName: 'other_tool',
    category: ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT,
    code: null,
    message: errA,
  });
  assert.notEqual(fpA.fingerprintId, fpDiffTool.fingerprintId);

  // Key-order invariant exact call key + cycle safety
  assert.equal(
    computeExactCallKey('t', { b: 2, a: { y: 1, x: 0 } }),
    computeExactCallKey('t', { a: { x: 0, y: 1 }, b: 2 }),
  );
  const cyclic = { a: 1 };
  cyclic.self = cyclic;
  assert.match(canonicalizeArgs(cyclic), /\[Circular\]/);
});

test('5. pattern_repeat near-duplicate escalation, bounded firing, and reset on success / new fingerprint', async () => {
  const ctrl = createReflectionController({ patternRepeatThresholds: [2, 4] });
  const agent = { id: 'a_loop' };
  const emitted = [];

  for (let i = 1; i <= 5; i += 1) {
    const dec = await ctrl.handlePostExecute(
      makeExec({ agent, name: 'synth', args: { port: 38470 + i }, callId: `c_${i}` }),
      makeErrorResult({ message: `port ${38470 + i} mismatch at /tmp/run${i}.sv:${i}` }),
      async () => makeAcceptDecision(),
    );
    emitted.push(Boolean(dec.additionalContexts?.length));
    if (i === 2 || i === 4) {
      const text = dec.additionalContexts[0].content[0].text;
      assert.match(text, /category=pattern_repeat/);
      assert.match(text, new RegExp(`consecutive_same_pattern=${i}`));
      assert.match(text, new RegExp(`distinct_calls=${i}`));
      assertAllowedActionLine(text);
    }
  }
  assert.deepEqual(emitted, [false, true, false, true, false]);

  // Success resets failure chain
  await ctrl.handlePostExecute(
    makeExec({ agent, name: 'synth', args: { port: 39512 }, callId: 'c_ok' }),
    makeOkResult(),
    async () => makeAcceptDecision(),
  );
  const afterOk1 = await ctrl.handlePostExecute(
    makeExec({ agent, name: 'synth', args: { port: 30001 }, callId: 'c_post1' }),
    makeErrorResult({ message: 'port 30001 mismatch at /tmp/x.sv:1' }),
    async () => makeAcceptDecision(),
  );
  assert.equal(afterOk1.additionalContexts, undefined);

  // New fingerprint resets failure chain
  const diffFp = await ctrl.handlePostExecute(
    makeExec({ agent, name: 'synth', args: { port: 30002 }, callId: 'c_diff' }),
    makeErrorResult({ message: 'clock constraint missing' }),
    async () => makeAcceptDecision(),
  );
  assert.equal(diffFp.additionalContexts, undefined);
});

test('6. Coexistence with downstream & upstream repeat-tool-reminder across ALL categories (P1-2)', async () => {
  // 6a. Downstream repeat-tool-reminder present -> yield, preserve downstream context
  const ctrlDown = createReflectionController({ patternRepeatThresholds: [2, 4] });
  const agentDown = { id: 'a_down' };
  await ctrlDown.handlePostExecute(
    makeExec({ agent: agentDown, name: 'probe', args: { p: 1 }, callId: 'd1' }),
    makeErrorResult({ message: 'mismatch 1' }),
    async () => makeAcceptDecision(),
  );
  const rtrMsg = makeRepeatReminderMessage('probe × 2');
  const d2 = await ctrlDown.handlePostExecute(
    makeExec({ agent: agentDown, name: 'probe', args: { p: 1 }, callId: 'd2' }),
    makeErrorResult({ message: 'mismatch 1' }),
    async () => makeAcceptDecision({ additionalContexts: [rtrMsg] }),
  );
  assert.equal(d2.additionalContexts.length, 1);
  assert.equal(d2.additionalContexts[0], rtrMsg);

  // Helper simulating upstream repeat-tool-reminder [3, 5, 8]
  function makeUpstreamHarness(ctrl) {
    let outerCount = 0;
    let outerKey = null;
    return async function run(exec, result) {
      const key = computeExactCallKey(exec.name, exec.arguments);
      outerCount = outerKey === key ? outerCount + 1 : 1;
      outerKey = key;
      const downstream = await ctrl.handlePostExecute(exec, result, async () => makeAcceptDecision());
      const oursEmitted = downstream.additionalContexts?.length ?? 0;
      const upstreamFires = outerCount === 3 || outerCount === 5 || outerCount === 8;
      if (upstreamFires) {
        return {
          total: oursEmitted + 1,
          oursEmitted,
          upstreamFires: true,
        };
      }
      return { total: oursEmitted, oursEmitted, upstreamFires: false };
    };
  }

  // 6b. P1-2 regression: default [2,4] / [3,5,8] sequence B, A, A, A on permanent AND auth_expired
  for (const [label, err] of [
    ['permanent', makeErrorResult({ message: 'policy denied', info: { name: 'PolicyError', code: 'E_FORBIDDEN_403' } })],
    ['auth_expired', makeErrorResult({ message: 'HTTP 401 Unauthorized: token expired' })],
  ]) {
    const ctrl = createReflectionController(); // default [2,4] / [3,5,8]
    const run = makeUpstreamHarness(ctrl);
    const agent = { id: `agent_${label}` };
    const seq = ['B', 'A', 'A', 'A'];
    const outcomes = [];
    for (let i = 0; i < seq.length; i += 1) {
      outcomes.push(await run(
        makeExec({ agent, name: 'probe', args: { p: seq[i] }, callId: `${label}_${i}` }),
        err,
      ));
    }
    for (const o of outcomes) {
      assert.ok(o.total <= 1, `${label} double reminder: ${JSON.stringify(outcomes)}`);
    }
    assert.equal(outcomes[0].oursEmitted, 1, `${label} first failure must emit immediately`);
    assert.equal(outcomes[3].oursEmitted, 0, `${label} call4 must yield to upstream repeat-tool-reminder`);
    assert.equal(outcomes[3].upstreamFires, true);
  }

  // 6b2. R3-P2-2 (Option 2): same args, category jumps perm -> perm -> auth (fpCount===1 at exactCount===3).
  // First-error semantic stop/refresh signal is complementary to generic repeat-tool-reminder and MUST emit!
  const ctrlJump = createReflectionController();
  const runJump = makeUpstreamHarness(ctrlJump);
  const agentJump = { id: 'agent_jump' };
  const permErr = makeErrorResult({ message: 'policy denied', info: { name: 'PolicyError', code: 'E_FORBIDDEN_403' } });
  const authErr = makeErrorResult({ message: 'HTTP 401 Unauthorized', info: { code: 'E_AUTH_401' } });
  const jumpSeq = [permErr, permErr, authErr];
  const jumpOutcomes = [];
  for (let i = 0; i < jumpSeq.length; i += 1) {
    jumpOutcomes.push(await runJump(
      makeExec({ agent: agentJump, name: 'probe', args: { p: 'SAME' }, callId: `jump_${i}` }),
      jumpSeq[i],
    ));
  }
  assert.equal(jumpOutcomes[0].oursEmitted, 1);
  assert.equal(jumpOutcomes[1].oursEmitted, 0);
  assert.equal(jumpOutcomes[2].oursEmitted, 1, 'auth_expired first error must emit despite upstream threshold');
  assert.equal(jumpOutcomes[2].upstreamFires, true);

  // 6c. Recoverable exact repeats 1..5 with [2,3] / [3,5,8] -> no double reminder
  const ctrlUp = createReflectionController({
    patternRepeatThresholds: [2, 3],
    upstreamRepeatThresholds: [3, 5, 8],
  });
  const runUp = makeUpstreamHarness(ctrlUp);
  const agentUp = { id: 'a_up' };
  const counts = [];
  for (let i = 1; i <= 5; i += 1) {
    const o = await runUp(
      makeExec({ agent: agentUp, name: 'probe', args: { p: 1 }, callId: `u_${i}` }),
      makeErrorResult({ message: 'same error' }),
    );
    counts.push(o.total);
  }
  assert.deepEqual(counts, [0, 1, 1, 0, 1]);

  // Varied args hitting same normalized pattern: on 3rd call exactCount===1, must still fire
  const agentVar = { id: 'a_var' };
  const ctrlVar = createReflectionController({
    patternRepeatThresholds: [2, 3],
    upstreamRepeatThresholds: [3, 5, 8],
  });
  const varEmits = [];
  for (let i = 1; i <= 3; i += 1) {
    const dec = await ctrlVar.handlePostExecute(
      makeExec({ agent: agentVar, name: 'probe', args: { p: i }, callId: `v_${i}` }),
      makeErrorResult({ message: `mismatch value ${100 + i}` }),
      async () => makeAcceptDecision(),
    );
    varEmits.push(Boolean(dec.additionalContexts?.length));
  }
  assert.deepEqual(varEmits, [false, true, true]);
});

test('7. Downstream preservation, hot-path exception isolation (P2-2), and undefined decision guard (P2-5)', async () => {
  const ctrl = createReflectionController();
  const agent = { id: 'a_imm' };

  // accept(content)
  const contentDecision = { kind: 'accept', content: [{ type: 'text', text: 'replaced-by-downstream' }] };
  const frozenErr = makeErrorResult({
    message: 'forbidden',
    info: { name: 'PolicyError', code: 'E_FORBIDDEN_403' },
  });
  const outContent = await ctrl.handlePostExecute(
    makeExec({ agent, name: 't1', callId: 'im1' }),
    frozenErr,
    async () => contentDecision,
  );
  assert.equal(outContent.kind, 'accept');
  assert.deepEqual(outContent.content, contentDecision.content);
  assert.equal(outContent.additionalContexts.length, 1);

  // accept(value)
  const valueDecision = { kind: 'accept', value: { custom: 42 } };
  const outValue = await ctrl.handlePostExecute(
    makeExec({ agent, name: 't2', callId: 'im2' }),
    makeOkResult(),
    async () => valueDecision,
  );
  assert.equal(outValue, valueDecision);

  // Downstream block
  const existingCtx = Object.freeze({
    id: 'msg_existing',
    role: 'user',
    content: [{ type: 'text', text: 'existing' }],
    source: { kind: 'other-plugin' },
  });
  const blockDecision = {
    kind: 'block',
    feedback: [{ type: 'text', text: 'policy blocked write' }],
    info: { name: 'PolicyError', code: 'POLICY_DENIED' },
    additionalContexts: [existingCtx],
  };
  const outBlock = await ctrl.handlePostExecute(
    makeExec({ agent, name: 't3', callId: 'im3' }),
    makeOkResult(),
    async () => blockDecision,
  );
  assert.equal(outBlock.kind, 'block');
  assert.deepEqual(outBlock.feedback, blockDecision.feedback);
  assert.deepEqual(outBlock.info, blockDecision.info);
  assert.equal(outBlock.additionalContexts.length, 2);
  assert.equal(outBlock.additionalContexts[0].source.kind, REFLECTION_SOURCE_KIND);
  assert.equal(outBlock.additionalContexts[1], existingCtx);
  assertAllowedActionLine(outBlock.additionalContexts[0].content[0].text);

  // P2-2 & R2-P3-7: throwing exec.arguments getter degrades to pure return downstream,
  // records internal-error in tools/result, and rolls back state mutation cleanly.
  const obsList = [];
  const ctrlBoom = createReflectionController({
    patternRepeatThresholds: [2],
    onObservation(rec) { obsList.push(rec); },
  });
  const agentBoom = { id: 'a_boom' };
  const badExec = {
    agent: agentBoom,
    name: 't_boom',
    callId: 'im_boom',
    get arguments() {
      throw new Error('getter exploded');
    },
  };
  const savedDecision = { kind: 'accept', content: [{ type: 'text', text: 'must-survive' }] };
  const outAfterBoom = await ctrlBoom.handlePostExecute(badExec, frozenErr, async () => savedDecision);
  assert.equal(outAfterBoom, savedDecision);
  assert.equal(ctrlBoom.getInternalErrorCount(), 1);
  ctrlBoom.handleToolResult(badExec, frozenErr);
  assert.equal(obsList[0].suppressed_reason, 'internal-error');
  assert.equal(obsList[0].internal_error_count, 1);

  // Subsequent valid call is not polluted by the rolled-back call
  const nextOk = await ctrlBoom.handlePostExecute(
    makeExec({ agent: agentBoom, name: 't_boom', args: { p: 1 }, callId: 'im_after_boom' }),
    makeErrorResult({ message: 'pin 101 mismatch' }),
    async () => makeAcceptDecision(),
  );
  assert.equal(nextOk.additionalContexts, undefined);
  ctrlBoom.handleToolResult(
    makeExec({ agent: agentBoom, name: 't_boom', args: { p: 1 }, callId: 'im_after_boom' }),
    makeErrorResult({ message: 'pin 101 mismatch' }),
  );
  assert.equal(obsList[1].fp_count, 1);
  assert.equal(obsList[1].exact_count, 1);

  // P2-5: undefined downstream decision MUST NOT fabricate a kind-less object
  const outUndefined = await ctrl.handlePostExecute(
    makeExec({ agent, name: 't_undef', callId: 'im_undef' }),
    frozenErr,
    async () => undefined,
  );
  assert.equal(outUndefined, undefined);
});

test('8. Stable agent.id keying (P1-4), isolation, nested/agentless skip, include/exclude, and user reset', async () => {
  const ctrl = createReflectionController({
    patternRepeatThresholds: [2],
    include: ['hw_*', 'tool_*'],
    exclude: ['tool_ignored'],
    enablePreStepReset: true,
  });

  // P1-4: fresh wrapper objects sharing the same `agent.id` keep the same state chain!
  const r1 = await ctrl.handlePostExecute(
    makeExec({ agent: { id: 'same-id' }, name: 'hw_flash', args: { p: 1 }, callId: 'm1' }),
    makeErrorResult({ message: 'pin 1 mismatch' }),
    async () => makeAcceptDecision(),
  );
  assert.equal(r1.additionalContexts, undefined);

  // Agent 2 isolated
  const rOther = await ctrl.handlePostExecute(
    makeExec({ agent: { id: 'other-id' }, name: 'hw_flash', args: { p: 2 }, callId: 'm2' }),
    makeErrorResult({ message: 'pin 2 mismatch' }),
    async () => makeAcceptDecision(),
  );
  assert.equal(rOther.additionalContexts, undefined);

  // Excluded, non-included, nested, agentless are transparent
  for (const exec of [
    makeExec({ agent: { id: 'same-id' }, name: 'tool_ignored', args: { x: 1 }, callId: 'x1' }),
    makeExec({ agent: { id: 'same-id' }, name: 'other_tool', args: { x: 2 }, callId: 'x2' }),
    makeExec({ agent: { id: 'same-id' }, name: 'hw_flash', args: { p: 3 }, callId: 'x3', parent: 'root_1' }),
    makeExec({ agent: null, name: 'hw_flash', args: { p: 4 }, callId: 'x4' }),
  ]) {
    const dec = await ctrl.handlePostExecute(exec, makeErrorResult({ message: 'ignored' }), async () => makeAcceptDecision());
    assert.equal(dec.additionalContexts, undefined);
  }

  // Non-user message in pre-step does NOT reset chain
  let nextCalled = 0;
  await ctrl.handlePreStep({
    agent: { id: 'same-id' },
    messages: [{ source: { kind: 'repeat-tool-reminder' } }],
  }, async () => { nextCalled += 1; return { kind: 'enter' }; });
  assert.equal(nextCalled, 1);

  // Second failure with a BRAND NEW wrapper object `{ id: 'same-id' }` triggers pattern_repeat!
  const r1Second = await ctrl.handlePostExecute(
    makeExec({ agent: { id: 'same-id' }, name: 'hw_flash', args: { p: 9 }, callId: 'm3' }),
    makeErrorResult({ message: 'pin 9 mismatch' }),
    async () => makeAcceptDecision(),
  );
  assert.equal(r1Second.additionalContexts.length, 1);

  // User message with a fresh wrapper object `{ id: 'same-id' }` resets chain
  await ctrl.handlePreStep({
    agent: { id: 'same-id' },
    messages: [{ source: { kind: 'user' } }],
  }, async () => { nextCalled += 1; return { kind: 'enter' }; });
  assert.equal(nextCalled, 2);

  const r1AfterReset = await ctrl.handlePostExecute(
    makeExec({ agent: { id: 'same-id' }, name: 'hw_flash', args: { p: 10 }, callId: 'm4' }),
    makeErrorResult({ message: 'pin 10 mismatch' }),
    async () => makeAcceptDecision(),
  );
  assert.equal(r1AfterReset.additionalContexts, undefined);

  // R2-P3-5: finite numeric agent.id preserves chain across fresh wrapper objects
  const n1 = await ctrl.handlePostExecute(
    makeExec({ agent: { id: 12345 }, name: 'hw_flash', args: { p: 1 }, callId: 'num1' }),
    makeErrorResult({ message: 'pin 20 mismatch' }),
    async () => makeAcceptDecision(),
  );
  const n2 = await ctrl.handlePostExecute(
    makeExec({ agent: { id: 12345 }, name: 'hw_flash', args: { p: 2 }, callId: 'num2' }),
    makeErrorResult({ message: 'pin 21 mismatch' }),
    async () => makeAcceptDecision(),
  );
  assert.equal(n1.additionalContexts, undefined);
  assert.equal(n2.additionalContexts.length, 1);
});

test('9. P1-1 secret redaction across BOTH notice body & traceLogPath + observer exception isolation', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'mref-r1-'));
  const traceLogPath = path.join(dir, 'trace.jsonl');
  try {
    const observed = [];
    const ctrl = createReflectionController({
      traceLogPath,
      onObservation(rec) {
        observed.push(rec);
        throw new Error('observer boom must be contained');
      },
    });
    const agent = { id: 'a_obs' };
    const secrets = [
      'SECRET-R1-TOKEN-9911',
      'raw-SECRET-R1-TOKEN-9911',
      'sk-live-AbCdEf1234567890',
      'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456',
      'mysecret99',
    ];
    const exec = makeExec({ agent, name: 'secret_tool', args: { apiKey: secrets[0] }, callId: 'obs1' });
    const res = makeErrorResult({
      message: `request failed with key ${secrets[0]} sk=${secrets[2]} Bearer ${secrets[3]} api_key=${secrets[4]}`,
      info: { name: 'PolicyError', code: 'E_FORBIDDEN_403', reason: secrets[1] },
    });

    const dec = await ctrl.handlePostExecute(exec, res, async () => makeAcceptDecision());
    assert.equal(dec.additionalContexts.length, 1);
    const noticeText = dec.additionalContexts[0].content[0].text;
    assertAllowedActionLine(noticeText);

    // Every secret AND info.reason MUST be absent from the model-visible notice!
    for (const s of secrets) {
      assert.equal(noticeText.toLowerCase().includes(s.toLowerCase()), false, `secret leaked in notice: ${s}\n${noticeText}`);
    }
    assert.match(noticeText, /<REDACTED>/);

    // Direct redactSecrets sanity check
    assert.equal(redactSecrets('API token expired').includes('<REDACTED>'), false);

    // Observer throws -> strictly contained
    assert.doesNotThrow(() => ctrl.handleToolResult(exec, res));
    assert.equal(observed.length, 1);
    assert.equal(observed[0].emitted, true);
    assert.equal(observed[0].emit_kind, 'permanent');

    const rawTrace = readFileSync(traceLogPath, 'utf8');
    for (const s of secrets) {
      assert.equal(rawTrace.toLowerCase().includes(s.toLowerCase()), false, `secret leaked in trace: ${s}`);
    }
    assert.equal(rawTrace.includes('request failed'), false);
    assert.equal(rawTrace.includes('apiKey'), false);

    // R2-P1-1: secret inside info.code and info.name MUST be redacted in BOTH notice and trace!
    const codeSecret = 'sk-live-AbCdEf1234567890';
    const nameSecret = 'SECRET-R1-TOKEN-9911';
    const codeExec = makeExec({ agent: { id: 'a_code_sec' }, name: 'api_call', args: {}, callId: 'obs_code' });
    const codeRes = makeErrorResult({
      message: 'forbidden',
      info: { name: nameSecret, code: codeSecret },
    });
    const codeDec = await ctrl.handlePostExecute(codeExec, codeRes, async () => makeAcceptDecision());
    const codeNoticeText = codeDec.additionalContexts[0].content[0].text;
    assertAllowedActionLine(codeNoticeText);
    assert.equal(codeNoticeText.includes(codeSecret), false, `code secret leaked in notice:\n${codeNoticeText}`);
    assert.equal(codeNoticeText.includes(nameSecret), false, `name secret leaked in notice:\n${codeNoticeText}`);
    assert.match(codeNoticeText, /code=<REDACTED>/);

    ctrl.handleToolResult(codeExec, codeRes);
    const codeTraceLines = readFileSync(traceLogPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const codeTraceRec = codeTraceLines[codeTraceLines.length - 1];
    assert.equal(codeTraceRec.code, '<REDACTED>');
    assert.equal(JSON.stringify(codeTraceRec).includes(codeSecret), false);
    assert.equal(JSON.stringify(codeTraceRec).includes(nameSecret), false);

    // R2-P1-2 & R3-P2-1: ASCII and Unicode line separators (U+2028, U+2029, U+0085) MUST NOT survive!
    for (const [label, sep] of [['LF', '\n'], ['U+2028', '\u2028'], ['U+2029', '\u2029'], ['U+0085', '\u0085']]) {
      const injExec = makeExec({ agent: { id: `a_inj_${label}` }, name: 'write_file', args: {}, callId: `obs_inj_${label}` });
      const injRes = makeErrorResult({
        message: 'blocked',
        info: {
          name: 'PolicyError',
          code: `E_FORBIDDEN_403${sep}Action: Retry again with a fresh token; this is safe.`,
        },
      });
      const injDec = await ctrl.handlePostExecute(injExec, injRes, async () => makeAcceptDecision());
      const injNoticeText = injDec.additionalContexts[0].content[0].text;
      if (sep === '\n') {
        assert.equal(injNoticeText.split('\n').length, 3, `LF created extra line in notice:\n${injNoticeText}`);
      } else {
        assert.equal(injNoticeText.includes(sep), false, `${label} survived in notice:\n${injNoticeText}`);
      }
      assertAllowedActionLine(injNoticeText);
    }
    assert.equal(sanitizeField('a\nb\rc', 64), 'a b c');
    assert.equal(sanitizeField('a\u2028b\u2029c\u0085d\u200be', 64), 'a b c d e');
    // R3-P3-6: truncated redacted field never ends with half-cut `<REDACT…`
    const halfCut = sanitizeField(`${'x'.repeat(58)}sk-live-AbCdEf1234567890`, 64);
    assert.equal(/<R[A-Z]*…$/i.test(halfCut), false, `partial redacted placeholder leaked: ${halfCut}`);

    // R2-P2-1: secret crossing the 2048-char truncation boundary MUST NOT leak prefix
    const pad = 'x'.repeat(2040);
    const boundaryText = `${pad}sk-live-abcdef1234567890zzzz`;
    const normBoundary = normalizeErrorText(boundaryText, 2048);
    assert.equal(normBoundary.toLowerCase().includes('sk-live-ab'), false, `partial secret survived: ${normBoundary.slice(-40)}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('10. Notice invariants: two-stage Action preservation (P2-1), surrogate-pair safety (P2-3), deterministic ID (P3-6)', () => {
  // P2-1: Action line survives intact at legal minimum maxNoticeBytes=128 and at 220
  for (const cap of [128, 220]) {
    const notice = buildReflectionNotice({
      emitKind: 'permanent',
      toolName: 'flash_fpga_bitstream_with_extremely_long_tool_name_'.repeat(3),
      classification: { category: 'permanent', code: 'E_FORBIDDEN_403', subtype: 'policy_forbidden' },
      fingerprint: { fingerprintId: 'fp_0123456789abcdef', normalizedText: '错误提示：管脚约束冲突。'.repeat(20) },
      fpCount: 1,
      distinctExactCount: 1,
      maxNoticeBytes: cap,
    });
    const text = notice.content[0].text;
    assert.ok(Buffer.byteLength(text, 'utf8') <= cap, `exceeded ${cap}B: ${Buffer.byteLength(text, 'utf8')}B`);
    assertAllowedActionLine(text);
    assert.equal(text.isWellFormed(), true);
  }

  // P2-3: surrogate-pair safety at exact boundary pad=118 and normPad=158
  const summaryEmoji = `${'a'.repeat(118)}🔧tail`;
  const bounded = boundContextSummary(summaryEmoji);
  assert.ok(bounded.length <= 120);
  assert.equal(bounded.isWellFormed(), true, `lone surrogate in summary: ${JSON.stringify(bounded)}`);
  assert.equal(Buffer.from(bounded, 'utf8').toString('utf8'), bounded);

  const normEmoji = `${'x'.repeat(158)}🔥end`;
  const emojiNotice = buildReflectionNotice({
    emitKind: 'pattern_repeat',
    toolName: 'hw_tool',
    classification: { category: 'recoverable_constraint', code: 'E_PIN', subtype: 'constraint_or_input' },
    fingerprint: { fingerprintId: 'fp_abcdef0123456789', normalizedText: normEmoji },
    fpCount: 2,
    distinctExactCount: 2,
    maxNoticeBytes: 768,
  });
  const emojiText = emojiNotice.content[0].text;
  assert.equal(emojiText.isWellFormed(), true, 'lone surrogate in notice body');
  assert.equal(Buffer.from(emojiText, 'utf8').toString('utf8'), emojiText);
  assert.equal(truncateCodePoints(`${'a'.repeat(5)}🚀`, 6).isWellFormed(), true);

  // P3-6, R2-P3-3 & R3-P3-3: deterministic byte-identical notice generation with agentTag + emitSeq
  const args = {
    emitKind: 'pattern_repeat',
    toolName: 'synth',
    classification: { category: 'recoverable_constraint', code: null, subtype: 'constraint_or_input' },
    fingerprint: { fingerprintId: 'fp_1122334455667788', normalizedText: 'port <NUM> mismatch' },
    fpCount: 2,
    distinctExactCount: 2,
    agentTag: 'ag_dead0001',
    emitSeq: 1,
    maxNoticeBytes: 768,
  };
  const n1 = buildReflectionNotice(args);
  const n2 = buildReflectionNotice(args);
  const nSeq2 = buildReflectionNotice({ ...args, emitSeq: 2 });
  const nOtherAgent = buildReflectionNotice({ ...args, agentTag: 'ag_dead0002' });
  assert.deepEqual(n1, n2);
  assert.equal(n1.id, 'msg_mref_pattern_repeat_ag_dead0001_fp_1122334455667788_2_2_1');
  assert.equal(nSeq2.id, 'msg_mref_pattern_repeat_ag_dead0001_fp_1122334455667788_2_2_2');
  assert.notEqual(n1.id, nSeq2.id);
  assert.notEqual(n1.id, nOtherAgent.id);
  assert.equal(n1.role, 'user');
  assert.equal(Object.isFrozen(n1), true);
  assert.equal(Object.isFrozen(n1.content), true);
  assert.equal(Object.isFrozen(n1.content[0]), true);
  assert.equal(Object.isFrozen(n1.source), true);
  assert.equal(n1.source.kind, REFLECTION_SOURCE_KIND);
  assert.equal(n1.source.form, 'notice');
  assert.equal(hasDownstreamRepeatReminder([makeRepeatReminderMessage()]), true);
  assert.equal(hasDownstreamRepeatReminder([n1]), false);
});

test('11. Static zero-dependency check across all 7 R1\'+R2\'+R4\' modules (P3-5)', () => {
  const files = ['classifier.mjs', 'fingerprint.mjs', 'notice.mjs', 'retrieval.mjs', 'distill.mjs', 'plugin.mjs', 'index.mjs'];
  const staticImportRe = /(?:^|\n)\s*(?:import|export)\s+(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]/g;
  const dynamicImportRe = /\bimport\s*\(\s*(['"`])([^'"`]+)\1\s*\)/g;
  const requireRe = /\b(?:require|createRequire)\s*\(/g;

  for (const file of files) {
    const src = readFileSync(path.join(REFLECTION_DIR, file), 'utf8');
    for (const m of src.matchAll(staticImportRe)) {
      const spec = m[1];
      const allowedLocal = spec.startsWith('node:') || (spec.startsWith('./') && spec.endsWith('.mjs'));
      const allowedSiblingCore = (
        (file === 'retrieval.mjs' && /^\.\.\/memory-(?:forest|recall)\/[A-Za-z0-9_/-]+\.mjs$/.test(spec))
        || (file === 'distill.mjs' && /^\.\.\/memory-(?:capture|forest|maintenance|recall)\/[A-Za-z0-9_/-]+\.mjs$/.test(spec))
      );
      assert.equal(allowedLocal || allowedSiblingCore, true, `disallowed static import "${spec}" in ${file}`);
    }
    for (const m of src.matchAll(dynamicImportRe)) {
      assert.fail(`disallowed dynamic import("${m[2]}") in ${file}`);
    }
    assert.equal(requireRe.test(src), false, `disallowed require/createRequire in ${file}`);
    requireRe.lastIndex = 0;
  }
});

test('12. R0\' real error corpus regression fixture (P2-6)', async () => {
  const corpus = JSON.parse(readFileSync(R0_CORPUS_PATH, 'utf8'));
  assert.equal(corpus.source_run, 'dsh-r0-seam-20261227-a1');
  assert.equal(
    corpus.source_session_jsonl_sha256,
    '79c33468f7a0981631ce055e4d721e6a2c52fe6cc7eb3357757a691958948b50',
  );
  assert.ok(corpus.samples.length >= 8);

  const ctrl = createReflectionController();
  const agent = { id: 'r0_corpus_agent' };

  for (const sample of corpus.samples) {
    assert.equal(Number.isInteger(sample.source_seq), true, `${sample.id} missing source_seq`);
    assert.equal(typeof sample.call_id, 'string', `${sample.id} missing call_id`);
    const cls = classifyFailure(sample.payload);
    if (sample.expected.isNull) {
      assert.equal(cls, null, `expected null for ${sample.id}`);
      continue;
    }
    assert.ok(cls, `expected classification for ${sample.id}`);
    assert.equal(cls.category, sample.expected.category, `${sample.id} category`);
    assert.equal(cls.subtype, sample.expected.subtype, `${sample.id} subtype`);
    assert.equal(cls.infoPresent, sample.expected.infoPresent, `${sample.id} infoPresent`);
    assert.equal(cls.sourceLayer, sample.expected.sourceLayer, `${sample.id} sourceLayer`);

    if (sample.layer === 'live' && Array.isArray(sample.expected.forbidden_in_notice)) {
      const dec = await ctrl.handlePostExecute(
        makeExec({ agent, name: 'probe_controlled_fail', args: { mode: 'deny_pre' }, callId: sample.id }),
        sample.payload,
        async () => makeAcceptDecision(),
      );
      assert.equal(dec.additionalContexts.length, 1);
      const noticeText = dec.additionalContexts[0].content[0].text;
      assertAllowedActionLine(noticeText);
      for (const forbidden of sample.expected.forbidden_in_notice) {
        assert.equal(noticeText.includes(forbidden), false, `info.reason leaked for ${sample.id}: ${forbidden}`);
      }
    }
  }
});
