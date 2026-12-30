/**
 * R1' + R2' + R4' deterministic failure-classification, normalized-fingerprint,
 * in-place 0-LLM `memoryBridge` constraint delivery, and opt-in lesson distillation DSH plugin.
 *
 * Design invariants (aligned with R0'/rc.5 live seam evidence & `dsh-plugin-dev-skills`):
 * - Always calls `await next()` in `tools/post-execute`; everything after `next()` is
 *   exception-isolated with per-call state rollback, records `suppressed_reason: 'internal-error'`,
 *   and degrades to pure `return downstream` on any error.
 * - Never fabricates a decision object missing `kind`, and never mutates `result`,
 *   `content`, or `value`.
 * - Orthogonal coexistence with upstream `@deepseek-ai/dsh-repeat-tool-reminder`
 *   (Option 2): `permanent`/`auth_expired` first-error semantic stop/refresh always
 *   emits; `pattern_repeat` yields on downstream/upstream repeat thresholds.
 * - R2' ("有货才注，无货静音"): only `recoverable_constraint` triggers read-only
 *   `searchUnits({ verifyCitations: true })`. Unverified, weak-ref, tampered CAS,
 *   or already-delivered constraints are silently dropped (0 tokens).
 * - Optional Class B `tools/pre-execute` guard is opt-in (default OFF) and defaults
 *   to `retryPolicy: 'block-same-args'` (`maxDeniesPerConstraint: 3`) to block blind
 *   retries of identical violating arguments while avoiding deny loops; `'once'`
 *   remains available for legacy one-shot behavior.
 * - `enablePreStepReset` defaults to `true` (verified on DSH 0.3.0-rc.5 by
 *   `dsh-r1-rc5-20261227-a2`, 14/14 PASS) and also passively records `mru_*` IDs
 *   injected by `memory-bridge-pilot` for automatic turn-level deduplication.
 * - `tools/result` observer is strictly read-only, exception-isolated, sanitizes
 *   every emitted field, and emits metadata/IDs only (never raw constraint bodies).
 */

import { createHash } from 'node:crypto';
import { appendFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { ERROR_CATEGORIES, classifyFailure, extractTextFromBlocks } from './classifier.mjs';
import { computeExactCallKey, computeFailureFingerprint, sanitizeField } from './fingerprint.mjs';
import {
  REFLECTION_SOURCE_KIND,
  buildPreExecuteConstraintGuard,
  buildPreExecuteHostNotice,
  buildPreExecuteHostPolicySnapshot,
  fitConstraintNotice,
  hasDownstreamRepeatReminder,
} from './notice.mjs';
import {
  buildConstraintQuery,
  classifyRetrievalEpistemicState,
  extractMemoryIdsFromMessages,
  normalizeMemoryConfig,
  retrieveVerifiedConstraints,
} from './retrieval.mjs';
import {
  createRecoveryTracker,
  distillAndEnqueueLessons,
  normalizeDistillationConfig,
} from './distill.mjs';

export const name = 'memory-reflection';

const ALLOWED_CONFIG_KEYS = new Set([
  'patternRepeatThresholds',
  'upstreamRepeatThresholds',
  'include',
  'exclude',
  'maxNoticeBytes',
  'enablePreStepReset',
  'memory',
  'distillation',
  'traceLogPath',
  'onObservation',
  'requestId',
  'taskId',
  'resolveBinding',
]);

const DEFAULT_PATTERN_REPEAT_THRESHOLDS = [2, 4];
const DEFAULT_UPSTREAM_REPEAT_THRESHOLDS = [3, 5, 8];
const DEFAULT_MAX_NOTICE_BYTES = 768;
const MAX_PENDING_DECISIONS = 256;
const MAX_AGENT_STATES = 256;
const MAX_DISTINCT_EXACT_KEYS = 64;
const MAX_DELIVERED_MEMORY_IDS = 256;

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function validateThresholds(values, fieldName, { allowEmpty }) {
  if (!Array.isArray(values)) {
    throw new TypeError(`memory-reflection: \`${fieldName}\` must be an array of integers >= 2`);
  }
  if (!allowEmpty && values.length === 0) {
    throw new TypeError(`memory-reflection: \`${fieldName}\` must not be empty`);
  }
  const seen = new Set();
  for (const value of values) {
    if (!Number.isInteger(value) || value < 2) {
      throw new TypeError(`memory-reflection: invalid \`${fieldName}\` entry ${String(value)} — must be an integer >= 2`);
    }
    if (seen.has(value)) {
      throw new TypeError(`memory-reflection: \`${fieldName}\` must not contain duplicate value ${value}`);
    }
    seen.add(value);
  }
  return [...values].sort((a, b) => a - b);
}

function validatePatternList(values, fieldName) {
  if (!Array.isArray(values)) {
    throw new TypeError(`memory-reflection: \`${fieldName}\` must be an array of non-empty strings`);
  }
  for (const entry of values) {
    if (typeof entry !== 'string' || entry.trim().length === 0) {
      throw new TypeError(`memory-reflection: \`${fieldName}\` entries must be non-empty strings`);
    }
  }
  return [...values];
}

function wildcardToRegExp(pattern) {
  const escaped = pattern.replace(/[|\\{}()[\]^$+?.]/g, '\\$&');
  return new RegExp(`^${escaped.replaceAll('*', '.*')}$`);
}

function stableAgentId(agent) {
  if (!agent || typeof agent !== 'object') return null;
  if (typeof agent.id === 'string') {
    const trimmed = agent.id.trim();
    if (trimmed.length > 0) return trimmed;
  } else if (typeof agent.id === 'number' && Number.isFinite(agent.id)) {
    return String(agent.id);
  }
  return null;
}

function snapshotState(state) {
  return {
    exactKey: state.exactKey,
    exactCount: state.exactCount,
    fpKey: state.fpKey,
    fpCount: state.fpCount,
    distinctExactKeys: new Set(state.distinctExactKeys),
    deliveredMemoryIds: new Set(state.deliveredMemoryIds),
    preExecDeniedExactKeys: new Map(state.preExecDeniedExactKeys),
    hostPolicySnapshotInjected: state.hostPolicySnapshotInjected,
    emitSeq: state.emitSeq,
  };
}

function restoreState(state, snapshot) {
  state.exactKey = snapshot.exactKey;
  state.exactCount = snapshot.exactCount;
  state.fpKey = snapshot.fpKey;
  state.fpCount = snapshot.fpCount;
  state.distinctExactKeys = snapshot.distinctExactKeys;
  state.deliveredMemoryIds = snapshot.deliveredMemoryIds;
  state.preExecDeniedExactKeys = snapshot.preExecDeniedExactKeys;
  state.hostPolicySnapshotInjected = snapshot.hostPolicySnapshotInjected;
  state.emitSeq = snapshot.emitSeq;
}

function incrementPreExecDeny(map, key) {
  const prev = map.get(key) ?? 0;
  if (!map.has(key) && map.size >= MAX_DELIVERED_MEMORY_IDS) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  const nextVal = prev + 1;
  map.set(key, nextVal);
  return nextVal;
}

function addDeliveredIds(set, ids) {
  for (const id of ids) {
    if (typeof id !== 'string' || id.length === 0) continue;
    if (set.size >= MAX_DELIVERED_MEMORY_IDS && !set.has(id)) break;
    set.add(id);
  }
}

function mapRetrievalSuppressedReason(retrievalStatus) {
  switch (retrievalStatus) {
    case 'all-delivered': return 'already-delivered-in-turn';
    case 'unverified-dropped': return 'unverified-constraints-dropped';
    case 'denied': return 'retrieval-scope-denied';
    case 'degraded': return 'retrieval-degraded';
    case 'empty-query': return 'empty-constraint-query';
    case 'no-exact-key-match': return 'no-exact-key-match';
    case 'below-min-score': return 'below-min-score';
    case 'superseded-dropped': return 'superseded-constraints-dropped';
    case 'snapshot-too-large': return 'snapshot-too-large';
    default: return 'no-verified-constraint-hit';
  }
}

/**
 * Validate and normalize plugin configuration (fail-loud).
 */
export function normalizeConfig(raw) {
  if (raw !== undefined && !isPlainObject(raw)) {
    throw new TypeError('memory-reflection: config must be a plain object or undefined');
  }
  const input = raw ?? {};
  for (const key of Object.keys(input)) {
    if (!ALLOWED_CONFIG_KEYS.has(key)) {
      throw new TypeError(`memory-reflection: unknown config key "${key}"`);
    }
  }

  const patternRepeatThresholds = input.patternRepeatThresholds === undefined
    ? [...DEFAULT_PATTERN_REPEAT_THRESHOLDS]
    : validateThresholds(input.patternRepeatThresholds, 'patternRepeatThresholds', { allowEmpty: false });

  const upstreamRepeatThresholds = input.upstreamRepeatThresholds === undefined
    ? [...DEFAULT_UPSTREAM_REPEAT_THRESHOLDS]
    : validateThresholds(input.upstreamRepeatThresholds, 'upstreamRepeatThresholds', { allowEmpty: true });

  const include = input.include === undefined ? [] : validatePatternList(input.include, 'include');
  const exclude = input.exclude === undefined ? [] : validatePatternList(input.exclude, 'exclude');

  const maxNoticeBytes = input.maxNoticeBytes === undefined ? DEFAULT_MAX_NOTICE_BYTES : input.maxNoticeBytes;
  if (!Number.isInteger(maxNoticeBytes) || maxNoticeBytes < 128 || maxNoticeBytes > 4096) {
    throw new TypeError(`memory-reflection: \`maxNoticeBytes\` must be an integer in [128, 4096], got ${String(maxNoticeBytes)}`);
  }

  const enablePreStepReset = input.enablePreStepReset === undefined ? true : input.enablePreStepReset;
  if (typeof enablePreStepReset !== 'boolean') {
    throw new TypeError('memory-reflection: `enablePreStepReset` must be a boolean');
  }

  const memory = normalizeMemoryConfig(input.memory);
  const distillation = normalizeDistillationConfig(input.distillation, memory);

  let traceLogPath = null;
  if (input.traceLogPath !== undefined && input.traceLogPath !== null) {
    if (typeof input.traceLogPath !== 'string' || input.traceLogPath.trim().length === 0) {
      throw new TypeError('memory-reflection: `traceLogPath` must be a non-empty string or null');
    }
    traceLogPath = input.traceLogPath.trim();
  }

  let onObservation = null;
  if (input.onObservation !== undefined && input.onObservation !== null) {
    if (typeof input.onObservation !== 'function') {
      throw new TypeError('memory-reflection: `onObservation` must be a function or null');
    }
    onObservation = input.onObservation;
  }

  let requestId = null;
  if (input.requestId !== undefined && input.requestId !== null) {
    if (typeof input.requestId !== 'string' || input.requestId.trim().length === 0) {
      throw new TypeError('memory-reflection: `requestId` must be a non-empty string or null');
    }
    requestId = input.requestId.trim();
  }

  let taskId = null;
  if (input.taskId !== undefined && input.taskId !== null) {
    if (typeof input.taskId !== 'string' || input.taskId.trim().length === 0) {
      throw new TypeError('memory-reflection: `taskId` must be a non-empty string or null');
    }
    taskId = input.taskId.trim();
  }

  let resolveBinding = null;
  if (input.resolveBinding !== undefined && input.resolveBinding !== null) {
    if (typeof input.resolveBinding !== 'function') {
      throw new TypeError('memory-reflection: `resolveBinding` must be a function or null');
    }
    resolveBinding = input.resolveBinding;
  }

  return Object.freeze({
    patternRepeatThresholds: Object.freeze(patternRepeatThresholds),
    upstreamRepeatThresholds: Object.freeze(upstreamRepeatThresholds),
    include: Object.freeze(include),
    exclude: Object.freeze(exclude),
    maxNoticeBytes,
    enablePreStepReset,
    memory,
    distillation,
    traceLogPath,
    onObservation,
    requestId,
    taskId,
    resolveBinding,
  });
}

function buildEffectiveFailure(result, downstream) {
  if (result?.isError === true) return result;
  if (downstream?.kind === 'block') {
    const feedback = Array.isArray(downstream.feedback) ? downstream.feedback : [];
    const error = { message: extractTextFromBlocks(feedback) };
    if (downstream.info && typeof downstream.info === 'object') {
      error.info = downstream.info;
    }
    return {
      isError: true,
      error,
      content: feedback,
    };
  }
  return null;
}

/**
 * Create an isolated reflection controller instance for unit testing or `apply()`.
 */
export function createReflectionController(rawConfig) {
  const config = normalizeConfig(rawConfig);
  const patternRepeatThresholdSet = new Set(config.patternRepeatThresholds);
  const upstreamRepeatThresholdSet = new Set(config.upstreamRepeatThresholds);
  const includePatterns = config.include.map(wildcardToRegExp);
  const excludePatterns = config.exclude.map(wildcardToRegExp);
  const classBPatterns = config.memory?.classBPreExecute?.enabled
    ? config.memory.classBPreExecute.toolPatterns.map(wildcardToRegExp)
    : [];
  const recoveryTracker = config.distillation
    ? createRecoveryTracker({
      classBToolPatterns: [
        ...config.distillation.classBToolPatterns,
        ...(config.memory?.classBPreExecute?.toolPatterns ?? []),
      ],
      commitToolMap: config.distillation.commitToolMap,
      targetKeys: config.distillation.targetKeys,
      maxCandidatesPerAgent: config.distillation.maxProposalsPerTurn * 2,
    })
    : null;

  // Dual-layer agent state: stable `agent.id` (bounded LRU Map) + WeakMap fallback.
  const agentStatesById = new Map();
  const agentStatesByRef = new WeakMap();
  const pendingDecisions = new Map();
  const pendingByExec = new WeakMap();
  // Zero-spoofing correlation: only denials genuinely issued by this controller's
  // `handlePreExecute` may be mirrored into host-trusted `additionalContexts`.
  const issuedPreExecDenies = new Map();
  const issuedPreExecDeniesByExec = new WeakMap();
  let traceDirEnsured = false;
  let internalErrorCount = 0;
  let nextAnonSeq = 0;

  function appendTraceLine(filePath, record) {
    if (!traceDirEnsured) {
      mkdirSync(path.dirname(filePath), { recursive: true });
      traceDirEnsured = true;
    }
    appendFileSync(filePath, `${JSON.stringify(record)}\n`, 'utf8');
  }

  function tracked(toolName) {
    const target = String(toolName ?? '');
    if (includePatterns.length > 0 && !includePatterns.some((re) => re.test(target))) {
      return false;
    }
    return !excludePatterns.some((re) => re.test(target));
  }

  function createEmptyState(agentTag) {
    return {
      agentTag,
      exactKey: null,
      exactCount: 0,
      fpKey: null,
      fpCount: 0,
      distinctExactKeys: new Set(),
      deliveredMemoryIds: new Set(),
      preExecDeniedExactKeys: new Map(),
      hostPolicySnapshotInjected: false,
      lastCompactionIdSeen: null,
      emitSeq: 0,
    };
  }

  function inspectReflectionCompaction(session, trustedSourceKinds) {
    if (!session || typeof session.snapshotEvents !== 'function') {
      return { latestCompactionId: null, latestCompactionEndSeq: null, hasPolicyOnSurface: false, visibleMemoryIds: new Set() };
    }
    const events = session.snapshotEvents();
    const surfaceNodes = Array.isArray(session?.surface?.nodes) ? session.surface.nodes : [];
    const surfaceSet = new Set(surfaceNodes);
    let latestCompactionId = null;
    let latestCompactionEndSeq = -1;
    for (const ev of events) {
      if (
        ev?.type === 'compaction/end'
        && !ev?.data?.error
        && ev?.data?.ok !== false
        && typeof ev?.data?.compactionId === 'string'
        && ev.seq > latestCompactionEndSeq
      ) {
        latestCompactionId = ev.data.compactionId;
        latestCompactionEndSeq = ev.seq;
      }
    }
    let hasPolicyOnSurface = false;
    const visibleMessages = [];
    for (const ev of events) {
      if (!surfaceSet.has(ev?.seq) || ev?.type !== 'user/message') continue;
      if (
        ev?.data?.source?.kind === REFLECTION_SOURCE_KIND
        && ev?.data?.source?.form === 'snapshot'
        && Array.isArray(ev?.data?.source?.sections)
        && ev.data.source.sections.some((s) => s?.name === 'memory-reflection:precheck-policy')
        && (latestCompactionEndSeq < 0 || ev.seq > latestCompactionEndSeq)
      ) {
        hasPolicyOnSurface = true;
      }
      if (ev?.data) visibleMessages.push(ev.data);
    }
    const visibleMemoryIds = visibleMessages.length > 0
      ? extractMemoryIdsFromMessages(visibleMessages, { trustedSourceKinds })
      : new Set();
    return {
      latestCompactionId,
      latestCompactionEndSeq: latestCompactionEndSeq >= 0 ? latestCompactionEndSeq : null,
      hasPolicyOnSurface,
      visibleMemoryIds,
    };
  }

  function getOrCreateState(agent) {
    const id = stableAgentId(agent);
    if (id !== null) {
      if (agentStatesById.has(id)) {
        const existing = agentStatesById.get(id);
        agentStatesById.delete(id);
        agentStatesById.set(id, existing);
        return existing;
      }
      if (agentStatesById.size >= MAX_AGENT_STATES) {
        const oldestKey = agentStatesById.keys().next().value;
        if (oldestKey !== undefined) agentStatesById.delete(oldestKey);
      }
      const tag = `ag_${createHash('sha256').update(id, 'utf8').digest('hex').slice(0, 8)}`;
      const fresh = createEmptyState(tag);
      agentStatesById.set(id, fresh);
      return fresh;
    }
    let state = agentStatesByRef.get(agent);
    if (!state) {
      nextAnonSeq += 1;
      state = createEmptyState(`ag_anon_${nextAnonSeq}`);
      agentStatesByRef.set(agent, state);
    }
    return state;
  }

  function deleteState(agent) {
    const id = stableAgentId(agent);
    if (id !== null) {
      agentStatesById.delete(id);
    } else if (agent && typeof agent === 'object') {
      agentStatesByRef.delete(agent);
    }
  }

  function resetFailureChain(state) {
    state.fpKey = null;
    state.fpCount = 0;
    state.distinctExactKeys.clear();
  }

  function savePending(exec, meta) {
    const callId = typeof exec?.callId === 'string' && exec.callId.length > 0 ? exec.callId : null;
    if (callId !== null) {
      if (pendingDecisions.has(callId)) {
        pendingDecisions.delete(callId);
      } else if (pendingDecisions.size >= MAX_PENDING_DECISIONS) {
        const oldestKey = pendingDecisions.keys().next().value;
        if (oldestKey !== undefined) pendingDecisions.delete(oldestKey);
      }
      pendingDecisions.set(callId, meta);
    } else if (exec && typeof exec === 'object') {
      pendingByExec.set(exec, meta);
    }
  }

  function consumePending(exec) {
    const callId = typeof exec?.callId === 'string' && exec.callId.length > 0 ? exec.callId : null;
    if (callId !== null && pendingDecisions.has(callId)) {
      const meta = pendingDecisions.get(callId);
      pendingDecisions.delete(callId);
      return meta;
    }
    if (exec && typeof exec === 'object' && pendingByExec.has(exec)) {
      const meta = pendingByExec.get(exec);
      pendingByExec.delete(exec);
      return meta;
    }
    return null;
  }

  function saveIssuedPreExecDeny(exec, meta) {
    const callId = typeof exec?.callId === 'string' && exec.callId.length > 0 ? exec.callId : null;
    if (callId !== null) {
      if (issuedPreExecDenies.has(callId)) {
        issuedPreExecDenies.delete(callId);
      } else if (issuedPreExecDenies.size >= MAX_PENDING_DECISIONS) {
        const oldestKey = issuedPreExecDenies.keys().next().value;
        if (oldestKey !== undefined) issuedPreExecDenies.delete(oldestKey);
      }
      issuedPreExecDenies.set(callId, meta);
    } else if (exec && typeof exec === 'object') {
      issuedPreExecDeniesByExec.set(exec, meta);
    }
  }

  function consumeIssuedPreExecDeny(exec) {
    const callId = typeof exec?.callId === 'string' && exec.callId.length > 0 ? exec.callId : null;
    if (callId !== null && issuedPreExecDenies.has(callId)) {
      const meta = issuedPreExecDenies.get(callId);
      issuedPreExecDenies.delete(callId);
      return meta;
    }
    if (exec && typeof exec === 'object' && issuedPreExecDeniesByExec.has(exec)) {
      const meta = issuedPreExecDeniesByExec.get(exec);
      issuedPreExecDeniesByExec.delete(exec);
      return meta;
    }
    return null;
  }

  /**
   * Task R2.3: opt-in Class B `tools/pre-execute` boundary guard (default OFF).
   * Defaults to `retryPolicy: 'block-same-args'` (`maxDeniesPerConstraint: 3`) to
   * prevent blind retries of identical violating arguments while staying loop-free.
   */
  async function handlePreExecute(exec, next) {
    const preExecCfg = config.memory?.classBPreExecute;
    if (!preExecCfg?.enabled) {
      return next();
    }
    let hitDeny = null;
    try {
      const rawToolName = String(exec?.name ?? '');
      if (
        exec?.agent
        && typeof exec.agent === 'object'
        && exec.parent === undefined
        && tracked(rawToolName)
        && classBPatterns.some((re) => re.test(rawToolName))
      ) {
        const state = getOrCreateState(exec.agent);
        const exactKey = computeExactCallKey(rawToolName, exec.arguments);
        const excludeMemoryIds = new Set(state.deliveredMemoryIds);
        if (preExecCfg.retryPolicy === 'block-same-args') {
          for (const memId of state.deliveredMemoryIds) {
            const prevCount = state.preExecDeniedExactKeys.get(`${memId}::${exactKey}`) ?? 0;
            if (
              prevCount > 0
              && (preExecCfg.exhaustionPolicy === 'halt-block' || prevCount < preExecCfg.maxDeniesPerConstraint)
            ) {
              excludeMemoryIds.delete(memId);
            }
          }
        }
        const query = buildConstraintQuery({
          toolName: rawToolName,
          classification: null,
          fingerprint: null,
          args: exec.arguments,
        });
        if (query) {
          const ret = await retrieveVerifiedConstraints({
            memoryConfig: config.memory,
            query,
            excludeMemoryIds,
            matchContext: {
              toolName: rawToolName,
              args: exec.arguments,
              errorMessage: '',
              fingerprintId: null,
            },
          });
          const epistemicState = classifyRetrievalEpistemicState(ret);
          if (epistemicState === 'indeterminate') {
            if (preExecCfg.onInternalError === 'fail-closed') {
              const degradedList = Array.isArray(ret.degraded) ? [...ret.degraded] : [];
              hitDeny = {
                kind: 'deny',
                reason: `MEMORY_CONSTRAINT_INDETERMINATE: pre-execute constraint verification indeterminate (${ret.status}${degradedList.length > 0 ? `: ${degradedList.join(', ')}` : ''}); refusing high-risk tool call fail-closed.`,
                info: {
                  name: 'MemoryConstraintIndeterminateError',
                  code: 'MEMORY_CONSTRAINT_INDETERMINATE',
                  epistemic_state: 'indeterminate',
                  retrieval_status: ret.status,
                  degraded: degradedList,
                  fail_closed: true,
                  requires_human_adjudication: true,
                },
              };
            }
          } else if (ret.hits.length > 0) {
            const guard = buildPreExecuteConstraintGuard({
              toolName: rawToolName,
              constraints: ret.hits,
              maxBytes: Math.min(config.memory.maxTotalBytes, 1200),
              readSourceToolName: preExecCfg.readSourceToolName,
            });
            if (guard.reason && guard.deliveredConstraints.length > 0) {
              addDeliveredIds(state.deliveredMemoryIds, guard.deliveredConstraints.map((h) => h.memory_id));
              let maxAttempt = 0;
              for (const h of guard.deliveredConstraints) {
                const attempt = incrementPreExecDeny(state.preExecDeniedExactKeys, `${h.memory_id}::${exactKey}`);
                if (attempt > maxAttempt) maxAttempt = attempt;
              }
              const isExhausted = preExecCfg.exhaustionPolicy === 'halt-block'
                && maxAttempt > preExecCfg.maxDeniesPerConstraint;
              saveIssuedPreExecDeny(exec, {
                toolName: rawToolName,
                constraintLines: guard.constraintLines,
                hasVerifiedFix: guard.hasVerifiedFix,
                attempt: maxAttempt,
                maxDenies: preExecCfg.maxDeniesPerConstraint,
                exhausted: isExhausted,
                deliveredMemoryIds: guard.deliveredConstraints.map((h) => h.memory_id),
                deliveredPointerIds: guard.deliveredConstraints.map((h) => h.pointer_id),
              });
              if (isExhausted) {
                hitDeny = {
                  kind: 'deny',
                  reason: `MEMORY_CONSTRAINT_EXHAUSTED: ${rawToolName} repeated violating args after ${preExecCfg.maxDeniesPerConstraint} denies. Stop automatic retries and request human or authorized adjudication.`,
                  info: {
                    name: 'MemoryConstraintExhaustedError',
                    code: 'MEMORY_CONSTRAINT_EXHAUSTED',
                    attempt: maxAttempt,
                    max_denies: preExecCfg.maxDeniesPerConstraint,
                    retry_policy: preExecCfg.retryPolicy,
                    exhaustion_policy: preExecCfg.exhaustionPolicy,
                    exhausted: true,
                    requires_human_adjudication: true,
                  },
                };
              } else {
                hitDeny = {
                  kind: 'deny',
                  reason: guard.reason,
                  info: {
                    name: 'MemoryConstraintGuardError',
                    code: 'MEMORY_CONSTRAINT_PRECHECK',
                    attempt: maxAttempt,
                    max_denies: preExecCfg.maxDeniesPerConstraint,
                    retry_policy: preExecCfg.retryPolicy,
                    exhaustion_policy: preExecCfg.exhaustionPolicy,
                  },
                };
              }
            }
          }
        }
      }
    } catch {
      internalErrorCount += 1;
      if (preExecCfg.onInternalError === 'fail-closed') {
        hitDeny = {
          kind: 'deny',
          reason: 'MEMORY_CONSTRAINT_INTERNAL_ERROR: pre-execute constraint check failed internally; refusing high-risk tool call fail-closed.',
          info: {
            name: 'MemoryConstraintInternalError',
            code: 'MEMORY_CONSTRAINT_INTERNAL_ERROR',
            fail_closed: true,
            requires_human_adjudication: true,
          },
        };
      } else {
        hitDeny = null;
      }
    }
    if (hitDeny) return hitDeny;
    return next();
  }

  async function handlePostExecute(exec, result, next) {
    const downstream = await next();
    let state = null;
    let prevSnapshot = null;
    let rawToolName = '';
    try {
      rawToolName = String(exec?.name ?? '');
      if (!downstream || typeof downstream !== 'object' || typeof downstream.kind !== 'string') {
        savePending(exec, {
          tool_name: rawToolName,
          is_error: Boolean(result?.isError === true),
          category: null,
          subtype: null,
          code: null,
          info_present: false,
          fingerprint_id: null,
          fp_count: 0,
          exact_count: 0,
          distinct_exact_count: 0,
          emitted: false,
          emit_kind: null,
          notice_bytes: 0,
          suppressed_reason: 'no-downstream-decision',
          retrieval_status: null,
          delivered_memory_ids: [],
          delivered_pointer_ids: [],
        });
        return downstream;
      }

      if (!exec?.agent || typeof exec.agent !== 'object' || exec.parent !== undefined) {
        savePending(exec, {
          tool_name: rawToolName,
          is_error: Boolean(result?.isError === true || downstream.kind === 'block'),
          category: null,
          subtype: null,
          code: null,
          info_present: false,
          fingerprint_id: null,
          fp_count: 0,
          exact_count: 0,
          distinct_exact_count: 0,
          emitted: false,
          emit_kind: null,
          notice_bytes: 0,
          suppressed_reason: 'nested-or-agentless',
          retrieval_status: null,
          delivered_memory_ids: [],
          delivered_pointer_ids: [],
        });
        return downstream;
      }

      if (!tracked(rawToolName)) {
        savePending(exec, {
          tool_name: rawToolName,
          is_error: Boolean(result?.isError === true || downstream.kind === 'block'),
          category: null,
          subtype: null,
          code: null,
          info_present: false,
          fingerprint_id: null,
          fp_count: 0,
          exact_count: 0,
          distinct_exact_count: 0,
          emitted: false,
          emit_kind: null,
          notice_bytes: 0,
          suppressed_reason: 'untracked',
          retrieval_status: null,
          delivered_memory_ids: [],
          delivered_pointer_ids: [],
        });
        return downstream;
      }

      state = getOrCreateState(exec.agent);
      prevSnapshot = snapshotState(state);

      const exactKey = computeExactCallKey(rawToolName, exec.arguments);
      if (state.exactKey === exactKey) {
        state.exactCount += 1;
      } else {
        state.exactKey = exactKey;
        state.exactCount = 1;
      }

      const effectiveFailure = buildEffectiveFailure(result, downstream);
      if (!effectiveFailure) {
        if (recoveryTracker) {
          recoveryTracker.recordSuccess({
            agent: exec.agent,
            toolName: rawToolName,
            exactKey,
            args: exec.arguments,
            callId: exec.callId ?? null,
          });
        }
        resetFailureChain(state);
        savePending(exec, {
          tool_name: rawToolName,
          is_error: false,
          category: null,
          subtype: null,
          code: null,
          info_present: false,
          fingerprint_id: null,
          fp_count: 0,
          exact_count: state.exactCount,
          distinct_exact_count: 0,
          emitted: false,
          emit_kind: null,
          notice_bytes: 0,
          suppressed_reason: 'success',
          retrieval_status: null,
          delivered_memory_ids: [],
          delivered_pointer_ids: [],
        });
        return downstream;
      }

      const cls = classifyFailure(effectiveFailure);
      if (cls?.category === ERROR_CATEGORIES.PRECHECK_GUARD) {
        const issued = consumeIssuedPreExecDeny(exec);
        const preExecCfg = config.memory?.classBPreExecute;
        if (issued && preExecCfg?.enabled && preExecCfg.emitHostNotice) {
          const nextEmitSeq = state.emitSeq + 1;
          const hostNotice = buildPreExecuteHostNotice({
            toolName: issued.toolName,
            constraintLines: issued.constraintLines,
            attempt: issued.attempt,
            maxDenies: issued.maxDenies,
            hasVerifiedFix: issued.hasVerifiedFix,
            readSourceToolName: preExecCfg.readSourceToolName,
            agentTag: state.agentTag,
            emitSeq: nextEmitSeq,
            maxNoticeBytes: Math.min(config.memory.maxTotalBytes + 400, 1600),
          });
          if (hostNotice) {
            state.emitSeq = nextEmitSeq;
            const noticeText = hostNotice.content[0]?.text ?? '';
            const noticeBytes = Buffer.byteLength(noticeText, 'utf8');
            savePending(exec, {
              tool_name: rawToolName,
              is_error: true,
              category: cls.category,
              subtype: cls.subtype,
              code: cls.code,
              info_present: Boolean(cls.infoPresent),
              fingerprint_id: null,
              fp_count: state.fpCount,
              exact_count: state.exactCount,
              distinct_exact_count: state.distinctExactKeys.size,
              emitted: true,
              emit_kind: 'precheck_host_notice',
              notice_bytes: noticeBytes,
              suppressed_reason: null,
              retrieval_status: 'hit',
              delivered_memory_ids: issued.deliveredMemoryIds,
              delivered_pointer_ids: issued.deliveredPointerIds,
            });
            const existingContexts = Array.isArray(downstream.additionalContexts)
              ? downstream.additionalContexts
              : [];
            return {
              ...downstream,
              additionalContexts: [hostNotice, ...existingContexts],
            };
          }
        }
        const suppressedReason = (!issued && preExecCfg?.enabled && preExecCfg.emitHostNotice)
          ? 'precheck-guard-unissued'
          : 'precheck-guard';
        savePending(exec, {
          tool_name: rawToolName,
          is_error: true,
          category: cls.category,
          subtype: cls.subtype,
          code: cls.code,
          info_present: Boolean(cls.infoPresent),
          fingerprint_id: null,
          fp_count: state.fpCount,
          exact_count: state.exactCount,
          distinct_exact_count: state.distinctExactKeys.size,
          emitted: false,
          emit_kind: null,
          notice_bytes: 0,
          suppressed_reason: suppressedReason,
          retrieval_status: null,
          delivered_memory_ids: [],
          delivered_pointer_ids: [],
        });
        return downstream;
      }
      if (!cls || cls.category === ERROR_CATEGORIES.CANCELLED) {
        savePending(exec, {
          tool_name: rawToolName,
          is_error: true,
          category: cls?.category ?? null,
          subtype: cls?.subtype ?? null,
          code: cls?.code ?? null,
          info_present: Boolean(cls?.infoPresent),
          fingerprint_id: null,
          fp_count: state.fpCount,
          exact_count: state.exactCount,
          distinct_exact_count: state.distinctExactKeys.size,
          emitted: false,
          emit_kind: null,
          notice_bytes: 0,
          suppressed_reason: 'cancelled',
          retrieval_status: null,
          delivered_memory_ids: [],
          delivered_pointer_ids: [],
        });
        return downstream;
      }

      // Raw `reason` is intentionally excluded from model-visible notice fingerprinting;
      // coarse-grained `subtype` participates in the key to preserve classification asymmetry.
      const fp = computeFailureFingerprint({
        toolName: rawToolName,
        category: cls.category,
        subtype: cls.subtype,
        code: cls.code,
        message: cls.message,
      });

      if (state.fpKey === fp.key) {
        state.fpCount += 1;
        if (state.distinctExactKeys.size < MAX_DISTINCT_EXACT_KEYS) {
          state.distinctExactKeys.add(exactKey);
        }
      } else {
        state.fpKey = fp.key;
        state.fpCount = 1;
        state.distinctExactKeys = new Set([exactKey]);
      }

      const fpCount = state.fpCount;
      const distinctExactCount = state.distinctExactKeys.size;
      const hasDownstreamRepeat = hasDownstreamRepeatReminder(downstream.additionalContexts);
      const atUpstreamRepeatThreshold = upstreamRepeatThresholdSet.has(state.exactCount);

      let emitKind = null;
      let suppressedReason = null;
      let constraintHits = [];
      let retrievalStatus = null;

      if (cls.category === ERROR_CATEGORIES.PERMANENT || cls.category === ERROR_CATEGORIES.AUTH_EXPIRED) {
        // R3-P2-2 (Option 2): semantic first-error stop/refresh signal is complementary
        // to generic repeat-tool-reminder and always emits; only `pattern_repeat` yields.
        if (fpCount === 1) {
          emitKind = cls.category;
        } else if (patternRepeatThresholdSet.has(fpCount)) {
          if (distinctExactCount < 2) {
            suppressedReason = 'already-notified-exact-repeat';
          } else if (hasDownstreamRepeat) {
            suppressedReason = 'downstream-repeat-tool-reminder';
          } else if (atUpstreamRepeatThreshold) {
            suppressedReason = 'upstream-repeat-tool-reminder-threshold';
          } else {
            emitKind = ERROR_CATEGORIES.PATTERN_REPEAT;
          }
        } else {
          suppressedReason = 'already-notified';
        }
      } else {
        // recoverable_constraint
        const atPatternRepeat = patternRepeatThresholdSet.has(fpCount);
        if (atPatternRepeat && (hasDownstreamRepeat || atUpstreamRepeatThreshold)) {
          suppressedReason = hasDownstreamRepeat
            ? 'downstream-repeat-tool-reminder'
            : 'upstream-repeat-tool-reminder-threshold';
        } else {
          if (config.memory) {
            const downstreamMemIds = extractMemoryIdsFromMessages(downstream.additionalContexts, {
              trustedSourceKinds: config.memory.trustedRecallSourceKinds,
            });
            const excludeIds = new Set([...state.deliveredMemoryIds, ...downstreamMemIds]);
            const query = buildConstraintQuery({
              toolName: rawToolName,
              classification: cls,
              fingerprint: fp,
              args: exec.arguments,
            });
            const ret = await retrieveVerifiedConstraints({
              memoryConfig: config.memory,
              query,
              excludeMemoryIds: excludeIds,
              matchContext: {
                toolName: rawToolName,
                args: exec.arguments,
                errorMessage: cls.message,
                fingerprintId: fp.fingerprintId,
              },
            });
            retrievalStatus = ret.status;
            if (ret.hits.length > 0) {
              constraintHits = ret.hits;
              emitKind = 'constraint_hint';
            }
          }
          if (!emitKind) {
            if (atPatternRepeat) {
              emitKind = ERROR_CATEGORIES.PATTERN_REPEAT;
            } else if (config.memory) {
              suppressedReason = mapRetrievalSuppressedReason(retrievalStatus);
            } else {
              suppressedReason = 'recoverable-first-or-between-thresholds';
            }
          }
        }
      }

      if (!emitKind) {
        if (recoveryTracker && cls.category === ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT) {
          recoveryTracker.recordFailure({
            agent: exec.agent,
            toolName: rawToolName,
            classification: cls,
            fingerprint: fp,
            exactKey,
            args: exec.arguments,
            callId: exec.callId ?? null,
            deliveredMemoryIds: [],
          });
        }
        savePending(exec, {
          tool_name: rawToolName,
          is_error: true,
          category: cls.category,
          subtype: cls.subtype,
          code: cls.code,
          info_present: cls.infoPresent,
          fingerprint_id: fp.fingerprintId,
          fp_count: fpCount,
          exact_count: state.exactCount,
          distinct_exact_count: distinctExactCount,
          emitted: false,
          emit_kind: null,
          notice_bytes: 0,
          suppressed_reason: suppressedReason,
          retrieval_status: retrievalStatus,
          delivered_memory_ids: [],
          delivered_pointer_ids: [],
        });
        return downstream;
      }

      const maxBytes = emitKind === 'constraint_hint'
        ? Math.min(config.memory.maxTotalBytes, 1200)
        : config.maxNoticeBytes;
      const nextEmitSeq = state.emitSeq + 1;

      let fitted = fitConstraintNotice({
        emitKind,
        toolName: rawToolName,
        classification: cls,
        fingerprint: fp,
        fpCount,
        distinctExactCount,
        constraints: constraintHits,
        agentTag: state.agentTag,
        emitSeq: nextEmitSeq,
        maxNoticeBytes: maxBytes,
      });

      // P2-1: Never emit a hollow/ptr-less constraint hint and never mark undelivered items delivered.
      if (!fitted.notice && emitKind === 'constraint_hint') {
        if (patternRepeatThresholdSet.has(fpCount) && !hasDownstreamRepeat && !atUpstreamRepeatThreshold) {
          emitKind = ERROR_CATEGORIES.PATTERN_REPEAT;
          constraintHits = [];
          fitted = fitConstraintNotice({
            emitKind,
            toolName: rawToolName,
            classification: cls,
            fingerprint: fp,
            fpCount,
            distinctExactCount,
            agentTag: state.agentTag,
            emitSeq: nextEmitSeq,
            maxNoticeBytes: config.maxNoticeBytes,
          });
        } else {
          savePending(exec, {
            tool_name: rawToolName,
            is_error: true,
            category: cls.category,
            subtype: cls.subtype,
            code: cls.code,
            info_present: cls.infoPresent,
            fingerprint_id: fp.fingerprintId,
            fp_count: fpCount,
            exact_count: state.exactCount,
            distinct_exact_count: distinctExactCount,
            emitted: false,
            emit_kind: null,
            notice_bytes: 0,
            suppressed_reason: 'constraint-budget-too-small',
            retrieval_status: retrievalStatus,
            delivered_memory_ids: [],
            delivered_pointer_ids: [],
          });
          if (recoveryTracker && cls.category === ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT) {
            recoveryTracker.recordFailure({
              agent: exec.agent,
              toolName: rawToolName,
              classification: cls,
              fingerprint: fp,
              exactKey,
              args: exec.arguments,
              callId: exec.callId ?? null,
              deliveredMemoryIds: [],
            });
          }
          return downstream;
        }
      }

      const notice = fitted.notice;
      state.emitSeq = nextEmitSeq;

      const deliveredMemoryIds = fitted.deliveredConstraints.map((c) => c.memory_id);
      const deliveredPointerIds = fitted.deliveredConstraints.map((c) => c.pointer_id);
      if (deliveredMemoryIds.length > 0) {
        addDeliveredIds(state.deliveredMemoryIds, deliveredMemoryIds);
      }
      if (recoveryTracker && cls.category === ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT) {
        recoveryTracker.recordFailure({
          agent: exec.agent,
          toolName: rawToolName,
          classification: cls,
          fingerprint: fp,
          exactKey,
          args: exec.arguments,
          callId: exec.callId ?? null,
          deliveredMemoryIds,
        });
      }

      const noticeText = notice.content[0]?.text ?? '';
      const noticeBytes = Buffer.byteLength(noticeText, 'utf8');

      savePending(exec, {
        tool_name: rawToolName,
        is_error: true,
        category: cls.category,
        subtype: cls.subtype,
        code: cls.code,
        info_present: cls.infoPresent,
        fingerprint_id: fp.fingerprintId,
        fp_count: fpCount,
        exact_count: state.exactCount,
        distinct_exact_count: distinctExactCount,
        emitted: true,
        emit_kind: emitKind,
        notice_bytes: noticeBytes,
        suppressed_reason: null,
        retrieval_status: retrievalStatus,
        delivered_memory_ids: deliveredMemoryIds,
        delivered_pointer_ids: deliveredPointerIds,
      });

      const existingContexts = Array.isArray(downstream.additionalContexts)
        ? downstream.additionalContexts
        : [];
      return {
        ...downstream,
        additionalContexts: [notice, ...existingContexts],
      };
    } catch {
      internalErrorCount += 1;
      if (state && prevSnapshot) {
        restoreState(state, prevSnapshot);
      }
      try {
        savePending(exec, {
          tool_name: rawToolName,
          is_error: Boolean(result?.isError === true || downstream?.kind === 'block'),
          category: null,
          subtype: null,
          code: null,
          info_present: false,
          fingerprint_id: null,
          fp_count: 0,
          exact_count: 0,
          distinct_exact_count: 0,
          emitted: false,
          emit_kind: null,
          notice_bytes: 0,
          suppressed_reason: 'internal-error',
          retrieval_status: null,
          delivered_memory_ids: [],
          delivered_pointer_ids: [],
        });
      } catch {
        // Best-effort pending error recording only.
      }
      return downstream;
    }
  }

  function handleToolResult(exec, result) {
    try {
      const pending = consumePending(exec);
      const finalCls = classifyFailure(result);
      const callId = typeof exec?.callId === 'string' && exec.callId.length > 0 ? exec.callId : null;
      const toolName = sanitizeField(exec?.name ?? pending?.tool_name ?? '', 64) ?? '';

      // Metadata only — every string field is sanitized before leaving memory.
      const resolvedBinding = typeof config.resolveBinding === 'function'
        ? config.resolveBinding({ agent: exec?.agent, exec })
        : null;
      const effRequestId = (typeof resolvedBinding?.request_id === 'string' && resolvedBinding.request_id.trim())
        || config.requestId
        || null;
      const effTaskId = (typeof resolvedBinding?.task_id === 'string' && resolvedBinding.task_id.trim())
        || config.taskId
        || null;
      const record = {
        ts: new Date().toISOString(),
        ...(effRequestId ? { request_id: sanitizeField(effRequestId, 96) ?? effRequestId } : {}),
        ...(effTaskId ? { task_id: sanitizeField(effTaskId, 96) ?? effTaskId } : {}),
        call_id: callId,
        tool_name: toolName,
        is_error: Boolean(result?.isError === true),
        category: pending?.category ?? finalCls?.category ?? null,
        subtype: sanitizeField(pending?.subtype ?? finalCls?.subtype ?? null, 64),
        code: sanitizeField(pending?.code ?? finalCls?.code ?? null, 64),
        info_present: Boolean(pending?.info_present ?? finalCls?.infoPresent),
        fingerprint_id: pending?.fingerprint_id ?? null,
        fp_count: pending?.fp_count ?? 0,
        exact_count: pending?.exact_count ?? 0,
        distinct_exact_count: pending?.distinct_exact_count ?? 0,
        emitted: Boolean(pending?.emitted),
        emit_kind: pending?.emit_kind ?? null,
        notice_bytes: pending?.notice_bytes ?? 0,
        suppressed_reason: pending?.suppressed_reason ?? null,
        retrieval_status: pending?.retrieval_status ?? null,
        delivered_memory_ids: Array.isArray(pending?.delivered_memory_ids) ? pending.delivered_memory_ids : [],
        delivered_pointer_ids: Array.isArray(pending?.delivered_pointer_ids) ? pending.delivered_pointer_ids : [],
        final_category: finalCls?.category ?? null,
        final_code: sanitizeField(finalCls?.code ?? null, 64),
        internal_error_count: internalErrorCount,
      };

      if (config.traceLogPath) {
        try {
          appendTraceLine(config.traceLogPath, record);
        } catch {
          // Observer failures are strictly contained.
        }
      }
      if (config.onObservation) {
        try {
          config.onObservation(record);
        } catch {
          // Observer failures are strictly contained.
        }
      }
    } catch {
      // Strictly read-only, never throws.
    }
  }

  async function handlePreStep(payload, next) {
    try {
      if (
        config.enablePreStepReset
        && payload?.agent
        && Array.isArray(payload?.messages)
        && payload.messages.some((msg) => msg?.source?.kind === 'user')
      ) {
        deleteState(payload.agent);
        recoveryTracker?.resetAgent(payload.agent);
      }
    } catch {
      // Never block step entry.
    }
    const decision = await next();
    try {
      let needsPostCompactPolicyRemount = false;
      if (
        config.memory
        && payload?.agent
        && typeof payload.agent === 'object'
        && Array.isArray(decision?.messages)
      ) {
        const state = getOrCreateState(payload.agent);
        const comp = inspectReflectionCompaction(payload.agent.session, config.memory.trustedRecallSourceKinds);
        if (comp.latestCompactionId !== null && comp.latestCompactionId !== state.lastCompactionIdSeen) {
          state.lastCompactionIdSeen = comp.latestCompactionId;
          // Retain only memory IDs still visible on the compacted surface so shadowed constraints are not muted.
          const reconciled = new Set();
          for (const id of state.deliveredMemoryIds) {
            if (comp.visibleMemoryIds.has(id)) reconciled.add(id);
          }
          state.deliveredMemoryIds = reconciled;
          if (!comp.hasPolicyOnSurface) {
            state.hostPolicySnapshotInjected = false;
            needsPostCompactPolicyRemount = true;
          }
        }
        const injectedIds = extractMemoryIdsFromMessages(decision.messages, {
          trustedSourceKinds: config.memory.trustedRecallSourceKinds,
        });
        if (injectedIds.size > 0) {
          addDeliveredIds(state.deliveredMemoryIds, injectedIds);
        }
      }
      const preExecCfg = config.memory?.classBPreExecute;
      if (
        preExecCfg?.enabled
        && preExecCfg.emitHostPolicySnapshot
        && decision?.kind === 'enter'
        && Array.isArray(decision.messages)
        && (payload?.step === undefined || payload.step === 1 || needsPostCompactPolicyRemount)
        && payload?.agent
        && typeof payload.agent === 'object'
      ) {
        const state = getOrCreateState(payload.agent);
        if (!state.hostPolicySnapshotInjected) {
          const nextEmitSeq = state.emitSeq + 1;
          const policyMsg = buildPreExecuteHostPolicySnapshot({
            readSourceToolName: preExecCfg.readSourceToolName,
            agentTag: state.agentTag,
            emitSeq: nextEmitSeq,
          });
          state.emitSeq = nextEmitSeq;
          state.hostPolicySnapshotInjected = true;
          return { ...decision, messages: [...decision.messages, policyMsg] };
        }
      }
    } catch {
      // Never block step entry on passive dedup tracking or policy snapshot injection.
    }
    return decision;
  }

  async function handleTurnStopping(payload) {
    try {
      if (!config.distillation || !recoveryTracker || !payload?.agent) {
        return { status: 'disabled', enqueued: [], skipped: [] };
      }
      const candidates = recoveryTracker.drainCandidates(payload.agent);
      if (candidates.length === 0) {
        return { status: 'noop', enqueued: [], skipped: [] };
      }
      const sessionId = payload.agent?.session?.header?.id
        ?? payload.agent?.session?.id
        ?? stableAgentId(payload.agent);
      const res = await distillAndEnqueueLessons({
        candidates,
        sessionId,
        memoryConfig: config.memory,
        distillationConfig: config.distillation,
        signal: payload.signal ?? null,
      });
      const traceRecord = {
        ts: new Date().toISOString(),
        event_kind: 'distillation',
        status: res.status,
        session_id: sanitizeField(sessionId ?? '', 80) ?? '',
        enqueued: res.enqueued.map((e) => ({
          proposal_id: e.proposal_id,
          status: e.status,
          replayed: Boolean(e.replayed),
          change_kind: e.change_kind,
          target_memory_ids: e.target_memory_ids,
          risk_class: e.risk_class,
          fingerprint_id: e.fingerprint_id,
          source_seq: e.source_seq,
        })),
        skipped: res.skipped.map((s) => ({
          fingerprint_id: s.fingerprint_id ?? null,
          reason: s.reason,
        })),
        internal_error_count: internalErrorCount,
      };
      if (config.traceLogPath) {
        try { appendTraceLine(config.traceLogPath, traceRecord); } catch { /* contained */ }
      }
      if (config.onObservation) {
        try { config.onObservation(traceRecord); } catch { /* contained */ }
      }
      return res;
    } catch {
      internalErrorCount += 1;
      return { status: 'internal-error', enqueued: [], skipped: [] };
    }
  }

  return {
    config,
    getInternalErrorCount: () => internalErrorCount,
    handlePreExecute,
    handlePostExecute,
    handleToolResult,
    handlePreStep,
    handleTurnStopping,
  };
}

/**
 * Cordis plugin entry point. Does not declare `inject: ['tools']` (matches
 * official `dsh-repeat-tool-reminder`, attaches listeners only).
 *
 * `agent/pre-step` defaults to enabled (`enablePreStepReset: true`, verified on
 * DSH 0.3.0-rc.5 by `dsh-r1-rc5-20261227-a2`). `tools/pre-execute` is registered
 * ONLY when `config.memory?.classBPreExecute?.enabled === true`.
 * `agent/turn-stopping` is registered ONLY when
 * `config.distillation?.autoFlushOnTurnStopping === true`.
 */
export function apply(ctx, rawConfig) {
  if (!ctx || typeof ctx.on !== 'function') {
    throw new TypeError('memory-reflection: requires ctx.on()');
  }
  const controller = createReflectionController(rawConfig);
  const disposers = [];

  try {
    if (controller.config.memory?.classBPreExecute?.enabled) {
      disposers.push(ctx.on('tools/pre-execute', (exec, next) => controller.handlePreExecute(exec, next)));
    }
    disposers.push(ctx.on('tools/post-execute', (exec, result, next) => controller.handlePostExecute(exec, result, next)));
    disposers.push(ctx.on('tools/result', (exec, result) => controller.handleToolResult(exec, result)));
    const shouldRegisterPreStep = controller.config.enablePreStepReset
      || Boolean(
        controller.config.memory?.classBPreExecute?.enabled
        && controller.config.memory.classBPreExecute.emitHostPolicySnapshot,
      );
    if (shouldRegisterPreStep) {
      disposers.push(ctx.on('agent/pre-step', (payload, next) => controller.handlePreStep(payload, next)));
    }
    if (controller.config.distillation?.autoFlushOnTurnStopping) {
      disposers.push(ctx.on('agent/turn-stopping', (payload) => controller.handleTurnStopping(payload)));
    }
  } catch (error) {
    while (disposers.length > 0) {
      const dispose = disposers.pop();
      try {
        if (typeof dispose === 'function') dispose();
      } catch {
        // Best-effort cleanup on partial registration failure.
      }
    }
    throw error;
  }

  return () => {
    while (disposers.length > 0) {
      const dispose = disposers.pop();
      try {
        if (typeof dispose === 'function') dispose();
      } catch {
        // Best-effort cleanup on dispose.
      }
    }
  };
}
