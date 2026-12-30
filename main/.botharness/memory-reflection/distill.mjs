/**
 * R4' outer-loop, 0-LLM deterministic lesson distillation into P9 `proposals.sqlite`.
 *
 * Design invariants:
 * - Zero hallucination: only triggers on a complete 3-stage loop
 *   `recoverable_constraint(fingerprint A) -> strategy_change -> verified_success`
 *   with safe scalar parameter changes AND verified `captured_event` CAS evidence.
 * - Never writes directly to Git, CAS, or `forest.sqlite` (only enqueues into isolated
 *   P9 `proposals.sqlite` outside `repoPath`, `sourceStore`, and `dbPath`).
 * - `supersede`-first: checks active (non-superseded) Units in the target repo via a
 *   temporary read-only DB snapshot (respecting `maxSnapshotBytes`). Identical verified
 *   fix JSON is skipped (`already-covered`); differing fix for same action-key or
 *   fingerprint emits `change_kind: 'supersede'` with exact `base_memory_revision`.
 * - Action-key conjunctions (`applies_to: tool=<tool>, arg.<k>=<val>`) with optional
 *   `commitToolMap` OR lines; body uses structured JSON (`Verified Fix JSON: {...}`)
 *   and zero bare `k=v` strings.
 */

import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdtempSync, rmSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { readCapturedEvents } from '../memory-capture/capture.mjs';
import { readCasObject } from '../memory-capture/proof.mjs';
import { readRepoHead } from '../memory-forest/index.mjs';
import { loadForestManifest } from '../memory-forest/manifest.mjs';
import { authorizeForestWrite } from '../memory-forest/policy.mjs';
import { createProposalQueue } from '../memory-maintenance/proposal.mjs';
import { memoryRevision } from '../memory-maintenance/verify.mjs';
import { openIndex } from '../memory-recall/index.mjs';
import { createScopedRelationLookup } from '../memory-recall/relations.mjs';
import { ERROR_CATEGORIES } from './classifier.mjs';
import { redactSecrets, sanitizeField } from './fingerprint.mjs';
import { parseAppliesToHeader } from './retrieval.mjs';

const ALLOWED_DISTILL_KEYS = new Set([
  'proposalDbPath',
  'repoId',
  'scope',
  'actor',
  'kind',
  'certainty',
  'maxPendingProposals',
  'maxProposalsPerTurn',
  'evidenceWaitMs',
  'commitToolMap',
  'classBToolPatterns',
  'targetKeys',
  'autoFlushOnTurnStopping',
]);

const ALLOWED_SCOPES = new Set(['project', 'user', 'session']);
const ALLOWED_KINDS = new Set(['fact', 'preference', 'decision', 'episode', 'skill', 'reflection']);
const ALLOWED_CERTAINTIES = new Set(['certain', 'probable', 'possible', 'speculative']);
const ARG_KEY_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const WHITESPACE_RE = /\s/;
const SENSITIVE_ARG_KEY_RE = /secret|token|password|passwd|pwd|api[_-]?key|auth|credential|cookie|private/i;
const PATH_OR_URL_VALUE_RE = /^(?:https?:\/\/|[a-z]:[\\/]|\/|\.\.?\/)/i;
const FP_ID_RE = /^fp_[a-f0-9]{16}$/;
const VERIFIED_FIX_JSON_RE = /Verified Fix JSON:\s*(\{[^\r\n]*\})/;
const FINGERPRINT_TAG_RE = /fingerprint:\s*(fp_[a-f0-9]{16})/;
const MAX_AGENT_STATES = 256;

const ANCHOR_PRIORITY = Object.freeze([
  'target', 'board', 'service', 'env', 'panel', 'slot', 'dataset', 'profile',
  'bucket', 'job', 'image', 'adapter', 'subsystem', 'device', 'file', 'id',
  'name', 'resource', 'project', 'module', 'component', 'repo', 'cluster',
  'endpoint', 'table', 'schema',
]);
const ANCHOR_RANK = new Map(ANCHOR_PRIORITY.map((k, i) => [k, i]));
export const TARGET_IDENTITY_KEYS = Object.freeze(new Set(ANCHOR_PRIORITY));
export const EVIDENCE_TIERS = Object.freeze([
  'observed_success',
  'same_target_recovery',
  'verified_outcome',
  'reproduced_lesson',
  'approved_knowledge',
]);
const MAX_OPEN_FAILURES_PER_AGENT = 64;
const TARGET_KEY_SNAKE_RE = /(?:^|_)(?:id|path|file|filepath|board|target|service|env|repo|project|resource|device|table|schema|bucket|cluster|endpoint|panel|slot|dataset|profile|job|image|adapter|subsystem|module|component|name)$/i;
const TARGET_KEY_CAMEL_RE = /(?:Id|Path|File|Board|Target|Service|Env|Repo|Project|Resource|Device|Table|Schema|Bucket|Cluster|Endpoint|Panel|Slot|Dataset|Profile|Job|Image|Adapter|Subsystem|Module|Component|Name)$/;

export function isTargetIdentityKey(key, targetKeySet = TARGET_IDENTITY_KEYS) {
  if (typeof key !== 'string' || key.length === 0) return false;
  if (targetKeySet.has(key) || targetKeySet.has(key.toLowerCase())) return true;
  return TARGET_KEY_SNAKE_RE.test(key) || TARGET_KEY_CAMEL_RE.test(key);
}

function hashOpaqueTargetValue(val) {
  const digest = createHash('sha256').update(Buffer.from(String(val).trim(), 'utf8')).digest('hex').slice(0, 16);
  return `sha256:${digest}`;
}

/**
 * Extract target-identity keys from RAW tool arguments BEFORE path/secret stripping (IC-04a).
 * Unsafe/path values are represented as opaque SHA-256 digests in `matchIdentity` so two
 * distinct paths (`/tmp/a` vs `/tmp/b`) NEVER collapse into `{}` while leaking zero raw text.
 */
function extractRawTargetIdentity(rawArgs, targetKeySet) {
  const matchIdentity = {};
  const safeIdentity = {};
  const keys = [];
  let hasOpaque = false;
  if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
    return { matchIdentity, safeIdentity, keys, hasOpaque };
  }
  for (const key of Object.keys(rawArgs).sort()) {
    if (!isTargetIdentityKey(key, targetKeySet)) continue;
    const val = rawArgs[key];
    if (val === null || val === undefined) continue;
    const t = typeof val;
    if (t !== 'string' && t !== 'number' && t !== 'boolean') {
      matchIdentity[key] = hashOpaqueTargetValue(JSON.stringify(val));
      keys.push(key);
      hasOpaque = true;
      continue;
    }
    if (t === 'number' && !Number.isFinite(val)) continue;
    const strVal = String(val).trim();
    if (strVal.length === 0) continue;
    keys.push(key);
    const unsafeForHeader = (
      SENSITIVE_ARG_KEY_RE.test(key)
      || strVal.length < 1
      || strVal.length > 128
      || WHITESPACE_RE.test(strVal)
      || strVal.includes('*')
      || !ARG_KEY_RE.test(key)
      || PATH_OR_URL_VALUE_RE.test(strVal)
      || redactSecrets(strVal).includes('<REDACTED>')
    );
    if (unsafeForHeader) {
      matchIdentity[key] = hashOpaqueTargetValue(strVal);
      hasOpaque = true;
    } else {
      const scalar = t === 'string' ? strVal : val;
      matchIdentity[key] = scalar;
      safeIdentity[key] = scalar;
    }
  }
  return { matchIdentity, safeIdentity, keys, hasOpaque };
}

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isSameOrInsidePath(candidatePath, baseDir) {
  const normCandidate = path.resolve(candidatePath).toLowerCase();
  const normBase = path.resolve(baseDir).toLowerCase();
  if (normCandidate === normBase) return true;
  const rel = path.relative(normBase, normCandidate);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

function assertValidKeyValue(value, field) {
  if (typeof value !== 'string') {
    throw new TypeError(`memory-reflection: distillation.${field} must be a string`);
  }
  const trimmed = value.trim();
  if (trimmed.length < 3 || trimmed.length > 128 || WHITESPACE_RE.test(trimmed) || trimmed.includes('*')) {
    throw new TypeError(`memory-reflection: distillation.${field} must be 3..128 chars with no whitespace or '*'`);
  }
  return trimmed;
}

function assertIntInRange(value, field, min, max, defaultValue) {
  const eff = value === undefined ? defaultValue : value;
  if (typeof eff !== 'number' || !Number.isInteger(eff) || eff < min || eff > max) {
    throw new TypeError(`memory-reflection: distillation.${field} must be an integer in [${min}, ${max}], got ${String(eff)}`);
  }
  return eff;
}

function assertNonEmptyString(value, field) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new TypeError(`memory-reflection: distillation.${field} must be a non-empty string`);
  }
  return value.trim();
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

function wildcardToRegExp(pattern) {
  const escaped = pattern.replace(/[|\\{}()[\]^$+?.]/g, '\\$&');
  return new RegExp(`^${escaped.replaceAll('*', '.*')}$`);
}

function sanitizeUtf8Line(text, maxBytes) {
  const cleaned = redactSecrets(String(text ?? ''))
    .replace(/[\u0000-\u001F\u007F-\u009F\u2028\u2029\uFEFF\u200B-\u200F\u202A-\u202E\u2060-\u206F]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const buf = Buffer.from(cleaned, 'utf8');
  if (buf.length <= maxBytes) return cleaned;
  let end = maxBytes;
  while (end > 0 && (buf[end] & 0xC0) === 0x80) end -= 1;
  return buf.subarray(0, end).toString('utf8').trim();
}

function canonicalJsonSorted(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return JSON.stringify(obj);
  const out = {};
  for (const k of Object.keys(obj).sort()) out[k] = obj[k];
  return JSON.stringify(out);
}

function extractSafeScalarArgs(rawArgs) {
  const out = {};
  if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) return out;
  for (const key of Object.keys(rawArgs).sort()) {
    if (SENSITIVE_ARG_KEY_RE.test(key)) continue;
    const val = rawArgs[key];
    if (val === null || val === undefined) continue;
    const t = typeof val;
    if (t === 'number') {
      if (!Number.isFinite(val)) continue;
      out[key] = val;
      continue;
    }
    if (t === 'boolean') {
      out[key] = val;
      continue;
    }
    if (t === 'string') {
      const str = val.trim();
      if (str.length < 1 || str.length > 128) continue;
      if (PATH_OR_URL_VALUE_RE.test(str)) continue;
      const redacted = redactSecrets(str);
      if (redacted.includes('<REDACTED>')) continue;
      out[key] = str;
    }
  }
  return out;
}

function hasUnsafeKeyInRawArgs(rawArgs, key) {
  if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) return false;
  if (!Object.hasOwn(rawArgs, key)) return false;
  if (SENSITIVE_ARG_KEY_RE.test(key)) return true;
  const val = rawArgs[key];
  if (val === null || val === undefined) return false;
  const t = typeof val;
  if (t !== 'string' && t !== 'number' && t !== 'boolean') return true;
  if (t === 'number' && !Number.isFinite(val)) return true;
  if (t === 'string') {
    const str = val.trim();
    if (str.length > 128) return true;
    if (PATH_OR_URL_VALUE_RE.test(str)) return true;
    if (redactSecrets(str).includes('<REDACTED>')) return true;
  }
  return false;
}

function isValidToolNameForHeader(toolName) {
  return (
    typeof toolName === 'string'
    && toolName.length >= 3
    && toolName.length <= 128
    && !WHITESPACE_RE.test(toolName)
    && !toolName.includes('*')
  );
}

function normalizeClauseLabel(preds) {
  return preds
    .map((p) => (p.key === 'arg' ? `arg.${p.argKey}=${p.value}` : `${p.key}=${p.value}`))
    .join(', ')
    .toLowerCase();
}

function safeFileSize(filePath) {
  try {
    return statSync(filePath).size;
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

function withReadOnlyDbSnapshot(dbPath, maxSnapshotBytes, fn) {
  if (!existsSync(dbPath)) {
    return { missing: true, tooLarge: false, value: null };
  }
  const dbSize = safeFileSize(dbPath);
  if (dbSize === null) {
    return { missing: true, tooLarge: false, value: null };
  }
  const totalBytes = dbSize
    + (safeFileSize(`${dbPath}-wal`) ?? 0)
    + (safeFileSize(`${dbPath}-shm`) ?? 0);
  if (totalBytes > maxSnapshotBytes) {
    return { missing: false, tooLarge: true, value: null };
  }
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'mb-r4-db-'));
  try {
    const snapDbPath = path.join(tmpDir, 'index.sqlite');
    copyFileSync(dbPath, snapDbPath);
    if (existsSync(`${dbPath}-wal`)) copyFileSync(`${dbPath}-wal`, `${snapDbPath}-wal`);
    if (existsSync(`${dbPath}-shm`)) copyFileSync(`${dbPath}-shm`, `${snapDbPath}-shm`);
    const value = fn(snapDbPath);
    return { missing: false, tooLarge: false, value };
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

function sleep(ms, signal) {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => {
    if (signal?.aborted) { resolve(); return; }
    const onAbort = () => { clearTimeout(t); resolve(); };
    const t = setTimeout(() => {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Validate and normalize `config.distillation` (fail-loud).
 * Returns `null` when omitted (R4' disabled, zero overhead).
 */
export function normalizeDistillationConfig(raw, memoryConfig) {
  if (raw === undefined || raw === null) return null;
  if (!memoryConfig) {
    throw new TypeError('memory-reflection: config.distillation requires config.memory');
  }
  if (!isPlainObject(raw)) {
    throw new TypeError('memory-reflection: config.distillation must be a plain object or null');
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_DISTILL_KEYS.has(key)) {
      throw new TypeError(`memory-reflection: unknown config.distillation key "${key}"`);
    }
  }

  const proposalDbPath = assertNonEmptyString(raw.proposalDbPath, 'proposalDbPath');
  if (path.resolve(proposalDbPath).toLowerCase() === path.resolve(memoryConfig.dbPath).toLowerCase()) {
    throw new TypeError('memory-reflection: distillation.proposalDbPath must be distinct from memory.dbPath');
  }

  let repoId;
  let actor;
  let scope = null;
  if (memoryConfig.mode === 'forest') {
    repoId = assertNonEmptyString(raw.repoId, 'repoId');
    actor = assertNonEmptyString(raw.actor, 'actor');
    if (raw.scope !== undefined && raw.scope !== null) {
      const s = assertNonEmptyString(raw.scope, 'scope');
      if (!ALLOWED_SCOPES.has(s)) {
        throw new TypeError(`memory-reflection: unsupported distillation.scope "${s}"`);
      }
      scope = s;
    }
  } else {
    if (isSameOrInsidePath(proposalDbPath, memoryConfig.repoPath)) {
      throw new TypeError('memory-reflection: distillation.proposalDbPath must be outside memory.repoPath');
    }
    if (isSameOrInsidePath(proposalDbPath, memoryConfig.sourceStore)) {
      throw new TypeError('memory-reflection: distillation.proposalDbPath must be outside memory.sourceStore');
    }
    if (raw.repoId !== undefined && raw.repoId !== null) {
      const supplied = assertNonEmptyString(raw.repoId, 'repoId');
      if (supplied !== memoryConfig.repoId) {
        throw new TypeError('memory-reflection: single-repo distillation.repoId must equal memory.repoId');
      }
    }
    repoId = memoryConfig.repoId;
    actor = (raw.actor !== undefined && raw.actor !== null)
      ? assertNonEmptyString(raw.actor, 'actor')
      : (memoryConfig.actor ?? 'reflection-agent');
    if (raw.scope !== undefined && raw.scope !== null) {
      const s = assertNonEmptyString(raw.scope, 'scope');
      if (!ALLOWED_SCOPES.has(s)) {
        throw new TypeError(`memory-reflection: unsupported distillation.scope "${s}"`);
      }
      scope = s;
    } else {
      scope = memoryConfig.scope.scopes[0] ?? 'project';
    }
  }

  const kind = raw.kind === undefined ? 'reflection' : assertNonEmptyString(raw.kind, 'kind');
  if (!ALLOWED_KINDS.has(kind)) {
    throw new TypeError(`memory-reflection: unsupported distillation.kind "${kind}"`);
  }
  const certainty = raw.certainty === undefined ? 'certain' : assertNonEmptyString(raw.certainty, 'certainty');
  if (!ALLOWED_CERTAINTIES.has(certainty)) {
    throw new TypeError(`memory-reflection: unsupported distillation.certainty "${certainty}"`);
  }
  const maxPendingProposals = assertIntInRange(raw.maxPendingProposals, 'maxPendingProposals', 1, 1000, 100);
  const maxProposalsPerTurn = assertIntInRange(raw.maxProposalsPerTurn, 'maxProposalsPerTurn', 1, 10, 3);
  const evidenceWaitMs = assertIntInRange(raw.evidenceWaitMs, 'evidenceWaitMs', 0, 5000, 1500);

  let commitToolMap = null;
  if (raw.commitToolMap !== undefined && raw.commitToolMap !== null) {
    if (!isPlainObject(raw.commitToolMap)) {
      throw new TypeError('memory-reflection: distillation.commitToolMap must be a plain object or null');
    }
    const frozenMap = {};
    for (const [srcTool, targets] of Object.entries(raw.commitToolMap)) {
      const cleanSrc = assertValidKeyValue(srcTool, `commitToolMap[${srcTool}]`);
      if (!Array.isArray(targets) || targets.length === 0) {
        throw new TypeError(`memory-reflection: distillation.commitToolMap["${cleanSrc}"] must be a non-empty array`);
      }
      const cleanTargets = [...new Set(targets.map((t, idx) => assertValidKeyValue(t, `commitToolMap.${cleanSrc}[${idx}]`)))];
      frozenMap[cleanSrc] = Object.freeze(cleanTargets);
    }
    commitToolMap = Object.freeze(frozenMap);
  }

  let classBToolPatterns = [];
  if (raw.classBToolPatterns !== undefined && raw.classBToolPatterns !== null) {
    if (!Array.isArray(raw.classBToolPatterns) || raw.classBToolPatterns.some((p) => typeof p !== 'string' || p.trim().length === 0)) {
      throw new TypeError('memory-reflection: distillation.classBToolPatterns must be an array of non-empty strings');
    }
    classBToolPatterns = [...new Set(raw.classBToolPatterns.map((p) => p.trim()))];
  }

  let targetKeys = null;
  if (raw.targetKeys !== undefined && raw.targetKeys !== null) {
    if (
      !Array.isArray(raw.targetKeys)
      || raw.targetKeys.length === 0
      || raw.targetKeys.some((k) => typeof k !== 'string' || !ARG_KEY_RE.test(k.trim()))
    ) {
      throw new TypeError('memory-reflection: distillation.targetKeys must be a non-empty array of valid argument key names');
    }
    targetKeys = Object.freeze([...new Set(raw.targetKeys.map((k) => k.trim()))]);
  }

  const autoFlushOnTurnStopping = raw.autoFlushOnTurnStopping === undefined ? true : raw.autoFlushOnTurnStopping;
  if (typeof autoFlushOnTurnStopping !== 'boolean') {
    throw new TypeError('memory-reflection: distillation.autoFlushOnTurnStopping must be a boolean');
  }

  return Object.freeze({
    proposalDbPath,
    repoId,
    scope,
    actor,
    kind,
    certainty,
    maxPendingProposals,
    maxProposalsPerTurn,
    evidenceWaitMs,
    commitToolMap,
    classBToolPatterns: Object.freeze(classBToolPatterns),
    targetKeys,
    autoFlushOnTurnStopping,
  });
}

/**
 * In-memory deterministic tracker for complete 3-stage recovery loops:
 *   recoverable_constraint(fp A) -> strategy_change -> verified_success
 * Indexed by `(toolName, targetIdentity)` so cross-target successes never
 * forge bogus lessons (IC-04).
 */
export function createRecoveryTracker({
  classBToolPatterns = [],
  commitToolMap = null,
  targetKeys = null,
  maxCandidatesPerAgent = 6,
} = {}) {
  const classBRegexes = classBToolPatterns.map(wildcardToRegExp);
  const targetKeySet = Array.isArray(targetKeys) && targetKeys.length > 0
    ? new Set(targetKeys)
    : TARGET_IDENTITY_KEYS;
  const statesById = new Map();
  const statesByRef = new WeakMap();

  function emptyState() {
    return {
      openFailures: new Map(),
      pendingCandidates: new Map(),
    };
  }

  function getOrCreateState(agent) {
    const id = stableAgentId(agent);
    if (id !== null) {
      if (statesById.has(id)) {
        const existing = statesById.get(id);
        statesById.delete(id);
        statesById.set(id, existing);
        return existing;
      }
      if (statesById.size >= MAX_AGENT_STATES) {
        const oldest = statesById.keys().next().value;
        if (oldest !== undefined) statesById.delete(oldest);
      }
      const fresh = emptyState();
      statesById.set(id, fresh);
      return fresh;
    }
    let state = statesByRef.get(agent);
    if (!state) {
      state = emptyState();
      statesByRef.set(agent, state);
    }
    return state;
  }

  function recordFailure({ agent, toolName, classification, fingerprint, exactKey, args, callId, deliveredMemoryIds = [] }) {
    if (!agent || typeof agent !== 'object') return false;
    if (classification?.category !== ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT) return false;
    if (!isValidToolNameForHeader(toolName)) return false;
    if (!fingerprint || typeof fingerprint.fingerprintId !== 'string') return false;

    const state = getOrCreateState(agent);
    const safeArgs = extractSafeScalarArgs(args);
    const rawTarget = extractRawTargetIdentity(args, targetKeySet);
    if (rawTarget.keys.length === 0) {
      if (!state.unknownTargetTools) state.unknownTargetTools = new Set();
      state.unknownTargetTools.add(toolName);
      return false;
    }
    const targetIdentityJson = canonicalJsonSorted(rawTarget.matchIdentity);
    const failureKey = `${toolName}\0${targetIdentityJson}`;
    if (state.openFailures.has(failureKey)) {
      state.openFailures.delete(failureKey);
    } else if (state.openFailures.size >= MAX_OPEN_FAILURES_PER_AGENT) {
      const oldest = state.openFailures.keys().next().value;
      if (oldest !== undefined) state.openFailures.delete(oldest);
    }
    state.openFailures.set(failureKey, {
      toolName,
      targetIdentity: rawTarget.matchIdentity,
      safeTargetIdentity: rawTarget.safeIdentity,
      targetHasOpaque: rawTarget.hasOpaque,
      targetIdentityJson,
      fingerprintId: fingerprint.fingerprintId,
      exactKey,
      normalizedText: String(fingerprint.normalizedText ?? ''),
      code: classification.code ?? null,
      subtype: classification.subtype ?? null,
      safeArgs,
      failCallId: callId ?? null,
      deliveredMemoryIds: [...new Set((deliveredMemoryIds ?? []).filter((id) => typeof id === 'string' && id.length > 0))],
    });
    return true;
  }

  function recordSuccess({ agent, toolName, exactKey, args, callId }) {
    if (!agent || typeof agent !== 'object') return { recorded: false, reason: 'no-agent' };
    const state = getOrCreateState(agent);
    const succSafeArgs = extractSafeScalarArgs(args);
    const succRawTarget = extractRawTargetIdentity(args, targetKeySet);
    if (succRawTarget.keys.length === 0) {
      if (state.unknownTargetTools?.has(toolName)) {
        state.unknownTargetTools.delete(toolName);
        return { recorded: false, reason: 'unknown-target-identity' };
      }
      const toolPrefix = `${toolName}\0`;
      for (const k of state.openFailures.keys()) {
        if (k.startsWith(toolPrefix)) return { recorded: false, reason: 'target-identity-mismatch' };
      }
      return { recorded: false, reason: 'unknown-target-identity' };
    }
    const succTargetJson = canonicalJsonSorted(succRawTarget.matchIdentity);
    const failureKey = `${toolName}\0${succTargetJson}`;
    const open = state.openFailures.get(failureKey);
    if (!open) {
      const toolPrefix = `${toolName}\0`;
      for (const k of state.openFailures.keys()) {
        if (k.startsWith(toolPrefix)) {
          return { recorded: false, reason: 'target-identity-mismatch' };
        }
      }
      if (state.unknownTargetTools?.has(toolName)) {
        return { recorded: false, reason: 'unknown-target-identity' };
      }
      return { recorded: false, reason: 'no-open-failure' };
    }
    state.openFailures.delete(failureKey);

    if (exactKey === open.exactKey) {
      return { recorded: false, reason: 'identical-args-retry' };
    }

    const verifiedFixParams = {};
    const avoidedFailedParams = {};
    const allKeys = [...new Set([...Object.keys(open.safeArgs), ...Object.keys(succSafeArgs)])].sort();
    const unchangedAnchors = [];

    for (const k of allKeys) {
      if (hasUnsafeKeyInRawArgs(args, k)) continue;
      const inFail = Object.hasOwn(open.safeArgs, k);
      const inSucc = Object.hasOwn(succSafeArgs, k);
      if (inFail && inSucc && open.safeArgs[k] === succSafeArgs[k]) {
        const strVal = String(succSafeArgs[k]);
        const minLen = isTargetIdentityKey(k, targetKeySet) ? 1 : 3;
        if (
          ARG_KEY_RE.test(k)
          && strVal.length >= minLen
          && strVal.length <= 128
          && !WHITESPACE_RE.test(strVal)
          && !strVal.includes('*')
        ) {
          unchangedAnchors.push([k, strVal]);
        }
      } else if (inSucc && (!inFail || open.safeArgs[k] !== succSafeArgs[k])) {
        if (isTargetIdentityKey(k, targetKeySet)) {
          return { recorded: false, reason: 'target-identity-mismatch' };
        }
        verifiedFixParams[k] = succSafeArgs[k];
        if (inFail) avoidedFailedParams[k] = open.safeArgs[k];
      }
    }

    if (Object.keys(verifiedFixParams).length === 0) {
      return { recorded: false, reason: 'no-safe-changed-params' };
    }

    unchangedAnchors.sort(([ka], [kb]) => {
      const ra = ANCHOR_RANK.has(ka) ? ANCHOR_RANK.get(ka) : 999;
      const rb = ANCHOR_RANK.has(kb) ? ANCHOR_RANK.get(kb) : 999;
      if (ra !== rb) return ra - rb;
      return ka.localeCompare(kb);
    });

    const unchangedTargetAnchors = unchangedAnchors.filter(([k]) => isTargetIdentityKey(k, targetKeySet));
    let primaryClause;
    let appliesToLines;
    let anchorLabel = null;
    // IC-14: Never widen an unrepresentable/opaque target identity (e.g. raw file path
    // or secret-like target value) to a bare `tool + fingerprint` auto-fix candidate!
    // Match(F) alone does NOT establish Match(I).
    if (succRawTarget.hasOpaque || open.targetHasOpaque) {
      return { recorded: false, reason: 'target-identity-unrepresentable-in-header' };
    }
    if (unchangedTargetAnchors.length === 0) {
      return { recorded: false, reason: 'target-identity-unrepresentable-in-header' };
    }
    const targetPreds = unchangedTargetAnchors.map(([k, v]) => `arg.${k}=${v}`).join(', ');
    anchorLabel = unchangedTargetAnchors.map(([k, v]) => `${k}=${v}`).join(', ');
    primaryClause = `tool=${toolName}, ${targetPreds}`;
    appliesToLines = [`applies_to: ${primaryClause}`];
    const extraCommitTools = commitToolMap?.[toolName] ?? [];
    for (const ct of extraCommitTools) {
      if (ct === toolName) continue;
      const line = `applies_to: tool=${ct}, ${targetPreds}`;
      if (!appliesToLines.includes(line)) appliesToLines.push(line);
    }

    const roundTrip = parseAppliesToHeader(appliesToLines.join('\n'));
    if (roundTrip.clauses.length === 0) {
      return { recorded: false, reason: 'invalid-applies-to-header' };
    }

    const riskClass = classBRegexes.some((re) => re.test(toolName)) ? 'B' : 'A';
    const cleanConstraint = sanitizeUtf8Line(open.normalizedText || 'constraint mismatch', 320);
    const fixJson = canonicalJsonSorted(verifiedFixParams);
    const avoidedJson = canonicalJsonSorted(avoidedFailedParams);
    const titleRaw = anchorLabel
      ? `${toolName} ${anchorLabel} verified constraint fix`
      : `${toolName} ${open.fingerprintId} verified constraint fix`;
    const title = sanitizeUtf8Line(titleRaw, 160);
    const contentLines = [
      ...appliesToLines,
      `Verified Fix JSON: ${fixJson}`,
      `Avoided Failed JSON: ${avoidedJson}`,
      'Evidence Tier: same_target_recovery',
      `Target Identity: ${succTargetJson}`,
      `[verified_lesson] tool: ${toolName} | fingerprint: ${open.fingerprintId} | risk_class: ${riskClass}`,
      `Constraint: ${cleanConstraint}`,
    ];
    const content = contentLines.join('\n');
    if (Buffer.byteLength(content, 'utf8') > 4096) {
      return { recorded: false, reason: 'proposal-content-too-large' };
    }

    const candidate = {
      toolName,
      primaryClause,
      primaryClauseNorm: primaryClause.toLowerCase(),
      fingerprintId: open.fingerprintId,
      riskClass,
      evidenceTier: 'same_target_recovery',
      targetIdentity: succRawTarget.matchIdentity,
      title,
      content,
      verifiedFixParams,
      verifiedFixJson: fixJson,
      avoidedFailedParams,
      failCallId: open.failCallId,
      successCallId: callId ?? null,
      deliveredMemoryIds: open.deliveredMemoryIds,
    };

    const candKey = `${toolName}\0${primaryClause.toLowerCase()}`;
    if (state.pendingCandidates.has(candKey)) {
      state.pendingCandidates.delete(candKey);
    } else if (state.pendingCandidates.size >= maxCandidatesPerAgent) {
      const oldest = state.pendingCandidates.keys().next().value;
      if (oldest !== undefined) state.pendingCandidates.delete(oldest);
    }
    state.pendingCandidates.set(candKey, candidate);
    return { recorded: true, candidate };
  }

  function drainCandidates(agent) {
    if (!agent || typeof agent !== 'object') return [];
    const id = stableAgentId(agent);
    const state = id !== null ? statesById.get(id) : statesByRef.get(agent);
    if (!state || state.pendingCandidates.size === 0) return [];
    const items = [...state.pendingCandidates.values()];
    state.pendingCandidates.clear();
    return items;
  }

  function resetAgent(agent) {
    if (!agent || typeof agent !== 'object') return;
    const id = stableAgentId(agent);
    if (id !== null) statesById.delete(id);
    else statesByRef.delete(agent);
  }

  return {
    recordFailure,
    recordSuccess,
    drainCandidates,
    resetAgent,
  };
}

function loadActiveUnitsForRepo(dbPath, repoId, scopeName, maxSnapshotBytes) {
  const snap = withReadOnlyDbSnapshot(dbPath, maxSnapshotBytes, (snapDbPath) => {
    const { db } = openIndex(snapDbPath);
    try {
      const relScope = { repo_ids: [repoId], scopes: [], kinds: [], session_ids: [], time_range: null };
      const relLookup = createScopedRelationLookup(db, relScope);
      const rows = db.prepare('SELECT memory_id, repo_id, scope, kind, body FROM metadata WHERE repo_id = ? AND scope = ?').all(repoId, scopeName);
      const active = [];
      for (const row of rows) {
        const rel = relLookup.lookup(row.memory_id);
        if (rel.superseded_by.length > 0 || rel.superseded_outside_filter === true) continue;
        const parsed = parseAppliesToHeader(row.body);
        const clausesNorm = parsed.clauses.map(normalizeClauseLabel);
        let verifiedFixJson = null;
        const fixMatch = VERIFIED_FIX_JSON_RE.exec(row.body);
        if (fixMatch) {
          try {
            verifiedFixJson = canonicalJsonSorted(JSON.parse(fixMatch[1]));
          } catch {
            verifiedFixJson = null;
          }
        }
        const fpMatch = FINGERPRINT_TAG_RE.exec(row.body);
        active.push({
          memory_id: row.memory_id,
          clausesNorm,
          fingerprintId: fpMatch ? fpMatch[1] : null,
          verifiedFixJson,
        });
      }
      return active;
    } finally {
      db.close();
    }
  });
  if (snap.tooLarge) return { status: 'snapshot-too-large', units: [] };
  if (snap.missing) return { status: 'ok', units: [] };
  return { status: 'ok', units: snap.value ?? [] };
}

async function resolveCapturedSuccessEvent({ captureRoot, sourceStore, sessionId, successCallId, waitMs, signal }) {
  if (!sessionId || !successCallId) return { status: 'missing-call-id', event: null };
  const deadline = Date.now() + Math.max(0, waitMs);
  while (true) {
    let rows = [];
    try {
      rows = await readCapturedEvents(captureRoot, sessionId);
    } catch {
      rows = [];
    }
    const matched = rows.find((row) => (
      row
      && row.type === 'tool/result'
      && (
        row.data?.callId === successCallId
        || row.data?.message?.toolCallId === successCallId
        || row.data?.message?.source?.callId === successCallId
      )
      && row.data?.message?.isError !== true
      && row.capture_id
      && row.asset_id
      && row.object_hash
    ));
    if (matched) {
      const cas = await readCasObject({ sourceStore, hash: matched.object_hash });
      const expected = matched.object_hash.startsWith('sha256:') ? matched.object_hash : `sha256:${matched.object_hash}`;
      if (cas.status !== 'ok' || cas.sha256 !== expected) {
        return { status: 'tampered-or-missing-cas', reason: cas.status !== 'ok' ? cas.reason : 'tampered-object', event: null };
      }
      return { status: 'verified', event: matched };
    }
    if (signal?.aborted || Date.now() >= deadline) {
      return { status: 'not-found', event: null };
    }
    await sleep(50, signal);
  }
}

/**
 * Distill verified recovery candidates into P9 `proposals.sqlite` (`supersede`-first).
 * Leaves `stateDir` (Git repo, CAS, SQLite index) strictly read-only.
 */
export async function distillAndEnqueueLessons({
  candidates,
  sessionId,
  memoryConfig,
  distillationConfig,
  signal = null,
}) {
  if (!memoryConfig || !distillationConfig) {
    return { status: 'disabled', enqueued: [], skipped: [] };
  }
  if (!Array.isArray(candidates) || candidates.length === 0) {
    return { status: 'noop', enqueued: [], skipped: [] };
  }

  let targetRepoId;
  let targetScope;
  let targetRepoPath;
  let targetSourceStore;

  if (memoryConfig.mode === 'forest') {
    const manifest = loadForestManifest(memoryConfig.forestManifestPath);
    const repoEntry = manifest.repositories.find((r) => r.repo_id === distillationConfig.repoId);
    if (!repoEntry) {
      return {
        status: 'denied',
        reason: 'unknown-repository',
        enqueued: [],
        skipped: candidates.map((c) => ({ primary_clause: c.primaryClause, reason: 'unknown-repository' })),
      };
    }
    targetRepoId = repoEntry.repo_id;
    targetScope = distillationConfig.scope ?? repoEntry.scope;
    const auth = authorizeForestWrite({
      manifest,
      actor: distillationConfig.actor,
      repoId: targetRepoId,
      scope: targetScope,
    });
    if (auth.status !== 'allow') {
      return {
        status: 'denied',
        reason: auth.reason,
        enqueued: [],
        skipped: candidates.map((c) => ({ primary_clause: c.primaryClause, reason: auth.reason })),
      };
    }
    targetRepoPath = auth.repo.path;
    targetSourceStore = auth.repo.source_store;
  } else {
    targetRepoId = memoryConfig.repoId;
    targetScope = distillationConfig.scope;
    targetRepoPath = memoryConfig.repoPath;
    targetSourceStore = memoryConfig.sourceStore;
  }

  if (
    isSameOrInsidePath(distillationConfig.proposalDbPath, targetRepoPath)
    || isSameOrInsidePath(distillationConfig.proposalDbPath, targetSourceStore)
    || path.resolve(distillationConfig.proposalDbPath).toLowerCase() === path.resolve(memoryConfig.dbPath).toLowerCase()
  ) {
    return {
      status: 'denied',
      reason: 'proposal-db-not-isolated',
      enqueued: [],
      skipped: candidates.map((c) => ({ primary_clause: c.primaryClause, reason: 'proposal-db-not-isolated' })),
    };
  }
  if (path.basename(targetSourceStore) !== 'source-store') {
    return {
      status: 'degraded',
      reason: 'source-store-layout-unsupported',
      enqueued: [],
      skipped: candidates.map((c) => ({ primary_clause: c.primaryClause, reason: 'source-store-layout-unsupported' })),
    };
  }

  const baseRepoCommit = readRepoHead(targetRepoPath);
  const activeBundle = loadActiveUnitsForRepo(
    memoryConfig.dbPath,
    targetRepoId,
    targetScope,
    memoryConfig.maxSnapshotBytes,
  );
  if (activeBundle.status !== 'ok') {
    return {
      status: activeBundle.status,
      enqueued: [],
      skipped: candidates.map((c) => ({ primary_clause: c.primaryClause, reason: activeBundle.status })),
    };
  }
  const activeUnits = activeBundle.units;
  const captureRoot = path.dirname(targetSourceStore);
  const enqueued = [];
  const skipped = [];
  const batch = candidates.slice(0, distillationConfig.maxProposalsPerTurn);
  let queue = null;

  try {
    for (const cand of batch) {
      const matchingUnits = activeUnits.filter((u) => (
        u.clausesNorm.includes(cand.primaryClauseNorm)
        || (cand.fingerprintId && u.fingerprintId === cand.fingerprintId)
      ));

      const alreadyCovered = matchingUnits.find(
        (u) => u.verifiedFixJson !== null && u.verifiedFixJson === cand.verifiedFixJson,
      );
      if (alreadyCovered) {
        skipped.push({
          primary_clause: cand.primaryClause,
          fingerprint_id: cand.fingerprintId,
          reason: 'already-covered',
          existing_memory_id: alreadyCovered.memory_id,
        });
        continue;
      }

      let changeKind = 'create';
      let targetMemoryIds = [];
      let supersedes = [];
      let baseMemoryRevision = 'none';
      if (matchingUnits.length > 0) {
        const ids = [...new Set(matchingUnits.map((u) => u.memory_id))].sort();
        const rev = await memoryRevision(targetRepoPath, baseRepoCommit, ids);
        if (rev === null) {
          skipped.push({
            primary_clause: cand.primaryClause,
            fingerprint_id: cand.fingerprintId,
            reason: 'base-memory-revision-missing',
          });
          continue;
        }
        changeKind = 'supersede';
        targetMemoryIds = ids;
        supersedes = ids;
        baseMemoryRevision = rev;
      }

      const evRes = await resolveCapturedSuccessEvent({
        captureRoot,
        sourceStore: targetSourceStore,
        sessionId,
        successCallId: cand.successCallId,
        waitMs: distillationConfig.evidenceWaitMs,
        signal,
      });
      if (evRes.status !== 'verified' || !evRes.event) {
        skipped.push({
          primary_clause: cand.primaryClause,
          fingerprint_id: cand.fingerprintId,
          reason: 'evidence-unverified',
          detail: evRes.reason ?? evRes.status,
        });
        continue;
      }

      const matched = evRes.event;
      const turnPart = Number.isSafeInteger(matched.data?.turn) ? `/turn:${matched.data.turn}` : '';
      const evidencePayload = {
        session_id: sessionId,
        seq: matched.seq,
        capture_id: matched.capture_id,
        asset_id: matched.asset_id,
        object_hash: matched.object_hash,
        locator: `session:${sessionId}${turnPart}/seq:${matched.seq}`,
        segment_hash: null,
      };

      if (!queue) {
        queue = createProposalQueue({ dbPath: distillationConfig.proposalDbPath });
      }
      const rationaleHash = createHash('sha256')
        .update(`${cand.toolName}|${cand.primaryClause}|${cand.fingerprintId}|${cand.verifiedFixJson}`, 'utf8')
        .digest('hex')
        .slice(0, 12);
      const queued = queue.enqueue({
        actor: distillationConfig.actor,
        repo_id: targetRepoId,
        scope: targetScope,
        change_kind: changeKind,
        kind: distillationConfig.kind,
        title: cand.title,
        content: cand.content,
        certainty: distillationConfig.certainty,
        target_memory_ids: targetMemoryIds,
        supersedes,
        contradicts: [],
        evidence_mode: 'captured_event',
        evidence: evidencePayload,
        base_repo_commit: baseRepoCommit,
        base_memory_revision: baseMemoryRevision,
        rationale: `R4' verified recovery (${cand.riskClass}) fp=${cand.fingerprintId} key=${rationaleHash}`,
      }, { maxPending: distillationConfig.maxPendingProposals });

      if (queued.status === 'queue_full') {
        skipped.push({
          primary_clause: cand.primaryClause,
          fingerprint_id: cand.fingerprintId,
          reason: 'queue-full',
        });
        continue;
      }

      enqueued.push({
        proposal_id: queued.proposal.proposal_id,
        status: queued.status,
        replayed: Boolean(queued.replayed),
        change_kind: changeKind,
        target_memory_ids: targetMemoryIds,
        primary_clause: cand.primaryClause,
        risk_class: cand.riskClass,
        fingerprint_id: cand.fingerprintId,
        source_seq: matched.seq,
      });
    }
  } finally {
    if (queue) queue.close();
  }

  return {
    status: enqueued.length > 0 ? 'ok' : (skipped.length > 0 ? 'skipped' : 'noop'),
    enqueued,
    skipped,
  };
}
