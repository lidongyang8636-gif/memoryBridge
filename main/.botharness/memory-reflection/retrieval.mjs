/**
 * R2' read-only, 0-LLM `memoryBridge` constraint retrieval adapter for `memory-reflection`.
 *
 * Reuses `v1.0.0-memory-core` directly without modifying it:
 * - Strict zero-write guarantee (P1-1): copies SQLite index (plus any `-wal`/`-shm`
 *   files) to a temp snapshot directory before opening read-only, preventing WAL
 *   sidecar creation inside `stateDir` for both single-repo and Forest indexes.
 *   Note: external concurrent writer checkpointing makes the temp snapshot non-atomic.
 * - Forest mode: `loadForestManifest` + `prepareForestRecallContext` (dynamic read auth)
 * - Single-repo mode: strict `scope.repo_ids === [repoId]` isolation (P8-1 invariant)
 * - Verification: `searchUnits({ verifyCitations: true })` + hard filter requiring
 *   `source_status === 'verified'` and at least one strong `pointer_id` citation.
 */

import { copyFileSync, existsSync, mkdtempSync, rmSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadForestManifest } from '../memory-forest/manifest.mjs';
import { prepareForestRecallContext } from '../memory-forest/service.mjs';
import { searchUnits } from '../memory-recall/expand.mjs';
import { openIndex } from '../memory-recall/index.mjs';
import { createScopedRelationLookup } from '../memory-recall/relations.mjs';
import { computeCorpusIdf, uniqueQueryTerms } from '../memory-recall/tokenize.mjs';
import { redactSecrets, sanitizeField, truncateCodePoints } from './fingerprint.mjs';

export const TRUSTED_RECALL_SOURCE_KINDS = Object.freeze([
  'plugin:memory-bridge-pilot',
  'memory-bridge-pilot',
]);

export const DEFAULT_MIN_SCORE = 0.09;
export const DEFAULT_MATCH_MODE = 'exact-key';
export const SUPPORTED_MATCH_MODES = Object.freeze(['exact-key', 'idf-cosine']);
export const DEFAULT_PREEXEC_RETRY_POLICY = 'block-same-args';
export const DEFAULT_PREEXEC_MAX_DENIES = 3;
export const DEFAULT_PREEXEC_EMIT_HOST_NOTICE = true;
export const DEFAULT_PREEXEC_EMIT_HOST_POLICY_SNAPSHOT = true;
export const DEFAULT_PREEXEC_READ_SOURCE_TOOL_NAME = null;
export const SUPPORTED_PREEXEC_RETRY_POLICIES = Object.freeze(['once', 'block-same-args']);
export const SUPPORTED_PREEXEC_EXHAUSTION_POLICIES = Object.freeze(['halt-block', 'allow-after-max']);
export const SUPPORTED_PREEXEC_INTERNAL_ERROR_POLICIES = Object.freeze(['fail-closed', 'fail-open']);

const APPLIES_TO_PREFIX = 'applies_to:';
const TRUNCATION_MARKER = ' …[truncated]';
const VERIFIED_FIX_LINE_RE = /^Verified Fix JSON:\s*(\{[^\r\n]*\})\s*$/;
const ARG_KEY_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const READ_SOURCE_TOOL_NAME_RE = /^[A-Za-z][A-Za-z0-9_.:-]{0,63}$/;
const WHITESPACE_RE = /\s/;
const FULL_COMMIT_RE = /^[a-f0-9]{40}$/;
const MEMORY_ID_RE = /\bmru_[A-Za-z0-9_-]+\b/g;
const PLACEHOLDER_RE = /<(?:TS|UUID|URL|PATH|HEX|HASH|NUM|REDACTED)>/g;
const SENSITIVE_ARG_KEY_RE = /secret|token|password|passwd|pwd|api[_-]?key|auth|credential|cookie|private/i;
const PATH_OR_URL_VALUE_RE = /^(?:https?:\/\/|[a-z]:[\\/]|\/|\.\.?\/)/i;

const DEFAULT_MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024;
const MAX_SNAPSHOT_BYTES_LIMIT = 512 * 1024 * 1024;
const SINGLE_ONLY_KEYS = ['sourceStore', 'repoId', 'repoPath', 'repoCommit', 'scope'];
const FOREST_ONLY_KEYS = ['requestedRepoIds', 'requestedScopes'];
const ALLOWED_MEMORY_KEYS = new Set([
  'forestManifestPath',
  'actor',
  'dbPath',
  'requestedRepoIds',
  'requestedScopes',
  'sourceStore',
  'repoId',
  'repoPath',
  'repoCommit',
  'scope',
  'recallMode',
  'maxConstraints',
  'maxTotalBytes',
  'maxSummaryBytes',
  'maxSnapshotBytes',
  'searchTopK',
  'minScore',
  'matchMode',
  'trustedRecallSourceKinds',
  'classBPreExecute',
]);
const ALLOWED_PREEXEC_KEYS = new Set([
  'enabled',
  'toolPatterns',
  'retryPolicy',
  'maxDeniesPerConstraint',
  'emitHostNotice',
  'emitHostPolicySnapshot',
  'readSourceToolName',
  'exhaustionPolicy',
  'onInternalError',
]);

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertNonEmptyString(value, field) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new TypeError(`memory-reflection: memory.${field} must be a non-empty string`);
  }
  return value.trim();
}

function normalizeOptionalStringArray(value, field) {
  if (value === undefined || value === null) return null;
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string' || item.trim().length === 0)) {
    throw new TypeError(`memory-reflection: memory.${field} must be an array of non-empty strings or null`);
  }
  return [...new Set(value.map((item) => item.trim()))];
}

function assertIntInRange(value, field, min, max, defaultValue) {
  const eff = value === undefined ? defaultValue : value;
  if (typeof eff !== 'number' || !Number.isInteger(eff) || eff < min || eff > max) {
    throw new TypeError(`memory-reflection: memory.${field} must be an integer in [${min}, ${max}], got ${String(eff)}`);
  }
  return eff;
}

function normalizeSingleRepoScope(rawScope, repoId) {
  if (rawScope === undefined || rawScope === null) {
    return Object.freeze({
      repo_ids: Object.freeze([repoId]),
      scopes: Object.freeze([]),
      kinds: Object.freeze([]),
      session_ids: Object.freeze([]),
      time_range: null,
    });
  }
  if (!isPlainObject(rawScope)) {
    throw new TypeError('memory-reflection: memory.scope must be a plain object or null');
  }
  if (rawScope.repo_ids !== undefined) {
    if (
      !Array.isArray(rawScope.repo_ids)
      || rawScope.repo_ids.length === 0
      || rawScope.repo_ids.some((id) => typeof id !== 'string' || id.trim().length === 0)
    ) {
      throw new TypeError('memory-reflection: single-repo memory.scope.repo_ids must strictly equal [memory.repoId]');
    }
    const deduped = [...new Set(rawScope.repo_ids.map((id) => id.trim()))];
    if (deduped.length !== 1 || deduped[0] !== repoId) {
      throw new TypeError('memory-reflection: single-repo memory.scope.repo_ids must strictly equal [memory.repoId]');
    }
  }
  return Object.freeze({
    repo_ids: Object.freeze([repoId]),
    scopes: Object.freeze(normalizeOptionalStringArray(rawScope.scopes, 'scope.scopes') ?? []),
    kinds: Object.freeze(normalizeOptionalStringArray(rawScope.kinds, 'scope.kinds') ?? []),
    session_ids: Object.freeze(normalizeOptionalStringArray(rawScope.session_ids, 'scope.session_ids') ?? []),
    time_range: rawScope.time_range ?? null,
  });
}

function normalizeClassBPreExecute(raw) {
  if (raw === undefined || raw === null) return null;
  if (!isPlainObject(raw)) {
    throw new TypeError('memory-reflection: memory.classBPreExecute must be a plain object or null');
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_PREEXEC_KEYS.has(key)) {
      throw new TypeError(`memory-reflection: unknown memory.classBPreExecute key "${key}"`);
    }
  }
  const enabled = raw.enabled === undefined ? false : raw.enabled;
  if (typeof enabled !== 'boolean') {
    throw new TypeError('memory-reflection: memory.classBPreExecute.enabled must be a boolean');
  }
  let toolPatterns = [];
  if (raw.toolPatterns !== undefined) {
    if (!Array.isArray(raw.toolPatterns) || raw.toolPatterns.some((p) => typeof p !== 'string' || p.trim().length === 0)) {
      throw new TypeError('memory-reflection: memory.classBPreExecute.toolPatterns must be an array of non-empty strings');
    }
    toolPatterns = [...new Set(raw.toolPatterns.map((p) => p.trim()))];
  }
  if (enabled && toolPatterns.length === 0) {
    throw new TypeError('memory-reflection: memory.classBPreExecute.toolPatterns must be non-empty when enabled is true');
  }
  const retryPolicy = raw.retryPolicy === undefined ? DEFAULT_PREEXEC_RETRY_POLICY : raw.retryPolicy;
  if (typeof retryPolicy !== 'string' || !SUPPORTED_PREEXEC_RETRY_POLICIES.includes(retryPolicy)) {
    throw new TypeError(`memory-reflection: memory.classBPreExecute.retryPolicy must be one of ${SUPPORTED_PREEXEC_RETRY_POLICIES.join(', ')}`);
  }
  let maxDeniesPerConstraint;
  if (retryPolicy === 'once') {
    if (raw.maxDeniesPerConstraint !== undefined && raw.maxDeniesPerConstraint !== 1) {
      throw new TypeError('memory-reflection: memory.classBPreExecute.maxDeniesPerConstraint must be 1 when retryPolicy is "once"');
    }
    maxDeniesPerConstraint = 1;
  } else {
    maxDeniesPerConstraint = assertIntInRange(
      raw.maxDeniesPerConstraint,
      'classBPreExecute.maxDeniesPerConstraint',
      1,
      10,
      DEFAULT_PREEXEC_MAX_DENIES,
    );
  }
  const emitHostNotice = raw.emitHostNotice === undefined
    ? DEFAULT_PREEXEC_EMIT_HOST_NOTICE
    : raw.emitHostNotice;
  if (typeof emitHostNotice !== 'boolean') {
    throw new TypeError('memory-reflection: memory.classBPreExecute.emitHostNotice must be a boolean');
  }
  const emitHostPolicySnapshot = raw.emitHostPolicySnapshot === undefined
    ? DEFAULT_PREEXEC_EMIT_HOST_POLICY_SNAPSHOT
    : raw.emitHostPolicySnapshot;
  if (typeof emitHostPolicySnapshot !== 'boolean') {
    throw new TypeError('memory-reflection: memory.classBPreExecute.emitHostPolicySnapshot must be a boolean');
  }
  let readSourceToolName = DEFAULT_PREEXEC_READ_SOURCE_TOOL_NAME;
  if (raw.readSourceToolName !== undefined && raw.readSourceToolName !== null) {
    if (typeof raw.readSourceToolName !== 'string' || !READ_SOURCE_TOOL_NAME_RE.test(raw.readSourceToolName.trim())) {
      throw new TypeError('memory-reflection: memory.classBPreExecute.readSourceToolName must be a valid tool name string or null');
    }
    readSourceToolName = raw.readSourceToolName.trim();
  }
  const exhaustionPolicy = raw.exhaustionPolicy === undefined
    ? (retryPolicy === 'once' ? 'allow-after-max' : 'halt-block')
    : raw.exhaustionPolicy;
  if (typeof exhaustionPolicy !== 'string' || !SUPPORTED_PREEXEC_EXHAUSTION_POLICIES.includes(exhaustionPolicy)) {
    throw new TypeError(`memory-reflection: memory.classBPreExecute.exhaustionPolicy must be one of ${SUPPORTED_PREEXEC_EXHAUSTION_POLICIES.join(', ')}`);
  }
  const onInternalError = raw.onInternalError === undefined
    ? (enabled ? 'fail-closed' : 'fail-open')
    : raw.onInternalError;
  if (typeof onInternalError !== 'string' || !SUPPORTED_PREEXEC_INTERNAL_ERROR_POLICIES.includes(onInternalError)) {
    throw new TypeError(`memory-reflection: memory.classBPreExecute.onInternalError must be one of ${SUPPORTED_PREEXEC_INTERNAL_ERROR_POLICIES.join(', ')}`);
  }
  return Object.freeze({
    enabled,
    toolPatterns: Object.freeze(toolPatterns),
    retryPolicy,
    maxDeniesPerConstraint,
    exhaustionPolicy,
    onInternalError,
    emitHostNotice,
    emitHostPolicySnapshot,
    readSourceToolName,
  });
}

/**
 * Execute `fn(snapshotDbPath)` against a temporary copy of `dbPath` (plus any
 * existing `-wal`/`-shm` sidecars) so SQLite WAL read connections never write
 * sidecar files into the original index directory.
 *
 * Refuses to create a temp directory or copy files when combined size exceeds
 * `maxSnapshotBytes` (returns `{ tooLarge: true }`).
 */
function safeFileSize(filePath) {
  try {
    return statSync(filePath).size;
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

async function withReadOnlyDbSnapshot(dbPath, maxSnapshotBytes, fn) {
  if (!existsSync(dbPath)) {
    return { missing: true, tooLarge: false, totalBytes: 0, value: null };
  }
  const dbSize = safeFileSize(dbPath);
  if (dbSize === null) {
    return { missing: true, tooLarge: false, totalBytes: 0, value: null };
  }
  const walSize = safeFileSize(`${dbPath}-wal`) ?? 0;
  const shmSize = safeFileSize(`${dbPath}-shm`) ?? 0;
  const totalBytes = dbSize + walSize + shmSize;
  if (totalBytes > maxSnapshotBytes) {
    return { missing: false, tooLarge: true, totalBytes, value: null };
  }
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'mb-r2-db-'));
  try {
    const snapDbPath = path.join(tmpDir, 'index.sqlite');
    copyFileSync(dbPath, snapDbPath);
    if (existsSync(`${dbPath}-wal`)) copyFileSync(`${dbPath}-wal`, `${snapDbPath}-wal`);
    if (existsSync(`${dbPath}-shm`)) copyFileSync(`${dbPath}-shm`, `${snapDbPath}-shm`);
    const value = await fn(snapDbPath);
    return { missing: false, tooLarge: false, totalBytes, value };
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Validate and normalize `config.memory` (fail-loud).
 * Returns `null` when omitted (pure R1' mode, zero retrieval overhead).
 */
export function normalizeMemoryConfig(raw) {
  if (raw === undefined || raw === null) return null;
  if (!isPlainObject(raw)) {
    throw new TypeError('memory-reflection: config.memory must be a plain object or null');
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_MEMORY_KEYS.has(key)) {
      throw new TypeError(`memory-reflection: unknown config.memory key "${key}"`);
    }
  }

  const dbPath = assertNonEmptyString(raw.dbPath, 'dbPath');
  const isForestMode = raw.forestManifestPath !== undefined && raw.forestManifestPath !== null;

  let modeFields;
  if (isForestMode) {
    for (const key of SINGLE_ONLY_KEYS) {
      if (raw[key] !== undefined && raw[key] !== null) {
        throw new TypeError(`memory-reflection: forest mode cannot be combined with single-repo memory.${key}`);
      }
    }
    modeFields = {
      mode: 'forest',
      forestManifestPath: assertNonEmptyString(raw.forestManifestPath, 'forestManifestPath'),
      actor: assertNonEmptyString(raw.actor, 'actor'),
      requestedRepoIds: Object.freeze(normalizeOptionalStringArray(raw.requestedRepoIds, 'requestedRepoIds') ?? []),
      requestedScopes: Object.freeze(normalizeOptionalStringArray(raw.requestedScopes, 'requestedScopes') ?? []),
      sourceStore: null,
      repoId: null,
      repoPath: null,
      repoCommit: null,
      scope: null,
    };
  } else {
    for (const key of FOREST_ONLY_KEYS) {
      if (raw[key] !== undefined && raw[key] !== null) {
        throw new TypeError(`memory-reflection: single-repo mode cannot be combined with forest memory.${key}`);
      }
    }
    const sourceStore = assertNonEmptyString(raw.sourceStore, 'sourceStore');
    const repoId = assertNonEmptyString(raw.repoId, 'repoId');
    const repoPath = assertNonEmptyString(raw.repoPath, 'repoPath');
    const repoCommit = assertNonEmptyString(raw.repoCommit, 'repoCommit');
    if (!FULL_COMMIT_RE.test(repoCommit)) {
      throw new TypeError('memory-reflection: memory.repoCommit must be a 40-hex commit');
    }
    modeFields = {
      mode: 'single-repo',
      forestManifestPath: null,
      actor: typeof raw.actor === 'string' && raw.actor.trim().length > 0 ? raw.actor.trim() : null,
      requestedRepoIds: null,
      requestedScopes: null,
      sourceStore,
      repoId,
      repoPath,
      repoCommit,
      scope: normalizeSingleRepoScope(raw.scope, repoId),
    };
  }

  const recallMode = raw.recallMode === undefined ? 'v2-projection' : raw.recallMode;
  if (recallMode !== 'v2-projection' && recallMode !== 'auto' && recallMode !== 'v1') {
    throw new TypeError(`memory-reflection: unsupported memory.recallMode "${String(recallMode)}"`);
  }

  const maxConstraints = assertIntInRange(raw.maxConstraints, 'maxConstraints', 1, 3, 2);
  // P2-1: raised lower bound from 256 to 384 so header + ptr + >=16B body + Action fits cleanly.
  const maxTotalBytes = assertIntInRange(raw.maxTotalBytes, 'maxTotalBytes', 384, 1200, 1000);
  const maxSummaryBytes = assertIntInRange(raw.maxSummaryBytes, 'maxSummaryBytes', 64, 320, 220);
  const maxSnapshotBytes = assertIntInRange(
    raw.maxSnapshotBytes,
    'maxSnapshotBytes',
    1024,
    MAX_SNAPSHOT_BYTES_LIMIT,
    DEFAULT_MAX_SNAPSHOT_BYTES,
  );
  const searchTopK = assertIntInRange(raw.searchTopK, 'searchTopK', 1, 10, 5);

  const matchMode = raw.matchMode === undefined ? DEFAULT_MATCH_MODE : raw.matchMode;
  if (!SUPPORTED_MATCH_MODES.includes(matchMode)) {
    throw new TypeError(`memory-reflection: unsupported memory.matchMode "${String(matchMode)}"`);
  }

  const defaultMinScore = matchMode === 'idf-cosine' ? DEFAULT_MIN_SCORE : 0;
  const minScore = raw.minScore === undefined ? defaultMinScore : raw.minScore;
  if (typeof minScore !== 'number' || !Number.isFinite(minScore) || minScore < 0) {
    throw new TypeError(`memory-reflection: memory.minScore must be a non-negative finite number, got ${String(minScore)}`);
  }

  let trustedRecallSourceKinds;
  if (raw.trustedRecallSourceKinds === undefined) {
    trustedRecallSourceKinds = TRUSTED_RECALL_SOURCE_KINDS;
  } else {
    const parsed = normalizeOptionalStringArray(raw.trustedRecallSourceKinds, 'trustedRecallSourceKinds');
    if (!parsed || parsed.length === 0) {
      throw new TypeError('memory-reflection: memory.trustedRecallSourceKinds must be a non-empty array of strings');
    }
    trustedRecallSourceKinds = Object.freeze(parsed);
  }

  const classBPreExecute = normalizeClassBPreExecute(raw.classBPreExecute);

  return Object.freeze({
    ...modeFields,
    dbPath,
    recallMode,
    maxConstraints,
    maxTotalBytes,
    maxSummaryBytes,
    maxSnapshotBytes,
    searchTopK,
    minScore,
    matchMode,
    trustedRecallSourceKinds,
    classBPreExecute,
  });
}

/**
 * Deterministically construct a secret-free, path-free search query (<= 240 chars)
 * from tool name, classification code, normalized error text, and up to 4 safe
 * scalar argument hints.
 */
export function buildConstraintQuery({ toolName, classification, fingerprint, args }) {
  const parts = [];

  const cleanTool = sanitizeField(toolName, 64);
  if (cleanTool && cleanTool !== '<REDACTED>') {
    parts.push(cleanTool);
    const splitTokens = cleanTool.split(/[_-]+/).filter((t) => t.length >= 2 && t !== cleanTool);
    if (splitTokens.length > 0) parts.push(...splitTokens.slice(0, 4));
  }

  const cleanCode = sanitizeField(classification?.code, 64);
  if (cleanCode && cleanCode !== '<REDACTED>') {
    parts.push(cleanCode);
  }

  if (typeof fingerprint?.fingerprintId === 'string' && fingerprint.fingerprintId.startsWith('fp_')) {
    parts.push(fingerprint.fingerprintId);
  }

  if (typeof fingerprint?.normalizedText === 'string' && fingerprint.normalizedText.length > 0) {
    const stripped = fingerprint.normalizedText
      .replace(PLACEHOLDER_RE, ' ')
      .replace(/\s+/g, ' ')
      .trim();
    if (stripped.length > 0) {
      parts.push(truncateCodePoints(stripped, 120));
    }
  }

  if (args && typeof args === 'object' && !Array.isArray(args)) {
    let added = 0;
    for (const key of Object.keys(args).sort()) {
      if (added >= 4) break;
      if (SENSITIVE_ARG_KEY_RE.test(key)) continue;
      const val = args[key];
      if (val === null || val === undefined) continue;
      const t = typeof val;
      if (t !== 'string' && t !== 'number' && t !== 'boolean') continue;
      const rawVal = String(val).trim();
      if (rawVal.length === 0 || rawVal.length > 48) continue;
      if (PATH_OR_URL_VALUE_RE.test(rawVal)) continue;
      const redacted = redactSecrets(rawVal);
      if (redacted.includes('<REDACTED>')) continue;
      const cleanKey = sanitizeField(key, 32);
      const cleanVal = sanitizeField(redacted, 48);
      if (cleanKey && cleanVal) {
        parts.push(`${cleanKey} ${cleanVal}`);
        added += 1;
      }
    }
  }

  const joined = parts.join(' ').replace(/\s+/g, ' ').trim();
  if (joined.length === 0) return '';
  return truncateCodePoints(joined, 240).replace(/…$/, '').trim();
}

/**
 * Extract `mru_*` memory IDs strictly from allowlisted recall pilot sources
 * (default: `plugin:memory-bridge-pilot` and `memory-bridge-pilot`).
 * Ignores `user`, tool outputs, assistant messages, and third-party notices.
 */
export function extractMemoryIdsFromMessages(
  messages,
  { trustedSourceKinds = TRUSTED_RECALL_SOURCE_KINDS } = {},
) {
  const found = new Set();
  if (!Array.isArray(messages)) return found;
  const trustedSet = new Set(trustedSourceKinds);

  for (const msg of messages) {
    if (!msg || typeof msg !== 'object') continue;
    const kind = msg.source?.kind;
    if (typeof kind !== 'string' || !trustedSet.has(kind)) continue;
    const content = msg.content;
    const textChunks = [];
    if (typeof content === 'string') {
      textChunks.push(content);
    } else if (Array.isArray(content)) {
      for (const block of content) {
        if (block && block.type === 'text' && typeof block.text === 'string') {
          textChunks.push(block.text);
        }
      }
    }
    for (const chunk of textChunks) {
      for (const m of chunk.matchAll(MEMORY_ID_RE)) {
        found.add(m[0]);
      }
    }
  }
  return found;
}

function withinScopeTime(value, range) {
  if (!range) return true;
  if (range.from && Date.parse(value) < Date.parse(range.from)) return false;
  if (range.to && Date.parse(value) > Date.parse(range.to)) return false;
  return true;
}

function metaRowMatchesScope(row, scope) {
  if (!scope.repo_ids.includes(row.repo_id)) return false;
  if (Array.isArray(scope.scopes) && scope.scopes.length > 0 && !scope.scopes.includes(row.scope)) return false;
  if (Array.isArray(scope.kinds) && scope.kinds.length > 0 && !scope.kinds.includes(row.kind)) return false;
  if (!withinScopeTime(row.recorded_at, scope.time_range)) return false;
  if (Array.isArray(scope.session_ids) && scope.session_ids.length > 0) {
    let sessions = [];
    try {
      sessions = JSON.parse(row.session_ids || '[]');
    } catch {
      return false;
    }
    if (!sessions.some((s) => scope.session_ids.includes(s))) return false;
  }
  return true;
}

/**
 * Compute zero-regex, scale-invariant IDF-weighted cosine similarity in [0, 1]
 * strictly over documents authorized by `scope` (never leaks unauthorized repos
 * like `private-vault` into corpus IDF statistics).
 */
function computeIdfCosineScores(dbPath, scope, query, candidateItems) {
  const out = new Map();
  if (!Array.isArray(candidateItems) || candidateItems.length === 0) return out;
  const candidateIds = new Set(candidateItems.map((it) => it?.memory_id).filter(Boolean));
  if (candidateIds.size === 0) return out;

  const { db, projection } = openIndex(dbPath);
  try {
    const repoIds = Array.isArray(scope?.repo_ids) ? scope.repo_ids : [];
    if (repoIds.length === 0) return out;
    const hasV2 = Boolean(projection && projection.version === 'projection-v2');
    const projOpts = hasV2
      ? { mode: projection.mode, stopwordProfile: projection.stopwordProfile }
      : undefined;

    const repoPlaceholders = repoIds.map(() => '?').join(', ');
    const scopeClause = Array.isArray(scope.scopes) && scope.scopes.length > 0
      ? ` AND scope IN (${scope.scopes.map(() => '?').join(', ')})`
      : '';
    const kindClause = Array.isArray(scope.kinds) && scope.kinds.length > 0
      ? ` AND kind IN (${scope.kinds.map(() => '?').join(', ')})`
      : '';
    const sql = `SELECT memory_id, repo_id, scope, kind, title, body, session_ids, recorded_at FROM metadata WHERE repo_id IN (${repoPlaceholders})${scopeClause}${kindClause}`;
    const args = [...repoIds, ...(scope.scopes ?? []), ...(scope.kinds ?? [])];
    const authorizedRows = db.prepare(sql).all(...args).filter((row) => metaRowMatchesScope(row, scope));
    if (authorizedRows.length === 0) return out;

    const tokenSetById = new Map();
    if (hasV2) {
      const projRows = db.prepare('SELECT memory_id, unique_tokens FROM search_projection').all();
      const rawProj = new Map();
      for (const p of projRows) {
        try {
          rawProj.set(p.memory_id, new Set(JSON.parse(p.unique_tokens)));
        } catch {
          rawProj.set(p.memory_id, new Set());
        }
      }
      for (const row of authorizedRows) {
        tokenSetById.set(
          row.memory_id,
          rawProj.get(row.memory_id) ?? new Set(uniqueQueryTerms(`${row.title}\n${row.body}`, projOpts)),
        );
      }
    } else {
      for (const row of authorizedRows) {
        tokenSetById.set(row.memory_id, new Set(uniqueQueryTerms(`${row.title}\n${row.body}`, projOpts)));
      }
    }

    const qTokens = uniqueQueryTerms(query, projOpts);
    if (qTokens.length === 0) return out;

    const docSets = [...tokenSetById.values()];
    const { docCount, idf } = computeCorpusIdf(docSets);
    const maxCorpusIdf = Math.log(1 + (Math.max(1, docCount) - 1 + 0.5) / 1.5);
    const weightOf = (term) => (idf.has(term) ? idf.get(term) : maxCorpusIdf);

    let qNormSq = 0;
    const qWeights = new Map();
    for (const term of qTokens) {
      const w = weightOf(term);
      qWeights.set(term, w);
      qNormSq += w * w;
    }
    const qNorm = Math.sqrt(qNormSq);
    if (qNorm <= 0) return out;

    for (const id of candidateIds) {
      const docSet = tokenSetById.get(id);
      if (!docSet || docSet.size === 0) {
        out.set(id, { score: 0, matched_terms_count: 0, query_terms_count: qTokens.length });
        continue;
      }
      let dNormSq = 0;
      for (const term of docSet) {
        const w = weightOf(term);
        dNormSq += w * w;
      }
      const dNorm = Math.sqrt(dNormSq);
      let dot = 0;
      let matched = 0;
      for (const [term, qw] of qWeights.entries()) {
        if (docSet.has(term)) {
          dot += qw * weightOf(term);
          matched += 1;
        }
      }
      const score = dNorm > 0 ? Number((dot / (qNorm * dNorm)).toFixed(12)) : 0;
      out.set(id, { score, matched_terms_count: matched, query_terms_count: qTokens.length });
    }
    return out;
  } finally {
    db.close();
  }
}

function truncateUtf8Bytes(text, maxBytes) {
  const buf = Buffer.from(String(text ?? ''), 'utf8');
  if (buf.length <= maxBytes) return buf.toString('utf8');
  let end = maxBytes;
  while (end > 0 && (buf[end] & 0xC0) === 0x80) end -= 1;
  return buf.subarray(0, end).toString('utf8');
}

function truncateCodePointsUtf8(text, maxBytes) {
  const raw = String(text ?? '');
  const str = typeof raw.toWellFormed === 'function' ? raw.toWellFormed() : raw;
  if (!Number.isInteger(maxBytes) || maxBytes <= 0) return '';
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return str;
  let out = '';
  let used = 0;
  for (const ch of str) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (used + chBytes > maxBytes) break;
    out += ch;
    used += chBytes;
  }
  return out;
}

function canonicalizeAndRedactJson(value, seen = new WeakSet()) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return redactSecrets(value);
  if (typeof value !== 'object') return value;
  if (seen.has(value)) return '[Circular]';
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => canonicalizeAndRedactJson(item, seen));
    }
    const out = {};
    for (const key of Object.keys(value).sort()) {
      out[redactSecrets(key)] = canonicalizeAndRedactJson(value[key], seen);
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

function extractVerifiedFixJson(bodyText, maxJsonBytes) {
  const lines = String(bodyText ?? '').split(/\r?\n/);
  const remainingLines = [];
  let fixJson = null;
  let tooLarge = false;
  let seenFixLine = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (!seenFixLine) {
      const m = VERIFIED_FIX_LINE_RE.exec(trimmed);
      if (m) {
        let parsed = null;
        try {
          parsed = JSON.parse(m[1]);
        } catch {
          parsed = null;
        }
        if (isPlainObject(parsed)) {
          seenFixLine = true;
          const serialized = JSON.stringify(canonicalizeAndRedactJson(parsed));
          if (Buffer.byteLength(serialized, 'utf8') <= maxJsonBytes) {
            fixJson = serialized;
          } else {
            // Drop oversized raw JSON line so half-cut JSON can never leak into summary.
            tooLarge = true;
          }
          continue;
        }
      }
    }
    remainingLines.push(line);
  }

  return {
    fixJson,
    tooLarge,
    remainingText: remainingLines.join('\n'),
  };
}

function sanitizeConstraintSummary(text, maxBytes) {
  const cleanedLines = String(text ?? '')
    .split(/\r?\n/)
    .map((line) => redactSecrets(line).replace(/[\u0085\u2028\u2029\t]+/g, ' ').replace(/\s+/g, ' ').trim())
    .filter((line) => line.length > 0);
  if (cleanedLines.length === 0) return { text: '', truncated: false };

  const fullCleaned = cleanedLines.join(' ');
  if (Buffer.byteLength(fullCleaned, 'utf8') <= maxBytes) {
    return { text: fullCleaned, truncated: false };
  }

  const markerBytes = Buffer.byteLength(TRUNCATION_MARKER, 'utf8');
  if (maxBytes <= markerBytes) {
    return {
      text: truncateCodePointsUtf8(TRUNCATION_MARKER.trimStart(), maxBytes),
      truncated: true,
    };
  }

  const contentBudget = maxBytes - markerBytes;
  const packed = [];
  let usedBytes = 0;
  for (const line of cleanedLines) {
    const sep = packed.length > 0 ? 1 : 0;
    const lineBytes = Buffer.byteLength(line, 'utf8');
    if (usedBytes + sep + lineBytes <= contentBudget) {
      packed.push(line);
      usedBytes += sep + lineBytes;
    } else {
      break;
    }
  }

  if (packed.length > 0) {
    return { text: `${packed.join(' ')}${TRUNCATION_MARKER}`, truncated: true };
  }

  const head = truncateCodePointsUtf8(fullCleaned, contentBudget);
  return { text: `${head}${TRUNCATION_MARKER}`, truncated: true };
}

/**
 * Parse strict consecutive leading `applies_to:` header lines (fail-closed, zero regex heuristics).
 *
 * Syntax:
 *   applies_to: tool=r3_verify_config, arg.target=board_seg7_rev3
 *   applies_to: tool=r3_deploy_commit, arg.target=board_seg7_rev3
 *
 * Semantics:
 * - Only consecutive leading non-empty lines starting with exact `applies_to:` are read;
 *   parsing stops at the first non-`applies_to:` line so prose later in the body cannot bind.
 * - Predicates within one line are AND-conjunctive (1..4 predicates).
 * - Multiple leading `applies_to:` lines are OR-disjunctive.
 * - Allowed keys: `tool`, `fingerprint`, `entity`, `arg.<name>`.
 * - Every clause MUST include at least one strict predicate (`tool`, `arg.<name>`, or
 *   `fingerprint`). Bare `entity=`-only clauses are rejected fail-closed; `entity=` is
 *   only accepted as an auxiliary conjunct paired with a strict predicate.
 * - Values: length 3..128 for `tool`/`fingerprint`/`entity`, length 1..128 for `arg.<name>` (supports 1-2 char exact scalar args such as `16`, `10`, `0`), no whitespace, no `*` wildcard. Any invalid predicate rejects the line.
 */
export function parseAppliesToHeader(body) {
  const raw = String(body ?? '');
  const lines = raw.split(/\r?\n/);
  const clauses = [];
  let idx = 0;

  while (idx < lines.length && lines[idx].trim().length === 0) {
    idx += 1;
  }

  let bodyStartIdx = idx;
  while (idx < lines.length) {
    const trimmed = lines[idx].trim();
    if (trimmed.length === 0) {
      // Allow blank lines between consecutive `applies_to:` lines only if another follows
      let peek = idx + 1;
      while (peek < lines.length && lines[peek].trim().length === 0) peek += 1;
      if (peek < lines.length && lines[peek].trim().startsWith(APPLIES_TO_PREFIX)) {
        idx = peek;
        continue;
      }
      bodyStartIdx = peek;
      break;
    }
    if (!trimmed.startsWith(APPLIES_TO_PREFIX)) {
      bodyStartIdx = idx;
      break;
    }

    const spec = trimmed.slice(APPLIES_TO_PREFIX.length).trim();
    const parts = spec.length > 0 ? spec.split(',') : [];
    if (parts.length >= 1 && parts.length <= 4) {
      const preds = [];
      let valid = true;
      for (const part of parts) {
        const eq = part.indexOf('=');
        if (eq <= 0) { valid = false; break; }
        const rawKey = part.slice(0, eq).trim();
        const rawVal = part.slice(eq + 1).trim();
        const minValLen = rawKey.startsWith('arg.') ? 1 : 3;
        if (
          rawVal.length < minValLen
          || rawVal.length > 128
          || WHITESPACE_RE.test(rawVal)
          || rawVal.includes('*')
        ) {
          valid = false;
          break;
        }
        if (rawKey === 'tool' || rawKey === 'fingerprint' || rawKey === 'entity') {
          preds.push({ key: rawKey, argKey: null, value: rawVal });
        } else if (rawKey.startsWith('arg.')) {
          const argKey = rawKey.slice(4);
          if (!ARG_KEY_RE.test(argKey)) { valid = false; break; }
          preds.push({ key: 'arg', argKey: argKey.toLowerCase(), value: rawVal });
        } else {
          valid = false;
          break;
        }
      }
      if (valid && preds.length > 0 && preds.some((p) => p.key !== 'entity')) {
        clauses.push(preds);
      }
    }
    idx += 1;
    bodyStartIdx = idx;
  }

  return {
    clauses,
    bodyWithoutHeader: lines.slice(bodyStartIdx).join('\n').trim(),
  };
}

/**
 * Evaluate parsed `applies_to:` clauses against the live failure/pre-execute context.
 * Selects the matching clause with highest `(specificity, strictSpecificity)` where
 * `specificity = preds.length` and `strictSpecificity` counts non-`entity` predicates
 * (`tool`, `arg`, `fingerprint`).
 * Returns `{ matched, matchedClause, specificity, strictSpecificity }`.
 */
export function matchesAppliesTo(clauses, matchContext, projOpts = undefined) {
  const miss = { matched: false, matchedClause: null, specificity: 0, strictSpecificity: 0 };
  if (!Array.isArray(clauses) || clauses.length === 0 || !matchContext || typeof matchContext !== 'object') {
    return miss;
  }

  const toolNameLower = typeof matchContext.toolName === 'string'
    ? matchContext.toolName.trim().toLowerCase()
    : '';
  const fingerprintId = typeof matchContext.fingerprintId === 'string'
    ? matchContext.fingerprintId.trim()
    : '';

  const argEntries = new Map();
  const argValueSet = new Set();
  const rawArgs = matchContext.args;
  if (rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs)) {
    for (const [k, v] of Object.entries(rawArgs)) {
      if (SENSITIVE_ARG_KEY_RE.test(k)) continue;
      if (v === null || v === undefined) continue;
      const t = typeof v;
      if (t !== 'string' && t !== 'number' && t !== 'boolean') continue;
      const normVal = String(v).trim().toLowerCase();
      if (normVal.length === 0) continue;
      argEntries.set(k.trim().toLowerCase(), normVal);
      argValueSet.add(normVal);
    }
  }

  const msgText = typeof matchContext.errorMessage === 'string' ? matchContext.errorMessage : '';
  const msgTokenSet = msgText.length > 0
    ? new Set(uniqueQueryTerms(msgText, projOpts))
    : new Set();

  let best = null;
  for (const preds of clauses) {
    let ok = true;
    for (const pred of preds) {
      const targetLower = pred.value.toLowerCase();
      if (pred.key === 'tool') {
        if (toolNameLower !== targetLower) { ok = false; break; }
      } else if (pred.key === 'fingerprint') {
        if (fingerprintId !== pred.value) { ok = false; break; }
      } else if (pred.key === 'arg') {
        if (argEntries.get(pred.argKey) !== targetLower) { ok = false; break; }
      } else if (pred.key === 'entity') {
        if (!argValueSet.has(targetLower) && !msgTokenSet.has(targetLower)) {
          ok = false;
          break;
        }
      } else {
        ok = false;
        break;
      }
    }
    if (ok) {
      const specificity = preds.length;
      const strictSpecificity = preds.filter((p) => p.key !== 'entity').length;
      if (
        !best
        || specificity > best.specificity
        || (specificity === best.specificity && strictSpecificity > best.strictSpecificity)
      ) {
        const label = preds
          .map((p) => (p.key === 'arg' ? `arg.${p.argKey}=${p.value}` : `${p.key}=${p.value}`))
          .join(', ');
        best = { matched: true, matchedClause: label, specificity, strictSpecificity };
      }
    }
  }
  return best ?? miss;
}

function readAuthorizedBodies(dbPath, memoryIds, scope) {
  const out = new Map();
  const supersededMeta = new Map();
  const repoIds = Array.isArray(scope?.repo_ids) ? scope.repo_ids : [];
  if (!Array.isArray(memoryIds) || memoryIds.length === 0 || repoIds.length === 0) {
    return { bodies: out, supersededMeta, projOpts: undefined };
  }
  const { db, projection } = openIndex(dbPath);
  try {
    const hasV2 = Boolean(projection && projection.version === 'projection-v2');
    const projOpts = hasV2
      ? { mode: projection.mode, stopwordProfile: projection.stopwordProfile }
      : undefined;
    const idPlaceholders = memoryIds.map(() => '?').join(', ');
    const repoPlaceholders = repoIds.map(() => '?').join(', ');
    const scopeClause = Array.isArray(scope.scopes) && scope.scopes.length > 0
      ? ` AND scope IN (${scope.scopes.map(() => '?').join(', ')})`
      : '';
    const kindClause = Array.isArray(scope.kinds) && scope.kinds.length > 0
      ? ` AND kind IN (${scope.kinds.map(() => '?').join(', ')})`
      : '';
    const sql = `SELECT memory_id, repo_id, scope, kind, body, session_ids, recorded_at FROM metadata WHERE memory_id IN (${idPlaceholders}) AND repo_id IN (${repoPlaceholders})${scopeClause}${kindClause}`;
    const args = [...memoryIds, ...repoIds, ...(scope.scopes ?? []), ...(scope.kinds ?? [])];
    const rows = db.prepare(sql).all(...args).filter((row) => metaRowMatchesScope(row, scope));
    const relLookup = createScopedRelationLookup(db, scope);
    for (const row of rows) {
      out.set(row.memory_id, row.body);
      const rel = relLookup.lookup(row.memory_id);
      if (rel.superseded_by.length > 0 || rel.superseded_outside_filter === true) {
        const visited = new Set([row.memory_id]);
        const replacementIds = new Set();
        let outsideFilter = rel.superseded_outside_filter === true;
        const queue = [...rel.superseded_by];
        while (queue.length > 0) {
          const curr = queue.shift();
          if (visited.has(curr)) continue;
          visited.add(curr);
          replacementIds.add(curr);
          const currRel = relLookup.lookup(curr);
          if (currRel.superseded_outside_filter === true) outsideFilter = true;
          for (const nextId of currRel.superseded_by) {
            if (!visited.has(nextId)) queue.push(nextId);
          }
        }
        supersededMeta.set(row.memory_id, { replacementIds, outsideFilter });
      }
    }
    return { bodies: out, supersededMeta, projOpts };
  } finally {
    db.close();
  }
}

/**
 * Retrieve strictly verified, strong-citation constraints from `memoryBridge`
 * against a temporary read-only SQLite snapshot (zero sidecar writes to `stateDir`).
 */
export async function retrieveVerifiedConstraints({
  memoryConfig,
  query,
  excludeMemoryIds = new Set(),
  matchContext = null,
}) {
  if (!memoryConfig) {
    return {
      status: 'disabled',
      hits: [],
      total_verified_before_dedup: 0,
      raw_item_count: 0,
      degraded: [],
      authorized_repo_ids: [],
    };
  }
  const cleanQuery = typeof query === 'string' ? query.trim() : '';
  if (cleanQuery.length === 0) {
    return {
      status: 'empty-query',
      hits: [],
      total_verified_before_dedup: 0,
      raw_item_count: 0,
      degraded: [],
      authorized_repo_ids: [],
    };
  }

  const snapOutcome = await withReadOnlyDbSnapshot(
    memoryConfig.dbPath,
    memoryConfig.maxSnapshotBytes,
    async (snapDbPath) => {
    let scope;
    let sourceStores;
    let memoryRepos;
    let repoCommits;
    let repoPrecedence = null;
    let authorizedRepoIds;

    if (memoryConfig.mode === 'forest') {
      const manifest = loadForestManifest(memoryConfig.forestManifestPath);
      const prep = prepareForestRecallContext({
        manifest,
        actor: memoryConfig.actor,
        requestedRepoIds: memoryConfig.requestedRepoIds.length > 0 ? [...memoryConfig.requestedRepoIds] : null,
        requestedScopes: memoryConfig.requestedScopes.length > 0 ? [...memoryConfig.requestedScopes] : null,
        dbPath: snapDbPath,
      });
      if (prep.status !== 'ok') {
        return {
          status: 'denied',
          hits: [],
          total_verified_before_dedup: 0,
          raw_item_count: 0,
          degraded: ['scope-denied'],
          authorized_repo_ids: [],
        };
      }
      scope = {
        repo_ids: prep.scope.repo_ids,
        scopes: prep.scope.scopes,
        kinds: [],
        session_ids: [],
        time_range: null,
      };
      sourceStores = prep.source_stores;
      memoryRepos = prep.memory_repos;
      repoCommits = prep.repo_commits;
      repoPrecedence = prep.repo_precedence ?? null;
      authorizedRepoIds = prep.allowed_repo_ids;
    } else {
      scope = {
        repo_ids: [memoryConfig.repoId],
        scopes: [...memoryConfig.scope.scopes],
        kinds: [...memoryConfig.scope.kinds],
        session_ids: [...memoryConfig.scope.session_ids],
        time_range: memoryConfig.scope.time_range,
      };
      sourceStores = { [memoryConfig.repoId]: memoryConfig.sourceStore };
      memoryRepos = { [memoryConfig.repoId]: memoryConfig.repoPath };
      repoCommits = { [memoryConfig.repoId]: memoryConfig.repoCommit };
      authorizedRepoIds = [memoryConfig.repoId];
    }

    const searchMaxTotalBytes = Math.max(
      memoryConfig.maxTotalBytes * 2,
      memoryConfig.searchTopK * (memoryConfig.maxSummaryBytes + 1280),
    );
    const res = await searchUnits({
      query: cleanQuery,
      scope,
      dbPath: snapDbPath,
      sourceStores,
      memoryRepos,
      repoCommits,
      topK: memoryConfig.searchTopK,
      maxSummaryBytes: memoryConfig.maxSummaryBytes,
      maxTotalBytes: searchMaxTotalBytes,
      verifyCitations: true,
      recallMode: memoryConfig.recallMode,
    });

    if (res.status !== 'ok') {
      return {
        status: res.status ?? 'degraded',
        hits: [],
        total_verified_before_dedup: 0,
        raw_item_count: 0,
        degraded: Array.isArray(res.degraded) ? res.degraded : [],
        authorized_repo_ids: authorizedRepoIds,
      };
    }

    const rawItems = Array.isArray(res.items) ? res.items : [];
    const verifiedCitedItems = rawItems.filter((item) => (
      item
      && item.source_status === 'verified'
      && Array.isArray(item.citations)
      && item.citations.some((c) => typeof c?.pointer_id === 'string' && c.pointer_id.trim().length > 0)
    ));

    const isExactKeyMode = memoryConfig.matchMode === 'exact-key';
    const needCosineScore = !isExactKeyMode || memoryConfig.minScore > 0;

    const scoreMap = (needCosineScore && rawItems.length > 0)
      ? computeIdfCosineScores(snapDbPath, scope, cleanQuery, rawItems)
      : new Map();

    let topCandidateScore = null;
    if (needCosineScore) {
      for (const item of verifiedCitedItems) {
        const ir = scoreMap.get(item.memory_id);
        const s = ir ? ir.score : 0;
        if (topCandidateScore === null || s > topCandidateScore) topCandidateScore = s;
      }
    }

    const bodyBundle = verifiedCitedItems.length > 0
      ? readAuthorizedBodies(snapDbPath, verifiedCitedItems.map((it) => it.memory_id), scope)
      : { bodies: new Map(), supersededMeta: new Map(), projOpts: undefined };

    const maxFixJsonBytes = Math.min(Math.max(memoryConfig.maxTotalBytes - 200, 220), 640);
    const exclude = excludeMemoryIds instanceof Set ? excludeMemoryIds : new Set(excludeMemoryIds ?? []);
    const degradedSet = new Set(Array.isArray(res.degraded) ? res.degraded : []);

    let droppedBySuperseded = 0;
    let droppedByExactKey = 0;
    let droppedByMinScore = 0;
    const candidateVerified = [];
    for (const item of verifiedCitedItems) {
      const ir = needCosineScore
        ? (scoreMap.get(item.memory_id) ?? { score: 0, matched_terms_count: 0, query_terms_count: 0 })
        : null;
      let matchedClause = null;
      let specificity = 0;
      let strictSpecificity = 0;
      let cleanSummary = item.summary;
      let summaryTruncated = false;
      let verifiedFixJson = null;
      let verifiedFixJsonTooLarge = false;

      if (isExactKeyMode) {
        if (!bodyBundle.bodies.has(item.memory_id)) {
          droppedByExactKey += 1;
          continue;
        }
        const rawBody = bodyBundle.bodies.get(item.memory_id) ?? '';
        const parsed = parseAppliesToHeader(rawBody);
        const match = matchesAppliesTo(parsed.clauses, matchContext, bodyBundle.projOpts);
        if (!match.matched) {
          droppedByExactKey += 1;
          continue;
        }
        matchedClause = match.matchedClause;
        specificity = match.specificity;
        strictSpecificity = match.strictSpecificity;
        const extracted = extractVerifiedFixJson(parsed.bodyWithoutHeader, maxFixJsonBytes);
        verifiedFixJson = extracted.fixJson;
        verifiedFixJsonTooLarge = extracted.tooLarge;
        const packed = sanitizeConstraintSummary(extracted.remainingText, memoryConfig.maxSummaryBytes);
        cleanSummary = packed.text;
        summaryTruncated = packed.truncated || extracted.tooLarge;
      } else if (bodyBundle.bodies.has(item.memory_id)) {
        const rawBody = bodyBundle.bodies.get(item.memory_id) ?? '';
        const extracted = extractVerifiedFixJson(rawBody, maxFixJsonBytes);
        verifiedFixJson = extracted.fixJson;
        verifiedFixJsonTooLarge = extracted.tooLarge;
        const packed = sanitizeConstraintSummary(extracted.remainingText, memoryConfig.maxSummaryBytes);
        cleanSummary = packed.text;
        summaryTruncated = packed.truncated || extracted.tooLarge;
      }

      if (memoryConfig.minScore > 0 && ir.score < memoryConfig.minScore) {
        droppedByMinScore += 1;
        continue;
      }
      candidateVerified.push({
        item,
        ir,
        matchedClause,
        specificity,
        strictSpecificity,
        cleanSummary,
        summaryTruncated,
        verifiedFixJson,
        verifiedFixJsonTooLarge,
        supersededReplacementUnavailable: false,
      });
    }

    const deliverableIds = new Set(candidateVerified.map((v) => v.item.memory_id));
    const verifiedItems = [];
    for (const entry of candidateVerified) {
      const meta = bodyBundle.supersededMeta.get(entry.item.memory_id);
      if (meta) {
        const hasDeliverableReplacement = [...meta.replacementIds].some(
          (rid) => deliverableIds.has(rid) || exclude.has(rid),
        );
        if (hasDeliverableReplacement) {
          droppedBySuperseded += 1;
          continue;
        }
        entry.supersededReplacementUnavailable = true;
        degradedSet.add('superseded-replacement-unavailable');
      }
      verifiedItems.push(entry);
    }

    verifiedItems.sort((a, b) => {
      if (repoPrecedence) {
        const pa = Number.isFinite(repoPrecedence[a.item.repo_id]) ? repoPrecedence[a.item.repo_id] : 0;
        const pb = Number.isFinite(repoPrecedence[b.item.repo_id]) ? repoPrecedence[b.item.repo_id] : 0;
        if (pb !== pa) return pb - pa;
      }
      if (b.supersededReplacementUnavailable !== a.supersededReplacementUnavailable) {
        return a.supersededReplacementUnavailable ? 1 : -1;
      }
      if (isExactKeyMode) {
        if (b.specificity !== a.specificity) return b.specificity - a.specificity;
        if (b.strictSpecificity !== a.strictSpecificity) return b.strictSpecificity - a.strictSpecificity;
      }
      if (needCosineScore) {
        if (b.ir.score !== a.ir.score) return b.ir.score - a.ir.score;
      }
      return (a.item.rank ?? 0) - (b.item.rank ?? 0);
    });

    const totalVerifiedBeforeDedup = verifiedItems.length;
    const hits = [];

    for (const entry of verifiedItems) {
      const {
        item,
        ir,
        matchedClause,
        specificity,
        cleanSummary,
        summaryTruncated,
        verifiedFixJson,
        verifiedFixJsonTooLarge,
        supersededReplacementUnavailable,
      } = entry;
      if (exclude.has(item.memory_id)) continue;
      const firstStrong = item.citations.find((c) => typeof c?.pointer_id === 'string' && c.pointer_id.trim().length > 0);
      hits.push({
        memory_id: item.memory_id,
        repo_id: item.repo_id,
        scope: item.scope,
        kind: item.kind,
        title: item.title,
        summary: cleanSummary,
        summary_truncated: summaryTruncated,
        verified_fix_json: verifiedFixJson,
        verified_fix_json_too_large: verifiedFixJsonTooLarge,
        superseded_replacement_unavailable: supersededReplacementUnavailable,
        pointer_id: firstStrong.pointer_id,
        freshness: item.freshness ?? 'unknown',
        score: needCosineScore ? ir.score : null,
        rrf_score: item.score ?? 0,
        matched_terms_count: needCosineScore ? ir.matched_terms_count : null,
        match_mode: memoryConfig.matchMode,
        matched_clause: matchedClause,
        matched_specificity: specificity,
      });
      if (hits.length >= memoryConfig.maxConstraints) break;
    }

    let status;
    if (hits.length > 0) status = 'hit';
    else if (totalVerifiedBeforeDedup > 0) status = 'all-delivered';
    else if (droppedByExactKey > 0 && droppedByMinScore === 0) status = 'no-exact-key-match';
    else if (droppedByMinScore > 0) status = 'below-min-score';
    else if (droppedBySuperseded > 0) status = 'superseded-dropped';
    else if (rawItems.length > 0) status = 'unverified-dropped';
    else status = 'miss';

    return {
      status,
      hits,
      total_verified_before_dedup: totalVerifiedBeforeDedup,
      raw_item_count: rawItems.length,
      top_candidate_score: topCandidateScore,
      degraded: [...degradedSet],
      authorized_repo_ids: authorizedRepoIds,
    };
  });

  if (snapOutcome.tooLarge) {
    return {
      status: 'snapshot-too-large',
      hits: [],
      total_verified_before_dedup: 0,
      raw_item_count: 0,
      degraded: ['snapshot-too-large'],
      authorized_repo_ids: [],
    };
  }
  if (snapOutcome.missing) {
    return {
      status: 'degraded',
      hits: [],
      total_verified_before_dedup: 0,
      raw_item_count: 0,
      degraded: ['index-db-missing'],
      authorized_repo_ids: [],
    };
  }
  return snapOutcome.value;
}

/**
 * Three-state epistemic classification for pre-execute constraint retrieval (IC-05a / Constitution Art. 9):
 * - `verified_hit`: applicable verified constraint(s) found
 * - `indeterminate`: check could not complete (missing DB, snapshot too large, scope denied, degraded)
 * - `verified_no_hit`: check completed cleanly with no applicable constraint
 */
export function classifyRetrievalEpistemicState(result) {
  if (!result || typeof result !== 'object') return 'indeterminate';
  if (Array.isArray(result.hits) && result.hits.length > 0) return 'verified_hit';
  if (
    result.status === 'degraded'
    || result.status === 'snapshot-too-large'
    || result.status === 'denied'
    || (Array.isArray(result.degraded) && result.degraded.length > 0)
  ) {
    return 'indeterminate';
  }
  return 'verified_no_hit';
}
