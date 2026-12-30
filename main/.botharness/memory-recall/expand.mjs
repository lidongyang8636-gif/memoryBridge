import fs from 'node:fs';
import { openIndex } from './index.mjs';
import { ftsExpression, fuseRanks, queryTerms, rankByTokenIdf } from './rank.mjs';
import { buildProjectionFtsQuery, uniqueQueryTerms } from './tokenize.mjs';
import { casObjectRelativePath, containedPath, readCasObject, verifySourceRef } from '../memory-capture/proof.mjs';
import { pendingCommitAffects, readPendingCommitState } from '../memory-capture/pending.mjs';
import { isValidStrongSourceRef, sourceRefKind } from '../memory-capture/unit.mjs';
import { createScopedRelationLookup } from './relations.mjs';

const POINTER_ID_RE = /^ptr_[0-9A-HJKMNP-TV-Z]{26}$/;
const FULL_COMMIT_RE = /^[a-f0-9]{40}$/;
const MANIFEST_PATH_RE = /^source-manifest\/.+\.jsonl$/;

function validateScope(scope) {
  if (!scope || !Array.isArray(scope.repo_ids) || scope.repo_ids.length === 0) {
    throw new TypeError('scope.repo_ids must be a non-empty array');
  }
  return {
    repo_ids: [...new Set(scope.repo_ids)],
    scopes: Array.isArray(scope.scopes) ? scope.scopes : [],
    kinds: Array.isArray(scope.kinds) ? scope.kinds : [],
    session_ids: Array.isArray(scope.session_ids) ? scope.session_ids : [],
    time_range: scope.time_range ?? null,
  };
}

function withinTime(value, range) {
  if (!range) return true;
  if (range.from && Date.parse(value) < Date.parse(range.from)) return false;
  if (range.to && Date.parse(value) > Date.parse(range.to)) return false;
  return true;
}

function rowMatchesScope(row, scope) {
  if (!scope.repo_ids.includes(row.repo_id)) return false;
  if (scope.scopes.length > 0 && !scope.scopes.includes(row.scope)) return false;
  if (scope.kinds.length > 0 && !scope.kinds.includes(row.kind)) return false;
  if (!withinTime(row.recorded_at, scope.time_range)) return false;
  if (scope.session_ids.length > 0) {
    const sessions = JSON.parse(row.session_ids || '[]');
    if (!sessions.some(session => scope.session_ids.includes(session))) return false;
  }
  return true;
}

function truncateUtf8(text, maxBytes) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new TypeError('maxBytes must be a non-negative integer');
  }
  const buf = Buffer.from(String(text ?? ''), 'utf8');
  if (buf.length <= maxBytes) {
    return { text: buf.toString('utf8'), bytes: buf.length, total_bytes: buf.length, truncated: false };
  }
  let end = maxBytes;
  while (end > 0 && (buf[end] & 0xC0) === 0x80) end -= 1;
  const sliced = buf.subarray(0, end);
  return { text: sliced.toString('utf8'), bytes: sliced.length, total_bytes: buf.length, truncated: true };
}

function toStrongCitation(ref) {
  if (sourceRefKind(ref) !== 'strong' || !isValidStrongSourceRef(ref)) return null;
  if (typeof ref.repo_commit !== 'string' || !FULL_COMMIT_RE.test(ref.repo_commit)) return null;
  if (typeof ref.manifest_path !== 'string' || !MANIFEST_PATH_RE.test(ref.manifest_path)) return null;
  const citation = {
    pointer_id: ref.pointer_id,
    asset_id: ref.asset_id,
    object_hash: ref.object_hash,
    locator: ref.locator,
    repo_commit: ref.repo_commit,
    manifest_path: ref.manifest_path,
  };
  if (ref.capture_id != null) citation.capture_id = ref.capture_id;
  if (ref.segment_hash != null) citation.segment_hash = ref.segment_hash;
  return citation;
}

export async function expandUnit({
  memoryId,
  scope,
  dbPath,
  sourceStore,
  sourceStores = {},
  memoryRepos = {},
  repoCommits = {},
  maxBytes = 4000,
}) {
  if (typeof memoryId !== 'string' || !memoryId) throw new TypeError('memoryId must be a non-empty string');
  const normScope = validateScope(scope);
  const { db } = openIndex(dbPath);
  let row;
  let rel = {
    supersedes: [],
    superseded_by: [],
    superseded_outside_filter: false,
    contradicts: [],
    contradicted_outside_filter: false,
    relation_status: 'unknown',
  };
  try {
    row = db.prepare('SELECT * FROM metadata WHERE memory_id = ?').get(memoryId);
    if (row && rowMatchesScope(row, normScope)) {
      rel = createScopedRelationLookup(db, normScope).lookup(row.memory_id);
    }
  } finally {
    db.close();
  }
  if (!row) {
    return { schema_version: 1, status: 'not_found', memory_id: memoryId, degraded: ['unit-not-found'] };
  }
  if (!rowMatchesScope(row, normScope)) {
    return { schema_version: 1, status: 'denied', memory_id: memoryId, degraded: ['scope-denied'] };
  }

  const hasSourceStoresMap = Boolean(
    sourceStores && typeof sourceStores === 'object' && Object.keys(sourceStores).length > 0,
  );
  const effectiveSourceStore = hasSourceStoresMap
    ? (Object.hasOwn(sourceStores, row.repo_id) ? sourceStores[row.repo_id] : null)
    : (sourceStore ?? null);
  const pendingState = await readPendingCommitState(effectiveSourceStore);
  const pendingCommit = pendingCommitAffects({ pending: pendingState.rows, row });
  const degraded = [];
  if (pendingCommit) degraded.push('pending-commit');

  const refs = JSON.parse(row.source_refs || '[]');
  const weakRefs = refs.filter(ref => sourceRefKind(ref) === 'weak');
  if (weakRefs.length) degraded.push('weak-ref-unverified');
  const rawObjectHashes = JSON.parse(row.object_hashes || '[]');
  const objectHashes = weakRefs.length
    ? rawObjectHashes.filter(hash => refs.some(ref => sourceRefKind(ref) === 'strong' && ref.object_hash === hash))
    : rawObjectHashes;

  const casReadCache = new Map();
  let casVerified = Boolean(effectiveSourceStore) && objectHashes.length > 0;
  if (!effectiveSourceStore) degraded.push('source-store-unbound');
  else if (objectHashes.length === 0) degraded.push('missing-evidence-ref');
  else {
    for (const hash of objectHashes) {
      const cas = await readCasObject({ sourceStore: effectiveSourceStore, hash, cache: casReadCache });
      if (cas.status !== 'ok') {
        degraded.push(cas.reason);
        casVerified = false;
        continue;
      }
      const expected = hash.startsWith('sha256:') ? hash : `sha256:${hash}`;
      if (cas.sha256 !== expected) {
        degraded.push('tampered-object');
        casVerified = false;
      }
    }
  }

  const proofs = await Promise.all(refs.map(ref => verifySourceRef({
    repoPath: memoryRepos[row.repo_id],
    sourceStore: effectiveSourceStore,
    ref,
    readOnly: true,
    casReadCache,
  })));
  const sourceCommitBound = proofs.length > 0 && proofs.every(proof => proof.status === 'verified');
  if (!sourceCommitBound) {
    degraded.push(...(proofs.length
      ? proofs.map(p => (p.pending_recovery ? 'segment-pending-recovery' : p.reason)).filter(Boolean)
      : ['missing-evidence-ref']));
  }

  const sourceStatus = row.source_status === 'verified' && casVerified && sourceCommitBound ? 'verified' : 'unknown';
  const citations = sourceStatus === 'verified'
    ? refs.map(toStrongCitation).filter(Boolean)
    : [];
  const repoVersion = repoCommits[row.repo_id];
  const freshness = pendingCommit || !repoVersion ? 'unknown' : repoVersion === row.repo_commit ? 'current' : 'stale';
  const bodySlice = truncateUtf8(row.body, maxBytes);

  return {
    schema_version: 1,
    status: 'ok',
    memory_id: row.memory_id,
    repo_id: row.repo_id,
    scope: row.scope,
    kind: row.kind,
    title: row.title,
    body: bodySlice.text,
    bytes: bodySlice.bytes,
    total_bytes: bodySlice.total_bytes,
    truncated: bodySlice.truncated,
    source_status: sourceStatus,
    freshness,
    relation_status: rel.relation_status,
    ...(rel.supersedes.length > 0 ? { supersedes: rel.supersedes } : {}),
    ...(rel.superseded_by.length > 0 ? { superseded_by: rel.superseded_by } : {}),
    ...(rel.superseded_outside_filter ? { superseded_outside_filter: true } : {}),
    ...(rel.contradicts.length > 0 ? { contradicts: rel.contradicts } : {}),
    ...(rel.contradicted_outside_filter ? { contradicted_outside_filter: true } : {}),
    repo_commit: row.repo_commit,
    citations,
    degraded: [...new Set(degraded)],
  };
}

export async function readSourceByPointer({
  pointerId,
  memoryId = null,
  scope,
  dbPath,
  sourceStore,
  sourceStores = {},
  memoryRepos = {},
  maxBytes = 4000,
}) {
  if (typeof pointerId !== 'string' || !POINTER_ID_RE.test(pointerId)) {
    return { schema_version: 1, status: 'invalid', pointer_id: pointerId, content: null, degraded: ['invalid-pointer-id'] };
  }
  const normScope = validateScope(scope);
  const { db } = openIndex(dbPath);
  let rows;
  try {
    const placeholders = normScope.repo_ids.map(() => '?').join(', ');
    if (memoryId != null) {
      rows = db.prepare(`SELECT * FROM metadata WHERE memory_id = ? AND repo_id IN (${placeholders})`).all(memoryId, ...normScope.repo_ids);
    } else {
      rows = db.prepare(`SELECT * FROM metadata WHERE repo_id IN (${placeholders})`).all(...normScope.repo_ids);
    }
  } finally {
    db.close();
  }

  const matches = [];
  for (const row of rows) {
    if (!rowMatchesScope(row, normScope)) continue;
    const refs = JSON.parse(row.source_refs || '[]');
    for (const ref of refs) {
      if (sourceRefKind(ref) !== 'strong') continue;
      if (!isValidStrongSourceRef(ref)) continue;
      if (ref.pointer_id === pointerId) matches.push({ row, ref });
    }
  }

  if (matches.length === 0) {
    return {
      schema_version: 1,
      status: 'not_found_or_denied',
      pointer_id: pointerId,
      content: null,
      degraded: ['pointer-not-found-or-denied'],
    };
  }

  const referringIds = [...new Set(matches.map(m => m.row.memory_id))].sort();
  const versionKeys = new Set(matches.map(({ row, ref }) => JSON.stringify([
    row.repo_id,
    ref.object_hash,
    ref.repo_commit ?? null,
    ref.manifest_path ?? null,
    ref.locator,
  ])));
  if (versionKeys.size > 1) {
    return {
      schema_version: 1,
      status: 'ambiguous',
      pointer_id: pointerId,
      referring_memory_ids: referringIds,
      content: null,
      degraded: ['pointer-version-ambiguous'],
    };
  }

  const { row, ref } = matches[0];
  const hasSourceStoresMap = Boolean(
    sourceStores && typeof sourceStores === 'object' && Object.keys(sourceStores).length > 0,
  );
  const effectiveSourceStore = hasSourceStoresMap
    ? (Object.hasOwn(sourceStores, row.repo_id) ? sourceStores[row.repo_id] : null)
    : (sourceStore ?? null);
  const casReadCache = new Map();
  const proof = await verifySourceRef({
    repoPath: memoryRepos[row.repo_id],
    sourceStore: effectiveSourceStore,
    ref,
    readOnly: true,
    casReadCache,
  });
  if (proof.status !== 'verified') {
    const reason = proof.pending_recovery ? 'segment-pending-recovery' : (proof.reason ?? 'source-unverified');
    return {
      schema_version: 1,
      status: 'unknown',
      pointer_id: pointerId,
      referring_memory_ids: referringIds,
      source_status: 'unknown',
      content: null,
      degraded: [reason],
    };
  }

  const rel = casObjectRelativePath(ref.object_hash);
  if (!rel) {
    return {
      schema_version: 1,
      status: 'unknown',
      pointer_id: pointerId,
      referring_memory_ids: referringIds,
      source_status: 'unknown',
      content: null,
      degraded: ['invalid-object-hash'],
    };
  }
  let rawBytes;
  try {
    const resolved = await containedPath(effectiveSourceStore, rel);
    rawBytes = await fs.promises.readFile(resolved);
  } catch (error) {
    const reason = error?.code === 'ENOENT' ? 'missing-object' : 'object-read-failed';
    return {
      schema_version: 1,
      status: 'unknown',
      pointer_id: pointerId,
      referring_memory_ids: referringIds,
      source_status: 'unknown',
      content: null,
      degraded: [reason],
    };
  }
  const sliced = truncateUtf8(rawBytes.toString('utf8'), maxBytes);
  return {
    schema_version: 1,
    status: 'verified',
    pointer_id: pointerId,
    asset_id: ref.asset_id,
    locator: ref.locator,
    object_hash: ref.object_hash,
    repo_commit: ref.repo_commit,
    manifest_path: ref.manifest_path,
    segment_hash: proof.segment_hash,
    referring_memory_ids: referringIds,
    content: sliced.text,
    bytes: sliced.bytes,
    total_bytes: sliced.total_bytes,
    truncated: sliced.truncated,
    source_status: 'verified',
    degraded: [],
  };
}

function sanitizeSearchText(text) {
  return String(text ?? '')
    .replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ')
    .replace(/\[/g, '(')
    .replace(/\]/g, ')')
    .replace(/\s+/g, ' ')
    .trim();
}

export async function searchUnits({
  query,
  scope,
  dbPath,
  sourceStore = null,
  sourceStores = {},
  memoryRepos = {},
  repoCommits = {},
  topK = 5,
  maxSummaryBytes = 240,
  maxTotalBytes = 1600,
  verifyCitations = false,
  recallMode = 'auto',
}) {
  if (typeof query !== 'string') throw new TypeError('query must be a string');
  const normScope = validateScope(scope);
  if (!Number.isSafeInteger(topK) || topK < 0) throw new TypeError('topK must be a non-negative integer');
  if (!Number.isSafeInteger(maxSummaryBytes) || maxSummaryBytes < 0) {
    throw new TypeError('maxSummaryBytes must be a non-negative integer');
  }
  if (!Number.isSafeInteger(maxTotalBytes) || maxTotalBytes < 0) {
    throw new TypeError('maxTotalBytes must be a non-negative integer');
  }
  if (typeof verifyCitations !== 'boolean') throw new TypeError('verifyCitations must be a boolean');
  if (recallMode !== 'auto' && recallMode !== 'v1' && recallMode !== 'v2-projection') {
    throw new TypeError(`unsupported recallMode: ${recallMode}`);
  }

  const { db, index_revision, projection } = openIndex(dbPath);
  const degraded = [];
  let effectiveMode;
  let fused = [];
  let matchedPoolCandidates = 0;
  const FTS_POOL_LIMIT = 200;
  const allowed = new Map();

  try {
    const hasV2 = Boolean(projection && projection.version === 'projection-v2');
    if (recallMode === 'v2-projection' && !hasV2) {
      return {
        schema_version: 1,
        status: 'degraded',
        recall_mode: 'v2-projection',
        index_revision,
        items: [],
        bytes: 0,
        matched_pool_candidates: 0,
        fts_pool_limit: FTS_POOL_LIMIT,
        returned_candidates: 0,
        budget_mode: 'first-fit-break',
        truncated_by_budget: false,
        degraded: ['projection-index-missing'],
      };
    }
    effectiveMode = recallMode === 'auto' ? (hasV2 ? 'v2-projection' : 'v1') : recallMode;
    if (effectiveMode === 'v2-projection' && projection.icu && projection.icu !== process.versions.icu) {
      degraded.push('tokenizer-icu-drift');
    }

    if (topK === 0) {
      return {
        schema_version: 1,
        status: 'ok',
        recall_mode: effectiveMode,
        index_revision,
        items: [],
        bytes: 0,
        matched_pool_candidates: 0,
        fts_pool_limit: FTS_POOL_LIMIT,
        returned_candidates: 0,
        budget_mode: 'first-fit-break',
        truncated_by_budget: false,
        degraded: [...new Set(degraded)],
      };
    }

    const repoPlaceholders = normScope.repo_ids.map(() => '?').join(', ');
    const scopeClause = normScope.scopes.length > 0
      ? ` AND scope IN (${normScope.scopes.map(() => '?').join(', ')})`
      : '';
    const kindClause = normScope.kinds.length > 0
      ? ` AND kind IN (${normScope.kinds.map(() => '?').join(', ')})`
      : '';
    const filterSql = `SELECT * FROM metadata WHERE repo_id IN (${repoPlaceholders})${scopeClause}${kindClause}`;
    const filterArgs = [...normScope.repo_ids, ...normScope.scopes, ...normScope.kinds];
    const filtered = db.prepare(filterSql).all(...filterArgs)
      .filter((row) => rowMatchesScope(row, normScope));
    for (const row of filtered) allowed.set(row.memory_id, row);

    let ftsRows;
    let keywordRows;
    if (effectiveMode === 'v2-projection') {
      const projOpts = { mode: projection.mode, stopwordProfile: projection.stopwordProfile };
      const expr = buildProjectionFtsQuery(query, projOpts);
      ftsRows = expr
        ? db.prepare('SELECT memory_id FROM memory_search_fts WHERE memory_search_fts MATCH ? ORDER BY bm25(memory_search_fts), memory_id LIMIT 200')
          .all(expr)
          .filter((row) => allowed.has(row.memory_id))
        : [];
      const qTokens = uniqueQueryTerms(query, projOpts);
      const projRows = db.prepare('SELECT memory_id, unique_tokens FROM search_projection').all()
        .filter((row) => allowed.has(row.memory_id));
      const docsWithTokens = projRows.map((row) => ({
        memory_id: row.memory_id,
        tokenSet: new Set(JSON.parse(row.unique_tokens)),
      }));
      keywordRows = rankByTokenIdf(qTokens, docsWithTokens);
    } else {
      const expr = ftsExpression(query);
      ftsRows = expr
        ? db.prepare('SELECT memory_id FROM memory_fts WHERE memory_fts MATCH ? ORDER BY bm25(memory_fts), memory_id LIMIT 200')
          .all(expr)
          .filter((row) => allowed.has(row.memory_id))
        : [];
      const terms = queryTerms(query).map((term) => term.toLocaleLowerCase());
      keywordRows = filtered
        .filter((row) => {
          const hay = `${row.title}\n${row.body}`.toLocaleLowerCase();
          return terms.some((term) => hay.includes(term));
        })
        .sort((a, b) => a.memory_id.localeCompare(b.memory_id))
        .map((row) => ({ memory_id: row.memory_id }));
    }

    matchedPoolCandidates = new Set([
      ...ftsRows.map((row) => row.memory_id),
      ...keywordRows.map((row) => row.memory_id),
    ]).size;
    fused = fuseRanks(ftsRows, keywordRows, Math.min(topK, FTS_POOL_LIMIT));
  } finally {
    db.close();
  }

  const hasSourceStoresMap = Boolean(
    sourceStores && typeof sourceStores === 'object' && Object.keys(sourceStores).length > 0,
  );
  const resolveSourceStore = (repoId) => (
    hasSourceStoresMap
      ? (Object.hasOwn(sourceStores, repoId) ? sourceStores[repoId] : null)
      : (sourceStore ?? null)
  );
  const pendingStateCache = verifyCitations ? new Map() : null;
  const getPendingState = async (storePath) => {
    const key = storePath ?? '__null__';
    if (!pendingStateCache.has(key)) {
      pendingStateCache.set(key, await readPendingCommitState(storePath));
    }
    return pendingStateCache.get(key);
  };
  const casReadCache = verifyCitations ? new Map() : null;
  const items = [];
  let usedBytes = 0;
  let truncatedByBudget = false;

  for (const candidate of fused) {
    const row = allowed.get(candidate.memory_id);
    if (!row) continue;
    const summarySlice = truncateUtf8(sanitizeSearchText(row.body), maxSummaryBytes);
    const titleSlice = truncateUtf8(sanitizeSearchText(row.title), 120);
    const baseItem = {
      memory_id: row.memory_id,
      repo_id: row.repo_id,
      scope: row.scope,
      kind: row.kind,
      rank: candidate.rank,
      score: candidate.score,
      channels: candidate.channels,
      title: titleSlice.text,
      summary: summarySlice.text,
      summary_bytes: summarySlice.bytes,
      summary_truncated: summarySlice.truncated,
      body_bytes: Buffer.byteLength(row.body, 'utf8'),
      source_status: 'unknown',
      freshness: 'unknown',
      citations: [],
    };
    const baseBytes = Buffer.byteLength(JSON.stringify(baseItem), 'utf8');
    if (usedBytes + baseBytes > maxTotalBytes) {
      truncatedByBudget = true;
      break;
    }

    let finalItem = baseItem;
    if (verifyCitations) {
      const effectiveSourceStore = resolveSourceStore(row.repo_id);
      const pendingState = await getPendingState(effectiveSourceStore);
      const pendingCommit = pendingCommitAffects({ pending: pendingState.rows, row });
      if (pendingCommit) degraded.push('pending-commit');
      const refs = JSON.parse(row.source_refs || '[]');
      const weakRefs = refs.filter((ref) => sourceRefKind(ref) === 'weak');
      if (weakRefs.length) degraded.push('weak-ref-unverified');
      const rawObjectHashes = JSON.parse(row.object_hashes || '[]');
      const objectHashes = weakRefs.length
        ? rawObjectHashes.filter((hash) => refs.some((ref) => sourceRefKind(ref) === 'strong' && ref.object_hash === hash))
        : rawObjectHashes;
      let casVerified = Boolean(effectiveSourceStore) && objectHashes.length > 0;
      if (!effectiveSourceStore) degraded.push('source-store-unbound');
      else if (objectHashes.length === 0) degraded.push('missing-evidence-ref');
      else {
        for (const hash of objectHashes) {
          const cas = await readCasObject({ sourceStore: effectiveSourceStore, hash, cache: casReadCache });
          if (cas.status !== 'ok') {
            degraded.push(cas.reason);
            casVerified = false;
            continue;
          }
          const expected = hash.startsWith('sha256:') ? hash : `sha256:${hash}`;
          if (cas.sha256 !== expected) {
            degraded.push('tampered-object');
            casVerified = false;
          }
        }
      }
      const proofs = await Promise.all(refs.map((ref) => verifySourceRef({
        repoPath: memoryRepos[row.repo_id],
        sourceStore: effectiveSourceStore,
        ref,
        readOnly: true,
        casReadCache,
      })));
      const sourceCommitBound = proofs.length > 0 && proofs.every((proof) => proof.status === 'verified');
      if (!sourceCommitBound) {
        degraded.push(...(proofs.length
          ? proofs.map((p) => (p.pending_recovery ? 'segment-pending-recovery' : p.reason)).filter(Boolean)
          : ['missing-evidence-ref']));
      }
      const sourceStatus = row.source_status === 'verified' && casVerified && sourceCommitBound ? 'verified' : 'unknown';
      const citations = sourceStatus === 'verified' ? refs.map(toStrongCitation).filter(Boolean) : [];
      const repoVersion = repoCommits[row.repo_id];
      const freshness = pendingCommit || !repoVersion ? 'unknown' : repoVersion === row.repo_commit ? 'current' : 'stale';
      finalItem = { ...baseItem, source_status: sourceStatus, freshness, citations };
    }

    const itemBytes = Buffer.byteLength(JSON.stringify(finalItem), 'utf8');
    if (usedBytes + itemBytes > maxTotalBytes) {
      truncatedByBudget = true;
      break;
    }
    usedBytes += itemBytes;
    items.push(finalItem);
  }

  return {
    schema_version: 1,
    status: 'ok',
    recall_mode: effectiveMode,
    index_revision,
    items,
    bytes: usedBytes,
    matched_pool_candidates: matchedPoolCandidates,
    fts_pool_limit: FTS_POOL_LIMIT,
    returned_candidates: fused.length,
    budget_mode: 'first-fit-break',
    truncated_by_budget: truncatedByBudget,
    degraded: [...new Set(degraded)],
  };
}
