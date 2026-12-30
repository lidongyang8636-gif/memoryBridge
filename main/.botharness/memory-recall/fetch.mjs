import { openIndex } from './index.mjs';
import { ftsExpression, fuseRanks, queryTerms, rankByTokenIdf } from './rank.mjs';
import { buildProjectionFtsQuery, uniqueQueryTerms } from './tokenize.mjs';
import { searchEvidence } from './evidence.mjs';
import { evaluateNoMatch, extractBackbone, NO_MATCH_POLICY } from './nomatch.mjs';
import { readCasObject, verifySourceRef } from '../memory-capture/proof.mjs';
import { sourceRefKind } from '../memory-capture/unit.mjs';
import { pendingCommitAffects, readPendingCommitState } from '../memory-capture/pending.mjs';
import { retrievalEngineForPlan } from './retrieval-engine.mjs';
import { createScopedRelationLookup } from './relations.mjs';
import { orderConflictingHits } from '../memory-forest/policy.mjs';

const CHANNELS = new Set(['bm25', 'keyword', 'rrf']);
const fullCommit = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);

async function objectStatus(sourceStore, hashes, casReadCache) {
  if (!sourceStore) return { status: 'unknown', degraded: ['source-store-unbound'] };
  if (!Array.isArray(hashes) || hashes.length === 0) return { status: 'unknown', degraded: ['missing-evidence-ref'] };
  const degraded = [];
  let status = 'verified';
  for (const hash of hashes) {
    const cas = await readCasObject({ sourceStore, hash, cache: casReadCache });
    if (cas.status !== 'ok') {
      degraded.push(cas.reason);
      status = 'unknown';
      continue;
    }
    const expected = hash.startsWith('sha256:') ? hash : `sha256:${hash}`;
    if (cas.sha256 !== expected) {
      degraded.push('tampered-object');
      status = 'unknown';
    }
  }
  return { status, degraded };
}

function withinTime(value, range) {
  if (!range) return true;
  if (range.from && Date.parse(value) < Date.parse(range.from)) return false;
  if (range.to && Date.parse(value) > Date.parse(range.to)) return false;
  return true;
}

export async function fetchRecall({
  plan,
  dbPath,
  sourceStore,
  sourceStores = {},
  memoryRepos = {},
  repoPrecedence = null,
  repoConflictPolicies = null,
  indexedForestRevisionOverride = undefined,
}) {
  const {
    db,
    index_revision,
    projection,
    forest_revision: indexedForestRevision,
    forest_repo_commits: indexedForestRepoCommits,
    forest_repo_policies: indexedForestRepoPolicies,
  } = openIndex(dbPath);
  try {
    const isV2 = plan.recall_mode === 'v2-projection';
    const retrieval_engine = retrievalEngineForPlan(plan, isV2 ? projection : null);
    const hasSourceStoresMap = Boolean(
      sourceStores && typeof sourceStores === 'object' && Object.keys(sourceStores).length > 0,
    );
    const resolveSourceStore = (repoId) => (
      hasSourceStoresMap
        ? (Object.hasOwn(sourceStores, repoId) ? sourceStores[repoId] : null)
        : (sourceStore ?? null)
    );
    const pendingStateCache = new Map();
    const getPendingState = async (storePath) => {
      const key = storePath ?? '__null__';
      if (!pendingStateCache.has(key)) {
        pendingStateCache.set(key, await readPendingCommitState(storePath));
      }
      return pendingStateCache.get(key);
    };
    const degraded = [];
    const indexBound = plan.index_revision === index_revision;
    const reposBound = plan.scope.repo_ids.every(repoId => fullCommit(plan.repo_commits[repoId]));
    let forestBound = true;
    let boundForestRevision = plan.forest_revision ?? null;
    if (plan.forest_revision) {
      if (indexedForestRevisionOverride !== undefined) {
        forestBound = indexedForestRevisionOverride !== null
          && indexedForestRevisionOverride === plan.forest_revision;
        if (!forestBound) {
          degraded.push('forest-index-stale');
        }
        boundForestRevision = indexedForestRevisionOverride;
      } else {
        const forestCommitsMatch = Boolean(
          indexedForestRepoCommits
          && plan.scope.repo_ids.every((id) => indexedForestRepoCommits[id] === plan.repo_commits[id]),
        );
        const forestPolicyMatch = Boolean(
          indexedForestRepoPolicies
          && plan.scope.repo_ids.every((id) => (
            Object.hasOwn(indexedForestRepoPolicies, id)
            && (!repoPrecedence || indexedForestRepoPolicies[id]?.precedence === repoPrecedence[id])
            && (!repoConflictPolicies || indexedForestRepoPolicies[id]?.conflict_policy === repoConflictPolicies[id])
          )),
        );
        forestBound = forestCommitsMatch && forestPolicyMatch;
        if (!forestBound) {
          degraded.push('forest-index-stale');
        }
        boundForestRevision = forestBound ? plan.forest_revision : null;
      }
    }
    const versionBound = indexBound && reposBound && forestBound;
    const versionBoundObj = {
      ...(plan.forest_revision ? { forest_revision: boundForestRevision } : {}),
      index_revision,
      repo_commits: plan.repo_commits,
      bound: versionBound,
    };
    if (!indexBound || !reposBound) degraded.push('version-drift');
    if (!reposBound) degraded.push('repo-version-unbound');
    if (plan.top_k === 0) {
      return {
        schema_version: 1,
        plan_id: plan.plan_id,
        index_revision,
        version_bound: versionBoundObj,
        retrieval_engine,
        degraded: degraded.map(reason => ({ channel: 'recall', reason })),
        channels_used: [],
        created_at: new Date().toISOString(),
        source_status: 'unknown',
        hits: [],
        items: [],
      };
    }

    const noMatchPolicy = plan.no_match ?? NO_MATCH_POLICY;
    if (isV2 && (!projection || projection.version !== 'projection-v2')) {
      return {
        schema_version: 1,
        plan_id: plan.plan_id,
        index_revision,
        version_bound: versionBoundObj,
        retrieval_engine,
        degraded: [...new Set([...degraded, 'projection-index-missing'])].map((reason) => ({ channel: 'recall', reason })),
        channels_used: [],
        channels_requested: Array.isArray(plan.channels) ? plan.channels : ['units'],
        evidence_used: false,
        evidence_stats: null,
        created_at: new Date().toISOString(),
        source_status: 'unknown',
        hits: [],
        items: [],
        no_match: { matched: false, reason: 'projection-index-missing', policy: noMatchPolicy, backbone: [] },
      };
    }
    if (isV2 && projection.icu && projection.icu !== process.versions.icu) {
      degraded.push('tokenizer-icu-drift');
    }

    const repoPlaceholders = plan.scope.repo_ids.map(() => '?').join(', ');
    const scopes = plan.scope.scopes ?? [];
    const scopeClause = scopes.length > 0
      ? ` AND scope IN (${scopes.map(() => '?').join(', ')})`
      : '';
    const kindClause = plan.scope.kinds.length > 0
      ? ` AND kind IN (${plan.scope.kinds.map(() => '?').join(', ')})`
      : '';
    const filterSql = `SELECT * FROM metadata WHERE repo_id IN (${repoPlaceholders})${scopeClause}${kindClause}`;
    const filterArgs = [...plan.scope.repo_ids, ...scopes, ...plan.scope.kinds];
    const filtered = db.prepare(filterSql).all(...filterArgs)
      .filter((row) => withinTime(row.recorded_at, plan.scope.time_range))
      .filter((row) => {
        if (plan.scope.session_ids.length === 0) return true;
        const sessions = JSON.parse(row.session_ids);
        return sessions.some((session) => plan.scope.session_ids.includes(session));
      });
    const allowed = new Map(filtered.map((row) => [row.memory_id, row]));

    let ftsRows;
    let keywordRows;
    let terms;
    let tokenSetById = null;
    if (isV2) {
      const projOpts = { mode: projection.mode, stopwordProfile: projection.stopwordProfile };
      const expression = buildProjectionFtsQuery(plan.query, projOpts);
      ftsRows = expression
        ? db.prepare('SELECT memory_id FROM memory_search_fts WHERE memory_search_fts MATCH ? ORDER BY bm25(memory_search_fts), memory_id LIMIT 200')
          .all(expression)
          .filter((row) => allowed.has(row.memory_id))
        : [];
      terms = uniqueQueryTerms(plan.query, projOpts);
      const projRows = db.prepare('SELECT memory_id, unique_tokens FROM search_projection').all()
        .filter((row) => allowed.has(row.memory_id));
      tokenSetById = new Map();
      const docsWithTokens = projRows.map((row) => {
        const tokenSet = new Set(JSON.parse(row.unique_tokens));
        tokenSetById.set(row.memory_id, tokenSet);
        return { memory_id: row.memory_id, tokenSet };
      });
      keywordRows = rankByTokenIdf(terms, docsWithTokens);
    } else {
      const expression = ftsExpression(plan.query);
      ftsRows = expression
        ? db.prepare('SELECT memory_id FROM memory_fts WHERE memory_fts MATCH ? ORDER BY bm25(memory_fts), memory_id LIMIT 200')
          .all(expression)
          .filter((row) => allowed.has(row.memory_id))
        : [];
      terms = queryTerms(plan.query).map((term) => term.toLocaleLowerCase());
      keywordRows = filtered
        .filter((row) => {
          const haystack = `${row.title}\n${row.body}`.toLocaleLowerCase();
          return terms.some((term) => haystack.includes(term));
        })
        .sort((a, b) => a.memory_id.localeCompare(b.memory_id))
        .map((row) => ({ memory_id: row.memory_id }));
    }

    const poolLimit = repoPrecedence && plan.top_k > 0
      ? Math.min(Math.max(plan.top_k * 3, plan.top_k + 10), 200)
      : Math.min(plan.top_k, 200);
    const fused = fuseRanks(ftsRows, keywordRows, poolLimit);

    // ── no-match 裁决（R-a 绝对阈值 / R-b 次名比 / R-c 主干词）──
    // v1 默认启用硬门；v2-projection 默认仅挂 diagnostic 诊断信息，保留全部 Top-K 候选。
    const backbone = extractBackbone(plan.query);
    const candidateMeta = fused.map((c) => {
      const row = allowed.get(c.memory_id);
      if (!row) return null;
      const matchedTerms = tokenSetById
        ? terms.filter((t) => tokenSetById.get(c.memory_id)?.has(t))
        : terms.filter((t) => `${row.title}\n${row.body}`.toLocaleLowerCase().includes(t));
      return {
        memory_id: c.memory_id, score: c.score, rank: c.rank, why: c.why,
        channels: c.channels, channelRanks: c.channelRanks,
        matchedTerms,
      };
    }).filter(Boolean);
    const gate = evaluateNoMatch(candidateMeta, backbone, noMatchPolicy);
    const diagnosticGate = isV2
      ? evaluateNoMatch(candidateMeta, backbone, { ...noMatchPolicy, enabled: true })
      : null;
    const diagnosticInfo = diagnosticGate
      ? {
        would_have_matched: diagnosticGate.matched,
        reason: diagnosticGate.reason,
        topScore: diagnosticGate.topScore ?? null,
        ratio: diagnosticGate.ratio ?? null,
        comparable_to_v1_gate: false,
      }
      : undefined;
    if (!gate.matched) {
      const noMatchOut = { matched: false, reason: gate.reason, policy: noMatchPolicy, backbone };
      if (isV2) {
        noMatchOut.gate_enabled = true;
        noMatchOut.diagnostic = diagnosticInfo;
      }
      return {
        schema_version: 1,
        plan_id: plan.plan_id,
        index_revision,
        version_bound: versionBoundObj,
        retrieval_engine,
        degraded: [...new Set([...degraded, 'no-match'])].map((reason) => ({ channel: 'recall', reason })),
        channels_used: [],
        channels_requested: Array.isArray(plan.channels) ? plan.channels : ['units'],
        evidence_used: false,
        evidence_stats: null,
        created_at: new Date().toISOString(),
        source_status: 'unknown',
        hits: [],
        items: [],
        no_match: noMatchOut,
      };
    }
    const qualifiedIds = new Set(gate.qualified.map((q) => q.memory_id));

    const relLookup = createScopedRelationLookup(db, plan.scope);
    const qualifiedPool = [];
    for (const candidate of fused) {
      if (!qualifiedIds.has(candidate.memory_id)) continue;
      const row = allowed.get(candidate.memory_id);
      if (!row) continue;
      const rel = relLookup.lookup(row.memory_id);
      qualifiedPool.push({
        memory_id: row.memory_id,
        repo_id: row.repo_id,
        contradicts: rel.contradicts,
        candidate,
        row,
        rel,
      });
    }
    const orderedPool = (repoPrecedence && qualifiedPool.some((item) => item.contradicts.length > 0))
      ? orderConflictingHits(qualifiedPool, repoPrecedence)
      : qualifiedPool;
    const selectedPool = orderedPool.slice(0, Math.min(plan.top_k, 200));

    const hits = [];
    const casReadCache = new Map();
    let usedBytes = 0;
    for (const { candidate, row, rel } of selectedPool) {
      const bodyBytes = Buffer.byteLength(row.body);
      if (usedBytes + bodyBytes > plan.budget_bytes) {
        degraded.push('budget-truncated');
        continue;
      }
      const refs = JSON.parse(row.source_refs || '[]');
      const effectiveSourceStore = resolveSourceStore(row.repo_id);
      const pendingState = await getPendingState(effectiveSourceStore);
      const pendingCommit = pendingCommitAffects({ pending: pendingState.rows, row });
      if (pendingCommit) degraded.push('pending-commit');
      const weakRefs = refs.filter((ref) => sourceRefKind(ref) === 'weak');
      const rawObjectHashes = JSON.parse(row.object_hashes || '[]');
      // Weak event hashes are provenance hints, never CAS object hashes. If a
      // mixed experimental row carries object_hashes, retain only hashes tied
      // to explicit strong refs for the CAS check.
      const objectHashes = weakRefs.length
        ? rawObjectHashes.filter((hash) => refs.some((ref) => sourceRefKind(ref) === 'strong' && ref.object_hash === hash))
        : rawObjectHashes;
      if (weakRefs.length) degraded.push('weak-ref-unverified');
      const source = await objectStatus(effectiveSourceStore, objectHashes, casReadCache);
      degraded.push(...source.degraded);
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
      const repoVersion = plan.repo_commits[row.repo_id];
      const fresh = repoVersion === row.repo_commit;
      if (!repoVersion) degraded.push('repo-version-unbound');
      else if (!fresh) degraded.push('repo-version-drift');
      usedBytes += bodyBytes;
      hits.push({
        memory_id: row.memory_id,
        repo_id: row.repo_id,
        scope: row.scope,
        kind: row.kind,
        title: row.title,
        body: row.body,
        rank: candidate.rank,
        score: candidate.score,
        why: candidate.why,
        channels: candidate.channels,
        channel_ranks: candidate.channelRanks,
        source_status: row.source_status === 'verified' && source.status === 'verified'
          && sourceCommitBound
          ? 'verified' : 'unknown',
        freshness: pendingCommit || !repoVersion || !versionBound ? 'unknown' : fresh ? 'current' : 'stale',
        relation_status: rel.relation_status,
        ...(rel.supersedes.length > 0 ? { supersedes: rel.supersedes } : {}),
        ...(rel.superseded_by.length > 0 ? { superseded_by: rel.superseded_by } : {}),
        ...(rel.superseded_outside_filter ? { superseded_outside_filter: true } : {}),
        ...(rel.contradicts.length > 0 ? { contradicts: rel.contradicts } : {}),
        ...(rel.contradicted_outside_filter ? { contradicted_outside_filter: true } : {}),
        ...(repoPrecedence && Number.isFinite(repoPrecedence[row.repo_id]) ? { precedence: repoPrecedence[row.repo_id] } : {}),
        ...(repoConflictPolicies?.[row.repo_id] ? { conflict_policy: repoConflictPolicies[row.repo_id] } : {}),
        repo_commit: row.repo_commit,
        evidence_refs: JSON.parse(row.object_hashes),
        source_refs: refs,
      });
    }
    const orderedHits = (repoPrecedence && hits.some((h) => Array.isArray(h.contradicts) && h.contradicts.length > 0))
      ? orderConflictingHits(hits, repoPrecedence)
      : hits;
    const channels = [...new Set(orderedHits.flatMap(hit => hit.channels))]
      .filter(channel => CHANNELS.has(channel));
    if (channels.length > 1) channels.push('rrf');
    const items = orderedHits.map((hit) => ({
      capture_id: hit.source_refs[0]?.capture_id ?? 'unknown',
      memory_id: hit.memory_id,
      score: hit.score,
      snippet: hit.body.slice(0, 2048),
      source_status: hit.source_status,
      freshness: hit.freshness,
      relation_status: hit.relation_status,
      evidence_ref: hit.source_status === 'verified' ? hit.source_refs[0] ?? null : null,
    }));

    // ② evidence 通道（默认关闭；仅当 plan.channels 显式包含 'evidence'）
    // 受同一 no-match 约束：unit 已判 match，evidence 命中还须覆盖全部主干词，才计入。
    const coversTerm = (list, bt) => (list ?? []).some((t) => {
      const lt = String(t).toLowerCase(); const b = String(bt).toLowerCase();
      return lt === b || lt.includes(b) || b.includes(lt);
    });
    let evidenceHits = [];
    let evidenceStats = null;
    if (Array.isArray(plan.channels) && plan.channels.includes('evidence')) {
      const evidence = await searchEvidence({ sourceStore, query: plan.query, topK: plan.top_k });
      evidenceHits = evidence.hits.filter((h) => backbone.every((bt) => coversTerm(h.matched_terms, bt)));
      evidenceStats = evidence.stats ?? null;
      degraded.push(...evidence.degraded);
    }
    // 生产语义：unit（已提交记忆）优先，evidence（未验证底座）在后；预算不足时 evidence 先被截断。
    // units-only 模式顺序与历史完全一致。
    const allHits = [...orderedHits, ...evidenceHits];
    if (allHits.length === 0) degraded.push('no-match');
    const noMatchOut = isV2 && !noMatchPolicy.enabled
      ? {
        matched: fused.length > 0,
        gate_enabled: false,
        reason: fused.length > 0 ? null : 'no-hits',
        topScore: fused[0]?.score ?? null,
        candidateCount: fused.length,
        policy: noMatchPolicy,
        backbone,
        diagnostic: diagnosticInfo,
      }
      : {
        matched: true,
        topScore: gate.topScore,
        candidateCount: gate.candidateCount,
        policy: noMatchPolicy,
        backbone,
        ...(isV2 ? { gate_enabled: true, diagnostic: diagnosticInfo } : {}),
      };
    return {
      schema_version: 1,
      plan_id: plan.plan_id,
      index_revision,
      version_bound: versionBoundObj,
      retrieval_engine,
      degraded: [...new Set(degraded)].map(reason => ({ channel: 'recall', reason })),
      channels_used: channels,
      channels_requested: Array.isArray(plan.channels) ? plan.channels : ['units'],
      evidence_used: evidenceHits.length > 0,
      evidence_stats: evidenceStats,
      created_at: new Date().toISOString(),
      source_status: allHits.length === 0 ? 'unknown' : allHits.every((hit) => hit.source_status === 'verified') ? 'verified' : 'unknown',
      hits: allHits,
      items,
      no_match: noMatchOut,
    };
  } finally {
    db.close();
  }
}
