import { appendFileSync, existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { readCapturedEvents } from '../memory-capture/capture.mjs';
import { readCasObject } from '../memory-capture/proof.mjs';
import { readRepoHead } from '../memory-forest/index.mjs';
import { loadForestManifest } from '../memory-forest/manifest.mjs';
import { authorizeForestWrite } from '../memory-forest/policy.mjs';
import { prepareForestRecallContext } from '../memory-forest/service.mjs';
import { createProposalQueue } from '../memory-maintenance/proposal.mjs';
import { memoryRevision } from '../memory-maintenance/verify.mjs';
import { expandUnit, readSourceByPointer, searchUnits } from '../memory-recall/expand.mjs';
import { openIndex } from '../memory-recall/index.mjs';
import {
  presentMemoryExpandUnitMeta,
  presentMemoryProposeMeta,
  presentMemoryReadSourceMeta,
  presentMemorySearchMeta,
  renderMemoryExpandUnit,
  renderMemoryPropose,
  renderMemoryReadSource,
  renderMemorySearch,
} from './render.mjs';
import {
  MEMORY_EXPAND_UNIT_OUTPUT_SCHEMA,
  MEMORY_EXPAND_UNIT_PARAMETERS_SCHEMA,
  MEMORY_PROPOSE_OUTPUT_SCHEMA,
  MEMORY_PROPOSE_PARAMETERS_SCHEMA,
  MEMORY_READ_SOURCE_OUTPUT_SCHEMA,
  MEMORY_READ_SOURCE_PARAMETERS_SCHEMA,
  MEMORY_SEARCH_OUTPUT_SCHEMA,
  MEMORY_SEARCH_PARAMETERS_SCHEMA,
  TOOL_NAMES,
  validateMemoryExpandUnitArgs,
  validateMemoryProposeArgs,
  validateMemoryReadSourceArgs,
  validateMemorySearchArgs,
} from './schemas.mjs';

const FULL_COMMIT_RE = /^[a-f0-9]{40}$/;

const PLATFORM_CAPS = Object.freeze({
  maxSearchTopK: 50,
  maxSearchSummaryBytes: 1000,
  maxSearchTotalBytes: 8000,
  maxExpandBytes: 16000,
  maxSourceBytes: 16000,
  maxProposalContentBytes: 8192,
  maxPendingProposals: 1000,
});

function isSameOrInsidePath(candidatePath, baseDir) {
  const normCandidate = path.resolve(candidatePath).toLowerCase();
  const normBase = path.resolve(baseDir).toLowerCase();
  if (normCandidate === normBase) return true;
  const rel = path.relative(normBase, normCandidate);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

function assertProposalDbIsolatedFromPaths(proposalDbPath, { dbPath, forbiddenDirs = [] }) {
  if (path.resolve(proposalDbPath).toLowerCase() === path.resolve(dbPath).toLowerCase()) {
    throw new TypeError('memory-bridge-tools config.proposalDbPath must be distinct from config.dbPath');
  }
  for (const dir of forbiddenDirs) {
    if (dir && isSameOrInsidePath(proposalDbPath, dir)) {
      throw new TypeError(`memory-bridge-tools config.proposalDbPath must be outside repository and source-store directories (${dir})`);
    }
  }
}

function assertPositiveIntWithin(value, field, max, defaultValue) {
  const effective = value === undefined ? defaultValue : value;
  if (typeof effective !== 'number' || !Number.isSafeInteger(effective) || effective < 0 || effective > max) {
    throw new TypeError(`memory-bridge-tools config.${field} must be an integer between 0 and ${max}`);
  }
  return effective;
}

function assertNonEmptyStringConfig(value, field) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new TypeError(`memory-bridge-tools config.${field} must be a non-empty string`);
  }
  return value;
}

function normalizeOptionalStringArray(value, field) {
  if (value === undefined || value === null) return null;
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string' || item.trim().length === 0)) {
    throw new TypeError(`memory-bridge-tools config.${field} must be an array of non-empty strings or null`);
  }
  return [...new Set(value.map((item) => item.trim()))];
}

function normalizeSingleRepoScope(config) {
  const raw = config.scope;
  if (raw === undefined || raw === null) {
    return { repo_ids: [config.repoId], scopes: [], kinds: [], session_ids: [], time_range: null };
  }
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TypeError('memory-bridge-tools config.scope must be an object');
  }
  let repoIds;
  if (raw.repo_ids === undefined) {
    repoIds = [config.repoId];
  } else {
    if (!Array.isArray(raw.repo_ids) || raw.repo_ids.length === 0 || raw.repo_ids.some((id) => typeof id !== 'string' || id.trim().length === 0)) {
      throw new TypeError('memory-bridge-tools single-repo mode config.scope.repo_ids must match [config.repoId]');
    }
    const deduped = [...new Set(raw.repo_ids.map((id) => id.trim()))];
    if (deduped.length !== 1 || deduped[0] !== config.repoId) {
      throw new TypeError('memory-bridge-tools single-repo mode config.scope.repo_ids must match [config.repoId]');
    }
    repoIds = [config.repoId];
  }
  return {
    repo_ids: repoIds,
    scopes: normalizeOptionalStringArray(raw.scopes, 'scope.scopes') ?? [],
    kinds: normalizeOptionalStringArray(raw.kinds, 'scope.kinds') ?? [],
    session_ids: normalizeOptionalStringArray(raw.session_ids, 'scope.session_ids') ?? [],
    time_range: raw.time_range ?? null,
  };
}

export function normalizeMemoryToolsConfig(config) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw new TypeError('memory-bridge-tools config must be an object');
  }
  const isForestMode = config.forestManifestPath !== undefined && config.forestManifestPath !== null;
  const dbPath = assertNonEmptyStringConfig(config.dbPath, 'dbPath');

  let modeFields;
  if (isForestMode) {
    for (const singleField of ['sourceStore', 'repoId', 'repoPath', 'repoCommit', 'scope']) {
      if (config[singleField] !== undefined && config[singleField] !== null) {
        throw new TypeError(`memory-bridge-tools forest mode cannot be combined with single-repo config.${singleField}`);
      }
    }
    modeFields = {
      isForestMode: true,
      forestManifestPath: assertNonEmptyStringConfig(config.forestManifestPath, 'forestManifestPath'),
      actor: assertNonEmptyStringConfig(config.actor, 'actor'),
      requestedRepoIds: normalizeOptionalStringArray(config.requestedRepoIds, 'requestedRepoIds'),
      requestedScopes: normalizeOptionalStringArray(config.requestedScopes, 'requestedScopes'),
      sourceStore: null,
      repoId: null,
      repoPath: null,
      repoCommit: null,
      scope: null,
    };
  } else {
    for (const forestField of ['requestedRepoIds', 'requestedScopes']) {
      if (config[forestField] !== undefined && config[forestField] !== null) {
        throw new TypeError(`memory-bridge-tools single-repo mode cannot be combined with forest config.${forestField}`);
      }
    }
    const sourceStore = assertNonEmptyStringConfig(config.sourceStore, 'sourceStore');
    const repoId = assertNonEmptyStringConfig(config.repoId, 'repoId');
    const repoPath = assertNonEmptyStringConfig(config.repoPath, 'repoPath');
    const repoCommit = assertNonEmptyStringConfig(config.repoCommit, 'repoCommit');
    if (!FULL_COMMIT_RE.test(repoCommit)) {
      throw new TypeError('memory-bridge-tools config.repoCommit must be a 40-hex commit');
    }
    modeFields = {
      isForestMode: false,
      forestManifestPath: null,
      actor: typeof config.actor === 'string' && config.actor.trim().length > 0 ? config.actor.trim() : null,
      requestedRepoIds: null,
      requestedScopes: null,
      sourceStore,
      repoId,
      repoPath,
      repoCommit,
      scope: normalizeSingleRepoScope({ ...config, repoId }),
    };
  }

  const maxSearchTopK = assertPositiveIntWithin(config.maxSearchTopK, 'maxSearchTopK', PLATFORM_CAPS.maxSearchTopK, 20);
  const maxSearchSummaryBytes = assertPositiveIntWithin(config.maxSearchSummaryBytes, 'maxSearchSummaryBytes', PLATFORM_CAPS.maxSearchSummaryBytes, 240);
  const maxSearchTotalBytes = assertPositiveIntWithin(config.maxSearchTotalBytes, 'maxSearchTotalBytes', PLATFORM_CAPS.maxSearchTotalBytes, 2400);
  const maxExpandBytes = assertPositiveIntWithin(config.maxExpandBytes, 'maxExpandBytes', PLATFORM_CAPS.maxExpandBytes, 4000);
  const maxSourceBytes = assertPositiveIntWithin(config.maxSourceBytes, 'maxSourceBytes', PLATFORM_CAPS.maxSourceBytes, 4000);

  const allowVerifyCitations = config.allowVerifyCitations ?? true;
  if (typeof allowVerifyCitations !== 'boolean') {
    throw new TypeError('memory-bridge-tools config.allowVerifyCitations must be a boolean');
  }
  const defaultVerifyCitations = config.defaultVerifyCitations ?? false;
  if (typeof defaultVerifyCitations !== 'boolean') {
    throw new TypeError('memory-bridge-tools config.defaultVerifyCitations must be a boolean');
  }
  if (!allowVerifyCitations && defaultVerifyCitations) {
    throw new TypeError('memory-bridge-tools config.defaultVerifyCitations cannot be true when allowVerifyCitations is false');
  }

  const recallMode = config.recallMode ?? 'v2-projection';
  if (recallMode !== 'auto' && recallMode !== 'v1' && recallMode !== 'v2-projection') {
    throw new TypeError(`memory-bridge-tools unsupported recallMode: ${recallMode}`);
  }

  const timeoutMs = config.timeoutMs ?? 15000;
  if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new TypeError('memory-bridge-tools config.timeoutMs must be a positive finite number');
  }

  const traceLogPath = config.traceLogPath ?? null;
  if (traceLogPath !== null && (typeof traceLogPath !== 'string' || traceLogPath.trim().length === 0)) {
    throw new TypeError('memory-bridge-tools config.traceLogPath must be a non-empty string or null');
  }

  const enableProposeTool = config.enableProposeTool ?? false;
  if (typeof enableProposeTool !== 'boolean') {
    throw new TypeError('memory-bridge-tools config.enableProposeTool must be a boolean');
  }
  if (modeFields.isForestMode && config.writable !== undefined && config.writable !== null) {
    throw new TypeError('memory-bridge-tools forest mode cannot be combined with single-repo config.writable');
  }
  const writable = modeFields.isForestMode ? false : (config.writable ?? false);
  if (typeof writable !== 'boolean') {
    throw new TypeError('memory-bridge-tools config.writable must be a boolean');
  }
  const proposalDbPath = config.proposalDbPath ?? null;
  if (proposalDbPath !== null && (typeof proposalDbPath !== 'string' || proposalDbPath.trim().length === 0)) {
    throw new TypeError('memory-bridge-tools config.proposalDbPath must be a non-empty string or null');
  }
  const maxProposalContentBytes = assertPositiveIntWithin(
    config.maxProposalContentBytes,
    'maxProposalContentBytes',
    PLATFORM_CAPS.maxProposalContentBytes,
    4000,
  );
  const maxPendingProposals = assertPositiveIntWithin(
    config.maxPendingProposals,
    'maxPendingProposals',
    PLATFORM_CAPS.maxPendingProposals,
    100,
  );
  if (enableProposeTool) {
    if (!proposalDbPath) {
      throw new TypeError('memory-bridge-tools config.proposalDbPath is required when enableProposeTool is true');
    }
    if (!modeFields.isForestMode && !writable) {
      throw new TypeError('memory-bridge-tools single-repo mode requires writable: true when enableProposeTool is true');
    }
    const forbiddenDirs = [];
    if (!modeFields.isForestMode) {
      forbiddenDirs.push(modeFields.repoPath, modeFields.sourceStore);
    } else if (existsSync(modeFields.forestManifestPath)) {
      const manifest = loadForestManifest(modeFields.forestManifestPath);
      for (const repo of manifest.repositories) {
        forbiddenDirs.push(repo.path, repo.source_store);
      }
    }
    assertProposalDbIsolatedFromPaths(proposalDbPath, { dbPath, forbiddenDirs });
  }

  return {
    ...modeFields,
    dbPath,
    maxSearchTopK,
    maxSearchSummaryBytes,
    maxSearchTotalBytes,
    maxExpandBytes,
    maxSourceBytes,
    allowVerifyCitations,
    defaultVerifyCitations,
    recallMode,
    timeoutMs,
    traceLogPath,
    enableProposeTool,
    proposalDbPath,
    writable,
    maxProposalContentBytes,
    maxPendingProposals,
  };
}

function createAbortError() {
  const err = new Error('memory tool execution aborted');
  err.name = 'AbortError';
  return err;
}

function throwIfAborted(signal) {
  if (signal?.aborted) {
    throw createAbortError();
  }
}

function uniqueStrings(list) {
  return [...new Set((list ?? []).filter((item) => typeof item === 'string' && item.length > 0))];
}

function normalizeCitation(c) {
  return {
    pointer_id: c.pointer_id,
    asset_id: c.asset_id,
    object_hash: c.object_hash,
    locator: c.locator,
    repo_commit: c.repo_commit,
    manifest_path: c.manifest_path,
    capture_id: c.capture_id ?? null,
    segment_hash: c.segment_hash ?? null,
  };
}

function writeTraceEntry(traceLogPath, entry) {
  if (!traceLogPath) return;
  mkdirSync(path.dirname(traceLogPath), { recursive: true });
  appendFileSync(traceLogPath, `${JSON.stringify(entry)}\n`, 'utf8');
}

function resolveRuntimeContext(cfg) {
  if (!cfg.isForestMode) {
    if (cfg.scope.repo_ids.length !== 1 || cfg.scope.repo_ids[0] !== cfg.repoId) {
      throw new TypeError('memory-bridge-tools single-repo mode config.scope.repo_ids must match [config.repoId]');
    }
    return {
      status: 'ok',
      actor: cfg.actor,
      scope: {
        repo_ids: [cfg.repoId],
        scopes: [...cfg.scope.scopes],
        kinds: [...cfg.scope.kinds],
        session_ids: [...cfg.scope.session_ids],
        time_range: cfg.scope.time_range,
      },
      dbPath: cfg.dbPath,
      sourceStore: cfg.sourceStore,
      sourceStores: {},
      memoryRepos: { [cfg.repoId]: cfg.repoPath },
      repoCommits: { [cfg.repoId]: cfg.repoCommit },
      authorizedRepoIds: [...cfg.scope.repo_ids],
      indexRevision: null,
      forestRevision: null,
      indexStale: false,
    };
  }
  const manifest = loadForestManifest(cfg.forestManifestPath);
  const forestCtx = prepareForestRecallContext({
    manifest,
    actor: cfg.actor,
    requestedRepoIds: cfg.requestedRepoIds,
    requestedScopes: cfg.requestedScopes,
    dbPath: cfg.dbPath,
  });
  if (forestCtx.status !== 'ok') {
    return {
      status: 'denied',
      actor: cfg.actor,
      authorizedRepoIds: [],
      indexRevision: null,
      forestRevision: null,
      indexStale: false,
    };
  }
  const indexStale = forestCtx.indexed_forest_revision === null
    || forestCtx.indexed_forest_revision !== forestCtx.live_forest_revision;
  return {
    status: 'ok',
    actor: cfg.actor,
    scope: {
      repo_ids: [...forestCtx.scope.repo_ids],
      scopes: [...forestCtx.scope.scopes],
      kinds: [],
      session_ids: [],
      time_range: null,
    },
    dbPath: cfg.dbPath,
    sourceStore: null,
    sourceStores: forestCtx.source_stores,
    memoryRepos: forestCtx.memory_repos,
    repoCommits: forestCtx.repo_commits,
    authorizedRepoIds: [...forestCtx.allowed_repo_ids],
    indexRevision: forestCtx.index_revision ?? null,
    forestRevision: forestCtx.indexed_forest_revision,
    indexStale,
  };
}

function makeDeniedSearchResult(ctx, degraded) {
  return {
    schema_version: 1,
    status: 'denied',
    recall_mode: null,
    index_revision: ctx.indexRevision ?? null,
    forest_revision: ctx.forestRevision ?? null,
    index_stale: Boolean(ctx.indexStale),
    authorized_repo_ids: [],
    items: [],
    bytes: 0,
    matched_pool_candidates: 0,
    fts_pool_limit: 200,
    returned_candidates: 0,
    budget_mode: 'first-fit-break',
    truncated_by_budget: false,
    degraded: uniqueStrings(degraded),
  };
}

function makeEmptyExpandResult(memoryId, status, ctx, degraded) {
  return {
    schema_version: 1,
    status,
    memory_id: memoryId,
    repo_id: null,
    scope: null,
    kind: null,
    title: null,
    body: null,
    bytes: 0,
    total_bytes: 0,
    truncated: false,
    source_status: 'unknown',
    freshness: 'unknown',
    relation_status: 'unknown',
    supersedes: [],
    superseded_by: [],
    superseded_outside_filter: false,
    contradicts: [],
    contradicted_outside_filter: false,
    repo_commit: null,
    forest_revision: ctx.forestRevision ?? null,
    index_stale: Boolean(ctx.indexStale),
    citations: [],
    degraded: uniqueStrings(degraded),
  };
}

function makeEmptyReadSourceResult(pointerId, status, ctx, degraded, referringMemoryIds = []) {
  return {
    schema_version: 1,
    status,
    pointer_id: pointerId,
    asset_id: null,
    locator: null,
    object_hash: null,
    repo_commit: null,
    manifest_path: null,
    segment_hash: null,
    referring_memory_ids: referringMemoryIds,
    content: null,
    bytes: 0,
    total_bytes: 0,
    truncated: false,
    source_status: 'unknown',
    forest_revision: ctx.forestRevision ?? null,
    index_stale: Boolean(ctx.indexStale),
    degraded: uniqueStrings(degraded),
  };
}

function narrowFilterList(requested, authorized, filteredReason, extraDegraded) {
  if (!requested) return [...authorized];
  if (authorized.length === 0) return [...requested];
  const authSet = new Set(authorized);
  const kept = [];
  let dropped = false;
  for (const item of requested) {
    if (authSet.has(item)) kept.push(item);
    else dropped = true;
  }
  if (dropped) extraDegraded.push(filteredReason);
  return kept;
}

export function createMemoryTools(config) {
  const cfg = normalizeMemoryToolsConfig(config);

  const searchTool = {
    name: TOOL_NAMES.search,
    description: 'Read-only search over authorized canonical memory units. Returns ranked summaries, source verification status, and optional strong citations. Strictly bounded by host scope and byte budgets.',
    parameters: MEMORY_SEARCH_PARAMETERS_SCHEMA,
    output: {
      schema: MEMORY_SEARCH_OUTPUT_SCHEMA,
      render: renderMemorySearch,
      presentationMeta: presentMemorySearchMeta,
    },
    host: 'independent',
    timeoutMs: cfg.timeoutMs,
    isConcurrencySafe: () => true,
    async execute(rawArgs, exec) {
      const startedAt = Date.now();
      throwIfAborted(exec?.signal);
      const args = validateMemorySearchArgs(rawArgs);
      const ctx = resolveRuntimeContext(cfg);
      if (ctx.status !== 'ok') {
        const out = makeDeniedSearchResult(ctx, ['forest-access-denied']);
        writeTraceEntry(cfg.traceLogPath, {
          ts: new Date().toISOString(),
          tool_name: TOOL_NAMES.search,
          status: out.status,
          actor: ctx.actor,
          authorized_repo_ids: out.authorized_repo_ids,
          index_stale: out.index_stale,
          forest_revision: out.forest_revision,
          degraded: out.degraded,
          returned_candidates: out.returned_candidates,
          bytes: out.bytes,
          duration_ms: Date.now() - startedAt,
        });
        return out;
      }

      const extraDegraded = [];
      if (ctx.indexStale) extraDegraded.push('forest-index-stale');

      const effectiveRepoIds = narrowFilterList(args.repo_ids, ctx.scope.repo_ids, 'requested-repo-filtered', extraDegraded);
      const effectiveScopes = narrowFilterList(args.scopes, ctx.scope.scopes, 'requested-scope-filtered', extraDegraded);
      const effectiveKinds = narrowFilterList(args.kinds, ctx.scope.kinds, 'requested-kind-filtered', extraDegraded);

      if (
        effectiveRepoIds.length === 0
        || (ctx.scope.scopes.length > 0 && effectiveScopes.length === 0)
        || (ctx.scope.kinds.length > 0 && effectiveKinds.length === 0)
      ) {
        const out = makeDeniedSearchResult(ctx, ['scope-denied', ...extraDegraded]);
        writeTraceEntry(cfg.traceLogPath, {
          ts: new Date().toISOString(),
          tool_name: TOOL_NAMES.search,
          status: out.status,
          actor: ctx.actor,
          authorized_repo_ids: out.authorized_repo_ids,
          index_stale: out.index_stale,
          forest_revision: out.forest_revision,
          degraded: out.degraded,
          returned_candidates: out.returned_candidates,
          bytes: out.bytes,
          duration_ms: Date.now() - startedAt,
        });
        return out;
      }

      const reqTopK = args.top_k ?? Math.min(5, cfg.maxSearchTopK);
      const topK = Math.min(reqTopK, cfg.maxSearchTopK);
      if (args.top_k !== undefined && args.top_k > cfg.maxSearchTopK) extraDegraded.push('top-k-clamped');

      const reqSummaryBytes = args.max_summary_bytes ?? cfg.maxSearchSummaryBytes;
      const maxSummaryBytes = Math.min(reqSummaryBytes, cfg.maxSearchSummaryBytes);
      if (args.max_summary_bytes !== undefined && args.max_summary_bytes > cfg.maxSearchSummaryBytes) {
        extraDegraded.push('budget-clamped');
      }

      const reqTotalBytes = args.max_total_bytes ?? cfg.maxSearchTotalBytes;
      const maxTotalBytes = Math.min(reqTotalBytes, cfg.maxSearchTotalBytes);
      if (args.max_total_bytes !== undefined && args.max_total_bytes > cfg.maxSearchTotalBytes) {
        extraDegraded.push('budget-clamped');
      }

      let verifyCitations = args.verify_citations ?? cfg.defaultVerifyCitations;
      if (!cfg.allowVerifyCitations && verifyCitations) {
        verifyCitations = false;
        extraDegraded.push('verify-citations-disabled');
      }

      throwIfAborted(exec?.signal);
      const res = await searchUnits({
        query: args.query,
        scope: {
          repo_ids: effectiveRepoIds,
          scopes: effectiveScopes,
          kinds: effectiveKinds,
          session_ids: ctx.scope.session_ids,
          time_range: ctx.scope.time_range,
        },
        dbPath: ctx.dbPath,
        sourceStore: ctx.sourceStore,
        sourceStores: ctx.sourceStores,
        memoryRepos: ctx.memoryRepos,
        repoCommits: ctx.repoCommits,
        topK,
        maxSummaryBytes,
        maxTotalBytes,
        verifyCitations,
        recallMode: cfg.recallMode,
      });
      throwIfAborted(exec?.signal);

      const items = res.items.map((item) => ({
        memory_id: item.memory_id,
        repo_id: item.repo_id,
        scope: item.scope,
        kind: item.kind,
        rank: item.rank,
        score: item.score,
        channels: Array.isArray(item.channels) ? [...item.channels] : [],
        title: item.title,
        summary: item.summary,
        summary_bytes: item.summary_bytes,
        summary_truncated: Boolean(item.summary_truncated),
        body_bytes: item.body_bytes,
        source_status: item.source_status === 'verified' ? 'verified' : 'unknown',
        freshness: ['current', 'stale', 'unknown'].includes(item.freshness) ? item.freshness : 'unknown',
        citations: item.source_status === 'verified' && Array.isArray(item.citations)
          ? item.citations.map(normalizeCitation)
          : [],
      }));

      const out = {
        schema_version: 1,
        status: res.status === 'degraded' ? 'degraded' : 'ok',
        recall_mode: res.recall_mode ?? null,
        index_revision: res.index_revision ?? ctx.indexRevision ?? null,
        forest_revision: ctx.forestRevision,
        index_stale: ctx.indexStale,
        authorized_repo_ids: [...effectiveRepoIds],
        items,
        bytes: res.bytes,
        matched_pool_candidates: res.matched_pool_candidates,
        fts_pool_limit: res.fts_pool_limit,
        returned_candidates: items.length,
        budget_mode: 'first-fit-break',
        truncated_by_budget: Boolean(res.truncated_by_budget),
        degraded: uniqueStrings([...(res.degraded ?? []), ...extraDegraded]),
      };
      writeTraceEntry(cfg.traceLogPath, {
        ts: new Date().toISOString(),
        tool_name: TOOL_NAMES.search,
        status: out.status,
        actor: ctx.actor,
        authorized_repo_ids: out.authorized_repo_ids,
        index_stale: out.index_stale,
        forest_revision: out.forest_revision,
        degraded: out.degraded,
        returned_candidates: out.returned_candidates,
        bytes: out.bytes,
        duration_ms: Date.now() - startedAt,
      });
      return out;
    },
  };

  const expandUnitTool = {
    name: TOOL_NAMES.expandUnit,
    description: 'Read-only expansion of one authorized canonical memory unit by memory_id. Returns full or truncated body, scoped relations (supersedes/contradicts), and verified strong citations when valid.',
    parameters: MEMORY_EXPAND_UNIT_PARAMETERS_SCHEMA,
    output: {
      schema: MEMORY_EXPAND_UNIT_OUTPUT_SCHEMA,
      render: renderMemoryExpandUnit,
      presentationMeta: presentMemoryExpandUnitMeta,
    },
    host: 'independent',
    timeoutMs: cfg.timeoutMs,
    isConcurrencySafe: () => true,
    async execute(rawArgs, exec) {
      const startedAt = Date.now();
      throwIfAborted(exec?.signal);
      const args = validateMemoryExpandUnitArgs(rawArgs);
      const ctx = resolveRuntimeContext(cfg);
      if (ctx.status !== 'ok') {
        const out = makeEmptyExpandResult(args.memory_id, 'denied', ctx, ['forest-access-denied']);
        writeTraceEntry(cfg.traceLogPath, {
          ts: new Date().toISOString(),
          tool_name: TOOL_NAMES.expandUnit,
          status: out.status,
          actor: ctx.actor,
          authorized_repo_ids: [],
          index_stale: out.index_stale,
          forest_revision: out.forest_revision,
          degraded: out.degraded,
          bytes: 0,
          duration_ms: Date.now() - startedAt,
        });
        return out;
      }

      const extraDegraded = [];
      if (ctx.indexStale) extraDegraded.push('forest-index-stale');

      const reqMaxBytes = args.max_bytes ?? cfg.maxExpandBytes;
      const maxBytes = Math.min(reqMaxBytes, cfg.maxExpandBytes);
      if (args.max_bytes !== undefined && args.max_bytes > cfg.maxExpandBytes) {
        extraDegraded.push('budget-clamped');
      }

      throwIfAborted(exec?.signal);
      const res = await expandUnit({
        memoryId: args.memory_id,
        scope: ctx.scope,
        dbPath: ctx.dbPath,
        sourceStore: ctx.sourceStore,
        sourceStores: ctx.sourceStores,
        memoryRepos: ctx.memoryRepos,
        repoCommits: ctx.repoCommits,
        maxBytes,
      });
      throwIfAborted(exec?.signal);

      let out;
      if (res.status === 'not_found' || res.status === 'denied') {
        // Collapse not_found and denied to prevent unauthorized memory_id existence probing.
        const hideDegraded = ['unit-not-found-or-denied'];
        if (ctx.indexStale) hideDegraded.push('forest-index-stale');
        out = makeEmptyExpandResult(args.memory_id, 'not_found_or_denied', ctx, hideDegraded);
      } else {
        const verified = res.source_status === 'verified';
        out = {
          schema_version: 1,
          status: 'ok',
          memory_id: res.memory_id,
          repo_id: res.repo_id ?? null,
          scope: res.scope ?? null,
          kind: res.kind ?? null,
          title: res.title ?? null,
          body: res.body ?? null,
          bytes: res.bytes ?? 0,
          total_bytes: res.total_bytes ?? 0,
          truncated: Boolean(res.truncated),
          source_status: verified ? 'verified' : 'unknown',
          freshness: ['current', 'stale', 'unknown'].includes(res.freshness) ? res.freshness : 'unknown',
          relation_status: ['superseded', 'supersedes', 'contradicted', 'unknown'].includes(res.relation_status) ? res.relation_status : 'unknown',
          supersedes: Array.isArray(res.supersedes) ? [...res.supersedes] : [],
          superseded_by: Array.isArray(res.superseded_by) ? [...res.superseded_by] : [],
          superseded_outside_filter: Boolean(res.superseded_outside_filter),
          contradicts: Array.isArray(res.contradicts) ? [...res.contradicts] : [],
          contradicted_outside_filter: Boolean(res.contradicted_outside_filter),
          repo_commit: res.repo_commit ?? null,
          forest_revision: ctx.forestRevision,
          index_stale: ctx.indexStale,
          citations: verified && Array.isArray(res.citations) ? res.citations.map(normalizeCitation) : [],
          degraded: uniqueStrings([...(res.degraded ?? []), ...extraDegraded]),
        };
      }
      writeTraceEntry(cfg.traceLogPath, {
        ts: new Date().toISOString(),
        tool_name: TOOL_NAMES.expandUnit,
        status: out.status,
        actor: ctx.actor,
        authorized_repo_ids: ctx.authorizedRepoIds,
        index_stale: out.index_stale,
        forest_revision: out.forest_revision,
        degraded: out.degraded,
        bytes: out.bytes,
        duration_ms: Date.now() - startedAt,
      });
      return out;
    },
  };

  const readSourceTool = {
    name: TOOL_NAMES.readSource,
    description: 'Read-only verification and bounded read of sealed source evidence by strong pointer_id (optionally disambiguated by memory_id). Never returns unverified or tampered content.',
    parameters: MEMORY_READ_SOURCE_PARAMETERS_SCHEMA,
    output: {
      schema: MEMORY_READ_SOURCE_OUTPUT_SCHEMA,
      render: renderMemoryReadSource,
      presentationMeta: presentMemoryReadSourceMeta,
    },
    host: 'independent',
    timeoutMs: cfg.timeoutMs,
    isConcurrencySafe: () => true,
    async execute(rawArgs, exec) {
      const startedAt = Date.now();
      throwIfAborted(exec?.signal);
      const args = validateMemoryReadSourceArgs(rawArgs);
      const ctx = resolveRuntimeContext(cfg);
      if (ctx.status !== 'ok') {
        const out = makeEmptyReadSourceResult(args.pointer_id, 'denied', ctx, ['forest-access-denied']);
        writeTraceEntry(cfg.traceLogPath, {
          ts: new Date().toISOString(),
          tool_name: TOOL_NAMES.readSource,
          status: out.status,
          actor: ctx.actor,
          authorized_repo_ids: [],
          index_stale: out.index_stale,
          forest_revision: out.forest_revision,
          degraded: out.degraded,
          bytes: 0,
          duration_ms: Date.now() - startedAt,
        });
        return out;
      }

      const extraDegraded = [];
      if (ctx.indexStale) extraDegraded.push('forest-index-stale');

      const reqMaxBytes = args.max_bytes ?? cfg.maxSourceBytes;
      const maxBytes = Math.min(reqMaxBytes, cfg.maxSourceBytes);
      if (args.max_bytes !== undefined && args.max_bytes > cfg.maxSourceBytes) {
        extraDegraded.push('budget-clamped');
      }

      throwIfAborted(exec?.signal);
      const res = await readSourceByPointer({
        pointerId: args.pointer_id,
        memoryId: args.memory_id ?? null,
        scope: ctx.scope,
        dbPath: ctx.dbPath,
        sourceStore: ctx.sourceStore,
        sourceStores: ctx.sourceStores,
        memoryRepos: ctx.memoryRepos,
        maxBytes,
      });
      throwIfAborted(exec?.signal);

      const allowedStatuses = new Set(['verified', 'not_found_or_denied', 'ambiguous', 'unknown', 'invalid']);
      const status = allowedStatuses.has(res.status) ? res.status : 'unknown';
      const verified = status === 'verified' && res.source_status === 'verified';
      const out = {
        schema_version: 1,
        status,
        pointer_id: res.pointer_id ?? args.pointer_id,
        asset_id: verified ? (res.asset_id ?? null) : null,
        locator: verified ? (res.locator ?? null) : null,
        object_hash: verified ? (res.object_hash ?? null) : null,
        repo_commit: verified ? (res.repo_commit ?? null) : null,
        manifest_path: verified ? (res.manifest_path ?? null) : null,
        segment_hash: verified ? (res.segment_hash ?? null) : null,
        referring_memory_ids: Array.isArray(res.referring_memory_ids) ? [...res.referring_memory_ids] : [],
        content: verified ? (res.content ?? null) : null,
        bytes: verified ? (res.bytes ?? 0) : 0,
        total_bytes: verified ? (res.total_bytes ?? 0) : 0,
        truncated: verified ? Boolean(res.truncated) : false,
        source_status: verified ? 'verified' : 'unknown',
        forest_revision: ctx.forestRevision,
        index_stale: ctx.indexStale,
        degraded: uniqueStrings([...(res.degraded ?? []), ...extraDegraded]),
      };
      writeTraceEntry(cfg.traceLogPath, {
        ts: new Date().toISOString(),
        tool_name: TOOL_NAMES.readSource,
        status: out.status,
        actor: ctx.actor,
        authorized_repo_ids: ctx.authorizedRepoIds,
        index_stale: out.index_stale,
        forest_revision: out.forest_revision,
        degraded: out.degraded,
        bytes: out.bytes,
        duration_ms: Date.now() - startedAt,
      });
      return out;
    },
  };

  if (!cfg.enableProposeTool) {
    return [searchTool, expandUnitTool, readSourceTool];
  }

  const makeProposeResult = (status, args, fields = {}) => ({
    schema_version: 1,
    status,
    proposal_id: fields.proposal_id ?? null,
    idempotency_key: fields.idempotency_key ?? null,
    replayed: Boolean(fields.replayed),
    repo_id: fields.repo_id ?? null,
    scope: fields.scope ?? null,
    change_kind: args.change_kind,
    evidence_mode: fields.evidence_mode ?? args.evidence_mode ?? null,
    base_repo_commit: fields.base_repo_commit ?? null,
    base_memory_revision: fields.base_memory_revision ?? null,
    forest_revision: fields.forest_revision ?? null,
    index_stale: Boolean(fields.index_stale),
    degraded: uniqueStrings(fields.degraded ?? []),
  });

  const proposeTool = {
    name: TOOL_NAMES.propose,
    description: 'Submit a structured memory create/supersede proposal into the isolated pending maintenance queue for maintainer review. NEVER modifies Git repositories, CAS source-store, or retrieval indexes directly.',
    parameters: MEMORY_PROPOSE_PARAMETERS_SCHEMA,
    output: {
      schema: MEMORY_PROPOSE_OUTPUT_SCHEMA,
      render: renderMemoryPropose,
      presentationMeta: presentMemoryProposeMeta,
    },
    host: 'independent',
    timeoutMs: cfg.timeoutMs,
    isConcurrencySafe: () => false,
    async execute(rawArgs, exec) {
      const startedAt = Date.now();
      throwIfAborted(exec?.signal);
      const args = validateMemoryProposeArgs(rawArgs);
      if (Buffer.byteLength(args.content, 'utf8') > cfg.maxProposalContentBytes) {
        throw new TypeError(`memory_propose: "content" exceeds maxProposalContentBytes (${cfg.maxProposalContentBytes})`);
      }

      let forestRevision = null;
      let indexStale = false;
      let targetRepoId;
      let targetScope;
      let targetRepoPath;
      let targetSourceStore;
      let readAuthScope;
      let effectiveActor = cfg.actor ?? 'single-repo-agent';

      if (cfg.isForestMode) {
        const manifest = loadForestManifest(cfg.forestManifestPath);
        const forbiddenDirs = manifest.repositories.flatMap((r) => [r.path, r.source_store]);
        assertProposalDbIsolatedFromPaths(cfg.proposalDbPath, { dbPath: cfg.dbPath, forbiddenDirs });
        const readCtx = prepareForestRecallContext({
          manifest,
          actor: cfg.actor,
          requestedRepoIds: cfg.requestedRepoIds,
          requestedScopes: cfg.requestedScopes,
          dbPath: cfg.dbPath,
        });
        if (readCtx.status === 'ok') {
          forestRevision = readCtx.indexed_forest_revision;
          indexStale = readCtx.indexed_forest_revision === null
            || readCtx.indexed_forest_revision !== readCtx.live_forest_revision;
          readAuthScope = {
            repo_ids: [...readCtx.scope.repo_ids],
            scopes: [...readCtx.scope.scopes],
            kinds: [],
          };
        } else {
          readAuthScope = { repo_ids: [], scopes: [], kinds: [] };
        }

        let reqRepoId = args.repo_id;
        let reqScope = args.scope;
        if (!reqRepoId) {
          const writableRepos = manifest.repositories.filter(
            (r) => r.source_of_truth === 'canonical'
              && r.writable
              && (r.writers.includes('*') || r.writers.includes(cfg.actor))
              && (!reqScope || r.scope === reqScope),
          );
          if (writableRepos.length === 1) {
            reqRepoId = writableRepos[0].repo_id;
            reqScope = reqScope ?? writableRepos[0].scope;
          } else if (writableRepos.length === 0) {
            const out = makeProposeResult('denied', args, { forest_revision: forestRevision, index_stale: indexStale, degraded: ['write-denied'] });
            writeTraceEntry(cfg.traceLogPath, { ts: new Date().toISOString(), tool_name: TOOL_NAMES.propose, status: out.status, actor: effectiveActor, authorized_repo_ids: readAuthScope.repo_ids, index_stale: out.index_stale, forest_revision: out.forest_revision, degraded: out.degraded, duration_ms: Date.now() - startedAt });
            return out;
          } else {
            throw new TypeError('memory_propose: "repo_id" is required when multiple writable repositories exist');
          }
        }
        const matchedRepo = manifest.repositories.find((r) => r.repo_id === reqRepoId);
        if (!reqScope && matchedRepo) reqScope = matchedRepo.scope;
        const auth = authorizeForestWrite({
          manifest,
          actor: cfg.actor,
          repoId: reqRepoId,
          scope: reqScope ?? '__missing__',
        });
        if (auth.status !== 'allow') {
          const out = makeProposeResult('denied', args, { forest_revision: forestRevision, index_stale: indexStale, degraded: ['write-denied'] });
          writeTraceEntry(cfg.traceLogPath, { ts: new Date().toISOString(), tool_name: TOOL_NAMES.propose, status: out.status, actor: effectiveActor, authorized_repo_ids: readAuthScope.repo_ids, index_stale: out.index_stale, forest_revision: out.forest_revision, degraded: out.degraded, duration_ms: Date.now() - startedAt });
          return out;
        }
        targetRepoId = auth.repo.repo_id;
        targetScope = auth.repo.scope;
        targetRepoPath = auth.repo.path;
        targetSourceStore = auth.repo.source_store;
      } else {
        if (!cfg.writable) {
          const out = makeProposeResult('denied', args, { degraded: ['write-denied'] });
          writeTraceEntry(cfg.traceLogPath, { ts: new Date().toISOString(), tool_name: TOOL_NAMES.propose, status: out.status, actor: effectiveActor, authorized_repo_ids: [cfg.repoId], index_stale: false, forest_revision: null, degraded: out.degraded, duration_ms: Date.now() - startedAt });
          return out;
        }
        if (args.repo_id !== null && args.repo_id !== cfg.repoId) {
          const out = makeProposeResult('denied', args, { degraded: ['write-denied'] });
          writeTraceEntry(cfg.traceLogPath, { ts: new Date().toISOString(), tool_name: TOOL_NAMES.propose, status: out.status, actor: effectiveActor, authorized_repo_ids: [cfg.repoId], index_stale: false, forest_revision: null, degraded: out.degraded, duration_ms: Date.now() - startedAt });
          return out;
        }
        const allowedScopes = cfg.scope.scopes;
        if (args.scope !== null && allowedScopes.length > 0 && !allowedScopes.includes(args.scope)) {
          const out = makeProposeResult('denied', args, { degraded: ['write-denied'] });
          writeTraceEntry(cfg.traceLogPath, { ts: new Date().toISOString(), tool_name: TOOL_NAMES.propose, status: out.status, actor: effectiveActor, authorized_repo_ids: [cfg.repoId], index_stale: false, forest_revision: null, degraded: out.degraded, duration_ms: Date.now() - startedAt });
          return out;
        }
        targetRepoId = cfg.repoId;
        targetScope = args.scope ?? (allowedScopes.length > 0 ? allowedScopes[0] : 'project');
        targetRepoPath = cfg.repoPath;
        targetSourceStore = cfg.sourceStore;
        readAuthScope = { repo_ids: [cfg.repoId], scopes: [...allowedScopes], kinds: [...cfg.scope.kinds] };
      }

      let baseRepoCommit;
      try {
        baseRepoCommit = readRepoHead(targetRepoPath);
      } catch {
        const errStale = indexStale ? (cfg.isForestMode ? ['forest-index-stale'] : ['repo-head-drift']) : [];
        const out = makeProposeResult('invalid_target', args, { repo_id: targetRepoId, scope: targetScope, forest_revision: forestRevision, index_stale: indexStale, degraded: ['target-not-found-or-denied', ...errStale] });
        writeTraceEntry(cfg.traceLogPath, { ts: new Date().toISOString(), tool_name: TOOL_NAMES.propose, status: out.status, actor: effectiveActor, authorized_repo_ids: readAuthScope.repo_ids, index_stale: out.index_stale, forest_revision: out.forest_revision, degraded: out.degraded, duration_ms: Date.now() - startedAt });
        return out;
      }

      if (!cfg.isForestMode && baseRepoCommit !== cfg.repoCommit) {
        indexStale = true;
      }
      const staleDegraded = indexStale
        ? (cfg.isForestMode ? ['forest-index-stale'] : ['repo-head-drift'])
        : [];

      let baseMemoryRevision = 'none';
      if (args.change_kind === 'supersede') {
        const rev = await memoryRevision(targetRepoPath, baseRepoCommit, args.target_memory_ids);
        const supCheckIds = args.supersedes.filter((id) => !args.target_memory_ids.includes(id));
        const supRev = supCheckIds.length > 0 ? await memoryRevision(targetRepoPath, baseRepoCommit, supCheckIds) : 'ok';
        if (rev === null || supRev === null) {
          const out = makeProposeResult('invalid_target', args, { repo_id: targetRepoId, scope: targetScope, base_repo_commit: baseRepoCommit, forest_revision: forestRevision, index_stale: indexStale, degraded: ['target-not-found-or-denied', ...staleDegraded] });
          writeTraceEntry(cfg.traceLogPath, { ts: new Date().toISOString(), tool_name: TOOL_NAMES.propose, status: out.status, actor: effectiveActor, authorized_repo_ids: readAuthScope.repo_ids, index_stale: out.index_stale, forest_revision: out.forest_revision, degraded: out.degraded, duration_ms: Date.now() - startedAt });
          return out;
        }
        baseMemoryRevision = rev;
      }

      if (args.contradicts.length > 0) {
        const { db } = openIndex(cfg.dbPath);
        let allAllowed = true;
        try {
          const stmt = db.prepare('SELECT memory_id, repo_id, scope, kind FROM metadata WHERE memory_id = ?');
          for (const cid of args.contradicts) {
            const row = stmt.get(cid);
            if (
              !row
              || !readAuthScope.repo_ids.includes(row.repo_id)
              || (readAuthScope.scopes.length > 0 && !readAuthScope.scopes.includes(row.scope))
              || (readAuthScope.kinds.length > 0 && !readAuthScope.kinds.includes(row.kind))
            ) {
              allAllowed = false;
              break;
            }
          }
        } finally {
          db.close();
        }
        if (!allAllowed) {
          const out = makeProposeResult('invalid_target', args, { repo_id: targetRepoId, scope: targetScope, base_repo_commit: baseRepoCommit, forest_revision: forestRevision, index_stale: indexStale, degraded: ['target-not-found-or-denied', ...staleDegraded] });
          writeTraceEntry(cfg.traceLogPath, { ts: new Date().toISOString(), tool_name: TOOL_NAMES.propose, status: out.status, actor: effectiveActor, authorized_repo_ids: readAuthScope.repo_ids, index_stale: out.index_stale, forest_revision: out.forest_revision, degraded: out.degraded, duration_ms: Date.now() - startedAt });
          return out;
        }
      }

      throwIfAborted(exec?.signal);
      let evidencePayload;
      if (args.evidence_mode === 'pointer') {
        const readRes = await readSourceByPointer({
          pointerId: args.source_pointer_id,
          scope: { repo_ids: [targetRepoId] },
          dbPath: cfg.dbPath,
          sourceStore: targetSourceStore,
          sourceStores: { [targetRepoId]: targetSourceStore },
          memoryRepos: { [targetRepoId]: targetRepoPath },
          maxBytes: 64,
        });
        if (readRes.status !== 'verified' || readRes.source_status !== 'verified') {
          const out = makeProposeResult('unverified_evidence', args, {
            repo_id: targetRepoId,
            scope: targetScope,
            base_repo_commit: baseRepoCommit,
            base_memory_revision: baseMemoryRevision,
            forest_revision: forestRevision,
            index_stale: indexStale,
            degraded: [...(readRes.degraded ?? ['evidence-unverified']), ...staleDegraded],
          });
          writeTraceEntry(cfg.traceLogPath, { ts: new Date().toISOString(), tool_name: TOOL_NAMES.propose, status: out.status, actor: effectiveActor, authorized_repo_ids: readAuthScope.repo_ids, index_stale: out.index_stale, forest_revision: out.forest_revision, degraded: out.degraded, duration_ms: Date.now() - startedAt });
          return out;
        }
        evidencePayload = {
          pointer_id: readRes.pointer_id,
          capture_id: (() => {
            const { db } = openIndex(cfg.dbPath);
            try {
              const rows = db.prepare('SELECT source_refs FROM metadata WHERE repo_id = ?').all(targetRepoId);
              for (const r of rows) {
                const refs = JSON.parse(r.source_refs || '[]');
                const found = refs.find((ref) => ref?.pointer_id === readRes.pointer_id && ref?.capture_id);
                if (found) return found.capture_id;
              }
              return null;
            } finally {
              db.close();
            }
          })(),
          asset_id: readRes.asset_id,
          object_hash: readRes.object_hash,
          locator: readRes.locator,
          repo_commit: readRes.repo_commit,
          manifest_path: readRes.manifest_path,
          segment_hash: readRes.segment_hash ?? null,
        };
      } else {
        if (path.basename(targetSourceStore) !== 'source-store') {
          const out = makeProposeResult('unverified_evidence', args, {
            repo_id: targetRepoId,
            scope: targetScope,
            base_repo_commit: baseRepoCommit,
            base_memory_revision: baseMemoryRevision,
            forest_revision: forestRevision,
            index_stale: indexStale,
            degraded: ['source-store-layout-unsupported', ...staleDegraded],
          });
          writeTraceEntry(cfg.traceLogPath, { ts: new Date().toISOString(), tool_name: TOOL_NAMES.propose, status: out.status, actor: effectiveActor, authorized_repo_ids: readAuthScope.repo_ids, index_stale: out.index_stale, forest_revision: out.forest_revision, degraded: out.degraded, duration_ms: Date.now() - startedAt });
          return out;
        }
        const rows = await readCapturedEvents(path.dirname(targetSourceStore), args.source_session_id);
        const matched = rows.find((row) => row.seq === args.source_seq);
        if (!matched || !matched.capture_id || !matched.asset_id || !matched.object_hash) {
          const out = makeProposeResult('unverified_evidence', args, {
            repo_id: targetRepoId,
            scope: targetScope,
            base_repo_commit: baseRepoCommit,
            base_memory_revision: baseMemoryRevision,
            forest_revision: forestRevision,
            index_stale: indexStale,
            degraded: ['captured-event-not-found', ...staleDegraded],
          });
          writeTraceEntry(cfg.traceLogPath, { ts: new Date().toISOString(), tool_name: TOOL_NAMES.propose, status: out.status, actor: effectiveActor, authorized_repo_ids: readAuthScope.repo_ids, index_stale: out.index_stale, forest_revision: out.forest_revision, degraded: out.degraded, duration_ms: Date.now() - startedAt });
          return out;
        }
        const cas = await readCasObject({ sourceStore: targetSourceStore, hash: matched.object_hash });
        const expected = matched.object_hash.startsWith('sha256:') ? matched.object_hash : `sha256:${matched.object_hash}`;
        if (cas.status !== 'ok' || cas.sha256 !== expected) {
          const out = makeProposeResult('unverified_evidence', args, {
            repo_id: targetRepoId,
            scope: targetScope,
            base_repo_commit: baseRepoCommit,
            base_memory_revision: baseMemoryRevision,
            forest_revision: forestRevision,
            index_stale: indexStale,
            degraded: [cas.status !== 'ok' ? cas.reason : 'tampered-object', ...staleDegraded],
          });
          writeTraceEntry(cfg.traceLogPath, { ts: new Date().toISOString(), tool_name: TOOL_NAMES.propose, status: out.status, actor: effectiveActor, authorized_repo_ids: readAuthScope.repo_ids, index_stale: out.index_stale, forest_revision: out.forest_revision, degraded: out.degraded, duration_ms: Date.now() - startedAt });
          return out;
        }
        const turnPart = Number.isSafeInteger(matched.data?.turn) ? `/turn:${matched.data.turn}` : '';
        evidencePayload = {
          session_id: args.source_session_id,
          seq: args.source_seq,
          capture_id: matched.capture_id,
          asset_id: matched.asset_id,
          object_hash: matched.object_hash,
          locator: `session:${args.source_session_id}${turnPart}/seq:${args.source_seq}`,
          segment_hash: null,
        };
      }

      throwIfAborted(exec?.signal);
      const queue = createProposalQueue({ dbPath: cfg.proposalDbPath });
      let queued;
      try {
        queued = queue.enqueue({
          actor: effectiveActor,
          repo_id: targetRepoId,
          scope: targetScope,
          change_kind: args.change_kind,
          kind: args.kind,
          title: args.title,
          content: args.content,
          certainty: args.certainty,
          target_memory_ids: args.target_memory_ids,
          supersedes: args.supersedes,
          contradicts: args.contradicts,
          evidence_mode: args.evidence_mode,
          evidence: evidencePayload,
          base_repo_commit: baseRepoCommit,
          base_memory_revision: baseMemoryRevision,
          rationale: args.rationale,
        }, { maxPending: cfg.maxPendingProposals });
      } finally {
        queue.close();
      }

      const out = queued.status === 'queue_full'
        ? makeProposeResult('queue_full', args, {
          repo_id: targetRepoId,
          scope: targetScope,
          base_repo_commit: baseRepoCommit,
          base_memory_revision: baseMemoryRevision,
          forest_revision: forestRevision,
          index_stale: indexStale,
          degraded: ['proposal-queue-full', ...staleDegraded],
        })
        : makeProposeResult(queued.status, args, {
          proposal_id: queued.proposal.proposal_id,
          idempotency_key: queued.proposal.idempotency_key,
          replayed: queued.replayed,
          repo_id: targetRepoId,
          scope: targetScope,
          base_repo_commit: baseRepoCommit,
          base_memory_revision: baseMemoryRevision,
          forest_revision: forestRevision,
          index_stale: indexStale,
          degraded: [
            ...(queued.status !== 'pending' ? [`proposal-already-${queued.status}`] : []),
            ...staleDegraded,
          ],
        });
      writeTraceEntry(cfg.traceLogPath, {
        ts: new Date().toISOString(),
        tool_name: TOOL_NAMES.propose,
        status: out.status,
        proposal_id: out.proposal_id,
        replayed: out.replayed,
        actor: effectiveActor,
        authorized_repo_ids: readAuthScope.repo_ids,
        index_stale: out.index_stale,
        forest_revision: out.forest_revision,
        degraded: out.degraded,
        duration_ms: Date.now() - startedAt,
      });
      return out;
    },
  };

  return [searchTool, expandUnitTool, readSourceTool, proposeTool];
}

export function registerMemoryTools(toolsRegistry, config) {
  if (!toolsRegistry || typeof toolsRegistry.register !== 'function') {
    throw new TypeError('registerMemoryTools requires a toolsRegistry with register()');
  }
  const tools = createMemoryTools(config);
  const disposers = [];
  try {
    for (const tool of tools) {
      disposers.push(toolsRegistry.register(tool));
    }
  } catch (error) {
    while (disposers.length > 0) {
      const dispose = disposers.pop();
      try {
        if (typeof dispose === 'function') dispose();
      } catch {
        // Best-effort cleanup on partial failure.
      }
    }
    throw error;
  }
  let disposed = false;
  return () => {
    if (disposed) return;
    disposed = true;
    while (disposers.length > 0) {
      const dispose = disposers.pop();
      if (typeof dispose === 'function') dispose();
    }
  };
}
