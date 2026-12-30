import { submitAndApplyMaintenance } from '../memory-maintenance/loop.mjs';
import { fetchRecall } from '../memory-recall/fetch.mjs';
import { openIndex } from '../memory-recall/index.mjs';
import { buildPacket } from '../memory-recall/packet.mjs';
import { planRecall } from '../memory-recall/plan.mjs';
import { readRepoHead, rebuildForestV2Index } from './index.mjs';
import { computeForestRevision, extractRepoPolicies, normalizeForestManifest } from './manifest.mjs';
import { authorizeForestRead, authorizeForestWrite } from './policy.mjs';

const FULL_COMMIT_RE = /^[a-f0-9]{40}$/;

export function prepareForestRecallContext({
  manifest,
  actor,
  requestedRepoIds = null,
  requestedScopes = null,
  dbPath,
}) {
  const norm = normalizeForestManifest(manifest);
  const auth = authorizeForestRead({
    manifest: norm,
    actor,
    requestedRepoIds,
    requestedScopes,
    canonicalOnly: true,
  });
  if (auth.allowed.length === 0) {
    return {
      status: 'denied',
      forest_id: norm.forest_id,
      allowed_repo_ids: [],
      denied_repos: auth.denied,
      denied_repo_ids: auth.deniedRepoIds,
    };
  }

  const repoCommits = {};
  const memoryRepos = {};
  const sourceStores = {};
  for (const repo of auth.allowed) {
    repoCommits[repo.repo_id] = readRepoHead(repo.path);
    memoryRepos[repo.repo_id] = repo.path;
    sourceStores[repo.repo_id] = repo.source_store;
  }
  const livePolicies = extractRepoPolicies(auth.allowed);
  const liveForestRevision = computeForestRevision({
    forestId: norm.forest_id,
    repoCommits,
    repoPolicies: livePolicies,
  });

  const opened = openIndex(dbPath);
  let indexRevision;
  let indexedCommits = null;
  let indexedPolicies = null;
  try {
    indexRevision = opened.index_revision;
    indexedCommits = opened.forest_repo_commits;
    indexedPolicies = opened.forest_repo_policies;
  } finally {
    opened.db.close();
  }

  let indexedForestRevision = null;
  if (
    indexedCommits
    && auth.allowed.every((repo) => typeof indexedCommits[repo.repo_id] === 'string' && FULL_COMMIT_RE.test(indexedCommits[repo.repo_id]))
  ) {
    const authIndexedCommits = {};
    const authIndexedPolicies = {};
    for (const repo of auth.allowed) {
      authIndexedCommits[repo.repo_id] = indexedCommits[repo.repo_id];
      if (indexedPolicies && Object.hasOwn(indexedPolicies, repo.repo_id)) {
        authIndexedPolicies[repo.repo_id] = indexedPolicies[repo.repo_id];
      }
    }
    indexedForestRevision = computeForestRevision({
      forestId: norm.forest_id,
      repoCommits: authIndexedCommits,
      repoPolicies: Object.keys(authIndexedPolicies).length === auth.allowed.length ? authIndexedPolicies : null,
    });
  }

  const allowedScopes = Array.isArray(requestedScopes) && requestedScopes.length > 0
    ? [...new Set(requestedScopes)]
    : [...new Set(auth.allowed.map((repo) => repo.scope))];

  return {
    status: 'ok',
    forest_id: norm.forest_id,
    index_revision: indexRevision,
    live_forest_revision: liveForestRevision,
    indexed_forest_revision: indexedForestRevision,
    allowed_repo_ids: auth.allowedRepoIds,
    denied_repos: auth.denied,
    denied_repo_ids: auth.deniedRepoIds,
    scope: {
      repo_ids: auth.allowedRepoIds,
      scopes: allowedScopes,
    },
    repo_commits: repoCommits,
    memory_repos: memoryRepos,
    source_stores: sourceStores,
    repo_precedence: auth.repoPrecedence,
    repo_conflict_policies: auth.repoConflictPolicies,
  };
}

export async function forestRecall({
  manifest,
  actor,
  query,
  requestedRepoIds = null,
  requestedScopes = null,
  kinds = [],
  sessionIds = [],
  timeRange = null,
  topK = 5,
  budgetBytes = 4000,
  dbPath,
  recallMode = 'v2-projection',
  schemaVersion = 2,
  catalogBudgetBytes = 0,
  noMatch = {},
}) {
  const ctx = prepareForestRecallContext({
    manifest,
    actor,
    requestedRepoIds,
    requestedScopes,
    dbPath,
  });
  if (ctx.status === 'denied') {
    return {
      status: 'denied',
      forest_id: ctx.forest_id,
      forest_revision: null,
      live_forest_revision: null,
      index_stale: false,
      allowed_repo_ids: [],
      denied_repos: ctx.denied_repos,
      plan: null,
      episodes: null,
      packet: null,
    };
  }

  const plan = await planRecall({
    scope: {
      ...ctx.scope,
      kinds,
      session_ids: sessionIds,
      time_range: timeRange,
    },
    query,
    top_k: topK,
    budget_bytes: budgetBytes,
    index_revision: ctx.index_revision,
    repo_commits: ctx.repo_commits,
    forest_revision: ctx.live_forest_revision,
    recallMode,
    noMatch,
  });
  const episodes = await fetchRecall({
    plan,
    dbPath,
    sourceStores: ctx.source_stores,
    memoryRepos: ctx.memory_repos,
    repoPrecedence: ctx.repo_precedence,
    repoConflictPolicies: ctx.repo_conflict_policies,
    indexedForestRevisionOverride: ctx.indexed_forest_revision,
  });
  const packet = buildPacket(episodes, {
    schemaVersion,
    maxBytes: budgetBytes,
    catalogBudgetBytes,
  });

  return {
    status: 'ok',
    forest_id: ctx.forest_id,
    forest_revision: episodes.version_bound?.forest_revision ?? null,
    live_forest_revision: ctx.live_forest_revision,
    index_stale: !episodes.version_bound?.bound,
    allowed_repo_ids: ctx.allowed_repo_ids,
    denied_repos: ctx.denied_repos,
    plan,
    episodes,
    packet,
  };
}

export async function forestWrite({
  manifest,
  actor,
  repoId,
  scope,
  dbPath = null,
  store,
  lease,
  principal,
  ...writeArgs
}) {
  if (!principal || typeof principal.agent_id !== 'string' || principal.agent_id !== actor) {
    return {
      status: 'denied',
      reason: 'actor-principal-mismatch',
      request_id: null,
      unit: null,
      forest_revision: null,
      index_revision: null,
      index_state: null,
    };
  }
  const norm = normalizeForestManifest(manifest);
  const auth = authorizeForestWrite({
    manifest: norm,
    actor,
    repoId,
    scope,
  });
  if (auth.status !== 'allow') {
    return {
      status: 'denied',
      reason: auth.reason,
      request_id: null,
      unit: null,
      forest_revision: null,
      index_revision: null,
      index_state: null,
    };
  }

  const repo = auth.repo;
  const result = await submitAndApplyMaintenance({
    repoPath: repo.path,
    sourceStore: repo.source_store,
    repoId: repo.repo_id,
    scope,
    dbPath: null,
    store,
    lease,
    principal,
    ...writeArgs,
  });

  if (result.status === 'applied' && dbPath) {
    try {
      const rebuilt = await rebuildForestV2Index({ manifest: norm, dbPath });
      return {
        ...result,
        index_state: 'fresh',
        forest_revision: rebuilt.forest_revision,
        index_revision: rebuilt.index_revision,
      };
    } catch (error) {
      return {
        ...result,
        index_state: 'index.behind',
        index_rebuild_error: String(error?.message ?? error),
        forest_revision: null,
      };
    }
  }
  return {
    ...result,
    index_state: dbPath ? 'unchanged' : null,
    forest_revision: null,
  };
}
