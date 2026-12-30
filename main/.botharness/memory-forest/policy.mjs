import { normalizeForestManifest } from './manifest.mjs';

export function actorMatches(list, actor) {
  if (typeof actor !== 'string' || actor.trim().length === 0) return false;
  if (!Array.isArray(list)) return false;
  return list.includes('*') || list.includes(actor);
}

export function authorizeForestRead({
  manifest,
  actor,
  requestedRepoIds = null,
  requestedScopes = null,
  canonicalOnly = true,
}) {
  if (typeof actor !== 'string' || actor.trim().length === 0) {
    throw new TypeError('actor must be a non-empty string');
  }
  const norm = normalizeForestManifest(manifest);
  const reqRepoSet = Array.isArray(requestedRepoIds) && requestedRepoIds.length > 0
    ? new Set(requestedRepoIds)
    : null;
  const reqScopeSet = Array.isArray(requestedScopes) && requestedScopes.length > 0
    ? new Set(requestedScopes)
    : null;

  const allowed = [];
  const denied = [];
  for (const repo of norm.repositories) {
    if (reqRepoSet && !reqRepoSet.has(repo.repo_id)) continue;
    if (reqScopeSet && !reqScopeSet.has(repo.scope)) continue;
    if (canonicalOnly && repo.source_of_truth !== 'canonical') {
      denied.push({ repo_id: repo.repo_id, scope: repo.scope, reason: 'non-canonical-source' });
      continue;
    }
    if (!actorMatches(repo.readers, actor)) {
      denied.push({ repo_id: repo.repo_id, scope: repo.scope, reason: 'reader-unauthorized' });
      continue;
    }
    allowed.push(repo);
  }

  return {
    allowed,
    denied,
    allowedRepoIds: allowed.map((repo) => repo.repo_id),
    deniedRepoIds: denied.map((item) => item.repo_id),
    repoPrecedence: Object.fromEntries(allowed.map((repo) => [repo.repo_id, repo.precedence])),
    repoConflictPolicies: Object.fromEntries(allowed.map((repo) => [repo.repo_id, repo.conflict_policy])),
  };
}

export function authorizeForestWrite({ manifest, actor, repoId, scope }) {
  if (typeof actor !== 'string' || actor.trim().length === 0) {
    return { status: 'deny', reason: 'invalid-actor', repo: null };
  }
  const norm = normalizeForestManifest(manifest);
  const repo = norm.repositories.find((item) => item.repo_id === repoId);
  if (!repo) {
    return { status: 'deny', reason: 'repository-not-declared', repo: null };
  }
  if (repo.scope !== scope) {
    return { status: 'deny', reason: 'scope-mismatch', repo: null };
  }
  if (repo.source_of_truth !== 'canonical') {
    return { status: 'deny', reason: 'non-canonical-repository', repo: null };
  }
  if (repo.writable !== true) {
    return { status: 'deny', reason: 'repository-read-only', repo: null };
  }
  if (!actorMatches(repo.writers, actor)) {
    return { status: 'deny', reason: 'writer-unauthorized', repo: null };
  }
  return { status: 'allow', reason: 'authorized-forest-writer', repo };
}

// Per v3 §23.8: precedence ONLY orders conflicting hits; it NEVER drops,
// hides, or overwrites lower-precedence entries.
export function orderConflictingHits(hits, repoPrecedence = {}) {
  if (!Array.isArray(hits) || hits.length <= 1) return Array.isArray(hits) ? [...hits] : [];
  const indexById = new Map();
  hits.forEach((hit, idx) => {
    if (hit && typeof hit.memory_id === 'string') indexById.set(hit.memory_id, idx);
  });

  const parent = hits.map((_, idx) => idx);
  const find = (x) => {
    let cur = x;
    while (parent[cur] !== cur) {
      parent[cur] = parent[parent[cur]];
      cur = parent[cur];
    }
    return cur;
  };
  const union = (a, b) => {
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) {
      if (ra < rb) parent[rb] = ra;
      else parent[ra] = rb;
    }
  };

  for (let i = 0; i < hits.length; i += 1) {
    const contradicts = hits[i]?.contradicts;
    if (!Array.isArray(contradicts) || contradicts.length === 0) continue;
    for (const targetId of contradicts) {
      const j = indexById.get(targetId);
      if (j !== undefined && j !== i) union(i, j);
    }
  }

  const groups = new Map();
  for (let i = 0; i < hits.length; i += 1) {
    const root = find(i);
    if (!groups.has(root)) groups.set(root, []);
    groups.get(root).push(i);
  }

  const ordered = [...hits];
  for (const indices of groups.values()) {
    if (indices.length <= 1) continue;
    const sortedMembers = indices
      .map((idx) => ({ idx, hit: hits[idx] }))
      .sort((a, b) => {
        const pa = Number.isFinite(repoPrecedence?.[a.hit.repo_id]) ? repoPrecedence[a.hit.repo_id] : 0;
        const pb = Number.isFinite(repoPrecedence?.[b.hit.repo_id]) ? repoPrecedence[b.hit.repo_id] : 0;
        if (pb !== pa) return pb - pa;
        if (a.idx !== b.idx) return a.idx - b.idx;
        return String(a.hit.memory_id ?? '').localeCompare(String(b.hit.memory_id ?? ''));
      });
    indices.forEach((slotIdx, pos) => {
      ordered[slotIdx] = sortedMembers[pos].hit;
    });
  }
  return ordered;
}
