import { createHash } from 'node:crypto';
import { NO_MATCH_POLICY } from './nomatch.mjs';

function stable(value) {
  if (Array.isArray(value)) return value.map(stable);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map((key) => [key, stable(value[key])]));
  }
  return value;
}

export function stableJson(value) {
  return JSON.stringify(stable(value));
}

export const DEFAULT_CHANNELS = ['units'];
export const ALLOWED_CHANNELS = ['units', 'evidence'];

export async function planRecall({
  scope,
  query,
  top_k = 10,
  budget_bytes = 4000,
  index_revision,
  repo_commits = {},
  forest_revision = null,
  channels = DEFAULT_CHANNELS,
  recallMode = 'v1',
  noMatch = {},
}) {
  if (recallMode !== 'v1' && recallMode !== 'v2-projection') {
    throw new TypeError(`unsupported recallMode: ${recallMode}`);
  }
  if (!scope || !Array.isArray(scope.repo_ids) || scope.repo_ids.length === 0) {
    throw new TypeError('scope.repo_ids must be non-empty');
  }
  if (typeof query !== 'string') throw new TypeError('query must be a string');
  if (!Number.isSafeInteger(top_k) || top_k < 0) throw new TypeError('top_k must be a non-negative integer');
  if (!Number.isSafeInteger(budget_bytes) || budget_bytes < 0) throw new TypeError('budget_bytes must be non-negative integer');
  if (!repo_commits || typeof repo_commits !== 'object' || Array.isArray(repo_commits)) {
    throw new TypeError('repo_commits must be an object');
  }
  if (!Array.isArray(channels) || channels.length === 0) throw new TypeError('channels must be a non-empty array');
  for (const channel of channels) {
    if (!ALLOWED_CHANNELS.includes(channel)) throw new TypeError(`unsupported channel: ${channel}`);
  }
  for (const [repoId, commit] of Object.entries(repo_commits)) {
    if (!repoId || typeof commit !== 'string' || !/^[a-f0-9]{40}$/.test(commit)) {
      throw new TypeError('repo_commits values must be 40-hex commits');
    }
  }
  const defaultNoMatchEnabled = recallMode === 'v2-projection' ? false : NO_MATCH_POLICY.enabled;
  const noMatchPolicy = {
    enabled: noMatch.enabled ?? defaultNoMatchEnabled,
    minScore: noMatch.minScore ?? NO_MATCH_POLICY.minScore,
    minRatio: noMatch.minRatio ?? NO_MATCH_POLICY.minRatio,
  };
  if (typeof noMatchPolicy.enabled !== 'boolean') throw new TypeError('noMatch.enabled must be boolean');
  if (typeof noMatchPolicy.minScore !== 'number' || noMatchPolicy.minScore < 0) throw new TypeError('noMatch.minScore must be a non-negative number');
  if (typeof noMatchPolicy.minRatio !== 'number' || noMatchPolicy.minRatio < 1) throw new TypeError('noMatch.minRatio must be a number >= 1');
  const normalized = {
    query,
    scope: {
      repo_ids: [...new Set(scope.repo_ids)].sort(),
      scopes: [...new Set(scope.scopes ?? [])].sort(),
      kinds: [...new Set(scope.kinds ?? [])].sort(),
      session_ids: [...new Set(scope.session_ids ?? [])].sort(),
      time_range: scope.time_range ?? null,
    },
    top_k,
    budget_bytes,
    channels: [...new Set(channels)].sort(),
    no_match: noMatchPolicy,
    index_revision: index_revision ?? 'unknown',
    repo_commits: stable(repo_commits),
  };
  if (forest_revision !== null && (typeof forest_revision !== 'string' || forest_revision.trim().length === 0)) {
    throw new TypeError('forest_revision must be a non-empty string or null');
  }
  if (recallMode === 'v2-projection') normalized.recall_mode = 'v2-projection';
  if (forest_revision !== null) normalized.forest_revision = forest_revision;
  const plan_id = `plan_${createHash('sha256').update(stableJson(normalized)).digest('hex').slice(0, 24)}`;
  return {
    schema_version: 1,
    plan_id,
    strategy: recallMode === 'v2-projection' ? 'fts5-projection-rrf-idf-v2' : 'fts5-keyword-rrf-lite',
    ...normalized,
    created_at: new Date().toISOString(),
  };
}
