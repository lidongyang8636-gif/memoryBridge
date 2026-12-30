import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { stableJson } from '../memory-recall/plan.mjs';

export const FOREST_SCOPES = Object.freeze(['user', 'project', 'shared', 'agent', 'task']);
export const FOREST_VISIBILITIES = Object.freeze(['private', 'project', 'team', 'shared']);
export const FOREST_RETENTIONS = Object.freeze(['session', 'task', 'project', 'durable']);
export const FOREST_SOURCES_OF_TRUTH = Object.freeze(['canonical', 'evidence', 'projection']);
export const FOREST_CONFLICT_POLICIES = Object.freeze(['preserve', 'supersede', 'require_review']);
export const SUPPORTED_CONFLICT_POLICIES = Object.freeze(['preserve']);

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const FULL_COMMIT_RE = /^[a-f0-9]{40}$/;

const SCOPE_SET = new Set(FOREST_SCOPES);
const VISIBILITY_SET = new Set(FOREST_VISIBILITIES);
const RETENTION_SET = new Set(FOREST_RETENTIONS);
const SOT_SET = new Set(FOREST_SOURCES_OF_TRUTH);
const CONFLICT_POLICY_SET = new Set(FOREST_CONFLICT_POLICIES);
const SUPPORTED_CONFLICT_POLICY_SET = new Set(SUPPORTED_CONFLICT_POLICIES);

export function canonicalPathKey(value) {
  if (typeof value !== 'string' || !value || value !== value.trim() || /[\x00-\x1f]/u.test(value)) {
    return null;
  }
  const normalized = value.replaceAll('\\', '/');
  const drive = /^[A-Za-z]:\//u.test(normalized);
  const unc = normalized.startsWith('//');
  if (!drive && !unc && !normalized.startsWith('/')) return null;
  const trimmed = normalized.length > (drive ? 3 : 1) ? normalized.replace(/\/+$/, '') : normalized;
  const parts = trimmed.slice(drive ? 3 : unc ? 2 : 1).split('/');
  if (parts.some((part) => !part || part === '.' || part === '..')) return null;
  if (drive || unc) {
    if (unc && parts.length < 3) return null;
    if (parts.some((part) => (
      /[<>:"|?*]/u.test(part)
      || /[. ]$/u.test(part)
      || /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/iu.test(part)
    ))) {
      return null;
    }
    return `windows:${trimmed.toLowerCase()}`;
  }
  return `posix:${trimmed}`;
}

function normalizeStringArray(value, fieldName) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string' || item.trim().length === 0)) {
    throw new TypeError(`${fieldName} must be an array of non-empty strings`);
  }
  return [...new Set(value.map((item) => item.trim()))].sort();
}

function defaultVisibilityForScope(scope) {
  if (scope === 'shared') return 'shared';
  if (scope === 'project') return 'project';
  return 'private';
}

export function normalizeForestManifest(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TypeError('forest manifest must be an object');
  }
  if (raw.schema_version !== 1 && raw.schema_version !== '1') {
    throw new TypeError('forest manifest schema_version must be 1');
  }
  if (typeof raw.forest_id !== 'string' || !ID_RE.test(raw.forest_id)) {
    throw new TypeError('forest manifest forest_id must match /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/');
  }
  if (!Array.isArray(raw.repositories) || raw.repositories.length === 0) {
    throw new TypeError('forest manifest repositories must be a non-empty array');
  }

  const seenIds = new Set();
  const seenPaths = new Set();
  const seenStores = new Set();
  const allPathEntries = [];
  const repositories = [];

  for (let i = 0; i < raw.repositories.length; i += 1) {
    const entry = raw.repositories[i];
    const at = `repositories[${i}]`;
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new TypeError(`${at} must be an object`);
    }
    if (typeof entry.repo_id !== 'string' || !ID_RE.test(entry.repo_id)) {
      throw new TypeError(`${at}.repo_id is invalid`);
    }
    if (seenIds.has(entry.repo_id)) {
      throw new TypeError(`duplicate repo_id in forest manifest: ${entry.repo_id}`);
    }
    seenIds.add(entry.repo_id);

    const pathKey = canonicalPathKey(entry.path);
    if (!pathKey) {
      throw new TypeError(`${at}.path must be a valid normalized absolute path`);
    }
    if (seenPaths.has(pathKey)) {
      throw new TypeError(`duplicate repository path in forest manifest: ${entry.path}`);
    }
    seenPaths.add(pathKey);
    allPathEntries.push({ key: pathKey, label: `${entry.repo_id}.path`, raw: entry.path });

    if (!SCOPE_SET.has(entry.scope)) {
      throw new TypeError(`${at}.scope is invalid: ${entry.scope}`);
    }
    if (typeof entry.writable !== 'boolean') {
      throw new TypeError(`${at}.writable must be a boolean`);
    }

    const sourceOfTruth = entry.source_of_truth ?? 'canonical';
    if (!SOT_SET.has(sourceOfTruth)) {
      throw new TypeError(`${at}.source_of_truth is invalid: ${sourceOfTruth}`);
    }
    if (entry.writable === true && sourceOfTruth !== 'canonical') {
      throw new TypeError(`non-canonical repository cannot be writable: ${entry.repo_id}`);
    }

    let sourceStore = null;
    if (entry.source_store !== undefined && entry.source_store !== null) {
      const storeKey = canonicalPathKey(entry.source_store);
      if (!storeKey) {
        throw new TypeError(`${at}.source_store must be a valid normalized absolute path`);
      }
      if (seenStores.has(storeKey)) {
        throw new TypeError(`duplicate source_store in forest manifest: ${entry.source_store}`);
      }
      seenStores.add(storeKey);
      allPathEntries.push({ key: storeKey, label: `${entry.repo_id}.source_store`, raw: entry.source_store });
      sourceStore = entry.source_store;
    } else if (sourceOfTruth === 'canonical') {
      throw new TypeError(`${at}.source_store is required for canonical repository ${entry.repo_id}`);
    }

    const readers = normalizeStringArray(entry.readers, `${at}.readers`);
    const writers = normalizeStringArray(entry.writers, `${at}.writers`);
    if (entry.writable === false && writers.length > 0) {
      throw new TypeError(`read-only repository cannot declare writers: ${entry.repo_id}`);
    }

    const visibility = entry.visibility ?? defaultVisibilityForScope(entry.scope);
    if (!VISIBILITY_SET.has(visibility)) {
      throw new TypeError(`${at}.visibility is invalid: ${visibility}`);
    }
    const retention = entry.retention ?? 'durable';
    if (!RETENTION_SET.has(retention)) {
      throw new TypeError(`${at}.retention is invalid: ${retention}`);
    }
    const precedence = entry.precedence ?? 100;
    if (!Number.isSafeInteger(precedence)) {
      throw new TypeError(`${at}.precedence must be an integer`);
    }
    const conflictPolicy = entry.conflict_policy ?? 'preserve';
    if (!CONFLICT_POLICY_SET.has(conflictPolicy)) {
      throw new TypeError(`${at}.conflict_policy is invalid: ${conflictPolicy}`);
    }
    if (!SUPPORTED_CONFLICT_POLICY_SET.has(conflictPolicy)) {
      throw new TypeError(
        `unsupported conflict_policy "${conflictPolicy}" for ${entry.repo_id} (only "preserve" is enforced in v1 Forest runtime)`,
      );
    }

    repositories.push(Object.freeze({
      repo_id: entry.repo_id,
      path: entry.path,
      source_store: sourceStore,
      scope: entry.scope,
      writable: entry.writable,
      readers: Object.freeze(readers),
      writers: Object.freeze(writers),
      visibility,
      retention,
      precedence,
      source_of_truth: sourceOfTruth,
      conflict_policy: conflictPolicy,
    }));
  }

  for (let i = 0; i < allPathEntries.length; i += 1) {
    for (let j = i + 1; j < allPathEntries.length; j += 1) {
      const a = allPathEntries[i];
      const b = allPathEntries[j];
      const aPrefix = a.key.endsWith('/') ? a.key : `${a.key}/`;
      const bPrefix = b.key.endsWith('/') ? b.key : `${b.key}/`;
      if (a.key === b.key || b.key.startsWith(aPrefix) || a.key.startsWith(bPrefix)) {
        throw new TypeError(`nested or overlapping paths in forest manifest: ${a.label} (${a.raw}) and ${b.label} (${b.raw})`);
      }
    }
  }

  repositories.sort((a, b) => a.repo_id.localeCompare(b.repo_id));
  return Object.freeze({
    schema_version: 1,
    forest_id: raw.forest_id,
    repositories: Object.freeze(repositories),
  });
}

export function loadForestManifest(filePath) {
  const parsed = JSON.parse(readFileSync(filePath, 'utf8'));
  return normalizeForestManifest(parsed);
}

export function extractRepoPolicies(repos) {
  const out = {};
  for (const repo of repos) {
    out[repo.repo_id] = {
      scope: repo.scope,
      precedence: repo.precedence,
      conflict_policy: repo.conflict_policy,
      source_of_truth: repo.source_of_truth,
    };
  }
  return out;
}

export function computeForestRevision({ forestId, repoCommits, repoPolicies = null }) {
  if (typeof forestId !== 'string' || !ID_RE.test(forestId)) {
    throw new TypeError('forestId must be a valid identifier');
  }
  if (!repoCommits || typeof repoCommits !== 'object' || Array.isArray(repoCommits)) {
    throw new TypeError('repoCommits must be an object');
  }
  const sortedIds = Object.keys(repoCommits).sort();
  const sortedCommits = {};
  for (const repoId of sortedIds) {
    const commit = repoCommits[repoId];
    if (typeof commit !== 'string' || !FULL_COMMIT_RE.test(commit)) {
      throw new TypeError(`repoCommits[${repoId}] must be a 40-hex commit`);
    }
    sortedCommits[repoId] = commit;
  }
  const payload = { forest_id: forestId, repo_commits: sortedCommits };
  if (repoPolicies && typeof repoPolicies === 'object' && !Array.isArray(repoPolicies)) {
    const sortedPolicies = {};
    for (const repoId of sortedIds) {
      if (Object.hasOwn(repoPolicies, repoId)) {
        const p = repoPolicies[repoId];
        sortedPolicies[repoId] = {
          scope: p.scope,
          precedence: p.precedence,
          conflict_policy: p.conflict_policy,
          source_of_truth: p.source_of_truth,
        };
      }
    }
    payload.repo_policies = sortedPolicies;
  }
  const digest = createHash('sha256')
    .update(stableJson(payload))
    .digest('hex')
    .slice(0, 24);
  return `for_${digest}`;
}
