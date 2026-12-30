import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdir, rename, rm } from 'node:fs/promises';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { loadCanonicalUnitsFromRepo } from '../memory-maintenance/loop.mjs';
import { buildIndex } from '../memory-recall/index.mjs';
import { computeForestRevision, extractRepoPolicies, normalizeForestManifest } from './manifest.mjs';

export function readRepoHead(repoPath) {
  const env = { ...process.env };
  for (const key of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR']) delete env[key];
  return execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'core.hooksPath=NUL', 'rev-parse', '--verify', 'HEAD'], {
    cwd: repoPath,
    env,
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
  }).toString('utf8').trim();
}

export async function rebuildForestV2Index({
  manifest,
  dbPath,
  repoIds = null,
  projection = true,
}) {
  const norm = normalizeForestManifest(manifest);
  const filterSet = Array.isArray(repoIds) && repoIds.length > 0 ? new Set(repoIds) : null;
  const targetRepos = norm.repositories.filter(
    (repo) => repo.source_of_truth === 'canonical' && (!filterSet || filterSet.has(repo.repo_id)),
  );
  if (targetRepos.length === 0) {
    throw new Error('no canonical repositories selected for forest index rebuild');
  }

  const repoCommits = {};
  const memoryRepos = {};
  const sourceStores = {};
  const repoPrecedence = {};
  const allRecords = [];
  const seenMemoryIds = new Map();

  for (const repo of targetRepos) {
    const commit = readRepoHead(repo.path);
    const { records } = await loadCanonicalUnitsFromRepo({
      repoPath: repo.path,
      repoId: repo.repo_id,
      revision: commit,
    });
    repoCommits[repo.repo_id] = commit;
    memoryRepos[repo.repo_id] = repo.path;
    sourceStores[repo.repo_id] = repo.source_store;
    repoPrecedence[repo.repo_id] = repo.precedence;

    for (const record of records) {
      if (record.repo_id !== repo.repo_id) {
        throw new Error(`unit repo_id mismatch in ${repo.repo_id}: ${record.memory_id} declares ${record.repo_id}`);
      }
      if (seenMemoryIds.has(record.memory_id)) {
        throw new Error(
          `duplicate memory_id across forest repositories: ${record.memory_id} (${seenMemoryIds.get(record.memory_id)} vs ${repo.repo_id})`,
        );
      }
      seenMemoryIds.set(record.memory_id, repo.repo_id);
      allRecords.push(record);
    }
  }

  allRecords.sort((a, b) => a.memory_id.localeCompare(b.memory_id));
  const repoPolicies = extractRepoPolicies(targetRepos);
  const forestRevision = computeForestRevision({
    forestId: norm.forest_id,
    repoCommits,
    repoPolicies,
  });

  // Build into a sibling temp database and atomically swap into place so a
  // failed rebuild never leaves a missing-index window.
  await mkdir(path.dirname(dbPath), { recursive: true });
  const tmpDbPath = `${dbPath}.tmp-${process.pid}-${Date.now()}-${randomUUID().slice(0, 8)}`;
  let built;
  try {
    built = await buildIndex({ dbPath: tmpDbPath, records: allRecords, projection });
    const db = new DatabaseSync(tmpDbPath);
    try {
      const upsertState = db.prepare('INSERT OR REPLACE INTO index_state (key, value) VALUES (?, ?)');
      db.exec('BEGIN IMMEDIATE');
      try {
        upsertState.run('forest_id', norm.forest_id);
        upsertState.run('forest_revision', forestRevision);
        upsertState.run('forest_repo_commits', JSON.stringify(repoCommits));
        upsertState.run('forest_repo_policies', JSON.stringify(repoPolicies));
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      // Collapse WAL into the single main file before atomic rename.
      db.exec('PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;');
    } finally {
      db.close();
    }
    await rm(`${dbPath}-wal`, { force: true });
    await rm(`${dbPath}-shm`, { force: true });
    await rename(tmpDbPath, dbPath);
  } catch (error) {
    await rm(tmpDbPath, { force: true }).catch(() => {});
    await rm(`${tmpDbPath}-wal`, { force: true }).catch(() => {});
    await rm(`${tmpDbPath}-shm`, { force: true }).catch(() => {});
    throw error;
  }

  return {
    forest_id: norm.forest_id,
    forest_revision: forestRevision,
    index_revision: built.index_revision,
    count: built.count,
    repo_commits: repoCommits,
    repo_policies: repoPolicies,
    memory_repos: memoryRepos,
    source_stores: sourceStores,
    repo_precedence: repoPrecedence,
  };
}
