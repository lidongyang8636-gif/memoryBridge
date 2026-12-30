import { existsSync, lstatSync } from 'node:fs';
import path from 'node:path';
import { verifySourceRef } from '../memory-capture/proof.mjs';
import { loadCanonicalUnitsFromRepo } from '../memory-maintenance/loop.mjs';
import { openIndex } from '../memory-recall/index.mjs';
import { readRepoHead } from './index.mjs';
import { computeForestRevision, extractRepoPolicies, normalizeForestManifest } from './manifest.mjs';

export async function runForestDoctor({ manifest, dbPath = null }) {
  const norm = normalizeForestManifest(manifest);
  const canonicalRepos = norm.repositories.filter((repo) => repo.source_of_truth === 'canonical');
  const issues = [];
  const repoHeads = {};
  const readableRepos = [];
  const seenMemoryIds = new Map();
  let unitCount = 0;
  let verifiedPointers = 0;
  let brokenPointers = 0;
  let duplicateMemoryIds = 0;
  const conflictEdges = new Set();

  for (const repo of canonicalRepos) {
    const gitPath = path.join(repo.path, '.git');
    let gitStat = null;
    try {
      gitStat = existsSync(gitPath) ? lstatSync(gitPath) : null;
    } catch {
      gitStat = null;
    }
    if (!existsSync(repo.path) || !gitStat || (!gitStat.isDirectory() && !gitStat.isFile())) {
      issues.push({ kind: 'missing-repo', repo_id: repo.repo_id, detail: repo.path });
      continue;
    }
    let head;
    try {
      head = readRepoHead(repo.path);
    } catch (error) {
      issues.push({ kind: 'unreadable-head', repo_id: repo.repo_id, detail: String(error?.message ?? error) });
      continue;
    }
    repoHeads[repo.repo_id] = head;
    readableRepos.push(repo);

    if (!repo.source_store || !existsSync(repo.source_store)) {
      issues.push({ kind: 'missing-source-store', repo_id: repo.repo_id, detail: repo.source_store ?? null });
    }

    let loaded;
    try {
      loaded = await loadCanonicalUnitsFromRepo({
        repoPath: repo.path,
        repoId: repo.repo_id,
        revision: head,
      });
    } catch (error) {
      issues.push({ kind: 'unit-load-failed', repo_id: repo.repo_id, detail: String(error?.message ?? error) });
      continue;
    }

    for (const record of loaded.records) {
      unitCount += 1;
      if (seenMemoryIds.has(record.memory_id)) {
        duplicateMemoryIds += 1;
        issues.push({
          kind: 'duplicate-memory-id',
          repo_id: repo.repo_id,
          memory_id: record.memory_id,
          other_repo_id: seenMemoryIds.get(record.memory_id),
        });
      } else {
        seenMemoryIds.set(record.memory_id, repo.repo_id);
      }

      if (Array.isArray(record.contradicts)) {
        for (const targetId of record.contradicts) {
          const edgeKey = [record.memory_id, targetId].sort().join('\0');
          conflictEdges.add(edgeKey);
        }
      }

      const refs = Array.isArray(record.source_refs) ? record.source_refs : [];
      if (refs.length === 0) {
        brokenPointers += 1;
        issues.push({
          kind: 'broken-pointer',
          repo_id: repo.repo_id,
          memory_id: record.memory_id,
          reason: 'missing-source-refs',
        });
        continue;
      }
      for (const ref of refs) {
        const proof = await verifySourceRef({
          repoPath: repo.path,
          sourceStore: repo.source_store,
          ref,
          readOnly: true,
        });
        if (proof.status === 'verified') {
          verifiedPointers += 1;
        } else {
          brokenPointers += 1;
          issues.push({
            kind: 'broken-pointer',
            repo_id: repo.repo_id,
            memory_id: record.memory_id,
            pointer_id: ref.pointer_id ?? null,
            status: proof.status,
            reason: proof.pending_recovery ? 'segment-pending-recovery' : (proof.reason ?? 'unverified'),
          });
        }
      }
    }
  }

  const livePolicies = extractRepoPolicies(readableRepos);
  const liveForestRevision = Object.keys(repoHeads).length > 0
    ? computeForestRevision({ forestId: norm.forest_id, repoCommits: repoHeads, repoPolicies: livePolicies })
    : null;
  let indexedForestRevision = null;

  if (dbPath !== null) {
    if (!existsSync(dbPath)) {
      issues.push({ kind: 'stale-index', detail: 'index-missing' });
    } else {
      const opened = openIndex(dbPath);
      try {
        indexedForestRevision = opened.forest_revision ?? null;
        const indexedCommits = opened.forest_repo_commits ?? {};
        const indexedPolicies = opened.forest_repo_policies ?? null;
        const policyDrift = indexedPolicies !== null && JSON.stringify(indexedPolicies) !== JSON.stringify(livePolicies);
        if (policyDrift) {
          issues.push({
            kind: 'stale-index',
            detail: 'forest-policy-drift',
            indexed_forest_revision: indexedForestRevision,
            live_forest_revision: liveForestRevision,
          });
        } else if (!indexedForestRevision || indexedForestRevision !== liveForestRevision) {
          issues.push({
            kind: 'stale-index',
            detail: 'forest-revision-mismatch',
            indexed_forest_revision: indexedForestRevision,
            live_forest_revision: liveForestRevision,
            indexed_repo_commits: indexedCommits,
            live_repo_commits: repoHeads,
          });
        } else {
          for (const [repoId, liveHead] of Object.entries(repoHeads)) {
            if (indexedCommits[repoId] !== liveHead) {
              issues.push({
                kind: 'stale-index',
                repo_id: repoId,
                detail: 'repo-commit-drift',
                indexed_commit: indexedCommits[repoId] ?? null,
                live_commit: liveHead,
              });
            }
          }
        }
      } finally {
        opened.db.close();
      }
    }
  }

  return {
    ok: issues.length === 0,
    forest_id: norm.forest_id,
    live_forest_revision: liveForestRevision,
    indexed_forest_revision: indexedForestRevision,
    repo_heads: repoHeads,
    counts: {
      repos: canonicalRepos.length,
      units: unitCount,
      verified_pointers: verifiedPointers,
      broken_pointers: brokenPointers,
      duplicate_memory_ids: duplicateMemoryIds,
      unresolved_conflicts: conflictEdges.size,
    },
    issues,
  };
}
