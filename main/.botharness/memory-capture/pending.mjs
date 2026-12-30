import { readFile } from 'node:fs/promises';
import path from 'node:path';

function pendingRow(row) {
  if (!row || typeof row !== 'object') return false;
  if (row.status === 'pending' || row.status === 'pending-commit') return true;
  return Boolean((row.c1 || row.manifest_commit) && !(row.c2 || row.memory_unit_commit) && row.completed !== true);
}

export async function readPendingCommitState(sourceStore) {
  if (!sourceStore) return { path: null, rows: [], status: 'unbound' };
  const filePath = path.join(sourceStore, 'state', 'commit-index.jsonl');
  const text = await readFile(filePath, 'utf8').catch((error) => {
    if (error.code === 'ENOENT') return '';
    throw error;
  });
  const rows = text.split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line)).filter(pendingRow);
  return { path: filePath, rows, status: 'bound' };
}

function values(row, names) {
  return names.flatMap((name) => {
    const value = row?.[name];
    if (Array.isArray(value)) return value;
    return value == null ? [] : [value];
  });
}

export function pendingCommitAffects({ pending = [], row = {}, repoId = null } = {}) {
  return pending.some((entry) => {
    const entryRepo = entry.repo_id ?? entry.repoId ?? null;
    if (entryRepo && row.repo_id && entryRepo !== row.repo_id) return false;
    if (entryRepo && repoId && entryRepo !== repoId) return false;
    const memoryIds = values(entry, ['memory_ids', 'unit_ids', 'memoryIds', 'unitIds']);
    const objectHashes = values(entry, ['object_hashes', 'objectHashes']);
    const commits = values(entry, ['c1', 'manifest_commit', 'repo_commit']);
    if (memoryIds.length && row.memory_id) return memoryIds.includes(row.memory_id);
    if (objectHashes.length && row.object_hashes) {
      const rowHashes = Array.isArray(row.object_hashes) ? row.object_hashes : [row.object_hashes];
      return rowHashes.some((hash) => objectHashes.includes(hash));
    }
    if (commits.length && row.repo_commit) return commits.includes(row.repo_commit);
    return Boolean(entryRepo && (row.repo_id === entryRepo || repoId === entryRepo));
  });
}
