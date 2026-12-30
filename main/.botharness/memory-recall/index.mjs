import { createHash } from 'node:crypto';
import { rm } from 'node:fs/promises';
import { DatabaseSync } from 'node:sqlite';
import { stableJson } from './plan.mjs';
import { normalizeProjectionConfig, tokenizeText } from './tokenize.mjs';

function normalizeRecord(record) {
  for (const field of ['memory_id', 'repo_id', 'scope', 'kind', 'title', 'body', 'recorded_at', 'repo_commit']) {
    if (typeof record[field] !== 'string' || record[field].length === 0) throw new TypeError(`record.${field} is required`);
  }
  const normalized = {
    ...record,
    session_ids: [...new Set(record.session_ids ?? [])].sort(),
    object_hashes: [...new Set(record.object_hashes ?? [])].sort(),
    source_refs: Array.isArray(record.source_refs) ? record.source_refs : [],
    source_status: record.source_status ?? 'unknown',
  };
  if (Array.isArray(record.supersedes) && record.supersedes.length > 0) {
    normalized.supersedes = [...new Set(record.supersedes)].sort();
  }
  if (Array.isArray(record.contradicts) && record.contradicts.length > 0) {
    normalized.contradicts = [...new Set(record.contradicts)].sort();
  }
  return normalized;
}

export async function buildIndex({ dbPath, records, projection = false }) {
  const projConfig = normalizeProjectionConfig(projection);
  const normalized = records.map(normalizeRecord).sort((a, b) => a.memory_id.localeCompare(b.memory_id));
  const revisionPayload = projConfig
    ? { records: normalized, projection: { version: 'projection-v2', ...projConfig, icu: process.versions.icu } }
    : normalized;
  const indexRevision = `idx_${createHash('sha256').update(stableJson(revisionPayload)).digest('hex').slice(0, 24)}`;
  await rm(dbPath, { force: true });
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE metadata (
        memory_id TEXT PRIMARY KEY,
        repo_id TEXT NOT NULL,
        scope TEXT NOT NULL,
        kind TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        session_ids TEXT NOT NULL,
        recorded_at TEXT NOT NULL,
        repo_commit TEXT NOT NULL,
        source_status TEXT NOT NULL,
        object_hashes TEXT NOT NULL,
        source_refs TEXT NOT NULL
      );
      CREATE TABLE index_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE memory_relations (
        from_memory_id TEXT NOT NULL,
        relation TEXT NOT NULL,
        to_memory_id TEXT NOT NULL,
        PRIMARY KEY (from_memory_id, relation, to_memory_id)
      );
      CREATE VIRTUAL TABLE memory_fts USING fts5(memory_id UNINDEXED, title, body);
    `);
    if (projConfig) {
      db.exec(`
        CREATE TABLE search_projection (
          memory_id TEXT PRIMARY KEY,
          search_title TEXT NOT NULL,
          search_body TEXT NOT NULL,
          unique_tokens TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE memory_search_fts USING fts5(
          memory_id UNINDEXED,
          search_title,
          search_body,
          tokenize = "unicode61 tokenchars '_-.'"
        );
      `);
    }
    const insertMeta = db.prepare(`
      INSERT INTO metadata
      (memory_id, repo_id, scope, kind, title, body, session_ids, recorded_at, repo_commit, source_status, object_hashes, source_refs)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const insertFts = db.prepare('INSERT INTO memory_fts (memory_id, title, body) VALUES (?, ?, ?)');
    const insertRelation = db.prepare('INSERT OR IGNORE INTO memory_relations (from_memory_id, relation, to_memory_id) VALUES (?, ?, ?)');
    const insertProjection = projConfig
      ? db.prepare('INSERT INTO search_projection (memory_id, search_title, search_body, unique_tokens) VALUES (?, ?, ?, ?)')
      : null;
    const insertSearchFts = projConfig
      ? db.prepare('INSERT INTO memory_search_fts (memory_id, search_title, search_body) VALUES (?, ?, ?)')
      : null;
    const insertState = db.prepare('INSERT INTO index_state (key, value) VALUES (?, ?)');
    db.exec('BEGIN IMMEDIATE');
    try {
      for (const record of normalized) {
        insertMeta.run(
          record.memory_id,
          record.repo_id,
          record.scope,
          record.kind,
          record.title,
          record.body,
          JSON.stringify(record.session_ids),
          record.recorded_at,
          record.repo_commit,
          record.source_status,
          JSON.stringify(record.object_hashes),
          JSON.stringify(record.source_refs),
        );
        insertFts.run(record.memory_id, record.title, record.body);
        if (Array.isArray(record.supersedes) && record.supersedes.length > 0) {
          for (const targetId of record.supersedes) {
            insertRelation.run(record.memory_id, 'supersedes', targetId);
          }
        }
        if (Array.isArray(record.contradicts) && record.contradicts.length > 0) {
          for (const targetId of record.contradicts) {
            insertRelation.run(record.memory_id, 'contradicts', targetId);
          }
        }
        if (projConfig) {
          const titleTokens = tokenizeText(record.title, projConfig);
          const bodyTokens = tokenizeText(record.body, projConfig);
          const searchTitle = titleTokens.join(' ');
          const searchBody = bodyTokens.join(' ');
          const uniqueTokens = [...new Set([...titleTokens, ...bodyTokens])].sort();
          insertProjection.run(record.memory_id, searchTitle, searchBody, JSON.stringify(uniqueTokens));
          insertSearchFts.run(record.memory_id, searchTitle, searchBody);
        }
      }
      insertState.run('index_revision', indexRevision);
      if (projConfig) {
        insertState.run('projection_version', 'projection-v2');
        insertState.run('projection_mode', projConfig.mode);
        insertState.run('projection_stopwords', projConfig.stopwordProfile);
        insertState.run('projection_icu', process.versions.icu);
        insertState.run('projection_node', process.version);
      }
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  } finally {
    db.close();
  }
  const result = { dbPath, count: normalized.length, index_revision: indexRevision, fts5: true };
  if (projConfig) {
    result.projection = { version: 'projection-v2', ...projConfig, icu: process.versions.icu };
  }
  return result;
}

export function openIndex(dbPath) {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  const rows = db.prepare('SELECT key, value FROM index_state').all();
  const state = Object.fromEntries(rows.map((row) => [row.key, row.value]));
  const projection = state.projection_version
    ? {
      version: state.projection_version,
      mode: state.projection_mode,
      stopwordProfile: state.projection_stopwords,
      icu: state.projection_icu ?? null,
      node: state.projection_node ?? null,
    }
    : null;
  const forest_revision = state.forest_revision ?? null;
  const forest_repo_commits = state.forest_repo_commits ? JSON.parse(state.forest_repo_commits) : null;
  const forest_repo_policies = state.forest_repo_policies ? JSON.parse(state.forest_repo_policies) : null;
  return {
    db,
    index_revision: state.index_revision ?? 'unknown',
    projection,
    forest_revision,
    forest_repo_commits,
    forest_repo_policies,
  };
}

export async function getIndexRevision(dbPath) {
  const { db, index_revision } = openIndex(dbPath);
  db.close();
  return index_revision;
}
