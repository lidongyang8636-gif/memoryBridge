import { execFileSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { readCapturedEvents } from '../memory-capture/capture.mjs';
import { matchesManifest, readCasObject } from '../memory-capture/proof.mjs';
import { sealSession } from '../memory-capture/seal.mjs';
import { authorizeForestWrite } from '../memory-forest/policy.mjs';
import { forestWrite } from '../memory-forest/service.mjs';
import { commitManifestFromStore, submitAndApplyMaintenance } from './loop.mjs';
import { canonicalJson, deterministicId, sha256 } from './request.mjs';

const FULL_COMMIT_RE = /^[a-f0-9]{40}$/;

function gitText(repoPath, args) {
  const env = { ...process.env };
  for (const key of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR']) delete env[key];
  return execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'core.hooksPath=NUL', ...args], {
    cwd: repoPath,
    env,
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
  }).toString('utf8').trim();
}

function readHeadOrNull(repoPath) {
  try {
    const rev = gitText(repoPath, ['rev-parse', '--verify', 'HEAD']);
    return FULL_COMMIT_RE.test(rev) ? rev : null;
  } catch {
    return null;
  }
}

function listCommittedManifestFiles(repoPath, revision) {
  try {
    const out = gitText(repoPath, ['ls-tree', '-r', '--name-only', revision, 'source-manifest']);
    return out
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s.startsWith('source-manifest/') && s.endsWith('.jsonl'))
      .sort();
  } catch {
    return [];
  }
}

function hasCommittedManifestChanges(repoPath, revision) {
  try {
    let parent = null;
    try {
      parent = gitText(repoPath, ['rev-parse', '--verify', `${revision}^`]);
    } catch {
      parent = null;
    }
    const args = parent
      ? ['diff', '--name-only', parent, revision, '--', 'source-manifest']
      : ['diff-tree', '--root', '--no-commit-id', '--name-only', '-r', revision, '--', 'source-manifest'];
    return gitText(repoPath, args)
      .split(/\r?\n/)
      .map((s) => s.trim())
      .some((s) => s.startsWith('source-manifest/') && s.endsWith('.jsonl'));
  } catch {
    return false;
  }
}

function rowToProposal(row) {
  if (!row) return null;
  return {
    proposal_id: row.proposal_id,
    idempotency_key: row.idempotency_key,
    status: row.status,
    actor: row.actor,
    repo_id: row.repo_id,
    scope: row.scope,
    change_kind: row.change_kind,
    kind: row.kind,
    title: row.title,
    content: row.content,
    content_hash: row.content_hash,
    certainty: row.certainty,
    target_memory_ids: JSON.parse(row.target_memory_ids_json),
    supersedes: JSON.parse(row.supersedes_json),
    contradicts: JSON.parse(row.contradicts_json),
    evidence_mode: row.evidence_mode,
    evidence: JSON.parse(row.evidence_json),
    base_repo_commit: row.base_repo_commit,
    base_memory_revision: row.base_memory_revision,
    rationale: row.rationale,
    linked_request_id: row.linked_request_id,
    applied_memory_id: row.applied_memory_id,
    c1_commit: row.c1_commit,
    c2_commit: row.c2_commit,
    resolution_reason: row.resolution_reason,
    reviewer: row.reviewer,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

export function deriveProposalIdempotencyKey(input) {
  const targets = [...new Set(input.target_memory_ids ?? [])].sort();
  const supersedes = [...new Set(input.supersedes ?? [])].sort();
  const contradicts = [...new Set(input.contradicts ?? [])].sort();
  return sha256(canonicalJson({
    actor: input.actor ?? null,
    repo_id: input.repo_id,
    scope: input.scope,
    change_kind: input.change_kind,
    kind: input.kind,
    title: input.title,
    content_hash: sha256(input.content),
    target_memory_ids: targets,
    supersedes,
    contradicts,
    evidence_mode: input.evidence_mode,
    evidence: input.evidence,
    base_repo_commit: input.base_repo_commit,
    base_memory_revision: input.base_memory_revision,
  }));
}

export function createProposalQueue({ dbPath }) {
  if (typeof dbPath !== 'string' || dbPath.trim().length === 0) {
    throw new TypeError('proposal queue dbPath must be a non-empty string');
  }
  mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS proposals (
      proposal_id TEXT PRIMARY KEY,
      idempotency_key TEXT NOT NULL UNIQUE,
      status TEXT NOT NULL CHECK (status IN ('pending', 'applied', 'rejected', 'blocked')),
      actor TEXT NOT NULL,
      repo_id TEXT NOT NULL,
      scope TEXT NOT NULL,
      change_kind TEXT NOT NULL CHECK (change_kind IN ('create', 'supersede')),
      kind TEXT NOT NULL,
      title TEXT NOT NULL,
      content TEXT NOT NULL,
      content_hash TEXT NOT NULL,
      certainty TEXT NOT NULL,
      target_memory_ids_json TEXT NOT NULL,
      supersedes_json TEXT NOT NULL,
      contradicts_json TEXT NOT NULL,
      evidence_mode TEXT NOT NULL CHECK (evidence_mode IN ('pointer', 'captured_event')),
      evidence_json TEXT NOT NULL,
      base_repo_commit TEXT NOT NULL,
      base_memory_revision TEXT NOT NULL,
      rationale TEXT,
      linked_request_id TEXT,
      applied_memory_id TEXT,
      c1_commit TEXT,
      c2_commit TEXT,
      resolution_reason TEXT,
      reviewer TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_proposals_status_repo ON proposals(status, repo_id);
  `);

  function countPending() {
    const row = db.prepare("SELECT COUNT(*) AS cnt FROM proposals WHERE status = 'pending'").get();
    return Number(row?.cnt ?? 0);
  }

  function getProposal(proposalId) {
    const row = db.prepare('SELECT * FROM proposals WHERE proposal_id = ?').get(proposalId);
    return rowToProposal(row);
  }

  function listProposals({ status = null, repoId = null } = {}) {
    const clauses = [];
    const args = [];
    if (status !== null) {
      clauses.push('status = ?');
      args.push(status);
    }
    if (repoId !== null) {
      clauses.push('repo_id = ?');
      args.push(repoId);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = db.prepare(`SELECT * FROM proposals ${where} ORDER BY created_at, proposal_id`).all(...args);
    return rows.map(rowToProposal);
  }

  function enqueue(input, { maxPending = 100 } = {}) {
    if (!input || typeof input !== 'object') throw new TypeError('proposal input must be an object');
    const contentHash = sha256(input.content);
    const key = deriveProposalIdempotencyKey(input);
    const proposalId = deterministicId('prop', { idempotency_key: key });
    const now = new Date().toISOString();

    db.exec('BEGIN IMMEDIATE');
    try {
      const existing = db.prepare('SELECT * FROM proposals WHERE idempotency_key = ?').get(key);
      if (existing) {
        db.exec('COMMIT');
        return { status: existing.status, proposal: rowToProposal(existing), replayed: true };
      }
      const pending = Number(db.prepare("SELECT COUNT(*) AS cnt FROM proposals WHERE status = 'pending'").get()?.cnt ?? 0);
      if (pending >= maxPending) {
        db.exec('COMMIT');
        return { status: 'queue_full', proposal: null, replayed: false };
      }
      const targets = [...new Set(input.target_memory_ids ?? [])].sort();
      const supersedes = [...new Set(input.supersedes ?? [])].sort();
      const contradicts = [...new Set(input.contradicts ?? [])].sort();
      db.prepare(`
        INSERT INTO proposals (
          proposal_id, idempotency_key, status, actor, repo_id, scope, change_kind, kind,
          title, content, content_hash, certainty,
          target_memory_ids_json, supersedes_json, contradicts_json,
          evidence_mode, evidence_json, base_repo_commit, base_memory_revision,
          rationale, created_at, updated_at
        ) VALUES (?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        proposalId,
        key,
        input.actor ?? 'unknown',
        input.repo_id,
        input.scope,
        input.change_kind,
        input.kind,
        input.title,
        input.content,
        contentHash,
        input.certainty,
        JSON.stringify(targets),
        JSON.stringify(supersedes),
        JSON.stringify(contradicts),
        input.evidence_mode,
        JSON.stringify(input.evidence),
        input.base_repo_commit,
        input.base_memory_revision,
        input.rationale ?? null,
        now,
        now,
      );
      const inserted = db.prepare('SELECT * FROM proposals WHERE proposal_id = ?').get(proposalId);
      db.exec('COMMIT');
      return { status: 'pending', proposal: rowToProposal(inserted), replayed: false };
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  function resolveProposal(proposalId, {
    status,
    linkedRequestId = null,
    appliedMemoryId = null,
    c1Commit = null,
    c2Commit = null,
    resolutionReason = null,
    reviewer = null,
  }) {
    if (!['applied', 'rejected', 'blocked'].includes(status)) {
      throw new TypeError(`invalid proposal terminal status: ${status}`);
    }
    const now = new Date().toISOString();
    db.exec('BEGIN IMMEDIATE');
    try {
      const existing = db.prepare('SELECT * FROM proposals WHERE proposal_id = ?').get(proposalId);
      if (!existing) {
        db.exec('COMMIT');
        throw new Error(`unknown proposal: ${proposalId}`);
      }
      if (existing.status !== 'pending') {
        db.exec('COMMIT');
        throw new Error(`proposal ${proposalId} is already terminal (${existing.status})`);
      }
      db.prepare(`
        UPDATE proposals
        SET status = ?, linked_request_id = ?, applied_memory_id = ?,
            c1_commit = ?, c2_commit = ?, resolution_reason = ?, reviewer = ?, updated_at = ?
        WHERE proposal_id = ?
      `).run(
        status,
        linkedRequestId,
        appliedMemoryId,
        c1Commit,
        c2Commit,
        resolutionReason,
        reviewer,
        now,
        proposalId,
      );
      const updated = db.prepare('SELECT * FROM proposals WHERE proposal_id = ?').get(proposalId);
      db.exec('COMMIT');
      return rowToProposal(updated);
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  return {
    enqueue,
    getProposal,
    listProposals,
    countPending,
    resolveProposal,
    close() {
      db.close();
    },
  };
}

export function rejectPendingProposal({ proposalQueue, proposalId, reviewer = 'maintainer', reason = 'rejected-by-reviewer' }) {
  const existing = proposalQueue.getProposal(proposalId);
  if (!existing) {
    return { status: 'not_found', proposal: null };
  }
  if (existing.status !== 'pending') {
    return { status: existing.status, proposal: existing, replayed: true };
  }
  const updated = proposalQueue.resolveProposal(proposalId, {
    status: 'rejected',
    reviewer,
    resolutionReason: reason,
  });
  return { status: 'rejected', proposal: updated, replayed: false };
}

async function resolveCommittedManifestMatch({ repoPath, revision, ref }) {
  const manifestFiles = listCommittedManifestFiles(repoPath, revision);
  const matches = [];
  for (const rel of manifestFiles) {
    let raw = '';
    try {
      raw = gitText(repoPath, ['show', `${revision}:${rel}`]);
    } catch {
      continue;
    }
    const rows = [];
    for (const line of raw.split(/\r?\n/).filter(Boolean)) {
      try {
        rows.push(JSON.parse(line));
      } catch {
        return { manifestFiles, matches: [], corruptFile: rel };
      }
    }
    if (rows.some((row) => matchesManifest(row, ref))) {
      matches.push(rel);
    }
  }
  return { manifestFiles, matches, corruptFile: null };
}

export async function applyPendingProposal({
  proposalQueue,
  proposalId,
  manifest = null,
  repoPath = null,
  sourceStore = null,
  dbPath = null,
  store,
  lease,
  principal,
  allowedRoots = [],
  autoSeal = false,
  actor = null,
  policyVersion = 'policy-2026.12.1',
  riskLevel = 'low',
  reviewer = null,
}) {
  const proposal = proposalQueue.getProposal(proposalId);
  if (!proposal) {
    return { status: 'not_found', proposal: null };
  }
  if (proposal.status !== 'pending') {
    return { status: proposal.status, proposal, replayed: true };
  }

  let effectiveRepoPath = repoPath;
  let effectiveSourceStore = sourceStore;
  const effectiveActor = actor ?? principal?.agent_id ?? null;

  if (manifest !== null) {
    if (!principal || typeof principal.agent_id !== 'string' || principal.agent_id !== effectiveActor) {
      return { status: 'denied', reason: 'actor-principal-mismatch', proposal };
    }
    const auth = authorizeForestWrite({
      manifest,
      actor: effectiveActor,
      repoId: proposal.repo_id,
      scope: proposal.scope,
    });
    if (auth.status !== 'allow') {
      return { status: 'denied', reason: auth.reason, proposal };
    }
    effectiveRepoPath = auth.repo.path;
    effectiveSourceStore = auth.repo.source_store;
  }

  if (!effectiveRepoPath || !effectiveSourceStore) {
    throw new TypeError('applyPendingProposal requires repoPath/sourceStore (or Forest manifest)');
  }

  const currentHead = readHeadOrNull(effectiveRepoPath);
  if (!currentHead) {
    const blocked = proposalQueue.resolveProposal(proposalId, {
      status: 'blocked',
      reviewer: reviewer ?? effectiveActor,
      resolutionReason: 'repo-head-missing',
    });
    return { status: 'blocked', reason: 'repo-head-missing', proposal: blocked };
  }

  let manifestFiles = [];
  let effectiveBaseRepoCommit = proposal.base_repo_commit;
  let effectiveSourceCommit = proposal.base_repo_commit;
  let evidenceRef;
  let sourceEpisodeRef;

  if (proposal.evidence_mode === 'pointer') {
    if (currentHead !== proposal.base_repo_commit) {
      const blocked = proposalQueue.resolveProposal(proposalId, {
        status: 'blocked',
        reviewer: reviewer ?? effectiveActor,
        resolutionReason: 'base-revision-drift',
      });
      return { status: 'blocked', reason: 'base-revision-drift', proposal: blocked };
    }
    if (!hasCommittedManifestChanges(effectiveRepoPath, currentHead)) {
      const blocked = proposalQueue.resolveProposal(proposalId, {
        status: 'blocked',
        reviewer: reviewer ?? effectiveActor,
        resolutionReason: 'c1-manifest-commit-required',
      });
      return { status: 'blocked', reason: 'c1-manifest-commit-required', proposal: blocked };
    }
    manifestFiles = listCommittedManifestFiles(effectiveRepoPath, currentHead);
    if (manifestFiles.length === 0) {
      const blocked = proposalQueue.resolveProposal(proposalId, {
        status: 'blocked',
        reviewer: reviewer ?? effectiveActor,
        resolutionReason: 'committed-manifest-missing',
      });
      return { status: 'blocked', reason: 'committed-manifest-missing', proposal: blocked };
    }
    const ev = proposal.evidence;
    evidenceRef = {
      asset_id: ev.asset_id,
      object_hash: ev.object_hash,
      locator: ev.locator,
    };
    sourceEpisodeRef = {
      capture_id: ev.capture_id,
      segment_hash: ev.segment_hash ?? null,
      locator: ev.locator,
    };
  } else {
    const ev = proposal.evidence;
    if (path.basename(effectiveSourceStore) !== 'source-store') {
      const blocked = proposalQueue.resolveProposal(proposalId, {
        status: 'blocked',
        reviewer: reviewer ?? effectiveActor,
        resolutionReason: 'source-store-layout-unsupported',
      });
      return { status: 'blocked', reason: 'source-store-layout-unsupported', proposal: blocked };
    }
    const captureRoot = path.dirname(effectiveSourceStore);
    const cas = await readCasObject({ sourceStore: effectiveSourceStore, hash: ev.object_hash });
    const expected = ev.object_hash.startsWith('sha256:') ? ev.object_hash : `sha256:${ev.object_hash}`;
    if (cas.status !== 'ok' || cas.sha256 !== expected) {
      const blocked = proposalQueue.resolveProposal(proposalId, {
        status: 'blocked',
        reviewer: reviewer ?? effectiveActor,
        resolutionReason: cas.status !== 'ok' ? cas.reason : 'tampered-object',
      });
      return { status: 'blocked', reason: blocked.resolution_reason, proposal: blocked };
    }

    const refMatch = {
      capture_id: ev.capture_id,
      asset_id: ev.asset_id,
      object_hash: ev.object_hash,
      locator: ev.locator,
    };
    const alreadyCommitted = await resolveCommittedManifestMatch({
      repoPath: effectiveRepoPath,
      revision: currentHead,
      ref: refMatch,
    });
    if (alreadyCommitted.corruptFile) {
      const blocked = proposalQueue.resolveProposal(proposalId, {
        status: 'blocked',
        reviewer: reviewer ?? effectiveActor,
        resolutionReason: 'committed-manifest-corrupt',
      });
      return { status: 'blocked', reason: 'committed-manifest-corrupt', corrupt_file: alreadyCommitted.corruptFile, proposal: blocked };
    }

    let segmentHash = ev.segment_hash ?? null;
    if (alreadyCommitted.matches.length === 1) {
      if (currentHead !== proposal.base_repo_commit) {
        const blocked = proposalQueue.resolveProposal(proposalId, {
          status: 'blocked',
          reviewer: reviewer ?? effectiveActor,
          resolutionReason: 'base-revision-drift',
        });
        return { status: 'blocked', reason: 'base-revision-drift', proposal: blocked };
      }
      manifestFiles = alreadyCommitted.manifestFiles;
      effectiveBaseRepoCommit = currentHead;
      effectiveSourceCommit = currentHead;
    } else {
      if (!autoSeal) {
        return { status: 'needs_seal_or_c1', reason: 'source-not-sealed-or-uncommitted', proposal };
      }
      if (currentHead !== proposal.base_repo_commit) {
        const blocked = proposalQueue.resolveProposal(proposalId, {
          status: 'blocked',
          reviewer: reviewer ?? effectiveActor,
          resolutionReason: 'base-revision-drift',
        });
        return { status: 'blocked', reason: 'base-revision-drift', proposal: blocked };
      }
      const sealed = await sealSession({ root: captureRoot, sessionId: ev.session_id, flush: true });
      const rows = await readCapturedEvents(captureRoot, ev.session_id);
      const matched = rows.find((row) => row.seq === ev.seq && row.capture_id === ev.capture_id);
      if (!matched) {
        const blocked = proposalQueue.resolveProposal(proposalId, {
          status: 'blocked',
          reviewer: reviewer ?? effectiveActor,
          resolutionReason: 'captured-event-missing-after-seal',
        });
        return { status: 'blocked', reason: 'captured-event-missing-after-seal', proposal: blocked };
      }
      const seg = sealed.segments.find((s) => s.state === 'sealed' && s.firstSeq <= ev.seq && ev.seq <= s.lastSeq)
        ?? sealed.segments[0];
      if (seg?.sha256) segmentHash = seg.sha256;

      // Ensure source-manifest exists and commit C1 via isolated temp index
      const c1Res = await commitManifestFromStore({
        repoPath: effectiveRepoPath,
        sourceStore: effectiveSourceStore,
        allowedRoots,
      });
      if (c1Res.changed) {
        let parentCommit = null;
        try {
          parentCommit = gitText(effectiveRepoPath, ['rev-parse', '--verify', `${c1Res.manifestCommit}^`]);
        } catch {
          parentCommit = null;
        }
        if (parentCommit !== proposal.base_repo_commit) {
          const blocked = proposalQueue.resolveProposal(proposalId, {
            status: 'blocked',
            reviewer: reviewer ?? effectiveActor,
            resolutionReason: 'base-revision-drift',
          });
          return { status: 'blocked', reason: 'base-revision-drift', proposal: blocked };
        }
      } else if (c1Res.manifestCommit !== proposal.base_repo_commit) {
        const blocked = proposalQueue.resolveProposal(proposalId, {
          status: 'blocked',
          reviewer: reviewer ?? effectiveActor,
          resolutionReason: 'base-revision-drift',
        });
        return { status: 'blocked', reason: 'base-revision-drift', proposal: blocked };
      }
      manifestFiles = c1Res.manifestFiles;
      effectiveBaseRepoCommit = c1Res.manifestCommit;
      effectiveSourceCommit = c1Res.manifestCommit;
    }

    evidenceRef = {
      asset_id: ev.asset_id,
      object_hash: ev.object_hash,
      locator: ev.locator,
    };
    sourceEpisodeRef = {
      capture_id: ev.capture_id,
      segment_hash: segmentHash,
      locator: ev.locator,
    };
  }

  const writeArgs = {
    manifestFiles,
    sourceCommit: effectiveSourceCommit,
    baseRepoCommit: effectiveBaseRepoCommit,
    baseMemoryRevision: proposal.base_memory_revision,
    changeKind: proposal.change_kind,
    kind: proposal.kind,
    title: proposal.title,
    content: proposal.content,
    certainty: proposal.certainty,
    targetMemoryIds: proposal.target_memory_ids,
    supersedes: proposal.supersedes,
    contradicts: proposal.contradicts,
    evidenceRef,
    sourceEpisodeRef,
    policyVersion,
    riskLevel,
    requester: {
      kind: 'agent',
      session_id: proposal.evidence?.session_id ?? null,
      assignment_id: proposal.proposal_id,
      display_name: proposal.actor,
    },
  };

  let res;
  if (manifest !== null) {
    res = await forestWrite({
      manifest,
      actor: effectiveActor,
      repoId: proposal.repo_id,
      scope: proposal.scope,
      dbPath,
      store,
      lease,
      principal,
      ...writeArgs,
    });
  } else {
    res = await submitAndApplyMaintenance({
      repoPath: effectiveRepoPath,
      sourceStore: effectiveSourceStore,
      repoId: proposal.repo_id,
      scope: proposal.scope,
      dbPath,
      store,
      lease,
      principal,
      ...writeArgs,
    });
  }

  if (res.status === 'applied') {
    const c1Commit = res.c1 ?? res.apply_result?.items?.[0]?.manifest_commit ?? effectiveSourceCommit ?? null;
    const c2Commit = res.c2 ?? res.apply_result?.items?.[0]?.memory_unit_commit ?? null;
    const applied = proposalQueue.resolveProposal(proposalId, {
      status: 'applied',
      linkedRequestId: res.request_id ?? null,
      appliedMemoryId: res.unit?.memory_id ?? null,
      c1Commit,
      c2Commit,
      reviewer: reviewer ?? effectiveActor,
      resolutionReason: 'applied',
    });
    return { ...res, c1: c1Commit, c2: c2Commit, proposal: applied };
  }

  const applyReasons = res.apply_result?.items?.[0]?.reasons?.filter(Boolean) ?? [];
  const verifyReasons = res.verification?.reasons?.filter(Boolean) ?? [];
  const reason = res.reason
    ?? (applyReasons.length > 0 ? applyReasons.join('; ') : null)
    ?? (verifyReasons.length > 0 ? verifyReasons.join('; ') : null)
    ?? (res.verification?.checks?.base_revision_matches?.value === 'false' ? 'base-revision-drift' : res.status);
  const blocked = proposalQueue.resolveProposal(proposalId, {
    status: 'blocked',
    linkedRequestId: res.request_id ?? null,
    reviewer: reviewer ?? effectiveActor,
    resolutionReason: String(reason),
  });
  return { ...res, status: 'blocked', reason: String(reason), proposal: blocked };
}

export async function readProposalSourceManifestPath(repoPath, revision, relPath) {
  return readFile(path.join(repoPath, relPath.replaceAll('/', path.sep)), 'utf8').catch(() => gitText(repoPath, ['show', `${revision}:${relPath}`]));
}
