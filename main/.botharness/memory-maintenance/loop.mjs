import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { assertIsolatedRepo, verifyCommittedOperation } from '../memory-capture/commit.mjs';
import { matchesManifest } from '../memory-capture/proof.mjs';
import { KIND_DIRECTORY, parseUnit, pointerId as computePointerId, validateUnit } from '../memory-capture/unit.mjs';
import { buildIndex, openIndex } from '../memory-recall/index.mjs';
import { applyRequests } from './apply.mjs';
import { transitionPermit } from './capability.mjs';
import { deterministicId, sha256 } from './request.mjs';
import { memoryRevision, verifyCandidate } from './verify.mjs';

function gitBuffer(repoPath, args, { input } = {}) {
  const env = { ...process.env };
  for (const key of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR']) delete env[key];
  Object.assign(env, {
    GIT_AUTHOR_NAME: 'memoryBridge P6 Loop',
    GIT_COMMITTER_NAME: 'memoryBridge P6 Loop',
    GIT_AUTHOR_EMAIL: 'p6-loop@memorybridge.local',
    GIT_COMMITTER_EMAIL: 'p6-loop@memorybridge.local',
  });
  return execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'core.hooksPath=NUL', ...args], {
    cwd: repoPath,
    env,
    input,
    windowsHide: true,
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

function gitText(repoPath, args) {
  return gitBuffer(repoPath, args).toString('utf8').trimEnd();
}

function gitHead(repoPath) {
  try {
    return gitText(repoPath, ['rev-parse', '--verify', 'HEAD']).trim();
  } catch {
    return null;
  }
}

async function listManifestFiles(sourceStore) {
  const dir = path.join(sourceStore, 'source-manifest');
  const entries = await readdir(dir, { withFileTypes: true }).catch((error) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  return entries
    .filter((entry) => entry.isFile() && entry.name.endsWith('.jsonl'))
    .map((entry) => `source-manifest/${entry.name}`)
    .sort();
}

export async function commitManifestFromStore({ repoPath, sourceStore, allowedRoots = [] }) {
  const repo = await assertIsolatedRepo(repoPath, { allowedRoots });
  const manifestFiles = await listManifestFiles(sourceStore);
  if (manifestFiles.length === 0) {
    throw new Error('source-manifest is empty in sourceStore');
  }
  const currentHead = gitHead(repo);
  const updates = [];
  let changed = false;

  for (const rel of manifestFiles) {
    const src = path.join(sourceStore, rel.replaceAll('/', path.sep));
    const dst = path.join(repo, rel.replaceAll('/', path.sep));
    const content = await readFile(src, 'utf8');
    if (!content.endsWith('\n')) {
      throw new Error(`manifest must end with LF: ${rel}`);
    }
    let prior = '';
    if (currentHead) {
      try {
        prior = gitText(repo, ['show', `${currentHead}:${rel}`]);
        if (prior && !prior.endsWith('\n')) prior += '\n';
      } catch {
        prior = '';
      }
    }
    if (prior && !content.startsWith(prior)) {
      throw new Error(`manifest append-only prefix changed: ${rel}`);
    }
    if (content !== prior) changed = true;
    updates.push({ rel, dst, content });
  }

  if (!changed && currentHead) {
    return { manifestFiles, manifestCommit: currentHead, changed: false };
  }

  // Use an isolated temporary index rooted at currentHead so we never drop
  // Units previously published via update-ref in commit.mjs (which leaves the
  // shared .git/index untouched).
  const memoryDir = path.join(repo, '.memory');
  await mkdir(memoryDir, { recursive: true });
  const tempIndex = path.join(memoryDir, `c1-index-${Date.now()}-${process.pid}`);
  const indexEnv = { ...process.env, GIT_INDEX_FILE: tempIndex };
  for (const key of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR']) delete indexEnv[key];
  Object.assign(indexEnv, {
    GIT_AUTHOR_NAME: 'memoryBridge P6 Loop',
    GIT_COMMITTER_NAME: 'memoryBridge P6 Loop',
    GIT_AUTHOR_EMAIL: 'p6-loop@memorybridge.local',
    GIT_COMMITTER_EMAIL: 'p6-loop@memorybridge.local',
  });
  const gitWithIndex = (args, input) => execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'core.hooksPath=NUL', ...args], {
    cwd: repo,
    env: indexEnv,
    input,
    windowsHide: true,
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['pipe', 'pipe', 'pipe'],
  }).toString('utf8').trimEnd();

  try {
    await rm(tempIndex, { force: true });
    gitWithIndex(currentHead ? ['read-tree', currentHead] : ['read-tree', '--empty']);
    for (const item of updates) {
      const blob = gitWithIndex(['hash-object', '-w', '--stdin'], Buffer.from(item.content, 'utf8'));
      gitWithIndex(['update-index', '--add', '--cacheinfo', `100644,${blob},${item.rel}`]);
    }
    const tree = gitWithIndex(['write-tree']);
    const manifestCommit = gitWithIndex([
      'commit-tree',
      tree,
      ...(currentHead ? ['-p', currentHead] : []),
      '-m',
      `memory C1 manifest sync\n\nFiles: ${manifestFiles.join(', ')}`,
    ]);
    gitText(repo, ['update-ref', 'HEAD', manifestCommit, currentHead ?? '0'.repeat(40)]);
    for (const item of updates) {
      await mkdir(path.dirname(item.dst), { recursive: true });
      await writeFile(item.dst, item.content, 'utf8');
    }
    return { manifestFiles, manifestCommit, changed: true };
  } finally {
    await rm(tempIndex, { force: true });
  }
}

export async function loadCanonicalUnitsFromRepo({ repoPath, repoId, revision = 'HEAD' }) {
  if (typeof repoId !== 'string' || repoId.trim().length === 0) {
    throw new TypeError('repoId is required');
  }
  const commit = gitText(repoPath, ['rev-parse', '--verify', revision]).trim();
  const unitFiles = gitText(repoPath, ['ls-tree', '-r', '--name-only', commit, '--', 'memories'])
    .split(/\r?\n/)
    .filter((name) => name.endsWith('.md'))
    .sort();
  const records = [];
  for (const rel of unitFiles) {
    const text = gitBuffer(repoPath, ['show', `${commit}:${rel}`]).toString('utf8');
    const unit = parseUnit(text);
    validateUnit(unit);
    const refs = Array.isArray(unit.source_refs) ? unit.source_refs : [];
    const sessionIds = [...new Set(refs.map((ref) => {
      return /^session:(.+?)(?:\/turn:\d+)?\/seq:\d+/.exec(ref.locator ?? '')?.[1] ?? null;
    }).filter(Boolean))].sort();
    const record = {
      memory_id: unit.memory_id,
      repo_id: repoId,
      scope: unit.scope ?? 'project',
      kind: unit.kind,
      title: unit.title,
      body: unit.body ?? '',
      session_ids: sessionIds,
      recorded_at: unit.recorded_at,
      repo_commit: commit,
      source_status: unit.source_status ?? unit.status ?? 'unknown',
      object_hashes: [...new Set(refs.map((ref) => ref.object_hash).filter(Boolean))].sort(),
      source_refs: refs,
    };
    if (Array.isArray(unit.supersedes) && unit.supersedes.length > 0) {
      record.supersedes = [...new Set(unit.supersedes)].sort();
    }
    if (Array.isArray(unit.contradicts) && unit.contradicts.length > 0) {
      record.contradicts = [...new Set(unit.contradicts)].sort();
    }
    records.push(record);
  }
  records.sort((a, b) => a.memory_id.localeCompare(b.memory_id));
  return { commit, records, unitFiles };
}

export async function rebuildV2IndexFromRepo({ repoPath, repoId, dbPath, revision = 'HEAD' }) {
  const { commit, records, unitFiles } = await loadCanonicalUnitsFromRepo({ repoPath, repoId, revision });
  const built = await buildIndex({ dbPath, records, projection: true });
  return {
    commit,
    index_revision: built.index_revision,
    count: built.count,
    unitFiles,
    records,
  };
}

async function readOperationRecord(repoPath, requestId) {
  const digest = createHash('sha256').update(requestId).digest('hex');
  const file = path.join(repoPath, '.memory', 'operations', `${digest}.json`);
  try {
    return JSON.parse(await readFile(file, 'utf8'));
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
}

function resolveClaimedLeaseFacts(history) {
  const claimedEvent = history.find((event) => event.to === 'claimed');
  const detail = claimedEvent?.detail ?? claimedEvent;
  if (!detail?.lease_id || !Number.isSafeInteger(detail.fencing_token)) return null;
  return {
    lease_id: detail.lease_id,
    fencing_token: detail.fencing_token,
  };
}

function assertReplayUnitMatch({ requestId, canonicalUnit, memoryId, title }) {
  if ((memoryId !== null && memoryId !== canonicalUnit.memory_id) || title !== canonicalUnit.title) {
    throw new Error(
      `idempotent replay mismatch for ${requestId}: committed unit is ${canonicalUnit.memory_id} `
      + `(title=${JSON.stringify(canonicalUnit.title)}), caller requested memoryId=${memoryId ?? 'auto'} `
      + `title=${JSON.stringify(title)}`,
    );
  }
}

async function readIndexRevisionIfPresent(dbPath) {
  if (!dbPath || !existsSync(dbPath)) return null;
  const opened = openIndex(dbPath);
  try {
    return opened.index_revision;
  } finally {
    opened.db.close();
  }
}

function resolveManifestPath({ repoPath, sourceCommit, manifestFiles, manifestPath, ref }) {
  if (manifestPath != null) return manifestPath;
  const matches = [];
  for (const file of manifestFiles) {
    let raw;
    try {
      raw = gitBuffer(repoPath, ['show', `${sourceCommit}:${file}`]).toString('utf8');
    } catch {
      continue;
    }
    const rows = raw.split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line));
    if (rows.some((row) => matchesManifest(row, ref))) {
      matches.push(file);
    }
  }
  if (matches.length === 1) return matches[0];
  if (matches.length === 0) {
    throw new Error(`unable to resolve manifestPath for asset=${ref.asset_id} capture=${ref.capture_id ?? 'n/a'} at ${sourceCommit}`);
  }
  throw new Error(`ambiguous manifestPath matches (${matches.join(', ')}) for asset=${ref.asset_id}`);
}

export async function submitAndApplyMaintenance({
  repoPath,
  sourceStore,
  repoId,
  scope = 'project',
  dbPath = null,
  store,
  lease,
  principal,
  manifestFiles,
  manifestPath = null,
  sourceCommit = null,
  changeKind = 'create',
  title,
  content,
  kind = 'fact',
  targetMemoryIds = [],
  supersedes = [],
  contradicts = [],
  evidenceRef,
  sourceEpisodeRef,
  credibility = 'direct_observation',
  certainty = 'certain',
  riskLevel = 'low',
  policyVersion = 'policy-2026.12.1',
  baseRepoCommit = null,
  baseMemoryRevision = null,
  memoryId = null,
  recordedAt = null,
  ttlMs = 60_000,
  requester = { kind: 'agent', session_id: null, assignment_id: null, display_name: 'p6-loop' },
}) {
  if (!Array.isArray(manifestFiles) || manifestFiles.length === 0) {
    throw new TypeError('manifestFiles must be a non-empty array');
  }
  if (!Array.isArray(supersedes)) {
    throw new TypeError('supersedes must be an array of memory_id strings');
  }
  if (!Array.isArray(contradicts)) {
    throw new TypeError('contradicts must be an array of memory_id strings');
  }
  if (!evidenceRef || !sourceEpisodeRef) {
    throw new TypeError('evidenceRef and sourceEpisodeRef are required');
  }
  const effectiveHead = baseRepoCommit ?? gitHead(repoPath);
  if (!effectiveHead) throw new Error('baseRepoCommit required for empty repository');
  const effectiveSourceCommit = sourceCommit ?? effectiveHead;
  if (sourceCommit !== null && effectiveSourceCommit !== effectiveHead) {
    throw new Error(
      `sourceCommit (${effectiveSourceCommit}) must equal baseRepoCommit (${effectiveHead}); pass explicit baseRepoCommit for replay or sync latest C1`,
    );
  }
  const effectiveBaseMemoryRevision = baseMemoryRevision !== null
    ? baseMemoryRevision
    : (changeKind === 'create'
      ? 'none'
      : await memoryRevision(repoPath, effectiveHead, targetMemoryIds));
  if (effectiveBaseMemoryRevision === null) {
    throw new Error(`unable to resolve base_memory_revision for targets: ${targetMemoryIds.join(',')}`);
  }
  const effectiveRecordedAt = recordedAt ?? new Date().toISOString();
  const normalizedEpisodeRef = {
    capture_id: sourceEpisodeRef.capture_id,
    segment_hash: sourceEpisodeRef.segment_hash ?? null,
    locator: sourceEpisodeRef.locator,
  };
  const normalizedEvidenceRef = {
    asset_id: evidenceRef.asset_id,
    object_hash: evidenceRef.object_hash,
    locator: evidenceRef.locator,
  };
  const effectiveManifestPath = resolveManifestPath({
    repoPath,
    sourceCommit: effectiveSourceCommit,
    manifestFiles,
    manifestPath,
    ref: {
      capture_id: normalizedEpisodeRef.capture_id,
      asset_id: normalizedEvidenceRef.asset_id,
      object_hash: normalizedEvidenceRef.object_hash,
      locator: normalizedEvidenceRef.locator,
    },
  });

  const strongRefBase = {
    kind: 'strong',
    capture_id: normalizedEpisodeRef.capture_id,
    asset_id: normalizedEvidenceRef.asset_id,
    object_hash: normalizedEvidenceRef.object_hash,
    locator: normalizedEvidenceRef.locator,
    repo_commit: effectiveSourceCommit,
    manifest_path: effectiveManifestPath,
    segment_hash: normalizedEpisodeRef.segment_hash,
  };
  const strongRef = {
    ...strongRefBase,
    pointer_id: computePointerId(strongRefBase),
  };

  const ingestId = deterministicId('ing', {
    repoId,
    scope,
    changeKind,
    evidence: normalizedEvidenceRef,
    episode: normalizedEpisodeRef,
    contentHash: sha256(content),
  });
  const unitId = memoryId ?? deterministicId('mru', {
    repoId,
    scope,
    changeKind,
    ingestId,
    contentHash: createHash('sha256').update(content).digest('hex'),
  });
  const unit = {
    memory_id: unitId,
    repo_id: repoId,
    kind,
    scope,
    title,
    body: content,
    recorded_at: effectiveRecordedAt,
    valid_time: { from: effectiveRecordedAt, to: null },
    credibility,
    source_status: 'verified',
    ...(supersedes.length > 0 ? { supersedes: [...new Set(supersedes)].sort() } : {}),
    ...(contradicts.length > 0 ? { contradicts: [...new Set(contradicts)].sort() } : {}),
    source_refs: [strongRef],
  };
  validateUnit(unit);
  const reqInput = {
    requester,
    ingest_id: ingestId,
    source_episode_refs: [normalizedEpisodeRef],
    target_memory_ids: targetMemoryIds,
    change_kind: changeKind,
    proposed_change: {
      kind,
      content,
      content_hash: sha256(content),
      certainty,
    },
    supersedes,
    contradicts,
    evidence_refs: [normalizedEvidenceRef],
    base_repo_commit: effectiveHead,
    base_memory_revision: effectiveBaseMemoryRevision,
    impact_scope: {
      repos: [repoId],
      scopes: [scope],
      kinds: [kind],
      affected_readers: 1,
    },
    verification_plan: {
      checks: [
        'source_verified',
        'pointer_verified',
        'base_revision_matches',
        'conflict_policy_allows',
        'writer_authorized',
      ],
      expected_verdict: 'pass',
      require_evidence_channel: true,
      policy_version: policyVersion,
    },
    rollback_plan: {
      strategy: 'revert-memory-unit-commit',
      revert_to: effectiveHead,
    },
    policy_version: policyVersion,
    risk: { level: riskLevel, reasons: [`p6-loop ${changeKind}`] },
  };

  const { request: created, history, replayed } = store.createRequest(reqInput);
  if (replayed && created.status === 'applied') {
    const appliedEvent = history.find((event) => event.to === 'applied');
    const c1 = appliedEvent?.detail?.manifest_commit ?? null;
    const c2 = appliedEvent?.detail?.memory_unit_commit ?? null;
    if (!c1 || !c2) {
      throw new Error(`applied request ${created.request_id} is missing canonical c1/c2 commit history`);
    }
    const proof = await verifyCommittedOperation({
      repoPath,
      operationId: created.request_id,
      c1,
      c2,
      sourceStore,
    });
    if (!proof.ok || !Array.isArray(proof.units) || proof.units.length !== 1) {
      throw new Error(
        `applied request canonical unit recovery failed for ${created.request_id}: `
        + `${proof.reason ?? `expected 1 unit in C2, found ${proof.units?.length ?? 0}`}`,
      );
    }
    const canonicalUnit = proof.units[0];
    assertReplayUnitMatch({
      requestId: created.request_id,
      canonicalUnit,
      memoryId,
      title,
    });
    const replayedIndexRev = await readIndexRevisionIfPresent(dbPath);
    return {
      request_id: created.request_id,
      replayed: true,
      recovered: false,
      status: 'applied',
      verification: created.request_json.verification_result ?? null,
      apply_result: {
        outcome: 'all-applied',
        items: [{
          request_id: created.request_id,
          result: 'skipped-idempotent',
          terminal: true,
          manifest_commit: c1,
          memory_unit_commit: c2,
          reasons: ['request already applied'],
          degraded: [],
        }],
      },
      unit: canonicalUnit,
      index_revision: replayedIndexRev,
    };
  }
  if (replayed && ['rejected', 'blocked', 'superseded', 'unknown'].includes(created.status)) {
    return {
      request_id: created.request_id,
      replayed: true,
      recovered: false,
      status: created.status,
      verification: created.request_json.verification_result ?? null,
      apply_result: null,
      unit: null,
      index_revision: null,
    };
  }

  const retireBeforeApply = (reason) => {
    try {
      const live = store.getRequest(created.request_id);
      if (live && (live.status === 'claimed' || live.status === 'approved')) {
        const blockPermit = transitionPermit(
          principal,
          live.request_json,
          live.status,
          'blocked',
          { reason },
        );
        store.transition(created.request_id, 'blocked', { authorization: blockPermit });
      }
    } catch {
      // Never mask the original failure during cleanup.
    }
  };

  if (replayed && (created.status === 'claimed' || created.status === 'approved')) {
    const claimedLease = resolveClaimedLeaseFacts(history);
    const activeLease = await lease.inspect(repoId, scope);
    const leaseMatches = Boolean(
      claimedLease
      && activeLease
      && activeLease.owner === principal.agent_id
      && activeLease.fencing_token === claimedLease.fencing_token
      && `lease-${activeLease.fencing_token}` === claimedLease.lease_id,
    );
    if (!leaseMatches) {
      const blockPermit = transitionPermit(
        principal,
        created.request_json,
        created.status,
        'blocked',
        { reason: 'claim lease expired, released, or fenced before apply; retired deterministically on retry' },
      );
      store.transition(created.request_id, 'blocked', { authorization: blockPermit });
      return {
        request_id: created.request_id,
        replayed: true,
        recovered: true,
        status: 'blocked',
        verification: created.request_json.verification_result ?? null,
        apply_result: null,
        unit: null,
        index_revision: null,
      };
    }

    await lease.validate({
      repoId,
      scope,
      fencingToken: activeLease.fencing_token,
      owner: principal.agent_id,
    });
    const leaseToken = {
      ...activeLease,
      lease_id: claimedLease.lease_id,
    };
    let handedToApply = false;
    let rebuiltRevision = null;
    let applyResult;
    let verification = created.request_json.verification_result ?? null;
    try {
      if (created.status === 'claimed') {
        verification = await verifyCandidate({
          candidate: {
            ingest_id: ingestId,
            candidate_seq: 0,
            policy_version: policyVersion,
            source_refs: [strongRef],
          },
          context: {
            repoPath,
            sourceStore,
            repoId,
            scope,
            principal,
            baseCommit: effectiveHead,
            baseMemoryRevision: effectiveBaseMemoryRevision,
            targetMemoryIds,
            policyVersion,
            policyAllowed: true,
          },
          version: { index_revision: 'p6-loop' },
        });
        if (verification.verdict !== 'pass') {
          const reason = `verification ${verification.verdict} on resume: ${verification.reasons.join(', ') || 'failed'}`;
          const blockPermit = transitionPermit(principal, created.request_json, 'claimed', 'blocked', { reason });
          store.transition(created.request_id, 'blocked', { authorization: blockPermit });
          await lease.release({
            repoId,
            scope,
            fencingToken: leaseToken.fencing_token,
            owner: principal.agent_id,
          }).catch(() => {});
          return {
            request_id: created.request_id,
            replayed: true,
            recovered: true,
            status: 'blocked',
            verification,
            apply_result: null,
            unit: null,
            index_revision: null,
          };
        }
        const approvePermit = transitionPermit(
          principal,
          created.request_json,
          'claimed',
          'approved',
          { verification_result: verification },
        );
        store.transition(created.request_id, 'approved', { authorization: approvePermit });
      }
      const approved = store.getRequest(created.request_id);
      if (approved.request_json.verification_result?.verdict !== 'pass') {
        const blockPermit = transitionPermit(
          principal,
          approved.request_json,
          'approved',
          'blocked',
          { reason: 'approved request missing passing verification result on resume' },
        );
        store.transition(created.request_id, 'blocked', { authorization: blockPermit });
        await lease.release({
          repoId,
          scope,
          fencingToken: leaseToken.fencing_token,
          owner: principal.agent_id,
        }).catch(() => {});
        return {
          request_id: created.request_id,
          replayed: true,
          recovered: true,
          status: 'blocked',
          verification: approved.request_json.verification_result ?? null,
          apply_result: null,
          unit: null,
          index_revision: null,
        };
      }
      verification = approved.request_json.verification_result;
      handedToApply = true;
      applyResult = await applyRequests({
        principal,
        requests: [approved],
        repoPath,
        sourceStore,
        manifestFiles,
        units: [unit],
        store,
        lease,
        leaseToken,
        repoId,
        scope,
        sourceCommit: effectiveSourceCommit,
        rebuildIndex: dbPath
          ? async ({ c2 }) => {
            const rebuilt = await rebuildV2IndexFromRepo({ repoPath, repoId, dbPath, revision: c2 });
            rebuiltRevision = rebuilt.index_revision;
          }
          : undefined,
      });
    } catch (err) {
      if (!handedToApply) {
        retireBeforeApply(`interrupted before apply on resume: ${err?.message ?? err}`);
        await lease.release({
          repoId,
          scope,
          fencingToken: leaseToken.fencing_token,
          owner: principal.agent_id,
        }).catch(() => {});
      }
      throw err;
    }
    return {
      request_id: created.request_id,
      replayed: true,
      recovered: true,
      status: store.getRequest(created.request_id).status,
      verification,
      apply_result: applyResult,
      unit,
      index_revision: rebuiltRevision,
    };
  }

  if (replayed && created.status === 'applying') {
    const claimedLease = resolveClaimedLeaseFacts(history);
    const releaseIfMatchingLease = async () => {
      if (!claimedLease) return;
      const activeLease = await lease.inspect(repoId, scope);
      if (
        activeLease
        && activeLease.owner === principal.agent_id
        && activeLease.fencing_token === claimedLease.fencing_token
        && `lease-${activeLease.fencing_token}` === claimedLease.lease_id
      ) {
        await lease.release({
          repoId,
          scope,
          fencingToken: activeLease.fencing_token,
          owner: principal.agent_id,
        }).catch(() => {});
      }
    };
    const op = await readOperationRecord(repoPath, created.request_id);
    if (op?.c1 && op?.c2) {
      const proof = await verifyCommittedOperation({
        repoPath,
        operationId: created.request_id,
        c1: op.c1,
        c2: op.c2,
        sourceStore,
      });
      if (proof.ok && Array.isArray(proof.units) && proof.units.length === 1) {
        const canonicalUnit = proof.units[0];
        assertReplayUnitMatch({
          requestId: created.request_id,
          canonicalUnit,
          memoryId,
          title,
        });
        const appliedPermit = transitionPermit(
          principal,
          created.request_json,
          'applying',
          'applied',
          { c1: op.c1, c2: op.c2 },
        );
        store.transition(created.request_id, 'applied', { authorization: appliedPermit });
        let rebuiltRevision = null;
        if (dbPath) {
          const rebuilt = await rebuildV2IndexFromRepo({ repoPath, repoId, dbPath, revision: op.c2 });
          rebuiltRevision = rebuilt.index_revision;
        }
        await releaseIfMatchingLease();
        return {
          request_id: created.request_id,
          replayed: true,
          recovered: true,
          status: 'applied',
          verification: created.request_json.verification_result ?? null,
          apply_result: {
            outcome: 'all-applied',
            items: [{
              request_id: created.request_id,
              result: 'applied',
              terminal: true,
              manifest_commit: op.c1,
              memory_unit_commit: op.c2,
              reasons: ['recovered-known-commit'],
              degraded: [],
            }],
          },
          unit: canonicalUnit,
          index_revision: rebuiltRevision,
        };
      }
    }
    if (op?.c1 && !op?.c2) {
      const unknownPermit = transitionPermit(
        principal,
        created.request_json,
        'applying',
        'unknown',
        { reason: 'applying interrupted after C1 before C2; requires explicit recovery' },
      );
      store.transition(created.request_id, 'unknown', { authorization: unknownPermit });
      return {
        request_id: created.request_id,
        replayed: true,
        recovered: true,
        status: 'unknown',
        verification: created.request_json.verification_result ?? null,
        apply_result: null,
        unit: null,
        index_revision: null,
      };
    }
    const blockPermit = transitionPermit(
      principal,
      created.request_json,
      'applying',
      'blocked',
      { reason: 'applying interrupted before C1; retired deterministically on retry' },
    );
    store.transition(created.request_id, 'blocked', { authorization: blockPermit });
    await releaseIfMatchingLease();
    return {
      request_id: created.request_id,
      replayed: true,
      recovered: true,
      status: 'blocked',
      verification: created.request_json.verification_result ?? null,
      apply_result: null,
      unit: null,
      index_revision: null,
    };
  }

  const verification = await verifyCandidate({
    candidate: {
      ingest_id: ingestId,
      candidate_seq: 0,
      policy_version: policyVersion,
      source_refs: [strongRef],
    },
    context: {
      repoPath,
      sourceStore,
      repoId,
      scope,
      principal,
      baseCommit: effectiveHead,
      baseMemoryRevision: effectiveBaseMemoryRevision,
      targetMemoryIds,
      policyVersion,
      policyAllowed: true,
    },
    version: { index_revision: 'p6-loop' },
  });

  if (verification.verdict !== 'pass') {
    return {
      request_id: created.request_id,
      replayed: false,
      recovered: false,
      status: store.getRequest(created.request_id).status,
      verification,
      apply_result: null,
      unit: null,
      index_revision: null,
    };
  }

  const acquired = await lease.acquire({
    repoId,
    scope,
    owner: principal.agent_id,
    ttlMs,
  });
  const leaseToken = {
    ...acquired,
    lease_id: `lease-${acquired.fencing_token}`,
  };

  let handedToApply = false;
  let rebuiltRevision = null;
  let applyResult;
  try {
    const claimPermit = transitionPermit(
      principal,
      created.request_json,
      'pending',
      'claimed',
      { lease_id: leaseToken.lease_id, fencing_token: leaseToken.fencing_token },
    );
    store.transition(created.request_id, 'claimed', { authorization: claimPermit });

    const claimed = store.getRequest(created.request_id);
    const approvePermit = transitionPermit(
      principal,
      claimed.request_json,
      'claimed',
      'approved',
      { verification_result: verification },
    );
    store.transition(created.request_id, 'approved', { authorization: approvePermit });
    const approved = store.getRequest(created.request_id);

    handedToApply = true;
    applyResult = await applyRequests({
      principal,
      requests: [approved],
      repoPath,
      sourceStore,
      manifestFiles,
      units: [unit],
      store,
      lease,
      leaseToken,
      repoId,
      scope,
      sourceCommit: effectiveSourceCommit,
      rebuildIndex: dbPath
        ? async ({ c2 }) => {
          const rebuilt = await rebuildV2IndexFromRepo({ repoPath, repoId, dbPath, revision: c2 });
          rebuiltRevision = rebuilt.index_revision;
        }
        : undefined,
    });
  } catch (err) {
    if (!handedToApply) {
      retireBeforeApply(`interrupted before apply: ${err?.message ?? err}`);
      await lease.release({
        repoId,
        scope,
        fencingToken: leaseToken.fencing_token,
        owner: principal.agent_id,
      }).catch(() => {});
    }
    throw err;
  }

  return {
    request_id: created.request_id,
    replayed: false,
    recovered: false,
    status: store.getRequest(created.request_id).status,
    verification,
    apply_result: applyResult,
    unit,
    index_revision: rebuiltRevision,
  };
}
