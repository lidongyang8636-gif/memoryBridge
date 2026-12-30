import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { readFile, realpath } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  assertIsolatedRepo,
  commitMemoryUnits as defaultCommit,
  verifyCommittedOperation,
} from '../memory-capture/commit.mjs';
import { relativePath } from '../memory-capture/proof.mjs';
import { hasWeakSourceRefs, KIND_DIRECTORY } from '../memory-capture/unit.mjs';
import { getGrant, transitionPermit } from './capability.mjs';
import { deterministicId } from './request.mjs';
import { memoryRevision } from './verify.mjs';

const exec = promisify(execFile);
const fullCommit = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);

async function gitHead(repo) {
  return (await exec('git', ['rev-parse', 'HEAD'], {
    cwd: repo,
    windowsHide: true,
  })).stdout.trim();
}

function bodyOf(request) {
  return request.request_json ?? request;
}

function itemReport(requestId, result, details = {}) {
  return {
    request_id: requestId,
    result,
    terminal: details.terminal ?? true,
    manifest_commit: details.c1 ?? null,
    memory_unit_commit: details.c2 ?? null,
    reasons: details.reasons ?? [],
    degraded: details.degraded ?? [],
  };
}

function leaseObject(lease) {
  if (!lease) return null;
  return {
    repo_id: lease.repoId ?? lease.repo_id,
    scope: lease.scope,
    lease_id: lease.lease_id ?? `lease-${lease.fencing_token}`,
    fencing_token: lease.fencing_token,
    expires_at: new Date(lease.expires_at).toISOString(),
  };
}

function outcomeOf(items) {
  if (items.every(item => ['applied', 'skipped-idempotent'].includes(item.result))) {
    return 'all-applied';
  }
  if (items.every(item => ['rejected', 'blocked', 'superseded'].includes(item.result))) {
    return 'all-rejected';
  }
  if (items.every(item => item.result === 'unknown')) return 'unknown';
  return 'partial';
}

function pathAllowed(file, roots) {
  return roots.some(root => file === root || file.startsWith(`${root}/`));
}

function validatePaths({ body, manifestFiles, units, grant }) {
  const manifests = manifestFiles.map(file => relativePath(file, 'source-manifest'));
  const unitFiles = units.map(unit =>
    relativePath(`memories/${KIND_DIRECTORY[unit.kind]}/${unit.memory_id}.md`, 'memories'));
  for (const file of [...manifests, ...unitFiles]) {
    if (!pathAllowed(file, grant.paths)) {
      throw new Error(`path outside Maintenance grant: ${file}`);
    }
  }
  if (!manifests.length) throw new Error('at least one source manifest is required');
  return { manifests, unitFiles };
}

function validateEvidenceBinding(body, units) {
  if (!Array.isArray(units) || units.length === 0) throw new Error('non-empty Memory Units required');
  if (units.some(hasWeakSourceRefs)) throw new Error('weak source refs cannot be applied canonically');
  for (const unit of units) {
    if (unit.kind !== body.proposed_change.kind || unit.body !== body.proposed_change.content) {
      throw new Error('Memory Unit content does not match proposed_change');
    }
    if (unit.repo_id && unit.repo_id !== body.impact_scope.repos[0]) {
      throw new Error('Memory Unit repo does not match request scope');
    }
    if (unit.scope && !body.impact_scope.scopes.includes(unit.scope)) {
      throw new Error('Memory Unit scope does not match request scope');
    }
    for (const ref of unit.source_refs ?? []) {
      const evidence = body.evidence_refs.find(item =>
        item.asset_id === ref.asset_id
        && item.object_hash === ref.object_hash
        && item.locator === ref.locator);
      const episode = body.source_episode_refs.find(item => item.locator === ref.locator);
      if (!evidence || !episode) {
        throw new Error(`Memory Unit source is not bound to request evidence: ${ref.asset_id}`);
      }
    }
  }
}

function operationFile(repo, requestId) {
  const digest = createHash('sha256').update(requestId).digest('hex');
  return path.join(repo, '.memory', 'operations', `${digest}.json`);
}

async function readOperation(repo, requestId) {
  try {
    return JSON.parse(await readFile(operationFile(repo, requestId), 'utf8'));
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

function claimLeaseFacts(store, requestId) {
  const claimed = store.getHistory(requestId).find(event => event.to === 'claimed');
  const detail = claimed?.detail ?? claimed;
  if (!detail?.lease_id || !Number.isSafeInteger(detail.fencing_token)) return null;
  return {
    lease_id: detail.lease_id,
    fencing_token: detail.fencing_token,
  };
}

function transition(store, principal, request, from, to, facts) {
  const permit = transitionPermit(principal, request, from, to, facts);
  return store.transition(request.request_id, to, { authorization: permit });
}

export async function applyRequests({
  principal,
  requests,
  repoPath,
  manifestFiles = [],
  units,
  unitGroups,
  store,
  lease,
  leaseToken,
  repoId,
  scope,
  commitFn = defaultCommit,
  rebuildIndex,
  ttlMs = 30_000,
  sourceStore,
  sourceCommit = null,
  guard = async () => {},
}) {
  const applyId = deterministicId('apy', {
    repoId,
    scope,
    requests: requests.map(request => request.request_id ?? request.request_json?.request_id),
  });
  const appliedAt = new Date().toISOString();
  const grant = getGrant(principal);
  const items = [];
  if (!grant) {
    return {
      apply_id: applyId,
      lease: leaseObject(leaseToken),
      items: requests.map(request => itemReport(
        request.request_id ?? request.request_json?.request_id,
        'rejected',
        { reasons: ['maintenance capability missing'] },
      )),
      outcome: 'all-rejected',
      index_state: 'fresh',
      applied_at: appliedAt,
    };
  }

  const repo = await assertIsolatedRepo(repoPath, { allowedRoots: grant.allowedRoots ?? [] });
  const source = await realpath(sourceStore);
  if (grant.repoPath !== repo || grant.sourceStore !== source
      || grant.repoId !== repoId || grant.scope !== scope) {
    return {
      apply_id: applyId,
      lease: leaseObject(leaseToken),
      items: requests.map(request => itemReport(
        request.request_id ?? request.request_json?.request_id,
        'rejected',
        { reasons: ['maintenance capability does not match exact repo/scope/source'] },
      )),
      outcome: 'all-rejected',
      index_state: 'fresh',
      applied_at: appliedAt,
    };
  }

  let acquired = leaseToken;
  let leaseValidated = false;
  if (acquired) {
    try {
      await lease.validate({
        repoId,
        scope,
        fencingToken: acquired.fencing_token,
        owner: principal.agent_id,
      });
      leaseValidated = true;
    } catch {
      acquired = null;
    }
  } else {
    acquired = await lease.acquire({
      repoId,
      scope,
      owner: principal.agent_id,
      ttlMs,
    }).catch(() => null);
    leaseValidated = Boolean(acquired);
  }
  const leaseInfo = acquired ? {
    ...acquired,
    repoId,
    repo_id: repoId,
    scope,
    lease_id: acquired.lease_id ?? `lease-${acquired.fencing_token}`,
  } : null;

  let indexBehind = false;
  let retainLease = false;
  try {
    for (let index = 0; index < requests.length; index++) {
      const supplied = requests[index];
      const requestId = supplied.request_id ?? supplied.request_json?.request_id;
      const live = store.getRequest(requestId);
      if (!live) {
        items.push(itemReport(requestId, 'rejected', { reasons: ['request not found'] }));
        continue;
      }
      const body = bodyOf(live);
      if (live.status === 'applied') {
        const applied = store.getHistory(requestId).find(event => event.to === 'applied');
        items.push(itemReport(requestId, 'skipped-idempotent', {
          c1: applied?.manifest_commit,
          c2: applied?.memory_unit_commit,
          reasons: ['request already applied'],
        }));
        continue;
      }
      if (['superseded', 'rejected', 'blocked', 'unknown'].includes(live.status)) {
        items.push(itemReport(requestId, live.status, {
          reasons: [`request is terminal: ${live.status}`],
        }));
        continue;
      }
      if (live.status !== 'approved' || body.verification_result?.verdict !== 'pass') {
        items.push(itemReport(requestId, 'rejected', {
          reasons: ['request is not approved with verify.pass'],
        }));
        continue;
      }
      if (!leaseValidated || !leaseInfo) {
        const blocked = transition(store, principal, body, 'approved', 'blocked', {
          reason: 'lease unavailable',
        });
        items.push(itemReport(requestId, 'blocked', {
          reasons: [blocked.request_json.status_history.at(-1).reason],
        }));
        continue;
      }

      const claimedLease = claimLeaseFacts(store, requestId);
      if (!claimedLease
          || claimedLease.lease_id !== leaseInfo.lease_id
          || claimedLease.fencing_token !== leaseInfo.fencing_token) {
        transition(store, principal, body, 'approved', 'blocked', {
          reason: 'claim lease/fencing token mismatch',
        });
        items.push(itemReport(requestId, 'blocked', {
          reasons: ['claim lease/fencing token mismatch'],
        }));
        continue;
      }

      let requestUnits;
      try {
        requestUnits = unitGroups?.[index] ?? units;
        validateEvidenceBinding(body, requestUnits);
        validatePaths({
          body,
          manifestFiles,
          units: requestUnits,
          grant,
        });
        if (await gitHead(repo) !== body.base_repo_commit) {
          throw new Error('base-repo-commit drift');
        }
        const revision = await memoryRevision(repo, body.base_repo_commit, body.target_memory_ids);
        if (revision !== body.base_memory_revision) {
          throw new Error('base-memory-revision drift');
        }
      } catch (error) {
        const isDrift = /base-.*drift/.test(error.message);
        if (isDrift) {
          transition(store, principal, body, 'approved', 'blocked', { reason: error.message });
          items.push(itemReport(requestId, 'blocked', { reasons: [error.message] }));
        } else {
          items.push(itemReport(requestId, 'rejected', { reasons: [error.message] }));
        }
        continue;
      }

      try {
        transition(store, principal, body, 'approved', 'applying', {
          lease: leaseInfo,
        });
        await lease.validate({
          repoId,
          scope,
          fencingToken: leaseInfo.fencing_token,
          owner: principal.agent_id,
        });
        if (await gitHead(repo) !== body.base_repo_commit) {
          throw new Error('base-repo-commit drift before C1');
        }
        const result = await commitFn({
          repoPath: repo,
          sourceStore: source,
          manifestFiles,
          units: requestUnits,
          operationId: requestId,
          baseCommit: body.base_repo_commit,
          allowedRoots: grant.allowedRoots ?? [],
          ...(sourceCommit ? { sourceCommit } : {}),
          guard: async stage => {
            await lease.validate({
              repoId,
              scope,
              fencingToken: leaseInfo.fencing_token,
              owner: principal.agent_id,
            });
            await guard(stage, {
              request: body,
              repoPath: repo,
              fencingToken: leaseInfo.fencing_token,
            });
          },
        });
        await lease.validate({
          repoId,
          scope,
          fencingToken: leaseInfo.fencing_token,
          owner: principal.agent_id,
        });
        if (await gitHead(repo) !== result.c2) throw new Error('C2 is not current canonical head');
        const proof = await verifyCommittedOperation({
          repoPath: repo,
          sourceStore: source,
          operationId: requestId,
          c1: result.c1,
          c2: result.c2,
        });
        if (!proof.ok) throw new Error(`commit proof failed: ${proof.reason}`);
        transition(store, principal, store.getRequest(requestId).request_json,
          'applying', 'applied', { c1: result.c1, c2: result.c2 });
        let indexState = 'current';
        if (rebuildIndex) {
          try {
            await rebuildIndex({
              repoPath: repo,
              c1: result.c1,
              c2: result.c2,
            });
          } catch {
            indexState = 'behind';
            indexBehind = true;
          }
        }
        items.push(itemReport(requestId, 'applied', {
          c1: result.c1,
          c2: result.c2,
          degraded: indexState === 'behind' ? ['index.behind'] : [],
        }));
      } catch (error) {
        const current = store.getRequest(requestId);
        const operation = await readOperation(repo, requestId).catch(() => null);
        if (!error.outcomeUnknown && operation?.c2) {
          const proof = await verifyCommittedOperation({
            repoPath: repo,
            sourceStore: source,
            operationId: requestId,
            c1: operation.c1,
            c2: operation.c2,
          });
          if (proof.ok) {
            transition(store, principal, current.request_json, 'applying', 'applied', {
              c1: operation.c1,
              c2: operation.c2,
            });
            items.push(itemReport(requestId, 'applied', {
              c1: operation.c1,
              c2: operation.c2,
              degraded: ['recovered-known-commit'],
            }));
            continue;
          }
        }
        if (!error.outcomeUnknown && operation?.c1 && !operation.c2) {
          retainLease = true;
          items.push(itemReport(requestId, 'unknown', {
            c1: operation.c1,
            terminal: false,
            reasons: [error.message],
            degraded: ['recoverable-c1'],
          }));
          continue;
        }
        const terminal = error.outcomeUnknown ? 'unknown' : 'blocked';
        if (current?.status === 'applying') {
          transition(store, principal, current.request_json, 'applying', terminal, {
            reason: error.message,
          });
        }
        items.push(itemReport(requestId, terminal, {
          reasons: [error.message],
        }));
      }
    }
  } finally {
    if (leaseValidated && !retainLease) {
      await lease.release({
        repoId,
        scope,
        fencingToken: leaseInfo.fencing_token,
        owner: principal.agent_id,
      }).catch(() => {});
    }
  }

  return {
    apply_id: applyId,
    lease: leaseObject(leaseInfo),
    items,
    outcome: outcomeOf(items),
    index_state: indexBehind ? 'index.behind' : 'fresh',
    applied_at: appliedAt,
  };
}
