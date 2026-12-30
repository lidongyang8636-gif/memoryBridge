import { readFileSync } from 'node:fs';
import path from 'node:path';
import { realpath } from 'node:fs/promises';

const stateMachine = JSON.parse(
  readFileSync(new URL('./state-machine.json', import.meta.url), 'utf8'),
);
const grants = new WeakMap();
const transitions = new WeakMap();
const fullCommit = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);

export async function createIsolatedMaintenancePrincipal({
  repoPath,
  sourceStore,
  repoId,
  scope,
  agentId = 'maintenance-test',
  allowedRoots = [],
}) {
  if (!Array.isArray(allowedRoots) || allowedRoots.some(r => typeof r !== 'string' || r.trim().length === 0)) {
    throw new TypeError('allowedRoots must be an array of non-empty strings');
  }
  const repo = await realpath(repoPath);
  const source = await realpath(sourceStore);
  if (path.dirname(source) !== path.dirname(repo) || path.basename(source) !== 'source-store') {
    throw new Error('isolated source-store sibling required');
  }
  const resolvedAllowedRoots = await Promise.all(allowedRoots.map(r => realpath(r)));
  if (resolvedAllowedRoots.length > 0 && !resolvedAllowedRoots.some(root => {
    const r = path.relative(root, repo);
    return r && !r.startsWith('..') && !path.isAbsolute(r);
  })) {
    throw new Error('repoPath escapes explicit allowedRoots');
  }
  if (!repoId || !scope || !agentId) throw new Error('repo/scope/agent required');
  const token = Object.freeze({ kind: 'maintenance_agent', agent_id: agentId });
  grants.set(token, {
    repoPath: repo,
    sourceStore: source,
    repoId,
    scope,
    agentId,
    paths: ['source-manifest', 'memories'],
    allowedRoots: resolvedAllowedRoots,
  });
  return token;
}

export function getGrant(principal) {
  return principal && typeof principal === 'object' ? grants.get(principal) : undefined;
}

function requireLeaseFacts(facts) {
  const lease = facts.lease ?? facts;
  if (!lease.lease_id || !Number.isSafeInteger(lease.fencing_token) || lease.fencing_token < 1) {
    throw new Error('valid lease identity and fencing token required');
  }
  const expiresAt = typeof lease.expires_at === 'number'
    ? new Date(lease.expires_at).toISOString()
    : lease.expires_at ?? null;
  return {
    lease_id: lease.lease_id,
    fencing_token: lease.fencing_token,
    expires_at: expiresAt,
  };
}

export function transitionPermit(principal, request, from, to, facts = {}) {
  const grant = getGrant(principal);
  if (!grant
      || !request?.impact_scope?.repos?.includes(grant.repoId)
      || !request?.impact_scope?.scopes?.includes(grant.scope)) {
    throw new Error('maintenance capability missing');
  }
  if (request.status !== from) throw new Error(`transition source mismatch: ${request.status} != ${from}`);
  if (!(stateMachine.transitions[from] ?? []).includes(to)) {
    throw new Error(`invalid transition: ${from} -> ${to}`);
  }

  const record = {
    requestId: request.request_id,
    from,
    to,
    actor: grant.agentId,
  };
  if (from === 'pending' && to === 'claimed') {
    Object.assign(record, requireLeaseFacts(facts));
  } else if (from === 'claimed' && to === 'approved') {
    const verification = facts.verification_result;
    if (verification?.verdict !== 'pass') {
      throw new Error('approved requires verification_result.verdict=pass');
    }
    if (!/^vfy_[0-9A-HJKMNP-TV-Z]{26}$/.test(verification.verify_id ?? '')
        || !Number.isFinite(Date.parse(verification.verified_at))) {
      throw new Error('approved requires a complete verification result');
    }
    if (!Array.isArray(request.evidence_refs) || request.evidence_refs.length === 0) {
      throw new Error('approved requires evidence_refs');
    }
    if (request.risk?.level === 'high' && facts.human_confirmed !== true) {
      throw new Error('high-risk request requires explicit human confirmation');
    }
    record.verification_result = {
      verify_id: verification.verify_id,
      verdict: verification.verdict,
      verified_at: verification.verified_at,
    };
  } else if (from === 'approved' && to === 'applying') {
    const lease = requireLeaseFacts(facts.lease ?? facts);
    if (!lease.expires_at || !Number.isFinite(Date.parse(lease.expires_at))) {
      throw new Error('applying requires lease expiry');
    }
    record.lease = {
      repo_id: grant.repoId,
      scope: grant.scope,
      lease_id: lease.lease_id,
      fencing_token: lease.fencing_token,
      expires_at: lease.expires_at,
    };
  } else if (from === 'applying' && to === 'applied') {
    if (!fullCommit(facts.c1) || !fullCommit(facts.c2)) {
      throw new Error('applied requires exact C1 and C2 commits');
    }
    record.manifest_commit = facts.c1;
    record.memory_unit_commit = facts.c2;
  } else if (to === 'superseded') {
    if (!/^rq_[0-9A-HJKMNP-TV-Z]{26}$/.test(facts.caused_by_request_id ?? '')) {
      throw new Error('superseded requires caused_by_request_id');
    }
    record.caused_by_request_id = facts.caused_by_request_id;
  } else if (['blocked', 'rejected', 'unknown'].includes(to)) {
    if (typeof facts.reason !== 'string' || !facts.reason.trim()) {
      throw new Error(`${to} transition requires reason`);
    }
    record.reason = facts.reason;
  }

  const permit = Object.freeze({});
  transitions.set(permit, Object.freeze(record));
  return permit;
}

export function assertTransitionPermit(permit, requestId, from, to) {
  const record = permit && typeof permit === 'object' ? transitions.get(permit) : undefined;
  if (!record
      || record.requestId !== requestId
      || record.from !== from
      || record.to !== to) {
    throw new Error('authorized transition permit required');
  }
  return record;
}

export function permitFacts(permit, requestId, from, to) {
  return assertTransitionPermit(permit, requestId, from, to);
}
