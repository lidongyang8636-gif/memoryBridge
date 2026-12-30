import { verifySourceRef, gitRead, fullCommit } from '../memory-capture/proof.mjs';
import { isValidStrongSourceRef, isValidWeakSourceRef, parseUnit, sourceRefKind } from '../memory-capture/unit.mjs';
import { getGrant } from './capability.mjs';
import { deterministicId, canonicalJson, checks as CHECKS, sha256 } from './request.mjs';
import { pendingCommitAffects, readPendingCommitState } from '../memory-capture/pending.mjs';

export function aggregateChecks(checks, observed=false) {
  const values=CHECKS.map(key=>checks[key]?.value??'unknown');
  return values.includes('false')?'fail':values.includes('unknown')?'unknown':observed?'observed':'pass';
}
const check=(value,detail)=>({value:value===true?'true':value===false?'false':'unknown',detail:String(detail??'').slice(0,512)});

export async function memoryRevision(repoPath,revision,memoryIds=[]) {
  if(!memoryIds.length)return 'none';
  const files=(await gitRead(repoPath,['ls-tree','-r','--name-only',revision,'memories'])).trim().split('\n').filter(Boolean);
  const found=[];
  for(const f of files){const raw=await gitRead(repoPath,['show',`${revision}:${f}`]);const unit=parseUnit(raw);if(memoryIds.includes(unit.memory_id))found.push([unit.memory_id,sha256(raw)]);}
  if(found.length!==new Set(memoryIds).size)return null;
  return sha256(canonicalJson(found.sort(([a],[b])=>a.localeCompare(b))));
}

// This entry reads evidence itself. Caller-supplied boolean evidence is never a
// source of pass; aggregateChecks exists separately for truth-table unit tests.
export async function verifyCandidate({candidate,context={},version={}}={}) {
  const refs=candidate?.source_refs??candidate?.source_episode_refs??[];
  const subject={form:'candidate',ref:candidate?.ingest_id?`${candidate.ingest_id}#${candidate.candidate_seq??0}`:candidate?.candidate_id??'unknown'};
  const policy=context.policyVersion??candidate?.policy_version??'unknown';
  const bound={repo_commits:context.repoPath&&fullCommit(context.baseCommit)?{[context.repoId??'unknown']:context.baseCommit}:{},
    index_revision:version.index_revision??'unknown',pointer_verification_version:'source-proof/v2'};
  const values=Object.fromEntries(CHECKS.map(k=>[k,check('unknown','missing context')]));
  const reasons=[];
  try {
    const pendingState = await readPendingCommitState(context.sourceStore);
    const pendingCommit = pendingCommitAffects({
      pending: pendingState.rows,
      repoId: context.repoId ?? null,
      row: {
        repo_id: context.repoId ?? null,
        memory_id: candidate?.memory_id ?? candidate?.target_memory_id ?? null,
        repo_commit: refs.find(ref => typeof ref.repo_commit === 'string')?.repo_commit ?? null,
        object_hashes: refs.map(ref => ref.object_hash).filter(Boolean),
      },
    });
    if (pendingCommit) reasons.push('pending-commit');
    if(!Array.isArray(refs)||!refs.length)values.source_verified=check('unknown','missing-source-refs');
    else if(refs.some((ref) => {
      const kind = sourceRefKind(ref);
      return kind === 'weak' ? !isValidWeakSourceRef(ref) : kind !== 'strong' || !isValidStrongSourceRef(ref);
    }))values.source_verified=check(false,'invalid-source-ref');
    else {
      const proofs=await Promise.all(refs.map(ref=>verifySourceRef({repoPath:context.repoPath,sourceStore:context.sourceStore,ref})));
      reasons.push(...proofs.map(p=>p.reason).filter(Boolean));
      const hasWeak = refs.some((ref) => sourceRefKind(ref) === 'weak');
      values.source_verified=check(proofs.some(p=>['tampered','invalid'].includes(p.status))?false:!hasWeak && proofs.every(p=>p.status==='verified')?true:'unknown',reasons.join(','));
      values.pointer_verified=check(proofs.some(p=>p.status==='invalid')?false:pendingCommit?'unknown':!hasWeak && proofs.every(p=>p.status==='verified')?true:'unknown',reasons.join(','));
    }
    if(context.repoPath&&fullCommit(context.baseCommit)) {
      const current=(await gitRead(context.repoPath,['rev-parse','HEAD'])).trim();
      const revision=await memoryRevision(context.repoPath,current,context.targetMemoryIds??[]);
      values.base_revision_matches=check(current===context.baseCommit && revision!==null && revision===context.baseMemoryRevision,'explicit repo and Unit revision');
    }
    values.conflict_policy_allows=check(context.policyVersion===candidate?.policy_version && context.policyAllowed===true?true:
      context.policyAllowed===false?false:'unknown','explicit policy decision');
    const grant=getGrant(context.principal);
    values.writer_authorized=check(grant&&grant.repoPath===context.repoPath&&grant.repoId===context.repoId&&grant.scope===context.scope?true:'unknown','Maintenance capability for exact repo/scope');
  }catch(error){reasons.push(error.message);}
  const verdict=aggregateChecks(values,candidate?.observed===true);
  const result={subject,verdict,checks:values,version_bound:bound,reasons:[...new Set(reasons)],policy_version:policy,verified_at:new Date().toISOString()};
  result.verify_id=deterministicId('vfy',{candidate,values,bound,policy,verdict});
  return result;
}
