/**
 * Shared deterministic human-acceptance semantics for RecallPlan 1.0 · R5 (IC-13).
 *
 * Ensures Window (write gate), Report (aggregate denominator), Trace (per-request
 * inspection), and Candidate (regression extraction) ALL consume the exact same
 * verdict classification — so an explicit human rejection (`verdict: "rejected"`),
 * pending review, scope mismatch, missing evidence, or unknown free-text verdict
 * can NEVER be counted as an independent acceptance.
 */

export const ACCEPTANCE_STATES = Object.freeze([
  'verified_accepted',
  'verified_rejected',
  'pending',
  'missing_evidence',
  'scope_mismatch',
  'unknown_verdict',
]);

export const ACCEPTED_VERDICTS = new Set([
  'approved',
  'accepted',
  'pass',
  'passed',
  'verified_accepted',
]);

export const REJECTED_VERDICTS = new Set([
  'rejected',
  'denied',
  'fail',
  'failed',
  'overturned',
  'verified_rejected',
]);

export const PENDING_VERDICTS = new Set([
  'pending',
  'deferred',
  'needs_review',
  'hold',
]);

/**
 * Evaluate whether `independentAcceptanceId` substantiates independent human
 * acceptance for `requestId` against the recorded `adjudications` array.
 */
export function evaluateAcceptanceState({ requestId, independentAcceptanceId, adjudications = [] }) {
  if (!independentAcceptanceId || typeof independentAcceptanceId !== 'string' || independentAcceptanceId.trim().length === 0) {
    return {
      state: 'missing_evidence',
      accepted: false,
      adjudication_id: null,
      verdict: null,
      reason: 'no-acceptance-id',
    };
  }
  const targetAdjId = independentAcceptanceId.trim();
  const matched = Array.isArray(adjudications)
    ? adjudications.find(
      (adj) => adj
        && adj.adjudication_id === targetAdjId
        && adj.kind === 'independent_human',
    )
    : null;

  if (!matched) {
    return {
      state: 'missing_evidence',
      accepted: false,
      adjudication_id: targetAdjId,
      verdict: null,
      reason: 'unbacked-acceptance-id',
    };
  }

  const covers = Array.isArray(matched.covers_request_ids) ? matched.covers_request_ids : [];
  if (!covers.includes(requestId)) {
    return {
      state: 'scope_mismatch',
      accepted: false,
      adjudication_id: targetAdjId,
      verdict: matched.verdict ?? null,
      reason: 'scope-mismatch',
    };
  }

  const rawVerdict = typeof matched.verdict === 'string' ? matched.verdict : null;
  const norm = rawVerdict ? rawVerdict.trim().toLowerCase() : '';

  if (ACCEPTED_VERDICTS.has(norm)) {
    return {
      state: 'verified_accepted',
      accepted: true,
      adjudication_id: targetAdjId,
      verdict: rawVerdict,
      reason: null,
    };
  }
  if (REJECTED_VERDICTS.has(norm)) {
    return {
      state: 'verified_rejected',
      accepted: false,
      adjudication_id: targetAdjId,
      verdict: rawVerdict,
      reason: 'human-rejected',
    };
  }
  if (PENDING_VERDICTS.has(norm)) {
    return {
      state: 'pending',
      accepted: false,
      adjudication_id: targetAdjId,
      verdict: rawVerdict,
      reason: 'human-pending',
    };
  }
  return {
    state: 'unknown_verdict',
    accepted: false,
    adjudication_id: targetAdjId,
    verdict: rawVerdict,
    reason: 'unknown-verdict',
  };
}
