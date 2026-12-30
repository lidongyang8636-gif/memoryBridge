/**
 * RecallPlan 1.0 · R5 regression-candidate anonymizer and 3-gate promotion checker.
 * Implements DESIGN §9: candidates extracted from real delegations MUST be
 * anonymized and pass independent review of `source_provenance`,
 * `authorization`, and `criteria` before entering the next benchmark revision.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { canonicalJson, isPlainObject, sha256Utf8 } from '../canonical.mjs';
import { traceDelegation } from './report.mjs';

const SECRET_RE = /(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}/g;
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const WIN_PATH_RE = /[A-Za-z]:\\[A-Za-z0-9._\-\\]+/g;
const POSIX_PATH_RE = /(?<![A-Za-z0-9:/])\/(?:Users|home|tmp|var|etc|opt|mnt)\/[A-Za-z0-9._\-/]+/g;
const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;

export const REQUIRED_REVIEW_GATES = Object.freeze([
  'source_provenance',
  'authorization',
  'criteria',
]);

export const FORBIDDEN_AUTO_REVIEWERS = Object.freeze(new Set([
  'agent',
  'auto',
  'self',
  'system',
  'bot',
  'ai',
  'llm',
  'model',
  'assistant',
]));

function normalizeReviewerName(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

export function redactForCandidate(text) {
  if (typeof text !== 'string') return text;
  return text
    .replace(SECRET_RE, '<REDACTED_SECRET>')
    .replace(EMAIL_RE, '<REDACTED_EMAIL>')
    .replace(WIN_PATH_RE, '<REDACTED_PATH>')
    .replace(POSIX_PATH_RE, '<REDACTED_PATH>')
    .replace(IPV4_RE, '<REDACTED_IP>');
}

function findHygieneIssues(serialized) {
  const issues = [];
  if (/(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}/.test(serialized)) issues.push('residual-secret');
  if (/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/.test(serialized)) issues.push('residual-email');
  if (/[A-Za-z]:\\[A-Za-z0-9._\-\\]+/.test(serialized)) issues.push('residual-windows-path');
  if (/(?<![A-Za-z0-9:/])\/(?:Users|home|tmp|var|etc|opt|mnt)\/[A-Za-z0-9._\-/]+/.test(serialized)) issues.push('residual-posix-path');
  return issues;
}

export function extractRegressionCandidate({ windowDir, requestId, outPath, mode = 'anonymized' }) {
  if (mode !== 'anonymized') {
    throw new TypeError(`extractRegressionCandidate: unsupported mode "${String(mode)}" (only "anonymized" is supported)`);
  }
  const absOut = path.resolve(outPath);
  if (existsSync(absOut)) {
    throw new Error(`extractRegressionCandidate: output file already exists "${absOut}"`);
  }
  const trace = traceDelegation(windowDir, requestId);
  if (!trace) {
    throw new Error(`extractRegressionCandidate: request_id "${requestId}" not found in window`);
  }
  if (!trace.has_opened) {
    throw new Error(`extractRegressionCandidate: missing-delegation-opened for request_id "${requestId}"`);
  }
  if (!trace.has_mount_observation) {
    throw new Error(`extractRegressionCandidate: missing-mount-observation for request_id "${requestId}"`);
  }
  if (trace.version_matches_window === false) {
    throw new Error(`extractRegressionCandidate: pack-binding-mismatch for request_id "${requestId}"`);
  }

  const candidateId = `cand_${sha256Utf8(`${trace.window_id}:${trace.request_id}`).slice(0, 12)}`;
  const body = {
    schema_version: 1,
    phase: 'R5',
    mode: 'anonymized',
    candidate_id: candidateId,
    source_window_id: trace.window_id,
    created_at: new Date().toISOString(),
    pack_binding: trace.pack_binding,
    final_state: trace.final_state,
    task_summary_redacted: redactForCandidate(trace.what_was_asked ?? ''),
    mount_summary: trace.mount_observations.map((m) => ({
      rendered_bytes: m.rendered_bytes,
      copy_count: m.copy_count,
      reconciliation_ok: m.reconciliation_ok,
      total_tokens: m.total_tokens,
      thinking_bytes: m.thinking_bytes,
    })),
    message_outcomes: trace.messages.map((m) => ({
      delivery_outcome: m.delivery_outcome,
      receipt_present: m.receipt_present,
      summary_redacted: m.summary ? redactForCandidate(m.summary) : null,
    })),
    followups_redacted: trace.followups.map((f) => ({
      kind: f.kind,
      summary_redacted: redactForCandidate(f.summary),
    })),
    adjudication_shapes: trace.independent_adjudications.map((a) => ({
      verdict: redactForCandidate(a.verdict),
      applicable_scope: redactForCandidate(a.applicable_scope),
      has_reuse_authorization: Boolean(a.reuse_authorization_ref),
      covers_count: a.covers_request_ids.length,
    })),
    agent_internal_approvals_count: trace.agent_internal_approvals.length,
    recovered_from_human_adjudication: Boolean(trace.recovered_from_adjudication_id),
    acceptance_state: trace.acceptance_state ?? 'missing_evidence',
    had_independent_acceptance: trace.acceptance_verified === true,
  };

  const contentSha = sha256Utf8(canonicalJson(body));
  const candidate = {
    ...body,
    candidate_content_sha256: contentSha,
    promotion_state: 'pending_review',
    review_gate: {
      source_provenance: { status: 'pending', reviewer: '', reference: '' },
      authorization: { status: 'pending', reviewer: '', reference: '' },
      criteria: { status: 'pending', reviewer: '', reference: '' },
    },
  };

  // Sanity hygiene check before writing
  const hygieneIssues = findHygieneIssues(JSON.stringify(body));
  if (hygieneIssues.length > 0) {
    throw new Error(`extractRegressionCandidate: hygiene check failed: ${hygieneIssues.join(', ')}`);
  }

  mkdirSync(path.dirname(absOut), { recursive: true });
  writeFileSync(absOut, `${JSON.stringify(candidate, null, 2)}\n`, 'utf8');
  return candidate;
}

export function approveCandidateGate({
  candidatePath,
  gate,
  reviewer,
  reference,
  status = 'approved',
}) {
  if (!REQUIRED_REVIEW_GATES.includes(gate)) {
    throw new TypeError(`approveCandidateGate: invalid gate "${String(gate)}" (expected ${REQUIRED_REVIEW_GATES.join('|')})`);
  }
  if (status !== 'approved' && status !== 'rejected') {
    throw new TypeError(`approveCandidateGate: invalid status "${String(status)}" (expected approved|rejected)`);
  }
  if (typeof reviewer !== 'string' || reviewer.trim().length === 0) {
    throw new TypeError('approveCandidateGate: reviewer must be a non-empty string');
  }
  if (typeof reference !== 'string' || reference.trim().length === 0) {
    throw new TypeError('approveCandidateGate: reference must be a non-empty string');
  }
  const trimmedReviewer = reviewer.trim();
  const trimmedRef = reference.trim();
  if (FORBIDDEN_AUTO_REVIEWERS.has(normalizeReviewerName(trimmedReviewer))) {
    throw new Error(`approveCandidateGate: auto-reviewer-forbidden ("${trimmedReviewer}")`);
  }

  const absPath = path.resolve(candidatePath);
  if (!existsSync(absPath)) {
    throw new Error(`approveCandidateGate: candidate file not found "${absPath}"`);
  }
  const candidate = JSON.parse(readFileSync(absPath, 'utf8'));
  const { candidate_content_sha256: claimedSha, promotion_state: _promoState, review_gate: currentGate, ...body } = candidate;
  const actualSha = sha256Utf8(canonicalJson(body));
  if (actualSha !== claimedSha) {
    throw new Error('approveCandidateGate: content-sha256-mismatch');
  }

  const nextGate = isPlainObject(currentGate) ? { ...currentGate } : {};
  nextGate[gate] = {
    status,
    reviewer: trimmedReviewer,
    reference: trimmedRef,
    reviewed_at: new Date().toISOString(),
  };

  const anyRejected = REQUIRED_REVIEW_GATES.some((k) => nextGate[k]?.status === 'rejected');
  const allApproved = REQUIRED_REVIEW_GATES.every(
    (k) => nextGate[k]?.status === 'approved'
      && typeof nextGate[k]?.reviewer === 'string' && nextGate[k].reviewer.trim().length > 0
      && typeof nextGate[k]?.reference === 'string' && nextGate[k].reference.trim().length > 0,
  );
  const hygieneIssues = findHygieneIssues(JSON.stringify(body));
  const nextState = anyRejected
    ? 'rejected'
    : (allApproved && hygieneIssues.length === 0 ? 'ready_to_promote' : 'pending_review');

  const updated = {
    ...body,
    candidate_content_sha256: claimedSha,
    promotion_state: nextState,
    review_gate: nextGate,
  };
  writeFileSync(absPath, `${JSON.stringify(updated, null, 2)}\n`, 'utf8');
  return verifyCandidatePromotionGate(absPath);
}

export function verifyCandidatePromotionGate(candidatePath, {
  requireDistinctReviewers = false,
  forbidSelfReviewers = [],
  requireVerifiedAcceptance = false,
} = {}) {
  const absPath = path.resolve(candidatePath);
  if (!existsSync(absPath)) {
    return {
      ok: false,
      reason: 'missing-candidate',
      hygiene_ok: false,
      hygiene_issues: [],
      promotable: false,
      missing_gates: [...REQUIRED_REVIEW_GATES],
      reviewers_distinct: 0,
      auto_reviewer_violations: [],
      acceptance_verified: false,
      policy_failures: [],
      promotion_state: null,
    };
  }
  let candidate;
  try {
    candidate = JSON.parse(readFileSync(absPath, 'utf8'));
  } catch {
    return {
      ok: false,
      reason: 'invalid-json',
      hygiene_ok: false,
      hygiene_issues: [],
      promotable: false,
      missing_gates: [...REQUIRED_REVIEW_GATES],
      reviewers_distinct: 0,
      auto_reviewer_violations: [],
      acceptance_verified: false,
      policy_failures: [],
      promotion_state: null,
    };
  }
  if (!isPlainObject(candidate) || candidate.schema_version !== 1 || candidate.phase !== 'R5') {
    return {
      ok: false,
      reason: 'invalid-schema',
      hygiene_ok: false,
      hygiene_issues: [],
      promotable: false,
      missing_gates: [...REQUIRED_REVIEW_GATES],
      reviewers_distinct: 0,
      auto_reviewer_violations: [],
      acceptance_verified: false,
      policy_failures: [],
      promotion_state: null,
    };
  }

  const { candidate_content_sha256: claimedSha, promotion_state: promoState, review_gate: gate, ...body } = candidate;
  const actualSha = sha256Utf8(canonicalJson(body));
  if (actualSha !== claimedSha) {
    return {
      ok: false,
      reason: 'content-sha256-mismatch',
      hygiene_ok: false,
      hygiene_issues: [],
      promotable: false,
      missing_gates: [...REQUIRED_REVIEW_GATES],
      reviewers_distinct: 0,
      auto_reviewer_violations: [],
      acceptance_verified: false,
      policy_failures: [],
      promotion_state: promoState ?? null,
    };
  }

  const hygieneIssues = findHygieneIssues(JSON.stringify(body));
  const hygieneOk = hygieneIssues.length === 0;

  const missingGates = [];
  const autoReviewerViolations = [];
  const distinctReviewers = new Set();
  const forbiddenSelfSet = new Set(
    (Array.isArray(forbidSelfReviewers) ? forbidSelfReviewers : [])
      .map((r) => normalizeReviewerName(r))
      .filter(Boolean),
  );
  let selfApprovalHit = false;

  for (const key of REQUIRED_REVIEW_GATES) {
    const g = gate?.[key];
    const normReviewer = normalizeReviewerName(g?.reviewer);
    if (normReviewer && FORBIDDEN_AUTO_REVIEWERS.has(normReviewer)) {
      autoReviewerViolations.push({ gate: key, reviewer: g.reviewer });
    }
    if (
      !isPlainObject(g)
      || g.status !== 'approved'
      || typeof g.reviewer !== 'string' || g.reviewer.trim().length === 0
      || typeof g.reference !== 'string' || g.reference.trim().length === 0
    ) {
      missingGates.push(key);
    } else if (!FORBIDDEN_AUTO_REVIEWERS.has(normReviewer)) {
      distinctReviewers.add(normReviewer);
      if (forbiddenSelfSet.has(normReviewer)) selfApprovalHit = true;
    }
  }

  const acceptanceVerified = (
    candidate.acceptance_state === 'verified_accepted'
    && candidate.had_independent_acceptance === true
  );
  const policyFailures = [];
  if (autoReviewerViolations.length > 0) {
    policyFailures.push('auto-reviewer-forbidden');
  }
  if (requireDistinctReviewers && distinctReviewers.size < 2) {
    policyFailures.push('insufficient-distinct-reviewers');
  }
  if (selfApprovalHit) {
    policyFailures.push('self-approval-forbidden');
  }
  if (requireVerifiedAcceptance && !acceptanceVerified) {
    policyFailures.push('unverified-acceptance');
  }

  const promotable = hygieneOk && missingGates.length === 0 && policyFailures.length === 0;
  return {
    ok: hygieneOk,
    candidate_id: candidate.candidate_id,
    candidate_content_sha256: claimedSha,
    hygiene_ok: hygieneOk,
    hygiene_issues: hygieneIssues,
    promotable,
    missing_gates: missingGates,
    reviewers_distinct: distinctReviewers.size,
    auto_reviewer_violations: autoReviewerViolations,
    acceptance_verified: acceptanceVerified,
    policy_failures: policyFailures,
    promotion_state: promotable ? 'ready_to_promote' : (promoState ?? 'pending_review'),
  };
}
