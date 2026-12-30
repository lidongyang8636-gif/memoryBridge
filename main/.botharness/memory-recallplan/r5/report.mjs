/**
 * RecallPlan 1.0 · R5 (B2) read-only O & T summary reporter and single-request tracer
 * (IC-06 + IC-06b read-side historical verification).
 *
 * Governance invariants:
 * - Full observation-window denominator counts ONLY opened delegations whose
 *   `(pack_id, revision, lock_content_sha256)` matches `window-meta.json`.
 * - Historical contaminated delegations are quarantined into `version_mismatch_delegations`.
 * - Orphans are isolated into `orphan_delegations`.
 * - Deduplicates `mount.observed` (`(request_id, mount_run_id)`), `message_id`, and `adjudication_id`.
 * - Verifies `independent_acceptance_id` resolves to an existing `independent_human`
 *   adjudication covering the request; unbacked claims go to `unverified_acceptance_claims`.
 * - Explicit `telemetry_coverage` distinguishes observed `0` from missing `null`.
 */

import { evaluateAcceptanceState } from './acceptance.mjs';
import { readObservationWindow } from './window.mjs';

function rate(num, den) {
  return den === 0 ? null : Math.round((num / den) * 1e6) / 1e6;
}

function matchesWindowBinding(ev, meta) {
  return (
    ev.pack_id === meta.pack_id
    && ev.revision === meta.revision
    && ev.lock_content_sha256 === meta.lock_content_sha256
  );
}

export function summarizeObservationWindow(windowDir) {
  const { meta, events } = readObservationWindow(windowDir);

  const delegations = new Map();
  const versionMismatchDelegations = new Set();
  const orphanDelegations = new Set();
  const seenMountKeys = new Set();
  const seenMessageIds = new Set();
  const seenAdjudicationIds = new Set();
  const humanAdjById = new Map();
  const unverifiedAcceptanceClaims = [];

  let totalMountObs = 0;
  let duplicateMountObsSkipped = 0;
  let reconciliationOk = 0;
  let totalTokens = 0;
  let totalThinkingBytes = 0;
  let totalCostCny = 0;
  let tokensObservedCount = 0;
  let tokensMissingCount = 0;
  let thinkingObservedCount = 0;
  let thinkingMissingCount = 0;
  let costObservedCount = 0;
  let costMissingCount = 0;
  let totalRetrievalOps = 0;
  let totalRecoveryOps = 0;

  const messageOutcomes = { delivered: 0, cancelled: 0, replaced: 0, failed: 0 };
  let totalMessages = 0;
  let presentationReceipts = 0;

  const humanAdjIds = new Set();
  const humanAdjCoveredRequests = new Set();
  const humanAdjudications = [];
  let agentInternalApprovals = 0;

  const followupCounts = { repeat_question: 0, overturn: 0, rework: 0 };
  let selfResolvedCount = 0;

  // Pass 1: register opened delegations (quarantining version mismatches) and human adjudications.
  for (const ev of events) {
    if (ev.event_type === 'delegation.opened') {
      if (!matchesWindowBinding(ev, meta)) {
        versionMismatchDelegations.add(ev.delegation_request_id);
        continue;
      }
      if (!delegations.has(ev.delegation_request_id)) {
        delegations.set(ev.delegation_request_id, {
          request_id: ev.delegation_request_id,
          final_state: 'open',
          independent_acceptance_id: null,
          self_resolved_before_send: false,
        });
      }
    } else if (ev.event_type === 'adjudication.recorded') {
      if (seenAdjudicationIds.has(ev.adjudication_id)) continue;
      seenAdjudicationIds.add(ev.adjudication_id);
      if (ev.kind === 'independent_human') {
        humanAdjIds.add(ev.adjudication_id);
        humanAdjById.set(ev.adjudication_id, new Set(ev.covers_request_ids ?? []));
        humanAdjudications.push(ev);
        for (const reqId of ev.covers_request_ids ?? []) {
          humanAdjCoveredRequests.add(reqId);
        }
      } else if (ev.kind === 'agent_internal') {
        agentInternalApprovals += 1;
      }
    }
  }

  for (const ev of events) {
    if (ev.event_type === 'delegation.opened' || ev.event_type === 'adjudication.recorded') {
      continue;
    } else if (ev.event_type === 'mount.observed') {
      if (versionMismatchDelegations.has(ev.delegation_request_id)) continue;
      if (!delegations.has(ev.delegation_request_id)) {
        orphanDelegations.add(ev.delegation_request_id);
      }
      const mountKey = `${ev.delegation_request_id}\0${ev.mount_run_id}`;
      if (seenMountKeys.has(mountKey)) {
        duplicateMountObsSkipped += 1;
        continue;
      }
      seenMountKeys.add(mountKey);
      totalMountObs += 1;
      if (ev.reconciliation_ok) reconciliationOk += 1;
      if (typeof ev.total_tokens === 'number') {
        totalTokens += ev.total_tokens;
        tokensObservedCount += 1;
      } else {
        tokensMissingCount += 1;
      }
      if (typeof ev.thinking_bytes === 'number') {
        totalThinkingBytes += ev.thinking_bytes;
        thinkingObservedCount += 1;
      } else {
        thinkingMissingCount += 1;
      }
      if (typeof ev.cost_cny_upper_bound === 'number') {
        totalCostCny += ev.cost_cny_upper_bound;
        costObservedCount += 1;
      } else {
        costMissingCount += 1;
      }
      totalRetrievalOps += ev.retrieval_ops ?? 0;
      totalRecoveryOps += ev.recovery_ops ?? 0;
    } else if (ev.event_type === 'message.dispatched') {
      if (versionMismatchDelegations.has(ev.delegation_request_id)) continue;
      if (!delegations.has(ev.delegation_request_id)) {
        orphanDelegations.add(ev.delegation_request_id);
      }
      if (seenMessageIds.has(ev.message_id)) continue;
      seenMessageIds.add(ev.message_id);
      totalMessages += 1;
      messageOutcomes[ev.delivery_outcome] = (messageOutcomes[ev.delivery_outcome] ?? 0) + 1;
      if (ev.receipt_present) presentationReceipts += 1;
    } else if (ev.event_type === 'delegation.followup') {
      if (versionMismatchDelegations.has(ev.delegation_request_id)) continue;
      if (!delegations.has(ev.delegation_request_id)) {
        orphanDelegations.add(ev.delegation_request_id);
      }
      followupCounts[ev.kind] = (followupCounts[ev.kind] ?? 0) + 1;
    } else if (ev.event_type === 'delegation.closed') {
      if (versionMismatchDelegations.has(ev.delegation_request_id)) continue;
      const rec = delegations.get(ev.delegation_request_id);
      if (!rec) {
        orphanDelegations.add(ev.delegation_request_id);
        continue;
      }
      rec.final_state = ev.final_state;
      rec.independent_acceptance_id = ev.independent_acceptance_id ?? null;
      rec.self_resolved_before_send = Boolean(ev.self_resolved_before_send);
    }
  }

  const stateCounts = { open: 0, delivered: 0, pending: 0, stalled: 0, cancelled: 0, reworked: 0 };
  let independentlyAcceptedCount = 0;
  for (const d of delegations.values()) {
    stateCounts[d.final_state] = (stateCounts[d.final_state] ?? 0) + 1;
    if (d.independent_acceptance_id) {
      const evalRes = evaluateAcceptanceState({
        requestId: d.request_id,
        independentAcceptanceId: d.independent_acceptance_id,
        adjudications: humanAdjudications,
      });
      if (evalRes.accepted) {
        independentlyAcceptedCount += 1;
      } else {
        unverifiedAcceptanceClaims.push({
          request_id: d.request_id,
          claimed_acceptance_id: d.independent_acceptance_id,
          acceptance_state: evalRes.state,
          verdict: evalRes.verdict,
          reason: evalRes.reason,
        });
      }
    }
    if (d.self_resolved_before_send) selfResolvedCount += 1;
  }

  return {
    schema_version: 1,
    phase: 'R5',
    window_id: meta.window_id,
    pack_id: meta.pack_id,
    revision: meta.revision,
    lock_content_sha256: meta.lock_content_sha256,
    event_count: events.length,
    orphan_delegations: [...orphanDelegations].sort(),
    version_mismatch_delegations: [...versionMismatchDelegations].sort(),
    unverified_acceptance_claims: unverifiedAcceptanceClaims,
    denominator: {
      total_delegations: delegations.size,
      by_final_state: stateCounts,
      independently_accepted_count: independentlyAcceptedCount,
    },
    machine_side_O: {
      total_mount_observations: totalMountObs,
      duplicate_mount_observations_skipped: duplicateMountObsSkipped,
      reconciliation_ok_count: reconciliationOk,
      reconciliation_rate: rate(reconciliationOk, totalMountObs),
      total_tokens: totalTokens,
      total_thinking_bytes: totalThinkingBytes,
      total_cost_cny_upper_bound: Math.round(totalCostCny * 1e9) / 1e9,
      telemetry_coverage: {
        tokens_observed_count: tokensObservedCount,
        tokens_missing_count: tokensMissingCount,
        thinking_observed_count: thinkingObservedCount,
        thinking_missing_count: thinkingMissingCount,
        cost_observed_count: costObservedCount,
        cost_missing_count: costMissingCount,
      },
      total_retrieval_ops: totalRetrievalOps,
      total_recovery_ops: totalRecoveryOps,
    },
    human_side_T: {
      independent_human_adjudications_distinct: humanAdjIds.size,
      independent_human_adjudication_covered_requests: humanAdjCoveredRequests.size,
      agent_internal_approvals_count: agentInternalApprovals,
      total_messages: totalMessages,
      message_outcomes: messageOutcomes,
      presentation_receipts_count: presentationReceipts,
      presentation_coverage_rate: rate(presentationReceipts, totalMessages),
      followup_counts: followupCounts,
      self_resolved_before_send_count: selfResolvedCount,
      self_resolved_note: 'observational_only_requires_paired_control_for_causal_claim',
    },
  };
}

export function traceDelegation(windowDir, requestId) {
  if (typeof requestId !== 'string' || requestId.trim().length === 0) {
    throw new TypeError('traceDelegation: requestId must be a non-empty string');
  }
  const target = requestId.trim();
  const { meta, events } = readObservationWindow(windowDir);

  let opened = null;
  const mountObservations = [];
  const seenMountRunIds = new Set();
  const messages = [];
  const seenMsgIds = new Set();
  const independentAdjudications = [];
  const agentInternalApprovals = [];
  const seenAdjIds = new Set();
  const followups = [];
  const closeHistory = [];
  let closed = null;

  const allAdjudicationEvents = [];
  for (const ev of events) {
    if (ev.event_type === 'adjudication.recorded') {
      allAdjudicationEvents.push(ev);
    }
    if (ev.event_type === 'delegation.opened' && ev.delegation_request_id === target) {
      opened = ev;
    } else if (ev.event_type === 'mount.observed' && ev.delegation_request_id === target) {
      if (seenMountRunIds.has(ev.mount_run_id)) continue;
      seenMountRunIds.add(ev.mount_run_id);
      mountObservations.push({
        mount_run_id: ev.mount_run_id,
        rendered_bytes: ev.rendered_bytes,
        copy_count: ev.copy_count,
        reconciliation_ok: ev.reconciliation_ok,
        total_tokens: ev.total_tokens ?? null,
        thinking_bytes: ev.thinking_bytes ?? null,
        cost_cny_upper_bound: ev.cost_cny_upper_bound ?? null,
        retrieval_ops: ev.retrieval_ops ?? 0,
        recovery_ops: ev.recovery_ops ?? 0,
        occurred_at: ev.occurred_at,
      });
    } else if (ev.event_type === 'message.dispatched' && ev.delegation_request_id === target) {
      if (seenMsgIds.has(ev.message_id)) continue;
      seenMsgIds.add(ev.message_id);
      messages.push({
        message_id: ev.message_id,
        delivery_outcome: ev.delivery_outcome,
        receipt_present: ev.receipt_present,
        summary: ev.summary ?? null,
        occurred_at: ev.occurred_at,
      });
    } else if (ev.event_type === 'adjudication.recorded' && (ev.covers_request_ids ?? []).includes(target)) {
      if (seenAdjIds.has(ev.adjudication_id)) continue;
      seenAdjIds.add(ev.adjudication_id);
      const record = {
        adjudication_id: ev.adjudication_id,
        verdict: ev.verdict,
        covers_request_ids: ev.covers_request_ids,
        source_quote_pointer: ev.source_quote_pointer,
        applicable_scope: ev.applicable_scope,
        reuse_authorization_ref: ev.reuse_authorization_ref ?? null,
        occurred_at: ev.occurred_at,
      };
      if (ev.kind === 'independent_human') independentAdjudications.push(record);
      else agentInternalApprovals.push(record);
    } else if (ev.event_type === 'delegation.followup' && ev.delegation_request_id === target) {
      followups.push({
        kind: ev.kind,
        summary: ev.summary,
        occurred_at: ev.occurred_at,
      });
    } else if (ev.event_type === 'delegation.closed' && ev.delegation_request_id === target) {
      closed = ev;
      closeHistory.push({
        final_state: ev.final_state,
        independent_acceptance_id: ev.independent_acceptance_id ?? null,
        correction_reference: ev.correction_reference ?? null,
        supersedes_event_id: ev.supersedes_event_id ?? null,
        occurred_at: ev.occurred_at,
      });
    }
  }

  if (!opened && mountObservations.length === 0 && messages.length === 0 && followups.length === 0 && !closed) {
    return null;
  }

  const versionMatchesWindow = Boolean(opened && matchesWindowBinding(opened, meta));
  const acceptanceEval = evaluateAcceptanceState({
    requestId: target,
    independentAcceptanceId: closed?.independent_acceptance_id ?? null,
    adjudications: allAdjudicationEvents,
  });

  return {
    window_id: meta.window_id,
    request_id: target,
    has_opened: Boolean(opened),
    has_mount_observation: mountObservations.length > 0,
    version_matches_window: versionMatchesWindow,
    acceptance_state: acceptanceEval.state,
    acceptance_verified: acceptanceEval.accepted,
    what_was_asked: opened?.task_summary ?? null,
    pack_binding: opened
      ? {
        pack_id: opened.pack_id,
        revision: opened.revision,
        lock_content_sha256: opened.lock_content_sha256,
      }
      : {
        pack_id: meta.pack_id,
        revision: meta.revision,
        lock_content_sha256: meta.lock_content_sha256,
      },
    mount_observations: mountObservations,
    messages,
    independent_adjudications: independentAdjudications,
    agent_internal_approvals: agentInternalApprovals,
    followups,
    close_history: closeHistory,
    final_state: closed?.final_state ?? 'open',
    recovered_from_adjudication_id: closed?.recovered_from_adjudication_id ?? null,
    independent_acceptance_id: closed?.independent_acceptance_id ?? null,
    self_resolved_before_send: Boolean(closed?.self_resolved_before_send),
  };
}
