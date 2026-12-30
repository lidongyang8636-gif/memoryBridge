/**
 * RecallPlan 1.0 · R5 (B2) append-only observation window store (IC-06 + IC-06a + IC-16 + IC-18 hardened).
 *
 * Uses the unified `appendLedgerTransaction()` primitive from `ledger.mjs`
 * (exclusive `.lock`, ownership verification, byte-level crash-tail / missing-LF /
 * trailing-blank-line handling, durable `fsyncSync` writes) so R5 shares the exact
 * same durability and recovery semantics as RecallPlan runtime ledgers.
 *
 * Governance invariants:
 * - Enforces `pack_id`, `revision`, and `lock_content_sha256` match against `window-meta.json`.
 * - Enforces idempotent replay and conflict rejection on `delegation.opened`,
 *   `mount.observed` (`(request_id, mount_run_id)`), `message.dispatched` (`message_id`),
 *   `adjudication.recorded` (`adjudication_id`), and `delegation.closed` (requires
 *   `correction_reference` to supersede; enforces historical replay dedup and optional
 *   OCC via `operation_id` + `expected_previous_event_id` so a replayed older correction
 *   can never resurrect a superseded terminal state).
 * - Requires `independent_acceptance_id` to resolve to an existing `independent_human`
 *   adjudication covering the same `request_id`.
 * - Rejects orphan lifecycle events lacking a prior `delegation.opened` unless `allowOrphan: true`.
 * - Preserves missing telemetry (`total_tokens`, `thinking_bytes`, `cost_cny_upper_bound`)
 *   as `null` rather than coercing omitted fields to `0`.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { isPlainObject } from '../canonical.mjs';
import { RESERVED_LEDGER_KEYS, appendLedgerTransaction, readLedger } from '../ledger.mjs';
import { evaluateAcceptanceState } from './acceptance.mjs';

const SHA256_RE = /^[a-f0-9]{64}$/;
const SECRET_RE = /(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}/;

export const ALLOWED_WINDOW_EVENTS = new Set([
  'delegation.opened',
  'mount.observed',
  'message.dispatched',
  'adjudication.recorded',
  'delegation.followup',
  'delegation.closed',
]);

export const DELIVERY_OUTCOMES = new Set(['delivered', 'cancelled', 'replaced', 'failed']);
export const ADJUDICATION_KINDS = new Set(['independent_human', 'agent_internal']);
export const FOLLOWUP_KINDS = new Set(['repeat_question', 'overturn', 'rework']);
export const FINAL_STATES = new Set(['delivered', 'pending', 'stalled', 'cancelled', 'reworked']);

function reqNonEmpty(obj, field, label) {
  const val = obj[field];
  if (typeof val !== 'string' || val.trim().length === 0) {
    throw new TypeError(`${label}.${field} must be a non-empty string`);
  }
  return val.trim();
}

function optNonEmpty(obj, field, label) {
  const val = obj[field];
  if (val === undefined || val === null) return null;
  if (typeof val !== 'string' || val.trim().length === 0) {
    throw new TypeError(`${label}.${field} must be a non-empty string or null`);
  }
  return val.trim();
}

function optNonNegNumber(obj, field, label) {
  const val = obj[field];
  if (val === undefined || val === null) return 0;
  if (typeof val !== 'number' || !Number.isFinite(val) || val < 0) {
    throw new TypeError(`${label}.${field} must be a non-negative finite number`);
  }
  return val;
}

function optNonNegNumberOrNull(obj, field, label) {
  const val = obj[field];
  if (val === undefined || val === null) return null;
  if (typeof val !== 'number' || !Number.isFinite(val) || val < 0) {
    throw new TypeError(`${label}.${field} must be a non-negative finite number or null`);
  }
  return val;
}

function assertNoSecret(value, label) {
  const serialized = JSON.stringify(value);
  if (SECRET_RE.test(serialized)) {
    throw new Error(`${label}: secret-like token detected; refusing to persist`);
  }
}

export function initObservationWindow({ windowDir, windowId, packId, revision, lockContentSha256, note = '' }) {
  const absDir = path.resolve(windowDir);
  const metaPath = path.join(absDir, 'window-meta.json');
  const eventsPath = path.join(absDir, 'events.jsonl');
  if (existsSync(metaPath)) {
    throw new Error(`initObservationWindow: window already exists at "${absDir}"`);
  }
  if (typeof windowId !== 'string' || windowId.trim().length === 0) {
    throw new TypeError('windowId must be a non-empty string');
  }
  if (typeof packId !== 'string' || packId.trim().length === 0) {
    throw new TypeError('packId must be a non-empty string');
  }
  if (typeof revision !== 'string' || revision.trim().length === 0) {
    throw new TypeError('revision must be a non-empty string');
  }
  if (typeof lockContentSha256 !== 'string' || !SHA256_RE.test(lockContentSha256)) {
    throw new TypeError('lockContentSha256 must be a 64-hex SHA-256 digest');
  }

  const meta = {
    schema_version: 1,
    phase: 'R5',
    window_id: windowId.trim(),
    created_at: new Date().toISOString(),
    pack_id: packId.trim(),
    revision: revision.trim(),
    lock_content_sha256: lockContentSha256,
    note: typeof note === 'string' ? note : '',
  };
  assertNoSecret(meta, 'window-meta');
  mkdirSync(absDir, { recursive: true });
  writeFileSync(metaPath, `${JSON.stringify(meta, null, 2)}\n`, 'utf8');
  if (!existsSync(eventsPath)) {
    writeFileSync(eventsPath, '', 'utf8');
  }
  return { meta, window_dir: absDir, events_path: eventsPath };
}

function normalizeWindowEventPayload(event) {
  if (!isPlainObject(event)) {
    throw new TypeError('recordWindowEvent: event must be a plain object');
  }
  const eventType = event.event_type;
  if (!ALLOWED_WINDOW_EVENTS.has(eventType)) {
    throw new TypeError(`recordWindowEvent: unsupported event_type "${String(eventType)}"`);
  }
  for (const key of Object.keys(event)) {
    if (key !== 'event_type' && key !== 'request_id' && RESERVED_LEDGER_KEYS.has(key)) {
      throw new TypeError(`recordWindowEvent: event cannot override reserved key "${key}"`);
    }
  }
  assertNoSecret(event, eventType);

  if (eventType === 'delegation.opened') {
    const lockSha = reqNonEmpty(event, 'lock_content_sha256', eventType);
    if (!SHA256_RE.test(lockSha)) throw new TypeError(`${eventType}.lock_content_sha256 must be 64-hex`);
    return {
      eventType,
      payload: {
        delegation_request_id: reqNonEmpty(event, 'request_id', eventType),
        task_summary: reqNonEmpty(event, 'task_summary', eventType),
        pack_id: reqNonEmpty(event, 'pack_id', eventType),
        revision: reqNonEmpty(event, 'revision', eventType),
        lock_content_sha256: lockSha,
      },
    };
  }

  if (eventType === 'mount.observed') {
    if (!Number.isInteger(event.rendered_bytes) || event.rendered_bytes < 0) {
      throw new TypeError(`${eventType}.rendered_bytes must be a non-negative integer`);
    }
    if (!Number.isInteger(event.copy_count) || event.copy_count < 0) {
      throw new TypeError(`${eventType}.copy_count must be a non-negative integer`);
    }
    if (typeof event.reconciliation_ok !== 'boolean') {
      throw new TypeError(`${eventType}.reconciliation_ok must be a boolean`);
    }
    return {
      eventType,
      payload: {
        delegation_request_id: reqNonEmpty(event, 'request_id', eventType),
        mount_run_id: reqNonEmpty(event, 'mount_run_id', eventType),
        rendered_bytes: event.rendered_bytes,
        copy_count: event.copy_count,
        reconciliation_ok: event.reconciliation_ok,
        total_tokens: optNonNegNumberOrNull(event, 'total_tokens', eventType),
        thinking_bytes: optNonNegNumberOrNull(event, 'thinking_bytes', eventType),
        cost_cny_upper_bound: optNonNegNumberOrNull(event, 'cost_cny_upper_bound', eventType),
        retrieval_ops: optNonNegNumber(event, 'retrieval_ops', eventType),
        recovery_ops: optNonNegNumber(event, 'recovery_ops', eventType),
      },
    };
  }

  if (eventType === 'message.dispatched') {
    const outcome = reqNonEmpty(event, 'delivery_outcome', eventType);
    if (!DELIVERY_OUTCOMES.has(outcome)) {
      throw new TypeError(`${eventType}.delivery_outcome must be one of ${[...DELIVERY_OUTCOMES].join(', ')}`);
    }
    if (typeof event.receipt_present !== 'boolean') {
      throw new TypeError(`${eventType}.receipt_present must be a boolean`);
    }
    return {
      eventType,
      payload: {
        delegation_request_id: reqNonEmpty(event, 'request_id', eventType),
        message_id: reqNonEmpty(event, 'message_id', eventType),
        delivery_outcome: outcome,
        receipt_present: event.receipt_present,
        summary: optNonEmpty(event, 'summary', eventType),
      },
    };
  }

  if (eventType === 'adjudication.recorded') {
    const kind = reqNonEmpty(event, 'kind', eventType);
    if (!ADJUDICATION_KINDS.has(kind)) {
      throw new TypeError(`${eventType}.kind must be one of ${[...ADJUDICATION_KINDS].join(', ')}`);
    }
    if (
      !Array.isArray(event.covers_request_ids)
      || event.covers_request_ids.length === 0
      || event.covers_request_ids.some((id) => typeof id !== 'string' || id.trim().length === 0)
    ) {
      throw new TypeError(`${eventType}.covers_request_ids must be a non-empty array of non-empty strings`);
    }
    return {
      eventType,
      payload: {
        adjudication_id: reqNonEmpty(event, 'adjudication_id', eventType),
        kind,
        verdict: reqNonEmpty(event, 'verdict', eventType),
        covers_request_ids: [...new Set(event.covers_request_ids.map((id) => id.trim()))].sort(),
        source_quote_pointer: reqNonEmpty(event, 'source_quote_pointer', eventType),
        applicable_scope: reqNonEmpty(event, 'applicable_scope', eventType),
        reuse_authorization_ref: optNonEmpty(event, 'reuse_authorization_ref', eventType),
      },
    };
  }

  if (eventType === 'delegation.followup') {
    const kind = reqNonEmpty(event, 'kind', eventType);
    if (!FOLLOWUP_KINDS.has(kind)) {
      throw new TypeError(`${eventType}.kind must be one of ${[...FOLLOWUP_KINDS].join(', ')}`);
    }
    return {
      eventType,
      payload: {
        delegation_request_id: reqNonEmpty(event, 'request_id', eventType),
        kind,
        summary: reqNonEmpty(event, 'summary', eventType),
      },
    };
  }

  // delegation.closed
  const finalState = reqNonEmpty(event, 'final_state', eventType);
  if (!FINAL_STATES.has(finalState)) {
    throw new TypeError(`${eventType}.final_state must be one of ${[...FINAL_STATES].join(', ')}`);
  }
  const selfResolved = event.self_resolved_before_send ?? false;
  if (typeof selfResolved !== 'boolean') {
    throw new TypeError(`${eventType}.self_resolved_before_send must be a boolean`);
  }
  return {
    eventType,
    payload: {
      delegation_request_id: reqNonEmpty(event, 'request_id', eventType),
      final_state: finalState,
      independent_acceptance_id: optNonEmpty(event, 'independent_acceptance_id', eventType),
      recovered_from_adjudication_id: optNonEmpty(event, 'recovered_from_adjudication_id', eventType),
      self_resolved_before_send: selfResolved,
      correction_reference: optNonEmpty(event, 'correction_reference', eventType),
      operation_id: optNonEmpty(event, 'operation_id', eventType),
      expected_previous_event_id: optNonEmpty(event, 'expected_previous_event_id', eventType),
    },
  };
}

function sameCloseDecision(a, b) {
  return (
    a.final_state === b.final_state
    && (a.independent_acceptance_id ?? null) === (b.independent_acceptance_id ?? null)
    && (a.recovered_from_adjudication_id ?? null) === (b.recovered_from_adjudication_id ?? null)
    && Boolean(a.self_resolved_before_send) === Boolean(b.self_resolved_before_send)
  );
}

function sameStringArray(a, b) {
  const sa = [...(a ?? [])].sort();
  const sb = [...(b ?? [])].sort();
  if (sa.length !== sb.length) return false;
  return sa.every((v, i) => v === sb[i]);
}

export function readObservationWindow(windowDir) {
  const absDir = path.resolve(windowDir);
  const metaPath = path.join(absDir, 'window-meta.json');
  const eventsPath = path.join(absDir, 'events.jsonl');
  if (!existsSync(metaPath)) {
    throw new Error(`readObservationWindow: missing window-meta.json in "${absDir}"`);
  }
  const meta = JSON.parse(readFileSync(metaPath, 'utf8'));
  const ledger = readLedger(eventsPath);
  if (ledger.tail_truncated) {
    throw new Error(`readObservationWindow: events.jsonl has truncated tail in "${absDir}"`);
  }
  if (ledger.missing_trailing_newline) {
    throw new Error(`readObservationWindow: events.jsonl is missing trailing newline in "${absDir}"`);
  }
  if (ledger.has_trailing_blank_line) {
    throw new Error(`readObservationWindow: events.jsonl has trailing blank line in "${absDir}"`);
  }
  return { meta, events: ledger.events, window_dir: absDir, events_path: eventsPath };
}

export function recordWindowEvent({
  windowDir,
  event,
  allowOrphan = false,
  onTruncatedTail = 'reject',
  requireOcc = false,
}) {
  const absDir = path.resolve(windowDir);
  const metaPath = path.join(absDir, 'window-meta.json');
  const eventsPath = path.join(absDir, 'events.jsonl');
  if (!existsSync(metaPath)) {
    throw new Error(`readObservationWindow: missing window-meta.json in "${absDir}"`);
  }
  const meta = JSON.parse(readFileSync(metaPath, 'utf8'));
  const { eventType, payload } = normalizeWindowEventPayload(event);

  return appendLedgerTransaction({
    filePath: eventsPath,
    runId: meta.window_id,
    requestId: meta.window_id,
    onTruncatedTail,
    includeParentEventId: false,
    prepare({ events }) {
      // 1. Version / lock binding consistency
      if (eventType === 'delegation.opened') {
        if (
          payload.pack_id !== meta.pack_id
          || payload.revision !== meta.revision
          || payload.lock_content_sha256 !== meta.lock_content_sha256
        ) {
          throw new Error(
            `recordWindowEvent: pack binding mismatch (window=${meta.pack_id}@${meta.revision}/${meta.lock_content_sha256.slice(0, 8)}, event=${payload.pack_id}@${payload.revision}/${payload.lock_content_sha256.slice(0, 8)})`,
          );
        }
        const existing = events.find(
          (ev) => ev.event_type === 'delegation.opened' && ev.delegation_request_id === payload.delegation_request_id,
        );
        if (existing) {
          if (
            existing.task_summary === payload.task_summary
            && existing.pack_id === payload.pack_id
            && existing.revision === payload.revision
            && existing.lock_content_sha256 === payload.lock_content_sha256
          ) {
            return { skip: true, result: { ...existing, idempotent_replay: true } };
          }
          throw new Error(`recordWindowEvent: conflict for delegation.opened "${payload.delegation_request_id}"`);
        }
      }

      // 2. Orphan delegation guard
      if (
        !allowOrphan
        && (
          eventType === 'mount.observed'
          || eventType === 'message.dispatched'
          || eventType === 'delegation.followup'
          || eventType === 'delegation.closed'
        )
      ) {
        const opened = events.some(
          (ev) => ev.event_type === 'delegation.opened' && ev.delegation_request_id === payload.delegation_request_id,
        );
        if (!opened) {
          throw new Error(`recordWindowEvent: orphan event "${eventType}" — delegation "${payload.delegation_request_id}" has not been opened`);
        }
      }

      // 3. Idempotent deduplication & conflict rejection for mount.observed (IC-06a)
      if (eventType === 'mount.observed') {
        const existing = events.find(
          (ev) => ev.event_type === 'mount.observed'
            && ev.delegation_request_id === payload.delegation_request_id
            && ev.mount_run_id === payload.mount_run_id,
        );
        if (existing) {
          if (
            existing.rendered_bytes === payload.rendered_bytes
            && existing.copy_count === payload.copy_count
            && existing.reconciliation_ok === payload.reconciliation_ok
            && (existing.total_tokens ?? null) === (payload.total_tokens ?? null)
            && (existing.thinking_bytes ?? null) === (payload.thinking_bytes ?? null)
            && (existing.cost_cny_upper_bound ?? null) === (payload.cost_cny_upper_bound ?? null)
            && (existing.retrieval_ops ?? 0) === (payload.retrieval_ops ?? 0)
            && (existing.recovery_ops ?? 0) === (payload.recovery_ops ?? 0)
          ) {
            return { skip: true, result: { ...existing, idempotent_replay: true } };
          }
          throw new Error(`recordWindowEvent: conflict for mount.observed "${payload.delegation_request_id}/${payload.mount_run_id}"`);
        }
      }

      // 4. Idempotent deduplication & conflict rejection for messages / adjudications
      if (eventType === 'message.dispatched') {
        const existing = events.find(
          (ev) => ev.event_type === 'message.dispatched' && ev.message_id === payload.message_id,
        );
        if (existing) {
          if (
            existing.delegation_request_id === payload.delegation_request_id
            && existing.delivery_outcome === payload.delivery_outcome
            && existing.receipt_present === payload.receipt_present
            && (existing.summary ?? null) === (payload.summary ?? null)
          ) {
            return { skip: true, result: { ...existing, idempotent_replay: true } };
          }
          throw new Error(`recordWindowEvent: conflict for message_id "${payload.message_id}"`);
        }
      }

      if (eventType === 'adjudication.recorded') {
        const existing = events.find(
          (ev) => ev.event_type === 'adjudication.recorded' && ev.adjudication_id === payload.adjudication_id,
        );
        if (existing) {
          if (
            existing.kind === payload.kind
            && existing.verdict === payload.verdict
            && sameStringArray(existing.covers_request_ids, payload.covers_request_ids)
            && existing.source_quote_pointer === payload.source_quote_pointer
            && existing.applicable_scope === payload.applicable_scope
            && (existing.reuse_authorization_ref ?? null) === (payload.reuse_authorization_ref ?? null)
          ) {
            return { skip: true, result: { ...existing, idempotent_replay: true } };
          }
          throw new Error(`recordWindowEvent: conflict for adjudication_id "${payload.adjudication_id}"`);
        }
      }

      // 5. Historical replay dedup, OCC, and backed acceptance for delegation.closed (IC-13 + IC-16)
      let supersedesEventId = null;
      if (eventType === 'delegation.closed') {
        const priorCloses = events.filter(
          (ev) => ev.event_type === 'delegation.closed' && ev.delegation_request_id === payload.delegation_request_id,
        );

        // Check A: historical operation_id replay/conflict BEFORE checking latest OCC
        if (payload.operation_id !== null) {
          const matchedByOp = priorCloses.find((ev) => ev.operation_id === payload.operation_id);
          if (matchedByOp) {
            if (
              sameCloseDecision(matchedByOp, payload)
              && (matchedByOp.correction_reference ?? null) === (payload.correction_reference ?? null)
              && (matchedByOp.expected_previous_event_id ?? null) === (payload.expected_previous_event_id ?? null)
            ) {
              return { skip: true, result: { ...matchedByOp, idempotent_replay: true } };
            }
            throw new Error(
              `recordWindowEvent: operation_id conflict for delegation.closed "${payload.delegation_request_id}" (operation_id="${payload.operation_id}")`,
            );
          }
        }

        // Check B: historical correction_reference replay/conflict BEFORE checking latest OCC
        if (payload.correction_reference !== null) {
          const matchedByRef = priorCloses.find((ev) => ev.correction_reference === payload.correction_reference);
          if (matchedByRef) {
            if (
              sameCloseDecision(matchedByRef, payload)
              && (!payload.operation_id || !matchedByRef.operation_id || matchedByRef.operation_id === payload.operation_id)
              && (!payload.expected_previous_event_id || !matchedByRef.expected_previous_event_id || matchedByRef.expected_previous_event_id === payload.expected_previous_event_id)
            ) {
              return { skip: true, result: { ...matchedByRef, idempotent_replay: true } };
            }
            throw new Error(
              `recordWindowEvent: correction_reference conflict for delegation.closed "${payload.delegation_request_id}" (correction_reference="${payload.correction_reference}")`,
            );
          }
        }

        // Check C: backed acceptance verification (IC-13)
        if (payload.independent_acceptance_id) {
          const adjudications = events.filter((ev) => ev.event_type === 'adjudication.recorded');
          const evalRes = evaluateAcceptanceState({
            requestId: payload.delegation_request_id,
            independentAcceptanceId: payload.independent_acceptance_id,
            adjudications,
          });
          if (!evalRes.accepted) {
            throw new Error(
              `recordWindowEvent: independent_acceptance_id "${payload.independent_acceptance_id}" rejected for delegation "${payload.delegation_request_id}" (state=${evalRes.state}, reason=${evalRes.reason}, verdict=${evalRes.verdict ?? 'null'})`,
            );
          }
        }

        // Check D: OCC (`expected_previous_event_id`) and supersession
        if (priorCloses.length === 0) {
          if (payload.expected_previous_event_id !== null) {
            throw new Error(
              `recordWindowEvent: stale expected_previous_event_id "${payload.expected_previous_event_id}" for delegation.closed "${payload.delegation_request_id}" (no prior close exists)`,
            );
          }
        } else {
          const latest = priorCloses[priorCloses.length - 1];
          if (
            sameCloseDecision(latest, payload)
            && !payload.correction_reference
            && !payload.operation_id
            && (!payload.expected_previous_event_id || payload.expected_previous_event_id === latest.event_id)
          ) {
            return { skip: true, result: { ...latest, idempotent_replay: true } };
          }
          if (!payload.correction_reference) {
            throw new Error(
              `recordWindowEvent: conflict for delegation.closed "${payload.delegation_request_id}" (already "${latest.final_state}"); supply correction_reference to supersede`,
            );
          }
          if (requireOcc && (!payload.operation_id || !payload.expected_previous_event_id)) {
            throw new Error(
              `recordWindowEvent: requireOcc=true requires operation_id and expected_previous_event_id when superseding delegation.closed "${payload.delegation_request_id}"`,
            );
          }
          if (payload.expected_previous_event_id !== null && payload.expected_previous_event_id !== latest.event_id) {
            throw new Error(
              `recordWindowEvent: stale expected_previous_event_id for delegation.closed "${payload.delegation_request_id}" (expected "${payload.expected_previous_event_id}", current latest is "${latest.event_id ?? 'null'}")`,
            );
          }
          supersedesEventId = latest.event_id ?? null;
        }
      }

      return {
        eventType,
        payload: {
          ...payload,
          ...(supersedesEventId ? { supersedes_event_id: supersedesEventId } : {}),
        },
      };
    },
  });
}
