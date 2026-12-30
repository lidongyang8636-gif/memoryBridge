/**
 * RecallPlan 1.0 · R5 (B2) Runtime-to-R5 observation window projector (IC-08).
 *
 * Strictly reads RecallPlan runtime JSONL ledgers (hierarchical `ledgerDir` or
 * explicit `ledgerPaths`), optionally aggregates Pilot retrieval and Reflection
 * recovery trace counts by `request_id`, enforces lock-content-hash matching
 * against `window-meta.json`, rejects truncated/corrupted runtime ledgers,
 * preserves missing telemetry as `null`, and writes idempotently into R5 via
 * `recordWindowEvent()`.
 * Zero third-party dependencies.
 */

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { readLedger } from '../ledger.mjs';
import { recordWindowEvent } from './window.mjs';

function collectLedgerFiles(ledgerDir, ledgerPaths) {
  const files = new Set();
  if (typeof ledgerDir === 'string' && ledgerDir.trim().length > 0) {
    const absDir = path.resolve(ledgerDir);
    if (existsSync(absDir)) {
      const walk = (dir) => {
        const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
        for (const entry of entries) {
          const full = path.join(dir, entry.name);
          if (entry.isDirectory()) walk(full);
          else if (entry.isFile() && entry.name === 'events.jsonl') files.add(full);
        }
      };
      walk(absDir);
    }
  }
  if (Array.isArray(ledgerPaths)) {
    for (const lp of ledgerPaths) {
      if (typeof lp === 'string' && lp.trim().length > 0) {
        files.add(path.resolve(lp));
      }
    }
  }
  return [...files].sort((a, b) => a.localeCompare(b));
}

function readTraceCounts(filePath, predicate) {
  const counts = new Map();
  if (!filePath || !existsSync(filePath)) return counts;
  const raw = readFileSync(filePath, 'utf8');
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      continue;
    }
    if (!parsed || typeof parsed !== 'object') continue;
    const reqId = typeof parsed.request_id === 'string' && parsed.request_id.trim().length > 0
      ? parsed.request_id.trim()
      : null;
    if (!reqId) continue;
    if (!predicate(parsed)) continue;
    counts.set(reqId, (counts.get(reqId) ?? 0) + 1);
  }
  return counts;
}

function sumOptionalNumericField(events, field) {
  let seen = false;
  let sum = 0;
  for (const ev of events) {
    const val = ev?.[field];
    if (typeof val === 'number' && Number.isFinite(val) && val >= 0) {
      seen = true;
      sum += val;
    }
  }
  return seen ? sum : null;
}

export function projectRuntimeToR5({
  windowDir,
  ledgerDir = null,
  ledgerPaths = [],
  pilotTracePath = null,
  reflectionTracePath = null,
  taskSummaryDefault = null,
  onTruncatedTail = 'reject',
}) {
  if (typeof windowDir !== 'string' || windowDir.trim().length === 0) {
    throw new TypeError('projectRuntimeToR5: windowDir must be a non-empty string');
  }
  const absWinDir = path.resolve(windowDir);
  const metaPath = path.join(absWinDir, 'window-meta.json');
  if (!existsSync(metaPath)) {
    throw new Error(`projectRuntimeToR5: missing window-meta.json in "${absWinDir}"`);
  }
  const meta = JSON.parse(readFileSync(metaPath, 'utf8'));

  const files = collectLedgerFiles(ledgerDir, ledgerPaths);
  const allEvents = [];
  for (const file of files) {
    const parsed = readLedger(file);
    if (parsed.tail_truncated || parsed.missing_trailing_newline || parsed.has_trailing_blank_line) {
      throw new Error(
        `projectRuntimeToR5: runtime ledger "${file}" has incomplete or corrupted tail (truncated=${parsed.tail_truncated}, missing_lf=${parsed.missing_trailing_newline}, trailing_blank=${parsed.has_trailing_blank_line})`,
      );
    }
    for (const ev of parsed.events) {
      allEvents.push(ev);
    }
  }

  const retrievalOpsByReq = readTraceCounts(
    pilotTracePath,
    (rec) => rec.mode === 'inject' || rec.injected === true || typeof rec.hits_count === 'number',
  );
  const recoveryOpsByReq = readTraceCounts(
    reflectionTracePath,
    (rec) => rec.emitted === true || rec.category === 'precheck_guard' || rec.event_kind === 'distillation',
  );

  // Group by (delegation_request_id, run_id) deterministically
  const groups = new Map();
  for (const ev of allEvents) {
    const reqId = typeof ev.delegation_request_id === 'string' && ev.delegation_request_id.trim().length > 0
      ? ev.delegation_request_id.trim()
      : (typeof ev.request_id === 'string' && ev.request_id.trim().length > 0 ? ev.request_id.trim() : null);
    const runId = typeof ev.run_id === 'string' && ev.run_id.trim().length > 0 ? ev.run_id.trim() : 'unknown-run';
    if (!reqId) continue;
    const key = `${reqId}\0${runId}`;
    if (!groups.has(key)) {
      groups.set(key, { request_id: reqId, run_id: runId, events: [] });
    }
    groups.get(key).events.push(ev);
  }

  const sortedGroups = [...groups.values()].sort((a, b) => {
    if (a.request_id !== b.request_id) return a.request_id.localeCompare(b.request_id);
    return a.run_id.localeCompare(b.run_id);
  });

  const skippedVersionMismatch = [];
  const skippedNoLock = [];
  let delegationsProjected = 0;
  let openedWritten = 0;
  let openedReplayed = 0;
  let mountsWritten = 0;
  let mountsReplayed = 0;

  for (const grp of sortedGroups) {
    const lockEvent = grp.events.find(
      (ev) => typeof ev.lock_content_sha256 === 'string' && ev.lock_content_sha256.trim().length > 0,
    );
    if (!lockEvent) {
      skippedNoLock.push({ request_id: grp.request_id, run_id: grp.run_id });
      continue;
    }
    const lockSha = lockEvent.lock_content_sha256.trim();
    if (lockSha !== meta.lock_content_sha256) {
      skippedVersionMismatch.push({
        request_id: grp.request_id,
        run_id: grp.run_id,
        lock_content_sha256: lockSha,
      });
      continue;
    }

    const firstTaskId = grp.events.find((ev) => typeof ev.task_id === 'string' && ev.task_id.trim().length > 0)?.task_id?.trim() ?? null;
    const taskSummary = taskSummaryDefault
      ? String(taskSummaryDefault).trim()
      : (firstTaskId
        ? `Projected runtime delegation ${grp.request_id} (task=${firstTaskId})`
        : `Projected runtime delegation ${grp.request_id}`);

    const openRes = recordWindowEvent({
      windowDir: absWinDir,
      onTruncatedTail,
      event: {
        event_type: 'delegation.opened',
        request_id: grp.request_id,
        task_summary: taskSummary,
        pack_id: meta.pack_id,
        revision: meta.revision,
        lock_content_sha256: meta.lock_content_sha256,
      },
    });
    if (openRes.idempotent_replay) openedReplayed += 1;
    else openedWritten += 1;

    const verifiedEvents = grp.events.filter((ev) => ev.event_type === 'mount.verified');
    const mismatchEvents = grp.events.filter((ev) => ev.event_type === 'mount.evidence_mismatch');
    const blockedEvents = grp.events.filter((ev) => ev.event_type === 'mount.blocked');

    let renderedBytes = 0;
    let copyCount = 0;
    for (const ev of verifiedEvents) {
      const candidateBytes = ev.host_visible_bytes ?? ev.pack_visible_bytes ?? ev.actual_bytes ?? 0;
      if (Number.isInteger(candidateBytes) && candidateBytes > renderedBytes) {
        renderedBytes = candidateBytes;
      }
      if (Number.isInteger(ev.copy_count) && ev.copy_count >= 0) {
        copyCount = ev.copy_count;
      }
    }

    const reconciliationOk = (
      verifiedEvents.length > 0
      && mismatchEvents.length === 0
      && blockedEvents.length === 0
    );
    const totalTokens = sumOptionalNumericField(grp.events, 'total_tokens');
    const thinkingBytes = sumOptionalNumericField(grp.events, 'thinking_bytes');
    const costCnyUpperBound = sumOptionalNumericField(grp.events, 'cost_cny_upper_bound');
    const retrievalOps = retrievalOpsByReq.get(grp.request_id) ?? 0;
    const recoveryOps = recoveryOpsByReq.get(grp.request_id) ?? 0;

    const mountRes = recordWindowEvent({
      windowDir: absWinDir,
      onTruncatedTail,
      event: {
        event_type: 'mount.observed',
        request_id: grp.request_id,
        mount_run_id: grp.run_id,
        rendered_bytes: renderedBytes,
        copy_count: copyCount,
        reconciliation_ok: reconciliationOk,
        total_tokens: totalTokens,
        thinking_bytes: thinkingBytes,
        cost_cny_upper_bound: costCnyUpperBound,
        retrieval_ops: retrievalOps,
        recovery_ops: recoveryOps,
      },
    });
    if (mountRes.idempotent_replay) mountsReplayed += 1;
    else mountsWritten += 1;
    delegationsProjected += 1;
  }

  return {
    ok: true,
    window_id: meta.window_id,
    ledgers_read: files.length,
    delegations_projected: delegationsProjected,
    opened_written: openedWritten,
    opened_replayed: openedReplayed,
    mounts_written: mountsWritten,
    mounts_replayed: mountsReplayed,
    skipped_version_mismatch: skippedVersionMismatch,
    skipped_no_lock: skippedNoLock,
  };
}
