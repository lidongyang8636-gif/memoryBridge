/**
 * Strictly read-only RecallPlan 1.0 lock verifier, source drift checker,
 * context surface classifier (P1-3 / P2-1 / P2-2 / P3-4), and run inspector (§13).
 * Zero third-party dependencies. Never writes to disk.
 */

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { canonicalJson, isPlainObject, sha256Bytes, sha256Utf8 } from './canonical.mjs';
import { readLedger } from './ledger.mjs';
import { computeBudgetProjection, computeMaxCopiesBeforeBlock } from './lock.mjs';
import { PackValidationError, loadAndValidatePack } from './pack.mjs';

function isValidHostFrameBinding(binding) {
  return (
    isPlainObject(binding)
    && typeof binding.dsh_version === 'string'
    && isPlainObject(binding.first)
    && Number.isInteger(binding.first.frame_overhead_bytes)
    && isPlainObject(binding.subsequent)
    && Number.isInteger(binding.subsequent.frame_overhead_bytes)
  );
}

export function verifyLockEnvelope(lockEnvelope, runDir = null, { expectedDshVersion = null } = {}) {
  if (!lockEnvelope || typeof lockEnvelope !== 'object' || !lockEnvelope.lock) {
    return { ok: false, reason: 'invalid-lock-envelope', expected: null, actual: null };
  }
  const expected = lockEnvelope.lock_content_sha256;
  const actual = sha256Utf8(canonicalJson(lockEnvelope.lock));
  if (expected !== actual) {
    return { ok: false, reason: 'lock-hash-mismatch', expected, actual };
  }

  const hostBinding = lockEnvelope.host_frame_binding ?? null;
  const hostFrameValid = isValidHostFrameBinding(hostBinding);
  const hostFrameDshVersion = hostFrameValid ? hostBinding.dsh_version : null;
  const hostFrameMatchesRun = expectedDshVersion && hostFrameDshVersion
    ? hostFrameDshVersion === expectedDshVersion
    : null;

  if (!hostFrameValid) {
    return {
      ok: false,
      reason: 'invalid-host-frame-binding',
      lock_content_sha256: actual,
      host_frame_dsh_version: hostFrameDshVersion,
      host_frame_matches_run: hostFrameMatchesRun,
    };
  }

  if (runDir) {
    const objs = [];
    if (lockEnvelope.lock.manifest_binding?.object) {
      objs.push({
        label: 'manifest.json',
        rel: lockEnvelope.lock.manifest_binding.object,
        sha256: lockEnvelope.lock.manifest_binding.raw_sha256,
      });
    }
    if (lockEnvelope.lock.signoff_binding?.object) {
      objs.push({
        label: 'signoff.json',
        rel: lockEnvelope.lock.signoff_binding.object,
        sha256: lockEnvelope.lock.signoff_binding.raw_sha256,
      });
    }
    if (lockEnvelope.lock.activation !== 'none') {
      for (const m of lockEnvelope.lock.materials ?? []) {
        objs.push({ label: `${m.path}:raw`, rel: m.raw_object, sha256: m.raw_sha256 });
        objs.push({ label: `${m.path}:rendered`, rel: m.rendered_object, sha256: m.rendered_text_sha256 });
      }
      if (lockEnvelope.lock.combined?.object) {
        objs.push({
          label: 'combined',
          rel: lockEnvelope.lock.combined.object,
          sha256: lockEnvelope.lock.combined.rendered_text_sha256,
        });
      }
    }
    for (const obj of objs) {
      const full = path.join(runDir, obj.rel);
      if (!existsSync(full)) {
        return { ok: false, reason: 'missing-cas-object', missing: obj.label, rel: obj.rel };
      }
      const got = sha256Bytes(readFileSync(full));
      if (got !== obj.sha256) {
        return { ok: false, reason: 'cas-object-corrupt', label: obj.label, expected: obj.sha256, actual: got };
      }
    }
  }
  return {
    ok: true,
    reason: null,
    lock_content_sha256: actual,
    host_frame_dsh_version: hostFrameDshVersion,
    host_frame_matches_run: hostFrameMatchesRun,
    host_frame_binding_unhashed_note: 'host_frame_binding is intentionally outside lock_content_sha256; run verify-host-frame / verify-lock to verify against live DSH.',
  };
}

export function verifyLockAgainstSource({ lockEnvelope, packsRoot, signoffPath }) {
  const envCheck = verifyLockEnvelope(lockEnvelope);
  if (!envCheck.ok) {
    return { ok: false, reason: envCheck.reason, diffs: [], detail: envCheck };
  }
  const { lock } = lockEnvelope;
  if (lock.activation === 'none') {
    return { ok: true, reason: null, diffs: [], detail: 'activation=none requires no pack source' };
  }
  let live;
  try {
    live = loadAndValidatePack({
      packsRoot,
      packId: lock.pack_id,
      revision: lock.revision,
      signoffPath,
    });
  } catch (err) {
    return {
      ok: false,
      reason: err instanceof PackValidationError ? err.code : 'source-invalid',
      diffs: [{ path: err.details?.path ?? 'pack', expected: null, actual: null, message: err.message }],
      detail: err.message,
    };
  }

  const diffs = [];
  if (live.manifestRawSha256 !== lock.manifest_binding.raw_sha256) {
    diffs.push({
      path: 'manifest.json',
      expected: lock.manifest_binding.raw_sha256,
      actual: live.manifestRawSha256,
    });
  }
  if (live.signoffBundle.signoffRawSha256 !== lock.signoff_binding.raw_sha256) {
    diffs.push({
      path: 'signoff.json',
      expected: lock.signoff_binding.raw_sha256,
      actual: live.signoffBundle.signoffRawSha256,
    });
  }
  for (const m of lock.materials ?? []) {
    const entry = live.filesByPath.get(m.path);
    if (!entry) {
      diffs.push({ path: m.path, expected: m.raw_sha256, actual: null });
    } else if (entry.rawSha256 !== m.raw_sha256) {
      diffs.push({ path: m.path, expected: m.raw_sha256, actual: entry.rawSha256 });
    }
  }
  if (diffs.length > 0) {
    return { ok: false, reason: 'source-drifted', diffs, detail: `${diffs.length} file(s) drifted from lock` };
  }
  return { ok: true, reason: null, diffs: [], detail: 'source matches lock byte-for-byte' };
}

/**
 * Inspect a single DSH `runtime-context` user/message (or an array of messages
 * in a request) for `logicalName`.
 *
 * List semantics (P1-3):
 * - Filters strictly to `source.kind === 'runtime-context'` (ignores normal user
 *   messages, tool outputs, and `plugin:memory-bridge-pilot` packets).
 * - Reports `snapshot_count`.
 * - Bases `state` on the LATEST `runtime-context` snapshot (matching host restore).
 * - Distinguishes `present`, `cleared`, `empty-contribution`, `unknown`, and
 *   `multi-digest-conflict`.
 * - When latest snapshot is `cleared` or `empty-contribution`, prior digests are
 *   placed in `superseded_digests` (never contradicting `distinct_digests: []`).
 */
export function classifyContextSurfaceEntry(surfaceSnapshotOrList, logicalName) {
  if (Array.isArray(surfaceSnapshotOrList)) {
    const snapshots = surfaceSnapshotOrList.filter((msg) => msg?.source?.kind === 'runtime-context');
    if (snapshots.length === 0) {
      return {
        state: 'unknown',
        digest: null,
        index: null,
        snapshot_count: 0,
        distinct_digests: [],
        superseded_digests: [],
        digest_source: 'inspector-computed',
      };
    }

    const seenPresent = [];
    const seenPresentSet = new Set();
    let latest = null;
    for (const snap of snapshots) {
      const single = classifyContextSurfaceEntry(snap, logicalName);
      latest = single;
      if (single.state === 'intra_snapshot_conflict') {
        return {
          ...single,
          snapshot_count: snapshots.length,
          superseded_digests: seenPresent,
        };
      }
      if (single.state === 'present' && single.digest && !seenPresentSet.has(single.digest)) {
        seenPresentSet.add(single.digest);
        seenPresent.push(single.digest);
      }
    }

    // R7: If latest runtime-context snapshot is cleared, empty-contribution, or non-snapshot `unknown`,
    // keep `distinct_digests: []` and place prior digests in `superseded_digests`.
    if (latest.state === 'cleared' || latest.state === 'empty-contribution' || latest.state === 'unknown') {
      return {
        ...latest,
        snapshot_count: snapshots.length,
        distinct_digests: [],
        superseded_digests: seenPresent,
        digest_source: 'inspector-computed',
      };
    }

    // R6: Distinguish cross-snapshot drift from intra-snapshot same-name conflict.
    if (seenPresentSet.size > 1) {
      return {
        state: 'cross_snapshot_drift',
        digest: latest.digest,
        index: latest.index,
        snapshot_count: snapshots.length,
        distinct_digests: seenPresent,
        superseded_digests: seenPresent.filter((d) => d !== latest.digest),
        digest_source: 'inspector-computed',
      };
    }

    return {
      ...latest,
      snapshot_count: snapshots.length,
      distinct_digests: seenPresent,
      superseded_digests: [],
      digest_source: 'inspector-computed',
    };
  }

  const msg = surfaceSnapshotOrList;
  const source = msg?.source;
  if (!source || source.kind !== 'runtime-context' || source.form !== 'snapshot' || !Array.isArray(source.sections)) {
    return { state: 'unknown', digest: null, index: null, section_count: 0, digest_source: 'inspector-computed' };
  }
  if (source.sections.length === 0) {
    return { state: 'cleared', digest: null, index: null, section_count: 0, digest_source: 'inspector-computed' };
  }
  const matches = [];
  for (let i = 0; i < source.sections.length; i += 1) {
    const sec = source.sections[i];
    if (sec && sec.name === logicalName) {
      matches.push({ index: i, digest: sha256Utf8(String(sec.text ?? '')), bytes: Buffer.byteLength(String(sec.text ?? ''), 'utf8') });
    }
  }
  if (matches.length === 0) {
    return {
      state: 'empty-contribution',
      digest: null,
      index: null,
      section_count: source.sections.length,
      digest_source: 'inspector-computed',
    };
  }
  const uniqueDigests = [...new Set(matches.map((m) => m.digest))];
  if (uniqueDigests.length > 1) {
    return {
      state: 'intra_snapshot_conflict',
      digest: null,
      distinct_digests: uniqueDigests,
      index: matches[matches.length - 1].index,
      section_count: source.sections.length,
      digest_source: 'inspector-computed',
    };
  }
  const chosen = matches[matches.length - 1];
  return {
    state: 'present',
    digest: chosen.digest,
    bytes: chosen.bytes,
    index: chosen.index,
    occurrence_count: matches.length,
    section_count: source.sections.length,
    digest_source: 'inspector-computed',
  };
}

/**
 * Read-only inspection answering the 4 questions of DESIGN v0.3 §13:
 * 1. What should be mounted (`expected_mount`)
 * 2. Who/what actually received it (`delivered_target`)
 * 3. What transition occurred (`observed_transitions`)
 * 4. Where any error was blocked (`blocked_at`)
 */
export function inspectRunDir(runDir, { packsRoot = null, signoffPath = null } = {}) {
  const runMetaPath = path.join(runDir, 'mount.run.json');
  const lockPath = path.join(runDir, 'mount.lock.json');
  const ledgerPath = path.join(runDir, 'events.jsonl');

  const runMeta = existsSync(runMetaPath) ? JSON.parse(readFileSync(runMetaPath, 'utf8')) : null;
  const lockEnvelope = existsSync(lockPath) ? JSON.parse(readFileSync(lockPath, 'utf8')) : null;
  const ledgerData = existsSync(ledgerPath)
    ? readLedger(ledgerPath)
    : { events: [], tail_truncated: false, truncated_bytes: 0 };
  const events = ledgerData.events;

  const lockIntegrity = lockEnvelope
    ? verifyLockEnvelope(lockEnvelope, runDir, { expectedDshVersion: runMeta?.dsh_version ?? null })
    : null;
  const sourceDrift = lockEnvelope && packsRoot && signoffPath
    ? verifyLockAgainstSource({ lockEnvelope, packsRoot, signoffPath })
    : null;

  const planned = events.find((e) => e.event_type === 'mount.planned') ?? null;
  const blocked = events.find((e) => e.event_type === 'mount.blocked') ?? null;
  const locked = events.find((e) => e.event_type === 'mount.locked') ?? null;
  const skipped = events.filter((e) => e.event_type === 'mount.skipped');

  let budgetProjection = null;
  let copyThresholdCheck = null;
  if (lockEnvelope) {
    const renderedBytes = lockEnvelope.lock.combined.rendered_bytes;
    const maxBytes = lockEnvelope.lock.budget.request_visible_max_bytes;
    const metric = lockEnvelope.lock.budget.request_visible_metric ?? 'host_visible';
    budgetProjection = computeBudgetProjection({
      renderedBytes,
      existingCopyCount: 0,
      requestVisibleMaxBytes: maxBytes,
      metric,
    });
    const maxCopies = computeMaxCopiesBeforeBlock({ renderedBytes, requestVisibleMaxBytes: maxBytes, metric });
    copyThresholdCheck = maxCopies === null
      ? { metric, max_copies_before_block: null, at_max_copies: null, at_overflow_copy: null }
      : {
        metric,
        max_copies_before_block: maxCopies,
        at_max_copies: maxCopies > 0
          ? computeBudgetProjection({ renderedBytes, existingCopyCount: maxCopies - 1, requestVisibleMaxBytes: maxBytes, metric })
          : null,
        at_overflow_copy: computeBudgetProjection({
          renderedBytes,
          existingCopyCount: maxCopies,
          requestVisibleMaxBytes: maxBytes,
          metric,
        }),
      };
  }

  return {
    status: runMeta?.status ?? (blocked ? 'blocked' : (locked ? 'locked' : 'unknown')),
    run_id: runMeta?.run_id ?? null,
    request_id: runMeta?.request_id ?? null,
    node_executable: runMeta?.node_executable ?? null,
    node_version: runMeta?.node_version ?? null,
    dsh_version: runMeta?.dsh_version ?? null,
    ledger_tail_truncated: ledgerData.tail_truncated,
    ledger_truncated_bytes: ledgerData.truncated_bytes,
    expected_mount: planned
      ? {
        pack_id: planned.pack_id,
        revision: planned.revision,
        activation: planned.activation ?? 'task-start',
        role: planned.role,
        stage: planned.stage,
        delivery_kind: planned.delivery_kind,
        delivery_name: planned.delivery_name,
        delivery_order: planned.delivery_order,
        host_required: planned.host_required,
        overflow_policy: planned.overflow_policy,
        request_visible_metric: planned.request_visible_metric ?? 'host_visible',
      }
      : null,
    delivered_target: lockEnvelope
      ? {
        activation: lockEnvelope.lock.activation ?? 'task-start',
        baseline_mode: (lockEnvelope.lock.activation ?? 'task-start') === 'none' ? 'baseline-no-mount' : null,
        authorization: lockEnvelope.lock.authorization ?? 'verified-signoff-pack',
        role: lockEnvelope.lock.role,
        stage: lockEnvelope.lock.stage,
        channel: lockEnvelope.lock.delivery.kind,
        logical_name: lockEnvelope.lock.delivery.name,
        signer: lockEnvelope.lock.signoff_binding?.signer ?? null,
        combined_bytes: lockEnvelope.lock.combined.rendered_bytes,
        combined_sha256: lockEnvelope.lock.combined.rendered_text_sha256,
        lock_content_sha256: lockEnvelope.lock_content_sha256,
        live_request_state: 'NOT RUN (R1 offline assembly only)',
      }
      : null,
    observed_transitions: events.map((e) => ({
      event_seq: e.event_seq,
      event_type: e.event_type,
      reason: e.reason ?? null,
      stage: e.stage ?? null,
    })),
    omitted_count: skipped.length,
    blocked_at: blocked
      ? {
        stage: blocked.stage,
        reason: blocked.reason,
        detail: blocked.detail,
        enforcement: blocked.enforcement,
        downstream_calls: blocked.downstream_calls,
      }
      : null,
    lock_integrity: lockIntegrity,
    source_drift: sourceDrift,
    budget_projection: budgetProjection,
    copy_threshold_check: copyThresholdCheck,
  };
}

export function formatInspectorReport(inspection) {
  const lines = [
    `RecallPlan Inspector · status=${inspection.status} run_id=${inspection.run_id ?? 'none'} request_id=${inspection.request_id ?? 'none'}`,
    `runtime: node=${inspection.node_version ?? 'unknown'} (${inspection.node_executable ?? 'unknown'}) dsh=${inspection.dsh_version ?? 'unknown'}`,
  ];
  if (inspection.expected_mount) {
    const e = inspection.expected_mount;
    lines.push(`expected_mount: ${e.pack_id}@${e.revision} activation=${e.activation} role=${e.role} stage=${e.stage} channel=${e.delivery_kind} name=${e.delivery_name} order=${e.delivery_order} host_required=${e.host_required} metric=${e.request_visible_metric} overflow=${e.overflow_policy}`);
  }
  if (inspection.delivered_target) {
    const d = inspection.delivered_target;
    const shaDisp = d.combined_sha256 ? `${d.combined_sha256.slice(0, 12)}…` : 'null';
    const modeTag = d.baseline_mode ? ` mode=${d.baseline_mode}` : '';
    lines.push(`delivered_target: activation=${d.activation}${modeTag} role=${d.role} bytes=${d.combined_bytes} sha256=${shaDisp} lock=${d.lock_content_sha256.slice(0, 12)}… (${d.live_request_state})`);
  }
  if (inspection.copy_threshold_check) {
    const c = inspection.copy_threshold_check;
    if (c.max_copies_before_block === null) {
      lines.push(`copy_threshold: metric=${c.metric} max_copies=none (0B)`);
    } else {
      const key = c.metric === 'pack_visible' ? 'pack_visible_bytes' : 'host_visible_bytes';
      const atMax = c.at_max_copies ? `${c.at_max_copies[key]}B` : 'none';
      const atOver = c.at_overflow_copy ? `${c.at_overflow_copy[key]}B` : 'none';
      const limit = c.at_overflow_copy?.request_visible_max_bytes ?? 'unknown';
      lines.push(`copy_threshold: metric=${c.metric} max_copies=${c.max_copies_before_block} at_max=${atMax} at_overflow=${atOver} limit=${limit}B`);
    }
  }
  if (inspection.blocked_at) {
    const b = inspection.blocked_at;
    lines.push(`blocked_at: stage=${b.stage} reason=${b.reason} enforcement=${b.enforcement} downstream_calls=${b.downstream_calls} detail="${b.detail}"`);
  }
  if (inspection.lock_integrity) {
    lines.push(`lock_integrity: ok=${inspection.lock_integrity.ok}${inspection.lock_integrity.reason ? ` reason=${inspection.lock_integrity.reason}` : ''}`);
  }
  if (inspection.source_drift) {
    lines.push(`source_drift: ok=${inspection.source_drift.ok}${inspection.source_drift.reason ? ` reason=${inspection.source_drift.reason}` : ''}`);
  }
  if (inspection.ledger_tail_truncated) {
    lines.push(`ledger_warning: tail_truncated=true truncated_bytes=${inspection.ledger_truncated_bytes}`);
  }
  lines.push(`transitions: ${inspection.observed_transitions.map((t) => `${t.event_seq}:${t.event_type}`).join(' -> ')}`);
  return lines.join('\n');
}
