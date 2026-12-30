/**
 * RecallPlan 1.0 plan validator, budget projector, content-addressed lock freezer,
 * and immutable in-memory frozen provider (B0-01..04, P1-1, P1-3, P2-1..P2-4, P2-6, P3-2..P3-3).
 * Zero third-party dependencies.
 */

import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { canonicalJson, isPlainObject, sha256Bytes, sha256Utf8 } from './canonical.mjs';
import { createLedgerWriter } from './ledger.mjs';
import {
  CANONICAL_TEXT_RULE,
  DSH_HOST_FRAME_VARIANTS,
  HOST_TEMPLATE_BOUNDARY_LINE,
  PackValidationError,
  assertSafePackRelativePath,
  loadAndValidatePack,
  loadAndVerifySignoff,
  renderPart,
  verifyHostFrameAgainstDsh,
} from './pack.mjs';

export const ADAPTER_VERSION = 'recallplan-mount-v1-r1';
export const ALLOWED_OVERFLOW_POLICIES = new Set(['block', 'warn']);
export const ALLOWED_ACTIVATIONS = new Set(['task-start', 'none']);
export const ALLOWED_VISIBLE_METRICS = new Set(['host_visible', 'pack_visible']);
const BOUNDARY_LINE_BYTES = Buffer.byteLength(HOST_TEMPLATE_BOUNDARY_LINE, 'utf8');

export function validateMountPlan(plan) {
  if (!isPlainObject(plan) || plan.schema_version !== 1) {
    throw new PackValidationError('plan-invalid', 'Mount plan must be a schema_version=1 JSON object');
  }
  for (const field of ['request_id', 'role', 'stage', 'activation', 'pack_id', 'revision']) {
    if (typeof plan[field] !== 'string' || plan[field].trim().length === 0) {
      throw new PackValidationError('plan-invalid', `Mount plan missing non-empty "${field}"`);
    }
  }
  if (!ALLOWED_ACTIVATIONS.has(plan.activation)) {
    throw new PackValidationError('plan-invalid', `Unsupported activation "${String(plan.activation)}" (allowed: task-start, none)`);
  }
  if (typeof plan.pack_required !== 'boolean') {
    throw new PackValidationError('plan-invalid', 'Mount plan pack_required must be boolean');
  }
  if (plan.activation === 'none' && plan.pack_required) {
    throw new PackValidationError('plan-invalid', 'activation="none" cannot be combined with pack_required=true');
  }
  if (!Array.isArray(plan.parts) || plan.parts.some((p) => typeof p !== 'string' || p.trim().length === 0)) {
    throw new PackValidationError('plan-invalid', 'Mount plan parts must be a string array');
  }
  if (plan.activation === 'task-start' && plan.parts.length === 0) {
    throw new PackValidationError('plan-invalid', 'Mount plan parts must be non-empty when activation="task-start"');
  }
  if (!Array.isArray(plan.references) || plan.references.some((p) => typeof p !== 'string' || p.trim().length === 0)) {
    throw new PackValidationError('plan-invalid', 'Mount plan references must be a string array');
  }
  if (!isPlainObject(plan.delivery)) {
    throw new PackValidationError('plan-invalid', 'Mount plan delivery must be a plain object');
  }
  if (typeof plan.delivery.kind !== 'string' || typeof plan.delivery.name !== 'string') {
    throw new PackValidationError('plan-invalid', 'Mount plan delivery.kind and delivery.name must be strings');
  }
  if (!Number.isInteger(plan.delivery.order)) {
    throw new PackValidationError('plan-invalid', 'Mount plan delivery.order must be an integer');
  }
  if (plan.delivery.interpolate !== false) {
    throw new PackValidationError('plan-invalid', 'Mount plan delivery.interpolate must be explicitly false');
  }
  if (typeof plan.delivery.host_required !== 'boolean') {
    throw new PackValidationError('plan-invalid', 'Mount plan delivery.host_required must be boolean');
  }
  let runtimeContextProviders;
  if (plan.delivery.runtime_context_providers === undefined) {
    runtimeContextProviders = plan.activation === 'none' ? [] : [plan.delivery.name];
  } else {
    if (
      !Array.isArray(plan.delivery.runtime_context_providers)
      || plan.delivery.runtime_context_providers.some((p) => typeof p !== 'string' || p.trim().length === 0)
    ) {
      throw new PackValidationError('plan-invalid', 'delivery.runtime_context_providers must be an array of non-empty strings');
    }
    runtimeContextProviders = [...new Set(plan.delivery.runtime_context_providers.map((p) => p.trim()))].sort();
  }
  // P2-1: `activation: "none"` baseline arm must not declare any runtime-context provider.
  if (plan.activation === 'none' && runtimeContextProviders.length > 0) {
    throw new PackValidationError(
      'plan-invalid',
      'activation="none" must not declare non-empty delivery.runtime_context_providers',
    );
  }

  if (!isPlainObject(plan.budget)) {
    throw new PackValidationError('plan-invalid', 'Mount plan budget must be a plain object');
  }
  for (const field of ['core_target_bytes', 'mount_max_bytes', 'request_visible_max_bytes']) {
    if (!Number.isInteger(plan.budget[field]) || plan.budget[field] <= 0) {
      throw new PackValidationError('plan-invalid', `Mount plan budget.${field} must be a positive integer`);
    }
  }
  const overflowPolicy = plan.budget.overflow_policy ?? 'block';
  if (!ALLOWED_OVERFLOW_POLICIES.has(overflowPolicy)) {
    throw new PackValidationError('plan-invalid', `Unsupported budget.overflow_policy "${String(overflowPolicy)}"`);
  }
  const requestVisibleMetric = plan.budget.request_visible_metric ?? 'host_visible';
  if (!ALLOWED_VISIBLE_METRICS.has(requestVisibleMetric)) {
    throw new PackValidationError('plan-invalid', `Unsupported budget.request_visible_metric "${String(requestVisibleMetric)}"`);
  }
  let omitOrder = 'references-array-greedy';
  if (plan.budget.omit_order !== undefined && plan.budget.omit_order !== 'references-array-greedy') {
    if (
      !Array.isArray(plan.budget.omit_order)
      || plan.budget.omit_order.some((p) => typeof p !== 'string' || p.trim().length === 0)
    ) {
      throw new PackValidationError('plan-invalid', 'budget.omit_order must be "references-array-greedy" or a string array of reference paths');
    }
    omitOrder = plan.budget.omit_order.map((p) => assertSafePackRelativePath(p));
  }

  return {
    ...plan,
    delivery: {
      ...plan.delivery,
      runtime_context_providers: runtimeContextProviders,
    },
    budget: {
      ...plan.budget,
      overflow_policy: overflowPolicy,
      request_visible_metric: requestVisibleMetric,
      omit_order: omitOrder,
    },
  };
}

export function authorizePlan({ plan, signoff }) {
  if (plan.pack_id !== signoff.pack_id || plan.revision !== signoff.revision) {
    return { ok: false, reason: 'signoff-pack-mismatch', detail: `signoff=${signoff.pack_id}@${signoff.revision} plan=${plan.pack_id}@${plan.revision}` };
  }
  if (!signoff.allowed_roles.includes(plan.role)) {
    return { ok: false, reason: 'unauthorized-role', detail: `role "${plan.role}" not in signoff.allowed_roles` };
  }
  if (!signoff.allowed_stages.includes(plan.stage)) {
    return { ok: false, reason: 'unauthorized-stage', detail: `stage "${plan.stage}" not in signoff.allowed_stages` };
  }
  if (!signoff.allowed_channels.includes(plan.delivery.kind)) {
    return { ok: false, reason: 'unauthorized-channel', detail: `channel "${plan.delivery.kind}" not in signoff.allowed_channels` };
  }
  if (plan.delivery.host_required && !signoff.host_required_allowed) {
    return { ok: false, reason: 'host-required-denied', detail: 'signoff forbids host_required=true' };
  }
  return { ok: true, reason: null, detail: null };
}

/**
 * Predict visible byte usage for the next model request (P1-1 / P1-3).
 *
 * Under DSH 0.3.0-rc.5 `runtime-context.ts`:
 * - First retained snapshot adds +96 B (57 B intro + 39 B tags/newlines)
 * - Each subsequent snapshot adds +192 B (153 B intro + 39 B tags/newlines)
 */
export function computeBudgetProjection({
  renderedBytes,
  existingCopyCount = 0,
  frameVariants = DSH_HOST_FRAME_VARIANTS,
  requestVisibleMaxBytes = 8192,
  metric = 'host_visible',
}) {
  if (!Number.isInteger(renderedBytes) || renderedBytes < 0) {
    throw new TypeError('computeBudgetProjection: renderedBytes must be a non-negative integer');
  }
  if (!Number.isInteger(existingCopyCount) || existingCopyCount < 0) {
    throw new TypeError('computeBudgetProjection: existingCopyCount must be a non-negative integer');
  }
  if (!ALLOWED_VISIBLE_METRICS.has(metric)) {
    throw new TypeError(`computeBudgetProjection: invalid metric "${String(metric)}"`);
  }
  if (renderedBytes === 0) {
    return {
      metric,
      next_copy_count: 0,
      first_copy_host_bytes: 0,
      subsequent_copy_host_bytes: 0,
      pack_visible_bytes: 0,
      host_visible_bytes: 0,
      request_visible_max_bytes: requestVisibleMaxBytes,
      exceeds_pack_max: false,
      exceeds_host_max: false,
      exceeds_metric_max: false,
    };
  }
  const nextCopyCount = existingCopyCount + 1;
  const packVisibleBytes = renderedBytes * nextCopyCount;
  const firstBytes = renderedBytes + frameVariants.first.frame_overhead_bytes;
  const subsequentBytes = renderedBytes + frameVariants.subsequent.frame_overhead_bytes;
  const hostVisibleBytes = firstBytes + (nextCopyCount - 1) * subsequentBytes;
  const exceedsPackMax = packVisibleBytes > requestVisibleMaxBytes;
  const exceedsHostMax = hostVisibleBytes > requestVisibleMaxBytes;
  return {
    metric,
    next_copy_count: nextCopyCount,
    first_copy_host_bytes: firstBytes,
    subsequent_copy_host_bytes: subsequentBytes,
    pack_visible_bytes: packVisibleBytes,
    host_visible_bytes: hostVisibleBytes,
    request_visible_max_bytes: requestVisibleMaxBytes,
    exceeds_pack_max: exceedsPackMax,
    exceeds_host_max: exceedsHostMax,
    exceeds_metric_max: metric === 'pack_visible' ? exceedsPackMax : exceedsHostMax,
  };
}

/**
 * Derive maximum number of visible copies allowed before exceeding `requestVisibleMaxBytes` (P2-3).
 * Returns `null` when `renderedBytes === 0` (e.g., `activation === 'none'`).
 */
export function computeMaxCopiesBeforeBlock({
  renderedBytes,
  requestVisibleMaxBytes = 8192,
  metric = 'host_visible',
  frameVariants = DSH_HOST_FRAME_VARIANTS,
}) {
  if (!Number.isInteger(renderedBytes) || renderedBytes < 0) {
    throw new TypeError('computeMaxCopiesBeforeBlock: renderedBytes must be a non-negative integer');
  }
  if (!ALLOWED_VISIBLE_METRICS.has(metric)) {
    throw new TypeError(`computeMaxCopiesBeforeBlock: invalid metric "${String(metric)}"`);
  }
  if (renderedBytes === 0) return null;

  if (metric === 'pack_visible') {
    return Math.floor(requestVisibleMaxBytes / renderedBytes);
  }
  const firstBytes = renderedBytes + frameVariants.first.frame_overhead_bytes;
  const subsequentBytes = renderedBytes + frameVariants.subsequent.frame_overhead_bytes;
  if (firstBytes > requestVisibleMaxBytes) return 0;
  return 1 + Math.floor((requestVisibleMaxBytes - firstBytes) / subsequentBytes);
}

function writeCasBlob(outDir, buf) {
  const digest = sha256Bytes(buf);
  const objDir = path.join(outDir, 'objects', 'sha256');
  mkdirSync(objDir, { recursive: true });
  const objPath = path.join(objDir, digest);
  writeFileSync(objPath, buf);
  return { sha256: digest, bytes: buf.length, rel_path: `objects/sha256/${digest}` };
}

function writeBlockedRun({ outDir, ledger, runMeta, reason, detail, stage }) {
  ledger.append('mount.blocked', {
    stage,
    reason,
    detail,
    enforcement: 'enforced',
    downstream_calls: 0,
  });
  ledger.append('run.ended', {
    status: 'blocked',
    enforcement: 'enforced',
    downstream_calls: 0,
  });
  const finalMeta = {
    ...runMeta,
    status: 'blocked',
    blocked_stage: stage,
    blocked_reason: reason,
    blocked_detail: detail,
    enforcement: 'enforced',
    downstream_calls: 0,
    lock_content_sha256: null,
  };
  writeFileSync(path.join(outDir, 'mount.run.json'), `${JSON.stringify(finalMeta, null, 2)}\n`, 'utf8');
  return {
    status: 'blocked',
    reason,
    detail,
    stage,
    enforcement: 'enforced',
    downstream_calls: 0,
    lock_content_sha256: null,
    lockEnvelope: null,
    runMeta: finalMeta,
    frozenProvider: null,
  };
}

function buildHostFrameProjection({ renderedBytes, requestVisibleMaxBytes, metric }) {
  return {
    metric,
    request_visible_max_bytes: requestVisibleMaxBytes,
    max_copies_before_block: computeMaxCopiesBeforeBlock({
      renderedBytes,
      requestVisibleMaxBytes,
      metric,
    }),
    at_first_copy: computeBudgetProjection({
      renderedBytes,
      existingCopyCount: 0,
      requestVisibleMaxBytes,
      metric,
    }),
  };
}

/**
 * Validate, authorize, assemble, render, and freeze a RecallPlan mount plan.
 * Never mutates the source pack directory.
 */
export function freezeMountPlan({
  packsRoot,
  signoffPath,
  plan: rawPlan,
  runId,
  requestId,
  outDir,
  dshVersion = null,
  verifyHostFrame = true,
  dshRoot = undefined,
  nodePathFirst = process.env.PATH ? process.env.PATH.split(path.delimiter)[0] : null,
}) {
  mkdirSync(outDir, { recursive: true });
  const effRequestId = requestId ?? rawPlan?.request_id ?? 'unknown-request';
  const ledger = createLedgerWriter({
    filePath: path.join(outDir, 'events.jsonl'),
    runId,
    requestId: effRequestId,
  });

  // R2: Verify local DSH host frame by default before freezing (no silent fake dsh_version).
  let hostCheck = null;
  if (verifyHostFrame) {
    hostCheck = verifyHostFrameAgainstDsh({ dshRoot });
  }
  const effectiveDshVersion = hostCheck?.dsh_version ?? dshVersion ?? DSH_HOST_FRAME_VARIANTS.dsh_version;

  const runMeta = {
    schema_version: 1,
    run_id: runId,
    request_id: effRequestId,
    created_at: new Date().toISOString(),
    node_executable: process.execPath,
    node_version: process.version,
    node_path_first: nodePathFirst,
    dsh_version: effectiveDshVersion,
    host_frame_verified: Boolean(hostCheck?.ok),
    adapter_version: ADAPTER_VERSION,
  };

  ledger.append('run.started', {
    node_executable: runMeta.node_executable,
    node_version: runMeta.node_version,
    dsh_version: runMeta.dsh_version,
    host_frame_verified: runMeta.host_frame_verified,
    adapter_version: ADAPTER_VERSION,
  });

  if (verifyHostFrame && !hostCheck.ok) {
    return writeBlockedRun({
      outDir,
      ledger,
      runMeta,
      stage: 'host-frame-check',
      reason: 'host-frame-mismatch',
      detail: `DSH host frame verification failed: ${hostCheck.reason} (got=${hostCheck.dsh_version ?? 'unknown'}, expected=${hostCheck.expected_dsh_version})`,
    });
  }

  let plan;
  try {
    plan = validateMountPlan(rawPlan);
  } catch (err) {
    return writeBlockedRun({
      outDir,
      ledger,
      runMeta,
      stage: 'plan-validation',
      reason: err instanceof PackValidationError ? err.code : 'plan-invalid',
      detail: err.message,
    });
  }

  ledger.append('mount.planned', {
    role: plan.role,
    stage: plan.stage,
    activation: plan.activation,
    pack_id: plan.pack_id,
    revision: plan.revision,
    pack_required: plan.pack_required,
    delivery_kind: plan.delivery.kind,
    delivery_name: plan.delivery.name,
    delivery_order: plan.delivery.order,
    host_required: plan.delivery.host_required,
    mount_max_bytes: plan.budget.mount_max_bytes,
    request_visible_max_bytes: plan.budget.request_visible_max_bytes,
    request_visible_metric: plan.budget.request_visible_metric,
    overflow_policy: plan.budget.overflow_policy,
    runtime_context_providers_count: plan.delivery.runtime_context_providers.length,
  });

  // P2-1 / P2-2: Explicit no-mount lock for `activation: "none"` baseline arm,
  // still verified against signoff authorization so unauthorized roles cannot impersonate a valid baseline.
  if (plan.activation === 'none') {
    let signoffBundle;
    try {
      signoffBundle = loadAndVerifySignoff(signoffPath);
    } catch (err) {
      return writeBlockedRun({
        outDir,
        ledger,
        runMeta,
        stage: 'signoff-validation',
        reason: err instanceof PackValidationError ? err.code : 'signoff-invalid',
        detail: err.message,
      });
    }
    ledger.append('signoff.validated', {
      pack_id: signoffBundle.signoff.pack_id,
      revision: signoffBundle.signoff.revision,
      signoff_sha256: signoffBundle.signoffRawSha256,
      signer: signoffBundle.signoff.signer,
      activation: 'none',
    });
    const auth = authorizePlan({ plan, signoff: signoffBundle.signoff });
    if (!auth.ok) {
      return writeBlockedRun({
        outDir,
        ledger,
        runMeta,
        stage: 'authorization',
        reason: auth.reason,
        detail: auth.detail,
      });
    }
    const signoffBlob = writeCasBlob(outDir, signoffBundle.signoffRawBuf);
    const lockPayload = {
      schema_version: 1,
      adapter_version: ADAPTER_VERSION,
      pack_id: plan.pack_id,
      revision: plan.revision,
      authority: null,
      eval_set_id: null,
      role: plan.role,
      stage: plan.stage,
      activation: 'none',
      authorization: 'verified-signoff-none-arm',
      pack_required: false,
      delivery: {
        kind: plan.delivery.kind,
        name: plan.delivery.name,
        order: plan.delivery.order,
        interpolate: false,
        host_required: false,
        runtime_context_providers: [],
      },
      template: {
        boundary_line: HOST_TEMPLATE_BOUNDARY_LINE,
        boundary_line_count: 0,
        boundary_line_total_bytes: 0,
        canonical_text_rule: CANONICAL_TEXT_RULE,
      },
      budget: {
        core_target_bytes: plan.budget.core_target_bytes,
        mount_max_bytes: plan.budget.mount_max_bytes,
        request_visible_max_bytes: plan.budget.request_visible_max_bytes,
        request_visible_metric: plan.budget.request_visible_metric,
        overflow_policy: plan.budget.overflow_policy,
        omit_policy: plan.budget.omit_order,
      },
      manifest_binding: null,
      signoff_binding: {
        signer: signoffBundle.signoff.signer,
        raw_bytes: signoffBundle.signoffRawBytes,
        raw_sha256: signoffBundle.signoffRawSha256,
        object: signoffBlob.rel_path,
      },
      materials: [],
      omitted: [],
      combined: {
        rendered_bytes: 0,
        rendered_text_sha256: null,
        object: null,
      },
    };
    const lockContentSha256 = sha256Utf8(canonicalJson(lockPayload));
    const hostFrameProjection = buildHostFrameProjection({
      renderedBytes: 0,
      requestVisibleMaxBytes: plan.budget.request_visible_max_bytes,
      metric: plan.budget.request_visible_metric,
    });
    const lockEnvelope = {
      lock_content_sha256: lockContentSha256,
      lock: lockPayload,
      host_frame_binding: DSH_HOST_FRAME_VARIANTS,
      host_frame_projection: hostFrameProjection,
    };
    writeFileSync(path.join(outDir, 'mount.lock.json'), `${JSON.stringify(lockEnvelope, null, 2)}\n`, 'utf8');
    ledger.append('mount.locked', {
      lock_content_sha256: lockContentSha256,
      activation: 'none',
      authorization: 'verified-signoff-none-arm',
      combined_bytes: 0,
      combined_sha256: null,
      materials_count: 0,
      omitted_count: 0,
    });
    ledger.append('run.ended', {
      status: 'locked',
      activation: 'none',
      authorization: 'verified-signoff-none-arm',
      lock_content_sha256: lockContentSha256,
      downstream_calls: 0,
    });
    const finalMeta = {
      ...runMeta,
      status: 'locked',
      activation: 'none',
      authorization: 'verified-signoff-none-arm',
      lock_content_sha256: lockContentSha256,
      combined_bytes: 0,
      combined_sha256: null,
      max_copies_before_block: null,
      budget_projection_at_first_copy: hostFrameProjection.at_first_copy,
      omitted_count: 0,
    };
    writeFileSync(path.join(outDir, 'mount.run.json'), `${JSON.stringify(finalMeta, null, 2)}\n`, 'utf8');
    const frozenProvider = Object.freeze({
      lockContentSha256,
      renderedBytes: 0,
      renderedSha256: null,
      getText: () => '',
    });
    return {
      status: 'locked',
      lock_content_sha256: lockContentSha256,
      lockEnvelope,
      runMeta: finalMeta,
      frozenProvider,
      budgetProjection: hostFrameProjection.at_first_copy,
    };
  }

  let pack;
  try {
    pack = loadAndValidatePack({
      packsRoot,
      packId: plan.pack_id,
      revision: plan.revision,
      signoffPath,
    });
  } catch (err) {
    return writeBlockedRun({
      outDir,
      ledger,
      runMeta,
      stage: 'pack-validation',
      reason: err instanceof PackValidationError ? err.code : 'pack-invalid',
      detail: err.message,
    });
  }

  ledger.append('pack.validated', {
    pack_id: pack.packId,
    revision: pack.revision,
    manifest_sha256: pack.manifestRawSha256,
    signoff_sha256: pack.signoffBundle.signoffRawSha256,
    signer: pack.signoffBundle.signoff.signer,
    authority: pack.manifest.authority,
  });

  const auth = authorizePlan({ plan, signoff: pack.signoffBundle.signoff });
  if (!auth.ok) {
    return writeBlockedRun({
      outDir,
      ledger,
      runMeta,
      stage: 'authorization',
      reason: auth.reason,
      detail: auth.detail,
    });
  }

  // Validate and render ordered candidate items first so explicit `omit_order` (P3-3) can shed cleanly.
  const orderedPaths = [...plan.parts, ...plan.references];
  const candidates = [];
  const omitted = [];

  for (let i = 0; i < orderedPaths.length; i += 1) {
    const rawRel = orderedPaths[i];
    let safeRel;
    try {
      safeRel = assertSafePackRelativePath(rawRel);
    } catch (err) {
      return writeBlockedRun({
        outDir,
        ledger,
        runMeta,
        stage: 'assembly',
        reason: err.code,
        detail: err.message,
      });
    }
    const isFromParts = i < plan.parts.length;
    const entry = pack.filesByPath.get(safeRel);
    if (!entry) {
      if (isFromParts) {
        return writeBlockedRun({
          outDir,
          ledger,
          runMeta,
          stage: 'assembly',
          reason: 'missing-required-part',
          detail: `Required part "${safeRel}" not present in manifest.json`,
        });
      }
      omitted.push({ path: safeRel, reason: 'optional-reference-missing' });
      ledger.append('mount.skipped', { path: safeRel, reason: 'optional-reference-missing' });
      continue;
    }

    let rendered;
    try {
      rendered = renderPart({
        packId: pack.packId,
        revision: pack.revision,
        partRole: entry.role,
        bodyText: entry.normalizedText,
      });
    } catch (err) {
      return writeBlockedRun({
        outDir,
        ledger,
        runMeta,
        stage: 'render',
        reason: err instanceof PackValidationError ? err.code : 'render-failed',
        detail: err.message,
      });
    }

    candidates.push({
      safeRel,
      isFromParts,
      entry,
      rendered,
      requiredEffective: entry.required || isFromParts,
    });
  }

  const totalCandidateBytes = (list) => {
    let total = 0;
    for (let i = 0; i < list.length; i += 1) {
      total += (i > 0 ? 2 : 0) + list[i].rendered.renderedBytes;
    }
    return total;
  };

  let active = [...candidates];
  if (Array.isArray(plan.budget.omit_order)) {
    // Explicit omit_order: shed listed optional paths first, then remaining optional paths from tail.
    const dropQueue = [...plan.budget.omit_order];
    for (const dropPath of dropQueue) {
      if (totalCandidateBytes(active) <= plan.budget.mount_max_bytes) break;
      const idx = active.findIndex((c) => c.safeRel === dropPath && !c.requiredEffective);
      if (idx !== -1) {
        const [removed] = active.splice(idx, 1);
        omitted.push({
          path: removed.safeRel,
          role: removed.entry.role,
          rendered_bytes: removed.rendered.renderedBytes,
          reason: 'mount-max-bytes-exceeded-shed-optional',
        });
        ledger.append('mount.skipped', {
          path: removed.safeRel,
          role: removed.entry.role,
          rendered_bytes: removed.rendered.renderedBytes,
          mount_max_bytes: plan.budget.mount_max_bytes,
          reason: 'mount-max-bytes-exceeded-shed-optional',
        });
      }
    }
  }

  // Greedy tail shedding for any remaining optional items still pushing total over mount_max_bytes.
  for (let i = active.length - 1; i >= 0 && totalCandidateBytes(active) > plan.budget.mount_max_bytes; i -= 1) {
    if (active[i].requiredEffective) continue;
    const [removed] = active.splice(i, 1);
    omitted.push({
      path: removed.safeRel,
      role: removed.entry.role,
      rendered_bytes: removed.rendered.renderedBytes,
      reason: 'mount-max-bytes-exceeded-shed-optional',
    });
    ledger.append('mount.skipped', {
      path: removed.safeRel,
      role: removed.entry.role,
      rendered_bytes: removed.rendered.renderedBytes,
      mount_max_bytes: plan.budget.mount_max_bytes,
      reason: 'mount-max-bytes-exceeded-shed-optional',
    });
  }

  const finalRenderedBytes = totalCandidateBytes(active);
  if (finalRenderedBytes > plan.budget.mount_max_bytes) {
    const firstReq = active.find((c) => c.requiredEffective);
    return writeBlockedRun({
      outDir,
      ledger,
      runMeta,
      stage: 'budget',
      reason: 'mount-max-bytes-exceeded',
      detail: `Required part "${firstReq?.safeRel ?? 'core'}" pushes rendered bytes to ${finalRenderedBytes} > ${plan.budget.mount_max_bytes}`,
    });
  }

  const materials = [];
  const renderedBlocks = [];
  for (const item of active) {
    const rawBlob = writeCasBlob(outDir, item.entry.rawBuf);
    const renderedBlob = writeCasBlob(outDir, Buffer.from(item.rendered.renderedText, 'utf8'));
    materials.push({
      path: item.entry.path,
      role: item.entry.role,
      required: item.entry.required,
      had_crlf: item.entry.hadCrlf,
      raw_bytes: item.entry.rawBytes,
      raw_sha256: item.entry.rawSha256,
      normalized_bytes: item.entry.normalizedBytes,
      normalized_sha256: item.entry.normalizedSha256,
      rendered_bytes: item.rendered.renderedBytes,
      rendered_text_sha256: item.rendered.renderedSha256,
      raw_object: rawBlob.rel_path,
      rendered_object: renderedBlob.rel_path,
    });
    renderedBlocks.push(item.rendered.renderedText);
  }

  const manifestBlob = writeCasBlob(outDir, pack.manifestRawBuf);
  const signoffBlob = writeCasBlob(outDir, pack.signoffBundle.signoffRawBuf);
  const combinedText = renderedBlocks.join('\n\n');
  const combinedBuf = Buffer.from(combinedText, 'utf8');
  const combinedBlob = writeCasBlob(outDir, combinedBuf);
  const combinedSha256 = sha256Utf8(combinedText);

  const hostFrameProjection = buildHostFrameProjection({
    renderedBytes: combinedBuf.length,
    requestVisibleMaxBytes: plan.budget.request_visible_max_bytes,
    metric: plan.budget.request_visible_metric,
  });

  // P1-1: Pure content-addressed lock payload — NO host_frame_variants, NO timestamps,
  // NO absolute paths, NO run_id / request_id.
  const lockPayload = {
    schema_version: 1,
    adapter_version: ADAPTER_VERSION,
    pack_id: pack.packId,
    revision: pack.revision,
    authority: pack.manifest.authority,
    eval_set_id: pack.manifest.eval_set_id ?? null,
    role: plan.role,
    stage: plan.stage,
    activation: plan.activation,
    pack_required: plan.pack_required,
    delivery: {
      kind: plan.delivery.kind,
      name: plan.delivery.name,
      order: plan.delivery.order,
      interpolate: false,
      host_required: plan.delivery.host_required,
      runtime_context_providers: plan.delivery.runtime_context_providers,
    },
    template: {
      boundary_line: HOST_TEMPLATE_BOUNDARY_LINE,
      boundary_line_count: materials.length,
      boundary_line_total_bytes: materials.length * BOUNDARY_LINE_BYTES,
      canonical_text_rule: CANONICAL_TEXT_RULE,
    },
    budget: {
      core_target_bytes: plan.budget.core_target_bytes,
      mount_max_bytes: plan.budget.mount_max_bytes,
      request_visible_max_bytes: plan.budget.request_visible_max_bytes,
      request_visible_metric: plan.budget.request_visible_metric,
      overflow_policy: plan.budget.overflow_policy,
      omit_policy: plan.budget.omit_order,
    },
    manifest_binding: {
      raw_bytes: pack.manifestRawBytes,
      raw_sha256: pack.manifestRawSha256,
      object: manifestBlob.rel_path,
    },
    signoff_binding: {
      signer: pack.signoffBundle.signoff.signer,
      raw_bytes: pack.signoffBundle.signoffRawBytes,
      raw_sha256: pack.signoffBundle.signoffRawSha256,
      object: signoffBlob.rel_path,
    },
    materials,
    omitted,
    combined: {
      rendered_bytes: combinedBuf.length,
      rendered_text_sha256: combinedSha256,
      object: combinedBlob.rel_path,
    },
  };

  const lockContentSha256 = sha256Utf8(canonicalJson(lockPayload));
  const lockEnvelope = {
    lock_content_sha256: lockContentSha256,
    lock: lockPayload,
    host_frame_binding: DSH_HOST_FRAME_VARIANTS,
    host_frame_projection: hostFrameProjection,
  };

  writeFileSync(path.join(outDir, 'mount.lock.json'), `${JSON.stringify(lockEnvelope, null, 2)}\n`, 'utf8');

  ledger.append('mount.locked', {
    lock_content_sha256: lockContentSha256,
    combined_bytes: combinedBuf.length,
    combined_sha256: combinedSha256,
    first_copy_host_bytes: hostFrameProjection.at_first_copy.first_copy_host_bytes,
    subsequent_copy_host_bytes: hostFrameProjection.at_first_copy.subsequent_copy_host_bytes,
    max_copies_before_block: hostFrameProjection.max_copies_before_block,
    materials_count: materials.length,
    omitted_count: omitted.length,
  });
  ledger.append('run.ended', {
    status: 'locked',
    lock_content_sha256: lockContentSha256,
    downstream_calls: 0,
  });

  const finalMeta = {
    ...runMeta,
    status: 'locked',
    lock_content_sha256: lockContentSha256,
    combined_bytes: combinedBuf.length,
    combined_sha256: combinedSha256,
    max_copies_before_block: hostFrameProjection.max_copies_before_block,
    budget_projection_at_first_copy: hostFrameProjection.at_first_copy,
    omitted_count: omitted.length,
  };
  writeFileSync(path.join(outDir, 'mount.run.json'), `${JSON.stringify(finalMeta, null, 2)}\n`, 'utf8');

  // Frozen provider returns the immutable in-memory string forever (never re-reads disk, B0-04).
  const frozenText = combinedText;
  const frozenProvider = Object.freeze({
    lockContentSha256,
    renderedBytes: combinedBuf.length,
    renderedSha256: combinedSha256,
    getText: () => frozenText,
  });

  return {
    status: 'locked',
    lock_content_sha256: lockContentSha256,
    lockEnvelope,
    runMeta: finalMeta,
    frozenProvider,
    budgetProjection: hostFrameProjection.at_first_copy,
  };
}
