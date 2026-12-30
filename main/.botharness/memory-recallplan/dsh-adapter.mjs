/**
 * RecallPlan 1.0 DSH 0.3.0-rc.5 runtime mount adapter (R2).
 *
 * Implements DESIGN.RECALLPLAN-1.0-PROMPT-KNOWLEDGE.md v0.3:
 * - §4.2 Registration, commit inspection, outbound request verification, and
 *   `agent/pre-step` `{ kind: 'reject' }` enforced blocking (P1-1: 0 downstream llm/stream calls).
 * - §4.2 / P2-5 Same-session surface digest collision guard before registration.
 * - §4.3 Restart reconciliation (`re-registered-identical` / `orphan-committed` /
 *   `never-committed` / `digest-conflict`), retirement, and compaction remount tracking.
 * - §4.4 Coexistence with `memory-host-pilot` (`plugin:memory-bridge-pilot`) including
 *   post-overflow-retry asymmetry ("Core present / Packet absent" -> `unknown`, P2-4)
 *   and P8 unavailability gating (`release_allowed: false`).
 * - §5.1 Four-part `MountIntegrity` verdict (including P2-1 multi-digest conflict fail).
 * - §5.3 Predictive `host_visible_bytes` / `pack_visible_bytes` budget gate and
 *   `predicted_bytes` vs `actual_bytes` reconciliation.
 */

import { randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { canonicalJson, sha256Bytes, sha256Utf8 } from './canonical.mjs';
import { classifyContextSurfaceEntry, verifyLockEnvelope } from './inspector.mjs';
import { readLedger } from './ledger.mjs';

export const R2_ADAPTER_VERSION = 'recallplan-mount-v1-r2';

/**
 * Link a new OS-process ledger to the previous process's append-only ledger (R3-a / P1-3 / P2-6).
 * Fails loudly if the previous ledger does not exist or has a torn trailing line.
 */
export function emitRunLinked({
  ledger,
  runtimeProvenance = {},
  operationId = null,
  ownerInstanceId = null,
  agentId = null,
  sessionId = null,
  logicalName = null,
  previousRunId,
  previousLedgerPath,
  asOfSeq = null,
}) {
  if (!ledger || typeof ledger.append !== 'function') {
    throw new TypeError('emitRunLinked: ledger writer is required');
  }
  if (typeof previousLedgerPath !== 'string' || previousLedgerPath.trim().length === 0) {
    throw new TypeError('emitRunLinked: previousLedgerPath must be a non-empty string');
  }
  if (!existsSync(previousLedgerPath)) {
    throw new Error(`emitRunLinked: previous ledger not found at ${previousLedgerPath}`);
  }
  const prev = readLedger(previousLedgerPath);
  if (prev.tail_truncated || prev.missing_trailing_newline || prev.has_trailing_blank_line) {
    throw new Error(
      `emitRunLinked: previous ledger "${previousLedgerPath}" has incomplete or corrupted tail (truncated=${prev.tail_truncated}, missing_lf=${prev.missing_trailing_newline}, trailing_blank=${prev.has_trailing_blank_line})`,
    );
  }
  const prevBuf = readFileSync(previousLedgerPath);
  const previousLedgerSha256 = sha256Bytes(prevBuf);
  const previousLastEventSeq = prev.events.length > 0 ? prev.events[prev.events.length - 1].event_seq : 0;
  const resolvedPrevRunId = previousRunId ?? prev.run_id ?? 'unknown';
  const activeOperationId = operationId;

  return ledger.append('mount.run_linked', {
    ...runtimeProvenance,
    operation_id: activeOperationId,
    owner_instance_id: ownerInstanceId,
    agent_id: agentId,
    session_id: sessionId,
    logical_name: logicalName,
    previous_run_id: resolvedPrevRunId,
    previous_ledger_path: previousLedgerPath,
    previous_ledger_sha256: previousLedgerSha256,
    previous_last_event_seq: previousLastEventSeq,
    as_of_seq: asOfSeq,
  });
}

function inspectMemoryBridgePackets(packets) {
  if (!Array.isArray(packets) || packets.length === 0) {
    return {
      memory_bridge_present: false,
      memory_bridge_packet_count: 0,
      memory_bridge_verified: false,
      memory_bridge_latest_sha256: null,
      memory_bridge_delivered_memory_ids: [],
      memory_bridge_delivered_pointers: [],
      memory_bridge_unverified_reason: null,
    };
  }
  const latest = packets[packets.length - 1];
  const bodyText = messageText(latest);
  if (!bodyText || bodyText.trim().length === 0) {
    return {
      memory_bridge_present: true,
      memory_bridge_packet_count: packets.length,
      memory_bridge_verified: false,
      memory_bridge_latest_sha256: null,
      memory_bridge_delivered_memory_ids: [],
      memory_bridge_delivered_pointers: [],
      memory_bridge_unverified_reason: 'empty-packet-body',
    };
  }
  const latestSha256 = sha256Utf8(bodyText);
  const sections = latest?.source?.form === 'snapshot' && Array.isArray(latest.source.sections)
    ? latest.source.sections
    : [];
  const metaSec = sections.find((s) => s?.name === 'memory-bridge-meta' && typeof s.text === 'string');
  if (!metaSec) {
    return {
      memory_bridge_present: true,
      memory_bridge_packet_count: packets.length,
      memory_bridge_verified: false,
      memory_bridge_latest_sha256: latestSha256,
      memory_bridge_delivered_memory_ids: [],
      memory_bridge_delivered_pointers: [],
      memory_bridge_unverified_reason: 'missing-or-invalid-meta',
    };
  }
  let meta;
  try {
    meta = JSON.parse(metaSec.text);
  } catch {
    return {
      memory_bridge_present: true,
      memory_bridge_packet_count: packets.length,
      memory_bridge_verified: false,
      memory_bridge_latest_sha256: latestSha256,
      memory_bridge_delivered_memory_ids: [],
      memory_bridge_delivered_pointers: [],
      memory_bridge_unverified_reason: 'missing-or-invalid-meta',
    };
  }
  const deliveredIds = Array.isArray(meta?.delivered_memory_ids)
    ? meta.delivered_memory_ids.filter((id) => typeof id === 'string' && id.trim().length > 0)
    : [];
  if (deliveredIds.length === 0) {
    return {
      memory_bridge_present: true,
      memory_bridge_packet_count: packets.length,
      memory_bridge_verified: false,
      memory_bridge_latest_sha256: latestSha256,
      memory_bridge_delivered_memory_ids: [],
      memory_bridge_delivered_pointers: [],
      memory_bridge_unverified_reason: 'no-delivered-memory-ids',
    };
  }
  const deliveredPointers = Array.isArray(meta?.delivered_pointers)
    ? meta.delivered_pointers.filter(
      (p) => p && typeof p.memory_id === 'string' && p.memory_id.trim().length > 0
        && typeof p.pointer_id === 'string' && p.pointer_id.trim().length > 0,
    )
    : [];
  if (deliveredPointers.length === 0) {
    return {
      memory_bridge_present: true,
      memory_bridge_packet_count: packets.length,
      memory_bridge_verified: false,
      memory_bridge_latest_sha256: latestSha256,
      memory_bridge_delivered_memory_ids: deliveredIds,
      memory_bridge_delivered_pointers: [],
      memory_bridge_unverified_reason: 'no-verified-pointers',
    };
  }
  return {
    memory_bridge_present: true,
    memory_bridge_packet_count: packets.length,
    memory_bridge_verified: true,
    memory_bridge_latest_sha256: latestSha256,
    memory_bridge_delivered_memory_ids: deliveredIds,
    memory_bridge_delivered_pointers: deliveredPointers,
    memory_bridge_unverified_reason: null,
  };
}

function utf8Bytes(str) {
  return Buffer.byteLength(String(str ?? ''), 'utf8');
}

function messageText(msg) {
  if (!msg) return '';
  if (typeof msg.content === 'string') return msg.content;
  if (!Array.isArray(msg.content)) return '';
  return msg.content
    .filter((b) => b && b.type === 'text' && typeof b.text === 'string')
    .map((b) => b.text)
    .join('\n');
}

/**
 * Measure the actual DSH host frame overhead bytes (e.g. 96 B initial intro vs 192 B
 * post-first/post-compaction intro in DSH 0.3.0-rc.5) directly from the message text
 * instead of assuming array index 0 uses the first-snapshot intro (P1-1).
 */
function measureRcMessageFrameOverhead(msg, fallbackOverhead) {
  const fullText = messageText(msg);
  const sections = msg?.source?.form === 'snapshot' && Array.isArray(msg.source.sections)
    ? msg.source.sections
    : null;
  if (!fullText || !sections || sections.length === 0) return fallbackOverhead;
  const bodyJoined = sections
    .map((s) => String(s?.text ?? ''))
    .join('\n\n')
    .replace(/<\/system-reminder\s*>/gi, (tag) => `<\\${tag.slice(1)}`);
  const overhead = utf8Bytes(fullText) - utf8Bytes(bodyJoined);
  return overhead >= 0 ? overhead : fallbackOverhead;
}

function deepEqualSections(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b)) return false;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i]?.name !== b[i]?.name || a[i]?.text !== b[i]?.text) return false;
  }
  return true;
}

function getSurfaceRcMessages(session) {
  const nodes = session?.surface?.nodes ?? [];
  const out = [];
  for (const seq of nodes) {
    const ev = session.eventAt(seq);
    if (ev && ev.type === 'user/message' && ev.data?.source?.kind === 'runtime-context') {
      out.push({ seq: ev.seq, message: ev.data });
    }
  }
  return out;
}

function getSurfaceAllMessages(session) {
  const nodes = session?.surface?.nodes ?? [];
  const out = [];
  for (const seq of nodes) {
    const ev = session.eventAt(seq);
    if (ev && ev.data) {
      out.push(ev.data);
    }
  }
  return out;
}

function evaluateCoexistenceGate({
  surfaceMessages = [],
  decisionMessages = [],
  coreCopyCount = 0,
  expectMemoryBridgePacket = false,
  p8EvidenceAvailable = true,
}) {
  if (!expectMemoryBridgePacket) {
    return {
      coexistence_state: null,
      dynamic_evidence_status: null,
      release_allowed: null,
      memory_bridge_present: false,
      memory_bridge_verified: false,
    };
  }
  const combined = [...surfaceMessages, ...decisionMessages];
  const packets = combined.filter((m) => m?.source?.kind === 'plugin:memory-bridge-pilot');
  const mb = inspectMemoryBridgePackets(packets);
  const p8Ok = typeof p8EvidenceAvailable === 'function'
    ? Boolean(p8EvidenceAvailable())
    : Boolean(p8EvidenceAvailable);
  if (coreCopyCount >= 1 && !mb.memory_bridge_present) {
    return {
      coexistence_state: 'core_present_packet_absent',
      dynamic_evidence_status: 'unknown',
      release_allowed: false,
      memory_bridge_present: false,
      memory_bridge_verified: false,
    };
  }
  if (coreCopyCount >= 1 && !mb.memory_bridge_verified) {
    return {
      coexistence_state: 'packet_unverified',
      dynamic_evidence_status: 'unknown',
      release_allowed: false,
      memory_bridge_present: true,
      memory_bridge_verified: false,
    };
  }
  if (!p8Ok) {
    return {
      coexistence_state: 'p8_unavailable',
      dynamic_evidence_status: 'unknown',
      release_allowed: false,
      memory_bridge_present: mb.memory_bridge_present,
      memory_bridge_verified: mb.memory_bridge_verified,
    };
  }
  if (coreCopyCount >= 1 && mb.memory_bridge_verified) {
    return {
      coexistence_state: 'both_present',
      dynamic_evidence_status: 'verified',
      release_allowed: true,
      memory_bridge_present: true,
      memory_bridge_verified: true,
    };
  }
  return {
    coexistence_state: 'core_absent',
    dynamic_evidence_status: 'unknown',
    release_allowed: false,
    memory_bridge_present: mb.memory_bridge_present,
    memory_bridge_verified: mb.memory_bridge_verified,
  };
}

function hasEverHadRcSnapshot(session) {
  if (!session) return false;
  const events = typeof session.snapshotEvents === 'function' ? session.snapshotEvents() : [];
  for (const ev of events) {
    if (ev?.type === 'user/message' && ev?.data?.source?.kind === 'runtime-context') {
      return true;
    }
  }
  return false;
}

export function computeOperationId({
  sessionId,
  agentId,
  logicalName,
  lockContentSha256,
  activationEpoch = 1,
}) {
  return `op_${sha256Utf8(canonicalJson({
    session_id: String(sessionId ?? ''),
    agent_id: String(agentId ?? ''),
    logical_name: String(logicalName ?? ''),
    lock_content_sha256: String(lockContentSha256 ?? ''),
    activation_epoch: Number(activationEpoch),
  })).slice(0, 24)}`;
}

/**
 * Inspect an outbound `llm/stream` request's messages for RecallPlan `MountIntegrity`
 * (§5.1 + P2-1), host-visible byte accounting (§5.3), and coexistence signals (§4.4 / P2-4).
 */
export function inspectRequestMountIntegrity({
  request,
  lockEnvelope,
  expectedRole = null,
  logicalName = null,
  expectedDigest = null,
  expectedOrder = null,
  knownSectionOrders = null,
}) {
  const lock = lockEnvelope?.lock ?? null;
  const binding = lockEnvelope?.host_frame_binding ?? null;
  const firstOverhead = binding?.first?.frame_overhead_bytes ?? 96;
  const subsequentOverhead = binding?.subsequent?.frame_overhead_bytes ?? 192;

  const targetName = logicalName ?? lock?.delivery?.name ?? null;
  const targetDigest = expectedDigest ?? lock?.combined?.rendered_text_sha256 ?? null;
  const targetOrder = expectedOrder ?? lock?.delivery?.order ?? null;
  const activation = lock?.activation ?? 'task-start';

  const messages = Array.isArray(request?.messages) ? request.messages : [];
  const rcMessages = messages.filter((m) => m?.source?.kind === 'runtime-context');
  const memoryBridgePackets = messages.filter((m) => m?.source?.kind === 'plugin:memory-bridge-pilot');
  const memoryBridgeCheck = inspectMemoryBridgePackets(memoryBridgePackets);
  const preStepSnapshots = messages.filter(
    (m) => typeof m?.source?.kind === 'string'
      && m.source.kind.startsWith('plugin:')
      && m.source.kind !== 'plugin:memory-bridge-pilot',
  );

  const surface = targetName
    ? classifyContextSurfaceEntry(rcMessages, targetName)
    : {
      state: 'unknown',
      digest: null,
      index: null,
      snapshot_count: rcMessages.length,
      distinct_digests: [],
      superseded_digests: [],
      digest_source: 'inspector-computed',
    };

  let copyCount = 0;
  let packVisibleBytes = 0;
  let hostVisibleBytes = 0;
  let actualRcMessageBytes = 0;
  let totalRcMessageBytes = 0;
  const frameOverheadsMeasured = [];
  const copyDigestsInOrder = [];

  for (let i = 0; i < rcMessages.length; i += 1) {
    const msg = rcMessages[i];
    const msgFullBytes = utf8Bytes(messageText(msg));
    totalRcMessageBytes += msgFullBytes;
    const measuredOverhead = measureRcMessageFrameOverhead(msg, i === 0 ? firstOverhead : subsequentOverhead);
    const sections = msg?.source?.form === 'snapshot' && Array.isArray(msg.source.sections)
      ? msg.source.sections
      : [];
    let msgTargetCount = 0;
    let msgTargetBytes = 0;
    for (const sec of sections) {
      if (targetName && sec && sec.name === targetName) {
        const text = String(sec.text ?? '');
        const textBytes = utf8Bytes(text);
        msgTargetCount += 1;
        msgTargetBytes += textBytes;
        copyDigestsInOrder.push(sha256Utf8(text));
      }
    }
    if (msgTargetCount > 0) {
      copyCount += msgTargetCount;
      packVisibleBytes += msgTargetBytes;
      hostVisibleBytes += msgTargetBytes + measuredOverhead;
      frameOverheadsMeasured.push(measuredOverhead);
      actualRcMessageBytes += msgFullBytes;
    }
  }

  let totalRequestTextBytes = typeof request?.system === 'string' ? utf8Bytes(request.system) : 0;
  for (const msg of messages) {
    totalRequestTextBytes += utf8Bytes(messageText(msg));
  }

  const priorCopyDigests = copyDigestsInOrder.length > 1
    ? copyDigestsInOrder.slice(0, -1)
    : [];

  // Latest snapshot section names & optional relative order check
  let sectionNames = [];
  let orderChecked = false;
  let orderCheckOk = true;
  if (rcMessages.length > 0) {
    const latestSrc = rcMessages[rcMessages.length - 1]?.source;
    if (latestSrc?.form === 'snapshot' && Array.isArray(latestSrc.sections)) {
      sectionNames = latestSrc.sections.map((s) => s?.name ?? null);
      if (targetOrder !== null && knownSectionOrders && typeof knownSectionOrders === 'object') {
        const targetIdx = sectionNames.indexOf(targetName);
        if (targetIdx >= 0) {
          for (let j = 0; j < sectionNames.length; j += 1) {
            if (j === targetIdx) continue;
            const otherOrder = knownSectionOrders[sectionNames[j]];
            if (typeof otherOrder === 'number') {
              orderChecked = true;
              if (j < targetIdx && otherOrder > targetOrder) orderCheckOk = false;
              if (j > targetIdx && otherOrder < targetOrder) orderCheckOk = false;
            }
          }
        }
      }
    }
  }

  const roleMatch = !expectedRole || !lock || lock.role === expectedRole;
  let uniqueLatestSection = false;
  let digestMatch = false;
  let noMultiDigestConflict = false;
  let verdict = 'unknown';
  let failureReason = null;

  if (activation === 'none') {
    uniqueLatestSection = copyCount === 0;
    digestMatch = true;
    noMultiDigestConflict = true;
    if (roleMatch && copyCount === 0) {
      verdict = 'pass';
    } else {
      verdict = 'fail';
      failureReason = !roleMatch ? 'role-mismatch' : 'unexpected-mount-on-none-arm';
    }
  } else {
    uniqueLatestSection = surface.state === 'present';
    digestMatch = surface.digest !== null && targetDigest !== null && surface.digest === targetDigest;
    noMultiDigestConflict = (
      surface.state !== 'cross_snapshot_drift'
      && surface.state !== 'intra_snapshot_conflict'
      && Array.isArray(surface.distinct_digests)
      && surface.distinct_digests.length === 1
    );

    if (roleMatch && uniqueLatestSection && digestMatch && noMultiDigestConflict && orderCheckOk) {
      verdict = 'pass';
    } else if (surface.state === 'unknown' && rcMessages.some((m) => m?.source?.form !== 'snapshot')) {
      verdict = 'unknown';
      failureReason = 'non-snapshot-runtime-context-format';
    } else {
      verdict = 'fail';
      if (!roleMatch) failureReason = 'role-mismatch';
      else if (surface.state === 'intra_snapshot_conflict') failureReason = 'intra-snapshot-conflict';
      else if (surface.state === 'cross_snapshot_drift') failureReason = 'cross-snapshot-drift';
      else if (surface.state === 'cleared') failureReason = 'surface-cleared';
      else if (surface.state === 'empty-contribution') failureReason = 'empty-contribution';
      else if (surface.state === 'unknown') failureReason = 'no-runtime-context-snapshot';
      else if (!digestMatch) failureReason = 'digest-mismatch';
      else if (!orderCheckOk) failureReason = 'section-order-mismatch';
      else failureReason = 'integrity-check-failed';
    }
  }

  return {
    verdict,
    failure_reason: failureReason,
    role_match: roleMatch,
    unique_latest_section: uniqueLatestSection,
    digest_match: digestMatch,
    no_multi_digest_conflict: noMultiDigestConflict,
    order_checked: orderChecked,
    order_check_ok: orderCheckOk,
    surface_state: surface.state,
    actual_digest: surface.digest ?? null,
    expected_digest: targetDigest,
    distinct_digests: surface.distinct_digests ?? [],
    superseded_digests: surface.superseded_digests ?? [],
    prior_copy_digests: priorCopyDigests,
    snapshot_count: rcMessages.length,
    copy_count: copyCount,
    pack_visible_bytes: packVisibleBytes,
    host_visible_bytes: hostVisibleBytes,
    frame_overheads_measured: frameOverheadsMeasured,
    actual_rc_message_bytes: actualRcMessageBytes,
    total_rc_message_bytes: totalRcMessageBytes,
    total_request_text_bytes: totalRequestTextBytes,
    section_index: surface.index ?? null,
    section_names: sectionNames,
    ...memoryBridgeCheck,
    pre_step_snapshot_count: preStepSnapshots.length,
  };
}

function countResidualPackCopiesInMessages(messages, { logicalName = null, packId = null } = {}) {
  if (!Array.isArray(messages) || messages.length === 0) return 0;
  let sectionCopies = 0;
  let tagCopies = 0;
  const packTagRe = packId
    ? new RegExp(`<recallplan\\b[^>]*\\bpack="${String(packId).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"`, 'g')
    : null;
  for (const msg of messages) {
    const src = msg?.source;
    if (logicalName && src?.kind === 'runtime-context' && src?.form === 'snapshot' && Array.isArray(src.sections)) {
      for (const sec of src.sections) {
        if (sec && sec.name === logicalName) sectionCopies += 1;
      }
    }
    if (packTagRe) {
      const txt = messageText(msg);
      if (txt) {
        const matches = txt.match(packTagRe);
        if (matches) tagCopies += matches.length;
      }
    }
  }
  return Math.max(sectionCopies, tagCopies);
}

/**
 * Attach a RecallPlan mount to an Agent's Cordis scope and root `llm/stream` observer.
 */
export function attachRecallPlanMount({
  rootCtx,
  agentCtx,
  agent,
  dsh,
  lockEnvelope = null,
  frozenProvider = null,
  ledger = null,
  expectedRole = null,
  expectedStage = null,
  delegationRequestId = null,
  taskId = null,
  actor = null,
  contractRevision = null,
  initialAdmission = null,
  resolveStepBinding = null,
  resolveLedgerForStep = null,
  residualContextPolicy = 'block',
  ownerInstanceId = randomUUID(),
  activationEpoch = 1,
  missingPackError = null,
  registerContext = true,
  p8EvidenceAvailable = true,
  expectMemoryBridgePacket = false,
  enforceReleaseGate = false,
  knownSectionOrders = null,
  contextWindowTokens = null,
  contextWindowBytes = null,
  windowWarnRatio = 0.75,
}) {
  if (!rootCtx || !agentCtx || !agent || !dsh) {
    throw new TypeError('attachRecallPlanMount: rootCtx, agentCtx, agent, and dsh are required');
  }

  const lock = lockEnvelope?.lock ?? null;
  const lockHash = lockEnvelope?.lock_content_sha256 ?? null;
  const logicalName = lock?.delivery?.name ?? missingPackError?.logical_name ?? null;
  const expectedDigest = lock?.combined?.rendered_text_sha256 ?? null;
  const binding = lockEnvelope?.host_frame_binding ?? null;
  const firstOverhead = binding?.first?.frame_overhead_bytes ?? 96;
  const subsequentOverhead = binding?.subsequent?.frame_overhead_bytes ?? 192;

  let activeActivationEpoch = activationEpoch;
  let activeOperationId = computeOperationId({
    sessionId: agent.id,
    agentId: agent.id,
    logicalName: logicalName ?? 'missing-pack',
    lockContentSha256: lockHash ?? 'none',
    activationEpoch: activeActivationEpoch,
  });

  const runtimeProvenance = Object.freeze({
    adapter_version: R2_ADAPTER_VERSION,
    node_executable: process.execPath,
    node_version: process.version,
    dsh_version: dsh.dshVersion ?? 'unknown',
    dsh_root: dsh.dshRoot ?? null,
    dsh_engines_node: dsh.dshEnginesNode ?? null,
    node_engine_compatible: dsh.nodeEngineCheck?.satisfied ?? null,
  });

  let activeLedger = ledger;
  let activeRequestId = delegationRequestId;
  let activeTaskId = taskId;
  let activeActor = actor;
  let activeContractRevision = contractRevision;
  let activeRole = expectedRole;
  let activeStage = expectedStage;
  let bindingEpoch = 1;

  const emit = (eventType, payload = {}) => {
    if (activeLedger) {
      const bindingFields = {
        binding_epoch: bindingEpoch,
        activation_epoch: activeActivationEpoch,
      };
      if (activeRequestId !== null && payload.delegation_request_id === undefined) {
        bindingFields.delegation_request_id = activeRequestId;
      }
      if (activeTaskId !== null && payload.task_id === undefined) {
        bindingFields.task_id = activeTaskId;
      }
      if (activeActor !== null && payload.actor === undefined) {
        bindingFields.actor = activeActor;
      }
      if (activeContractRevision !== null && payload.contract_revision === undefined) {
        bindingFields.contract_revision = activeContractRevision;
      }
      activeLedger.append(eventType, { ...runtimeProvenance, ...bindingFields, ...payload });
    }
  };

  let blockedState = null;
  let status = 'unregistered-observer';
  let currentAdmission = initialAdmission ?? (lock?.activation === 'none' ? 'none.not_needed' : 'mount');
  let registered = false;
  let retired = false;
  let disposeContext = null;
  let pendingRebuild = null;
  let lastAssembledSections = null;
  let lastPrediction = null;
  let lastReleaseState = null;
  let attemptCounter = 0;
  let stepAttemptCounter = 0;
  let lastRejectedStep = null;
  let activePreStepTurn = null;
  let activePreStepStep = null;
  let sawFirstAttemptForActiveStep = false;

  const packId = lock?.pack_id ?? null;
  const disposeActiveProvider = () => {
    if (disposeContext) {
      try {
        disposeContext();
      } catch {
        // best-effort dispose
      }
      disposeContext = null;
    }
    registered = false;
  };

  const registerProviderNow = () => {
    if (registered || !registerContext || !lock || !frozenProvider || typeof frozenProvider.getText !== 'function') {
      return registered;
    }
    try {
      disposeContext = agentCtx.systemPrompt.context({
        name: logicalName,
        order: lock.delivery.order,
        text: () => frozenProvider.getText(),
        interpolate: false,
        required: Boolean(lock.delivery.host_required),
      });
      registered = true;
      status = 'registered';
      emit('mount.registered', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        lock_content_sha256: lockHash,
        order: lock.delivery.order,
        host_required: Boolean(lock.delivery.host_required),
        admission: currentAdmission,
        as_of_seq: agent.session.seq,
      });
      return true;
    } catch (err) {
      stats.nameCollisions += 1;
      blockedState = {
        reason: 'same-layer-name-collision',
        detail: err instanceof Error ? err.message : String(err),
      };
      status = 'blocked';
      emit('mount.name_collision', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        reason: blockedState.reason,
        detail: blockedState.detail,
        as_of_seq: agent.session.seq,
      });
      return false;
    }
  };

  const PERMANENT_BLOCK_REASONS = new Set([
    'surface-digest-collision',
    'same-layer-name-collision',
    'missing-frozen-provider',
    'lock-hash-mismatch',
    'invalid-lock-envelope',
    'missing-cas-object',
    'cas-object-corrupt',
    'required-pack-missing',
  ]);

  const applyStepBindingTransition = ({ payload, phase, turn = null, step = null }) => {
    if (typeof resolveStepBinding !== 'function' || retired) return { blocked: false };
    const stepCheck = resolveStepBinding({ agent, payload });
    if (!stepCheck?.admission) return { blocked: false };
    const stepResolved = stepCheck.resolved ?? {};
    const nextAdm = stepCheck.admission;

    const nextReqId = stepResolved.effectiveRequestId ?? activeRequestId;
    const nextTaskId = stepResolved.effectiveTaskId ?? null;
    const nextActor = stepResolved.effectiveActor ?? null;
    const nextContractRevision = stepResolved.effectiveContractRevision ?? null;
    const nextActivationEpoch = stepResolved.effectiveActivationEpoch ?? activationEpoch;
    const nextRole = stepResolved.hasExplicitBinding
      ? (stepResolved.effectiveRole ?? null)
      : (stepResolved.effectiveRole ?? activeRole);
    const nextStage = stepResolved.hasExplicitBinding
      ? (stepResolved.effectiveStage ?? null)
      : (stepResolved.effectiveStage ?? activeStage);

    const bindingChanged = (
      nextReqId !== activeRequestId
      || nextTaskId !== activeTaskId
      || nextActor !== activeActor
      || nextRole !== activeRole
      || nextStage !== activeStage
      || nextContractRevision !== activeContractRevision
      || nextActivationEpoch !== activeActivationEpoch
    );

    if (bindingChanged) {
      const prevReqId = activeRequestId;
      const prevTaskId = activeTaskId;
      const prevActor = activeActor;
      const prevRole = activeRole;
      const prevStage = activeStage;
      const prevContractRevision = activeContractRevision;
      const prevActivationEpoch = activeActivationEpoch;
      const prevOperationId = activeOperationId;
      bindingEpoch += 1;
      activeRequestId = nextReqId;
      activeTaskId = nextTaskId;
      activeActor = nextActor;
      activeRole = nextRole;
      activeStage = nextStage;
      activeContractRevision = nextContractRevision;
      activeActivationEpoch = nextActivationEpoch;
      if (nextActivationEpoch !== prevActivationEpoch) {
        activeOperationId = computeOperationId({
          sessionId: agent.id,
          agentId: agent.id,
          logicalName: logicalName ?? 'missing-pack',
          lockContentSha256: lockHash ?? 'none',
          activationEpoch: activeActivationEpoch,
        });
      }
      if (typeof resolveLedgerForStep === 'function') {
        const nextLedger = resolveLedgerForStep({ requestId: activeRequestId, agentId: agent.id });
        if (nextLedger) activeLedger = nextLedger;
      }
      emit('mount.binding_switched', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        previous_operation_id: prevOperationId,
        new_operation_id: activeOperationId,
        previous_request_id: prevReqId,
        new_request_id: activeRequestId,
        previous_task_id: prevTaskId,
        new_task_id: activeTaskId,
        previous_actor: prevActor,
        new_actor: activeActor,
        previous_role: prevRole,
        new_role: activeRole,
        previous_stage: prevStage,
        new_stage: activeStage,
        previous_contract_revision: prevContractRevision,
        new_contract_revision: activeContractRevision,
        previous_activation_epoch: prevActivationEpoch,
        new_activation_epoch: activeActivationEpoch,
        phase,
        as_of_seq: agent.session.seq,
      });
    }

    // Complete 6-row admission transition table (IC-11):
    // 1. Any -> Blocked
    if (nextAdm.decision === 'blocked') {
      disposeActiveProvider();
      currentAdmission = nextAdm.admission;
      blockedState = {
        reason: nextAdm.admission,
        admission: nextAdm.admission,
        detail: nextAdm.reason,
      };
      status = 'blocked';
      return { blocked: true };
    }

    // 2. Mount / None / Recoverable-Blocked -> Mount
    if (nextAdm.decision === 'mount') {
      if (blockedState && PERMANENT_BLOCK_REASONS.has(blockedState.reason)) {
        return { blocked: true };
      }
      // Check surface digest collision before (re-)registering
      const existingRc = getSurfaceRcMessages(agent.session).map((x) => x.message);
      if (existingRc.length > 0 && logicalName && expectedDigest) {
        const cls = classifyContextSurfaceEntry(existingRc, logicalName);
        const activeConflict = (
          (cls.state === 'present' && cls.digest !== expectedDigest)
          || cls.state === 'cross_snapshot_drift'
          || cls.state === 'intra_snapshot_conflict'
        );
        if (activeConflict) {
          blockedState = {
            reason: 'surface-digest-collision',
            admission: 'blocked.residual_context',
            detail: `Session surface carries conflicting digest for "${logicalName}"`,
          };
          status = 'blocked';
          return { blocked: true };
        }
      }
      blockedState = null;
      currentAdmission = 'mount';
      if (!registered) {
        const ok = registerProviderNow();
        if (!ok && blockedState) return { blocked: true };
      } else {
        status = 'registered';
      }
      return { blocked: false };
    }

    // 3. Mount / None -> None.out_of_scope (enforce residual-context hard block)
    if (nextAdm.admission === 'none.out_of_scope') {
      disposeActiveProvider();
      currentAdmission = 'none.out_of_scope';
      status = 'none';
      const surfaceRc = getSurfaceRcMessages(agent.session).map((x) => x.message);
      const residualCopies = countResidualPackCopiesInMessages(surfaceRc, { logicalName, packId });
      if (residualCopies > 0 && residualContextPolicy === 'block') {
        blockedState = {
          reason: 'blocked.residual_context',
          admission: 'blocked.residual_context',
          residual_copy_count: residualCopies,
          detail: `Scope change to ${activeRole ?? '?'}/${activeStage ?? '?'} retained ${residualCopies} residual copy(ies) of "${logicalName ?? packId}"`,
        };
        currentAdmission = 'blocked.residual_context';
        status = 'blocked';
        emit('mount.blocked', {
          operation_id: activeOperationId,
          owner_instance_id: ownerInstanceId,
          agent_id: agent.id,
          session_id: agent.id,
          logical_name: logicalName,
          admission: 'blocked.residual_context',
          reason: 'blocked.residual_context',
          detail: blockedState.detail,
          agent_role: activeRole,
          agent_stage: activeStage,
          actual_surface_copy_count: residualCopies,
          enforcement: 'enforced',
          enforcement_mechanism: 'agent/pre-step:reject',
          enforcement_proof_scope: 'adapter-llm-stream-observer',
          block_point: phase,
          turn,
          step,
          downstream_calls: stepAttemptCounter,
          step_downstream_calls: stepAttemptCounter,
          session_downstream_calls_so_far: attemptCounter,
          as_of_seq: agent.session.seq,
        });
        stats.blockedSteps += 1;
        lastRejectedStep = { turn, step, reason: 'blocked.residual_context' };
        return { blocked: true, alreadyEmitted: true };
      }
      blockedState = null;
      return { blocked: false };
    }

    // 4. Other non-mount states (`none.no_pack`, `none.not_needed`)
    disposeActiveProvider();
    blockedState = null;
    currentAdmission = nextAdm.admission;
    status = 'none';
    return { blocked: false };
  };

  const requestObservations = [];
  const committedSnapshots = [];
  const warnings = [];
  const stats = {
    failedCompactionsObserved: 0,
    successfulCompactionsObserved: 0,
    auxiliaryCalls: 0,
    blockedSteps: 0,
    leakedBlockedCalls: 0,
    nameCollisions: 0,
    orphanDetections: 0,
    remounts: 0,
  };

  const registrationBlockedMeta = () => ({
    enforcement: 'pending-pre-step-gate',
    enforcement_proof_scope: 'adapter-llm-stream-observer',
    block_point: 'registration',
    session_downstream_calls_so_far: attemptCounter,
    step_downstream_calls: stepAttemptCounter,
  });

  // 1. Validate missing pack / lock integrity / role & stage / residual context before registering.
  if (initialAdmission === 'blocked.incomplete_binding') {
    blockedState = {
      reason: 'blocked.incomplete_binding',
      admission: 'blocked.incomplete_binding',
      detail: 'ExecutionBinding missing required fields (request_id, role, stage)',
    };
    status = 'blocked';
    emit('mount.blocked', {
      operation_id: activeOperationId,
      owner_instance_id: ownerInstanceId,
      agent_id: agent.id,
      session_id: agent.id,
      logical_name: logicalName,
      admission: 'blocked.incomplete_binding',
      reason: blockedState.reason,
      detail: blockedState.detail,
      ...registrationBlockedMeta(),
      as_of_seq: agent.session.seq,
    });
  } else if (initialAdmission === 'none.out_of_scope') {
    const existingRc = getSurfaceRcMessages(agent.session).map((x) => x.message);
    const residualCopies = countResidualPackCopiesInMessages(existingRc, { logicalName, packId });
    if (residualCopies > 0 && residualContextPolicy === 'block') {
      blockedState = {
        reason: 'blocked.residual_context',
        admission: 'blocked.residual_context',
        residual_copy_count: residualCopies,
        detail: `Session surface retains ${residualCopies} residual copy(ies) of "${logicalName ?? packId}" for out-of-scope agent`,
      };
      currentAdmission = 'blocked.residual_context';
      status = 'blocked';
      emit('mount.blocked', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        admission: 'blocked.residual_context',
        reason: 'blocked.residual_context',
        detail: blockedState.detail,
        actual_surface_copy_count: residualCopies,
        agent_role: expectedRole,
        agent_stage: expectedStage,
        lock_role: lock?.role ?? null,
        lock_stage: lock?.stage ?? null,
        ...registrationBlockedMeta(),
        as_of_seq: agent.session.seq,
      });
    } else {
      status = 'none';
      currentAdmission = 'none.out_of_scope';
      emit('mount.skipped_unmatched_role', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        admission: 'none.out_of_scope',
        reason: expectedRole && lock?.role && expectedRole !== lock.role ? 'unmatched-role' : 'unmatched-stage',
        agent_role: expectedRole,
        agent_stage: expectedStage,
        lock_role: lock?.role ?? null,
        lock_stage: lock?.stage ?? null,
        surface_residual_copies: residualCopies,
        copy_count: residualCopies,
        as_of_seq: agent.session.seq,
      });
    }
  } else if (missingPackError && missingPackError.pack_required !== false) {
    blockedState = {
      reason: missingPackError.code || 'required-pack-missing',
      detail: missingPackError.message || 'Required pack could not be resolved or frozen',
    };
    status = 'blocked';
    emit('mount.blocked', {
      operation_id: activeOperationId,
      owner_instance_id: ownerInstanceId,
      agent_id: agent.id,
      session_id: agent.id,
      logical_name: logicalName,
      reason: blockedState.reason,
      detail: blockedState.detail,
      ...registrationBlockedMeta(),
      as_of_seq: agent.session.seq,
    });
  } else if (lockEnvelope) {
    const envCheck = verifyLockEnvelope(lockEnvelope);
    if (!envCheck.ok) {
      blockedState = { reason: envCheck.reason, detail: 'Lock envelope integrity verification failed' };
      status = 'blocked';
      emit('mount.blocked', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        reason: blockedState.reason,
        detail: blockedState.detail,
        ...registrationBlockedMeta(),
        as_of_seq: agent.session.seq,
      });
    } else if (expectedRole && lock.role !== expectedRole) {
      blockedState = {
        reason: 'role-mismatch',
        detail: `Lock role "${lock.role}" does not match expected role "${expectedRole}"`,
      };
      status = 'blocked';
      emit('mount.blocked', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        reason: blockedState.reason,
        detail: blockedState.detail,
        ...registrationBlockedMeta(),
        as_of_seq: agent.session.seq,
      });
    } else if (expectedStage && lock.stage !== expectedStage) {
      blockedState = {
        reason: 'stage-mismatch',
        detail: `Lock stage "${lock.stage}" does not match expected stage "${expectedStage}"`,
      };
      status = 'blocked';
      emit('mount.blocked', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        reason: blockedState.reason,
        detail: blockedState.detail,
        ...registrationBlockedMeta(),
        as_of_seq: agent.session.seq,
      });
    } else if (lock.activation === 'none') {
      status = 'none';
    } else if (!frozenProvider || typeof frozenProvider.getText !== 'function') {
      blockedState = { reason: 'missing-frozen-provider', detail: 'Frozen provider is required for active mount' };
      status = 'blocked';
      emit('mount.blocked', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        reason: blockedState.reason,
        detail: blockedState.detail,
        ...registrationBlockedMeta(),
        as_of_seq: agent.session.seq,
      });
    } else if (registerContext) {
      // P2-5 Surface collision guard: block revision switch on a session whose surface
      // already holds a same-name runtime-context contribution with a different digest.
      const existingRc = getSurfaceRcMessages(agent.session).map((x) => x.message);
      if (existingRc.length > 0) {
        const cls = classifyContextSurfaceEntry(existingRc, logicalName);
        const activeConflict = (
          (cls.state === 'present' && cls.digest !== expectedDigest)
          || cls.state === 'cross_snapshot_drift'
          || cls.state === 'intra_snapshot_conflict'
        );
        const supersededConflict = Array.isArray(cls.superseded_digests)
          && cls.superseded_digests.some((d) => d && d !== expectedDigest);
        const hasDigestConflict = activeConflict || supersededConflict;
        if (hasDigestConflict) {
          const collisionSource = activeConflict ? 'active_surface' : 'superseded_surface_history';
          stats.nameCollisions += 1;
          blockedState = {
            reason: 'surface-digest-collision',
            detail: `Session surface already carries "${logicalName}" with conflicting digest (${collisionSource})`,
            collision_source: collisionSource,
            superseded_digests: cls.superseded_digests ?? [],
            existing_digest: cls.digest ?? null,
            expected_digest: expectedDigest,
          };
          status = 'blocked';
          emit('mount.name_collision', {
            operation_id: activeOperationId,
            owner_instance_id: ownerInstanceId,
            agent_id: agent.id,
            session_id: agent.id,
            logical_name: logicalName,
            surface_state: cls.state,
            collision_source: collisionSource,
            superseded_digests: cls.superseded_digests ?? [],
            existing_digest: cls.digest ?? null,
            expected_digest: expectedDigest,
            distinct_digests: cls.distinct_digests ?? [],
            as_of_seq: agent.session.seq,
          });
          emit('mount.blocked', {
            operation_id: activeOperationId,
            owner_instance_id: ownerInstanceId,
            agent_id: agent.id,
            session_id: agent.id,
            logical_name: logicalName,
            reason: blockedState.reason,
            detail: blockedState.detail,
            ...registrationBlockedMeta(),
            as_of_seq: agent.session.seq,
          });
        }
      }

      if (!blockedState) {
        try {
          disposeContext = agentCtx.systemPrompt.context({
            name: logicalName,
            order: lock.delivery.order,
            text: () => frozenProvider.getText(),
            interpolate: false,
            required: Boolean(lock.delivery.host_required),
          });
          registered = true;
          status = 'registered';
          emit('mount.registered', {
            operation_id: activeOperationId,
            owner_instance_id: ownerInstanceId,
            agent_id: agent.id,
            session_id: agent.id,
            logical_name: logicalName,
            lock_content_sha256: lockHash,
            order: lock.delivery.order,
            host_required: Boolean(lock.delivery.host_required),
            as_of_seq: agent.session.seq,
          });
        } catch (err) {
          stats.nameCollisions += 1;
          blockedState = {
            reason: 'same-layer-name-collision',
            detail: err instanceof Error ? err.message : String(err),
          };
          status = 'blocked';
          emit('mount.name_collision', {
            operation_id: activeOperationId,
            owner_instance_id: ownerInstanceId,
            agent_id: agent.id,
            session_id: agent.id,
            logical_name: logicalName,
            reason: blockedState.reason,
            detail: blockedState.detail,
            as_of_seq: agent.session.seq,
          });
          emit('mount.blocked', {
            operation_id: activeOperationId,
            owner_instance_id: ownerInstanceId,
            agent_id: agent.id,
            session_id: agent.id,
            logical_name: logicalName,
            reason: blockedState.reason,
            detail: blockedState.detail,
            ...registrationBlockedMeta(),
            as_of_seq: agent.session.seq,
          });
        }
      }
    }
  }

  // 2. Capture resolved runtime-context sections from system-prompt/assemble.
  // Also run IC-11/IC-12 binding transition BEFORE `await next()` so `Writer -> Reviewer`
  // registers the provider and `Mount -> None` disposes it in time for THIS turn's assembly.
  const disposeAssemble = agentCtx.on('system-prompt/assemble', async (assembly, _context, next) => {
    if (!retired && typeof resolveStepBinding === 'function') {
      applyStepBindingTransition({ payload: null, phase: 'system-prompt/assemble' });
    }
    const resolved = await next();
    if (
      !retired
      && currentAdmission === 'mount'
      && registerContext
      && lock
      && lock.activation !== 'none'
      && frozenProvider
      && typeof frozenProvider.getText === 'function'
      && resolved
      && Array.isArray(resolved.contexts)
      && !resolved.contexts.some((c) => c && c.name === logicalName)
    ) {
      // Defensive: if DSH snapshotted contexts before the dynamic registration above took effect,
      // inject the frozen block directly into this turn's resolved assembly.
      const injectedText = frozenProvider.getText();
      resolved.contexts.push({
        name: logicalName,
        order: lock.delivery.order,
        text: injectedText,
      });
    }
    if (resolved && Array.isArray(resolved.contexts)) {
      lastAssembledSections = resolved.contexts
        .filter((c) => c && typeof c.text === 'string' && c.text.length > 0)
        .map((c) => ({ name: c.name, text: c.text }));
    }
    return resolved;
  });

  // 3. Per-step binding re-evaluation, residual-context guard (IC-03a), required-pack gate (IC-17),
  //    active coexistence release gate (IC-07), & predictive budget gate (P1-1 / P1-2).
  //    Registered with `{ prepend: true }` so inner `agent/pre-step` plugins (Pilot Packet v2,
  //    Reflection policy snapshot) populate `decision.messages` before RecallPlan inspects them.
  const disposePreStep = agentCtx.on('agent/pre-step', async (payload, next) => {
    stepAttemptCounter = 0;
    const preStepTurn = payload?.turn ?? null;
    const preStepStep = payload?.step ?? null;

    // IC-17 / IC-07: Allow recovery if a prior turn was temporarily blocked by host suppression or release gate.
    if (
      (blockedState?.reason === 'blocked.required_pack_not_delivered'
        || blockedState?.reason === 'blocked.release_not_allowed')
      && !retired
    ) {
      blockedState = null;
      currentAdmission = 'mount';
      status = registered ? 'registered' : 'none';
    }

    if (typeof resolveStepBinding === 'function' && !retired) {
      const tr = applyStepBindingTransition({
        payload,
        phase: 'agent/pre-step',
        turn: preStepTurn,
        step: preStepStep,
      });
      if (tr?.blocked && tr?.alreadyEmitted) {
        return { kind: 'reject' };
      }
    }

    if (blockedState && !retired) {
      stats.blockedSteps += 1;
      lastRejectedStep = { turn: preStepTurn, step: preStepStep, reason: blockedState.reason };
      emit('mount.blocked', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        admission: blockedState.admission ?? currentAdmission,
        reason: blockedState.reason,
        detail: blockedState.detail,
        enforcement: 'enforced',
        enforcement_mechanism: 'agent/pre-step:reject',
        enforcement_proof_scope: 'adapter-llm-stream-observer',
        block_point: 'agent/pre-step',
        turn: preStepTurn,
        step: preStepStep,
        downstream_calls: stepAttemptCounter,
        step_downstream_calls: stepAttemptCounter,
        session_downstream_calls_so_far: attemptCounter,
        as_of_seq: agent.session.seq,
      });
      return { kind: 'reject' };
    }

    const decision = await next();
    if (decision?.kind !== 'enter') return decision;

    // Post-next residual check catches any inherited or injected context entering decision.messages (IC-03a).
    if (!retired && currentAdmission === 'none.out_of_scope' && residualContextPolicy === 'block') {
      const residualInDecision = countResidualPackCopiesInMessages(decision.messages ?? [], { logicalName, packId });
      if (residualInDecision > 0) {
        disposeActiveProvider();
        currentAdmission = 'blocked.residual_context';
        status = 'blocked';
        blockedState = {
          reason: 'blocked.residual_context',
          admission: 'blocked.residual_context',
          residual_copy_count: residualInDecision,
          detail: `Outbound step decision carries ${residualInDecision} residual copy(ies) of "${logicalName ?? packId}" for out-of-scope agent`,
        };
        stats.blockedSteps += 1;
        lastRejectedStep = { turn: preStepTurn, step: preStepStep, reason: 'blocked.residual_context' };
        emit('mount.blocked', {
          operation_id: activeOperationId,
          owner_instance_id: ownerInstanceId,
          agent_id: agent.id,
          session_id: agent.id,
          logical_name: logicalName,
          admission: 'blocked.residual_context',
          reason: 'blocked.residual_context',
          detail: blockedState.detail,
          actual_copy_count: residualInDecision,
          enforcement: 'enforced',
          enforcement_mechanism: 'agent/pre-step:reject',
          enforcement_proof_scope: 'adapter-llm-stream-observer',
          block_point: 'agent/pre-step',
          turn: preStepTurn,
          step: preStepStep,
          downstream_calls: stepAttemptCounter,
          step_downstream_calls: stepAttemptCounter,
          session_downstream_calls_so_far: attemptCounter,
          as_of_seq: agent.session.seq,
        });
        return { kind: 'reject' };
      }
    }

    // IC-17: Required knowledge in `mount` state MUST actually be present on the
    // EFFECTIVE post-suppression surface (session surface + outbound decision.messages),
    // never trusting pre-suppression `assembledCopies`.
    const surfaceNowForStep = getSurfaceRcMessages(agent.session).map((x) => x.message);
    const decisionRcForStep = (decision.messages ?? []).filter((m) => m?.source?.kind === 'runtime-context');
    if (
      !retired
      && currentAdmission === 'mount'
      && registerContext
      && lock?.pack_required === true
      && lock?.activation !== 'none'
    ) {
      const assembledCopies = Array.isArray(lastAssembledSections)
        ? lastAssembledSections.filter((s) => s && s.name === logicalName).length
        : 0;
      const effectiveRcMessages = [...surfaceNowForStep, ...decisionRcForStep];
      const effectiveSurface = logicalName
        ? classifyContextSurfaceEntry(effectiveRcMessages, logicalName)
        : { state: 'unknown', digest: null };
      const effectivePresent = (
        effectiveSurface.state === 'present'
        && (!expectedDigest || effectiveSurface.digest === expectedDigest)
      );
      if (!effectivePresent) {
        blockedState = {
          reason: 'blocked.required_pack_not_delivered',
          admission: 'blocked.required_pack_not_delivered',
          detail: `Required pack "${logicalName ?? packId}" was not present on the effective post-suppression surface (state=${effectiveSurface.state})`,
        };
        currentAdmission = 'blocked.required_pack_not_delivered';
        status = 'blocked';
        stats.blockedSteps += 1;
        lastRejectedStep = { turn: preStepTurn, step: preStepStep, reason: 'blocked.required_pack_not_delivered' };
        emit('mount.blocked', {
          operation_id: activeOperationId,
          owner_instance_id: ownerInstanceId,
          agent_id: agent.id,
          session_id: agent.id,
          logical_name: logicalName,
          admission: 'blocked.required_pack_not_delivered',
          reason: 'blocked.required_pack_not_delivered',
          detail: blockedState.detail,
          surface_state: effectiveSurface.state,
          assembled_pre_suppression_copies: assembledCopies,
          actual_copy_count: 0,
          enforcement: 'enforced',
          enforcement_mechanism: 'agent/pre-step:reject',
          enforcement_proof_scope: 'adapter-llm-stream-observer',
          block_point: 'agent/pre-step',
          turn: preStepTurn,
          step: preStepStep,
          downstream_calls: stepAttemptCounter,
          step_downstream_calls: stepAttemptCounter,
          session_downstream_calls_so_far: attemptCounter,
          as_of_seq: agent.session.seq,
        });
        return { kind: 'reject' };
      }
    }

    // IC-07: Active coexistence & release_allowed gate (evaluates AFTER inner pre-step plugins ran)
    if (
      !retired
      && currentAdmission === 'mount'
      && lock?.activation !== 'none'
      && expectMemoryBridgePacket
    ) {
      const surfaceAllMsgs = getSurfaceAllMessages(agent.session);
      const effectiveRcMsgs = [...surfaceNowForStep, ...decisionRcForStep];
      const effRcCls = logicalName
        ? classifyContextSurfaceEntry(effectiveRcMsgs, logicalName)
        : { state: 'unknown', digest: null };
      const coreCopyCount = (
        effRcCls.state === 'present' && (!expectedDigest || effRcCls.digest === expectedDigest)
      ) ? 1 : 0;
      const rel = evaluateCoexistenceGate({
        surfaceMessages: surfaceAllMsgs,
        decisionMessages: decision.messages ?? [],
        coreCopyCount,
        expectMemoryBridgePacket,
        p8EvidenceAvailable,
      });
      lastReleaseState = { turn: preStepTurn, step: preStepStep, ...rel };
      if (enforceReleaseGate && rel.release_allowed === false) {
        blockedState = {
          reason: 'blocked.release_not_allowed',
          admission: 'blocked.release_not_allowed',
          coexistence_state: rel.coexistence_state,
          dynamic_evidence_status: rel.dynamic_evidence_status,
          detail: `Release gate blocked step (coexistence_state=${rel.coexistence_state}, dynamic_evidence_status=${rel.dynamic_evidence_status})`,
        };
        currentAdmission = 'blocked.release_not_allowed';
        status = 'blocked';
        stats.blockedSteps += 1;
        lastRejectedStep = { turn: preStepTurn, step: preStepStep, reason: 'blocked.release_not_allowed' };
        emit('mount.blocked', {
          operation_id: activeOperationId,
          owner_instance_id: ownerInstanceId,
          agent_id: agent.id,
          session_id: agent.id,
          logical_name: logicalName,
          admission: 'blocked.release_not_allowed',
          reason: 'blocked.release_not_allowed',
          detail: blockedState.detail,
          coexistence_state: rel.coexistence_state,
          dynamic_evidence_status: rel.dynamic_evidence_status,
          release_allowed: false,
          enforcement: 'enforced',
          enforcement_mechanism: 'agent/pre-step:reject',
          enforcement_proof_scope: 'adapter-llm-stream-observer',
          block_point: 'agent/pre-step',
          turn: preStepTurn,
          step: preStepStep,
          downstream_calls: stepAttemptCounter,
          step_downstream_calls: stepAttemptCounter,
          session_downstream_calls_so_far: attemptCounter,
          as_of_seq: agent.session.seq,
        });
        return { kind: 'reject' };
      }
    }

    activePreStepTurn = preStepTurn;
    activePreStepStep = preStepStep;
    lastRejectedStep = null;
    sawFirstAttemptForActiveStep = false;
    lastPrediction = null;

    if (registered && !retired && lock && lock.activation !== 'none') {
      const existingMsgs = surfaceNowForStep;
      const hadAnyRcEver = existingMsgs.length > 0 || hasEverHadRcSnapshot(agent.session);

      // Prefer post-suppression decisionRc sections when DSH projected runtime-context.
      const decisionLatest = decisionRcForStep.length > 0 ? decisionRcForStep[decisionRcForStep.length - 1] : null;
      const decisionSections = decisionLatest?.source?.form === 'snapshot' && Array.isArray(decisionLatest.source.sections)
        ? decisionLatest.source.sections
        : null;
      const hasDecisionRc = decisionRcForStep.length > 0;
      const candidateSections = hasDecisionRc ? (decisionSections ?? []) : [];
      const willEmitNewSnapshot = hasDecisionRc;

      let predictedCopies = 0;
      let predictedPackBytes = 0;
      let predictedHostBytes = 0;
      let predictedTotalRcBytes = 0;

      for (let i = 0; i < existingMsgs.length; i += 1) {
        const msg = existingMsgs[i];
        predictedTotalRcBytes += utf8Bytes(messageText(msg));
        const measuredOverhead = measureRcMessageFrameOverhead(msg, subsequentOverhead);
        const src = msg?.source;
        if (src?.form === 'snapshot' && Array.isArray(src.sections)) {
          let msgTargetCount = 0;
          let msgTargetBytes = 0;
          for (const sec of src.sections) {
            if (sec && sec.name === logicalName) {
              msgTargetCount += 1;
              msgTargetBytes += utf8Bytes(String(sec.text ?? ''));
            }
          }
          if (msgTargetCount > 0) {
            predictedCopies += msgTargetCount;
            predictedPackBytes += msgTargetBytes;
            predictedHostBytes += msgTargetBytes + measuredOverhead;
          }
        }
      }

      if (willEmitNewSnapshot && candidateSections.length > 0) {
        const overhead = !hadAnyRcEver ? firstOverhead : subsequentOverhead;
        const candidateBodyJoined = candidateSections
          .map((s) => String(s?.text ?? ''))
          .join('\n\n')
          .replace(/<\/system-reminder\s*>/gi, (tag) => `<\\${tag.slice(1)}`);
        predictedTotalRcBytes += utf8Bytes(candidateBodyJoined) + overhead;
        let msgTargetCount = 0;
        let msgTargetBytes = 0;
        for (const sec of candidateSections) {
          if (sec && sec.name === logicalName) {
            msgTargetCount += 1;
            msgTargetBytes += utf8Bytes(String(sec.text ?? ''));
          }
        }
        if (msgTargetCount > 0) {
          predictedCopies += msgTargetCount;
          predictedPackBytes += msgTargetBytes;
          predictedHostBytes += msgTargetBytes + overhead;
        }
      }

      const metric = lock.budget.request_visible_metric ?? 'host_visible';
      const predictedBytes = metric === 'pack_visible' ? predictedPackBytes : predictedHostBytes;
      const limitBytes = lock.budget.request_visible_max_bytes;
      const exceeded = predictedBytes > limitBytes;

      lastPrediction = {
        turn: activePreStepTurn,
        step: activePreStepStep,
        will_emit_new_snapshot: willEmitNewSnapshot,
        predicted_copies: predictedCopies,
        predicted_pack_visible_bytes: predictedPackBytes,
        predicted_host_visible_bytes: predictedHostBytes,
        predicted_total_rc_bytes: predictedTotalRcBytes,
        predicted_bytes: predictedBytes,
        limit_bytes: limitBytes,
        metric,
        budget_scope: 'pack-attributed-only',
        budget_status: exceeded ? (lock.budget.overflow_policy === 'block' ? 'blocked' : 'warn_exceeded') : 'ok',
      };

      if (exceeded) {
        if (lock.budget.overflow_policy === 'block') {
          stats.blockedSteps += 1;
          lastRejectedStep = { turn: activePreStepTurn, step: activePreStepStep, reason: 'request-visible-budget-exceeded' };
          emit('mount.blocked', {
            operation_id: activeOperationId,
            owner_instance_id: ownerInstanceId,
            agent_id: agent.id,
            session_id: agent.id,
            logical_name: logicalName,
            reason: 'request-visible-budget-exceeded',
            detail: `Predicted ${metric} bytes (${predictedBytes}) exceeds limit (${limitBytes}) at copy ${predictedCopies}`,
            enforcement: 'enforced',
            enforcement_mechanism: 'agent/pre-step:reject',
            enforcement_proof_scope: 'adapter-llm-stream-observer',
            block_point: 'agent/pre-step',
            metric,
            budget_scope: 'pack-attributed-only',
            predicted_bytes: predictedBytes,
            predicted_total_rc_bytes: predictedTotalRcBytes,
            limit_bytes: limitBytes,
            predicted_copies: predictedCopies,
            turn: activePreStepTurn,
            step: activePreStepStep,
            downstream_calls: stepAttemptCounter,
            step_downstream_calls: stepAttemptCounter,
            session_downstream_calls_so_far: attemptCounter,
            as_of_seq: agent.session.seq,
          });
          return { kind: 'reject' };
        }
        warnings.push({
          code: 'request-visible-budget-warn-exceeded',
          turn: activePreStepTurn,
          step: activePreStepStep,
          metric,
          predicted_bytes: predictedBytes,
          limit_bytes: limitBytes,
          predicted_copies: predictedCopies,
        });
      }
    }

    return decision;
  }, { prepend: true });

  // 4. Observe durable session events (compaction replacement, failed compaction, committed RC snapshots).
  const disposeSessionEvent = agentCtx.on('session/event', (session, event) => {
    if (session !== agent.session && session?.id !== agent.id) return;

    if (dsh.isReplacementSurfaceEvent(event) && event.type === 'user/message') {
      stats.successfulCompactionsObserved += 1;
      pendingRebuild = {
        compaction_id: event.data?.compactionId ?? null,
        as_of_seq: event.seq,
      };
      emit('mount.pending_rebuild', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        compaction_id: pendingRebuild.compaction_id,
        reason: 'compaction-replacement',
        as_of_seq: event.seq,
      });
      return;
    }

    if (event.type === 'compaction/end' && (event.data?.ok === false || Boolean(event.data?.error))) {
      stats.failedCompactionsObserved += 1;
      return;
    }

    if (event.type === 'user/message' && event.data?.source?.kind === 'runtime-context' && logicalName) {
      const cls = classifyContextSurfaceEntry(event.data, logicalName);
      const record = { seq: event.seq, ...cls };
      committedSnapshots.push(record);
      emit('mount.committed', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        snapshot_seq: event.seq,
        state: cls.state,
        digest: cls.digest ?? null,
        index: cls.index ?? null,
        section_count: cls.section_count ?? 0,
        digest_source: 'inspector-computed',
        as_of_seq: event.seq,
      });
      if (pendingRebuild && cls.state === 'present' && expectedDigest && cls.digest === expectedDigest) {
        stats.remounts += 1;
        emit('mount.remounted', {
          operation_id: activeOperationId,
          owner_instance_id: ownerInstanceId,
          agent_id: agent.id,
          session_id: agent.id,
          logical_name: logicalName,
          old_compaction_id: pendingRebuild.compaction_id,
          new_snapshot_seq: event.seq,
          digest: cls.digest,
          as_of_seq: event.seq,
        });
        pendingRebuild = null;
      }
    }
  });

  // 5. Pure observer on outbound llm/stream (never mutates frozen request).
  const disposeLlmStream = rootCtx.on('llm/stream', (options, next) => {
    if (options?.sessionId !== agent.id) return next();

    if (!dsh.isAgentLoopRequest(options)) {
      stats.auxiliaryCalls += 1;
      return next();
    }

    attemptCounter += 1;
    stepAttemptCounter += 1;
    const isRetryAttempt = sawFirstAttemptForActiveStep;
    sawFirstAttemptForActiveStep = true;
    const attemptId = `${agent.id}:req-${attemptCounter}`;

    if (
      lastRejectedStep !== null
      && lastRejectedStep.turn === activePreStepTurn
      && lastRejectedStep.step === activePreStepStep
    ) {
      stats.leakedBlockedCalls += 1;
      emit('mount.evidence_mismatch', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        lock_content_sha256: lockHash,
        attempt_id: attemptId,
        turn: activePreStepTurn,
        step: activePreStepStep,
        is_retry_attempt: isRetryAttempt,
        reason: 'blocked-step-leaked-downstream-call',
        blocked_reason: lastRejectedStep.reason,
        step_downstream_calls: stepAttemptCounter,
        session_downstream_calls_so_far: attemptCounter,
        as_of_seq: agent.session.seq,
      });
    }

    const integrity = inspectRequestMountIntegrity({
      request: options,
      lockEnvelope,
      expectedRole: activeRole,
      logicalName,
      expectedDigest,
      expectedOrder: lock?.delivery?.order ?? null,
      knownSectionOrders,
    });

    const metric = lock?.budget?.request_visible_metric ?? 'host_visible';
    const actualBytes = metric === 'pack_visible' ? integrity.pack_visible_bytes : integrity.host_visible_bytes;
    const limitBytes = lock?.budget?.request_visible_max_bytes ?? null;
    const prediction = isRetryAttempt ? null : lastPrediction;
    const predictionMatched = prediction ? prediction.predicted_bytes === actualBytes : null;
    const totalRcPredictionMatched = prediction
      ? prediction.predicted_total_rc_bytes === integrity.total_rc_message_bytes
      : null;

    let budgetStatus;
    let budgetEnforcement;
    if (isRetryAttempt) {
      budgetEnforcement = 'observed';
      if (limitBytes !== null && actualBytes > limitBytes) {
        budgetStatus = 'retry_exceeded_observed';
        warnings.push({
          code: 'retry-budget-exceeded-observed',
          turn: activePreStepTurn,
          step: activePreStepStep,
          metric,
          actual_bytes: actualBytes,
          limit_bytes: limitBytes,
          copy_count: integrity.copy_count,
        });
      } else if (limitBytes !== null) {
        budgetStatus = 'retry_ok';
      } else {
        budgetStatus = 'retry_unbounded';
      }
    } else if (prediction) {
      budgetStatus = prediction.budget_status;
      budgetEnforcement = lock?.budget?.overflow_policy === 'block' ? 'enforced' : 'observed';
    } else {
      budgetStatus = 'unpredicted';
      budgetEnforcement = 'observed';
    }

    // Coexistence & dynamic evidence check (§4.4 / P2-4 / B0-12 / IC-07)
    const relObs = evaluateCoexistenceGate({
      surfaceMessages: [],
      decisionMessages: options?.messages ?? [],
      coreCopyCount: integrity.copy_count,
      expectMemoryBridgePacket,
      p8EvidenceAvailable,
    });
    const coexistenceState = relObs.coexistence_state;
    const dynamicEvidenceStatus = relObs.dynamic_evidence_status;
    const releaseAllowed = relObs.release_allowed;

    const effectiveWindowBytes = typeof contextWindowBytes === 'number' && contextWindowBytes > 0
      ? contextWindowBytes
      : (typeof contextWindowTokens === 'number' && contextWindowTokens > 0 ? contextWindowTokens * 4 : null);
    const windowRatio = effectiveWindowBytes !== null
      ? Number((integrity.total_request_text_bytes / effectiveWindowBytes).toFixed(4))
      : null;
    let windowPressureStatus = null;
    if (effectiveWindowBytes !== null) {
      if (integrity.total_request_text_bytes >= effectiveWindowBytes) {
        windowPressureStatus = 'exceeded';
      } else if (windowRatio >= windowWarnRatio) {
        windowPressureStatus = 'warn';
      } else {
        windowPressureStatus = 'ok';
      }
      if (windowPressureStatus === 'warn' || windowPressureStatus === 'exceeded') {
        warnings.push({
          code: 'context-window-pressure',
          turn: activePreStepTurn,
          step: activePreStepStep,
          window_pressure_status: windowPressureStatus,
          total_request_text_bytes: integrity.total_request_text_bytes,
          context_window_bytes: effectiveWindowBytes,
          window_ratio: windowRatio,
        });
      }
    }

    const observation = {
      attempt_id: attemptId,
      turn: activePreStepTurn,
      step: activePreStepStep,
      is_retry_attempt: isRetryAttempt,
      as_of_seq: agent.session.seq,
      ...integrity,
      metric,
      budget_scope: 'pack-attributed-only',
      actual_bytes: actualBytes,
      predicted_bytes: prediction?.predicted_bytes ?? null,
      predicted_total_rc_bytes: prediction?.predicted_total_rc_bytes ?? null,
      total_rc_prediction_matched: totalRcPredictionMatched,
      predicted_copies: prediction?.predicted_copies ?? null,
      prediction_matched: predictionMatched,
      budget_status: budgetStatus,
      budget_enforcement: budgetEnforcement,
      context_window_bytes: effectiveWindowBytes,
      window_ratio: windowRatio,
      window_pressure_status: windowPressureStatus,
      session_downstream_calls_so_far: attemptCounter,
      step_downstream_calls: stepAttemptCounter,
      coexistence_state: coexistenceState,
      dynamic_evidence_status: dynamicEvidenceStatus,
      release_allowed: releaseAllowed,
      retired,
    };
    requestObservations.push(observation);

    if (!retired) {
      if (currentAdmission === 'none.out_of_scope') {
        const actualResidual = countResidualPackCopiesInMessages(options?.messages ?? [], { logicalName, packId });
        if (actualResidual === 0) {
          emit('mount.verified', {
            operation_id: activeOperationId,
            owner_instance_id: ownerInstanceId,
            agent_id: agent.id,
            session_id: agent.id,
            logical_name: logicalName,
            lock_content_sha256: lockHash,
            attempt_id: attemptId,
            turn: activePreStepTurn,
            step: activePreStepStep,
            is_retry_attempt: isRetryAttempt,
            admission: 'none.out_of_scope',
            copy_count: 0,
            surface_state: 'absent',
            session_downstream_calls_so_far: attemptCounter,
            step_downstream_calls: stepAttemptCounter,
            as_of_seq: agent.session.seq,
          });
        } else {
          emit('mount.evidence_mismatch', {
            operation_id: activeOperationId,
            owner_instance_id: ownerInstanceId,
            agent_id: agent.id,
            session_id: agent.id,
            logical_name: logicalName,
            lock_content_sha256: lockHash,
            attempt_id: attemptId,
            turn: activePreStepTurn,
            step: activePreStepStep,
            is_retry_attempt: isRetryAttempt,
            admission: 'blocked.residual_context',
            reason: 'residual-context-leaked',
            copy_count: actualResidual,
            as_of_seq: agent.session.seq,
          });
        }
      } else if (currentAdmission === 'mount' && lock?.activation !== 'none' && integrity.copy_count === 0) {
        emit('mount.evidence_mismatch', {
          operation_id: activeOperationId,
          owner_instance_id: ownerInstanceId,
          agent_id: agent.id,
          session_id: agent.id,
          logical_name: logicalName,
          lock_content_sha256: lockHash,
          attempt_id: attemptId,
          turn: activePreStepTurn,
          step: activePreStepStep,
          is_retry_attempt: isRetryAttempt,
          admission: 'mount',
          reason: 'required-pack-missing-on-wire',
          copy_count: 0,
          as_of_seq: agent.session.seq,
        });
      } else if (integrity.verdict === 'pass') {
        emit('mount.verified', {
          operation_id: activeOperationId,
          owner_instance_id: ownerInstanceId,
          agent_id: agent.id,
          session_id: agent.id,
          logical_name: logicalName,
          lock_content_sha256: lockHash,
          attempt_id: attemptId,
          turn: activePreStepTurn,
          step: activePreStepStep,
          is_retry_attempt: isRetryAttempt,
          admission: currentAdmission,
          digest: integrity.actual_digest,
          copy_count: integrity.copy_count,
          pack_visible_bytes: integrity.pack_visible_bytes,
          host_visible_bytes: integrity.host_visible_bytes,
          frame_overheads_measured: integrity.frame_overheads_measured,
          total_rc_message_bytes: integrity.total_rc_message_bytes,
          total_request_text_bytes: integrity.total_request_text_bytes,
          budget_scope: 'pack-attributed-only',
          actual_bytes: actualBytes,
          predicted_bytes: prediction?.predicted_bytes ?? null,
          predicted_total_rc_bytes: prediction?.predicted_total_rc_bytes ?? null,
          total_rc_prediction_matched: totalRcPredictionMatched,
          prediction_matched: predictionMatched,
          budget_status: budgetStatus,
          budget_enforcement: budgetEnforcement,
          context_window_bytes: effectiveWindowBytes,
          window_ratio: windowRatio,
          window_pressure_status: windowPressureStatus,
          session_downstream_calls_so_far: attemptCounter,
          step_downstream_calls: stepAttemptCounter,
          prior_copy_digests: integrity.prior_copy_digests,
          coexistence_state: coexistenceState,
          dynamic_evidence_status: dynamicEvidenceStatus,
          release_allowed: releaseAllowed,
          as_of_seq: agent.session.seq,
        });
      } else {
        emit('mount.evidence_mismatch', {
          operation_id: activeOperationId,
          owner_instance_id: ownerInstanceId,
          agent_id: agent.id,
          session_id: agent.id,
          logical_name: logicalName,
          lock_content_sha256: lockHash,
          attempt_id: attemptId,
          turn: activePreStepTurn,
          step: activePreStepStep,
          is_retry_attempt: isRetryAttempt,
          expected_digest: integrity.expected_digest,
          actual_digest: integrity.actual_digest,
          surface_state: integrity.surface_state,
          distinct_digests: integrity.distinct_digests,
          reason: integrity.failure_reason,
          coexistence_state: coexistenceState,
          dynamic_evidence_status: dynamicEvidenceStatus,
          release_allowed: releaseAllowed,
          as_of_seq: agent.session.seq,
        });
      }
    }

    return next();
  });

  function retire(reason = 'retired') {
    if (retired) return;
    retired = true;
    status = 'retired';
    if (disposeContext) {
      disposeContext();
      disposeContext = null;
    }
    registered = false;
    emit('mount.retired', {
      operation_id: activeOperationId,
      owner_instance_id: ownerInstanceId,
      agent_id: agent.id,
      session_id: agent.id,
      logical_name: logicalName,
      reason,
      as_of_seq: agent.session.seq,
    });
  }

  function reconcileAfterRestart() {
    const surfaceRc = getSurfaceRcMessages(agent.session).map((x) => x.message);
    if (surfaceRc.length === 0) {
      const result = {
        outcome: 'never-committed',
        surface_state: 'none',
        existing_digest: null,
        expected_digest: expectedDigest,
        registered,
      };
      emit('mount.reconciled_after_restart', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        ...result,
        as_of_seq: agent.session.seq,
      });
      return result;
    }

    const cls = classifyContextSurfaceEntry(surfaceRc, logicalName);
    let outcome = 'unknown';
    if (cls.state === 'cleared') {
      outcome = 'cleared';
    } else if (cls.state === 'empty-contribution') {
      outcome = 'empty-contribution';
    } else if (cls.state === 'unknown') {
      outcome = 'unknown';
    } else if (cls.state === 'cross_snapshot_drift' || cls.state === 'intra_snapshot_conflict') {
      outcome = 'digest-conflict';
    } else if (cls.state === 'present') {
      if (!registered) {
        outcome = 'orphan-committed';
        stats.orphanDetections += 1;
        emit('mount.orphan_detected', {
          operation_id: activeOperationId,
          owner_instance_id: ownerInstanceId,
          agent_id: agent.id,
          session_id: agent.id,
          logical_name: logicalName,
          existing_digest: cls.digest,
          expected_digest: expectedDigest,
          as_of_seq: agent.session.seq,
        });
      } else if (expectedDigest && cls.digest === expectedDigest) {
        outcome = 're-registered-identical';
      } else {
        outcome = 'digest-conflict';
      }
    }

    const result = {
      outcome,
      surface_state: cls.state,
      existing_digest: cls.digest ?? null,
      expected_digest: expectedDigest,
      registered,
    };
    emit('mount.reconciled_after_restart', {
      operation_id: activeOperationId,
      owner_instance_id: ownerInstanceId,
      agent_id: agent.id,
      session_id: agent.id,
      logical_name: logicalName,
      ...result,
      as_of_seq: agent.session.seq,
    });
    return result;
  }

  function dispose() {
    if (registered && !retired) {
      registered = false;
      emit('mount.unregistered', {
        operation_id: activeOperationId,
        owner_instance_id: ownerInstanceId,
        agent_id: agent.id,
        session_id: agent.id,
        logical_name: logicalName,
        reason: 'disposed',
        as_of_seq: agent.session.seq,
      });
    }
    if (disposeContext) {
      disposeContext();
      disposeContext = null;
    }
    disposeAssemble();
    disposePreStep();
    disposeSessionEvent();
    disposeLlmStream();
  }

  return {
    get status() {
      return status;
    },
    get blockedState() {
      return blockedState;
    },
    runtimeProvenance,
    get operationId() {
      return activeOperationId;
    },
    logicalName,
    expectedDigest,
    ownerInstanceId,
    retire,
    reconcileAfterRestart,
    getObservations: () => requestObservations.slice(),
    getCommittedSnapshots: () => committedSnapshots.slice(),
    getWarnings: () => warnings.slice(),
    getStats: () => ({ ...stats }),
    getReleaseState: () => (lastReleaseState ? { ...lastReleaseState } : null),
    dispose,
  };
}
