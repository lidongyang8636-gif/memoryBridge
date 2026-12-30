/**
 * RecallPlan 1.0 · Real Cordis DSH plugin wrapper
 * (R3-a + IC-01/02/03 + IC Phase 1.1: IC-03a residual-context blocking & IC-03b binding completeness).
 */

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import {
  UNMATCHED_ROLE_POLICIES,
  evaluateBindingAdmission,
  readMountRunRequestId,
  resolveExecutionBinding,
} from './binding.mjs';
import { sha256Bytes } from './canonical.mjs';
import { attachRecallPlanMount, emitRunLinked, computeOperationId, R2_ADAPTER_VERSION } from './dsh-adapter.mjs';
import { loadDshRuntime } from './dsh-loader.mjs';
import { verifyLockAgainstSource, verifyLockEnvelope } from './inspector.mjs';
import { createLedgerWriter, readLedger, resolveHierarchicalLedgerPath } from './ledger.mjs';
import { verifyHostFrameAgainstDsh } from './pack.mjs';

export const name = 'recallplan-mount';
export const inject = ['agents', 'llm', 'systemPrompt', 'sessions'];

function loadAndVerifyFrozenMount({ lockRunDir, packsRoot = null, signoffPath = null, verifyHostFrame = true }) {
  const lockPath = path.join(lockRunDir, 'mount.lock.json');
  if (!existsSync(lockPath)) {
    throw new Error(`recallplan-mount: mount.lock.json not found at ${lockPath}`);
  }
  const lockEnvelope = JSON.parse(readFileSync(lockPath, 'utf8'));
  const envCheck = verifyLockEnvelope(lockEnvelope, lockRunDir);
  if (!envCheck.ok) {
    throw new Error(`recallplan-mount: lock envelope verification failed (${envCheck.reason})`);
  }

  if (verifyHostFrame !== false) {
    const hf = verifyHostFrameAgainstDsh();
    if (!hf.ok) {
      throw new Error(`recallplan-mount: host frame verification failed (${hf.reason})`);
    }
    if (lockEnvelope.host_frame_binding?.dsh_version !== hf.dsh_version) {
      throw new Error(
        `recallplan-mount: host_frame_binding dsh_version (${lockEnvelope.host_frame_binding?.dsh_version}) !== live (${hf.dsh_version})`,
      );
    }
  }

  if (packsRoot && signoffPath) {
    const drift = verifyLockAgainstSource({ lockEnvelope, packsRoot, signoffPath });
    if (!drift.ok) {
      throw new Error(`recallplan-mount: source verification failed (${drift.reason}): ${drift.detail}`);
    }
  }

  let frozenProvider = null;
  if (lockEnvelope.lock.activation !== 'none') {
    const combinedRel = lockEnvelope.lock.combined?.object;
    if (!combinedRel) {
      throw new Error('recallplan-mount: lock missing combined CAS object path');
    }
    const combinedPath = path.join(lockRunDir, combinedRel);
    if (!existsSync(combinedPath)) {
      throw new Error(`recallplan-mount: combined CAS object missing at ${combinedPath}`);
    }
    const buf = readFileSync(combinedPath);
    const gotSha = sha256Bytes(buf);
    const expectedSha = lockEnvelope.lock.combined.rendered_text_sha256;
    if (gotSha !== expectedSha) {
      throw new Error(`recallplan-mount: combined CAS SHA-256 mismatch (expected ${expectedSha}, got ${gotSha})`);
    }
    const frozenText = buf.toString('utf8');
    frozenProvider = Object.freeze({
      lockContentSha256: lockEnvelope.lock_content_sha256,
      renderedBytes: buf.length,
      renderedSha256: expectedSha,
      getText: () => frozenText,
    });
  }

  return { lockEnvelope, frozenProvider };
}

export function apply(ctx, config = {}) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw new TypeError('recallplan-mount config must be an object');
  }
  const {
    lockRunDir = null,
    packsRoot = null,
    signoffPath = null,
    verifyHostFrame = true,
    ledgerPath = null,
    ledgerDir = null,
    runId = `rp-run-${Date.now()}`,
    requestId = null,
    taskId = null,
    actor = null,
    contractRevision = null,
    previousRunId = null,
    previousLedgerPath = null,
    expectedRole = null,
    expectedStage = null,
    resolveBinding = null,
    bindingsByAgentId = null,
    bindingsBySessionId = null,
    trustAgentMetadata = false,
    requireExecutionBinding = false,
    unmatchedRolePolicy = 'none',
    residualContextPolicy = 'block',
    activationEpoch = 1,
    missingPackError = null,
    registerContext = true,
    contextWindowTokens = null,
    contextWindowBytes = null,
    windowWarnRatio = 0.75,
    expectMemoryBridgePacket = false,
    enforceReleaseGate = false,
    p8EvidenceAvailable = true,
    reconcileOnResume = true,
  } = config;

  let startupError = null;
  let lockEnvelope = null;
  let frozenProvider = null;
  let parsedSignoff = null;
  try {
    if (!UNMATCHED_ROLE_POLICIES.includes(unmatchedRolePolicy)) {
      throw new TypeError(
        `recallplan-mount: unsupported unmatchedRolePolicy "${String(unmatchedRolePolicy)}" (expected ${UNMATCHED_ROLE_POLICIES.join('|')})`,
      );
    }
    if (residualContextPolicy !== 'block' && residualContextPolicy !== 'observe') {
      throw new TypeError(
        `recallplan-mount: unsupported residualContextPolicy "${String(residualContextPolicy)}" (expected block|observe)`,
      );
    }
    if (lockRunDir) {
      const loaded = loadAndVerifyFrozenMount({
        lockRunDir,
        packsRoot,
        signoffPath,
        verifyHostFrame,
      });
      lockEnvelope = loaded.lockEnvelope;
      frozenProvider = loaded.frozenProvider;
    } else if (!missingPackError) {
      throw new Error('recallplan-mount: either lockRunDir or missingPackError is required');
    }

    if (signoffPath && existsSync(signoffPath)) {
      try {
        parsedSignoff = JSON.parse(readFileSync(signoffPath, 'utf8'));
      } catch {
        parsedSignoff = null;
      }
    }

    if (previousLedgerPath) {
      if (!existsSync(previousLedgerPath)) {
        throw new Error(`recallplan-mount: previousLedgerPath not found at ${previousLedgerPath}`);
      }
      const prevCheck = readLedger(previousLedgerPath);
      if (prevCheck.tail_truncated || prevCheck.missing_trailing_newline || prevCheck.has_trailing_blank_line) {
        throw new Error(`recallplan-mount: previous ledger "${previousLedgerPath}" has incomplete or corrupted tail`);
      }
    }
  } catch (err) {
    startupError = err instanceof Error ? err : new Error(String(err));
  }

  const pluginRequestId = (typeof requestId === 'string' && requestId.trim().length > 0 ? requestId.trim() : null)
    ?? readMountRunRequestId(lockRunDir)
    ?? lockEnvelope?.lock?.request_id
    ?? `${runId}-req`;

  const bindingConfig = {
    runId,
    requestId,
    taskId,
    actor,
    contractRevision,
    activationEpoch,
    expectedRole,
    expectedStage,
    resolveBinding,
    bindingsByAgentId,
    bindingsBySessionId,
    trustAgentMetadata,
  };

  let sharedLegacyLedger = null;
  const hierarchicalLedgerCache = new Map();
  const getLedgerForAgent = ({ effectiveRequestId, agentId }) => {
    if (ledgerDir) {
      const cacheKey = `${effectiveRequestId}\0${agentId}`;
      if (hierarchicalLedgerCache.has(cacheKey)) {
        return hierarchicalLedgerCache.get(cacheKey);
      }
      const agentLedgerPath = resolveHierarchicalLedgerPath({
        ledgerDir,
        requestId: effectiveRequestId,
        runId,
        agentId,
      });
      const writer = createLedgerWriter({
        filePath: agentLedgerPath,
        runId,
        requestId: effectiveRequestId,
      });
      hierarchicalLedgerCache.set(cacheKey, writer);
      return writer;
    }
    if (ledgerPath) {
      if (!sharedLegacyLedger) {
        sharedLegacyLedger = createLedgerWriter({
          filePath: ledgerPath,
          runId,
          requestId: pluginRequestId,
        });
      }
      return sharedLegacyLedger;
    }
    return null;
  };

  const activeHandles = new Map();
  let startupErrorThrown = false;
  let startupFailureLogged = false;

  ctx.on('agent/created', async ({ agent, source }) => {
    if (startupError) {
      startupErrorThrown = true;
      throw startupError;
    }
    const dsh = await loadDshRuntime();
    const resolved = resolveExecutionBinding({
      agent,
      source,
      config: bindingConfig,
      lockRunDir,
    });
    const ledger = getLedgerForAgent({
      effectiveRequestId: resolved.effectiveRequestId,
      agentId: agent.id,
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

    const logicalName = lockEnvelope?.lock?.delivery?.name ?? missingPackError?.logical_name ?? null;
    const effectiveEpoch = resolved.binding?.activation_epoch ?? activationEpoch;
    const operationId = computeOperationId({
      sessionId: agent.id,
      agentId: agent.id,
      logicalName: logicalName ?? 'missing-pack',
      lockContentSha256: lockEnvelope?.lock_content_sha256 ?? 'none',
      activationEpoch: effectiveEpoch,
    });

    const admission = evaluateBindingAdmission({
      binding: resolved.binding,
      effectiveRole: resolved.effectiveRole,
      effectiveStage: resolved.effectiveStage,
      lockEnvelope,
      signoff: parsedSignoff,
      unmatchedRolePolicy,
      requireExecutionBinding,
      missingPackError,
    });

    if (requireExecutionBinding && admission.admission === 'blocked.incomplete_binding') {
      if (ledger) {
        ledger.append('mount.blocked', {
          ...runtimeProvenance,
          operation_id: operationId,
          agent_id: agent.id,
          session_id: agent.id,
          delegation_request_id: resolved.effectiveRequestId,
          authoritative_request_id: resolved.effectiveRequestId,
          task_id: resolved.effectiveTaskId,
          actor: resolved.effectiveActor,
          logical_name: logicalName,
          admission: 'blocked.incomplete_binding',
          reason: admission.reason,
          missing_fields: admission.missing_fields ?? [],
          detail: 'requireExecutionBinding=true requires non-empty request_id, role, and stage',
          as_of_seq: agent.session?.seq ?? 0,
        });
      }
      throw new Error(
        `recallplan-mount: blocked.incomplete_binding for agent "${agent.id}" (missing: ${(admission.missing_fields ?? []).join(', ')})`,
      );
    }

    if (ledger && previousLedgerPath) {
      emitRunLinked({
        ledger,
        runtimeProvenance,
        operationId,
        agentId: agent.id,
        sessionId: agent.id,
        logicalName,
        previousRunId: previousRunId ?? 'unknown',
        previousLedgerPath,
        asOfSeq: agent.session.seq,
      });
    }

    const resolveStepBinding = ({ agent: stepAgent, payload }) => {
      const stepResolved = resolveExecutionBinding({
        agent: stepAgent,
        source,
        payload,
        config: bindingConfig,
        lockRunDir,
      });
      const stepAdmission = evaluateBindingAdmission({
        binding: stepResolved.binding,
        effectiveRole: stepResolved.effectiveRole,
        effectiveStage: stepResolved.effectiveStage,
        lockEnvelope,
        signoff: parsedSignoff,
        unmatchedRolePolicy,
        requireExecutionBinding,
        missingPackError,
      });
      return { resolved: stepResolved, admission: stepAdmission };
    };

    const handle = attachRecallPlanMount({
      rootCtx: ctx,
      agentCtx: agent.ctx,
      agent,
      dsh,
      lockEnvelope,
      frozenProvider,
      ledger,
      expectedRole: resolved.effectiveRole,
      expectedStage: resolved.effectiveStage,
      delegationRequestId: resolved.effectiveRequestId,
      taskId: resolved.effectiveTaskId,
      actor: resolved.effectiveActor,
      contractRevision: resolved.effectiveContractRevision,
      initialAdmission: admission.admission,
      resolveStepBinding,
      resolveLedgerForStep: ({ requestId: reqId, agentId }) => getLedgerForAgent({ effectiveRequestId: reqId, agentId }),
      residualContextPolicy,
      activationEpoch: effectiveEpoch,
      missingPackError,
      registerContext: Boolean(registerContext),
      p8EvidenceAvailable,
      expectMemoryBridgePacket,
      enforceReleaseGate,
      contextWindowTokens,
      contextWindowBytes,
      windowWarnRatio,
    });
    activeHandles.set(agent, handle);

    if (
      reconcileOnResume
      && admission.decision === 'mount'
      && (source === 'resume' || (agent.session?.surface?.nodes?.length ?? 0) > 0)
    ) {
      handle.reconcileAfterRestart();
    }
  });

  ctx.on('agent/disposed', ({ agent }) => {
    const handle = activeHandles.get(agent);
    if (!handle) return;
    activeHandles.delete(agent);
    handle.dispose();
  });

  ctx.effect(() => () => {
    if (startupError && !startupErrorThrown) {
      if (!process.exitCode || process.exitCode === 0) {
        process.exitCode = 1;
      }
      const fallbackLedger = ledgerDir
        ? createLedgerWriter({
          filePath: resolveHierarchicalLedgerPath({
            ledgerDir,
            requestId: pluginRequestId,
            runId,
            agentId: 'startup',
          }),
          runId,
          requestId: pluginRequestId,
        })
        : (ledgerPath ? (sharedLegacyLedger ?? createLedgerWriter({ filePath: ledgerPath, runId, requestId: pluginRequestId })) : null);
      if (fallbackLedger && !startupFailureLogged) {
        try {
          fallbackLedger.append('mount.startup_failed', {
            reason: 'startup-validation-failed',
            detail: startupError.message,
            agent_created_fired: false,
          });
          startupFailureLogged = true;
        } catch {
          // Best-effort ledger write during cleanup
        }
      }
    }
    for (const handle of activeHandles.values()) {
      handle.dispose();
    }
    activeHandles.clear();
  }, 'recallplan-mount.cleanup()');
}
