/**
 * Unified ExecutionBinding contract and 5-state per-agent role/stage admission evaluator
 * (Integration Closure 1.0 · IC-01, IC-03, IC-03a, IC-03b). Zero third-party dependencies.
 */

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { isPlainObject } from './canonical.mjs';

export const UNMATCHED_ROLE_POLICIES = Object.freeze(['none', 'block']);
export const ADMISSION_STATES = Object.freeze([
  'mount',
  'none.no_pack',
  'none.not_needed',
  'none.out_of_scope',
  'blocked.incomplete_binding',
  'blocked.residual_context',
  'blocked.out_of_scope',
]);

const REQUIRED_BINDING_FIELDS = Object.freeze(['request_id', 'role', 'stage']);

const BINDING_STRING_FIELDS = [
  'request_id',
  'task_id',
  'run_id',
  'session_id',
  'actor',
  'role',
  'stage',
  'contract_revision',
  'attempt_id',
];

function optTrimmedString(value, field) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') {
    throw new TypeError(`ExecutionBinding.${field} must be a string or null`);
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Read `request_id` recorded in `<lockRunDir>/mount.run.json` when available.
 * Returns `null` if the file does not exist or has no non-empty `request_id`.
 */
export function readMountRunRequestId(lockRunDir) {
  if (typeof lockRunDir !== 'string' || lockRunDir.trim().length === 0) return null;
  const runMetaPath = path.join(lockRunDir, 'mount.run.json');
  if (!existsSync(runMetaPath)) return null;
  try {
    const parsed = JSON.parse(readFileSync(runMetaPath, 'utf8'));
    if (isPlainObject(parsed) && typeof parsed.request_id === 'string' && parsed.request_id.trim().length > 0) {
      return parsed.request_id.trim();
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Validate and normalize an `ExecutionBinding` object.
 */
export function normalizeExecutionBinding(raw) {
  if (raw === undefined || raw === null) return null;
  if (!isPlainObject(raw)) {
    throw new TypeError('ExecutionBinding must be a plain object or null');
  }
  const out = {};
  for (const field of BINDING_STRING_FIELDS) {
    out[field] = optTrimmedString(raw[field], field);
  }
  if (raw.activation_epoch !== undefined && raw.activation_epoch !== null) {
    if (!Number.isInteger(raw.activation_epoch) || raw.activation_epoch < 1) {
      throw new TypeError('ExecutionBinding.activation_epoch must be a positive integer');
    }
    out.activation_epoch = raw.activation_epoch;
  } else {
    out.activation_epoch = null;
  }
  return Object.freeze(out);
}

/**
 * Verify that an explicit `ExecutionBinding` contains all fields required to make
 * an authoritative mount/scope decision (`request_id`, `role`, `stage`).
 * Rejects `{}` and partial bindings like `{ request_id: 'req-only' }` (IC-03b).
 */
export function validateRequiredBinding(resolved) {
  const b = resolved?.binding ?? null;
  if (!b) {
    return { ok: false, missing_fields: [...REQUIRED_BINDING_FIELDS] };
  }
  const missing = [];
  for (const field of REQUIRED_BINDING_FIELDS) {
    if (typeof b[field] !== 'string' || b[field].trim().length === 0) {
      missing.push(field);
    }
  }
  return { ok: missing.length === 0, missing_fields: missing };
}

/**
 * Resolve the effective `ExecutionBinding` and `request_id` for a specific Agent.
 * Precedence for per-agent binding:
 *   1. `config.resolveBinding({ agent, source, payload })`
 *   2. `config.bindingsByAgentId[agent.id]`
 *   3. `config.bindingsBySessionId[sessionId]`
 *   4. `agent.metadata` (ONLY when `config.trustAgentMetadata === true`)
 * Precedence for `effectiveRequestId`:
 *   `binding.request_id > config.requestId > mount.run.json.request_id > `${config.runId}-req``
 */
export function resolveExecutionBinding({ agent, source = null, payload = null, config = {}, lockRunDir = null }) {
  const agentId = typeof agent?.id === 'string' && agent.id.trim().length > 0 ? agent.id.trim() : null;
  const sessionId = typeof agent?.session?.id === 'string' && agent.session.id.trim().length > 0
    ? agent.session.id.trim()
    : (typeof agent?.session?.header?.id === 'string' && agent.session.header.id.trim().length > 0
      ? agent.session.header.id.trim()
      : agentId);

  let rawBinding = null;
  let bindingSource = 'config-default';

  if (typeof config.resolveBinding === 'function') {
    const resolved = config.resolveBinding({ agent, source, payload });
    if (resolved !== undefined && resolved !== null) {
      rawBinding = resolved;
      bindingSource = 'resolver';
    }
  }
  if (!rawBinding && agentId && isPlainObject(config.bindingsByAgentId) && Object.hasOwn(config.bindingsByAgentId, agentId)) {
    rawBinding = config.bindingsByAgentId[agentId];
    bindingSource = 'agent-map';
  }
  if (!rawBinding && sessionId && isPlainObject(config.bindingsBySessionId) && Object.hasOwn(config.bindingsBySessionId, sessionId)) {
    rawBinding = config.bindingsBySessionId[sessionId];
    bindingSource = 'session-map';
  }
  if (!rawBinding && config.trustAgentMetadata === true && isPlainObject(agent?.metadata)) {
    const candidate = isPlainObject(agent.metadata.executionBinding)
      ? agent.metadata.executionBinding
      : agent.metadata;
    if (Object.keys(candidate).length > 0) {
      rawBinding = candidate;
      bindingSource = 'agent-metadata';
    }
  }

  const binding = normalizeExecutionBinding(rawBinding);
  const hasExplicitBinding = binding !== null;
  const mountRunReqId = readMountRunRequestId(lockRunDir);
  const fallbackRunId = typeof config.runId === 'string' && config.runId.trim().length > 0
    ? config.runId.trim()
    : 'rp-run';
  const cfgReqId = typeof config.requestId === 'string' && config.requestId.trim().length > 0
    ? config.requestId.trim()
    : null;
  const effectiveRequestId = binding?.request_id ?? cfgReqId ?? mountRunReqId ?? `${fallbackRunId}-req`;
  const effectiveRole = binding?.role ?? optTrimmedString(config.expectedRole, 'expectedRole');
  const effectiveStage = binding?.stage ?? optTrimmedString(config.expectedStage, 'expectedStage');
  const effectiveTaskId = binding?.task_id ?? optTrimmedString(config.taskId, 'taskId');
  const effectiveActor = binding?.actor ?? optTrimmedString(config.actor, 'actor');
  const effectiveContractRevision = binding?.contract_revision ?? optTrimmedString(config.contractRevision, 'contractRevision');
  const effectiveActivationEpoch = binding?.activation_epoch ?? (
    Number.isInteger(config.activationEpoch) && config.activationEpoch >= 1 ? config.activationEpoch : null
  );

  return {
    binding,
    hasExplicitBinding,
    bindingSource,
    effectiveRequestId,
    effectiveRole,
    effectiveStage,
    effectiveTaskId,
    effectiveActor,
    effectiveContractRevision,
    effectiveActivationEpoch,
    agentId,
    sessionId,
  };
}

/**
 * Evaluate whether an Agent with `(effectiveRole, effectiveStage)` may mount `lockEnvelope`.
 * Returns:
 *   `{ decision: 'mount' | 'none' | 'blocked', admission, reason, role_matched, stage_matched, missing_fields? }`
 */
export function evaluateBindingAdmission({
  binding = null,
  effectiveRole = null,
  effectiveStage = null,
  lockEnvelope = null,
  signoff = null,
  unmatchedRolePolicy = 'none',
  requireExecutionBinding = false,
  missingPackError = null,
}) {
  if (!UNMATCHED_ROLE_POLICIES.includes(unmatchedRolePolicy)) {
    throw new TypeError(`evaluateBindingAdmission: unsupported unmatchedRolePolicy "${String(unmatchedRolePolicy)}"`);
  }

  if (requireExecutionBinding) {
    const reqCheck = validateRequiredBinding({ binding });
    if (!reqCheck.ok) {
      return {
        decision: 'blocked',
        admission: 'blocked.incomplete_binding',
        reason: 'incomplete-execution-binding',
        role_matched: false,
        stage_matched: false,
        missing_fields: reqCheck.missing_fields,
      };
    }
  }

  const lock = lockEnvelope?.lock ?? null;
  if (!lock) {
    if (missingPackError && missingPackError.pack_required !== false) {
      return {
        decision: 'blocked',
        admission: 'blocked.incomplete_binding',
        reason: missingPackError.code || 'required-pack-missing',
        role_matched: false,
        stage_matched: false,
      };
    }
    return {
      decision: 'none',
      admission: 'none.no_pack',
      reason: 'no-pack',
      role_matched: false,
      stage_matched: false,
    };
  }

  if (lock.activation === 'none') {
    return {
      decision: 'none',
      admission: 'none.not_needed',
      reason: 'activation-none',
      role_matched: true,
      stage_matched: true,
    };
  }

  const role = effectiveRole ?? binding?.role ?? null;
  const stage = effectiveStage ?? binding?.stage ?? null;

  const lockRoleMismatch = Boolean(role && lock.role && role !== lock.role);
  const lockStageMismatch = Boolean(stage && lock.stage && stage !== lock.stage);
  const signoffRoleMismatch = Boolean(
    role && signoff && Array.isArray(signoff.allowed_roles) && !signoff.allowed_roles.includes(role),
  );
  const signoffStageMismatch = Boolean(
    stage && signoff && Array.isArray(signoff.allowed_stages) && !signoff.allowed_stages.includes(stage),
  );

  const roleMismatch = lockRoleMismatch || signoffRoleMismatch;
  const stageMismatch = lockStageMismatch || signoffStageMismatch;

  if (!roleMismatch && !stageMismatch) {
    return {
      decision: 'mount',
      admission: 'mount',
      reason: null,
      role_matched: true,
      stage_matched: true,
    };
  }

  if (unmatchedRolePolicy === 'block') {
    return {
      decision: 'blocked',
      admission: 'blocked.out_of_scope',
      reason: roleMismatch ? 'role-mismatch' : 'stage-mismatch',
      role_matched: !roleMismatch,
      stage_matched: !stageMismatch,
    };
  }

  return {
    decision: 'none',
    admission: 'none.out_of_scope',
    reason: roleMismatch ? 'unmatched-role' : 'unmatched-stage',
    role_matched: !roleMismatch,
    stage_matched: !stageMismatch,
  };
}
