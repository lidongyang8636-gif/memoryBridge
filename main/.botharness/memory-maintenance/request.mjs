import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const requestSchema = JSON.parse(readFileSync(new URL('./request-schema.json', import.meta.url), 'utf8'));
export const stateMachine = JSON.parse(readFileSync(new URL('./state-machine.json', import.meta.url), 'utf8'));
export const checks = ['source_verified', 'pointer_verified', 'base_revision_matches', 'conflict_policy_allows', 'writer_authorized'];
export const stable = value => Array.isArray(value) ? value.map(stable) : value && typeof value === 'object'
  ? Object.fromEntries(Object.keys(value).sort().map(k => [k, stable(value[k])])) : value;
export const canonicalJson = value => JSON.stringify(stable(value));
export const sha256 = value => `sha256:${createHash('sha256').update(value).digest('hex')}`;
export function newId(prefix, bytes = randomBytes(16)) {
  const alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  let number = BigInt(`0x${Buffer.from(bytes).toString('hex')}`), encoded = '';
  for (let n = 0; n < 26; n++) { encoded = alphabet[Number(number & 31n)] + encoded; number >>= 5n; }
  return `${prefix}_${encoded}`;
}
export const deterministicId = (prefix, value) => newId(prefix, createHash('sha256').update(canonicalJson(value)).digest().subarray(0, 16));

function schemaErrors(schema, value, at = '$') {
  const errors = [], types = Array.isArray(schema.type) ? schema.type : schema.type ? [schema.type] : [];
  const type = value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value;
  if (types.length && !types.includes(type) && !(types.includes('integer') && Number.isSafeInteger(value))) return [`${at}: type`];
  if (schema.const !== undefined && value !== schema.const) errors.push(`${at}: const`);
  if (schema.enum && !schema.enum.includes(value)) errors.push(`${at}: enum`);
  if (type === 'string') {
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) errors.push(`${at}: pattern`);
    if (schema.minLength != null && [...value].length < schema.minLength) errors.push(`${at}: minLength`);
    if (schema.maxLength != null && [...value].length > schema.maxLength) errors.push(`${at}: maxLength`);
    if (schema.format === 'date-time' && (!/^\d{4}-\d\d-\d\dT.*(?:Z|[+-]\d\d:\d\d)$/.test(value) || !Number.isFinite(Date.parse(value)))) errors.push(`${at}: date-time`);
  }
  if (type === 'number') {
    if (!Number.isFinite(value) || schema.minimum != null && value < schema.minimum || schema.maximum != null && value > schema.maximum) errors.push(`${at}: range`);
  }
  if (type === 'array') {
    if (schema.minItems != null && value.length < schema.minItems || schema.maxItems != null && value.length > schema.maxItems) errors.push(`${at}: item-count`);
    if (schema.items) value.forEach((item, n) => errors.push(...schemaErrors(schema.items, item, `${at}[${n}]`)));
  }
  if (type === 'object') {
    for (const key of schema.required ?? []) if (!(key in value)) errors.push(`${at}.${key}: required`);
    for (const [key, item] of Object.entries(value)) {
      if (schema.properties?.[key]) errors.push(...schemaErrors(schema.properties[key], item, `${at}.${key}`));
      else if (schema.additionalProperties === false) errors.push(`${at}.${key}: unexpected field`);
    }
  }
  for (const rule of schema.allOf ?? []) {
    if (!rule.if || schemaErrors(rule.if, value).length === 0) errors.push(...schemaErrors(rule.then ?? rule, value, at));
  }
  return errors;
}

export function idempotencyKey(input) {
  const targets = Array.isArray(input?.target_memory_ids) ? [...input.target_memory_ids].sort() : [];
  return sha256(canonicalJson({
    requester: {
      kind: input?.requester?.kind ?? null,
      assignment_id: input?.requester?.assignment_id ?? null,
    },
    ingest_id: input?.ingest_id ?? null,
    change_kind: input?.change_kind ?? null,
    target_memory_ids: targets,
    content_hash: input?.proposed_change?.content_hash ?? null,
    base_repo_commit: input?.base_repo_commit ?? null,
    base_memory_revision: input?.base_memory_revision ?? null,
    policy_version: input?.policy_version ?? null,
  }));
}

export function validateRequest(request) {
  const errors = schemaErrors(requestSchema, request);
  if (!errors.length) {
    if (request.idempotency_key !== idempotencyKey(request)) errors.push('idempotency_key: derived value mismatch');
    if (sha256(request.proposed_change.content) !== request.proposed_change.content_hash) errors.push('proposed_change.content_hash mismatch');
    if (request.supersedes.some(id => request.contradicts.includes(id))) errors.push('supersedes and contradicts intersect');
    if (request.change_kind === 'create' && request.base_memory_revision !== 'none') errors.push('create base_memory_revision must be none');
    if (request.target_memory_ids.length && request.base_memory_revision === 'none') errors.push('existing target requires base revision');
    if (!request.ingest_id && !['tombstone', 'annotate'].includes(request.change_kind)) errors.push('ingest_id required for change');
    if (!checks.slice(0, 4).every(c => request.verification_plan.checks.includes(c))) errors.push('verification_plan missing CHK-1..4');
    if (request.verification_plan.policy_version !== request.policy_version) errors.push('verification policy binding mismatch');
    if (request.status_history.at(-1).to !== request.status) errors.push('status/history mismatch');
    let previous = null;
    for (const [index, event] of request.status_history.entries()) {
      if (event.from !== previous) errors.push(`status_history[${index}].from does not follow prior status`);
      const allowed = previous === null ? event.to === stateMachine.initial : (stateMachine.transitions[previous] ?? []).includes(event.to);
      if (!allowed) errors.push(`status_history[${index}] is not a legal transition`);
      previous = event.to;
    }
    if (request.status !== 'applying' && request.lease !== null) errors.push('lease only valid while applying');
    if (request.status === 'applying' && request.lease === null) errors.push('applying requires lease');
    if (['approved', 'applying', 'applied'].includes(request.status)
        && request.verification_result?.verdict !== 'pass') {
      errors.push(`${request.status} requires verification_result.verdict=pass`);
    }
  }
  if (errors.length) throw new TypeError(`invalid MaintenanceRequest: ${errors.join('; ')}`);
  return request;
}

export function createRequest(input, now = () => new Date().toISOString()) {
  const at = now();
  const request = {
    ...structuredClone(input), schema_version: '1', request_id: newId('rq'),
    status: 'pending', created_at: at, verification_result: null, lease: null,
    status_history: [{ from: null, to: 'pending', at, actor: input.requester?.display_name ?? '', reason: 'created' }],
  };
  // Caller cannot override server-managed state. Caller-supplied keys are checked.
  for (const key of ['request_id','schema_version','status','created_at','status_history','verification_result','lease','request_superseded_by']) {
    if (key in input) throw new TypeError(`server-owned request field: ${key}`);
  }
  const derived = idempotencyKey(request);
  if (input.idempotency_key !== undefined && input.idempotency_key !== derived) throw new TypeError('idempotency_key mismatch');
  request.idempotency_key = derived;
  return validateRequest(request);
}
