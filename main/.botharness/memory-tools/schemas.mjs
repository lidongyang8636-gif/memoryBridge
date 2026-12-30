export const TOOL_NAMES = Object.freeze({
  search: 'memory_search',
  expandUnit: 'memory_expand_unit',
  readSource: 'memory_read_source',
  propose: 'memory_propose',
});

const ALLOWED_SCHEMA_KEYS = new Set([
  'type',
  'oneOf',
  'properties',
  'required',
  'additionalProperties',
  'items',
  'enum',
  'const',
  'description',
  'title',
  'default',
  'examples',
]);

const ALLOWED_SCHEMA_TYPES = new Set([
  'object',
  'array',
  'string',
  'number',
  'integer',
  'boolean',
  'null',
]);

const nullable = (node, description) => ({
  ...(description ? { description } : {}),
  oneOf: [node, { type: 'null' }],
});

export const CITATION_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: [
    'pointer_id',
    'asset_id',
    'object_hash',
    'locator',
    'repo_commit',
    'manifest_path',
    'capture_id',
    'segment_hash',
  ],
  properties: {
    pointer_id: { type: 'string', description: 'Stable source pointer ID (ptr_*).' },
    asset_id: { type: 'string', description: 'Logical asset identifier.' },
    object_hash: { type: 'string', description: 'CAS object SHA-256 digest.' },
    locator: { type: 'string', description: 'Source locator within the sealed asset.' },
    repo_commit: { type: 'string', description: '40-hex C1 manifest commit.' },
    manifest_path: { type: 'string', description: 'Manifest JSONL path.' },
    capture_id: nullable({ type: 'string' }, 'Optional capture ID or null.'),
    segment_hash: nullable({ type: 'string' }, 'Optional sealed segment SHA-256 digest or null.'),
  },
};

const SEARCH_ITEM_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: [
    'memory_id',
    'repo_id',
    'scope',
    'kind',
    'rank',
    'score',
    'channels',
    'title',
    'summary',
    'summary_bytes',
    'summary_truncated',
    'body_bytes',
    'source_status',
    'freshness',
    'citations',
  ],
  properties: {
    memory_id: { type: 'string' },
    repo_id: { type: 'string' },
    scope: { type: 'string' },
    kind: { type: 'string' },
    rank: { type: 'integer' },
    score: { type: 'number' },
    channels: { type: 'array', items: { type: 'string' } },
    title: { type: 'string' },
    summary: { type: 'string' },
    summary_bytes: { type: 'integer' },
    summary_truncated: { type: 'boolean' },
    body_bytes: { type: 'integer' },
    source_status: { type: 'string', enum: ['verified', 'unknown'] },
    freshness: { type: 'string', enum: ['current', 'stale', 'unknown'] },
    citations: { type: 'array', items: CITATION_SCHEMA },
  },
};

export const MEMORY_SEARCH_PARAMETERS_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['query'],
  properties: {
    query: { type: 'string', description: 'Non-empty search query over authorized memory units.' },
    top_k: { type: 'integer', description: 'Maximum candidate count (clamped to host policy).' },
    max_summary_bytes: { type: 'integer', description: 'Maximum UTF-8 bytes per summary (clamped to host policy).' },
    max_total_bytes: { type: 'integer', description: 'Maximum UTF-8 JSON bytes across returned items (clamped to host policy).' },
    verify_citations: { type: 'boolean', description: 'Verify CAS/Git source proofs for returned items (read-only).' },
    repo_ids: {
      type: 'array',
      items: { type: 'string' },
      description: 'Optional narrowing filter of repository IDs (non-empty array).',
    },
    scopes: {
      type: 'array',
      items: { type: 'string' },
      description: 'Optional narrowing filter of memory scopes (non-empty array).',
    },
    kinds: {
      type: 'array',
      items: { type: 'string' },
      description: 'Optional narrowing filter of memory unit kinds (non-empty array).',
    },
  },
};

export const MEMORY_SEARCH_OUTPUT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: [
    'schema_version',
    'status',
    'recall_mode',
    'index_revision',
    'forest_revision',
    'index_stale',
    'authorized_repo_ids',
    'items',
    'bytes',
    'matched_pool_candidates',
    'fts_pool_limit',
    'returned_candidates',
    'budget_mode',
    'truncated_by_budget',
    'degraded',
  ],
  properties: {
    schema_version: { type: 'integer', const: 1 },
    status: { type: 'string', enum: ['ok', 'denied', 'degraded'] },
    recall_mode: { oneOf: [{ type: 'string', enum: ['v1', 'v2-projection'] }, { type: 'null' }] },
    index_revision: nullable({ type: 'string' }),
    forest_revision: nullable({ type: 'string' }),
    index_stale: { type: 'boolean' },
    authorized_repo_ids: {
      type: 'array',
      items: { type: 'string' },
      description: 'Effective authorized repository IDs queried for this call (after optional narrowing).',
    },
    items: { type: 'array', items: SEARCH_ITEM_SCHEMA },
    bytes: { type: 'integer' },
    matched_pool_candidates: { type: 'integer' },
    fts_pool_limit: { type: 'integer' },
    returned_candidates: {
      type: 'integer',
      description: 'Actual count of items returned after budget truncation (equals items.length).',
    },
    budget_mode: { type: 'string', const: 'first-fit-break' },
    truncated_by_budget: { type: 'boolean' },
    degraded: { type: 'array', items: { type: 'string' } },
  },
};

export const MEMORY_EXPAND_UNIT_PARAMETERS_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['memory_id'],
  properties: {
    memory_id: { type: 'string', description: 'Canonical memory unit ID (mru_*).' },
    max_bytes: { type: 'integer', description: 'Maximum UTF-8 bytes of unit body (clamped to host policy).' },
  },
};

export const MEMORY_EXPAND_UNIT_OUTPUT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: [
    'schema_version',
    'status',
    'memory_id',
    'repo_id',
    'scope',
    'kind',
    'title',
    'body',
    'bytes',
    'total_bytes',
    'truncated',
    'source_status',
    'freshness',
    'relation_status',
    'supersedes',
    'superseded_by',
    'superseded_outside_filter',
    'contradicts',
    'contradicted_outside_filter',
    'repo_commit',
    'forest_revision',
    'index_stale',
    'citations',
    'degraded',
  ],
  properties: {
    schema_version: { type: 'integer', const: 1 },
    status: { type: 'string', enum: ['ok', 'not_found_or_denied', 'denied'] },
    memory_id: { type: 'string' },
    repo_id: nullable({ type: 'string' }),
    scope: nullable({ type: 'string' }),
    kind: nullable({ type: 'string' }),
    title: nullable({ type: 'string' }),
    body: nullable({ type: 'string' }),
    bytes: { type: 'integer' },
    total_bytes: { type: 'integer' },
    truncated: { type: 'boolean' },
    source_status: { type: 'string', enum: ['verified', 'unknown'] },
    freshness: { type: 'string', enum: ['current', 'stale', 'unknown'] },
    relation_status: { type: 'string', enum: ['superseded', 'supersedes', 'contradicted', 'unknown'] },
    supersedes: { type: 'array', items: { type: 'string' } },
    superseded_by: { type: 'array', items: { type: 'string' } },
    superseded_outside_filter: { type: 'boolean' },
    contradicts: { type: 'array', items: { type: 'string' } },
    contradicted_outside_filter: { type: 'boolean' },
    repo_commit: nullable({ type: 'string' }),
    forest_revision: nullable({ type: 'string' }),
    index_stale: { type: 'boolean' },
    citations: { type: 'array', items: CITATION_SCHEMA },
    degraded: { type: 'array', items: { type: 'string' } },
  },
};

export const MEMORY_READ_SOURCE_PARAMETERS_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['pointer_id'],
  properties: {
    pointer_id: { type: 'string', description: 'Strong source pointer ID (ptr_*).' },
    memory_id: { type: 'string', description: 'Optional unit ID to disambiguate shared pointers.' },
    max_bytes: { type: 'integer', description: 'Maximum UTF-8 bytes of source content (clamped to host policy).' },
  },
};

export const MEMORY_READ_SOURCE_OUTPUT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: [
    'schema_version',
    'status',
    'pointer_id',
    'asset_id',
    'locator',
    'object_hash',
    'repo_commit',
    'manifest_path',
    'segment_hash',
    'referring_memory_ids',
    'content',
    'bytes',
    'total_bytes',
    'truncated',
    'source_status',
    'forest_revision',
    'index_stale',
    'degraded',
  ],
  properties: {
    schema_version: { type: 'integer', const: 1 },
    status: { type: 'string', enum: ['verified', 'not_found_or_denied', 'ambiguous', 'unknown', 'invalid', 'denied'] },
    pointer_id: { type: 'string' },
    asset_id: nullable({ type: 'string' }),
    locator: nullable({ type: 'string' }),
    object_hash: nullable({ type: 'string' }),
    repo_commit: nullable({ type: 'string' }),
    manifest_path: nullable({ type: 'string' }),
    segment_hash: nullable({ type: 'string' }),
    referring_memory_ids: { type: 'array', items: { type: 'string' } },
    content: nullable({ type: 'string' }),
    bytes: { type: 'integer' },
    total_bytes: { type: 'integer' },
    truncated: { type: 'boolean' },
    source_status: { type: 'string', enum: ['verified', 'unknown'] },
    forest_revision: nullable({ type: 'string' }),
    index_stale: { type: 'boolean' },
    degraded: { type: 'array', items: { type: 'string' } },
  },
};

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function scalarTypeOf(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (typeof value === 'number') return Number.isInteger(value) ? 'integer' : 'number';
  return typeof value;
}

function scalarMatchesType(value, expectedType) {
  if (expectedType === 'number') return typeof value === 'number' && Number.isFinite(value);
  if (expectedType === 'integer') return typeof value === 'number' && Number.isSafeInteger(value);
  return scalarTypeOf(value) === expectedType;
}

export function assertSupportedSubsetSchema(schema, at = '$') {
  if (!isPlainObject(schema)) {
    throw new TypeError(`${at}: schema must be a plain object`);
  }
  for (const key of Object.keys(schema)) {
    if (!ALLOWED_SCHEMA_KEYS.has(key)) {
      throw new TypeError(`${at}: unsupported schema keyword "${key}"`);
    }
  }
  if (schema.oneOf !== undefined) {
    if (!Array.isArray(schema.oneOf) || schema.oneOf.length < 2) {
      throw new TypeError(`${at}.oneOf: must be an array with at least 2 branches`);
    }
    schema.oneOf.forEach((branch, idx) => assertSupportedSubsetSchema(branch, `${at}.oneOf[${idx}]`));
  }
  if (schema.type !== undefined) {
    if (typeof schema.type !== 'string' || !ALLOWED_SCHEMA_TYPES.has(schema.type)) {
      throw new TypeError(`${at}.type: must be a single supported type string`);
    }
  }
  if (schema.properties !== undefined) {
    if (schema.type !== 'object' || !isPlainObject(schema.properties)) {
      throw new TypeError(`${at}.properties: requires type "object" and plain object map`);
    }
    for (const [prop, child] of Object.entries(schema.properties)) {
      assertSupportedSubsetSchema(child, `${at}.properties.${prop}`);
    }
  }
  if (schema.required !== undefined) {
    if (!Array.isArray(schema.required) || schema.required.some((k) => typeof k !== 'string' || !Object.hasOwn(schema.properties ?? {}, k))) {
      throw new TypeError(`${at}.required: entries must be strings declared in properties`);
    }
  }
  if (schema.additionalProperties !== undefined) {
    if (schema.type !== 'object' || typeof schema.additionalProperties !== 'boolean') {
      throw new TypeError(`${at}.additionalProperties: requires type "object" and boolean value`);
    }
  }
  if (schema.items !== undefined) {
    if (schema.type !== 'array') {
      throw new TypeError(`${at}.items: requires type "array"`);
    }
    assertSupportedSubsetSchema(schema.items, `${at}.items`);
  }
  if (schema.enum !== undefined) {
    if (!Array.isArray(schema.enum) || schema.enum.length === 0) {
      throw new TypeError(`${at}.enum: must be a non-empty array`);
    }
    for (const item of schema.enum) {
      if (schema.type !== undefined && !scalarMatchesType(item, schema.type)) {
        throw new TypeError(`${at}.enum: item ${JSON.stringify(item)} does not match type ${schema.type}`);
      }
    }
  }
  if (schema.const !== undefined && schema.type !== undefined && !scalarMatchesType(schema.const, schema.type)) {
    throw new TypeError(`${at}.const: value does not match type ${schema.type}`);
  }
}

export function validateSupportedJsonSchemaValue(schema, value, at = 'value') {
  const violations = [];
  if (schema.oneOf !== undefined) {
    let matches = 0;
    for (const branch of schema.oneOf) {
      if (validateSupportedJsonSchemaValue(branch, value, at).length === 0) matches += 1;
    }
    if (matches !== 1) {
      violations.push(`${at}: expected exactly one oneOf branch to match, got ${matches}`);
      return violations;
    }
  }
  if (schema.type !== undefined) {
    if (!scalarMatchesType(value, schema.type)) {
      violations.push(`${at}: expected ${schema.type}, got ${scalarTypeOf(value)}`);
      return violations;
    }
  }
  if (schema.const !== undefined && !Object.is(value, schema.const)) {
    violations.push(`${at}: expected const ${JSON.stringify(schema.const)}`);
  }
  if (schema.enum !== undefined && !schema.enum.some((entry) => Object.is(entry, value))) {
    violations.push(`${at}: value ${JSON.stringify(value)} not in enum`);
  }
  if (schema.type === 'object') {
    if (!isPlainObject(value)) {
      violations.push(`${at}: expected plain object`);
      return violations;
    }
    const props = schema.properties ?? {};
    for (const reqKey of schema.required ?? []) {
      if (!Object.hasOwn(value, reqKey)) {
        violations.push(`${at}: missing required property "${reqKey}"`);
      }
    }
    for (const [k, v] of Object.entries(value)) {
      if (Object.hasOwn(props, k)) {
        violations.push(...validateSupportedJsonSchemaValue(props[k], v, `${at}.${k}`));
      } else if (schema.additionalProperties === false) {
        violations.push(`${at}: unexpected property "${k}"`);
      }
    }
  }
  if (schema.type === 'array' && schema.items !== undefined) {
    value.forEach((item, idx) => {
      violations.push(...validateSupportedJsonSchemaValue(schema.items, item, `${at}[${idx}]`));
    });
  }
  return violations;
}

function assertAllowedKeys(args, allowedKeys, toolName) {
  if (!isPlainObject(args)) {
    throw new TypeError(`${toolName} args must be a plain object`);
  }
  for (const key of Object.keys(args)) {
    if (!allowedKeys.has(key)) {
      throw new TypeError(`${toolName}: unexpected argument "${key}"`);
    }
  }
}

function assertNonEmptyString(value, field, toolName) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new TypeError(`${toolName}: "${field}" must be a non-empty string`);
  }
  return value.trim();
}

function assertOptionalNonNegativeInt(value, field, toolName) {
  if (value === undefined) return undefined;
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`${toolName}: "${field}" must be a non-negative integer`);
  }
  return value;
}

function assertOptionalNonEmptyStringArray(value, field, toolName) {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.length === 0) {
    throw new TypeError(`${toolName}: "${field}" must be a non-empty array of strings`);
  }
  const out = [];
  for (const item of value) {
    if (typeof item !== 'string' || item.trim().length === 0) {
      throw new TypeError(`${toolName}: "${field}" elements must be non-empty strings`);
    }
    out.push(item.trim());
  }
  return [...new Set(out)];
}

const SEARCH_ALLOWED_KEYS = new Set([
  'query',
  'top_k',
  'max_summary_bytes',
  'max_total_bytes',
  'verify_citations',
  'repo_ids',
  'scopes',
  'kinds',
]);

export function validateMemorySearchArgs(args) {
  assertAllowedKeys(args, SEARCH_ALLOWED_KEYS, TOOL_NAMES.search);
  const query = assertNonEmptyString(args.query, 'query', TOOL_NAMES.search);
  const top_k = assertOptionalNonNegativeInt(args.top_k, 'top_k', TOOL_NAMES.search);
  const max_summary_bytes = assertOptionalNonNegativeInt(args.max_summary_bytes, 'max_summary_bytes', TOOL_NAMES.search);
  const max_total_bytes = assertOptionalNonNegativeInt(args.max_total_bytes, 'max_total_bytes', TOOL_NAMES.search);
  if (args.verify_citations !== undefined && typeof args.verify_citations !== 'boolean') {
    throw new TypeError(`${TOOL_NAMES.search}: "verify_citations" must be a boolean`);
  }
  return {
    query,
    top_k,
    max_summary_bytes,
    max_total_bytes,
    verify_citations: args.verify_citations,
    repo_ids: assertOptionalNonEmptyStringArray(args.repo_ids, 'repo_ids', TOOL_NAMES.search),
    scopes: assertOptionalNonEmptyStringArray(args.scopes, 'scopes', TOOL_NAMES.search),
    kinds: assertOptionalNonEmptyStringArray(args.kinds, 'kinds', TOOL_NAMES.search),
  };
}

const EXPAND_ALLOWED_KEYS = new Set(['memory_id', 'max_bytes']);

export function validateMemoryExpandUnitArgs(args) {
  assertAllowedKeys(args, EXPAND_ALLOWED_KEYS, TOOL_NAMES.expandUnit);
  return {
    memory_id: assertNonEmptyString(args.memory_id, 'memory_id', TOOL_NAMES.expandUnit),
    max_bytes: assertOptionalNonNegativeInt(args.max_bytes, 'max_bytes', TOOL_NAMES.expandUnit),
  };
}

const READ_SOURCE_ALLOWED_KEYS = new Set(['pointer_id', 'memory_id', 'max_bytes']);

export const MEMORY_PROPOSE_PARAMETERS_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['change_kind', 'title', 'content'],
  properties: {
    change_kind: { type: 'string', enum: ['create', 'supersede'], description: 'Proposal change type.' },
    title: { type: 'string', description: 'Non-empty concise unit title.' },
    content: { type: 'string', description: 'Non-empty proposed memory unit body.' },
    kind: { type: 'string', enum: ['fact', 'preference', 'decision', 'episode', 'skill', 'reflection'] },
    certainty: { type: 'string', enum: ['certain', 'probable', 'possible', 'speculative'] },
    repo_id: { type: 'string', description: 'Target repository ID (optional when uniquely inferred).' },
    scope: { type: 'string', description: 'Target repository scope (optional when uniquely inferred).' },
    target_memory_ids: {
      type: 'array',
      items: { type: 'string' },
      description: 'Required for supersede; forbidden for create (mru_* IDs).',
    },
    supersedes: {
      type: 'array',
      items: { type: 'string' },
      description: 'Required for supersede; forbidden for create (mru_* IDs).',
    },
    contradicts: {
      type: 'array',
      items: { type: 'string' },
      description: 'Optional authorized conflicting unit IDs (mru_* IDs).',
    },
    source_pointer_id: {
      type: 'string',
      description: 'Existing verified strong source pointer ID (mutually exclusive with source_session_id/source_seq).',
    },
    source_session_id: {
      type: 'string',
      description: 'Captured session ID for an unsealed/uncommitted event (must be paired with source_seq).',
    },
    source_seq: {
      type: 'integer',
      description: 'Captured event sequence number (must be paired with source_session_id).',
    },
    rationale: {
      type: 'string',
      description: 'Optional short rationale for the maintainer reviewer.',
    },
  },
};

export const MEMORY_PROPOSE_OUTPUT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: [
    'schema_version',
    'status',
    'proposal_id',
    'idempotency_key',
    'replayed',
    'repo_id',
    'scope',
    'change_kind',
    'evidence_mode',
    'base_repo_commit',
    'base_memory_revision',
    'forest_revision',
    'index_stale',
    'degraded',
  ],
  properties: {
    schema_version: { type: 'integer', const: 1 },
    status: {
      type: 'string',
      enum: ['pending', 'applied', 'rejected', 'blocked', 'denied', 'invalid_target', 'unverified_evidence', 'queue_full'],
    },
    proposal_id: nullable({ type: 'string' }),
    idempotency_key: nullable({ type: 'string' }),
    replayed: { type: 'boolean' },
    repo_id: nullable({ type: 'string' }),
    scope: nullable({ type: 'string' }),
    change_kind: { type: 'string', enum: ['create', 'supersede'] },
    evidence_mode: { oneOf: [{ type: 'string', enum: ['pointer', 'captured_event'] }, { type: 'null' }] },
    base_repo_commit: nullable({ type: 'string' }),
    base_memory_revision: nullable({ type: 'string' }),
    forest_revision: nullable({ type: 'string' }),
    index_stale: { type: 'boolean' },
    degraded: { type: 'array', items: { type: 'string' } },
  },
};

const MRU_ID_RE = /^mru_[0-9A-HJKMNP-TV-Z]{26}$/;
const PTR_ID_RE = /^ptr_[0-9A-HJKMNP-TV-Z]{26}$/;

const PROPOSE_ALLOWED_KEYS = new Set([
  'change_kind',
  'title',
  'content',
  'kind',
  'certainty',
  'repo_id',
  'scope',
  'target_memory_ids',
  'supersedes',
  'contradicts',
  'source_pointer_id',
  'source_session_id',
  'source_seq',
  'rationale',
]);

function assertOptionalIdArray(value, field, pattern, toolName) {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    throw new TypeError(`${toolName}: "${field}" must be an array of strings`);
  }
  const out = [];
  for (const item of value) {
    if (typeof item !== 'string' || !pattern.test(item)) {
      throw new TypeError(`${toolName}: "${field}" elements must match ${pattern}`);
    }
    out.push(item);
  }
  return [...new Set(out)];
}

export function validateMemoryProposeArgs(args) {
  assertAllowedKeys(args, PROPOSE_ALLOWED_KEYS, TOOL_NAMES.propose);
  if (args.change_kind !== 'create' && args.change_kind !== 'supersede') {
    throw new TypeError(`${TOOL_NAMES.propose}: "change_kind" must be "create" or "supersede"`);
  }
  const title = assertNonEmptyString(args.title, 'title', TOOL_NAMES.propose);
  if (Buffer.byteLength(title, 'utf8') > 256) {
    throw new TypeError(`${TOOL_NAMES.propose}: "title" exceeds 256 UTF-8 bytes`);
  }
  const content = assertNonEmptyString(args.content, 'content', TOOL_NAMES.propose);
  const kind = args.kind ?? 'fact';
  if (!['fact', 'preference', 'decision', 'episode', 'skill', 'reflection'].includes(kind)) {
    throw new TypeError(`${TOOL_NAMES.propose}: unsupported "kind"`);
  }
  const certainty = args.certainty ?? 'certain';
  if (!['certain', 'probable', 'possible', 'speculative'].includes(certainty)) {
    throw new TypeError(`${TOOL_NAMES.propose}: unsupported "certainty"`);
  }
  const repo_id = args.repo_id === undefined ? null : assertNonEmptyString(args.repo_id, 'repo_id', TOOL_NAMES.propose);
  const scope = args.scope === undefined ? null : assertNonEmptyString(args.scope, 'scope', TOOL_NAMES.propose);
  const target_memory_ids = assertOptionalIdArray(args.target_memory_ids, 'target_memory_ids', MRU_ID_RE, TOOL_NAMES.propose);
  const supersedes = assertOptionalIdArray(args.supersedes, 'supersedes', MRU_ID_RE, TOOL_NAMES.propose);
  const contradicts = assertOptionalIdArray(args.contradicts, 'contradicts', MRU_ID_RE, TOOL_NAMES.propose);
  if (target_memory_ids.length > 32 || supersedes.length > 32 || contradicts.length > 32) {
    throw new TypeError(`${TOOL_NAMES.propose}: target_memory_ids, supersedes, and contradicts must each contain at most 32 IDs`);
  }

  if (args.change_kind === 'create' && (target_memory_ids.length > 0 || supersedes.length > 0)) {
    throw new TypeError(`${TOOL_NAMES.propose}: "create" forbids target_memory_ids and supersedes`);
  }
  if (args.change_kind === 'supersede' && (target_memory_ids.length === 0 || supersedes.length === 0)) {
    throw new TypeError(`${TOOL_NAMES.propose}: "supersede" requires non-empty target_memory_ids and supersedes`);
  }
  if (supersedes.some((id) => contradicts.includes(id))) {
    throw new TypeError(`${TOOL_NAMES.propose}: supersedes and contradicts cannot intersect`);
  }

  const hasPointer = args.source_pointer_id !== undefined;
  const hasSession = args.source_session_id !== undefined;
  const hasSeq = args.source_seq !== undefined;
  if (hasPointer && (hasSession || hasSeq)) {
    throw new TypeError(`${TOOL_NAMES.propose}: source_pointer_id cannot be combined with source_session_id/source_seq`);
  }
  if (!hasPointer && !(hasSession && hasSeq)) {
    throw new TypeError(`${TOOL_NAMES.propose}: provide either source_pointer_id or both source_session_id and source_seq`);
  }

  let source_pointer_id = null;
  let source_session_id = null;
  let source_seq = null;
  if (hasPointer) {
    source_pointer_id = assertNonEmptyString(args.source_pointer_id, 'source_pointer_id', TOOL_NAMES.propose);
    if (!PTR_ID_RE.test(source_pointer_id)) {
      throw new TypeError(`${TOOL_NAMES.propose}: "source_pointer_id" must match ${PTR_ID_RE}`);
    }
  } else {
    source_session_id = assertNonEmptyString(args.source_session_id, 'source_session_id', TOOL_NAMES.propose);
    source_seq = assertOptionalNonNegativeInt(args.source_seq, 'source_seq', TOOL_NAMES.propose);
  }
  const rationale = args.rationale === undefined ? null : assertNonEmptyString(args.rationale, 'rationale', TOOL_NAMES.propose);
  if (rationale !== null && Buffer.byteLength(rationale, 'utf8') > 1024) {
    throw new TypeError(`${TOOL_NAMES.propose}: "rationale" exceeds 1024 UTF-8 bytes`);
  }

  return {
    change_kind: args.change_kind,
    title,
    content,
    kind,
    certainty,
    repo_id,
    scope,
    target_memory_ids,
    supersedes,
    contradicts,
    evidence_mode: hasPointer ? 'pointer' : 'captured_event',
    source_pointer_id,
    source_session_id,
    source_seq,
    rationale,
  };
}

export function validateMemoryReadSourceArgs(args) {
  assertAllowedKeys(args, READ_SOURCE_ALLOWED_KEYS, TOOL_NAMES.readSource);
  return {
    pointer_id: assertNonEmptyString(args.pointer_id, 'pointer_id', TOOL_NAMES.readSource),
    memory_id: args.memory_id === undefined
      ? undefined
      : assertNonEmptyString(args.memory_id, 'memory_id', TOOL_NAMES.readSource),
    max_bytes: assertOptionalNonNegativeInt(args.max_bytes, 'max_bytes', TOOL_NAMES.readSource),
  };
}
