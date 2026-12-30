/**
 * Deterministic failure extractor and 4-class error classifier for R1'.
 *
 * Aligns with R0' live probe findings (`dsh-r0-seam-20261227-a1`):
 * - Live `tools/post-execute` / `tools/result` expose `result.error.info = { name, code, reason }`.
 * - Persisted session JSONL `tool/result` events flatten `ev.data.error` to `{ name, code, reason } | null`.
 * - Plain and custom non-HarnessError throws carry no `error.info`, so classification falls back
 *   from structured `code`/`name` to `message`/`reason` text parsing.
 *
 * Zero external dependencies, zero LLM calls, pure functions only.
 */

export const ERROR_CATEGORIES = Object.freeze({
  PERMANENT: 'permanent',
  AUTH_EXPIRED: 'auth_expired',
  PATTERN_REPEAT: 'pattern_repeat',
  RECOVERABLE_CONSTRAINT: 'recoverable_constraint',
  CANCELLED: 'cancelled',
  PRECHECK_GUARD: 'precheck_guard',
});

const CANCELLED_CODES = new Set([
  'ABORTED',
  'ABORTED_BEFORE_DISPATCH',
  'APPROVAL_CANCELLED',
]);

const AUTH_EXACT_CODE_RE = /^(?:E_?AUTH|UNAUTHENTICATED|TOKEN_EXPIRED|UNAUTHORIZED|HTTP_?401|ERR_AUTH|401)$/i;
const AUTH_PREFIX_CODE_RE = /^(?:AUTH_|E_AUTH_)/i;
const AUTH_NAME_RE = /^(?:Auth|Authentication|Unauthorized)Error$/i;
const AUTH_TEXT_RE = /\bhttp(?:\/\d(?:\.\d)?)?\s+401\b|\bstatus(?:\s+code)?\s*[:=]?\s*401\b|\b401\s+unauthorized\b|\bunauthorized\b|\bauthentication\s+(?:failed|required)\b|\b(?:token|api[\s_-]?key|credentials?|session|oauth|jwt)\b.{0,40}\b(?:expired|invalid|revoked|missing|unauthorized)\b|\b(?:expired|invalid|revoked)\b.{0,24}\b(?:token|api[\s_-]?key|credentials?|jwt)\b/i;
const AUTH_EXPIRED_HINT_RE = /token_expired|\bexpired\b|\brevoked\b/i;

const PERMANENT_EXACT_CODES = new Set([
  'APPROVAL_REJECTED',
  'APPROVAL_UNAVAILABLE',
  'UNKNOWN_TOOL',
  'TOOL_CONTEXT_UNAVAILABLE',
  'EACCES',
  'EPERM',
  'EROFS',
  'ERR_ACCESS_DENIED',
  'FORBIDDEN',
  'PERMISSION_DENIED',
  'SCOPE_DENIED',
  'READONLY_VIOLATION',
  'POLICY_DENIED',
  'E_FORBIDDEN_403',
  'HTTP_403',
  '403',
]);

const PERMANENT_PREFIX_CODE_RE = /^(?:E_?FORBIDDEN|E_?PERMISSION|E_?ACCESS|POLICY_DENIED|SCOPE_DENIED|READONLY|HTTP_?403)/i;

const PERMANENT_NAMES = new Set([
  'ApprovalError',
  'ToolNotFoundError',
  'ToolContextUnavailableError',
  'PolicyError',
  'PermissionError',
  'ForbiddenError',
]);

const PERMANENT_TEXT_RE = /\bhttp(?:\/\d(?:\.\d)?)?\s+403\b|\bstatus(?:\s+code)?\s*[:=]?\s*403\b|\b403\s+forbidden\b|\bforbidden\b|\bpermission\s+denied\b|\baccess\s+denied\b|\bEACCES\b|\bEPERM\b|\bEROFS\b|\bpolicy[\s_-]?denied\b|\bscope[\s_-]?denied\b|\bnot\s+authorized\b|\bread[\s-]?only\b.{0,30}\b(?:file\s*system|fs|mode|policy|mount|store|repo|violation)\b|\boutside\s+(?:(?:the\s+)?(?:allowed|permitted|workspace)\s+)+(?:scope|root|path)\b|\bunknown\s+tool\b|\btool\s+not\s+found\b|\bno\s+such\s+tool\b/i;

const TIMEOUT_TEXT_RE = /\bETIMEDOUT\b|\btimed\s*out\b/i;
const NOT_FOUND_TEXT_RE = /\bENOENT\b|\bnot\s+found\b/i;

function nonEmptyString(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function isPlainRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Extract concatenated text from DSH `ContentBlock[]`.
 * Non-array inputs or non-text blocks contribute nothing.
 */
export function extractTextFromBlocks(blocks) {
  if (!Array.isArray(blocks)) return '';
  let out = '';
  for (const block of blocks) {
    if (block && typeof block === 'object' && block.type === 'text' && typeof block.text === 'string') {
      out += block.text;
    }
  }
  return out;
}

/**
 * Extract normalized failure metadata from either:
 * 1. Live `ToolExecutionResult` (`isError: true`, `error: { message, info?: { name, code, reason } }`)
 * 2. Persisted session `tool/result` event data (`message: { isError: true, content }`, `error: { name, code, reason } | null`)
 *
 * Returns `null` unless `isError === true` strictly.
 */
export function extractFailureInfo(input) {
  if (!isPlainRecord(input)) return null;

  // Shape 1: Live ToolExecutionResult
  if (input.isError === true) {
    const errorObj = isPlainRecord(input.error) ? input.error : null;
    const rawMessage = nonEmptyString(errorObj?.message);
    const contentText = nonEmptyString(extractTextFromBlocks(input.content));
    const message = rawMessage ?? contentText ?? '';

    const infoObj = isPlainRecord(errorObj?.info) ? errorObj.info : null;
    const name = nonEmptyString(infoObj?.name);
    const code = nonEmptyString(infoObj?.code);
    const reason = nonEmptyString(infoObj?.reason);
    const infoPresent = name !== null || code !== null || reason !== null;

    return {
      message,
      code,
      name,
      reason,
      infoPresent,
      sourceLayer: 'live',
    };
  }

  // Shape 2: Persisted session `tool/result` event payload
  if (isPlainRecord(input.message) && input.message.isError === true) {
    const errorObj = isPlainRecord(input.error) ? input.error : null;
    const name = nonEmptyString(errorObj?.name);
    const code = nonEmptyString(errorObj?.code);
    const reason = nonEmptyString(errorObj?.reason);
    const infoPresent = name !== null || code !== null || reason !== null;

    const contentText = nonEmptyString(extractTextFromBlocks(input.message.content));
    const message = contentText ?? reason ?? '';

    return {
      message,
      code,
      name,
      reason,
      infoPresent,
      sourceLayer: 'persisted',
    };
  }

  return null;
}

function classifyPermanentSubtype({ codeUpper, name, text }) {
  if (codeUpper === 'APPROVAL_REJECTED' || codeUpper === 'APPROVAL_UNAVAILABLE' || name === 'ApprovalError') {
    return 'approval_rejected';
  }
  if (
    codeUpper === 'UNKNOWN_TOOL'
    || name === 'ToolNotFoundError'
    || /\bunknown\s+tool\b|\btool\s+not\s+found\b|\bno\s+such\s+tool\b/i.test(text)
  ) {
    return 'unknown_tool';
  }
  if (codeUpper === 'TOOL_CONTEXT_UNAVAILABLE' || name === 'ToolContextUnavailableError') {
    return 'context_unavailable';
  }
  if (
    codeUpper === 'EROFS'
    || codeUpper.startsWith('READONLY')
    || /\bread[\s-]?only\b/i.test(text)
    || /\bEROFS\b/.test(text)
  ) {
    return 'readonly_violation';
  }
  if (
    codeUpper === 'POLICY_DENIED'
    || codeUpper === 'SCOPE_DENIED'
    || codeUpper === 'E_FORBIDDEN_403'
    || codeUpper === 'FORBIDDEN'
    || codeUpper === 'HTTP_403'
    || codeUpper === 'HTTP403'
    || codeUpper === '403'
    || /^E_?FORBIDDEN/.test(codeUpper)
    || /^POLICY_DENIED/.test(codeUpper)
    || /^SCOPE_DENIED/.test(codeUpper)
    || name === 'PolicyError'
    || name === 'ForbiddenError'
    || /\bhttp(?:\/\d(?:\.\d)?)?\s+403\b|\bstatus(?:\s+code)?\s*[:=]?\s*403\b|\b403\s+forbidden\b|\bforbidden\b|\bpolicy[\s_-]?denied\b|\bscope[\s_-]?denied\b|\boutside\s+(?:(?:the\s+)?(?:allowed|permitted|workspace)\s+)+(?:scope|root|path)\b/i.test(text)
  ) {
    return 'policy_forbidden';
  }
  return 'permission_denied';
}

/**
 * Deterministically classify a failed tool outcome.
 * Priority: `cancelled` > `auth_expired` > `permanent` > `recoverable_constraint`.
 * Returns `null` when the input is not a strict `isError === true` failure.
 */
export function classifyFailure(input) {
  const info = extractFailureInfo(input);
  if (!info) return null;

  const { message, code, name, reason, infoPresent, sourceLayer } = info;
  const codeUpper = code ? code.toUpperCase() : '';
  const combinedText = reason ? `${message} ${reason}` : message;

  // 0. Class B pre-execute constraint guard deny (silently ignored in post-execute).
  if (
    codeUpper === 'MEMORY_CONSTRAINT_PRECHECK'
    || codeUpper === 'MEMORY_CONSTRAINT_EXHAUSTED'
    || codeUpper === 'MEMORY_CONSTRAINT_INTERNAL_ERROR'
    || codeUpper === 'MEMORY_CONSTRAINT_INDETERMINATE'
    || name === 'MemoryConstraintGuardError'
    || name === 'MemoryConstraintExhaustedError'
    || name === 'MemoryConstraintInternalError'
    || name === 'MemoryConstraintIndeterminateError'
  ) {
    return {
      category: ERROR_CATEGORIES.PRECHECK_GUARD,
      subtype: codeUpper === 'MEMORY_CONSTRAINT_EXHAUSTED'
        ? 'class_b_exhausted'
        : (codeUpper === 'MEMORY_CONSTRAINT_INTERNAL_ERROR'
          ? 'class_b_internal_error'
          : (codeUpper === 'MEMORY_CONSTRAINT_INDETERMINATE' ? 'class_b_indeterminate' : 'class_b_precheck')),
      code,
      name,
      reason,
      message,
      infoPresent,
      matchedBy: (
        codeUpper === 'MEMORY_CONSTRAINT_PRECHECK'
        || codeUpper === 'MEMORY_CONSTRAINT_EXHAUSTED'
        || codeUpper === 'MEMORY_CONSTRAINT_INTERNAL_ERROR'
        || codeUpper === 'MEMORY_CONSTRAINT_INDETERMINATE'
      ) ? 'code' : 'name',
      sourceLayer,
    };
  }

  // 1. Caller cancellation (silently ignored, never counted or injected).
  if (CANCELLED_CODES.has(codeUpper) || name === 'AbortError') {
    return {
      category: ERROR_CATEGORIES.CANCELLED,
      subtype: 'caller_cancelled',
      code,
      name,
      reason,
      message,
      infoPresent,
      matchedBy: CANCELLED_CODES.has(codeUpper) ? 'code' : 'name',
      sourceLayer,
    };
  }

  // 2. Authentication / credential expiry (checked before `permanent` so
  //    "401 Unauthorized: access denied" is not misclassified as `permanent`).
  const authByCode = codeUpper.length > 0 && (AUTH_EXACT_CODE_RE.test(codeUpper) || AUTH_PREFIX_CODE_RE.test(codeUpper));
  const authByName = name !== null && AUTH_NAME_RE.test(name);
  const authByText = !authByCode && !authByName && AUTH_TEXT_RE.test(combinedText);
  if (authByCode || authByName || authByText) {
    const subtype = AUTH_EXPIRED_HINT_RE.test(`${codeUpper} ${combinedText}`)
      ? 'token_expired'
      : 'auth_unauthorized';
    return {
      category: ERROR_CATEGORIES.AUTH_EXPIRED,
      subtype,
      code,
      name,
      reason,
      message,
      infoPresent,
      matchedBy: authByCode ? 'code' : authByName ? 'name' : 'message',
      sourceLayer,
    };
  }

  // 3. Permanent restriction / policy / permission / unknown-tool failure.
  //    Note: ENOENT / "file not found" intentionally does NOT match here.
  const permByCode = codeUpper.length > 0 && (PERMANENT_EXACT_CODES.has(codeUpper) || PERMANENT_PREFIX_CODE_RE.test(codeUpper));
  const permByName = name !== null && PERMANENT_NAMES.has(name);
  const permByText = !permByCode && !permByName && PERMANENT_TEXT_RE.test(combinedText);
  if (permByCode || permByName || permByText) {
    return {
      category: ERROR_CATEGORIES.PERMANENT,
      subtype: classifyPermanentSubtype({ codeUpper, name, text: combinedText }),
      code,
      name,
      reason,
      message,
      infoPresent,
      matchedBy: permByCode ? 'code' : permByName ? 'name' : 'message',
      sourceLayer,
    };
  }

  // 4. Default recoverable constraint / input / timeout / not-found failure.
  let subtype = 'constraint_or_input';
  let matchedBy = 'fallback';
  if (codeUpper === 'TOOL_TIMEOUT' || codeUpper === 'ETIMEDOUT' || TIMEOUT_TEXT_RE.test(combinedText)) {
    subtype = 'timeout';
    matchedBy = (codeUpper === 'TOOL_TIMEOUT' || codeUpper === 'ETIMEDOUT') ? 'code' : 'message';
  } else if (codeUpper === 'ENOENT' || NOT_FOUND_TEXT_RE.test(combinedText)) {
    subtype = 'not_found';
    matchedBy = codeUpper === 'ENOENT' ? 'code' : 'message';
  }

  return {
    category: ERROR_CATEGORIES.RECOVERABLE_CONSTRAINT,
    subtype,
    code,
    name,
    reason,
    message,
    infoPresent,
    matchedBy,
    sourceLayer,
  };
}
