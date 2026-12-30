/**
 * Superior-style normalized failure fingerprinting, heuristic secret redaction,
 * field-level sanitization, and exact-call canonicalization.
 *
 * Keeps exact-call keying aligned with `@deepseek-ai/dsh-repeat-tool-reminder`
 * (deep key-sort + JSON.stringify) so R1' can stay strictly orthogonal and avoid
 * double reminders when the model repeats identical arguments.
 *
 * Zero external dependencies (`node:crypto` only).
 */

import { createHash } from 'node:crypto';

/**
 * Ensure a value is converted to well-formed UTF-16 string.
 */
function toWellFormedText(value) {
  const str = String(value ?? '');
  return typeof str.toWellFormed === 'function' ? str.toWellFormed() : str;
}

/**
 * Truncate text by full Unicode code points so UTF-16 surrogate pairs are never split.
 * Guarantees `out.length <= maxUtf16Len` and well-formed UTF-16 output.
 */
export function truncateCodePoints(text, maxUtf16Len) {
  const str = toWellFormedText(text);
  if (!Number.isInteger(maxUtf16Len) || maxUtf16Len <= 0) return '';
  if (str.length <= maxUtf16Len) return str;

  const ellipsis = '…';
  if (maxUtf16Len <= ellipsis.length) {
    let tiny = '';
    for (const ch of str) {
      if (tiny.length + ch.length > maxUtf16Len) break;
      tiny += ch;
    }
    return tiny;
  }

  const budget = maxUtf16Len - ellipsis.length;
  let out = '';
  for (const ch of str) {
    if (out.length + ch.length > budget) break;
    out += ch;
  }
  return `${out}${ellipsis}`;
}

/**
 * Deep key-sort of JSON-compatible values with cycle protection.
 */
export function sortJsonValue(value, seen = new WeakSet()) {
  if (value === null || value === undefined) return value;
  const t = typeof value;
  if (t === 'bigint') return value.toString();
  if (t !== 'object') return value;

  if (seen.has(value)) return '[Circular]';
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => sortJsonValue(item, seen));
    }
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      sorted[key] = sortJsonValue(value[key], seen);
    }
    return sorted;
  } finally {
    seen.delete(value);
  }
}

/**
 * Canonical string representation of tool arguments.
 * Falls back safely for non-serializable inputs without throwing.
 */
export function canonicalizeArgs(argsValue) {
  try {
    const normalized = sortJsonValue(argsValue);
    const serialized = JSON.stringify(normalized);
    return serialized === undefined ? 'undefined' : serialized;
  } catch {
    try {
      return String(argsValue);
    } catch {
      return '[Unserializable]';
    }
  }
}

/**
 * Exact `(toolName, canonicalArgs)` key matching `dsh-repeat-tool-reminder`.
 */
export function computeExactCallKey(toolName, argsValue) {
  return JSON.stringify([String(toolName), canonicalizeArgs(argsValue)]);
}

const SECRET_AUTH_HEADER_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi;
const SECRET_JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const SECRET_PREFIX_RE = /\b(?:sk|pk|rk|pat|ghp|gho|ghu|ghs|ghr|glpat|xox[baprs]|AIza|AKIA|ASIA)[-_A-Za-z0-9]{8,}\b/g;
const SECRET_ASSIGN_RE = /\b((?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|secret[_-]?key|private[_-]?key|client[_-]?secret|session[_-]?token|password|passwd|pwd|secret|token|authorization)\s*[:=]\s*)(?:['"]?)([^\s'",;)}\]]{4,})(?:['"]?)/gi;
const SECRET_SPACE_KV_RE = /(\b(?:api[_-]?key|secret|token|password|credential|key)\s+)([A-Za-z0-9._~+/=-]{6,})/gi;
const ALL_CAPS_ENUM_RE = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/;
const SECRET_DIGIT_WORD_RE = /\b(?=[A-Za-z0-9_-]*\d)(?:[A-Za-z0-9_-]*[-_])?(?:secret|token|apikey|api[-_]key|passwd|password|private[-_]key|access[-_]key)(?:[-_][A-Za-z0-9_-]*)?\b/gi;
const SECRET_HIGH_ENTROPY_RE = /\b(?=[A-Za-z0-9_+/=-]*[A-Z])(?=[A-Za-z0-9_+/=-]*[a-z])(?=[A-Za-z0-9_+/=-]*\d)[A-Za-z0-9_+/=-]{24,}\b/g;
// Strict deterministic memoryBridge ID shapes: lowercase hex (12-64) or uppercase ULID-like (20-32).
// Mixed-case or base64 (`+/=`) secrets carrying a matching prefix (e.g. `cap_<base64>`) are NOT exempted.
const MEMORY_BRIDGE_ID_RE = /^(?:ptr|mru|fp|for|idx|cap|seg|ast)_(?:[0-9a-f]{12,64}|[0-9A-Z]{20,32})$/;

/**
 * Best-effort deterministic heuristic secret redaction executed before
 * error normalization, truncation, and before any text can enter model-visible
 * notices or trace metadata.
 *
 * Exempts all-uppercase underscore-separated enum/error codes (e.g. `E_PIN_MISMATCH`,
 * `VIVADO_TIMING_ERR`) and ordinary identifiers (e.g. `primary_key_401`, `monkey_2`).
 * Requires digits for space-separated key/value redaction to avoid colliding phrases
 * like `key my-secret-value` vs `key my-other-value`.
 * Note: heuristic redaction is defense-in-depth, not a formal DLP guarantee.
 */
export function redactSecrets(rawText) {
  if (rawText === null || rawText === undefined) return '';
  let text = String(rawText);
  if (text.length === 0) return '';
  text = text.replace(SECRET_AUTH_HEADER_RE, '$1 <REDACTED>');
  text = text.replace(SECRET_JWT_RE, '<REDACTED>');
  text = text.replace(SECRET_PREFIX_RE, '<REDACTED>');
  text = text.replace(SECRET_ASSIGN_RE, '$1<REDACTED>');
  text = text.replace(SECRET_SPACE_KV_RE, (match, prefix, val) => {
    if (ALL_CAPS_ENUM_RE.test(val)) return match;
    if (/\d/.test(val)) {
      return `${prefix}<REDACTED>`;
    }
    return match;
  });
  text = text.replace(SECRET_DIGIT_WORD_RE, '<REDACTED>');
  text = text.replace(SECRET_HIGH_ENTROPY_RE, (m) => (MEMORY_BRIDGE_ID_RE.test(m) ? m : '<REDACTED>'));
  return text;
}

// Strict allowlist: printable ASCII + common CJK + punctuation (`…`, `×`).
// Collapses all ASCII/C1 controls (including U+0085 NEL), Unicode line/paragraph
// separators (U+2028, U+2029), BOM (U+FEFF), zero-width/bidi controls, etc.
const FIELD_DISALLOWED_RE = /[^\u0020-\u007E\u4E00-\u9FFF\u3001-\u303F\uFF01-\uFF5E\u2026\u00D7]+/gu;
const PARTIAL_REDACTED_TAIL_RE = /<R(?:E(?:D(?:A(?:C(?:T(?:E(?:D)?)?)?)?)?)?)?…$/i;

/**
 * Sanitize untrusted structured fields (`code`, `name`, `subtype`, `toolName`, `fpId`)
 * using a strict allowlist before embedding in notice headers, summaries, or trace records:
 * 1. Convert to well-formed UTF-16 string; replace any non-allowlisted char with a space.
 * 2. Run heuristic secret redaction BEFORE length truncation.
 * 3. Truncate by full Unicode code points to `maxChars` (default 64) and strip any
 *    half-cut `<REDACT…` placeholder tail.
 */
export function sanitizeField(raw, maxChars = 64) {
  if (raw === null || raw === undefined) return null;
  const flattened = toWellFormedText(raw).replace(FIELD_DISALLOWED_RE, ' ').replace(/\s+/g, ' ').trim();
  if (flattened.length === 0) return null;
  const redacted = redactSecrets(flattened);
  const truncated = truncateCodePoints(redacted, maxChars);
  return truncated.replace(PARTIAL_REDACTED_TAIL_RE, '…');
}

const ISO_TS_RE = /\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:z|[+-]\d{2}:?\d{2})?\b/g;
const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g;
const URL_RE = /https?:\/\/[^\s'"<>]+/g;
const WIN_PATH_RE = /\b[a-z]:[\\/][^\s:'"<>|]+/g;
const POSIX_PATH_RE = /(?<=^|[\s('"=:,])(?:\.{1,2}\/|\/)[^\s:'"<>|(),;]+/g;
const PATH_LINECOL_RE = /<PATH>(?::\d+)+/g;
const COL_NUM_RE = /\bcol(?:umn)?\s+\d+\b/g;
const LABEL_NUM_RE = /\b(line|port|pin|step|attempt|retry)\s+\d+\b/g;
const HEX_RE = /\b0x[0-9a-f]+\b/g;
const HASH_RE = /\b(?=[0-9a-f]*[0-9])(?=[0-9a-f]*[a-f])[0-9a-f]{7,64}\b/g;
const NUM_RE = /\b(?:\d{2,}(?:\.\d+)?|\d+\.\d+)\b/g;
const WS_RE = /\s+/g;

/**
 * Deterministic ordered normalization pipeline:
 * 1. Heuristic secret redaction BEFORE truncation (with a +256 char lookahead window
 *    so secrets crossing `maxInputChars` do not leak prefixes).
 * 2. Code-point-safe truncation to `maxInputChars` (stripping any half-cut `<REDACTED>` tail).
 * 3. Lowercase + strip volatile tokens (timestamps, UUIDs, URLs, Windows/POSIX paths,
 *    labeled line/col/port/pin/step/attempt/retry numbers, hex addresses, 7-64 char
 *    mixed hex hashes / `deadbeef`, and multi-digit/decimal numbers).
 *
 * Pure digit strings of any length fall into `<NUM>`.
 * Standalone single-digit integers (0-9) are preserved so e.g.
 * "expected 2 arguments, got 5" does not collide with "expected 3 arguments, got 7".
 */
export function normalizeErrorText(rawText, maxInputChars = 2048) {
  if (rawText === null || rawText === undefined) return '';
  const wellFormed = toWellFormedText(rawText);
  if (wellFormed.length === 0) return '';

  const cap = Number.isInteger(maxInputChars) && maxInputChars > 0 ? maxInputChars : 2048;
  const redactWindow = Math.min(wellFormed.length, cap + 256);
  let text = redactSecrets(wellFormed.slice(0, redactWindow));

  if (text.length > cap) {
    text = truncateCodePoints(text, cap);
    // Avoid leaving a partial `<REDACTED` fragment right before `…`.
    text = text.replace(/<R(?:E(?:D(?:A(?:C(?:T(?:E(?:D)?)?)?)?)?)?)?…$/i, '…');
  }

  text = text.replace(/\r\n/g, '\n').toLowerCase();
  text = text.replace(/<redacted>/g, '<REDACTED>');
  text = text.replace(ISO_TS_RE, '<TS>');
  text = text.replace(UUID_RE, '<UUID>');
  text = text.replace(URL_RE, '<URL>');
  text = text.replace(WIN_PATH_RE, '<PATH>');
  text = text.replace(POSIX_PATH_RE, '<PATH>');
  text = text.replace(PATH_LINECOL_RE, '<PATH>');
  text = text.replace(COL_NUM_RE, 'col <NUM>');
  text = text.replace(LABEL_NUM_RE, '$1 <NUM>');
  text = text.replace(HEX_RE, '<HEX>');
  text = text.replace(HASH_RE, '<HASH>');
  text = text.replace(NUM_RE, '<NUM>');
  text = text.replace(WS_RE, ' ').trim();
  return text;
}

/**
 * Compute normalized failure fingerprint for `(toolName, category, subtype, code, message)`.
 * Per DSH `ToolErrorInfo.reason` contract (`docs/subsystems/tools.md`), raw `reason`
 * is deliberately excluded from `normalizedText` so it never enters model-facing notices;
 * `subtype` participates in the fingerprint key so classification differences from `reason`
 * remain coarse-grained distinguishable.
 */
export function computeFailureFingerprint({ toolName, category, subtype, code, message }) {
  const normalizedText = normalizeErrorText(typeof message === 'string' ? message : '');
  const normalizedHash = createHash('sha256')
    .update(normalizedText, 'utf8')
    .digest('hex')
    .slice(0, 16);
  const fullTool = toWellFormedText(toolName ?? 'unknown').replace(FIELD_DISALLOWED_RE, ' ').replace(/\s+/g, ' ').trim();
  const toolHash = createHash('sha256')
    .update(redactSecrets(fullTool), 'utf8')
    .digest('hex')
    .slice(0, 12);
  const safeSubtype = sanitizeField(subtype, 64) ?? 'unknown';
  const safeCode = sanitizeField(code, 64)?.toUpperCase() ?? 'NO_CODE';
  const key = `${toolHash}|${String(category)}|${safeSubtype}|${safeCode}|${normalizedHash}`;
  const fingerprintId = `fp_${createHash('sha256').update(key, 'utf8').digest('hex').slice(0, 16)}`;
  return {
    key,
    fingerprintId,
    normalizedHash,
    normalizedText,
  };
}
