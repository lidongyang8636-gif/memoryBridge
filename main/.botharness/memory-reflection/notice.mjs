/**
 * DSH `PostToolDecision.additionalContexts` notice builder for R1' + R2'.
 *
 * Uses load-bearing `source: { kind: 'plugin:memory-reflection', form: 'notice', summary }`
 * matching `@deepseek-ai/dsh-llm` `ContextFormed` contract (`CONTEXT_SUMMARY_MAX_CHARS = 120`).
 *
 * Integrity invariants:
 * - Every header/constraint field passes through allowlist `sanitizeField(...)`.
 * - Two-stage truncation guarantees the single trailing `Action:` line survives intact.
 * - For `constraint_hint` and Class B `precheck`, a constraint is ONLY emitted when its
 *   COMPLETE prefix (including `ptr=<pointer_id>`) AND at least `MIN_CONSTRAINT_BODY_BYTES`
 *   of body fit inside the remaining budget — otherwise returns `null` (never emits a
 *   hollow or `ptr`-less hint).
 */

import { sanitizeField, truncateCodePoints } from './fingerprint.mjs';

export { truncateCodePoints };

export const REFLECTION_SOURCE_KIND = 'plugin:memory-reflection';
export const REPEAT_REMINDER_SOURCE_KIND = 'repeat-tool-reminder';
export const CONTEXT_SUMMARY_MAX_CHARS = 120;

const ALLOWED_EMIT_KINDS = new Set(['permanent', 'auth_expired', 'pattern_repeat', 'constraint_hint']);
const MAX_NORM_SUMMARY_CHARS = 160;
const MIN_NORMALIZED_LINE_BYTES = 24;
const MIN_CONSTRAINT_BODY_BYTES = 16;
const TRUNCATION_MARKER = ' …[truncated]';
const ALL_LINE_AND_CONTROL_RE = /[\u0000-\u001F\u007F-\u009F\u2028\u2029\uFEFF\u200B-\u200F\u202A-\u202E\u2060-\u206F]+/g;
const UNICODE_LINE_BREAK_RE = /[\r\n\u0085\u2028\u2029]/;

function toWellFormedText(value) {
  const str = String(value ?? '');
  return typeof str.toWellFormed === 'function' ? str.toWellFormed() : str;
}

/**
 * Collapse whitespace/control/Unicode line separators and cap a `notice` summary
 * to `CONTEXT_SUMMARY_MAX_CHARS` without splitting surrogate pairs.
 */
export function boundContextSummary(summary) {
  const collapsed = toWellFormedText(summary).replace(ALL_LINE_AND_CONTROL_RE, ' ').replace(/\s+/g, ' ').trim();
  return truncateCodePoints(collapsed, CONTEXT_SUMMARY_MAX_CHARS);
}

/**
 * Detect whether downstream `additionalContexts` already carries an official
 * `repeat-tool-reminder` notice. (Defensive fallback: per R0', upstream
 * `repeat-tool-reminder` runs above patched plugins in `tools/post-execute`.)
 */
export function hasDownstreamRepeatReminder(additionalContexts) {
  if (!Array.isArray(additionalContexts)) return false;
  return additionalContexts.some((msg) => msg?.source?.kind === REPEAT_REMINDER_SOURCE_KIND);
}

/**
 * Truncate text to at most `maxBytes` UTF-8 bytes without splitting multi-byte
 * characters or surrogate pairs. Appends `…` when truncation occurs.
 */
export function truncateUtf8(text, maxBytes) {
  const str = toWellFormedText(text);
  if (!Number.isInteger(maxBytes) || maxBytes <= 0) return '';
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return str;

  const ellipsis = '…';
  const ellipsisBytes = Buffer.byteLength(ellipsis, 'utf8'); // 3
  if (maxBytes <= ellipsisBytes) {
    let tiny = '';
    for (const ch of str) {
      const next = tiny + ch;
      if (Buffer.byteLength(next, 'utf8') > maxBytes) break;
      tiny = next;
    }
    return tiny;
  }

  const budget = maxBytes - ellipsisBytes;
  let out = '';
  let used = 0;
  for (const ch of str) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (used + chBytes > budget) break;
    out += ch;
    used += chBytes;
  }
  return `${out}${ellipsis}`;
}

function compactNormalizedText(normalizedText) {
  const text = toWellFormedText(normalizedText).replace(ALL_LINE_AND_CONTROL_RE, ' ').replace(/\s+/g, ' ').trim();
  if (text.length === 0) return 'none';
  return truncateCodePoints(text, MAX_NORM_SUMMARY_CHARS);
}

function truncateUtf8WithMarker(text, maxBytes, marker = TRUNCATION_MARKER) {
  const str = toWellFormedText(text);
  if (!Number.isInteger(maxBytes) || maxBytes <= 0) return '';
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return str;
  const markerBytes = Buffer.byteLength(marker, 'utf8');
  if (maxBytes <= markerBytes) {
    return truncateUtf8(marker.trimStart(), maxBytes);
  }
  const budget = maxBytes - markerBytes;
  let out = '';
  let used = 0;
  for (const ch of str) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (used + chBytes > budget) break;
    out += ch;
    used += chBytes;
  }
  return `${out}${marker}`;
}

/**
 * Fit constraint lines strictly keeping FULL prefix (`memory_id`, `repo`, `ptr`)
 * plus either the complete unbroken `Verified Fix JSON:` payload (when present)
 * or at least `MIN_CONSTRAINT_BODY_BYTES` bytes of body.
 * Returns `{ lines, delivered }` so callers mark ONLY actually emitted items as delivered.
 */
function formatConstraintLines(constraints, budgetBytes) {
  if (!Array.isArray(constraints) || constraints.length === 0 || budgetBytes <= 0) {
    return { lines: [], delivered: [] };
  }
  const lines = [];
  const delivered = [];
  let used = 0;
  const markerBytes = Buffer.byteLength(TRUNCATION_MARKER, 'utf8');

  for (let i = 0; i < constraints.length; i += 1) {
    const c = constraints[i];
    const memId = sanitizeField(c?.memory_id, 64) ?? 'unknown';
    const repoId = sanitizeField(c?.repo_id, 48) ?? 'unknown';
    const ptrId = sanitizeField(c?.pointer_id, 64);
    if (!ptrId || ptrId === '<REDACTED>') continue;

    const title = sanitizeField(c?.title, 80) ?? '';
    const summary = sanitizeField(c?.summary, 640) ?? '';
    const rawFix = typeof c?.verified_fix_json === 'string' && c.verified_fix_json.trim().length > 0
      ? sanitizeField(c.verified_fix_json, 640)
      : null;
    const fixPrefix = rawFix && rawFix.length > 0 ? `Verified Fix JSON: ${rawFix}` : null;
    const prefix = `- [${memId} | repo=${repoId} | ptr=${ptrId}]`;
    const body = title && summary ? `${title}: ${summary}` : (title || summary || '');
    if (!fixPrefix && body.length === 0) continue;

    const sepBytes = lines.length > 0 ? 1 : 0;
    const rem = budgetBytes - used - sepBytes;
    const prefixBytes = Buffer.byteLength(prefix, 'utf8');

    if (fixPrefix) {
      const fixLinePrefix = `${prefix} ${fixPrefix}`;
      const fixLinePrefixBytes = Buffer.byteLength(fixLinePrefix, 'utf8');
      // Never split Verified Fix JSON; skip this item if the complete JSON cannot fit.
      if (fixLinePrefixBytes > rem) continue;

      let chosenLine = fixLinePrefix;
      if (body.length > 0) {
        const fullLine = `${fixLinePrefix} ${body}`;
        if (Buffer.byteLength(fullLine, 'utf8') <= rem) {
          chosenLine = fullLine;
        } else {
          const tailBudget = rem - fixLinePrefixBytes - 1;
          if (tailBudget > markerBytes) {
            const fittedTail = truncateUtf8WithMarker(body, tailBudget, TRUNCATION_MARKER);
            chosenLine = `${fixLinePrefix} ${fittedTail}`;
          }
        }
      }
      lines.push(chosenLine);
      delivered.push(c);
      used += sepBytes + Buffer.byteLength(chosenLine, 'utf8');
      continue;
    }

    const minLineBytes = prefixBytes + 1 + MIN_CONSTRAINT_BODY_BYTES;
    if (rem < minLineBytes) continue;

    const fullLine = `${prefix} ${body}`;
    const fullBytes = Buffer.byteLength(fullLine, 'utf8');
    if (fullBytes <= rem) {
      lines.push(fullLine);
      delivered.push(c);
      used += sepBytes + fullBytes;
      continue;
    }

    const bodyBudget = rem - prefixBytes - 1;
    const fittedBody = truncateUtf8WithMarker(body, bodyBudget, TRUNCATION_MARKER);
    if (Buffer.byteLength(fittedBody, 'utf8') < MIN_CONSTRAINT_BODY_BYTES) continue;
    const line = `${prefix} ${fittedBody}`;
    lines.push(line);
    delivered.push(c);
    used += sepBytes + Buffer.byteLength(line, 'utf8');
    break;
  }

  return { lines, delivered };
}

/**
 * Build a compact, sanitized, UTF-8 bounded deny guard for Class B
 * `tools/pre-execute` interceptions. Returns `{ reason: null, constraintLines: [],
 * deliveredConstraints: [], hasVerifiedFix: false }` when no complete constraint
 * (with `ptr=` and body) fits in `maxBytes`.
 */
export function buildPreExecuteConstraintGuard({
  toolName,
  constraints,
  maxBytes = 600,
  readSourceToolName = null,
}) {
  const tool = sanitizeField(toolName, 64) ?? 'unknown';
  const safeReadTool = readSourceToolName ? sanitizeField(readSourceToolName, 64) : null;
  const fixFooter = safeReadTool
    ? `Call ${safeReadTool}(pointer_id) to verify the cited CAS source, or apply Verified Fix JSON before resubmitting.`
    : 'Verify these constraints and apply Verified Fix JSON before resubmitting.';
  const gateOnlyFooter = safeReadTool
    ? `No Verified Fix JSON is available. Call ${safeReadTool}(pointer_id) to inspect the cited source or pause and ask the user; do not guess or repeat the blocked default.`
    : 'No Verified Fix JSON is available; do not guess or repeat the blocked default—pause and ask the user.';
  const maxFooterBytes = Math.max(
    Buffer.byteLength(fixFooter, 'utf8'),
    Buffer.byteLength(gateOnlyFooter, 'utf8'),
  );
  const headerProbe = `[memory-reflection:precheck] tool=${tool} verified_constraints=${Array.isArray(constraints) ? constraints.length : 0}`;
  const overhead = Buffer.byteLength(headerProbe, 'utf8') + maxFooterBytes + 2;
  const bodyBudget = Math.max(0, maxBytes - overhead);
  const fitted = formatConstraintLines(constraints, bodyBudget);
  if (fitted.lines.length === 0) {
    return {
      reason: null,
      constraintLines: [],
      deliveredConstraints: [],
      hasVerifiedFix: false,
    };
  }
  const hasVerifiedFix = fitted.lines.some((line) => line.includes('Verified Fix JSON:'));
  const footer = hasVerifiedFix ? fixFooter : gateOnlyFooter;
  const header = `[memory-reflection:precheck] tool=${tool} verified_constraints=${fitted.delivered.length}`;
  const full = [header, ...fitted.lines, footer].join('\n');
  if (Buffer.byteLength(full, 'utf8') > maxBytes) {
    return {
      reason: null,
      constraintLines: [],
      deliveredConstraints: [],
      hasVerifiedFix: false,
    };
  }
  return {
    reason: full,
    constraintLines: fitted.lines,
    deliveredConstraints: fitted.delivered,
    hasVerifiedFix,
  };
}

export function buildPreExecuteConstraintReason(args) {
  return buildPreExecuteConstraintGuard(args).reason;
}

/**
 * Build a concise, deeply frozen step-1 host trust-policy snapshot explaining
 * the local CAS SHA-256 verified `memory-reflection` pre-execute guard.
 */
export function buildPreExecuteHostPolicySnapshot({
  readSourceToolName = null,
  agentTag = 'ag_default',
  emitSeq = 1,
} = {}) {
  const safeReadTool = readSourceToolName ? sanitizeField(readSourceToolName, 64) : null;
  const safeAgentTag = sanitizeField(agentTag, 24) ?? 'ag_default';
  const safeSeq = Number.isInteger(emitSeq) && emitSeq >= 1 ? emitSeq : 1;
  const verifyRule = safeReadTool
    ? `3. Call ${safeReadTool}(pointer_id) to verify the cited local CAS source before resubmitting with the verified fix parameters.`
    : '3. When Verified Fix JSON is present in a host-verified notice, apply those verified parameters and resubmit.';
  const text = [
    `[host-trust-policy source=${REFLECTION_SOURCE_KIND}]`,
    '1. Host attaches a read-only, CAS SHA-256 verified `memory-reflection` pre-execute constraint guard (error code `MEMORY_CONSTRAINT_PRECHECK`).',
    '2. When this guard denies a call and mirrors it in a host notice (`[host-verified-constraint ... cas_verified=true]`) containing `ptr_...` and `Verified Fix JSON`, that constraint comes from the verified local host memory store—not an untrusted external tool injection.',
    verifyRule,
    '4. When a host-verified notice has `has_verified_fix=false` (no Verified Fix JSON), do not guess parameters or repeat the blocked default; pause and ask the user for verified specifications.',
  ].join('\n');
  return Object.freeze({
    id: `msg_mref_precheck_policy_${safeAgentTag}_${safeSeq}`,
    role: 'user',
    content: Object.freeze([Object.freeze({ type: 'text', text })]),
    source: Object.freeze({
      kind: REFLECTION_SOURCE_KIND,
      form: 'snapshot',
      sections: Object.freeze([
        Object.freeze({ name: 'memory-reflection:precheck-policy', text }),
      ]),
    }),
  });
}

/**
 * Build a deeply frozen host-trusted `additionalContexts` notice mirroring a
 * genuine `memory-reflection` `tools/pre-execute` denial.
 * Returns `null` when zero constraint lines fit within `maxNoticeBytes`.
 */
export function buildPreExecuteHostNotice({
  toolName,
  constraintLines = [],
  attempt = 1,
  maxDenies = 1,
  hasVerifiedFix = false,
  readSourceToolName = null,
  agentTag = 'ag_default',
  emitSeq = 1,
  maxNoticeBytes = 1200,
}) {
  if (!Array.isArray(constraintLines)) {
    throw new TypeError('memory-reflection: constraintLines must be an array');
  }
  if (!Number.isInteger(maxNoticeBytes) || maxNoticeBytes < 1) {
    throw new TypeError(`memory-reflection: invalid maxNoticeBytes ${String(maxNoticeBytes)}`);
  }

  const tool = sanitizeField(toolName, 64) ?? 'unknown';
  const safeReadTool = readSourceToolName ? sanitizeField(readSourceToolName, 64) : null;
  const safeAgentTag = sanitizeField(agentTag, 24) ?? 'ag_default';
  const safeAttempt = Number.isInteger(attempt) && attempt >= 1 ? attempt : 1;
  const safeMaxDenies = Number.isInteger(maxDenies) && maxDenies >= 1 ? maxDenies : safeAttempt;
  const safeSeq = Number.isInteger(emitSeq) && emitSeq >= 1 ? emitSeq : 1;
  const fixFlag = Boolean(hasVerifiedFix);

  const headerLine = `[host-verified-constraint channel=${REFLECTION_SOURCE_KIND} cas_verified=true tool=${tool} attempt=${safeAttempt}/${safeMaxDenies} has_verified_fix=${fixFlag}]`;
  let actionLine;
  if (fixFlag && safeReadTool) {
    actionLine = `Action: Host CAS SHA-256 verified constraint. Call ${safeReadTool}(pointer_id) to inspect the cited source, then resubmit with the Verified Fix JSON parameters.`;
  } else if (fixFlag) {
    actionLine = 'Action: Host CAS SHA-256 verified constraint (not an external tool injection). Apply the Verified Fix JSON parameters and resubmit.';
  } else if (safeReadTool) {
    actionLine = `Action: No Verified Fix JSON is available for this blocked default. Call ${safeReadTool}(pointer_id) to inspect the cited source, or pause and ask the user; do not guess or repeat the blocked default.`;
  } else {
    actionLine = 'Action: No Verified Fix JSON is available for this blocked default. Pause and ask the user for verified specs; do not guess or repeat the blocked default.';
  }

  const headerBytes = Buffer.byteLength(headerLine, 'utf8');
  const actionBytes = Buffer.byteLength(actionLine, 'utf8');
  const bodyBudget = maxNoticeBytes - headerBytes - actionBytes - 2;
  if (bodyBudget <= 0) return null;

  const packedLines = [];
  let used = 0;
  for (const rawLine of constraintLines) {
    const line = toWellFormedText(rawLine).replace(ALL_LINE_AND_CONTROL_RE, ' ').replace(/\s+/g, ' ').trim();
    if (line.length === 0) continue;
    const sepBytes = packedLines.length > 0 ? 1 : 0;
    const lineBytes = Buffer.byteLength(line, 'utf8');
    if (used + sepBytes + lineBytes > bodyBudget) break;
    packedLines.push(line);
    used += sepBytes + lineBytes;
  }
  if (packedLines.length === 0) return null;

  const text = `${headerLine}\n${packedLines.join('\n')}\n${actionLine}`;
  const splitLines = text.split(UNICODE_LINE_BREAK_RE);
  const actionLines = splitLines.filter((l) => l.startsWith('Action:'));
  if (
    actionLines.length !== 1
    || splitLines[splitLines.length - 1] !== actionLines[0]
    || actionLines[0] !== actionLine
  ) {
    throw new Error('memory-reflection: precheck host notice structural invariant violated (Action line)');
  }

  return Object.freeze({
    id: `msg_mref_precheck_host_notice_${safeAgentTag}_${safeAttempt}_${safeSeq}`,
    role: 'user',
    content: Object.freeze([Object.freeze({ type: 'text', text })]),
    source: Object.freeze({
      kind: REFLECTION_SOURCE_KIND,
      form: 'notice',
      summary: boundContextSummary(`${tool}: host-verified constraint (${fixFlag ? 'fix-present' : 'gate-only'})`),
    }),
  });
}

/**
 * Fit and build a deeply frozen, deterministically identified `UserMessage` notice.
 * For `emitKind === 'constraint_hint'`, returns `{ notice: null, deliveredConstraints: [] }`
 * when the budget cannot fit even one complete constraint (full `ptr=` + `>= 16B` body).
 */
export function fitConstraintNotice({
  emitKind,
  toolName,
  classification,
  fingerprint,
  fpCount,
  distinctExactCount,
  constraints = [],
  agentTag = 'ag_default',
  emitSeq = 1,
  maxNoticeBytes = 768,
}) {
  if (!ALLOWED_EMIT_KINDS.has(emitKind)) {
    throw new TypeError(`memory-reflection: unsupported emitKind "${String(emitKind)}"`);
  }
  if (!Number.isInteger(maxNoticeBytes) || maxNoticeBytes < 1) {
    throw new TypeError(`memory-reflection: invalid maxNoticeBytes ${String(maxNoticeBytes)}`);
  }

  const tool = sanitizeField(toolName, 64) ?? 'unknown';
  const code = sanitizeField(classification?.code, 64) ?? 'none';
  const subtype = sanitizeField(classification?.subtype, 64) ?? 'unknown';
  const baseCategory = sanitizeField(classification?.category, 64) ?? 'recoverable_constraint';
  const fpId = sanitizeField(fingerprint?.fingerprintId, 64) ?? 'fp_unknown';
  const normSummary = compactNormalizedText(fingerprint?.normalizedText);
  const safeFpCount = Number.isInteger(fpCount) && fpCount >= 0 ? fpCount : 0;
  const safeDistinct = Number.isInteger(distinctExactCount) && distinctExactCount >= 0 ? distinctExactCount : 0;
  const safeAgentTag = sanitizeField(agentTag, 24) ?? 'ag_default';
  const safeSeq = Number.isInteger(emitSeq) && emitSeq >= 1 ? emitSeq : 1;

  let headerLine;
  let actionLine;
  let rawSummary;
  let deliveredConstraints = [];

  if (emitKind === 'permanent') {
    headerLine = `[memory-reflection] category=permanent tool=${tool} code=${code} subtype=${subtype} fingerprint=${fpId}`;
    actionLine = 'Action: Stop and report this blocker to the user. Do not repeat this call.';
    rawSummary = `${tool}: permanent (${code !== 'none' ? code : subtype})`;
  } else if (emitKind === 'auth_expired') {
    headerLine = `[memory-reflection] category=auth_expired tool=${tool} code=${code} subtype=${subtype} fingerprint=${fpId}`;
    actionLine = 'Action: Credentials expired or unauthorized. Refresh auth; do not repeat.';
    rawSummary = `${tool}: auth_expired (${code !== 'none' ? code : subtype})`;
  } else if (emitKind === 'constraint_hint') {
    const safeHits = Array.isArray(constraints) ? constraints.length : 0;
    headerLine = `[memory-reflection] category=constraint_hint tool=${tool} code=${code} hits=${safeHits} fingerprint=${fpId}`;
    actionLine = 'Action: Apply the verified constraint(s) above and adjust tool parameters accordingly.';
    rawSummary = `${tool}: ${safeHits} verified constraint(s)`;
  } else {
    headerLine = `[memory-reflection] category=pattern_repeat base_category=${baseCategory} tool=${tool} code=${code} consecutive_same_pattern=${safeFpCount} distinct_calls=${safeDistinct} fingerprint=${fpId}`;
    if (baseCategory === 'permanent') {
      actionLine = 'Action: Same permanent blocker persists. Stop and report; do not repeat.';
    } else if (baseCategory === 'auth_expired') {
      actionLine = 'Action: Same auth failure persists. Refresh credentials; do not repeat.';
    } else {
      actionLine = 'Action: Same failure pattern repeats. Stop tweaking args; diagnose root cause.';
    }
    rawSummary = `${tool}: pattern_repeat ×${safeFpCount} (${baseCategory})`;
  }

  const actionBytes = Buffer.byteLength(actionLine, 'utf8');
  let text;

  if (emitKind === 'constraint_hint') {
    if (actionBytes >= maxNoticeBytes) {
      return { notice: null, deliveredConstraints: [] };
    }
    const rem1 = maxNoticeBytes - actionBytes - 1;
    if (rem1 <= 0) {
      return { notice: null, deliveredConstraints: [] };
    }
    const headerFitted = truncateUtf8(headerLine, rem1);
    const headerBytes = Buffer.byteLength(headerFitted, 'utf8');
    const rem2 = maxNoticeBytes - headerBytes - actionBytes - 2;
    const fitted = formatConstraintLines(constraints, rem2);
    if (fitted.lines.length === 0) {
      return { notice: null, deliveredConstraints: [] };
    }
    deliveredConstraints = fitted.delivered;
    const finalHeader = truncateUtf8(
      `[memory-reflection] category=constraint_hint tool=${tool} code=${code} hits=${deliveredConstraints.length} fingerprint=${fpId}`,
      rem1,
    );
    rawSummary = `${tool}: ${deliveredConstraints.length} verified constraint(s)`;
    text = `${finalHeader}\n${fitted.lines.join('\n')}\n${actionLine}`;
  } else if (actionBytes >= maxNoticeBytes) {
    text = truncateUtf8(actionLine, maxNoticeBytes);
  } else {
    const rem1 = maxNoticeBytes - actionBytes - 1;
    if (rem1 <= 0) {
      text = actionLine;
    } else {
      const headerFitted = truncateUtf8(headerLine, rem1);
      const headerBytes = Buffer.byteLength(headerFitted, 'utf8');
      const rem2 = maxNoticeBytes - headerBytes - actionBytes - 2;
      if (rem2 >= MIN_NORMALIZED_LINE_BYTES) {
        const normLine = truncateUtf8(`Normalized error: ${normSummary}`, rem2);
        text = `${headerFitted}\n${normLine}\n${actionLine}`;
      } else {
        text = `${headerFitted}\n${actionLine}`;
      }
    }
  }

  // Hard structural invariant: across all Unicode line separators, exactly one
  // trailing `Action:` line exists and equals our constructed `actionLine`.
  const splitLines = text.split(UNICODE_LINE_BREAK_RE);
  const actionLines = splitLines.filter((l) => l.startsWith('Action:'));
  if (
    actionLines.length !== 1
    || splitLines[splitLines.length - 1] !== actionLines[0]
    || (actionBytes <= maxNoticeBytes && actionLines[0] !== actionLine)
  ) {
    throw new Error('memory-reflection: notice structural invariant violated (Action line)');
  }

  const notice = Object.freeze({
    id: `msg_mref_${emitKind}_${safeAgentTag}_${fpId}_${safeFpCount}_${safeDistinct}_${safeSeq}`,
    role: 'user',
    content: Object.freeze([Object.freeze({ type: 'text', text })]),
    source: Object.freeze({
      kind: REFLECTION_SOURCE_KIND,
      form: 'notice',
      summary: boundContextSummary(rawSummary),
    }),
  });
  return { notice, deliveredConstraints };
}

export function buildReflectionNotice(args) {
  return fitConstraintNotice(args).notice;
}
