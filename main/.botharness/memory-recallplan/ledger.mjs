/**
 * Durable append-only JSONL ledger writer, file-lock primitive, hierarchical
 * multi-agent ledger resolver/projector, and strict reader for RecallPlan 1.0.
 * Zero third-party dependencies.
 *
 * Implements:
 * - P1-2: Rejects reserved keys (`run_id`, `request_id`, `event_seq`, `event_id`,
 *   `occurred_at`, `event_type`) in caller payload and places reserved fields last
 *   so provenance can never be forged.
 * - IC-02: Atomic cross-process `.lock` serialization + disk sequence recovery so
 *   sequential multi-agent, restart, and concurrent multi-worker appends remain
 *   strictly monotonic; supports hierarchical `<ledgerDir>/<request_id>/<run_id>/<agent_id>/events.jsonl`
 *   with a read-only global projector.
 * - P2-5: Durable append with `fsyncSync`; `readLedger` recognizes an incomplete trailing line
 *   as `tail_truncated: true`, missing final LF as `missing_trailing_newline: true`, and
 *   trailing blank lines as `has_trailing_blank_line: true`, while still throwing on mid-file
 *   corruption or run/request mismatch.
 * - IC-18: Single unified atomic `appendLedgerTransaction()` primitive shared by both
 *   `createLedgerWriter` and R5 observation windows so all write paths obey identical locking,
 *   ownership, byte-level crash detection, and optional quarantine/repair guarantees.
 * - Legacy backward compatibility: `readLedger` accepts older events lacking `event_id`.
 */

import { randomBytes } from 'node:crypto';
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  statSync,
  truncateSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from 'node:fs';
import path from 'node:path';
import { isPlainObject, sha256Bytes } from './canonical.mjs';

export const RESERVED_LEDGER_KEYS = new Set([
  'run_id',
  'request_id',
  'event_seq',
  'event_id',
  'occurred_at',
  'event_type',
]);

const SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

function sleepSync(ms) {
  const delay = Math.max(1, Math.min(250, Math.floor(ms)));
  Atomics.wait(SLEEP_BUF, 0, 0, delay);
}

function tryUnlinkQuiet(filePath) {
  for (let i = 0; i < 4; i += 1) {
    try {
      unlinkSync(filePath);
      return true;
    } catch (err) {
      if (err?.code === 'ENOENT') return true;
      if ((err?.code === 'EPERM' || err?.code === 'EACCES' || err?.code === 'EBUSY') && i < 3) {
        sleepSync(5 + i * 5);
        continue;
      }
      return false;
    }
  }
  return false;
}

/**
 * Cross-process exclusive file-lock primitive using atomic `O_CREAT | O_EXCL` (`'wx'`).
 * Reclaims locks older than `staleMs` and waits with bounded jitter up to `timeoutMs`.
 */
export function withFileLock(lockPath, fn, { timeoutMs = 15000, staleMs = 30000 } = {}) {
  mkdirSync(path.dirname(lockPath), { recursive: true });
  const deadline = Date.now() + Math.max(100, timeoutMs);
  let acquired = false;
  let attempt = 0;

  while (!acquired) {
    try {
      const fd = openSync(lockPath, 'wx');
      try {
        const meta = Buffer.from(`${JSON.stringify({ pid: process.pid, acquired_at: new Date().toISOString() })}\n`, 'utf8');
        let off = 0;
        while (off < meta.length) {
          off += writeSync(fd, meta, off, meta.length - off);
        }
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      acquired = true;
    } catch (err) {
      if (err?.code === 'EEXIST' || err?.code === 'EPERM' || err?.code === 'EACCES') {
        if (err?.code === 'EEXIST') {
          try {
            const st = statSync(lockPath);
            if (Date.now() - st.mtimeMs > staleMs) {
              tryUnlinkQuiet(lockPath);
              continue;
            }
          } catch (statErr) {
            if (statErr?.code === 'ENOENT') continue;
          }
        }
        if (Date.now() >= deadline) {
          throw new Error(`withFileLock: timed out waiting for lock "${lockPath}" after ${timeoutMs}ms`);
        }
        attempt += 1;
        const jitter = Math.floor(Math.random() * 11);
        sleepSync(Math.min(25, 5 + (attempt % 10) + jitter));
        continue;
      }
      throw err;
    }
  }

  try {
    return fn();
  } finally {
    tryUnlinkQuiet(lockPath);
  }
}

export function generateEventId() {
  return `evt_${randomBytes(12).toString('hex')}`;
}

export function sanitizeLedgerSegment(value, fallback = 'unknown') {
  const raw = typeof value === 'string' || typeof value === 'number' ? String(value).trim() : '';
  const cleaned = raw.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^[._-]+|[._-]+$/g, '');
  if (!cleaned) return fallback;
  return cleaned.slice(0, 96);
}

export function resolveHierarchicalLedgerPath({ ledgerDir, requestId, runId, agentId }) {
  if (typeof ledgerDir !== 'string' || ledgerDir.trim().length === 0) {
    throw new TypeError('resolveHierarchicalLedgerPath: ledgerDir must be a non-empty string');
  }
  return path.join(
    path.resolve(ledgerDir),
    sanitizeLedgerSegment(requestId, 'unknown-request'),
    sanitizeLedgerSegment(runId, 'unknown-run'),
    sanitizeLedgerSegment(agentId, 'unknown-agent'),
    'events.jsonl',
  );
}

function appendDurableLine(filePath, lineBuf) {
  const fd = openSync(filePath, 'a');
  try {
    let offset = 0;
    while (offset < lineBuf.length) {
      offset += writeSync(fd, lineBuf, offset, lineBuf.length - offset);
    }
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function readDiskMaxSeq(filePath) {
  if (!existsSync(filePath)) return 0;
  const raw = readFileSync(filePath, 'utf8');
  if (!raw) return 0;
  const lines = raw.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const line = lines[i].trim();
    if (!line) continue;
    try {
      const parsed = JSON.parse(line);
      if (isPlainObject(parsed) && Number.isInteger(parsed.event_seq) && parsed.event_seq > 0) {
        return parsed.event_seq;
      }
    } catch {
      // Ignore trailing torn line when recovering last committed sequence number.
    }
  }
  return 0;
}

/**
 * Unified atomic read-validate-append transaction over a JSONL ledger file (IC-18).
 * Acquires the exclusive `.lock`, validates ownership and all 3 tail anomaly classes
 * (`tail_truncated`, `missing_trailing_newline`, `has_trailing_blank_line`), optionally
 * quarantines/repairs them when `onTruncatedTail === 'quarantine'`, invokes `prepare({ events, nextSeq, filePath })`
 * inside the SAME lock, and durably appends the resulting event with `fsyncSync`.
 */
export function appendLedgerTransaction({
  filePath,
  runId,
  requestId,
  onTruncatedTail = 'reject',
  lockPath = null,
  minNextSeq = 1,
  includeParentEventId = true,
  prepare,
}) {
  if (typeof filePath !== 'string' || filePath.length === 0) {
    throw new TypeError('appendLedgerTransaction: filePath must be a non-empty string');
  }
  if (typeof runId !== 'string' || runId.length === 0) {
    throw new TypeError('appendLedgerTransaction: runId must be a non-empty string');
  }
  if (typeof requestId !== 'string' || requestId.length === 0) {
    throw new TypeError('appendLedgerTransaction: requestId must be a non-empty string');
  }
  if (onTruncatedTail !== 'reject' && onTruncatedTail !== 'quarantine') {
    throw new TypeError(`appendLedgerTransaction: unsupported onTruncatedTail "${String(onTruncatedTail)}" (expected reject|quarantine)`);
  }
  if (typeof prepare !== 'function') {
    throw new TypeError('appendLedgerTransaction: prepare must be a function');
  }
  const absFile = path.resolve(filePath);
  const effectiveLockPath = lockPath ? path.resolve(lockPath) : `${absFile}.lock`;
  mkdirSync(path.dirname(absFile), { recursive: true });

  return withFileLock(effectiveLockPath, () => {
    let events = [];
    let diskSeq = 0;
    if (existsSync(absFile)) {
      const st = statSync(absFile);
      if (st.size > 0) {
        const parsed = readLedger(absFile);
        if (parsed.run_id !== null && (parsed.run_id !== runId || parsed.request_id !== requestId)) {
          throw new Error(
            `ledger.append: ownership mismatch (file run=${parsed.run_id}/request=${parsed.request_id}, writer run=${runId}/request=${requestId})`,
          );
        }
        events = parsed.events.slice();
        diskSeq = events.length > 0 ? events[events.length - 1].event_seq : 0;
        if (parsed.tail_truncated) {
          if (onTruncatedTail === 'reject') {
            throw new Error(`ledger.append: truncated trailing line detected in "${absFile}" (${parsed.truncated_bytes} bytes); refusing to append before recovery`);
          }
          const rawBuf = readFileSync(absFile);
          const badTail = rawBuf.subarray(parsed.clean_prefix_bytes);
          const quarantineFile = `${absFile}.corrupt-tail.${Date.now()}.bin`;
          writeFileSync(quarantineFile, badTail);
          truncateSync(absFile, parsed.clean_prefix_bytes);
          diskSeq += 1;
          const recoveryEntry = {
            quarantined_bytes: badTail.length,
            quarantined_sha256: sha256Bytes(badTail),
            quarantine_file: path.basename(quarantineFile),
            ...(includeParentEventId ? { parent_event_id: null } : {}),
            event_id: generateEventId(),
            run_id: runId,
            request_id: requestId,
            event_seq: diskSeq,
            occurred_at: new Date().toISOString(),
            event_type: 'ledger.tail_quarantined',
          };
          appendDurableLine(absFile, Buffer.from(`${JSON.stringify(recoveryEntry)}\n`, 'utf8'));
          events.push(recoveryEntry);
        } else if (parsed.missing_trailing_newline) {
          if (onTruncatedTail === 'reject') {
            throw new Error(`ledger.append: last event in "${absFile}" is missing trailing newline; refusing to append before recovery`);
          }
          appendDurableLine(absFile, Buffer.from('\n', 'utf8'));
          diskSeq += 1;
          const repairEntry = {
            repair_reason: 'missing-trailing-newline',
            ...(includeParentEventId ? { parent_event_id: null } : {}),
            event_id: generateEventId(),
            run_id: runId,
            request_id: requestId,
            event_seq: diskSeq,
            occurred_at: new Date().toISOString(),
            event_type: 'ledger.tail_repaired',
          };
          appendDurableLine(absFile, Buffer.from(`${JSON.stringify(repairEntry)}\n`, 'utf8'));
          events.push(repairEntry);
        } else if (parsed.has_trailing_blank_line) {
          if (onTruncatedTail === 'reject') {
            throw new Error(`ledger.append: trailing blank line detected in "${absFile}" (${parsed.trailing_blank_bytes} bytes); refusing to append before recovery`);
          }
          truncateSync(absFile, parsed.clean_prefix_bytes);
          diskSeq += 1;
          const repairEntry = {
            repair_reason: 'trailing-blank-line',
            trimmed_bytes: parsed.trailing_blank_bytes,
            ...(includeParentEventId ? { parent_event_id: null } : {}),
            event_id: generateEventId(),
            run_id: runId,
            request_id: requestId,
            event_seq: diskSeq,
            occurred_at: new Date().toISOString(),
            event_type: 'ledger.tail_repaired',
          };
          appendDurableLine(absFile, Buffer.from(`${JSON.stringify(repairEntry)}\n`, 'utf8'));
          events.push(repairEntry);
        }
      }
    }

    const nextSeq = Math.max(diskSeq + 1, minNextSeq);
    const decision = prepare({ events, nextSeq, filePath: absFile });
    if (decision?.skip === true) {
      return decision.result;
    }
    if (!decision || typeof decision.eventType !== 'string' || decision.eventType.length === 0) {
      throw new TypeError('appendLedgerTransaction: prepare must return { eventType, payload } or { skip: true, result }');
    }
    if (!isPlainObject(decision.payload)) {
      throw new TypeError('appendLedgerTransaction: prepare payload must be a plain object');
    }
    for (const key of Object.keys(decision.payload)) {
      if (RESERVED_LEDGER_KEYS.has(key)) {
        throw new TypeError(`ledger.append: payload cannot override reserved key "${key}"`);
      }
    }

    const entry = {
      ...decision.payload,
      ...(includeParentEventId ? { parent_event_id: decision.payload.parent_event_id ?? null } : {}),
      event_id: generateEventId(),
      run_id: runId,
      request_id: requestId,
      event_seq: nextSeq,
      occurred_at: new Date().toISOString(),
      event_type: decision.eventType,
    };
    appendDurableLine(absFile, Buffer.from(`${JSON.stringify(entry)}\n`, 'utf8'));
    return entry;
  });
}

export function createLedgerWriter({ filePath, runId, requestId, onTruncatedTail = 'reject' }) {
  if (typeof filePath !== 'string' || filePath.length === 0) {
    throw new TypeError('createLedgerWriter: filePath must be a non-empty string');
  }
  if (typeof runId !== 'string' || runId.length === 0) {
    throw new TypeError('createLedgerWriter: runId must be a non-empty string');
  }
  if (typeof requestId !== 'string' || requestId.length === 0) {
    throw new TypeError('createLedgerWriter: requestId must be a non-empty string');
  }
  if (onTruncatedTail !== 'reject' && onTruncatedTail !== 'quarantine') {
    throw new TypeError(`createLedgerWriter: unsupported onTruncatedTail "${String(onTruncatedTail)}" (expected reject|quarantine)`);
  }
  const absFile = path.resolve(filePath);
  mkdirSync(path.dirname(absFile), { recursive: true });
  let eventSeq = 0;

  return {
    filePath: absFile,
    append(eventType, payload = {}) {
      if (typeof eventType !== 'string' || eventType.length === 0) {
        throw new TypeError('ledger.append: eventType must be a non-empty string');
      }
      if (!isPlainObject(payload)) {
        throw new TypeError('ledger.append: payload must be a plain object');
      }
      for (const key of Object.keys(payload)) {
        if (RESERVED_LEDGER_KEYS.has(key)) {
          throw new TypeError(`ledger.append: payload cannot override reserved key "${key}"`);
        }
      }
      const entry = appendLedgerTransaction({
        filePath: absFile,
        runId,
        requestId,
        onTruncatedTail,
        minNextSeq: eventSeq + 1,
        includeParentEventId: true,
        prepare: () => ({ eventType, payload }),
      });
      eventSeq = Math.max(eventSeq, entry.event_seq);
      return entry;
    },
    getSeq() {
      return Math.max(eventSeq, readDiskMaxSeq(absFile));
    },
  };
}

/**
 * Strictly read a ledger JSONL file with exact byte-offset tracking (IC-15 + IC-18).
 * Returns `{ events, tail_truncated, truncated_bytes, missing_trailing_newline, has_trailing_blank_line, trailing_blank_bytes, clean_prefix_bytes, run_id, request_id }`.
 * Handles:
 * - Half-written JSON without LF -> `tail_truncated: true`
 * - Malformed JSON on the FINAL line WITH trailing LF -> `tail_truncated: true`
 * - Valid JSON on the FINAL line MISSING trailing LF -> `missing_trailing_newline: true`
 * - One or more trailing blank lines (`\n\n`, `\n\r\n`, etc.) -> `has_trailing_blank_line: true`
 * - Mid-file corrupt JSON, non-object events, non-monotonic `event_seq`, or run/request mismatch -> throws.
 */
export function readLedger(filePath) {
  if (!existsSync(filePath)) {
    throw new Error(`readLedger: missing ledger file "${filePath}"`);
  }
  const rawBuf = readFileSync(filePath);
  if (rawBuf.length === 0) {
    return {
      events: [],
      tail_truncated: false,
      truncated_bytes: 0,
      missing_trailing_newline: false,
      has_trailing_blank_line: false,
      trailing_blank_bytes: 0,
      clean_prefix_bytes: 0,
      run_id: null,
      request_id: null,
    };
  }

  // Split into byte-offset line descriptors preserving exact LF positions.
  const lineEntries = [];
  let start = 0;
  for (let pos = 0; pos < rawBuf.length; pos += 1) {
    if (rawBuf[pos] === 0x0a) {
      let end = pos;
      if (end > start && rawBuf[end - 1] === 0x0d) end -= 1;
      lineEntries.push({ start, end, nextOffset: pos + 1, hasNewline: true });
      start = pos + 1;
    }
  }
  if (start < rawBuf.length) {
    lineEntries.push({ start, end: rawBuf.length, nextOffset: rawBuf.length, hasNewline: false });
  }

  const events = [];
  let prevSeq = 0;
  let expectedRunId = null;
  let expectedRequestId = null;
  let tailTruncated = false;
  let truncatedBytes = 0;
  let missingTrailingNewline = false;
  let hasTrailingBlankLine = false;
  let trailingBlankBytes = 0;
  let cleanPrefixBytes = 0;

  for (let i = 0; i < lineEntries.length; i += 1) {
    const seg = lineEntries[i];
    const isLastLine = i === lineEntries.length - 1;
    const text = rawBuf.subarray(seg.start, seg.end).toString('utf8');
    if (text.length === 0) {
      let onlyBlankRemaining = true;
      for (let j = i; j < lineEntries.length; j += 1) {
        if (lineEntries[j].end > lineEntries[j].start) {
          onlyBlankRemaining = false;
          break;
        }
      }
      if (onlyBlankRemaining) {
        hasTrailingBlankLine = true;
        trailingBlankBytes = rawBuf.length - cleanPrefixBytes;
        break;
      }
      throw new Error(`readLedger: unexpected blank line on line ${i + 1}`);
    }

    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      if (isLastLine) {
        tailTruncated = true;
        truncatedBytes = rawBuf.length - cleanPrefixBytes;
        break;
      }
      throw new Error(`readLedger: corrupt JSON on line ${i + 1}`);
    }

    if (!isPlainObject(parsed)) {
      throw new Error(`readLedger: non-object event on line ${i + 1}`);
    }
    if (typeof parsed.run_id !== 'string' || parsed.run_id.length === 0) {
      throw new Error(`readLedger: missing run_id on line ${i + 1}`);
    }
    if (typeof parsed.request_id !== 'string' || parsed.request_id.length === 0) {
      throw new Error(`readLedger: missing request_id on line ${i + 1}`);
    }
    if (typeof parsed.event_type !== 'string' || parsed.event_type.length === 0) {
      throw new Error(`readLedger: missing event_type on line ${i + 1}`);
    }
    if (!Number.isInteger(parsed.event_seq) || parsed.event_seq <= prevSeq) {
      throw new Error(`readLedger: non-monotonic event_seq on line ${i + 1} (got ${String(parsed.event_seq)}, prev ${prevSeq})`);
    }
    if (expectedRunId === null) {
      expectedRunId = parsed.run_id;
      expectedRequestId = parsed.request_id;
    } else {
      if (parsed.run_id !== expectedRunId) {
        throw new Error(`readLedger: run_id mismatch on line ${i + 1} (got "${parsed.run_id}", expected "${expectedRunId}")`);
      }
      if (parsed.request_id !== expectedRequestId) {
        throw new Error(`readLedger: request_id mismatch on line ${i + 1} (got "${parsed.request_id}", expected "${expectedRequestId}")`);
      }
    }
    prevSeq = parsed.event_seq;
    events.push(parsed);
    if (seg.hasNewline) {
      cleanPrefixBytes = seg.nextOffset;
    } else {
      missingTrailingNewline = true;
    }
  }

  return {
    events,
    tail_truncated: tailTruncated,
    truncated_bytes: truncatedBytes,
    missing_trailing_newline: missingTrailingNewline,
    has_trailing_blank_line: hasTrailingBlankLine,
    trailing_blank_bytes: trailingBlankBytes,
    clean_prefix_bytes: cleanPrefixBytes,
    run_id: expectedRunId,
    request_id: expectedRequestId,
  };
}

/**
 * Read-only global projector over a hierarchical ledger directory
 * (`<ledgerDir>/<request_id>/<run_id>/<agent_id>/events.jsonl`).
 */
export function readHierarchicalLedger(ledgerDir, { requestId = null, runId = null } = {}) {
  const absDir = path.resolve(ledgerDir);
  if (!existsSync(absDir)) {
    return { files_read: 0, agent_ledgers: [], events: [] };
  }
  const foundFiles = [];
  function walk(dir) {
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile() && entry.name === 'events.jsonl') foundFiles.push(full);
    }
  }
  walk(absDir);

  const agentLedgers = [];
  const allEvents = [];
  for (const file of foundFiles) {
    const rel = path.relative(absDir, file).replaceAll('\\', '/');
    const parts = rel.split('/');
    const parsed = readLedger(file);
    if (requestId && parsed.request_id !== requestId) continue;
    if (runId && parsed.run_id !== runId) continue;
    const inferredAgentId = parts.length >= 2 ? parts[parts.length - 2] : null;
    agentLedgers.push({
      path: file,
      rel_path: rel,
      request_id: parsed.request_id,
      run_id: parsed.run_id,
      agent_id: inferredAgentId,
      event_count: parsed.events.length,
      tail_truncated: parsed.tail_truncated,
    });
    for (const ev of parsed.events) {
      allEvents.push({
        ...ev,
        ledger_agent_id: ev.agent_id ?? inferredAgentId,
        ledger_path: rel,
      });
    }
  }

  allEvents.sort((a, b) => {
    const ta = String(a.occurred_at ?? '');
    const tb = String(b.occurred_at ?? '');
    if (ta !== tb) return ta < tb ? -1 : 1;
    const ra = String(a.request_id ?? '');
    const rb = String(b.request_id ?? '');
    if (ra !== rb) return ra < rb ? -1 : 1;
    const na = String(a.run_id ?? '');
    const nb = String(b.run_id ?? '');
    if (na !== nb) return na < nb ? -1 : 1;
    const aa = String(a.ledger_agent_id ?? '');
    const ab = String(b.ledger_agent_id ?? '');
    if (aa !== ab) return aa < ab ? -1 : 1;
    return (a.event_seq ?? 0) - (b.event_seq ?? 0);
  });

  return {
    files_read: agentLedgers.length,
    agent_ledgers: agentLedgers,
    events: allEvents,
  };
}
