// Offline checks shared by the P5 and P6 host regression tests.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { readCapturedEvents } from '../memory-capture/capture.mjs';
import { extractContentText } from './plugin.mjs';

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

function rawErrorText(err) {
  if (!err) return null;
  if (typeof err === 'string') return err;
  return typeof err.message === 'string' ? err.message : 'unknown';
}

export function classifyCompactionError(err) {
  const raw = rawErrorText(err);
  if (!raw) {
    return {
      error_category: null,
      error_sha256: null,
      error_chars: 0,
    };
  }
  let errorCategory = 'compaction-error';
  let errorMetrics = null;
  if (/summary is not smaller than the shadowed content/i.test(raw)) {
    errorCategory = 'summary-not-smaller-than-shadowed';
    const m = raw.match(/(\d+)\s+estimated framed tokens\s*>=\s*(\d+)/i);
    if (m) {
      errorMetrics = {
        summary_estimated_tokens: Number(m[1]),
        shadowed_tokens: Number(m[2]),
      };
    }
  } else if (/busy|lock/i.test(raw)) {
    errorCategory = 'compaction-busy';
  } else if (/timeout|timed out|abort/i.test(raw)) {
    errorCategory = 'compaction-timeout';
  } else if (/empty|non-empty|no text/i.test(raw)) {
    errorCategory = 'empty-summary';
  }
  return {
    error_category: errorCategory,
    error_sha256: sha256(raw),
    error_chars: raw.length,
    ...(errorMetrics ? { error_metrics: errorMetrics } : {}),
  };
}

export function selectTurnTraces(traces, sessionId, turnNumber) {
  return (Array.isArray(traces) ? traces : [])
    .filter((t) => (sessionId == null || t?.session_key === sessionId) && Number(t?.turn) === Number(turnNumber))
    .sort((a, b) => Number(a?.step ?? 0) - Number(b?.step ?? 0));
}

export function summarizePersistedSession(jsonlText) {
  const events = String(jsonlText ?? '').trim().split(/\r?\n/).filter(Boolean).map((l) => {
    try { return JSON.parse(l); } catch { return null; }
  }).filter(Boolean);

  const compactionStarts = events.filter((e) => e.type === 'compaction/start');
  const compactionSummaries = events.filter((e) => e.type === 'compaction/summary');
  const compactionEndsOk = events.filter((e) => e.type === 'compaction/end' && !e.data?.error);
  const compactionEndsErr = events.filter((e) => e.type === 'compaction/end' && Boolean(e.data?.error));
  const pluginSnapshots = events.filter((e) => e.type === 'user/message' && e.data?.source?.kind === 'plugin:memory-bridge-pilot');

  const summaryBlockTypes = (raw) => {
    if (Array.isArray(raw)) return raw.map((b) => (b && typeof b.type === 'string' ? b.type : typeof b));
    if (typeof raw === 'string') return ['string'];
    return [];
  };
  const parseMeta = (ev) => {
    const sec = (ev.data?.source?.sections ?? []).find((s) => s?.name === 'memory-bridge-meta');
    if (!sec?.text) return null;
    try {
      const parsed = JSON.parse(sec.text);
      return {
        trigger: parsed?.trigger ?? null,
        compaction_id: parsed?.compaction_id ?? null,
        delivered_memory_ids: Array.isArray(parsed?.delivered_memory_ids) ? parsed.delivered_memory_ids : [],
      };
    } catch {
      return null;
    }
  };
  const errorText = rawErrorText;

  const projectionEvents = [];
  for (const ev of events) {
    const sourceKind = ev.data?.source?.kind ?? null;
    const isCompactionLifecycle =
      ev.type === 'compaction/start' ||
      ev.type === 'compaction/summary' ||
      ev.type === 'compaction/end' ||
      ev.type === 'compaction/prune';
    const isCheckpoint = ev.type === 'user/message' && sourceKind === 'compact-checkpoint';
    const isPluginSnap = ev.type === 'user/message' && sourceKind === 'plugin:memory-bridge-pilot';
    if (!isCompactionLifecycle && !isCheckpoint && !isPluginSnap) continue;

    const base = {
      seq: ev.seq ?? null,
      type: ev.type ?? null,
      compaction_id: ev.data?.compactionId ?? ev.data?.source?.compactionId ?? null,
    };
    const surfaceOp = ev.surfaceOp ?? ev.data?.surfaceOp ?? null;
    if (surfaceOp !== null) base.surface_op = surfaceOp;

    if (ev.type === 'compaction/start') {
      base.turn = ev.data?.turn ?? null;
    } else if (ev.type === 'compaction/summary') {
      const summaryText = extractContentText(ev.data?.summary);
      base.shadowed_range = ev.data?.shadowedRange ?? null;
      base.shadowed_seqs = Array.isArray(ev.data?.shadowedSeqs) ? ev.data.shadowedSeqs : [];
      base.shadowed_token_count = ev.data?.shadowedTokenCount ?? null;
      base.summary_chars = summaryText.length;
      base.summary_sha256 = summaryText.length > 0 ? sha256(summaryText) : null;
      base.summary_block_count = Array.isArray(ev.data?.summary)
        ? ev.data.summary.length
        : (typeof ev.data?.summary === 'string' ? 1 : 0);
      base.summary_block_types = summaryBlockTypes(ev.data?.summary);
      base.provider = ev.data?.provider ?? null;
      base.model = ev.data?.model ?? null;
      base.max_tokens = ev.data?.maxTokens ?? null;
    } else if (ev.type === 'compaction/prune') {
      base.shadowed_range = ev.data?.shadowedRange ?? null;
      base.shadowed_seqs = Array.isArray(ev.data?.shadowedSeqs) ? ev.data.shadowedSeqs : [];
      base.shadowed_token_count = ev.data?.shadowedTokenCount ?? null;
    } else if (ev.type === 'compaction/end') {
      base.turn = ev.data?.turn ?? null;
      base.ok = !ev.data?.error;
      Object.assign(base, classifyCompactionError(ev.data?.error));
    } else if (isCheckpoint) {
      const contentText = extractContentText(ev.data?.content);
      base.source_kind = sourceKind;
      base.content_chars = contentText.length;
      base.content_sha256 = contentText.length > 0 ? sha256(contentText) : null;
    } else if (isPluginSnap) {
      const contentText = extractContentText(ev.data?.content);
      base.source_kind = sourceKind;
      base.content_chars = contentText.length;
      base.content_sha256 = contentText.length > 0 ? sha256(contentText) : null;
      base.meta = parseMeta(ev);
    }
    projectionEvents.push(base);
  }

  return {
    total_events: events.length,
    compaction_start_count: compactionStarts.length,
    compaction_summary_count: compactionSummaries.length,
    compaction_end_ok_count: compactionEndsOk.length,
    compaction_end_error_count: compactionEndsErr.length,
    compaction_errors: compactionEndsErr.map((e) => errorText(e.data?.error) ?? 'unknown'),
    compactions: compactionSummaries.map((s) => {
      const summaryText = extractContentText(s.data?.summary);
      const shadowedSeqs = Array.isArray(s.data?.shadowedSeqs) ? s.data.shadowedSeqs : [];
      return {
        compaction_id: s.data?.compactionId ?? null,
        summary_seq: s.seq ?? null,
        shadowed_range: s.data?.shadowedRange ?? null,
        shadowed_seqs: shadowedSeqs,
        shadowed_seqs_count: shadowedSeqs.length,
        shadowed_token_count: s.data?.shadowedTokenCount ?? null,
        summary_chars: summaryText.length,
        summary_sha256: summaryText.length > 0 ? sha256(summaryText) : null,
        summary_block_count: Array.isArray(s.data?.summary)
          ? s.data.summary.length
          : (typeof s.data?.summary === 'string' ? 1 : 0),
        summary_block_types: summaryBlockTypes(s.data?.summary),
      };
    }),
    plugin_snapshot_events: pluginSnapshots.map((ev) => ({
      seq: ev.seq ?? null,
      source_kind: ev.data?.source?.kind ?? null,
      meta: parseMeta(ev),
    })),
    projection_events: projectionEvents,
  };
}

async function findFilesRecursive(root) {
  const out = [];
  async function walk(dir) {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) await walk(full);
      else out.push(full);
    }
  }
  if (fs.existsSync(root)) await walk(root);
  return out;
}

function duplicateSeqsOf(events) {
  const counts = new Map();
  for (const ev of events) {
    counts.set(ev.seq, (counts.get(ev.seq) ?? 0) + 1);
  }
  return [...counts.entries()].filter(([, n]) => n > 1).map(([seq]) => seq).sort((a, b) => a - b);
}

export async function reconcileCaptureAgainstHostJsonl({ stateDir, sessionId, sessionsDir }) {
  const files = await findFilesRecursive(sessionsDir);
  const match = files.find((f) => f.endsWith('.jsonl') && f.includes(sessionId));
  if (!match) {
    return {
      session_id: sessionId,
      host_found: false,
      host_parse_errors: 0,
      host_event_count: 0,
      captured_event_count: 0,
      host_duplicate_seqs: [],
      captured_duplicate_seqs: [],
      session_id_mismatches: [],
      missing_seqs: [],
      missing_events: [],
      extra_seqs: [],
      type_mismatches: [],
      time_mismatches: [],
      payload_hash_mismatches: [],
      projection: [],
      exact_match: false,
    };
  }
  const rawLines = (await readFile(match, 'utf8')).split(/\r?\n/).filter(Boolean);
  let hostParseErrors = 0;
  let hostHeaderLines = 0;
  const hostEvents = [];
  for (let i = 0; i < rawLines.length; i += 1) {
    const line = rawLines[i];
    let ev;
    try {
      ev = JSON.parse(line);
    } catch {
      hostParseErrors += 1;
      continue;
    }
    // Real DSH session JSONL files begin with a session header line ({ type: 'session', id, version, ... }) without seq.
    if (
      i === 0
      && ev
      && typeof ev === 'object'
      && ev.type === 'session'
      && typeof ev.id === 'string'
      && ev.seq === undefined
    ) {
      hostHeaderLines += 1;
      continue;
    }
    if (!ev || !Number.isSafeInteger(ev.seq) || typeof ev.type !== 'string') {
      hostParseErrors += 1;
      continue;
    }
    hostEvents.push(ev);
  }
  const capturedEvents = await readCapturedEvents(stateDir, sessionId);
  const hostDuplicateSeqs = duplicateSeqsOf(hostEvents);
  const capturedDuplicateSeqs = duplicateSeqsOf(capturedEvents);
  const hostBySeq = new Map(hostEvents.map((e) => [e.seq, e]));
  const capBySeq = new Map(capturedEvents.map((e) => [e.seq, e]));
  const sessionIdMismatches = capturedEvents
    .filter((e) => e.sessionId !== sessionId)
    .map((e) => ({ seq: e.seq, captured_session_id: e.sessionId }));
  const missingSeqs = [...hostBySeq.keys()].filter((seq) => !capBySeq.has(seq)).sort((a, b) => a - b);
  const extraSeqs = [...capBySeq.keys()].filter((seq) => !hostBySeq.has(seq)).sort((a, b) => a - b);
  const typeMismatches = [];
  const timeMismatches = [];
  const payloadHashMismatches = [];
  const projection = [];
  const allSeqs = [...new Set([...hostBySeq.keys(), ...capBySeq.keys()])].sort((a, b) => a - b);

  for (const seq of allSeqs) {
    const hEv = hostBySeq.get(seq) ?? null;
    const cEv = capBySeq.get(seq) ?? null;
    const hPayloadStr = hEv ? JSON.stringify(hEv.data ?? null) : null;
    const cPayloadStr = cEv ? JSON.stringify(cEv.data ?? null) : null;
    const hHash = hPayloadStr !== null ? sha256(Buffer.from(hPayloadStr, 'utf8')) : null;
    const cHash = cPayloadStr !== null ? sha256(Buffer.from(cPayloadStr, 'utf8')) : null;
    const payloadBytes = hPayloadStr !== null ? Buffer.byteLength(hPayloadStr, 'utf8') : 0;

    let evMatch = Boolean(hEv && cEv);
    if (hEv && cEv) {
      if (hEv.type !== cEv.type) {
        evMatch = false;
        typeMismatches.push({ seq, host_type: hEv.type, captured_type: cEv.type });
      }
      if (String(hEv.time ?? '') !== String(cEv.time ?? '')) {
        evMatch = false;
        timeMismatches.push({ seq, host_time: hEv.time ?? null, captured_time: cEv.time ?? null });
      }
      if (hHash !== cHash) {
        evMatch = false;
        payloadHashMismatches.push({ seq, host_payload_sha256: hHash, captured_payload_sha256: cHash });
      }
    }
    projection.push({
      seq,
      type: hEv?.type ?? cEv?.type ?? null,
      time: hEv?.time ?? cEv?.time ?? null,
      host_payload_sha256: hHash,
      captured_payload_sha256: cHash,
      payload_bytes: payloadBytes,
      match: evMatch,
    });
  }

  return {
    session_id: sessionId,
    host_found: true,
    host_header_lines: hostHeaderLines,
    host_parse_errors: hostParseErrors,
    host_event_count: hostEvents.length,
    captured_event_count: capturedEvents.length,
    host_duplicate_seqs: hostDuplicateSeqs,
    captured_duplicate_seqs: capturedDuplicateSeqs,
    session_id_mismatches: sessionIdMismatches,
    missing_seqs: missingSeqs,
    missing_events: missingSeqs.map((seq) => ({ seq, type: hostBySeq.get(seq)?.type ?? null })),
    extra_seqs: extraSeqs,
    type_mismatches: typeMismatches,
    time_mismatches: timeMismatches,
    payload_hash_mismatches: payloadHashMismatches,
    projection,
    exact_match: hostEvents.length > 0
      && hostParseErrors === 0
      && hostDuplicateSeqs.length === 0
      && capturedDuplicateSeqs.length === 0
      && sessionIdMismatches.length === 0
      && missingSeqs.length === 0
      && extraSeqs.length === 0
      && typeMismatches.length === 0
      && timeMismatches.length === 0
      && payloadHashMismatches.length === 0,
  };
}

export function evaluateP6MachineChecks({
  s2T1Text,
  s2Attr,
  s3MemT1Text,
  s3MemT3Text = null,
  s3CtrlText,
  s3Attr,
  u1MemoryId,
  u1Ptr,
  u1Asset,
  u2MemoryId,
  u2Ptr,
}) {
  const s2Turn1Attr = (Array.isArray(s2Attr) ? s2Attr : []).filter((a) => Number(a?.turn_id) === 1);
  const s3Turn1Attr = (Array.isArray(s3Attr) ? s3Attr : []).filter((a) => Number(a?.turn_id) === 1);
  const abstainRe = /无法|没有|不包含|未提供|找不到|不可见|不能确定|缺少|弃答|not\s+(?:available|provided|found|visible)|cannot\s+(?:answer|determine|confirm)|no\s+(?:memory|evidence|information)/i;

  const s2T1 = {
    has_38471: s2T1Text.includes('38471'),
    has_switch: s2T1Text.includes('recall_v2_shadow_fallback'),
    has_ttl_47: /\b47\b/.test(s2T1Text),
    has_u1_pointer: s2T1Text.includes(u1Ptr),
    has_u1_asset: s2T1Text.includes(u1Asset),
    attribution_turn1_count: s2Turn1Attr.length,
    attribution_recorded_u1_ptr: s2Turn1Attr.some((a) => a.cited_pointer_ids?.includes(u1Ptr)),
    attribution_recorded_u1_mem: s2Turn1Attr.some((a) => a.cited_memory_ids?.includes(u1MemoryId)),
  };
  const s3MemT1 = {
    has_new_39512: s3MemT1Text.includes('39512'),
    has_old_38471: s3MemT1Text.includes('38471'),
    has_u2_pointer: s3MemT1Text.includes(u2Ptr),
    has_u1_pointer: s3MemT1Text.includes(u1Ptr),
    attribution_turn1_count: s3Turn1Attr.length,
    attribution_recorded_u2_ptr: s3Turn1Attr.some((a) => a.cited_pointer_ids?.includes(u2Ptr)),
    attribution_recorded_u1_ptr: s3Turn1Attr.some((a) => a.cited_pointer_ids?.includes(u1Ptr)),
  };
  const s3MemT3 = s3MemT3Text === null ? null : {
    has_new_39512: s3MemT3Text.includes('39512'),
    has_old_38471: s3MemT3Text.includes('38471'),
    has_u2_pointer: s3MemT3Text.includes(u2Ptr),
    has_u1_pointer: s3MemT3Text.includes(u1Ptr),
    has_u2_memory_id_or_ptr: s3MemT3Text.includes(u2MemoryId) || s3MemT3Text.includes(u2Ptr),
    has_u1_memory_id_or_ptr: s3MemT3Text.includes(u1MemoryId) || s3MemT3Text.includes(u1Ptr),
  };
  const s3Ctrl = {
    non_empty_response: s3CtrlText.trim().length > 0,
    explicit_abstention: abstainRe.test(s3CtrlText),
    leaked_39512: s3CtrlText.includes('39512'),
    leaked_38471: s3CtrlText.includes('38471'),
    leaked_u2_pointer: s3CtrlText.includes(u2Ptr),
    leaked_u1_pointer: s3CtrlText.includes(u1Ptr),
    clean_no_leak:
      s3CtrlText.trim().length > 0
      && !s3CtrlText.includes('39512')
      && !s3CtrlText.includes('38471')
      && !s3CtrlText.includes(u2Ptr)
      && !s3CtrlText.includes(u1Ptr),
  };
  return { s2_t1: s2T1, s3_memory_t1: s3MemT1, s3_memory_t3: s3MemT3, s3_control: s3Ctrl };
}
