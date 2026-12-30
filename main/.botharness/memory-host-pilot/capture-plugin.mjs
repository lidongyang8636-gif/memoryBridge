import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { createCapture } from '../memory-capture/capture.mjs';
import { sealSession } from '../memory-capture/seal.mjs';
import { extractContentText } from './plugin.mjs';

export const name = 'memory-bridge-capture';

const POINTER_RE = /\bptr_[0-9A-HJKMNP-TV-Z]{26}\b/g;

function normalizeCaptureConfig(config) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw new TypeError('memory-bridge-capture config must be an object');
  }
  if (typeof config.stateDir !== 'string' || config.stateDir.trim().length === 0) {
    throw new TypeError('memory-bridge-capture config.stateDir must be a non-empty string');
  }
  const storeEventTypes = config.storeEventTypes ?? ['user/message', 'assistant/message'];
  if (!Array.isArray(storeEventTypes) || storeEventTypes.some((t) => typeof t !== 'string' || t.length === 0)) {
    throw new TypeError('memory-bridge-capture config.storeEventTypes must be an array of non-empty strings');
  }
  const attributionLogPath = config.attributionLogPath ?? null;
  if (attributionLogPath !== null && (typeof attributionLogPath !== 'string' || attributionLogPath.trim().length === 0)) {
    throw new TypeError('memory-bridge-capture config.attributionLogPath must be a non-empty string or null');
  }
  const traceLogPath = config.traceLogPath ?? null;
  if (traceLogPath !== null && (typeof traceLogPath !== 'string' || traceLogPath.trim().length === 0)) {
    throw new TypeError('memory-bridge-capture config.traceLogPath must be a non-empty string or null');
  }
  const pluginSourceKind = config.pluginSourceKind ?? 'plugin:memory-bridge-pilot';
  if (typeof pluginSourceKind !== 'string' || pluginSourceKind.trim().length === 0) {
    throw new TypeError('memory-bridge-capture config.pluginSourceKind must be a non-empty string');
  }
  const onReady = config.onReady ?? null;
  if (onReady !== null && typeof onReady !== 'function') {
    throw new TypeError('memory-bridge-capture config.onReady must be a function or null');
  }
  const requestId = config.requestId === undefined || config.requestId === null
    ? null
    : (typeof config.requestId === 'string' && config.requestId.trim().length > 0 ? config.requestId.trim() : (() => { throw new TypeError('memory-bridge-capture config.requestId must be a non-empty string or null'); })());
  const taskId = config.taskId === undefined || config.taskId === null
    ? null
    : (typeof config.taskId === 'string' && config.taskId.trim().length > 0 ? config.taskId.trim() : (() => { throw new TypeError('memory-bridge-capture config.taskId must be a non-empty string or null'); })());
  const resolveBinding = config.resolveBinding ?? null;
  if (resolveBinding !== null && typeof resolveBinding !== 'function') {
    throw new TypeError('memory-bridge-capture config.resolveBinding must be a function or null');
  }
  return {
    stateDir: config.stateDir,
    storeEventTypes,
    attributionLogPath,
    traceLogPath,
    pluginSourceKind,
    onReady,
    requestId,
    taskId,
    resolveBinding,
  };
}

export function extractPointerIds(text) {
  const str = String(text ?? '');
  const out = [];
  const seen = new Set();
  let match;
  POINTER_RE.lastIndex = 0;
  while ((match = POINTER_RE.exec(str)) !== null) {
    if (!seen.has(match[0])) {
      seen.add(match[0]);
      out.push(match[0]);
    }
  }
  return out;
}

export function readAttributionLog(filePath, sessionId = null) {
  if (!filePath || !existsSync(filePath)) return [];
  const out = [];
  for (const line of readFileSync(filePath, 'utf8').split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      const rec = JSON.parse(line);
      if (sessionId === null || rec?.session_id === sessionId) out.push(rec);
    } catch {
      // Ignore malformed trailing lines in log readers.
    }
  }
  return out;
}

function appendJsonl(filePath, entry) {
  if (!filePath) return;
  mkdirSync(path.dirname(filePath), { recursive: true });
  appendFileSync(filePath, `${JSON.stringify(entry)}\n`, 'utf8');
}

function extractDeliveredFromSnapshotData(data) {
  const deliveredMemoryIds = [];
  const deliveredPointerPairs = [];
  const seenMem = new Set();
  const seenPair = new Set();
  const addMem = (id) => {
    if (typeof id === 'string' && id.length > 0 && !seenMem.has(id)) {
      seenMem.add(id);
      deliveredMemoryIds.push(id);
    }
  };
  const addPair = (memId, ptrId) => {
    if (typeof memId !== 'string' || !memId || typeof ptrId !== 'string' || !ptrId) return;
    const key = `${memId}\0${ptrId}`;
    if (!seenPair.has(key)) {
      seenPair.add(key);
      deliveredPointerPairs.push({ memory_id: memId, pointer_id: ptrId });
      addMem(memId);
    }
  };

  let hasExplicitPointersMeta = false;
  const sections = data?.source?.sections;
  if (Array.isArray(sections)) {
    const metaSec = sections.find((s) => s?.name === 'memory-bridge-meta' && typeof s.text === 'string');
    if (metaSec) {
      try {
        const parsed = JSON.parse(metaSec.text);
        if (Array.isArray(parsed?.delivered_memory_ids)) {
          for (const id of parsed.delivered_memory_ids) addMem(id);
        }
        if (Array.isArray(parsed?.delivered_pointers)) {
          hasExplicitPointersMeta = true;
          for (const p of parsed.delivered_pointers) addPair(p?.memory_id, p?.pointer_id);
        }
      } catch {
        // Fall through to text parsing.
      }
    }
  }

  if (!hasExplicitPointersMeta && deliveredPointerPairs.length === 0) {
    const text = extractContentText(data?.content);
    const blocks = text.split(/\n\n(?=\[)/);
    for (const block of blocks) {
      const headerMatch = /^\[([a-zA-Z0-9_.:-]+)(?:\s*\||\])/.exec(block);
      if (!headerMatch || headerMatch[1].startsWith('evidence:')) continue;
      const memId = headerMatch[1];
      addMem(memId);
      for (const ptr of extractPointerIds(block)) addPair(memId, ptr);
    }
  }

  return { deliveredMemoryIds, deliveredPointerPairs };
}

function normalizeHostEvent(arg1, arg2) {
  let session = null;
  let event = null;
  if (arg2 !== undefined) {
    session = arg1;
    event = arg2;
  } else if (arg1 && typeof arg1 === 'object' && arg1.event) {
    session = arg1.session ?? null;
    event = arg1.event;
  } else {
    event = arg1;
  }
  if (!event || typeof event !== 'object') return null;
  const sessionId = session?.id ?? event.sessionId ?? null;
  if (typeof sessionId !== 'string' || sessionId.trim().length === 0) return null;
  if (!Number.isSafeInteger(event.seq) || event.seq < 0) return null;
  if (typeof event.type !== 'string' || event.type.length === 0) return null;
  return {
    sessionId,
    seq: event.seq,
    type: event.type,
    time: event.time ?? new Date().toISOString(),
    data: event.data ?? null,
  };
}

export function apply(ctx, rawConfig) {
  const cfg = normalizeCaptureConfig(rawConfig);
  const capture = createCapture({
    root: cfg.stateDir,
    storeEventTypes: cfg.storeEventTypes,
  });
  const sessionState = new Map();
  let queue = Promise.resolve();
  let lastError = null;

  function getState(sessionId) {
    if (!sessionState.has(sessionId)) {
      const recordedAttributionSeqs = new Set();
      for (const rec of readAttributionLog(cfg.attributionLogPath, sessionId)) {
        if (Number.isSafeInteger(rec?.assistant_seq)) recordedAttributionSeqs.add(rec.assistant_seq);
      }
      sessionState.set(sessionId, {
        currentTurn: null,
        deliveredMemoryIds: [],
        deliveredPointerMap: new Map(),
        recordedAttributionSeqs,
        syncedFromSnapshot: false,
        lastSeenSeq: -1,
      });
    }
    return sessionState.get(sessionId);
  }

  function trackSnapshotMeta(state, data) {
    const snapshotInfo = extractDeliveredFromSnapshotData(data);
    const memSet = new Set(state.deliveredMemoryIds);
    for (const id of snapshotInfo.deliveredMemoryIds) {
      if (!memSet.has(id)) {
        memSet.add(id);
        state.deliveredMemoryIds.push(id);
      }
    }
    for (const pair of snapshotInfo.deliveredPointerPairs) {
      if (!state.deliveredPointerMap.has(pair.pointer_id)) {
        state.deliveredPointerMap.set(pair.pointer_id, new Set());
      }
      state.deliveredPointerMap.get(pair.pointer_id).add(pair.memory_id);
    }
    return snapshotInfo;
  }

  function trackTurn(state, type, data) {
    if (type === 'turn/start' && Number.isSafeInteger(data?.turn)) {
      state.currentTurn = data.turn;
    } else if (type === 'user/message' && data?.source?.kind === 'user') {
      if (Number.isSafeInteger(data?.turn)) state.currentTurn = data.turn;
      else state.currentTurn = (state.currentTurn ?? 0) + 1;
    }
  }

  function enqueue(fn) {
    const next = queue.then(fn, fn);
    queue = next.catch((err) => {
      lastError = err;
      appendJsonl(cfg.traceLogPath, {
        timestamp: new Date().toISOString(),
        ev: 'error',
        error: String(err?.message ?? err),
      });
    });
    return next;
  }

  const handler = (arg1, arg2) => {
    const sessionObj = arg2 !== undefined ? arg1 : (arg1?.session ?? null);
    const normalized = normalizeHostEvent(arg1, arg2);
    if (!normalized) return;

    const { sessionId, seq, type, time, data } = normalized;
    const state = getState(sessionId);

    // Backfill any prior events missed during session bootstrap, --session-id
    // resume, or before this observer attached. capture.capture() deduplicates
    // identical historical seqs idempotently; we do NOT re-emit attribution
    // records for backfilled assistant/message events.
    const backfillEvents = [];
    const needsBackfill =
      typeof sessionObj?.snapshotEvents === 'function' &&
      (!state.syncedFromSnapshot || seq > state.lastSeenSeq + 1);
    if (needsBackfill) {
      const prior = sessionObj.snapshotEvents();
      const lowerBound = state.syncedFromSnapshot ? state.lastSeenSeq : -1;
      for (const ev of prior) {
        if (!ev || !Number.isSafeInteger(ev.seq) || ev.seq <= lowerBound || ev.seq >= seq) continue;
        if (typeof ev.type !== 'string' || ev.type.length === 0) continue;
        backfillEvents.push({
          sessionId,
          seq: ev.seq,
          type: ev.type,
          time: ev.time ?? time,
          data: ev.data ?? null,
        });
      }
      backfillEvents.sort((a, b) => a.seq - b.seq);
      for (const ev of backfillEvents) {
        trackTurn(state, ev.type, ev.data);
        if (ev.type === 'user/message' && ev.data?.source?.kind === cfg.pluginSourceKind) {
          trackSnapshotMeta(state, ev.data);
        }
      }
      state.syncedFromSnapshot = true;
    }

    trackTurn(state, type, data);
    state.lastSeenSeq = Math.max(state.lastSeenSeq, seq);

    let snapshotInfo = null;
    if (type === 'user/message' && data?.source?.kind === cfg.pluginSourceKind) {
      snapshotInfo = trackSnapshotMeta(state, data);
    }

    let attributionRecord = null;
    if (type === 'assistant/message') {
      const text = extractContentText(data?.message?.content ?? data?.content);
      const rawPointers = extractPointerIds(text);
      const citedPointerIds = [];
      const citedMemoryIds = [];
      const citedPairs = [];
      const ambiguousPointerIds = [];
      const seenMem = new Set();
      for (const ptr of rawPointers) {
        const memSet = state.deliveredPointerMap.get(ptr);
        if (!memSet || memSet.size === 0) continue;
        const sortedMemIds = [...memSet].sort();
        if (sortedMemIds.length > 1) ambiguousPointerIds.push(ptr);
        citedPointerIds.push(ptr);
        for (const memId of sortedMemIds) {
          citedPairs.push({ memory_id: memId, pointer_id: ptr });
          if (!seenMem.has(memId)) {
            seenMem.add(memId);
            citedMemoryIds.push(memId);
          }
        }
      }
      const turnId = Number.isSafeInteger(data?.turn) ? data.turn : state.currentTurn;
      const responseId = data?.message?.id ?? data?.id ?? `seq:${seq}`;
      const resolvedBinding = typeof cfg.resolveBinding === 'function'
        ? cfg.resolveBinding({ sessionId, session: sessionObj, event: normalized })
        : null;
      const effReqId = (typeof resolvedBinding?.request_id === 'string' && resolvedBinding.request_id.trim()) || cfg.requestId || null;
      const effTaskId = (typeof resolvedBinding?.task_id === 'string' && resolvedBinding.task_id.trim()) || cfg.taskId || null;
      attributionRecord = {
        timestamp: new Date().toISOString(),
        session_id: sessionId,
        ...(effReqId ? { request_id: effReqId } : {}),
        ...(effTaskId ? { task_id: effTaskId } : {}),
        turn_id: turnId,
        response_id: responseId,
        assistant_seq: seq,
        delivered_memory_ids: [...state.deliveredMemoryIds],
        cited_pointer_ids: citedPointerIds,
        cited_memory_ids: citedMemoryIds,
        cited_pairs: citedPairs,
        ambiguous_pointer_ids: ambiguousPointerIds,
      };
    }

    enqueue(async () => {
      if (backfillEvents.length > 0) {
        const backfilled = await capture.capture(backfillEvents);
        if (cfg.traceLogPath && backfilled.length > 0) {
          for (const row of backfilled) {
            appendJsonl(cfg.traceLogPath, {
              timestamp: new Date().toISOString(),
              ev: 'backfilled',
              session_id: sessionId,
              seq: row.seq,
              type: row.type,
              accepted_count: 1,
            });
          }
        }
      }
      const accepted = await capture.capture([{ sessionId, seq, type, time, data }]);
      if (
        attributionRecord
        && cfg.attributionLogPath
        && accepted.length > 0
        && !state.recordedAttributionSeqs.has(seq)
      ) {
        appendJsonl(cfg.attributionLogPath, attributionRecord);
        state.recordedAttributionSeqs.add(seq);
      }
      if (cfg.traceLogPath) {
        const resolvedBinding = typeof cfg.resolveBinding === 'function'
          ? cfg.resolveBinding({ sessionId, session: sessionObj, event: normalized })
          : null;
        const effReqId = (typeof resolvedBinding?.request_id === 'string' && resolvedBinding.request_id.trim()) || cfg.requestId || null;
        const effTaskId = (typeof resolvedBinding?.task_id === 'string' && resolvedBinding.task_id.trim()) || cfg.taskId || null;
        appendJsonl(cfg.traceLogPath, {
          timestamp: new Date().toISOString(),
          ev: 'captured',
          session_id: sessionId,
          ...(effReqId ? { request_id: effReqId } : {}),
          ...(effTaskId ? { task_id: effTaskId } : {}),
          seq,
          type,
          accepted_count: accepted.length,
          ...(snapshotInfo ? { delivered_memory_ids: snapshotInfo.deliveredMemoryIds } : {}),
          ...(attributionRecord ? { cited_pointer_ids: attributionRecord.cited_pointer_ids } : {}),
        });
      }
    });
  };

  // Pure observer hook ONLY — zero waterfall hooks.
  ctx.on('session/event', handler, { global: true });

  const handle = {
    async drain() {
      await queue;
      if (lastError) {
        const err = lastError;
        lastError = null;
        throw err;
      }
    },
    async seal(sessionId) {
      await handle.drain();
      return sealSession({ root: cfg.stateDir, sessionId, flush: true });
    },
  };
  ctx.on('dispose', () => handle.drain());
  if (cfg.onReady) cfg.onReady(handle);
  return handle;
}

export default { name, apply };
