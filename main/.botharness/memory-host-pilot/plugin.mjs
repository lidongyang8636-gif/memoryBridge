import { createHash, randomUUID } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { expandUnit } from '../memory-recall/expand.mjs';
import { fetchRecall } from '../memory-recall/fetch.mjs';
import { getIndexRevision } from '../memory-recall/index.mjs';
import { buildPacket } from '../memory-recall/packet.mjs';
import { planRecall } from '../memory-recall/plan.mjs';
import { loadForestManifest } from '../memory-forest/manifest.mjs';
import { orderConflictingHits } from '../memory-forest/policy.mjs';
import { prepareForestRecallContext } from '../memory-forest/service.mjs';

export const name = 'memory-bridge-pilot';

const FULL_COMMIT_RE = /^[a-f0-9]{40}$/;
const sha256 = (text) => createHash('sha256').update(Buffer.from(String(text ?? ''), 'utf8')).digest('hex');

function normalizeRedactRules(rawRules) {
  if (rawRules === undefined || rawRules === null) return [];
  if (!Array.isArray(rawRules)) {
    throw new TypeError('memory-bridge-pilot config.redactRules must be an array');
  }
  return rawRules.map((rule, idx) => {
    if (!rule || typeof rule !== 'object' || typeof rule.match !== 'string' || rule.match.length === 0 || typeof rule.replace !== 'string') {
      throw new TypeError(`memory-bridge-pilot config.redactRules[${idx}] must have non-empty string match and string replace`);
    }
    return { match: rule.match, replace: rule.replace };
  });
}

function normalizeConfig(config) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw new TypeError('memory-bridge-pilot config must be an object');
  }
  const observeOnly = config.observeOnly ?? false;
  if (typeof observeOnly !== 'boolean') {
    throw new TypeError('memory-bridge-pilot config.observeOnly must be a boolean');
  }
  const redactRules = normalizeRedactRules(config.redactRules);
  const traceLogPath = config.traceLogPath ?? null;
  if (traceLogPath !== null && (typeof traceLogPath !== 'string' || traceLogPath.trim().length === 0)) {
    throw new TypeError('memory-bridge-pilot config.traceLogPath must be a non-empty string or null');
  }
  const requestId = config.requestId === undefined || config.requestId === null
    ? null
    : (typeof config.requestId === 'string' && config.requestId.trim().length > 0 ? config.requestId.trim() : (() => { throw new TypeError('memory-bridge-pilot config.requestId must be a non-empty string or null'); })());
  const taskId = config.taskId === undefined || config.taskId === null
    ? null
    : (typeof config.taskId === 'string' && config.taskId.trim().length > 0 ? config.taskId.trim() : (() => { throw new TypeError('memory-bridge-pilot config.taskId must be a non-empty string or null'); })());
  const resolveBinding = config.resolveBinding ?? null;
  if (resolveBinding !== null && typeof resolveBinding !== 'function') {
    throw new TypeError('memory-bridge-pilot config.resolveBinding must be a function or null');
  }
  if (observeOnly) {
    if (traceLogPath === null) {
      throw new TypeError('memory-bridge-pilot config.traceLogPath is required when observeOnly is true');
    }
    return { observeOnly: true, traceLogPath, redactRules, requestId, taskId, resolveBinding };
  }
  const isForestMode = config.forestManifestPath !== undefined && config.forestManifestPath !== null;
  if (isForestMode) {
    if (typeof config.forestManifestPath !== 'string' || config.forestManifestPath.trim().length === 0) {
      throw new TypeError('memory-bridge-pilot config.forestManifestPath must be a non-empty string');
    }
    if (typeof config.actor !== 'string' || config.actor.trim().length === 0) {
      throw new TypeError('memory-bridge-pilot config.actor must be a non-empty string in forest mode');
    }
    if (typeof config.dbPath !== 'string' || config.dbPath.trim().length === 0) {
      throw new TypeError('memory-bridge-pilot config.dbPath must be a non-empty string');
    }
    if (config.requestedRepoIds !== undefined && config.requestedRepoIds !== null && (!Array.isArray(config.requestedRepoIds) || config.requestedRepoIds.some((r) => typeof r !== 'string' || !r))) {
      throw new TypeError('memory-bridge-pilot config.requestedRepoIds must be an array of non-empty strings or null');
    }
    if (config.requestedScopes !== undefined && config.requestedScopes !== null && (!Array.isArray(config.requestedScopes) || config.requestedScopes.some((s) => typeof s !== 'string' || !s))) {
      throw new TypeError('memory-bridge-pilot config.requestedScopes must be an array of non-empty strings or null');
    }
  } else {
    for (const field of ['dbPath', 'sourceStore', 'repoId', 'repoPath', 'repoCommit']) {
      if (typeof config[field] !== 'string' || config[field].trim().length === 0) {
        throw new TypeError(`memory-bridge-pilot config.${field} must be a non-empty string`);
      }
    }
    if (!FULL_COMMIT_RE.test(config.repoCommit)) {
      throw new TypeError('memory-bridge-pilot config.repoCommit must be a 40-hex commit');
    }
  }
  const topK = config.topK ?? 5;
  const budgetBytes = config.budgetBytes ?? 4000;
  const recallMode = config.recallMode ?? 'v2-projection';
  const schemaVersion = config.schemaVersion ?? 2;
  const catalogBudgetBytes = config.catalogBudgetBytes ?? 0;
  if (!Number.isSafeInteger(topK) || topK < 0) {
    throw new TypeError('memory-bridge-pilot config.topK must be a non-negative integer');
  }
  if (!Number.isSafeInteger(budgetBytes) || budgetBytes < 0) {
    throw new TypeError('memory-bridge-pilot config.budgetBytes must be a non-negative integer');
  }
  if (recallMode !== 'v1' && recallMode !== 'v2-projection') {
    throw new TypeError(`memory-bridge-pilot unsupported recallMode: ${recallMode}`);
  }
  if (schemaVersion !== 1 && schemaVersion !== 2) {
    throw new TypeError(`memory-bridge-pilot unsupported schemaVersion: ${schemaVersion}`);
  }
  if (!Number.isSafeInteger(catalogBudgetBytes) || catalogBudgetBytes < 0 || catalogBudgetBytes > budgetBytes) {
    throw new TypeError('memory-bridge-pilot config.catalogBudgetBytes must be an integer between 0 and budgetBytes');
  }
  if (schemaVersion === 1 && catalogBudgetBytes > 0) {
    throw new TypeError('memory-bridge-pilot catalogBudgetBytes requires schemaVersion 2');
  }
  const mountPolicy = config.mountPolicy ?? 'every-turn';
  if (mountPolicy !== 'every-turn' && mountPolicy !== 'session-start-and-post-compact') {
    throw new TypeError(`memory-bridge-pilot unsupported mountPolicy: ${mountPolicy}`);
  }
  const defaultRemount = mountPolicy === 'session-start-and-post-compact';
  const postCompactRemount = config.postCompactRemount ?? defaultRemount;
  if (typeof postCompactRemount !== 'boolean') {
    throw new TypeError('memory-bridge-pilot config.postCompactRemount must be a boolean');
  }
  const remountIncludeShadowedUnits = config.remountIncludeShadowedUnits ?? true;
  if (typeof remountIncludeShadowedUnits !== 'boolean') {
    throw new TypeError('memory-bridge-pilot config.remountIncludeShadowedUnits must be a boolean');
  }
  const attributionLogPath = config.attributionLogPath ?? null;
  if (attributionLogPath !== null && (typeof attributionLogPath !== 'string' || attributionLogPath.trim().length === 0)) {
    throw new TypeError('memory-bridge-pilot config.attributionLogPath must be a non-empty string or null');
  }
  const scope = isForestMode ? null : (config.scope ?? { repo_ids: [config.repoId] });
  if (!isForestMode && (!scope || !Array.isArray(scope.repo_ids) || scope.repo_ids.length === 0)) {
    throw new TypeError('memory-bridge-pilot config.scope.repo_ids must be a non-empty array');
  }
  return {
    observeOnly: false,
    isForestMode,
    forestManifestPath: isForestMode ? config.forestManifestPath : null,
    actor: isForestMode ? config.actor : null,
    requestedRepoIds: isForestMode ? (config.requestedRepoIds ?? null) : null,
    requestedScopes: isForestMode ? (config.requestedScopes ?? null) : null,
    dbPath: config.dbPath,
    sourceStore: isForestMode ? null : config.sourceStore,
    repoId: isForestMode ? null : config.repoId,
    repoPath: isForestMode ? null : config.repoPath,
    repoCommit: isForestMode ? null : config.repoCommit,
    scope,
    topK,
    budgetBytes,
    recallMode,
    schemaVersion,
    catalogBudgetBytes,
    mountPolicy,
    postCompactRemount,
    remountIncludeShadowedUnits,
    attributionLogPath,
    traceLogPath,
    redactRules,
    requestId,
    taskId,
    resolveBinding,
  };
}

export function extractContentText(content) {
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content
      .map((part) => (typeof part === 'string' ? part : (part && part.type === 'text' && typeof part.text === 'string' ? part.text : '')))
      .filter(Boolean)
      .join('\n');
  }
  return '';
}

function extractMessageText(msg) {
  return extractContentText(msg?.content);
}

function extractUserQuery(messages) {
  if (!Array.isArray(messages)) return '';
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    const msg = messages[i];
    if (!msg || msg.role !== 'user') continue;
    const sourceKind = msg.source?.kind;
    if (sourceKind === 'runtime-context') continue;
    if (sourceKind === 'compact-checkpoint') continue;
    if (typeof sourceKind === 'string' && sourceKind.startsWith('plugin:')) continue;
    const text = extractMessageText(msg);
    const trimmed = text.trim();
    if (!trimmed) continue;
    if (/^<system-reminder>[\s\S]*<\/system-reminder>$/i.test(trimmed)) continue;
    return text;
  }
  return '';
}

function applyRedactRules(text, redactRules) {
  let out = text;
  for (const rule of redactRules ?? []) {
    out = out.split(rule.match).join(rule.replace);
  }
  return out;
}

function extractRuntimeContext(messages, redactRules) {
  if (!Array.isArray(messages)) {
    return {
      runtime_context_count: 0,
      runtime_context_bytes: 0,
      runtime_context_sha256: null,
      runtime_context_redacted_text: null,
      runtime_context_redacted_sha256: null,
    };
  }
  const texts = [];
  for (const msg of messages) {
    if (!msg) continue;
    const text = extractMessageText(msg);
    if (!text.trim()) continue;
    const isRuntimeKind = msg.source?.kind === 'runtime-context';
    const isReminderBody = msg.role === 'user' && /^<system-reminder>[\s\S]*<\/system-reminder>$/i.test(text.trim());
    if (isRuntimeKind || isReminderBody) {
      texts.push(text);
    }
  }
  if (texts.length === 0) {
    return {
      runtime_context_count: 0,
      runtime_context_bytes: 0,
      runtime_context_sha256: null,
      runtime_context_redacted_text: null,
      runtime_context_redacted_sha256: null,
    };
  }
  const joined = texts.join('\n');
  const redacted = applyRedactRules(joined, redactRules);
  return {
    runtime_context_count: texts.length,
    runtime_context_bytes: Buffer.byteLength(joined, 'utf8'),
    runtime_context_sha256: sha256(joined),
    runtime_context_redacted_text: redacted,
    runtime_context_redacted_sha256: sha256(redacted),
  };
}

function createSnapshotMessage(text, meta = null) {
  const sections = [{ name, text }];
  if (meta && typeof meta === 'object') {
    sections.push({ name: 'memory-bridge-meta', text: JSON.stringify(meta) });
  }
  return {
    id: randomUUID(),
    role: 'user',
    content: [{ type: 'text', text }],
    source: {
      kind: `plugin:${name}`,
      form: 'snapshot',
      sections,
    },
  };
}

function extractMemoryIdsFromSnapshotEvent(ev) {
  const out = [];
  const sections = ev?.data?.source?.sections;
  if (Array.isArray(sections)) {
    const metaSec = sections.find((s) => s?.name === 'memory-bridge-meta' && typeof s.text === 'string');
    if (metaSec) {
      try {
        const parsed = JSON.parse(metaSec.text);
        if (Array.isArray(parsed?.delivered_memory_ids)) {
          return parsed.delivered_memory_ids.filter((id) => typeof id === 'string' && id.length > 0);
        }
      } catch {
        // Fall through to text regex extraction.
      }
    }
  }
  const text = extractMessageText(ev?.data);
  const re = /^\[([a-zA-Z0-9_.:-]+)(?:\s*\||\])/gm;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (!m[1].startsWith('evidence:')) out.push(m[1]);
  }
  return out;
}

function inspectSessionCompaction(session, pluginName) {
  if (!session || typeof session.snapshotEvents !== 'function') {
    return {
      supported: false,
      latest_compaction_id: null,
      latest_compaction_end_seq: null,
      latest_compaction_summary: null,
      latest_compaction_summary_chars: 0,
      latest_compaction_summary_sha256: null,
      aggregated_compaction_ids: [],
      shadowed_seqs: [],
      shadowed_memory_ids: [],
      visible_surface_memory_ids: [],
      remounted_for_latest_compaction: false,
      has_plugin_snapshot_on_surface: false,
      prior_plugin_snapshot_count: 0,
    };
  }
  const events = session.snapshotEvents();
  const surfaceSet = new Set(session.surface?.nodes ?? []);
  const pluginKind = `plugin:${pluginName}`;

  const pluginSnapshots = [];
  const visibleMemoryIds = new Set();
  const successfulEnds = [];
  const summaryById = new Map();

  for (const ev of events) {
    if (ev?.type === 'user/message' && ev?.data?.source?.kind === pluginKind) {
      pluginSnapshots.push(ev);
      if (surfaceSet.has(ev.seq)) {
        for (const memId of extractMemoryIdsFromSnapshotEvent(ev)) {
          visibleMemoryIds.add(memId);
        }
      }
    } else if (ev?.type === 'compaction/end' && !ev?.data?.error && typeof ev?.data?.compactionId === 'string') {
      successfulEnds.push(ev);
    } else if (ev?.type === 'compaction/summary' && typeof ev?.data?.compactionId === 'string') {
      summaryById.set(ev.data.compactionId, ev);
    }
  }

  const priorPluginSnapshotCount = pluginSnapshots.length;
  const hasPluginSnapshotOnSurface = pluginSnapshots.some((ev) => surfaceSet.has(ev.seq));

  if (successfulEnds.length === 0) {
    return {
      supported: true,
      latest_compaction_id: null,
      latest_compaction_end_seq: null,
      latest_compaction_summary: null,
      latest_compaction_summary_chars: 0,
      latest_compaction_summary_sha256: null,
      aggregated_compaction_ids: [],
      shadowed_seqs: [],
      shadowed_memory_ids: [],
      visible_surface_memory_ids: [...visibleMemoryIds],
      remounted_for_latest_compaction: false,
      has_plugin_snapshot_on_surface: hasPluginSnapshotOnSurface,
      prior_plugin_snapshot_count: priorPluginSnapshotCount,
    };
  }

  const latestEnd = successfulEnds[successfulEnds.length - 1];
  const compactionId = latestEnd.data.compactionId;
  const compactionEndSeq = latestEnd.seq;
  const remountedForLatest = pluginSnapshots.some((ev) => ev.seq > compactionEndSeq && surfaceSet.has(ev.seq));

  let lastSnapshotBeforeLatestSeq = -1;
  for (const ev of pluginSnapshots) {
    if (ev.seq < compactionEndSeq && ev.seq > lastSnapshotBeforeLatestSeq) {
      lastSnapshotBeforeLatestSeq = ev.seq;
    }
  }

  const relevantEnds = successfulEnds.filter((ev) => ev.seq > lastSnapshotBeforeLatestSeq);
  const aggregatedCompactionIds = relevantEnds.map((ev) => ev.data.compactionId);
  const aggregatedShadowedSet = new Set();
  const aggregatedShadowedSeqs = [];
  let anyMissingShadowedSeqs = false;
  for (const endEv of relevantEnds) {
    const sumEv = summaryById.get(endEv.data.compactionId);
    const seqs = sumEv?.data?.shadowedSeqs;
    if (!Array.isArray(seqs) || seqs.length === 0) {
      anyMissingShadowedSeqs = true;
      continue;
    }
    for (const seq of seqs) {
      if (!aggregatedShadowedSet.has(seq)) {
        aggregatedShadowedSet.add(seq);
        aggregatedShadowedSeqs.push(seq);
      }
    }
  }

  let latestSummary = null;
  for (let i = relevantEnds.length - 1; i >= 0; i -= 1) {
    const sumEv = summaryById.get(relevantEnds[i].data.compactionId);
    const text = extractContentText(sumEv?.data?.summary).trim();
    if (text.length > 0) {
      latestSummary = text;
      break;
    }
  }

  let lastPriorEndSeq = -1;
  for (const ev of successfulEnds) {
    if (ev.seq < lastSnapshotBeforeLatestSeq && ev.seq > lastPriorEndSeq) {
      lastPriorEndSeq = ev.seq;
    }
  }

  const shadowedMemoryIds = [];
  const seenMem = new Set();
  for (let i = pluginSnapshots.length - 1; i >= 0; i -= 1) {
    const ev = pluginSnapshots[i];
    if (surfaceSet.has(ev.seq)) continue;
    const inShadowed =
      aggregatedShadowedSet.has(ev.seq) ||
      (anyMissingShadowedSeqs && ev.seq > lastPriorEndSeq && ev.seq < compactionEndSeq);
    if (!inShadowed) continue;
    for (const memId of extractMemoryIdsFromSnapshotEvent(ev)) {
      if (!visibleMemoryIds.has(memId) && !seenMem.has(memId)) {
        seenMem.add(memId);
        shadowedMemoryIds.push(memId);
      }
    }
  }

  return {
    supported: true,
    latest_compaction_id: compactionId,
    latest_compaction_end_seq: compactionEndSeq,
    latest_compaction_summary: latestSummary,
    latest_compaction_summary_chars: latestSummary ? latestSummary.length : 0,
    latest_compaction_summary_sha256: latestSummary ? sha256(latestSummary) : null,
    aggregated_compaction_ids: aggregatedCompactionIds,
    shadowed_seqs: aggregatedShadowedSeqs,
    shadowed_memory_ids: shadowedMemoryIds,
    visible_surface_memory_ids: [...visibleMemoryIds],
    remounted_for_latest_compaction: remountedForLatest,
    has_plugin_snapshot_on_surface: hasPluginSnapshotOnSurface,
    prior_plugin_snapshot_count: priorPluginSnapshotCount,
  };
}

function compactionTraceSummary(c) {
  return {
    supported: c.supported,
    latest_compaction_id: c.latest_compaction_id,
    latest_compaction_end_seq: c.latest_compaction_end_seq,
    latest_compaction_summary_chars: c.latest_compaction_summary_chars,
    latest_compaction_summary_sha256: c.latest_compaction_summary_sha256,
    aggregated_compaction_ids: c.aggregated_compaction_ids,
    shadowed_seqs_count: c.shadowed_seqs.length,
    shadowed_memory_ids: c.shadowed_memory_ids,
    visible_surface_memory_ids: c.visible_surface_memory_ids,
    remounted_for_latest_compaction_before: c.remounted_for_latest_compaction,
    has_plugin_snapshot_on_surface_before: c.has_plugin_snapshot_on_surface,
    prior_plugin_snapshot_count_before: c.prior_plugin_snapshot_count,
  };
}

function resolveSessionId(payload) {
  for (const cand of [
    payload?.sessionId,
    payload?.agent?.id,
    payload?.agent?.session?.id,
    payload?.agent?.sessionId,
  ]) {
    if (typeof cand === 'string' && cand.trim().length > 0) return cand;
  }
  return null;
}

function hasInjectedSnapshot(messages) {
  return Array.isArray(messages) && messages.some((m) => m?.source?.kind === `plugin:${name}`);
}

function appendTrace(traceLogPath, entry) {
  if (!traceLogPath) return;
  mkdirSync(path.dirname(traceLogPath), { recursive: true });
  appendFileSync(traceLogPath, `${JSON.stringify(entry)}\n`, 'utf8');
}

function sanitizeAttributionToken(value, maxChars = 64) {
  return String(value ?? '').replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ').trim().slice(0, maxChars);
}

function buildPriorCitationsFooter(attributionLogPath, sessionId, verifiedCitations, maxBytes = 512) {
  if (!attributionLogPath || !sessionId || !existsSync(attributionLogPath) || verifiedCitations.length === 0 || maxBytes <= 0) {
    return { footer: '', entries: [] };
  }
  const validPairs = new Set(verifiedCitations.map((c) => `${c.memory_id}\0${c.pointer_id}`));
  const validByPointer = new Map();
  for (const c of verifiedCitations) {
    if (!validByPointer.has(c.pointer_id)) validByPointer.set(c.pointer_id, new Set());
    validByPointer.get(c.pointer_id).add(c.memory_id);
  }
  const rawLines = readFileSync(attributionLogPath, 'utf8').split(/\r?\n/).filter(Boolean);
  const header = '[verified-prior-citations]';
  const lines = [header];
  const entries = [];
  let used = Buffer.byteLength(header, 'utf8');

  for (const raw of rawLines) {
    let rec;
    try {
      rec = JSON.parse(raw);
    } catch {
      continue;
    }
    if (!rec || rec.session_id !== sessionId) continue;
    const rawPairs = Array.isArray(rec.cited_pairs)
      ? rec.cited_pairs
      : (Array.isArray(rec.cited_pointer_ids)
        ? rec.cited_pointer_ids.flatMap((ptr) => {
          const mems = validByPointer.get(ptr);
          if (!mems || mems.size === 0) return [];
          return [...mems].sort().map((memory_id) => ({ pointer_id: ptr, memory_id }));
        })
        : []);
    const matched = [];
    const seen = new Set();
    for (const pair of rawPairs) {
      if (!pair || typeof pair.memory_id !== 'string' || typeof pair.pointer_id !== 'string') continue;
      const key = `${pair.memory_id}\0${pair.pointer_id}`;
      if (!validPairs.has(key) || seen.has(key)) continue;
      seen.add(key);
      matched.push({ memory_id: pair.memory_id, pointer_id: pair.pointer_id });
    }
    if (matched.length === 0) continue;
    const turnLabel = sanitizeAttributionToken(rec.turn_id ?? '?', 16);
    const respLabel = sanitizeAttributionToken(rec.response_id ?? '?', 48);
    const line = `turn=${turnLabel} response=${respLabel} cited=${matched.map((p) => `${p.memory_id}:${p.pointer_id}`).join(', ')}`;
    const lineBytes = Buffer.byteLength(`\n${line}`, 'utf8');
    if (used + lineBytes > maxBytes) break;
    lines.push(line);
    used += lineBytes;
    entries.push({ turn_id: rec.turn_id ?? null, response_id: rec.response_id ?? null, cited: matched });
  }
  return entries.length > 0 ? { footer: lines.join('\n'), entries } : { footer: '', entries: [] };
}

export function apply(ctx, rawConfig) {
  const cfg = normalizeConfig(rawConfig);
  const injectedTurns = new Set();
  const remountedCompactions = new Set();

  ctx.on('agent/pre-step', async (payload, next) => {
    const decision = await next();
    if (decision?.kind !== 'enter') return decision;

    const compaction = inspectSessionCompaction(payload?.agent?.session, name);
    const needsPostCompactRemount =
      !cfg.observeOnly &&
      cfg.postCompactRemount &&
      Boolean(compaction.latest_compaction_id) &&
      !compaction.remounted_for_latest_compaction;

    if (payload?.step !== 1 && !needsPostCompactRemount) return decision;

    const sessionId = resolveSessionId(payload);
    const turn = payload.turn ?? 0;
    const bindingMeta = (() => {
      const resolved = typeof cfg.resolveBinding === 'function' ? cfg.resolveBinding({ agent: payload?.agent, payload }) : null;
      const reqId = (typeof resolved?.request_id === 'string' && resolved.request_id.trim()) || cfg.requestId || null;
      const tId = (typeof resolved?.task_id === 'string' && resolved.task_id.trim()) || cfg.taskId || null;
      const out = {};
      if (reqId) out.request_id = reqId;
      if (tId) out.task_id = tId;
      return out;
    })();
    const turnKey = sessionId !== null ? `${sessionId}:${turn}` : null;
    const compactionKey = needsPostCompactRemount
      ? (sessionId !== null ? `${sessionId}:${compaction.latest_compaction_id}` : compaction.latest_compaction_id)
      : null;

    let dedupMode;
    if (needsPostCompactRemount) {
      dedupMode = sessionId !== null ? 'session-compaction' : 'compaction-id';
      if (remountedCompactions.has(compactionKey)) return decision;
    } else {
      dedupMode = turnKey !== null
        ? 'session-turn'
        : (cfg.observeOnly ? 'none-missing-session-id' : 'message-idempotent-only');
      if (turnKey !== null && injectedTurns.has(turnKey)) return decision;
      if (turnKey === null && !cfg.observeOnly && hasInjectedSnapshot(decision.messages)) return decision;
    }

    const query = extractUserQuery(decision.messages);
    const runtimeContext = extractRuntimeContext(decision.messages, cfg.redactRules);
    const decisionMessagesMeta = (decision.messages ?? []).map((m) => ({
      role: m?.role ?? null,
      source_kind: m?.source?.kind ?? null,
    }));

    if (cfg.observeOnly) {
      if (turnKey !== null) injectedTurns.add(turnKey);
      appendTrace(cfg.traceLogPath, {
        timestamp: new Date().toISOString(),
        mode: 'observe-only',
        injected: false,
        session_key: sessionId,
        ...bindingMeta,
        dedup_mode: dedupMode,
        turn,
        step: payload.step,
        query,
        compaction: compactionTraceSummary(compaction),
        decision_messages_meta: decisionMessagesMeta,
        ...runtimeContext,
      });
      return decision;
    }

    let trigger;
    if (needsPostCompactRemount) {
      trigger = 'post-compact';
    } else if (cfg.mountPolicy === 'every-turn') {
      trigger = 'every-turn';
    } else if (compaction.prior_plugin_snapshot_count === 0 || (!compaction.supported && turn <= 1)) {
      trigger = 'session-start';
    } else if (compaction.latest_compaction_id && !compaction.remounted_for_latest_compaction && !cfg.postCompactRemount) {
      trigger = 'skip-remount-disabled';
    } else if (compaction.supported && !compaction.has_plugin_snapshot_on_surface) {
      trigger = 'skip-surface-shadowed';
    } else {
      trigger = 'skip-surface-intact';
    }

    if (trigger.startsWith('skip-')) {
      if (turnKey !== null) injectedTurns.add(turnKey);
      appendTrace(cfg.traceLogPath, {
        timestamp: new Date().toISOString(),
        mode: 'inject',
        injected: false,
        trigger,
        session_key: sessionId,
        ...bindingMeta,
        dedup_mode: dedupMode,
        turn,
        step: payload.step,
        query,
        compaction: compactionTraceSummary(compaction),
        decision_messages_meta: decisionMessagesMeta,
        ...runtimeContext,
      });
      return decision;
    }

    const summarySnippet = trigger === 'post-compact' && compaction.latest_compaction_summary
      ? compaction.latest_compaction_summary.slice(0, 600)
      : '';
    const recallQuery = summarySnippet ? (query ? `${query}\n${summarySnippet}` : summarySnippet) : query;

    let runtimeScope = cfg.scope;
    let runtimeRepoCommits = cfg.isForestMode ? {} : { [cfg.repoId]: cfg.repoCommit };
    let runtimeMemoryRepos = cfg.isForestMode ? {} : { [cfg.repoId]: cfg.repoPath };
    let runtimeSourceStores = cfg.isForestMode ? {} : { [cfg.repoId]: cfg.sourceStore };
    let runtimeRepoPrecedence = null;
    let runtimeRepoConflictPolicies = null;
    let runtimeIndexedForestRevision = null;
    let forestMeta = null;
    let indexRevision;
    if (cfg.isForestMode) {
      const manifest = loadForestManifest(cfg.forestManifestPath);
      const forestCtx = prepareForestRecallContext({
        manifest,
        actor: cfg.actor,
        requestedRepoIds: cfg.requestedRepoIds,
        requestedScopes: cfg.requestedScopes,
        dbPath: cfg.dbPath,
      });
      if (forestCtx.status === 'denied') {
        if (turnKey !== null) injectedTurns.add(turnKey);
        appendTrace(cfg.traceLogPath, {
          timestamp: new Date().toISOString(),
          mode: 'inject',
          injected: false,
          trigger: 'skip-forest-denied',
          session_key: sessionId,
          ...bindingMeta,
          dedup_mode: dedupMode,
          turn,
          step: payload.step,
          query,
          forest_id: forestCtx.forest_id,
          forest_revision: null,
          live_forest_revision: null,
          forest_index_stale: false,
          allowed_repo_ids: [],
          denied_repo_ids: forestCtx.denied_repo_ids,
          compaction: compactionTraceSummary(compaction),
          decision_messages_meta: decisionMessagesMeta,
          ...runtimeContext,
        });
        return decision;
      }
      indexRevision = forestCtx.index_revision;
      runtimeScope = forestCtx.scope;
      runtimeRepoCommits = forestCtx.repo_commits;
      runtimeMemoryRepos = forestCtx.memory_repos;
      runtimeSourceStores = forestCtx.source_stores;
      runtimeRepoPrecedence = forestCtx.repo_precedence;
      runtimeRepoConflictPolicies = forestCtx.repo_conflict_policies;
      runtimeIndexedForestRevision = forestCtx.indexed_forest_revision;
      forestMeta = {
        forest_id: forestCtx.forest_id,
        forest_revision: forestCtx.indexed_forest_revision,
        live_forest_revision: forestCtx.live_forest_revision,
        allowed_repo_ids: forestCtx.allowed_repo_ids,
        denied_repo_ids: forestCtx.denied_repo_ids,
      };
    } else {
      indexRevision = await getIndexRevision(cfg.dbPath);
    }

    const plan = await planRecall({
      scope: runtimeScope,
      query: recallQuery,
      top_k: cfg.topK,
      budget_bytes: 100000,
      index_revision: indexRevision,
      repo_commits: runtimeRepoCommits,
      forest_revision: forestMeta?.live_forest_revision ?? null,
      recallMode: cfg.recallMode,
    });
    const episodes = await fetchRecall({
      plan,
      dbPath: cfg.dbPath,
      sourceStore: cfg.sourceStore,
      sourceStores: runtimeSourceStores,
      memoryRepos: runtimeMemoryRepos,
      repoPrecedence: runtimeRepoPrecedence,
      repoConflictPolicies: runtimeRepoConflictPolicies,
      indexedForestRevisionOverride: runtimeIndexedForestRevision,
    });
    if (forestMeta) {
      forestMeta.forest_revision = episodes.version_bound?.forest_revision ?? null;
      forestMeta.forest_index_stale = !episodes.version_bound?.bound;
    }

    const remountShadowedVerified = [];
    const remountShadowedRejected = [];
    const visibleSurfaceSet = new Set(compaction.visible_surface_memory_ids ?? []);
    let episodesForPacket = episodes;
    if (trigger === 'post-compact' && cfg.remountIncludeShadowedUnits && cfg.topK > 0 && compaction.shadowed_memory_ids.length > 0) {
      const reVerifiedHits = [];
      for (const memId of compaction.shadowed_memory_ids) {
        const expanded = await expandUnit({
          memoryId: memId,
          scope: runtimeScope,
          dbPath: cfg.dbPath,
          sourceStore: cfg.sourceStore,
          sourceStores: runtimeSourceStores,
          memoryRepos: runtimeMemoryRepos,
          repoCommits: runtimeRepoCommits,
          maxBytes: cfg.budgetBytes,
        });
        if (expanded.status === 'ok' && expanded.source_status === 'verified') {
          remountShadowedVerified.push(memId);
          reVerifiedHits.push({
            memory_id: expanded.memory_id,
            repo_id: expanded.repo_id,
            scope: expanded.scope,
            kind: expanded.kind,
            title: expanded.title,
            body: expanded.body,
            source_status: expanded.source_status,
            freshness: expanded.freshness,
            relation_status: expanded.relation_status ?? 'unknown',
            ...(Array.isArray(expanded.supersedes) && expanded.supersedes.length > 0 ? { supersedes: expanded.supersedes } : {}),
            ...(Array.isArray(expanded.superseded_by) && expanded.superseded_by.length > 0 ? { superseded_by: expanded.superseded_by } : {}),
            ...(expanded.superseded_outside_filter === true ? { superseded_outside_filter: true } : {}),
            ...(Array.isArray(expanded.contradicts) && expanded.contradicts.length > 0 ? { contradicts: expanded.contradicts } : {}),
            ...(expanded.contradicted_outside_filter === true ? { contradicted_outside_filter: true } : {}),
            ...(runtimeRepoPrecedence && Number.isFinite(runtimeRepoPrecedence[expanded.repo_id])
              ? { precedence: runtimeRepoPrecedence[expanded.repo_id] }
              : {}),
            ...(runtimeRepoConflictPolicies?.[expanded.repo_id]
              ? { conflict_policy: runtimeRepoConflictPolicies[expanded.repo_id] }
              : {}),
            repo_commit: expanded.repo_commit,
            evidence_refs: expanded.citations.map((c) => c.object_hash),
            source_refs: expanded.citations.map((c) => ({ ...c, kind: 'strong' })),
            degraded: expanded.degraded,
            remounted_from_shadowed: true,
          });
        } else {
          remountShadowedRejected.push({
            memory_id: memId,
            status: expanded.status,
            source_status: expanded.source_status ?? null,
            degraded: expanded.degraded ?? [],
          });
        }
      }
      const rejectedSet = new Set(remountShadowedRejected.map((r) => r.memory_id));
      const merged = [];
      const seen = new Set();
      for (const h of reVerifiedHits) {
        if (visibleSurfaceSet.has(h.memory_id)) continue;
        if (!seen.has(h.memory_id)) {
          seen.add(h.memory_id);
          merged.push(h);
        }
      }
      for (const h of episodes.hits) {
        if (rejectedSet.has(h.memory_id) || visibleSurfaceSet.has(h.memory_id)) continue;
        if (!seen.has(h.memory_id)) {
          seen.add(h.memory_id);
          merged.push(h);
        }
      }
      const finalMerged = (runtimeRepoPrecedence && merged.some((h) => Array.isArray(h.contradicts) && h.contradicts.length > 0))
        ? orderConflictingHits(merged, runtimeRepoPrecedence)
        : merged;
      episodesForPacket = { ...episodes, hits: finalMerged.slice(0, cfg.topK) };
    } else if (trigger === 'post-compact' && visibleSurfaceSet.size > 0) {
      episodesForPacket = {
        ...episodes,
        hits: episodes.hits.filter((h) => !visibleSurfaceSet.has(h.memory_id)).slice(0, cfg.topK),
      };
    }

    let packet = buildPacket(episodesForPacket, {
      schemaVersion: cfg.schemaVersion,
      maxBytes: cfg.budgetBytes,
      catalogBudgetBytes: cfg.catalogBudgetBytes,
    });

    const extractVerifiedCitations = (pkt) => {
      const out = [];
      for (const ev of pkt.evidence ?? []) {
        for (const c of ev.citations ?? []) {
          out.push({
            memory_id: ev.memory_id,
            pointer_id: c.pointer_id,
            asset_id: c.asset_id,
            locator: c.locator,
            repo_commit: c.repo_commit,
          });
        }
      }
      return out;
    };

    if (compactionKey !== null) remountedCompactions.add(compactionKey);
    if (payload.step === 1 && turnKey !== null) injectedTurns.add(turnKey);
    let verifiedCitations = extractVerifiedCitations(packet);
    let priorCitations = { footer: '', entries: [] };
    if (trigger === 'post-compact' && cfg.attributionLogPath !== null) {
      const remaining = Math.max(0, cfg.budgetBytes - packet.bytes - 2);
      priorCitations = buildPriorCitationsFooter(
        cfg.attributionLogPath,
        sessionId,
        verifiedCitations,
        Math.min(512, remaining),
      );
      if (priorCitations.footer.length === 0 && remaining < 512 && cfg.budgetBytes >= 256) {
        const probeCap = Math.min(512, Math.floor(cfg.budgetBytes / 4));
        const probe = buildPriorCitationsFooter(cfg.attributionLogPath, sessionId, verifiedCitations, probeCap);
        if (probe.footer.length > 0) {
          const reserveBytes = Buffer.byteLength(probe.footer, 'utf8') + 2;
          const reducedMaxBytes = Math.max(0, cfg.budgetBytes - reserveBytes);
          const reducedCatalogBudget = Math.min(cfg.catalogBudgetBytes, reducedMaxBytes);
          packet = buildPacket(episodesForPacket, {
            schemaVersion: cfg.schemaVersion,
            maxBytes: reducedMaxBytes,
            catalogBudgetBytes: reducedCatalogBudget,
          });
          verifiedCitations = extractVerifiedCitations(packet);
          priorCitations = buildPriorCitationsFooter(
            cfg.attributionLogPath,
            sessionId,
            verifiedCitations,
            Math.min(512, Math.max(0, cfg.budgetBytes - packet.bytes - 2)),
          );
        }
      }
    }
    const deliveredMemoryIds = (packet.evidence ?? []).map((e) => e.memory_id);
    const deliveredPointers = verifiedCitations.map((c) => ({
      memory_id: c.memory_id,
      pointer_id: c.pointer_id,
    }));
    const snapshotText = priorCitations.footer
      ? `${packet.content}\n\n${priorCitations.footer}`
      : packet.content;
    const snapshotBytes = Buffer.byteLength(snapshotText, 'utf8');
    if (snapshotBytes > cfg.budgetBytes) {
      throw new Error(`memory-bridge-pilot snapshotBytes (${snapshotBytes}) exceeded budgetBytes (${cfg.budgetBytes})`);
    }
    const snapshotSha256 = sha256(snapshotText);

    appendTrace(cfg.traceLogPath, {
      timestamp: new Date().toISOString(),
      mode: 'inject',
      injected: true,
      trigger,
      session_key: sessionId,
      dedup_mode: dedupMode,
      turn,
      step: payload.step,
      query,
      ...bindingMeta,
      recall_query_used_summary: Boolean(summarySnippet),
      compaction: compactionTraceSummary(compaction),
      remount_shadowed_verified: remountShadowedVerified,
      remount_shadowed_rejected: remountShadowedRejected,
      decision_messages_meta: decisionMessagesMeta,
      ...runtimeContext,
      recall_mode: cfg.recallMode,
      schema_version: packet.schema_version,
      index_revision: episodes.index_revision,
      ...(forestMeta ?? {}),
      hits_count: episodesForPacket.hits.length,
      delivered_memory_ids: deliveredMemoryIds,
      verified_citations: verifiedCitations,
      ...(cfg.attributionLogPath !== null ? {
        citation_history_appended: priorCitations.footer.length > 0,
        citation_history_bytes: priorCitations.footer ? Buffer.byteLength(priorCitations.footer, 'utf8') : 0,
        citation_history_entries: priorCitations.entries,
      } : {}),
      packet_bytes: packet.bytes,
      packet_sha256: sha256(packet.content),
      snapshot_bytes: snapshotBytes,
      snapshot_sha256: snapshotSha256,
      degraded: (episodes.degraded ?? []).map((d) => d.reason),
      no_match: episodes.no_match ?? null,
    });

    return {
      ...decision,
      messages: [
        ...(decision.messages ?? []),
        createSnapshotMessage(snapshotText, {
          trigger,
          compaction_id: trigger === 'post-compact' ? compaction.latest_compaction_id : null,
          delivered_memory_ids: deliveredMemoryIds,
          delivered_pointers: deliveredPointers,
        }),
      ],
    };
  }, { prepend: true });
}
