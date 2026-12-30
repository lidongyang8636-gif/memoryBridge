// evidence 通道：直接检索 source store 的 events（含 open 段）与 CAS 对象可读文本。
// 默认关闭：只有 planRecall({ channels: ['units','evidence'] }) 才会被 fetchRecall 调用。
// 所有命中一律 source_status='unknown' + channel='evidence'，不冒充已提交/已验证的记忆。
import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { queryTerms } from './rank.mjs';
import { canonical } from '../memory-capture/io.mjs';

const WORD = /[\p{Script=Han}]+|[A-Za-z0-9_.-]+/gu;
const OPERATOR_WORDS = new Set([
  'and', 'or', 'not', 'near', 'delete', 'drop', 'insert', 'update', 'select',
  'from', 'where', 'union', 'all', 'memory_fts',
]);
// evidence 通道只检索「承载自然语言内容」的事件类型；结构性事件（permission/preset、
// step/start、request/header 等）不带可读正文，纳入只会产生噪声碰撞。
const CONTENT_TYPES = new Set(['user/message', 'assistant/message', 'system/message']);

/** evidence 通道的词过滤：丢掉 单汉字 / 纯数字日期 / FTS 操作词 —— 这些太泛，只看会产生噪声碰撞。 */
export function evidenceTerms(query) {
  const chunks = query.match(WORD) ?? [];
  return [...new Set(chunks.map((s) => s.trim()).filter(Boolean))]
    .filter((t) => !OPERATOR_WORDS.has(t.toLowerCase()))
    .filter((t) => !(t.length === 1 && /[\p{Script=Han}]/u.test(t)))
    .filter((t) => !/^[\d\-.:/]+$/.test(t));
}

function collectStrings(value, acc = []) {
  if (typeof value === 'string') acc.push(value);
  else if (Array.isArray(value)) value.forEach((v) => collectStrings(v, acc));
  else if (value && typeof value === 'object') Object.values(value).forEach((v) => collectStrings(v, acc));
  return acc;
}

async function walk(dir) {
  const out = [];
  const entries = await readdir(dir, { withFileTypes: true }).catch((error) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...await walk(full));
    else out.push(full);
  }
  return out;
}

// 去重用的文本归一化：抹掉 uuid / capture_id / 长十六进制等易变标识，只留可读正文，
// 让"跨 session 复述同一问题/答案"的重复内容能折叠为一条代表。
function normalizeForDedupe(text) {
  return text
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '')
    .replace(/cap_[A-Za-z0-9_]+/g, '')
    .replace(/\b[0-9a-f]{12,}\b/gi, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function makeSnippet(text, matchedTerms, maxLen = 300) {
  const lower = text.toLowerCase();
  let best = -1;
  for (const term of matchedTerms) {
    const idx = lower.indexOf(term.toLowerCase());
    if (idx >= 0 && (best < 0 || idx < best)) best = idx;
  }
  if (best < 0) best = 0;
  const start = Math.max(0, best - Math.floor(maxLen / 3));
  const slice = text.slice(start, start + maxLen).replace(/\s+/g, ' ').trim();
  return slice;
}

/** 建立 event 索引（内存态，每次调用现场扫；不落人造 fixture）。 */
async function loadEvents(sourceStore) {
  const eventsDir = path.join(sourceStore, 'events');
  const files = (await walk(eventsDir)).filter((file) => file.endsWith('.jsonl')).sort();
  const objectsRoot = path.join(sourceStore, 'objects/sha256');
  const objectCache = new Map();
  async function objectText(hash) {
    if (!hash) return '';
    if (objectCache.has(hash)) return objectCache.get(hash);
    const hex = String(hash).replace(/^sha256:/, '');
    const abs = path.join(objectsRoot, hex.slice(0, 2), hex.slice(2, 4), hex);
    const raw = await readFile(abs, 'utf8').catch(() => '');
    let text = raw;
    try { text = collectStrings(JSON.parse(raw)).join('\n'); } catch { /* keep raw */ }
    objectCache.set(hash, text);
    return text;
  }
  const events = [];
  for (const file of files) {
    const state = file.endsWith('.open.jsonl') ? 'open' : 'sealed';
    const rows = (await readFile(file, 'utf8')).split(/\r?\n/).filter(Boolean);
    for (const line of rows) {
      let row;
      try { row = JSON.parse(line); } catch { continue; }
      const inline = collectStrings(row.data).join('\n');
      const casText = row.object_hash ? await objectText(row.object_hash) : '';
      const text = [inline, casText].filter(Boolean).join('\n');
      events.push({
        event_id: row.event_id ?? null,
        session_id: row.sessionId ?? null,
        seq: Number.isSafeInteger(row.seq) ? row.seq : null,
        type: row.type ?? null,
        object_hash: row.object_hash ?? null,
        event_hash: `sha256:${createHash('sha256').update(canonical(row.data ?? null)).digest('hex')}`,
        state,
        text,
      });
    }
  }
  return events;
}

/**
 * 检索 evidence 通道。
 * @returns {{ hits: object[], degraded: string[], termCount: number }}
 * 每个 hit: { event_id, session_id, seq, type, object_hash, snippet, source_status:'unknown', channel:'evidence', matched_terms, score }
 */
export async function searchEvidence({ sourceStore, query, topK = 8, snippetLen = 300 }) {
  if (!sourceStore) return { hits: [], degraded: ['evidence-source-unbound'], termCount: 0 };
  const terms = evidenceTerms(query).map((t) => t.toLowerCase());
  if (terms.length === 0) return { hits: [], degraded: ['evidence-no-terms'], termCount: 0 };

  const events = await loadEvents(sourceStore);
  const df = new Map(terms.map((t) => [t, 0]));
  const candidates = [];
  for (const event of events) {
    if (!event.text) continue;
    if (!CONTENT_TYPES.has(event.type)) continue;   // 只检索内容型事件
    const hay = event.text.toLowerCase();
    const matched = terms.filter((t) => hay.includes(t));
    if (matched.length === 0) continue;
    for (const t of matched) df.set(t, (df.get(t) ?? 0) + 1);
    candidates.push({ event, matched });
  }
  if (candidates.length === 0) return { hits: [], degraded: ['evidence-no-match'], termCount: terms.length };

  const scored = candidates.map(({ event, matched }) => {
    // IDF 式稀有度加权：越稀有的词命中越值钱，抑制 "web/profile" 这类泛词淹没
    const score = matched.reduce((sum, t) => sum + 1 / (df.get(t) || 1), 0);
    return {
      event_id: event.event_id,
      session_id: event.session_id,
      seq: event.seq,
      type: event.type,
      object_hash: event.object_hash,
      event_hash: event.event_hash,
      snippet: makeSnippet(event.text, matched, snippetLen),
      source_status: 'unknown',
      channel: 'evidence',
      segment_state: event.state,
      matched_terms: matched,
      score: Number(score.toFixed(6)),
      content_key: createHash('sha256').update(normalizeForDedupe(event.text)).digest('hex'),
    };
  });
  scored.sort((a, b) => b.score - a.score
    || String(a.session_id).localeCompare(String(b.session_id))
    || (a.seq ?? 0) - (b.seq ?? 0));

  // 按「内容哈希」去重：同一 payload 会跨 session/段重复出现；代表项优先取 open 段
  // （以此证明 open 段事件同样被检索到），其次分数高者。
  const byContent = new Map();
  for (const hit of scored) {
    const current = byContent.get(hit.content_key);
    if (!current) { byContent.set(hit.content_key, hit); continue; }
    const better = hit.segment_state === 'open' && current.segment_state !== 'open';
    if (better) byContent.set(hit.content_key, hit);
  }
  const deduped = [...byContent.values()]
    .sort((a, b) => b.score - a.score
      || String(a.session_id).localeCompare(String(b.session_id))
      || (a.seq ?? 0) - (b.seq ?? 0))
    .map(({ content_key, ...hit }) => hit);
  const stats = {
    matched_events: candidates.length,
    matched_sealed: candidates.filter((c) => c.event.state === 'sealed').length,
    matched_open: candidates.filter((c) => c.event.state === 'open').length,
    distinct_contents: byContent.size,
  };
  return { hits: deduped.slice(0, topK), degraded: [], termCount: terms.length, stats };
}
