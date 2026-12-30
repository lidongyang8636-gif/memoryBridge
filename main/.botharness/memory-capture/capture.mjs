import { createHash, randomUUID } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import {
  access,
  appendFile,
  mkdir,
  open,
  readFile,
  readdir,
  rename,
  stat,
  copyFile,
  unlink,
  writeFile,
} from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { contentId, exclusive } from './io.mjs';

export const DEFAULT_MAX_EVENT_BYTES = 8 * 1024;
export const DEFAULT_ROTATE_BYTES = 8 * 1024 * 1024;

const STORE_PARTS = [
  'tmp',
  'objects/sha256',
  'events',
  'quarantine',
  'state',
  'source-manifest',
];

export function sourceStorePath(root) {
  return path.join(root, 'source-store');
}

export async function initSourceStore(root) {
  const store = sourceStorePath(root);
  await Promise.all(STORE_PARTS.map((part) => mkdir(path.join(store, part), { recursive: true })));
  return store;
}

export function safeSessionId(sessionId) {
  if (typeof sessionId !== 'string' || sessionId.length === 0 || sessionId === '.' || sessionId === '..') {
    throw new TypeError('event.sessionId must be a non-empty safe string');
  }
  const safe = sessionId.replace(/[^A-Za-z0-9._-]/g, '_');
  if (safe === sessionId && safe.length <= 80 && !/^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(safe) && !safe.endsWith('.')) return safe;
  return `${safe.slice(0, 80)}-${sha256Hex(sessionId).slice(0, 24)}`;
}

function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex');
}

function validateEvent(event) {
  if (!event || typeof event !== 'object') throw new TypeError('event must be an object');
  if (!Number.isSafeInteger(event.seq) || event.seq < 0) throw new TypeError('event.seq must be a non-negative integer');
  if (typeof event.type !== 'string' || event.type.length === 0) throw new TypeError('event.type must be a non-empty string');
  if (!(typeof event.time === 'string' && !Number.isNaN(Date.parse(event.time))) &&
      !(typeof event.time === 'number' && Number.isFinite(event.time))) throw new TypeError('event.time must be a valid host timestamp');
  safeSessionId(event.sessionId);
}

function isBigData(data, maxEventBytes) {
  return Buffer.byteLength(JSON.stringify(data ?? null), 'utf8') > maxEventBytes;
}

async function exists(filePath) {
  try {
    await access(filePath, fsConstants.F_OK);
    return true;
  } catch {
    return false;
  }
}

async function fsyncFile(filePath) {
  const handle = await open(filePath, 'r+');
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function appendDurable(filePath, content) {
  await appendFile(filePath, content, 'utf8');
  await fsyncFile(filePath);
}

async function atomicWrite(filePath, content) {
  const temp = `${filePath}.${randomUUID()}.tmp`;
  await writeFile(temp, content, 'utf8');
  await fsyncFile(temp);
  await rename(temp, filePath);
}

async function readJsonLines(filePath, { repairPartial = false, quarantineRoot = null } = {}) {
  let content;
  try {
    content = await readFile(filePath, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return [];
    throw error;
  }
  const lines = content.split(/\r?\n/);
  const parsed = [];
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (!line) continue;
    try {
      parsed.push(JSON.parse(line));
    } catch (error) {
      const isTrailingPartial = repairPartial
        && !content.endsWith('\n')
        && !lines.slice(index + 1).some(Boolean);
      if (isTrailingPartial) {
        const bytes = await readFile(filePath);
        await quarantineBytes(quarantineRoot, filePath, bytes);
        const repaired = lines.slice(0, index).join('\n');
        await atomicWrite(filePath, repaired ? `${repaired}\n` : '');
        return parsed;
      }
      error.message = `${filePath}:${index + 1}: ${error.message}`;
      throw error;
    }
  }
  if (repairPartial && content.length > 0 && !content.endsWith('\n')) {
    await quarantineBytes(quarantineRoot, filePath, Buffer.from(content));
    await atomicWrite(filePath, `${content}\n`);
  }
  return parsed;
}

async function quarantineBytes(store, originalPath, bytes) {
  if (!store) throw new Error('repair requires an explicit quarantine root');
  const name = `${path.basename(originalPath)}.${Date.now()}.${randomUUID()}.corrupt`;
  const target = path.join(store, 'quarantine', name);
  await mkdir(path.dirname(target), { recursive: true });
  await writeFile(target, bytes);
  await fsyncFile(target);
}

function eventFileOrder(a, b) {
  const order = (name) => Number(name.match(/\.jsonl\.(\d+)$/)?.[1] ?? Infinity);
  return order(a) - order(b) || a.localeCompare(b);
}

export async function listSessionEventFiles(root, sessionId) {
  const eventsDir = path.join(sourceStorePath(root), 'events');
  const base = safeSessionId(sessionId);
  const segmentDir = path.join(eventsDir, base);
  if (await exists(segmentDir)) {
    const segmentFiles = (await readdir(segmentDir))
      .filter((name) => /^\d{6}\.(open|sealed)\.jsonl$/.test(name))
      .sort()
      .map((name) => path.join(segmentDir, name));
    if (segmentFiles.length > 0) return segmentFiles;
  }
  const names = await readdir(eventsDir).catch((error) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  return names
    .filter((name) => name === `${base}.jsonl` || name.startsWith(`${base}.jsonl.`))
    .sort(eventFileOrder)
    .map((name) => path.join(eventsDir, name));
}

export async function readCapturedEvents(root, sessionId, { repairPartial = false } = {}) {
  const files = await listSessionEventFiles(root, sessionId);
  const rows = [];
  for (const filePath of files) {
    const name = path.basename(filePath);
    const mutable = name.endsWith('.open.jsonl') || name === `${safeSessionId(sessionId)}.jsonl`;
    rows.push(...await readJsonLines(filePath, { repairPartial: repairPartial && mutable, quarantineRoot: sourceStorePath(root) }));
  }
  return rows;
}

async function rotateIfNeeded(filePath, rotateBytes) {
  const info = await stat(filePath).catch((error) => {
    if (error.code === 'ENOENT') return null;
    throw error;
  });
  if (!info || info.size < rotateBytes) return false;
  const directory = path.dirname(filePath);
  const base = path.basename(filePath);
  const siblings = await readdir(directory);
  const suffixes = siblings
    .filter((name) => name.startsWith(`${base}.`))
    .map((name) => Number(name.slice(base.length + 1)))
    .filter(Number.isSafeInteger);
  const next = suffixes.length === 0 ? 1 : Math.max(...suffixes) + 1;
  await rename(filePath, `${filePath}.${next}`);
  return true;
}

async function appendSegmentEvent(store, sessionId, row) {
  const safe = safeSessionId(sessionId);
  const sessionDir = path.join(store, 'events', safe);
  const metaDir = path.join(store, 'segments', safe);
  await mkdir(sessionDir, { recursive: true });
  await mkdir(metaDir, { recursive: true });
  const metaNames = (await readdir(metaDir)).filter((name) => /^\d{6}\.json$/.test(name)).sort();
  let metadata;
  let metadataPath;
  for (const name of metaNames) {
    const candidatePath = path.join(metaDir, name);
    const candidate = JSON.parse(await readFile(candidatePath, 'utf8'));
    if (candidate.state === 'open') {
      metadata = candidate;
      metadataPath = candidatePath;
      break;
    }
  }
  if (!metadata) {
    const segment = metaNames.length;
    metadata = {
      sessionId,
      segment,
      state: 'open',
      file: `${String(segment).padStart(6, '0')}.open.jsonl`,
      count: 0,
      firstSeq: row.seq,
      lastSeq: row.seq - 1,
      size: 0,
      sha256: `sha256:${sha256Hex('')}`,
    };
    metadataPath = path.join(metaDir, `${String(segment).padStart(6, '0')}.json`);
  }
  const segmentPath = path.join(sessionDir, metadata.file);
  await appendDurable(segmentPath, `${JSON.stringify(row)}\n`);
  const bytes = await readFile(segmentPath);
  const updated = {
    ...metadata,
    count: metadata.count + 1,
    firstSeq: metadata.count === 0 ? row.seq : metadata.firstSeq,
    lastSeq: row.seq,
    size: bytes.length,
    sha256: `sha256:${sha256Hex(bytes)}`,
  };
  await atomicWrite(metadataPath, `${JSON.stringify(updated, null, 2)}\n`);
  return updated;
}

async function ensureCasObject(store, hash, bytes) {
  bytes = Buffer.from(bytes);
  const hex = hash.slice('sha256:'.length);
  const relative = path.join('objects', 'sha256', hex.slice(0, 2), hex.slice(2, 4), hex);
  const target = path.join(store, relative);
  if (await exists(target)) {
    const existing = await readFile(target);
    if (sha256Hex(existing) !== hex || !existing.equals(bytes)) throw new Error(`CAS hash mismatch at ${target}`);
    return relative.replaceAll(path.sep, '/');
  }
  await mkdir(path.dirname(target), { recursive: true });
  const temp = path.join(store, 'tmp', randomUUID());
  await writeFile(temp, bytes);
  await fsyncFile(temp);
  await rename(temp, target);
  return relative.replaceAll(path.sep, '/');
}

function captureId(sessionId, seq, hash) {
  return `cap_${sha256Hex(sessionId).slice(0, 24)}_${String(seq).padStart(6, '0')}`;
}

function assetId(hash) {
  return contentId('asset', hash);
}

function eventId(sessionId, seq, type, hash) {
  return contentId('evt', JSON.stringify([sessionId, seq, type, hash]));
}

async function readManifestRows(store, { repairPartial = false } = {}) {
  const directory = path.join(store, 'source-manifest');
  const names = (await readdir(directory).catch((error) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  })).filter((name) => name.endsWith('.jsonl')).sort();
  const rows = [];
  for (const name of names) rows.push(...await readJsonLines(path.join(directory, name), { repairPartial: repairPartial && name === names.at(-1), quarantineRoot: store }));
  return rows;
}

function manifestName(capturedAt) {
  return `${capturedAt.slice(0, 7)}.jsonl`;
}

export function normalizeSessionEvents(input) {
  if (!Array.isArray(input)) throw new TypeError('capture input must be an array');
  const normalized = [];
  for (const item of input) {
    if (Array.isArray(item?.payload?.log)) {
      const sessionId = item.sessionId ?? item.payload?.header?.sessionId ?? item.payload?.header?.id;
      normalized.push(...item.payload.log.map((event) => ({ ...event, sessionId: event.sessionId ?? sessionId })));
    } else {
      normalized.push(item);
    }
  }
  return normalized;
}

export function createCapture(options = {}) {
  const root = path.resolve(options.root ?? process.cwd());
  const maxEventBytes = options.maxEventBytes ?? DEFAULT_MAX_EVENT_BYTES;
  const rotateBytes = options.rotateBytes ?? DEFAULT_ROTATE_BYTES;
  const now = options.now ?? (() => new Date());
  let storeEventTypes = null;
  if (options.storeEventTypes !== undefined && options.storeEventTypes !== null) {
    if (!Array.isArray(options.storeEventTypes) || options.storeEventTypes.some((t) => typeof t !== 'string' || t.length === 0)) {
      throw new TypeError('storeEventTypes must be an array of non-empty strings');
    }
    storeEventTypes = new Set(options.storeEventTypes);
  }
  let queue = Promise.resolve();

  async function captureInternal(input) {
    const store = await initSourceStore(root);
    const events = normalizeSessionEvents(input);
    const accepted = [];
    const bySession = new Map();

    for (const event of events) {
      validateEvent(event);
      if (!bySession.has(event.sessionId)) bySession.set(event.sessionId, []);
      bySession.get(event.sessionId).push(event);
    }

    for (const [sessionId, sessionEvents] of bySession) {
      const existing = await readCapturedEvents(root, sessionId, { repairPartial: true });
      const seen = new Map(existing.map((row) => [row.seq, row]));
      const sessionBase = safeSessionId(sessionId);
      const eventFile = path.join(store, 'events', `${sessionBase}.jsonl`);
      const hasSegments = await exists(path.join(store, 'events', sessionBase));
      const cursorFile = path.join(store, 'state', `${sessionBase}.cursor`);
      let lastSeq = existing.reduce((max, row) => Math.max(max, row.seq), -1);

      for (const event of sessionEvents) {
        if (seen.has(event.seq)) {
          const prior = seen.get(event.seq);
          if (prior.type !== event.type || prior.time !== event.time || JSON.stringify(prior.data ?? null) !== JSON.stringify(event.data ?? null)) {
            throw new Error('capture-id-collision: same session/seq with different payload');
          }
          continue;
        }
        if (event.seq < lastSeq) throw new Error('out-of-order event would change persisted sequence');
        const serializedData = JSON.stringify(event.data ?? null);
        const hash = `sha256:${sha256Hex(serializedData)}`;
        const shouldStore = event.type === 'tool/result'
          || (storeEventTypes !== null && storeEventTypes.has(event.type))
          || isBigData(event.data, maxEventBytes);
        const capturedAt = now().toISOString();
        const captureIdValue = captureId(sessionId, event.seq, hash);
        const assetIdValue = assetId(hash);
        const order = [];
        let objectPath;

        if (shouldStore) {
          objectPath = await ensureCasObject(store, hash, serializedData);
          order.push('object');
          await options.fault?.('after-object');
          const manifest = {
            assetId: assetIdValue,
            objectHash: hash,
            objectPath,
            size: Buffer.byteLength(serializedData),
            mime: 'application/json',
            captureId: captureIdValue,
            locatorHint: { sessionId, turn: event.data?.turn ?? null, seq: event.seq },
            capturedAt,
            schemaVersion: 1,
          };
          const manifestPath = path.join(store, 'source-manifest', manifestName(capturedAt));
          const manifestRows = await readManifestRows(store, { repairPartial: true });
          if (!manifestRows.some((row) => row.captureId === captureIdValue)) {
            await appendDurable(manifestPath, `${JSON.stringify(manifest)}\n`);
          } else if (manifestRows.some(row => row.captureId === captureIdValue && row.objectHash !== hash)) {
            throw new Error('capture-id-collision in manifest');
          }
          order.push('manifest');
          await options.fault?.('after-manifest');
        }

        const row = {
          event_id: eventId(sessionId, event.seq, event.type, hash),
          sessionId,
          type: event.type,
          seq: event.seq,
          time: event.time,
          data: event.data,
          capture_id: captureIdValue,
          ...(objectPath ? { asset_id: assetIdValue, object_hash: hash, object_path: objectPath } : {}),
        };
        if (hasSegments) {
          await appendSegmentEvent(store, sessionId, row);
        } else {
          await rotateIfNeeded(eventFile, rotateBytes);
          await appendDurable(eventFile, `${JSON.stringify(row)}\n`);
        }
        order.push('event');
        await options.fault?.('after-event');
        lastSeq = Math.max(lastSeq, event.seq);
        await atomicWrite(cursorFile, `${JSON.stringify({ sessionId, lastSeq, updatedAt: capturedAt })}\n`);
        order.push('cursor');
        await options.fault?.('after-cursor');
        seen.set(event.seq, row);
        accepted.push({ ...row, order });
      }
    }
    return accepted;
  }

  return {
    async capture(input) {
      const run = queue.then(async () => {
        const store = await initSourceStore(root);
        return exclusive(path.join(store, 'state'), () => captureInternal(input));
      });
      queue = run.catch(() => {});
      return run;
    },
  };
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const text = Buffer.concat(chunks).toString('utf8').trim();
  if (!text) return [];
  const parsed = JSON.parse(text);
  return Array.isArray(parsed) ? parsed : [parsed];
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = process.env.MEMORY_SOURCE_ROOT ?? path.join(process.cwd(), 'runtime', 'capture');
  const events = await readStdin();
  const accepted = await createCapture({ root }).capture(events);
  process.stdout.write(`${JSON.stringify({ accepted: accepted.length, rows: accepted }, null, 2)}\n`);
}
