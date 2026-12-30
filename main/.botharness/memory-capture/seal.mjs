import { createHash } from 'node:crypto';
import { mkdir, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { readCapturedEvents, safeSessionId, sourceStorePath } from './capture.mjs';
import { atomic } from './io.mjs';

function sha256(bytes) {
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

function metadataFor({ sessionId, segment, state, file, bytes }) {
  const text = bytes.toString('utf8');
  if (bytes.length > 0 && !text.endsWith('\n')) throw new Error('segment must end with LF');
  const rows = text.split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line));
  if (rows.some((row, index) => row.sessionId !== sessionId || !Number.isSafeInteger(row.seq)
      || (index > 0 && rows[index - 1].seq >= row.seq))) {
    throw new Error('segment rows have invalid session or sequence order');
  }
  return {
    sessionId,
    segment,
    state,
    file,
    count: rows.length,
    firstSeq: rows[0]?.seq ?? null,
    lastSeq: rows.at(-1)?.seq ?? null,
    size: bytes.length,
    sha256: sha256(bytes),
    encoding: 'utf-8',
    line_ending: 'LF',
  };
}

const finalMetadataName = (segment) => `${String(segment).padStart(6, '0')}.json`;
const pendingMetadataName = (segment) => `${String(segment).padStart(6, '0')}.pending.json`;

async function recoverPendingMetadata({ metaDir, sessionDir, sessionId }) {
  const names = (await readdir(metaDir).catch((error) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  })).filter((name) => name.endsWith('.pending.json')).sort();
  for (const name of names) {
    const pendingPath = path.join(metaDir, name);
    let pending;
    try {
      pending = JSON.parse(await readFile(pendingPath, 'utf8'));
    } catch {
      continue;
    }
    const metadata = pending.metadata;
    if (!metadata?.file) continue;
    const filePath = path.join(sessionDir, metadata.file);
    const bytes = await readFile(filePath).catch(() => null);
    if (!bytes) continue;
    let actual;
    try {
      actual = metadataFor({ sessionId, ...metadata, bytes });
    } catch {
      continue;
    }
    if (!['count', 'firstSeq', 'lastSeq', 'size', 'sha256'].every(key => metadata[key] === actual[key])) {
      continue;
    }
    await atomic(path.join(metaDir, finalMetadataName(metadata.segment)), `${JSON.stringify(actual, null, 2)}\n`);
    await rm(pendingPath, { force: true });
  }
}

async function writePendingMetadata(metaDir, metadata) {
  await atomic(
    path.join(metaDir, pendingMetadataName(metadata.segment)),
    `${JSON.stringify({ schemaVersion: 1, metadata })}\n`,
  );
}

export async function hasPendingSegmentMetadata({ root, sessionId }) {
  const store = sourceStorePath(root);
  const metaDir = path.join(store, 'segments', safeSessionId(sessionId));
  const names = await readdir(metaDir).catch((error) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  return names.some((name) => name.endsWith('.pending.json'));
}

export async function verifySegments({ root, sessionId, readOnly = false }) {
  const store = sourceStorePath(root);
  const sessionDir = path.join(store, 'events', safeSessionId(sessionId));
  const metaDir = path.join(store, 'segments', safeSessionId(sessionId));
  if (!readOnly) await recoverPendingMetadata({ metaDir, sessionDir, sessionId });
  const names = (await readdir(metaDir).catch((error) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  })).filter((name) => /^\d{6}\.json$/.test(name)).sort();
  const results = [];
  for (const name of names) {
    const metadata = JSON.parse(await readFile(path.join(metaDir, name), 'utf8'));
    const expectedFile = `${String(metadata.segment).padStart(6, '0')}.${metadata.state}.jsonl`;
    const filePath = metadata.file === expectedFile ? path.join(sessionDir, metadata.file) : null;
    const bytes = filePath ? await readFile(filePath).catch(() => null) : null;
    let valid = false;
    if (bytes) {
      try {
        const actual = metadataFor({ ...metadata, bytes });
        valid = ['count', 'firstSeq', 'lastSeq', 'size', 'sha256'].every((key) => metadata[key] === actual[key]);
      } catch {
        valid = false;
      }
    }
    results.push({
      ...metadata,
      path: filePath,
      valid,
    });
  }
  return results;
}

export async function sealSession({ root, sessionId, segmentSize = 0, flush = false, fault = async () => {} }) {
  const existing = await verifySegments({ root, sessionId });
  if (existing.length > 0) {
    const invalid = existing.filter((segment) => !segment.valid);
    if (invalid.length > 0) throw new Error(`segment verification failed for ${sessionId}`);
    if (flush) {
      for (const openSegment of existing.filter((segment) => segment.state === 'open')) {
        const sealedFile = openSegment.file.replace('.open.jsonl', '.sealed.jsonl');
        const target = path.join(path.dirname(openSegment.path), sealedFile);
        const bytes = await readFile(openSegment.path);
        const metadata = metadataFor({ sessionId, segment: openSegment.segment, state: 'sealed', file: sealedFile, bytes });
        const metadataDir = path.join(sourceStorePath(root), 'segments', safeSessionId(sessionId));
        await writePendingMetadata(metadataDir, metadata);
        await fault('seal-after-pending');
        await rename(openSegment.path, target);
        await fault('seal-after-rename');
        await atomic(path.join(metadataDir, finalMetadataName(openSegment.segment)), `${JSON.stringify(metadata, null, 2)}\n`);
        await rm(path.join(metadataDir, pendingMetadataName(openSegment.segment)), { force: true });
      }
    }
    return { sessionId, segments: await verifySegments({ root, sessionId }) };
  }

  const events = await readCapturedEvents(root, sessionId);
  if (events.length === 0) throw new Error(`no events for session ${sessionId}`);
  const store = sourceStorePath(root);
  const safe = safeSessionId(sessionId);
  const sessionDir = path.join(store, 'events', safe);
  const metaDir = path.join(store, 'segments', safe);
  await mkdir(sessionDir, { recursive: true });
  await mkdir(metaDir, { recursive: true });

  const chunks = [];
  if (segmentSize <= 0) chunks.push(events);
  else for (let offset = 0; offset < events.length; offset += segmentSize) chunks.push(events.slice(offset, offset + segmentSize));

  const segments = [];
  for (let index = 0; index < chunks.length; index += 1) {
    const state = !flush && index === chunks.length - 1 ? 'open' : 'sealed';
    const file = `${String(index).padStart(6, '0')}.${state}.jsonl`;
    const bytes = Buffer.from(chunks[index].map((event) => JSON.stringify(event)).join('\n') + '\n');
    const filePath = path.join(sessionDir, file);
    await writeFile(filePath, bytes);
    await fault('seal-after-file');
    const metadata = metadataFor({ sessionId, segment: index, state, file, bytes });
    await writePendingMetadata(metaDir, metadata);
    await fault('seal-after-pending');
    await atomic(path.join(metaDir, finalMetadataName(index)), `${JSON.stringify(metadata, null, 2)}\n`);
    await rm(path.join(metaDir, pendingMetadataName(index)), { force: true });
    segments.push({ ...metadata, path: filePath, valid: true });
  }
  return { sessionId, segments };
}

export async function appendToOpenSegment({ root, sessionId, event, fault = async () => {} }) {
  const segments = await verifySegments({ root, sessionId });
  const open = segments.find((segment) => segment.state === 'open');
  if (!open) throw new Error('session has no open segment');
  if (Number.isSafeInteger(open.lastSeq) && event.seq <= open.lastSeq) {
    throw new Error('open segment append must increase seq');
  }
  const filePath = open.path;
  const current = await readFile(filePath);
  const bytes = Buffer.concat([current, Buffer.from(`${JSON.stringify(event)}\n`)]);
  const metadata = metadataFor({ sessionId, segment: open.segment, state: 'open', file: open.file, bytes });
  const metaDir = path.join(sourceStorePath(root), 'segments', safeSessionId(sessionId));
  await writePendingMetadata(metaDir, metadata);
  await fault('append-after-pending');
  await atomic(filePath, bytes);
  await fault('append-after-file');
  await atomic(path.join(metaDir, finalMetadataName(open.segment)), `${JSON.stringify(metadata, null, 2)}\n`);
  await rm(path.join(metaDir, pendingMetadataName(open.segment)), { force: true });
  return metadata;
}
