import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { hasPendingSegmentMetadata, verifySegments } from './seal.mjs';
import { isValidStrongSourceRef, isValidWeakSourceRef, sourceRefKind } from './unit.mjs';

const exec = promisify(execFile);
export const hashBytes = value => `sha256:${createHash('sha256').update(value).digest('hex')}`;
export const fullCommit = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);

export function casObjectRelativePath(hash) {
  if (typeof hash !== 'string') return null;
  const hex = hash.startsWith('sha256:') ? hash.slice('sha256:'.length) : hash;
  if (!/^[0-9a-f]{64}$/.test(hex)) return null;
  return `objects/sha256/${hex.slice(0, 2)}/${hex.slice(2, 4)}/${hex}`;
}

export function relativePath(value, prefix) {
  if (typeof value !== 'string' || /[\x00-\x1f:*?]/.test(value) || value.includes('\\') || path.isAbsolute(value)
      || value.split('/').some(part => !part || part === '.' || part === '..')
      || (prefix && !value.startsWith(`${prefix}/`))) throw new Error('unsafe relative path');
  return value;
}

export async function containedPath(root, relative) {
  relativePath(relative);
  const base = await fs.promises.realpath(root);
  const target = await fs.promises.realpath(path.join(base, relative));
  const rel = path.relative(base, target);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) throw new Error('path escapes authorized root');
  return target;
}

export async function readCasObject({ sourceStore, hash, cache = null }) {
  const relative = casObjectRelativePath(hash);
  if (!relative) return { status: 'invalid', reason: 'invalid-object-hash', relative: null };
  let resolved;
  try {
    resolved = await containedPath(sourceStore, relative);
  } catch (error) {
    if (error?.code === 'ENOENT') return { status: 'missing', reason: 'missing-object', relative };
    if (error?.message === 'unsafe relative path' || error?.message === 'path escapes authorized root') {
      return { status: 'invalid', reason: 'unsafe-object-path', relative };
    }
    return { status: 'unknown', reason: 'object-read-failed', relative };
  }
  if (cache?.has(resolved)) {
    return { status: 'ok', relative, resolved, ...cache.get(resolved), cached: true };
  }
  let bytes;
  try {
    bytes = await fs.promises.readFile(resolved);
  } catch (error) {
    if (error.code === 'ENOENT') return { status: 'missing', reason: 'missing-object', relative };
    return { status: 'unknown', reason: 'object-read-failed', relative };
  }
  const entry = { size: bytes.length, sha256: hashBytes(bytes) };
  if (cache) cache.set(resolved, entry);
  return { status: 'ok', relative, resolved, ...entry, cached: false };
}

export async function gitRead(repoPath, args) {
  return (await exec('git', ['-c', 'core.autocrlf=false', ...args], {
    cwd: repoPath, maxBuffer: 32 * 1024 * 1024, windowsHide: true,
  })).stdout;
}

export function parseLocator(locator) {
  const match = /^session:(.+?)(?:\/turn:(\d+))?\/seq:(\d+)(?:#L(\d+)(?:-L?(\d+))?)?$/.exec(locator ?? '');
  if (!match) return null;
  return { sessionId: match[1], turn: match[2] == null ? null : Number(match[2]), seq: Number(match[3]) };
}

export function matchesManifest(row, ref) {
  const locator = parseLocator(ref.locator);
  return row.assetId === ref.asset_id && row.objectHash === ref.object_hash
    && (!ref.capture_id || row.captureId === ref.capture_id)
    && (locator ? row.locatorHint?.sessionId === locator.sessionId && row.locatorHint?.seq === locator.seq
      && (locator.turn === null || row.locatorHint?.turn === locator.turn)
      : row.locator === ref.locator);
}

// Missing capabilities remain unknown. Only a fully checked, committed source
// can be verified; callers cannot supply a boolean to bypass the evidence chain.
export async function verifySourceRef({ repoPath, sourceStore, ref, readOnly = false, casReadCache = null }) {
  const result = (status, reason, detail = {}) => ({ status, reason, ...detail });
  const kind = sourceRefKind(ref);
  if (kind === 'weak') {
    return isValidWeakSourceRef(ref)
      ? result('unknown', 'weak-ref-unverified')
      : result('invalid', 'invalid-source-ref');
  }
  if (kind !== 'strong' || !isValidStrongSourceRef(ref)) {
    return result('invalid', 'invalid-source-ref');
  }
  if (!repoPath || !sourceStore || !fullCommit(ref.repo_commit) || !ref.manifest_path) return result('unknown', 'source-commit-unbound');
  let row;
  try {
    relativePath(ref.manifest_path, 'source-manifest');
    const lines = (await gitRead(repoPath, ['show', `${ref.repo_commit}:${ref.manifest_path}`])).split(/\r?\n/).filter(Boolean);
    row = lines.map(JSON.parse).find(item => matchesManifest(item, ref));
    if (!row) return result('invalid', 'manifest-ref-mismatch');
  } catch { return result('unknown', 'source-commit-unavailable'); }
  const objectPath = casObjectRelativePath(ref.object_hash);
  if (!objectPath) return result('invalid', 'invalid-object-hash');
  if (row.objectPath && row.objectPath.replaceAll('\\', '/') !== objectPath) return result('invalid', 'object-path-mismatch');
  const cas = await readCasObject({ sourceStore, hash: ref.object_hash, cache: casReadCache });
  if (cas.status !== 'ok') {
    return result(cas.status === 'missing' ? 'missing' : cas.status === 'invalid' ? 'invalid' : 'unknown', cas.reason);
  }
  if (cas.sha256 !== ref.object_hash || cas.size !== row.size) return result('tampered', 'object-hash-mismatch');
  const locator = parseLocator(ref.locator);
  if (!locator) return result('unknown', 'unsupported-locator');
  let segments;
  try { segments = await verifySegments({ root: path.dirname(sourceStore), sessionId: locator.sessionId, readOnly }); }
  catch { return result('unknown', 'segment-unavailable'); }
  for (const segment of segments) {
    if (!segment.valid || segment.state !== 'sealed') continue;
    if (ref.segment_hash && ref.segment_hash !== segment.sha256) continue;
    const rows = (await fs.promises.readFile(segment.path, 'utf8')).split(/\r?\n/).filter(Boolean).map(JSON.parse);
    const event = rows.find(e => e.sessionId === locator.sessionId && e.seq === locator.seq
      && (locator.turn === null || e.data?.turn === locator.turn));
    if (!event || event.capture_id !== row.captureId || event.asset_id !== ref.asset_id || event.object_hash !== ref.object_hash) continue;
    if (hashBytes(JSON.stringify(event.data ?? null)) !== ref.object_hash) return result('tampered', 'event-payload-mismatch');
    return result('verified', null, { capture_id: row.captureId, manifest: row, segment_hash: segment.sha256 });
  }
  const pendingRecovery = readOnly && await hasPendingSegmentMetadata({ root: path.dirname(sourceStore), sessionId: locator.sessionId });
  return result('unknown', 'segment-open-or-locator-unresolved', pendingRecovery ? { pending_recovery: true } : {});
}
