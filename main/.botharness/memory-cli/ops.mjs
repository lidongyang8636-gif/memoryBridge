import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { copyFile, mkdir, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { safeSessionId } from '../memory-capture/capture.mjs';
import { assertIsolatedRepo } from '../memory-capture/commit.mjs';
import { casObjectRelativePath, parseLocator, readCasObject, verifySourceRef } from '../memory-capture/proof.mjs';
import { verifySegments } from '../memory-capture/seal.mjs';
import { readRepoHead, rebuildForestV2Index } from '../memory-forest/index.mjs';
import { normalizeForestManifest } from '../memory-forest/manifest.mjs';
import { authorizeForestWrite } from '../memory-forest/policy.mjs';
import { loadCanonicalUnitsFromRepo } from '../memory-maintenance/loop.mjs';
import { buildIndex } from '../memory-recall/index.mjs';

const FULL_COMMIT_RE = /^[a-f0-9]{40}$/;

function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex');
}

function gitBuffer(cwd, args, { envExtra = null, input = undefined } = {}) {
  const env = { ...process.env };
  for (const key of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR']) {
    delete env[key];
  }
  Object.assign(env, {
    GIT_AUTHOR_NAME: 'memoryBridge CLI',
    GIT_COMMITTER_NAME: 'memoryBridge CLI',
    GIT_AUTHOR_EMAIL: 'cli@memorybridge.local',
    GIT_COMMITTER_EMAIL: 'cli@memorybridge.local',
  });
  if (envExtra) Object.assign(env, envExtra);
  return execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'core.hooksPath=NUL', ...args], {
    cwd,
    env,
    input,
    windowsHide: true,
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

function gitText(cwd, args, options = {}) {
  return gitBuffer(cwd, args, options).toString('utf8').trimEnd();
}

function resolveCommit(repoPath, rev) {
  if (typeof rev !== 'string' || rev.trim().length === 0) {
    throw new TypeError('revision must be a non-empty string');
  }
  const commit = gitText(repoPath, ['rev-parse', '--verify', `${rev.trim()}^{commit}`]).trim();
  if (!FULL_COMMIT_RE.test(commit)) {
    throw new Error(`failed to resolve full commit hash for "${rev}"`);
  }
  return commit;
}

export function isSafeRelPath(rel) {
  if (typeof rel !== 'string' || rel.length === 0) return false;
  if (/[\x00-\x1f:*?"<>|]/.test(rel)) return false;
  if (rel.includes('\\') || path.isAbsolute(rel) || /^[A-Za-z]:/.test(rel)) return false;
  if (rel.startsWith('/') || rel.endsWith('/')) return false;
  const parts = rel.split('/');
  return parts.every((p) => p.length > 0 && p !== '.' && p !== '..');
}

function isSafeRepoId(repoId) {
  if (typeof repoId !== 'string' || repoId.length === 0 || repoId === '.' || repoId === '..') return false;
  return /^[A-Za-z0-9._-]+$/.test(repoId);
}

export function isOverlappingPath(a, b) {
  const normA = path.resolve(a).replace(/\\/g, '/').toLowerCase();
  const normB = path.resolve(b).replace(/\\/g, '/').toLowerCase();
  if (normA === normB) return true;
  const relAB = path.relative(path.resolve(a), path.resolve(b));
  if (relAB && !relAB.startsWith('..') && !path.isAbsolute(relAB)) return true;
  const relBA = path.relative(path.resolve(b), path.resolve(a));
  if (relBA && !relBA.startsWith('..') && !path.isAbsolute(relBA)) return true;
  return false;
}

function stableJson(value) {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`;
  if (value && typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

async function ensureDirEmptyOrAbsent(dirPath) {
  if (!existsSync(dirPath)) return { exists: false, empty: true };
  const s = await stat(dirPath);
  if (!s.isDirectory()) return { exists: true, empty: false, notDirectory: true };
  const entries = await readdir(dirPath);
  return { exists: true, empty: entries.length === 0 };
}

async function walkFilesHashed(rootDir, { exclude = new Set() } = {}) {
  const files = [];
  async function walk(dir) {
    const entries = (await readdir(dir, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const rel = path.relative(rootDir, full).replace(/\\/g, '/');
      if (exclude.has(rel)) continue;
      if (entry.isDirectory()) {
        await walk(full);
      } else if (entry.isFile()) {
        const bytes = await readFile(full);
        files.push({
          path: rel,
          bytes: bytes.length,
          sha256: sha256Hex(bytes),
        });
      }
    }
  }
  await walk(rootDir);
  files.sort((a, b) => a.path.localeCompare(b.path));
  return files;
}

async function copyTreeFiles(srcDir, dstDir) {
  if (!existsSync(srcDir)) return;
  await mkdir(dstDir, { recursive: true });
  const entries = await readdir(srcDir, { withFileTypes: true });
  for (const entry of entries) {
    const src = path.join(srcDir, entry.name);
    const dst = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      await copyTreeFiles(src, dst);
    } else if (entry.isFile()) {
      await mkdir(path.dirname(dst), { recursive: true });
      await copyFile(src, dst);
    }
  }
}

export function computeUnitDiff(fromRecords, toRecords) {
  const fromMap = new Map(fromRecords.map((r) => [r.memory_id, r]));
  const toMap = new Map(toRecords.map((r) => [r.memory_id, r]));
  const added = [];
  const removed = [];
  const modified = [];
  let unchangedCount = 0;

  const compareFields = ['kind', 'scope', 'title', 'body', 'source_status', 'supersedes', 'contradicts', 'source_refs'];

  const allIds = [...new Set([...fromMap.keys(), ...toMap.keys()])].sort();
  for (const id of allIds) {
    const a = fromMap.get(id);
    const b = toMap.get(id);
    if (!a && b) {
      added.push({
        memory_id: b.memory_id,
        kind: b.kind,
        scope: b.scope,
        title: b.title,
        source_refs_count: Array.isArray(b.source_refs) ? b.source_refs.length : 0,
      });
      continue;
    }
    if (a && !b) {
      removed.push({
        memory_id: a.memory_id,
        kind: a.kind,
        scope: a.scope,
        title: a.title,
      });
      continue;
    }
    const changedFields = [];
    for (const field of compareFields) {
      const av = field === 'supersedes' || field === 'contradicts'
        ? (Array.isArray(a[field]) ? [...a[field]].sort() : [])
        : (a[field] ?? null);
      const bv = field === 'supersedes' || field === 'contradicts'
        ? (Array.isArray(b[field]) ? [...b[field]].sort() : [])
        : (b[field] ?? null);
      if (stableJson(av) !== stableJson(bv)) {
        changedFields.push(field);
      }
    }
    if (changedFields.length === 0) {
      unchangedCount += 1;
    } else {
      modified.push({
        memory_id: id,
        kind: b.kind,
        scope: b.scope,
        title: b.title,
        changed_fields: changedFields,
        from_body_sha256: sha256Hex(Buffer.from(a.body ?? '', 'utf8')),
        to_body_sha256: sha256Hex(Buffer.from(b.body ?? '', 'utf8')),
      });
    }
  }

  return {
    added,
    removed,
    modified,
    unchanged_count: unchangedCount,
  };
}

export async function diffMemoryRepo({ repoPath, repoId, fromRev, toRev = 'HEAD' }) {
  const absRepo = path.resolve(repoPath);
  const fromCommit = resolveCommit(absRepo, fromRev);
  const toCommit = resolveCommit(absRepo, toRev);
  const { records: fromRecords } = await loadCanonicalUnitsFromRepo({
    repoPath: absRepo,
    repoId,
    revision: fromCommit,
  });
  const { records: toRecords } = await loadCanonicalUnitsFromRepo({
    repoPath: absRepo,
    repoId,
    revision: toCommit,
  });
  const unitDiff = computeUnitDiff(fromRecords, toRecords);
  const manifestDiffOut = gitText(absRepo, ['diff', '--name-status', fromCommit, toCommit, '--', 'source-manifest']);
  const manifestChanges = manifestDiffOut
    ? manifestDiffOut.split(/\r?\n/).filter(Boolean).map((line) => {
      const [status, ...rest] = line.split('\t');
      return { status, path: rest.join('\t') };
    })
    : [];
  const identical = unitDiff.added.length === 0
    && unitDiff.removed.length === 0
    && unitDiff.modified.length === 0
    && manifestChanges.length === 0;
  return {
    repo_id: repoId,
    from_commit: fromCommit,
    to_commit: toCommit,
    identical,
    ...unitDiff,
    manifest_changes: manifestChanges,
  };
}

function computeBundleDigest({ mode, forestId, repos, files }) {
  return sha256Hex(JSON.stringify({
    schema_version: 1,
    mode,
    forest_id: forestId ?? null,
    repos,
    files,
  }));
}

export async function exportMemoryBundle({ mode, manifest = null, repos, outDir, allowUnverified = false }) {
  const absOut = path.resolve(outDir);
  for (const repo of repos) {
    if (!repo.source_store) {
      return { ok: false, status: 'missing_source_store', repo_id: repo.repo_id };
    }
    if (!isSafeRepoId(repo.repo_id)) {
      return { ok: false, status: 'invalid_repo_id', repo_id: repo.repo_id };
    }
    if (isOverlappingPath(absOut, repo.path) || isOverlappingPath(absOut, repo.source_store)) {
      return { ok: false, status: 'out_dir_overlaps_source', repo_id: repo.repo_id, out_dir: absOut };
    }
  }
  const outState = await ensureDirEmptyOrAbsent(absOut);
  if (!outState.empty) {
    return { ok: false, status: 'out_dir_not_empty', out_dir: absOut };
  }

  let createdOut = !outState.exists;
  try {
    await mkdir(absOut, { recursive: true });
    createdOut = true;
    const reposRoot = path.join(absOut, 'repos');
    await mkdir(reposRoot, { recursive: true });

    const repoSummaries = [];
    const unverifiedPointers = [];
    let totalUnits = 0;
    let verifiedPointers = 0;

    for (const repo of repos) {
      const absRepo = path.resolve(repo.path);
      const absStore = path.resolve(repo.source_store);
      const headCommit = readRepoHead(absRepo);
      const { records } = await loadCanonicalUnitsFromRepo({
        repoPath: absRepo,
        repoId: repo.repo_id,
        revision: headCommit,
      });

      const casHashes = new Set();
      const sessionIds = new Set();
      for (const record of records) {
        totalUnits += 1;
        const refs = Array.isArray(record.source_refs) ? record.source_refs : [];
        if (refs.length === 0) {
          unverifiedPointers.push({
            repo_id: repo.repo_id,
            memory_id: record.memory_id,
            pointer_id: null,
            status: 'unknown',
            reason: 'missing-source-refs',
          });
          continue;
        }
        for (const ref of refs) {
          if (ref.object_hash) casHashes.add(ref.object_hash);
          const loc = parseLocator(ref.locator);
          if (loc?.sessionId) sessionIds.add(loc.sessionId);
          const proof = await verifySourceRef({
            repoPath: absRepo,
            sourceStore: absStore,
            ref,
            readOnly: true,
          });
          if (proof.status === 'verified') {
            verifiedPointers += 1;
          } else {
            unverifiedPointers.push({
              repo_id: repo.repo_id,
              memory_id: record.memory_id,
              pointer_id: ref.pointer_id ?? null,
              status: proof.status,
              reason: proof.pending_recovery ? 'segment-pending-recovery' : (proof.reason ?? 'unverified'),
            });
          }
        }
      }

      if (unverifiedPointers.length > 0 && !allowUnverified) {
        await rm(absOut, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
        return {
          ok: false,
          status: 'unverified_pointers',
          unverified_pointers: unverifiedPointers,
        };
      }

      const outRepoDir = path.join(reposRoot, repo.repo_id);
      const outStoreDir = path.join(outRepoDir, 'source-store');
      await mkdir(outStoreDir, { recursive: true });

      // Export git history preserving exact C1/C2 commit hashes
      const bundlePath = path.join(outRepoDir, 'repo.bundle');
      gitBuffer(absRepo, ['bundle', 'create', bundlePath, '--all']);
      gitBuffer(absRepo, ['bundle', 'verify', bundlePath]);

      // Copy source-manifest/*.jsonl and gather all referenced CAS hashes & sessions
      const manifestSrcDir = path.join(absStore, 'source-manifest');
      if (existsSync(manifestSrcDir)) {
        const manifestDstDir = path.join(outStoreDir, 'source-manifest');
        await mkdir(manifestDstDir, { recursive: true });
        const entries = (await readdir(manifestSrcDir, { withFileTypes: true }))
          .filter((e) => e.isFile() && e.name.endsWith('.jsonl'))
          .sort((a, b) => a.name.localeCompare(b.name));
        for (const entry of entries) {
          const srcFile = path.join(manifestSrcDir, entry.name);
          const dstFile = path.join(manifestDstDir, entry.name);
          const text = await readFile(srcFile, 'utf8');
          for (const line of text.split(/\r?\n/)) {
            if (!line) continue;
            const row = JSON.parse(line);
            if (row.objectHash) casHashes.add(row.objectHash);
            if (row.locatorHint?.sessionId) sessionIds.add(row.locatorHint.sessionId);
          }
          await writeFile(dstFile, text, 'utf8');
        }
      }

      // Copy verified CAS objects
      const casReadCache = new Map();
      for (const hash of [...casHashes].sort()) {
        const relObj = casObjectRelativePath(hash);
        if (!relObj) {
          if (!allowUnverified) {
            await rm(absOut, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
            return { ok: false, status: 'unverified_pointers', unverified_pointers: [{ repo_id: repo.repo_id, object_hash: hash, status: 'invalid', reason: 'invalid-object-hash' }] };
          }
          continue;
        }
        const cas = await readCasObject({ sourceStore: absStore, hash, cache: casReadCache });
        if (cas.status !== 'ok' || cas.sha256 !== hash) {
          if (!allowUnverified) {
            await rm(absOut, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
            return {
              ok: false,
              status: 'unverified_pointers',
              unverified_pointers: [{
                repo_id: repo.repo_id,
                object_hash: hash,
                status: cas.status === 'ok' ? 'tampered' : cas.status,
                reason: cas.status === 'ok' ? 'object-hash-mismatch' : cas.reason,
              }],
            };
          }
          continue;
        }
        const dstObj = path.join(outStoreDir, relObj.replaceAll('/', path.sep));
        await mkdir(path.dirname(dstObj), { recursive: true });
        await copyFile(cas.resolved, dstObj);
      }

      // Copy valid sealed segments and metadata JSON files
      if (path.basename(absStore) === 'source-store') {
        const storeRoot = path.dirname(absStore);
        for (const sid of [...sessionIds].sort()) {
          let segments = [];
          try {
            segments = await verifySegments({ root: storeRoot, sessionId: sid, readOnly: true });
          } catch {
            segments = [];
          }
          const safeSid = safeSessionId(sid);
          for (const seg of segments) {
            if (!seg.valid || seg.state !== 'sealed' || !seg.path) continue;
            const dstSeg = path.join(outStoreDir, 'events', safeSid, seg.file);
            await mkdir(path.dirname(dstSeg), { recursive: true });
            await copyFile(seg.path, dstSeg);

            const metaName = `${String(seg.segment).padStart(6, '0')}.json`;
            const srcMeta = path.join(absStore, 'segments', safeSid, metaName);
            if (existsSync(srcMeta)) {
              const dstMeta = path.join(outStoreDir, 'segments', safeSid, metaName);
              await mkdir(path.dirname(dstMeta), { recursive: true });
              await copyFile(srcMeta, dstMeta);
            }
          }
        }
      }

      const repoMeta = {
        repo_id: repo.repo_id,
        scope: repo.scope ?? 'project',
        head_commit: headCommit,
        unit_count: records.length,
        writable: repo.writable ?? true,
        readers: repo.readers ?? ['*'],
        writers: repo.writers ?? ['*'],
        precedence: repo.precedence ?? 100,
        source_of_truth: repo.source_of_truth ?? 'canonical',
        conflict_policy: repo.conflict_policy ?? 'preserve',
      };
      await writeFile(
        path.join(outRepoDir, 'repo-meta.json'),
        `${JSON.stringify({ ...repoMeta, units: records.map((r) => ({ memory_id: r.memory_id, kind: r.kind, scope: r.scope, title: r.title })) }, null, 2)}\n`,
        'utf8',
      );
      repoSummaries.push(repoMeta);
    }

    const files = await walkFilesHashed(absOut, { exclude: new Set(['export-manifest.json']) });
    const forestId = mode === 'forest' ? (manifest?.forest_id ?? null) : null;
    const bundleSha256 = computeBundleDigest({ mode, forestId, repos: repoSummaries, files });
    const exportManifest = {
      schema_version: 1,
      mode,
      exported_at: new Date().toISOString(),
      forest_id: forestId,
      allow_unverified: Boolean(allowUnverified),
      repos: repoSummaries,
      unverified_pointers: unverifiedPointers,
      files,
      bundle_sha256: bundleSha256,
    };
    await writeFile(
      path.join(absOut, 'export-manifest.json'),
      `${JSON.stringify(exportManifest, null, 2)}\n`,
      'utf8',
    );

    return {
      ok: true,
      status: 'exported',
      mode,
      out_dir: absOut,
      forest_id: forestId,
      repo_count: repoSummaries.length,
      total_units: totalUnits,
      verified_pointers: verifiedPointers,
      unverified_pointers: unverifiedPointers,
      file_count: files.length,
      bundle_sha256: bundleSha256,
    };
  } catch (error) {
    if (createdOut) {
      await rm(absOut, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
    }
    throw error;
  }
}

export async function importMemoryBundle({ fromDir, destDir, dbPath = null, dryRun = false, allowUnverified = false }) {
  const absFrom = path.resolve(fromDir);
  const absDest = path.resolve(destDir);
  const manifestPath = path.join(absFrom, 'export-manifest.json');
  if (!existsSync(manifestPath)) {
    return { ok: false, status: 'tampered_export', reason: 'missing-export-manifest', mismatches: [] };
  }

  let exportManifest;
  try {
    exportManifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  } catch {
    return { ok: false, status: 'tampered_export', reason: 'invalid-export-manifest-json', mismatches: [] };
  }
  if (!exportManifest || exportManifest.schema_version !== 1 || !Array.isArray(exportManifest.repos) || !Array.isArray(exportManifest.files)) {
    return { ok: false, status: 'tampered_export', reason: 'unsupported-export-schema', mismatches: [] };
  }
  if (exportManifest.mode !== 'forest' && exportManifest.mode !== 'single') {
    return { ok: false, status: 'tampered_export', reason: 'invalid-export-mode', mismatches: [] };
  }

  // Pre-flight integrity verification before touching destDir
  const mismatches = [];
  for (const repo of exportManifest.repos) {
    if (!isSafeRepoId(repo?.repo_id)) {
      return { ok: false, status: 'tampered_export', reason: 'unsafe-repo-id', mismatches: [{ repo_id: repo?.repo_id ?? null }] };
    }
  }
  for (const entry of exportManifest.files) {
    if (!isSafeRelPath(entry?.path) || !Number.isInteger(entry?.bytes) || entry.bytes < 0 || !/^[a-f0-9]{64}$/.test(entry?.sha256 ?? '')) {
      mismatches.push({ path: entry?.path ?? null, reason: 'invalid-file-entry' });
      continue;
    }
    const absFile = path.join(absFrom, entry.path.replaceAll('/', path.sep));
    if (!existsSync(absFile)) {
      mismatches.push({ path: entry.path, reason: 'missing-file' });
      continue;
    }
    const buf = await readFile(absFile);
    if (buf.length !== entry.bytes) {
      mismatches.push({ path: entry.path, reason: 'byte-size-mismatch', expected: entry.bytes, actual: buf.length });
      continue;
    }
    const actualSha = sha256Hex(buf);
    if (actualSha !== entry.sha256) {
      mismatches.push({ path: entry.path, reason: 'sha256-mismatch', expected: entry.sha256, actual: actualSha });
    }
  }
  const recomputedDigest = computeBundleDigest({
    mode: exportManifest.mode,
    forestId: exportManifest.forest_id ?? null,
    repos: exportManifest.repos,
    files: exportManifest.files,
  });
  if (recomputedDigest !== exportManifest.bundle_sha256) {
    mismatches.push({ path: 'export-manifest.json', reason: 'bundle-digest-mismatch', expected: exportManifest.bundle_sha256, actual: recomputedDigest });
  }
  if (mismatches.length > 0) {
    return { ok: false, status: 'tampered_export', reason: 'integrity-check-failed', mismatches };
  }

  const unverified = Array.isArray(exportManifest.unverified_pointers) ? exportManifest.unverified_pointers : [];
  if (unverified.length > 0 && !allowUnverified) {
    return { ok: false, status: 'unverified_export', unverified_pointers: unverified };
  }

  if (isOverlappingPath(absFrom, absDest)) {
    return { ok: false, status: 'dest_overlaps_source', dest_dir: absDest };
  }
  const destState = await ensureDirEmptyOrAbsent(absDest);
  if (!destState.empty) {
    return { ok: false, status: 'dest_not_empty', dest_dir: absDest };
  }
  if (dbPath && isOverlappingPath(absFrom, path.resolve(dbPath))) {
    return { ok: false, status: 'db_overlaps_source', db_path: path.resolve(dbPath) };
  }

  const totalUnitsExpected = exportManifest.repos.reduce((acc, r) => acc + (r.unit_count ?? 0), 0);
  if (dryRun) {
    return {
      ok: true,
      status: 'dry_run_ok',
      mode: exportManifest.mode,
      dest_dir: absDest,
      repo_count: exportManifest.repos.length,
      total_units: totalUnitsExpected,
      verified_files: exportManifest.files.length,
      bundle_sha256: exportManifest.bundle_sha256,
    };
  }

  let createdDest = !destState.exists;
  try {
    await mkdir(absDest, { recursive: true });
    createdDest = true;

    const restoredEntries = [];
    const restoredSummary = [];
    const broken = [];
    let totalUnits = 0;
    let verifiedPointers = 0;

    for (const repo of exportManifest.repos) {
      const repoSrcDir = path.join(absFrom, 'repos', repo.repo_id);
      const bundlePath = path.join(repoSrcDir, 'repo.bundle');
      const storeSrcDir = path.join(repoSrcDir, 'source-store');

      const repoDest = path.join(absDest, repo.repo_id, 'repo');
      const storeDest = path.join(absDest, repo.repo_id, 'source-store');
      await mkdir(path.dirname(repoDest), { recursive: true });

      gitBuffer(absDest, ['clone', '--quiet', bundlePath, repoDest]);
      const actualHead = readRepoHead(repoDest);
      if (actualHead !== repo.head_commit) {
        throw new Error(`restored HEAD mismatch for ${repo.repo_id}: expected ${repo.head_commit}, got ${actualHead}`);
      }
      gitBuffer(repoDest, ['remote', 'remove', 'origin']);

      await copyTreeFiles(storeSrcDir, storeDest);
      for (const sub of ['tmp', 'objects/sha256', 'events', 'quarantine', 'state', 'source-manifest']) {
        await mkdir(path.join(storeDest, sub), { recursive: true });
      }

      const { records } = await loadCanonicalUnitsFromRepo({
        repoPath: repoDest,
        repoId: repo.repo_id,
        revision: actualHead,
      });
      for (const record of records) {
        totalUnits += 1;
        const refs = Array.isArray(record.source_refs) ? record.source_refs : [];
        if (refs.length === 0) {
          broken.push({ repo_id: repo.repo_id, memory_id: record.memory_id, pointer_id: null, status: 'unknown', reason: 'missing-source-refs' });
          continue;
        }
        for (const ref of refs) {
          const proof = await verifySourceRef({
            repoPath: repoDest,
            sourceStore: storeDest,
            ref,
            readOnly: true,
          });
          if (proof.status === 'verified') {
            verifiedPointers += 1;
          } else {
            broken.push({
              repo_id: repo.repo_id,
              memory_id: record.memory_id,
              pointer_id: ref.pointer_id ?? null,
              status: proof.status,
              reason: proof.pending_recovery ? 'segment-pending-recovery' : (proof.reason ?? 'unverified'),
            });
          }
        }
      }

      if (broken.length > 0 && !allowUnverified) {
        if (createdDest) {
          await rm(absDest, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
        }
        return { ok: false, status: 'post_import_verify_failed', broken };
      }

      restoredEntries.push({
        repo_id: repo.repo_id,
        path: repoDest,
        source_store: storeDest,
        scope: repo.scope ?? 'project',
        writable: repo.writable ?? true,
        readers: repo.readers ?? ['*'],
        writers: repo.writers ?? ['*'],
        precedence: repo.precedence ?? 100,
        source_of_truth: repo.source_of_truth ?? 'canonical',
        conflict_policy: repo.conflict_policy ?? 'preserve',
      });
      restoredSummary.push({
        repo_id: repo.repo_id,
        repo_path: repoDest,
        source_store: storeDest,
        head_commit: actualHead,
        unit_count: records.length,
      });
    }

    let restoredManifestPath = null;
    let restoredManifest = null;
    if (exportManifest.mode === 'forest') {
      restoredManifest = normalizeForestManifest({
        schema_version: 1,
        forest_id: exportManifest.forest_id,
        repositories: restoredEntries,
      });
      restoredManifestPath = path.join(absDest, 'forest-manifest.json');
      await writeFile(restoredManifestPath, `${JSON.stringify(restoredManifest, null, 2)}\n`, 'utf8');
    }

    let indexRevision = null;
    let forestRevision = null;
    if (dbPath) {
      const absDb = path.resolve(dbPath);
      await mkdir(path.dirname(absDb), { recursive: true });
      if (exportManifest.mode === 'forest') {
        const rebuilt = await rebuildForestV2Index({ manifest: restoredManifest, dbPath: absDb });
        indexRevision = rebuilt.index_revision;
        forestRevision = rebuilt.forest_revision;
      } else {
        const r0 = restoredSummary[0];
        const { records } = await loadCanonicalUnitsFromRepo({
          repoPath: r0.repo_path,
          repoId: r0.repo_id,
          revision: r0.head_commit,
        });
        const built = await buildIndex({
          dbPath: absDb,
          records,
          projection: { mode: 'segmenter', stopwordProfile: 'keep_neg' },
        });
        indexRevision = built.index_revision;
      }
    }

    return {
      ok: true,
      status: 'imported',
      mode: exportManifest.mode,
      dest_dir: absDest,
      manifest_path: restoredManifestPath,
      repos: restoredSummary,
      total_units: totalUnits,
      verified_pointers: verifiedPointers,
      broken_pointers: broken.length,
      index_rebuilt: Boolean(dbPath),
      index_revision: indexRevision,
      forest_revision: forestRevision,
    };
  } catch (error) {
    if (createdDest) {
      await rm(absDest, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
    }
    throw error;
  }
}

export async function rollbackMemoryRepo({
  repoPath,
  repoId,
  sourceStore = null,
  manifest = null,
  dbPath = null,
  targetRev,
  actor,
  reason = 'rollback-by-cli',
  allowedRoots = [],
  dryRun = false,
}) {
  const absRepo = await assertIsolatedRepo(repoPath, { allowedRoots });
  if (manifest) {
    const repoEntry = manifest.repositories.find((r) => r.repo_id === repoId);
    if (!repoEntry || repoEntry.source_of_truth !== 'canonical') {
      return { ok: false, status: 'denied', reason: 'repo-not-canonical-or-missing', repo_id: repoId };
    }
    const auth = authorizeForestWrite({ manifest, actor, repoId, scope: repoEntry.scope });
    if (auth.status !== 'allow') {
      return { ok: false, status: 'denied', reason: auth.reason ?? 'write-not-authorized', repo_id: repoId };
    }
  }

  const currentHead = readRepoHead(absRepo);
  const targetCommit = resolveCommit(absRepo, targetRev);
  if (targetCommit === currentHead) {
    return {
      ok: false,
      status: 'noop_same_commit',
      repo_id: repoId,
      current_head: currentHead,
      target_commit: targetCommit,
    };
  }

  try {
    gitBuffer(absRepo, ['merge-base', '--is-ancestor', targetCommit, currentHead]);
  } catch {
    return {
      ok: false,
      status: 'not_an_ancestor',
      repo_id: repoId,
      current_head: currentHead,
      target_commit: targetCommit,
    };
  }

  // `commit.mjs` publishes Units via an isolated temp index (`update-ref HEAD`),
  // so the shared `.git/index` may legitimately lag `HEAD`. Compare working-tree
  // files under `memories/` directly against `currentHead` blobs instead.
  const currentTreeListOut = gitText(absRepo, ['ls-tree', '-r', '--name-only', currentHead, '--', 'memories']);
  const currentTrackedSet = new Set(currentTreeListOut ? currentTreeListOut.split(/\r?\n/).filter(Boolean) : []);
  const dirtyEntries = [];
  for (const rel of currentTrackedSet) {
    const absFile = path.join(absRepo, rel.replaceAll('/', path.sep));
    if (!existsSync(absFile)) {
      dirtyEntries.push(`missing:${rel}`);
      continue;
    }
    const diskBytes = await readFile(absFile);
    const headBytes = gitBuffer(absRepo, ['show', `${currentHead}:${rel}`]);
    if (!diskBytes.equals(headBytes)) {
      dirtyEntries.push(`modified:${rel}`);
    }
  }
  const memoriesRoot = path.join(absRepo, 'memories');
  if (existsSync(memoriesRoot)) {
    const walkMemories = async (dir) => {
      const entries = await readdir(dir, { withFileTypes: true });
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          await walkMemories(full);
        } else if (entry.isFile()) {
          const rel = path.relative(absRepo, full).replace(/\\/g, '/');
          if (!currentTrackedSet.has(rel)) {
            dirtyEntries.push(`untracked:${rel}`);
          }
        }
      }
    };
    await walkMemories(memoriesRoot);
  }
  if (dirtyEntries.length > 0) {
    return {
      ok: false,
      status: 'dirty_worktree',
      repo_id: repoId,
      dirty: dirtyEntries.sort(),
    };
  }

  const { records: currentRecords } = await loadCanonicalUnitsFromRepo({
    repoPath: absRepo,
    repoId,
    revision: currentHead,
  });
  const { records: targetRecords } = await loadCanonicalUnitsFromRepo({
    repoPath: absRepo,
    repoId,
    revision: targetCommit,
  });
  const diff = computeUnitDiff(currentRecords, targetRecords);

  if (sourceStore) {
    const absStore = path.resolve(sourceStore);
    const broken = [];
    for (const record of targetRecords) {
      const refs = Array.isArray(record.source_refs) ? record.source_refs : [];
      if (refs.length === 0) {
        broken.push({ memory_id: record.memory_id, pointer_id: null, status: 'unknown', reason: 'missing-source-refs' });
        continue;
      }
      for (const ref of refs) {
        const proof = await verifySourceRef({
          repoPath: absRepo,
          sourceStore: absStore,
          ref,
          readOnly: true,
        });
        if (proof.status !== 'verified') {
          broken.push({
            memory_id: record.memory_id,
            pointer_id: ref.pointer_id ?? null,
            status: proof.status,
            reason: proof.pending_recovery ? 'segment-pending-recovery' : (proof.reason ?? 'unverified'),
          });
        }
      }
    }
    if (broken.length > 0) {
      return {
        ok: false,
        status: 'target_pointers_unverified',
        repo_id: repoId,
        target_commit: targetCommit,
        broken,
      };
    }
  }

  if (dryRun) {
    return {
      ok: true,
      status: 'dry_run_ok',
      repo_id: repoId,
      from_commit: currentHead,
      target_commit: targetCommit,
      diff,
    };
  }

  // Non-destructive forward rollback commit replacing ONLY `memories/**`
  // while keeping `source-manifest/**` strictly append-only from `currentHead`.
  const memoryDir = path.join(absRepo, '.memory');
  await mkdir(memoryDir, { recursive: true });
  const tempIndex = path.join(memoryDir, `rollback-index-${Date.now()}-${process.pid}`);
  const indexEnv = { GIT_INDEX_FILE: tempIndex };
  let newCommit;

  const currentFilesOut = gitText(absRepo, ['ls-tree', '-r', '--name-only', currentHead, '--', 'memories']);
  const currentFiles = currentFilesOut ? currentFilesOut.split(/\r?\n/).filter(Boolean) : [];
  const targetTreeOut = gitText(absRepo, ['ls-tree', '-r', targetCommit, '--', 'memories']);
  const targetEntries = targetTreeOut
    ? targetTreeOut.split(/\r?\n/).filter(Boolean).map((line) => {
      const tabIdx = line.indexOf('\t');
      const [mode, type, oid] = line.slice(0, tabIdx).split(' ');
      const rel = line.slice(tabIdx + 1);
      return { mode, type, oid, rel };
    })
    : [];

  try {
    await rm(tempIndex, { force: true });
    gitText(absRepo, ['read-tree', currentHead], { envExtra: indexEnv });
    for (const rel of currentFiles) {
      gitText(absRepo, ['update-index', '--force-remove', '--', rel], { envExtra: indexEnv });
    }
    for (const entry of targetEntries) {
      gitText(absRepo, ['update-index', '--add', '--cacheinfo', `${entry.mode},${entry.oid},${entry.rel}`], { envExtra: indexEnv });
    }
    const newTree = gitText(absRepo, ['write-tree'], { envExtra: indexEnv }).trim();
    const commitMsg = [
      `memory rollback to ${targetCommit}`,
      '',
      `Actor: ${actor}`,
      `Reason: ${reason}`,
      `From: ${currentHead}`,
      `Target: ${targetCommit}`,
    ].join('\n');
    newCommit = gitText(
      absRepo,
      ['commit-tree', newTree, '-p', currentHead, '-m', commitMsg],
      { envExtra: indexEnv },
    ).trim();
    gitText(absRepo, ['update-ref', 'HEAD', newCommit, currentHead]);
  } finally {
    await rm(tempIndex, { force: true });
  }

  // Sync working tree `memories/` and default `.git/index`
  const targetPathSet = new Set(targetEntries.map((e) => e.rel));
  for (const rel of currentFiles) {
    if (!targetPathSet.has(rel)) {
      const absTarget = path.join(absRepo, rel.replaceAll('/', path.sep));
      await rm(absTarget, { force: true });
    }
  }
  for (const entry of targetEntries) {
    const absTarget = path.join(absRepo, entry.rel.replaceAll('/', path.sep));
    const buf = gitBuffer(absRepo, ['show', `${newCommit}:${entry.rel}`]);
    await mkdir(path.dirname(absTarget), { recursive: true });
    await writeFile(absTarget, buf);
  }
  gitText(absRepo, ['read-tree', 'HEAD']);

  let indexRevision = null;
  let forestRevision = null;
  if (dbPath) {
    const absDb = path.resolve(dbPath);
    if (manifest) {
      const rebuilt = await rebuildForestV2Index({ manifest, dbPath: absDb });
      indexRevision = rebuilt.index_revision;
      forestRevision = rebuilt.forest_revision;
    } else {
      const built = await buildIndex({
        dbPath: absDb,
        records: targetRecords,
        projection: { mode: 'segmenter', stopwordProfile: 'keep_neg' },
      });
      indexRevision = built.index_revision;
    }
  }

  return {
    ok: true,
    status: 'rolled_back',
    repo_id: repoId,
    from_commit: currentHead,
    target_commit: targetCommit,
    rollback_commit: newCommit,
    diff,
    index_rebuilt: Boolean(dbPath),
    index_revision: indexRevision,
    forest_revision: forestRevision,
  };
}
