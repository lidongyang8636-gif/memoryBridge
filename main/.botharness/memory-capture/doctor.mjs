import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { readFile, readdir, stat } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { isValidStrongSourceRef, isValidWeakSourceRef, parseUnit, sourceRefKind, walkUnitFiles } from './unit.mjs';

const execFileAsync = promisify(execFile);

const DOCTOR_CONFIG_PATH = fileURLToPath(new URL('./doctor-config.json', import.meta.url));

export async function loadDoctorConfig(configPath = DOCTOR_CONFIG_PATH) {
  const config = JSON.parse(await readFile(configPath, 'utf8'));
  if (config.schema_version !== '1'
      || !Number.isSafeInteger(config.orphan_grace_ms)
      || config.orphan_grace_ms < 0
      || typeof config.owner !== 'string'
      || typeof config.review_period !== 'string'
      || !config.measurement_window
      || !['quiesce', 'in_flight_reconciled'].includes(config.measurement_window.mode)) {
    throw new TypeError('invalid doctor configuration');
  }
  return config;
}

async function readJsonLines(filePath) {
  const content = await readFile(filePath, 'utf8').catch((error) => {
    if (error.code === 'ENOENT') return '';
    throw error;
  });
  return content.split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line));
}

async function walkFiles(directory) {
  const result = [];
  const entries = await readdir(directory, { withFileTypes: true }).catch((error) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  for (const entry of entries) {
    const fullPath = path.join(directory, entry.name);
    if (entry.isDirectory()) result.push(...await walkFiles(fullPath));
    else result.push(fullPath);
  }
  return result;
}

async function p0Doctor(root, { now = Date.now(), orphanGraceMs = 24 * 60 * 60 * 1000 } = {}) {
  const store = path.join(root, 'source-store');
  const manifestDir = path.join(store, 'source-manifest');
  const manifestFiles = (await readdir(manifestDir).catch((error) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  })).filter((name) => name.endsWith('.jsonl')).sort();
  const manifest = [];
  for (const name of manifestFiles) manifest.push(...await readJsonLines(path.join(manifestDir, name)));

  const objectFiles = await walkFiles(path.join(store, 'objects', 'sha256'));
  const quarantineFiles = await walkFiles(path.join(store, 'quarantine'));
  const listedPaths = new Set(manifest.map((row) => row.objectPath.replaceAll('\\', '/')));
  const findings = [];

  for (const row of manifest) {
    const objectPath = path.join(store, row.objectPath);
    let bytes;
    try {
      bytes = await readFile(objectPath);
    } catch (error) {
      if (error.code === 'ENOENT') {
        findings.push({ code: 'missing-object', objectHash: row.objectHash, path: objectPath, captureId: row.captureId });
        continue;
      }
      throw error;
    }
    const actual = `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
    if (actual !== row.objectHash) {
      findings.push({ code: 'tampered', expected: row.objectHash, actual, path: objectPath, captureId: row.captureId });
    }
  }

  for (const filePath of objectFiles) {
    const relative = path.relative(store, filePath).replaceAll(path.sep, '/');
    if (!listedPaths.has(relative)) {
      const age = now - (await stat(filePath)).mtimeMs;
      const code = age >= orphanGraceMs ? 'orphan-object' : 'unlisted-object';
      findings.push({ code, path: filePath, relativePath: relative });
    }
  }

  for (const filePath of quarantineFiles) findings.push({ code: 'orphan-quarantined', path: filePath });

  const order = {
    'missing-object': 10,
    'unlisted-object': 20,
    'tampered': 30,
    'orphan-quarantined': 40,
  };
  findings.sort((a, b) => (order[a.code] ?? 99) - (order[b.code] ?? 99) || a.path.localeCompare(b.path));
  return { checkedObjects: objectFiles.length, manifestRows: manifest.length, findings, manifest };
}

async function collectEventRows(store) {
  const rows = [];
  const eventsDir = path.join(store, 'events');
  const entries = await readdir(eventsDir, { withFileTypes: true }).catch((error) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  for (const entry of entries) {
    const fullPath = path.join(eventsDir, entry.name);
    if (entry.isDirectory()) {
      const segmentFiles = (await readdir(fullPath)).filter((name) => name.endsWith('.jsonl')).sort();
      for (const name of segmentFiles) rows.push(...await readJsonLines(path.join(fullPath, name)));
    } else if (entry.name.endsWith('.jsonl') || /\.jsonl\.\d+$/.test(entry.name)) {
      rows.push(...await readJsonLines(fullPath));
    }
  }
  return rows;
}

async function gitCommitExists(memoryRepo, commit) {
  if (!memoryRepo || !/^[a-f0-9]{40}$/.test(commit ?? '')) return false;
  try {
    await execFileAsync('git', ['cat-file', '-e', `${commit}^{commit}`], { cwd: memoryRepo });
    return true;
  } catch {
    return false;
  }
}

async function gitShow(memoryRepo, commit, relative) {
  try {
    return (await execFileAsync('git', ['show', `${commit}:${relative}`], {
      cwd: memoryRepo,
      maxBuffer: 16 * 1024 * 1024,
    })).stdout;
  } catch {
    return null;
  }
}

export async function runDoctor({ root, memoryRepo, now = Date.now(), orphanGraceMs, config, configPath }) {
  const doctorConfig = config ?? await loadDoctorConfig(configPath);
  const graceMs = orphanGraceMs ?? doctorConfig.orphan_grace_ms;
  const base = await p0Doctor(root, { now, orphanGraceMs: graceMs });
  const store = path.join(root, 'source-store');
  const findings = [...base.findings];

  const segmentRoot = path.join(store, 'segments');
  const sessionDirs = await readdir(segmentRoot, { withFileTypes: true }).catch((error) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  for (const entry of sessionDirs.filter((item) => item.isDirectory())) {
    const metaDir = path.join(segmentRoot, entry.name);
    const metaFiles = (await readdir(metaDir)).filter((name) => /^\d{6}\.json$/.test(name)).sort();
    const sessionDir = path.join(store, 'events', entry.name);
    const segmentFiles = (await readdir(sessionDir).catch(() => []))
      .filter((name) => /^\d{6}\.(open|sealed)\.jsonl$/.test(name)).sort();
    const metadataSegments = new Set(metaFiles.map(name => name.slice(0, 6)));
    for (const name of segmentFiles) {
      if (!metadataSegments.has(name.slice(0, 6))) {
        findings.push({ code: 'missing-segment-metadata', sessionId: entry.name, file: name });
      }
    }
    for (const name of metaFiles) {
      let metadata;
      try {
        metadata = JSON.parse(await readFile(path.join(metaDir, name), 'utf8'));
      } catch {
        findings.push({ code: 'invalid-segment-metadata', sessionId: entry.name, file: name });
        continue;
      }
      if (metadata.state === 'open') {
        findings.push({ code: 'segment-open', sessionId: metadata.sessionId, segment: metadata.segment });
      }
      const segmentPath = path.join(store, 'events', entry.name, metadata.file);
      const bytes = await readFile(segmentPath).catch(() => null);
      if (!bytes) {
        findings.push({ code: 'missing-segment', sessionId: metadata.sessionId, segment: metadata.segment });
      } else {
        const actual = `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
        if (actual !== metadata.sha256) {
          findings.push({ code: 'tampered-segment', sessionId: metadata.sessionId, segment: metadata.segment });
        }
      }
    }
  }

  const events = await collectEventRows(store);
  const manifestCaptureIds = new Set(base.manifest.map((row) => row.captureId));
  const eventCaptureIds = new Set(events.map((event) => event.capture_id).filter(Boolean));
  for (const captureId of manifestCaptureIds) {
    if (!eventCaptureIds.has(captureId)) findings.push({ code: 'capture-incomplete', captureId });
  }
  for (const event of events) {
    if (event.asset_id && !manifestCaptureIds.has(event.capture_id)) {
      findings.push({ code: 'capture-incomplete', captureId: event.capture_id, sessionId: event.sessionId, seq: event.seq });
    }
  }

  const commitIndexPath = path.join(store, 'state/commit-index.jsonl');
  for (const row of await readJsonLines(commitIndexPath)) {
    if (row.status === 'pending' || row.status === 'pending-commit') {
      findings.push({ code: 'pending-commit', ...row });
    }
    if (row.c1 || row.c2) {
      const c1Valid = await gitCommitExists(memoryRepo, row.c1);
      const c2Valid = await gitCommitExists(memoryRepo, row.c2);
      if (!c1Valid || !c2Valid) findings.push({ code: 'invalid-commit-index', ...row });
    }
  }

  if (memoryRepo) {
    const unitFiles = await walkUnitFiles(path.join(memoryRepo, 'memories'));
    const seen = new Map();
    for (const filePath of unitFiles) {
      const unit = parseUnit(await readFile(filePath, 'utf8'));
      if (seen.has(unit.memory_id)) {
        findings.push({ code: 'duplicate-memory-id', memoryId: unit.memory_id, files: [seen.get(unit.memory_id), filePath] });
      } else {
        seen.set(unit.memory_id, filePath);
      }
      for (const source of unit.source_refs) {
        if (sourceRefKind(source) === 'weak') {
          findings.push(isValidWeakSourceRef(source)
            ? { code: 'weak-ref-unverified', memoryId: unit.memory_id, eventId: source.event_id, status: 'unknown' }
            : { code: 'invalid-source-ref', memoryId: unit.memory_id });
          continue;
        }
        if (!isValidStrongSourceRef(source)) {
          findings.push({ code: 'invalid-source-ref', memoryId: unit.memory_id });
          continue;
        }
        const commitValid = await gitCommitExists(memoryRepo, source.repo_commit);
        let lineValid = false;
        if (commitValid && source.manifest_path) {
          const text = await gitShow(memoryRepo, source.repo_commit, source.manifest_path);
          lineValid = Boolean(text && text.split(/\r?\n/).filter(Boolean).some((line) => {
            try {
              const row = JSON.parse(line);
              return row.assetId === source.asset_id && row.objectHash === source.object_hash;
            } catch {
              return false;
            }
          }));
        }
        if (!commitValid || !lineValid) {
          findings.push({ code: 'invalid-c1', memoryId: unit.memory_id, repoCommit: source.repo_commit });
        }
      }
    }
  }

  findings.sort((a, b) => a.code.localeCompare(b.code) || JSON.stringify(a).localeCompare(JSON.stringify(b)));
  const openSegments = findings.filter((finding) => finding.code === 'segment-open').length;
  return {
    ok: findings.length === 0,
    checkedObjects: base.checkedObjects,
    manifestRows: base.manifestRows,
    findings,
    doctor_config: {
      schema_version: doctorConfig.schema_version,
      orphan_grace_ms: graceMs,
      grace_source: orphanGraceMs === undefined ? 'configured' : 'explicit-override',
      owner: doctorConfig.owner,
      review_period: doctorConfig.review_period,
    },
    m1: {
      measurement_window: doctorConfig.measurement_window,
      snapshot_at: new Date(now).toISOString(),
      open_segments: openSegments,
      status: openSegments === 0 ? 'quiescent' : 'open-segment-observed',
    },
  };
}

function parseArgs(argv) {
  const result = {};
  for (let index = 0; index < argv.length; index += 1) {
    if (!argv[index].startsWith('--')) continue;
    const [key, inline] = argv[index].slice(2).split('=', 2);
    result[key] = inline ?? argv[++index];
  }
  return result;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = parseArgs(process.argv.slice(2));
  if (!args.root) {
    process.stderr.write('usage: node doctor.mjs --root <dir>\n');
    process.exit(2);
  }
  const report = await runDoctor({ root: args.root });
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  process.exit(report.ok ? 0 : 1);
}
