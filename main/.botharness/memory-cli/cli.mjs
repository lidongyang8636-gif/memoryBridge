#!/usr/bin/env node
import { copyFileSync, existsSync, mkdtempSync, rmSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import { runDoctor } from '../memory-capture/doctor.mjs';
import { verifySourceRef } from '../memory-capture/proof.mjs';
import { runForestDoctor } from '../memory-forest/doctor.mjs';
import { readRepoHead, rebuildForestV2Index } from '../memory-forest/index.mjs';
import { loadForestManifest } from '../memory-forest/manifest.mjs';
import { createIsolatedMaintenancePrincipal } from '../memory-maintenance/capability.mjs';
import { createLeaseManager } from '../memory-maintenance/lease.mjs';
import { loadCanonicalUnitsFromRepo } from '../memory-maintenance/loop.mjs';
import { applyPendingProposal, createProposalQueue, rejectPendingProposal } from '../memory-maintenance/proposal.mjs';
import { createRequestStore } from '../memory-maintenance/store.mjs';
import { buildIndex } from '../memory-recall/index.mjs';
import { runRecallPlanCli } from '../memory-recallplan/cli.mjs';
import { diffMemoryRepo, exportMemoryBundle, importMemoryBundle, rollbackMemoryRepo } from './ops.mjs';

const HELP_TEXT = `memory — unified read-only inspection, index rebuild, backup/restore, rollback, and proposal maintenance CLI

Usage:
  memory doctor (--manifest <forest.json> [--db <index.sqlite>] [--capture-gaps] | --repo <path> --source-store <path>) [--json]
  memory rebuild-index (--manifest <forest.json> --db <index.sqlite> | --repo <path> --repo-id <id> --db <index.sqlite> [--mode segmenter|ngram2]) [--json]
  memory verify-pointers (--manifest <forest.json> | --repo <path> --source-store <path> --repo-id <id>) [--json]
  memory check-conflicts (--manifest <forest.json> | --repo <path> --repo-id <id>) [--fail-on-conflicts] [--json]
  memory diff (--manifest <forest.json> --repo-id <id> | --repo <path> --repo-id <id>) --from <rev> [--to <rev>] [--fail-on-diff] [--json]
  memory export (--manifest <forest.json> | --repo <path> --source-store <path> --repo-id <id> [--scope <scope>]) --out <dir> [--allow-unverified] [--json]
  memory import --from <export-dir> --dest <dir> [--db <index.sqlite>] [--dry-run] [--allow-unverified] [--json]
  memory rollback (--manifest <forest.json> --repo-id <id> | --repo <path> --repo-id <id> [--source-store <path>]) --to <rev> --actor <id> --allowed-root <dir> [--reason <text>] [--db <index.sqlite>] [--dry-run] [--json]
  memory recallplan <freeze|verify-lock|inspect|verify-host-frame|obs ...> [--json]
  memory proposals list --proposal-db <path> [--status pending|applied|rejected|blocked] [--repo-id <id>] [--include-content] [--json]
  memory proposals reject --proposal-db <path> --id <prop_*> --reviewer <name> [--reason <text>] [--json]
  memory proposals apply --proposal-db <path> --id <prop_*> (--manifest <forest.json> --actor <id> | --repo <path> --source-store <path> --repo-id <id> --scope <scope> --actor <id>) --requests-db <path> --lease-db <path> --allowed-root <dir> [--db <index.sqlite>] [--auto-seal] [--reviewer <name>] [--json]

Notes:
  Single-repo doctor requires the --source-store directory basename to be "source-store" (otherwise exit 2).
  rollback creates a new forward commit replacing only memories/** while preserving source-manifest/** append-only.

Exit codes:
  0  Healthy / succeeded
  1  Issues detected / business failure (e.g. broken pointers, blocked, denied, not_found, tampered_export)
  2  Invalid CLI usage or arguments
`;

const BOOLEAN_FLAGS = new Set([
  'help',
  'h',
  'json',
  'capture-gaps',
  'fail-on-conflicts',
  'fail-on-diff',
  'allow-unverified',
  'dry-run',
  'include-content',
  'auto-seal',
]);

function parseFlags(tokens) {
  const flags = {};
  const positionals = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok === '-h' || tok === '--help') {
      flags.help = true;
      continue;
    }
    if (!tok.startsWith('--')) {
      positionals.push(tok);
      continue;
    }
    const eqIdx = tok.indexOf('=');
    const key = eqIdx >= 0 ? tok.slice(2, eqIdx) : tok.slice(2);
    if (BOOLEAN_FLAGS.has(key)) {
      if (eqIdx >= 0) {
        const val = tok.slice(eqIdx + 1);
        if (val !== 'true' && val !== 'false') {
          throw new UsageError(`flag --${key} does not take value "${val}"`);
        }
        flags[key] = val === 'true';
      } else {
        flags[key] = true;
      }
      continue;
    }
    let val;
    if (eqIdx >= 0) {
      val = tok.slice(eqIdx + 1);
    } else {
      val = tokens[i + 1];
      i += 1;
    }
    if (val === undefined || val === '' || val.startsWith('--')) {
      throw new UsageError(`flag --${key} requires a non-empty value`);
    }
    flags[key] = val;
  }
  return { flags, positionals };
}

class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
  }
}

function assertAllowedFlags(flags, allowed) {
  const allowedSet = new Set([...allowed, 'help', 'h', 'json']);
  for (const key of Object.keys(flags)) {
    if (!allowedSet.has(key)) {
      throw new UsageError(`unknown flag: --${key}`);
    }
  }
}

function emit(io, result, { json, human }) {
  if (json) {
    io.stdout(`${JSON.stringify(result)}\n`);
  } else {
    io.stdout(`${human}\n`);
  }
}

async function resolveTargetRepos({ flags, requireSourceStore }) {
  const hasForest = Boolean(flags.manifest);
  const hasSingle = Boolean(flags.repo || flags['source-store'] || flags['repo-id']);
  if (hasForest && hasSingle) {
    throw new UsageError('cannot mix --manifest with --repo / --source-store / --repo-id');
  }
  if (!hasForest && !hasSingle) {
    throw new UsageError('specify either --manifest <forest.json> or single-repo options');
  }
  if (hasForest) {
    const manifest = loadForestManifest(flags.manifest);
    const repos = manifest.repositories.filter((r) => r.source_of_truth === 'canonical');
    return { mode: 'forest', manifest, repos };
  }
  if (!flags.repo) throw new UsageError('--repo is required in single-repo mode');
  if (!flags['repo-id']) throw new UsageError('--repo-id is required in single-repo mode');
  if (requireSourceStore && !flags['source-store']) {
    throw new UsageError('--source-store is required in single-repo mode');
  }
  return {
    mode: 'single',
    manifest: null,
    repos: [{
      repo_id: flags['repo-id'],
      path: path.resolve(flags.repo),
      source_store: flags['source-store'] ? path.resolve(flags['source-store']) : null,
    }],
  };
}

async function handleDoctor(tokens, io) {
  const { flags, positionals } = parseFlags(tokens);
  if (flags.help) {
    io.stdout(HELP_TEXT);
    return 0;
  }
  if (positionals.length > 0) throw new UsageError(`unexpected positional argument: ${positionals[0]}`);
  assertAllowedFlags(flags, ['manifest', 'db', 'capture-gaps', 'repo', 'source-store']);

  const hasForest = Boolean(flags.manifest);
  const hasSingle = Boolean(flags.repo || flags['source-store']);
  if (hasForest && hasSingle) {
    throw new UsageError('cannot mix --manifest with --repo / --source-store');
  }
  if (!hasForest && !hasSingle) {
    throw new UsageError('doctor requires --manifest <forest.json> or --repo <path> --source-store <path>');
  }

  if (hasForest) {
    const manifest = loadForestManifest(flags.manifest);
    const forestResult = await runForestDoctor({
      manifest,
      dbPath: flags.db ? path.resolve(flags.db) : null,
    });
    const captureDoctors = [];
    let captureOk = true;
    if (flags['capture-gaps']) {
      for (const repo of manifest.repositories.filter((r) => r.source_of_truth === 'canonical')) {
        if (!repo.source_store || path.basename(repo.source_store) !== 'source-store') {
          captureOk = false;
          captureDoctors.push({
            repo_id: repo.repo_id,
            ok: false,
            error: 'source-store-layout-unsupported',
          });
          continue;
        }
        const doc = await runDoctor({
          root: path.dirname(repo.source_store),
          memoryRepo: repo.path,
        });
        if (!doc.ok) captureOk = false;
        captureDoctors.push({ repo_id: repo.repo_id, ...doc });
      }
    }
    const ok = forestResult.ok && captureOk;
    const payload = {
      command: 'doctor',
      mode: 'forest',
      ok,
      forest: forestResult,
      ...(flags['capture-gaps'] ? { capture_doctors: captureDoctors } : {}),
    };
    const human = [
      `doctor [forest] ok=${ok} forest_id=${manifest.forest_id} units=${forestResult.unit_count} verified_pointers=${forestResult.verified_pointers} broken_pointers=${forestResult.broken_pointers} issues=${forestResult.issues.length}`,
      ...(flags['capture-gaps'] ? [`capture_gaps repos=${captureDoctors.length} capture_ok=${captureOk}`] : []),
    ].join('\n');
    emit(io, payload, { json: Boolean(flags.json), human });
    return ok ? 0 : 1;
  }

  if (!flags.repo || !flags['source-store']) {
    throw new UsageError('single-repo doctor requires both --repo and --source-store');
  }
  const absStore = path.resolve(flags['source-store']);
  if (path.basename(absStore) !== 'source-store') {
    throw new UsageError('single-repo doctor requires --source-store directory named "source-store"');
  }
  const doc = await runDoctor({
    root: path.dirname(absStore),
    memoryRepo: path.resolve(flags.repo),
  });
  const payload = { command: 'doctor', mode: 'single', ok: doc.ok, capture: doc };
  const human = `doctor [single] ok=${doc.ok} objects=${doc.checkedObjects} manifest_rows=${doc.manifestRows} findings=${doc.findings.length}`;
  emit(io, payload, { json: Boolean(flags.json), human });
  return doc.ok ? 0 : 1;
}

async function handleRebuildIndex(tokens, io) {
  const { flags, positionals } = parseFlags(tokens);
  if (flags.help) {
    io.stdout(HELP_TEXT);
    return 0;
  }
  if (positionals.length > 0) throw new UsageError(`unexpected positional argument: ${positionals[0]}`);
  assertAllowedFlags(flags, ['manifest', 'db', 'repo', 'repo-id', 'mode']);

  if (!flags.db) throw new UsageError('rebuild-index requires --db <index.sqlite>');
  const hasForest = Boolean(flags.manifest);
  const hasSingle = Boolean(flags.repo || flags['repo-id']);
  if (hasForest && hasSingle) {
    throw new UsageError('cannot mix --manifest with --repo / --repo-id');
  }
  if (!hasForest && !hasSingle) {
    throw new UsageError('rebuild-index requires --manifest or --repo + --repo-id');
  }
  const dbPath = path.resolve(flags.db);

  if (hasForest) {
    if (flags.mode) throw new UsageError('--mode is only supported in single-repo rebuild-index');
    const manifest = loadForestManifest(flags.manifest);
    const rebuilt = await rebuildForestV2Index({ manifest, dbPath });
    const payload = {
      command: 'rebuild-index',
      mode: 'forest',
      ok: true,
      forest_id: manifest.forest_id,
      forest_revision: rebuilt.forest_revision,
      index_revision: rebuilt.index_revision,
      repo_commits: rebuilt.repo_commits,
      record_count: rebuilt.record_count ?? null,
    };
    emit(io, payload, {
      json: Boolean(flags.json),
      human: `rebuild-index [forest] ok=true forest_revision=${rebuilt.forest_revision} index_revision=${rebuilt.index_revision}`,
    });
    return 0;
  }

  if (!flags.repo || !flags['repo-id']) {
    throw new UsageError('single-repo rebuild-index requires both --repo and --repo-id');
  }
  const mode = flags.mode ?? 'segmenter';
  if (mode !== 'segmenter' && mode !== 'ngram2') {
    throw new UsageError(`unsupported --mode "${mode}" (expected segmenter or ngram2)`);
  }
  const repoPath = path.resolve(flags.repo);
  const head = readRepoHead(repoPath);
  const { records } = await loadCanonicalUnitsFromRepo({
    repoPath,
    repoId: flags['repo-id'],
    revision: head,
  });
  const built = await buildIndex({
    dbPath,
    records,
    projection: { mode, stopwordProfile: 'keep_neg' },
  });
  const payload = {
    command: 'rebuild-index',
    mode: 'single',
    ok: true,
    repo_id: flags['repo-id'],
    repo_commit: head,
    index_revision: built.index_revision,
    record_count: records.length,
    projection_mode: mode,
  };
  emit(io, payload, {
    json: Boolean(flags.json),
    human: `rebuild-index [single] ok=true repo_id=${flags['repo-id']} records=${records.length} index_revision=${built.index_revision}`,
  });
  return 0;
}

async function handleVerifyPointers(tokens, io) {
  const { flags, positionals } = parseFlags(tokens);
  if (flags.help) {
    io.stdout(HELP_TEXT);
    return 0;
  }
  if (positionals.length > 0) throw new UsageError(`unexpected positional argument: ${positionals[0]}`);
  assertAllowedFlags(flags, ['manifest', 'repo', 'source-store', 'repo-id']);

  const { mode, repos } = await resolveTargetRepos({ flags, requireSourceStore: true });
  let totalUnits = 0;
  let verifiedPointers = 0;
  const broken = [];

  for (const repo of repos) {
    const head = readRepoHead(repo.path);
    const { records } = await loadCanonicalUnitsFromRepo({
      repoPath: repo.path,
      repoId: repo.repo_id,
      revision: head,
    });
    for (const record of records) {
      totalUnits += 1;
      const refs = Array.isArray(record.source_refs) ? record.source_refs : [];
      if (refs.length === 0) {
        broken.push({
          repo_id: repo.repo_id,
          memory_id: record.memory_id,
          pointer_id: null,
          status: 'unknown',
          reason: 'missing-source-refs',
        });
        continue;
      }
      for (const ref of refs) {
        const proof = await verifySourceRef({
          repoPath: repo.path,
          sourceStore: repo.source_store,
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
  }
  const ok = broken.length === 0;
  const payload = {
    command: 'verify-pointers',
    mode,
    ok,
    total_units: totalUnits,
    verified_pointers: verifiedPointers,
    broken_pointers: broken.length,
    broken,
  };
  emit(io, payload, {
    json: Boolean(flags.json),
    human: `verify-pointers [${mode}] ok=${ok} units=${totalUnits} verified=${verifiedPointers} broken=${broken.length}`,
  });
  return ok ? 0 : 1;
}

async function handleCheckConflicts(tokens, io) {
  const { flags, positionals } = parseFlags(tokens);
  if (flags.help) {
    io.stdout(HELP_TEXT);
    return 0;
  }
  if (positionals.length > 0) throw new UsageError(`unexpected positional argument: ${positionals[0]}`);
  assertAllowedFlags(flags, ['manifest', 'repo', 'repo-id', 'fail-on-conflicts']);

  const { mode, repos } = await resolveTargetRepos({ flags, requireSourceStore: false });
  const allUnits = new Map();
  const rawContradicts = [];
  const rawSupersedes = [];

  for (const repo of repos) {
    const head = readRepoHead(repo.path);
    const { records } = await loadCanonicalUnitsFromRepo({
      repoPath: repo.path,
      repoId: repo.repo_id,
      revision: head,
    });
    for (const record of records) {
      allUnits.set(record.memory_id, { repo_id: repo.repo_id, scope: record.scope });
      for (const target of record.contradicts ?? []) {
        rawContradicts.push({ from: record.memory_id, to: target, repo_id: repo.repo_id });
      }
      for (const target of record.supersedes ?? []) {
        rawSupersedes.push({ from: record.memory_id, to: target, repo_id: repo.repo_id });
      }
    }
  }

  const seenEdges = new Set();
  const conflicts = [];
  const dangling = [];
  for (const edge of rawContradicts) {
    const pair = [edge.from, edge.to].sort();
    const key = pair.join('\0');
    if (!seenEdges.has(key)) {
      seenEdges.add(key);
      conflicts.push({ memory_ids: pair, repos: pair.map((id) => allUnits.get(id)?.repo_id ?? null) });
    }
    if (!allUnits.has(edge.to)) {
      dangling.push({ relation: 'contradicts', from: edge.from, to: edge.to });
    }
  }
  const supersedes = [];
  for (const edge of rawSupersedes) {
    supersedes.push({ from: edge.from, to: edge.to, repo_id: edge.repo_id });
    if (!allUnits.has(edge.to)) {
      dangling.push({ relation: 'supersedes', from: edge.from, to: edge.to });
    }
  }

  const ok = !flags['fail-on-conflicts'] || conflicts.length === 0;
  const payload = {
    command: 'check-conflicts',
    mode,
    ok,
    unit_count: allUnits.size,
    conflict_count: conflicts.length,
    supersedes_count: supersedes.length,
    dangling_count: dangling.length,
    conflicts,
    supersedes,
    dangling,
  };
  emit(io, payload, {
    json: Boolean(flags.json),
    human: `check-conflicts [${mode}] ok=${ok} units=${allUnits.size} conflicts=${conflicts.length} supersedes=${supersedes.length} dangling=${dangling.length}`,
  });
  return ok ? 0 : 1;
}

function readProposalsReadOnly(proposalDbPath, { status = null, repoId = null, id = null } = {}) {
  if (!existsSync(proposalDbPath)) {
    return { exists: false, validSchema: false, rows: [] };
  }
  let isFile = false;
  try {
    isFile = statSync(proposalDbPath).isFile();
  } catch {
    return { exists: true, validSchema: false, rows: [] };
  }
  if (!isFile) {
    return { exists: true, validSchema: false, rows: [] };
  }
  const snapDir = mkdtempSync(path.join(os.tmpdir(), 'mb-cli-prop-ro-'));
  const snapDb = path.join(snapDir, 'proposals.sqlite');
  let db = null;
  try {
    copyFileSync(proposalDbPath, snapDb);
    const walPath = `${proposalDbPath}-wal`;
    if (existsSync(walPath)) {
      try {
        copyFileSync(walPath, `${snapDb}-wal`);
      } catch (err) {
        if (err?.code !== 'ENOENT') throw err;
      }
    }
    db = new DatabaseSync(snapDb, { readOnly: true });
    const table = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'proposals'").get();
    if (!table) {
      return { exists: true, validSchema: false, rows: [] };
    }
    const clauses = [];
    const args = [];
    if (id !== null) {
      clauses.push('proposal_id = ?');
      args.push(id);
    }
    if (status !== null) {
      clauses.push('status = ?');
      args.push(status);
    }
    if (repoId !== null) {
      clauses.push('repo_id = ?');
      args.push(repoId);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = db.prepare(`SELECT * FROM proposals ${where} ORDER BY created_at, proposal_id`).all(...args);
    return { exists: true, validSchema: true, rows };
  } catch {
    return { exists: true, validSchema: false, rows: [] };
  } finally {
    if (db) {
      try {
        db.close();
      } catch {
        // ignore close errors on temp snapshot
      }
    }
    rmSync(snapDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
}

function parseStringArrayJson(raw) {
  if (typeof raw !== 'string' || raw.length === 0) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

async function handleProposals(tokens, io) {
  const sub = tokens[0];
  if (!sub || sub === '-h' || sub === '--help') {
    io.stdout(HELP_TEXT);
    return 0;
  }
  const { flags, positionals } = parseFlags(tokens.slice(1));
  if (flags.help) {
    io.stdout(HELP_TEXT);
    return 0;
  }
  if (positionals.length > 0) throw new UsageError(`unexpected positional argument: ${positionals[0]}`);
  if (!flags['proposal-db']) throw new UsageError('proposals requires --proposal-db <path>');
  const proposalDbPath = path.resolve(flags['proposal-db']);

  if (sub === 'list') {
    assertAllowedFlags(flags, ['proposal-db', 'status', 'repo-id', 'include-content']);
    if (flags.status && !['pending', 'applied', 'rejected', 'blocked'].includes(flags.status)) {
      throw new UsageError(`invalid --status "${flags.status}"`);
    }
    const found = readProposalsReadOnly(proposalDbPath, {
      status: flags.status ?? null,
      repoId: flags['repo-id'] ?? null,
    });
    if (!found.exists) {
      const payload = {
        command: 'proposals list',
        ok: false,
        status: 'not_found',
        db_exists: false,
        count: 0,
        proposals: [],
      };
      emit(io, payload, { json: Boolean(flags.json), human: 'proposals list status=not_found db_exists=false' });
      return 1;
    }
    if (!found.validSchema) {
      const payload = {
        command: 'proposals list',
        ok: false,
        status: 'invalid_proposal_db',
        db_exists: true,
        count: 0,
        proposals: [],
      };
      emit(io, payload, { json: Boolean(flags.json), human: 'proposals list status=invalid_proposal_db db_exists=true' });
      return 1;
    }
    const summarized = found.rows.map((p) => {
      const targetMemoryIds = parseStringArrayJson(p.target_memory_ids_json);
      const supersedes = parseStringArrayJson(p.supersedes_json);
      const base = {
        proposal_id: p.proposal_id,
        status: p.status,
        actor: p.actor,
        repo_id: p.repo_id,
        scope: p.scope,
        change_kind: p.change_kind,
        title: p.title,
        evidence_mode: p.evidence_mode,
        target_memory_ids: targetMemoryIds,
        supersedes,
        base_repo_commit: p.base_repo_commit,
        base_memory_revision: p.base_memory_revision ?? 'none',
        linked_request_id: p.linked_request_id,
        applied_memory_id: p.applied_memory_id,
        c1_commit: p.c1_commit ?? null,
        c2_commit: p.c2_commit ?? null,
        resolution_reason: p.resolution_reason,
        created_at: p.created_at,
      };
      if (flags['include-content']) {
        base.content = p.content;
        base.rationale = p.rationale;
      }
      return base;
    });
    const payload = { command: 'proposals list', ok: true, db_exists: true, count: summarized.length, proposals: summarized };
    const human = [
      `proposals list count=${summarized.length}`,
      ...summarized.map((p) => {
        const supSuffix = p.supersedes.length > 0 ? ` supersedes=[${p.supersedes.join(',')}]` : '';
        return `  - ${p.proposal_id} [${p.status}] ${p.repo_id}/${p.scope} ${p.change_kind} "${p.title}"${supSuffix}`;
      }),
    ].join('\n');
    emit(io, payload, { json: Boolean(flags.json), human });
    return 0;
  }

  if (sub === 'reject') {
    assertAllowedFlags(flags, ['proposal-db', 'id', 'reviewer', 'reason']);
    if (!flags.id) throw new UsageError('proposals reject requires --id <prop_*>');
    if (!flags.reviewer) throw new UsageError('proposals reject requires --reviewer <name>');
    const found = readProposalsReadOnly(proposalDbPath, { id: flags.id });
    if (!found.exists) {
      const payload = {
        command: 'proposals reject',
        ok: false,
        status: 'not_found',
        db_exists: false,
        replayed: false,
        proposal_id: flags.id,
      };
      emit(io, payload, {
        json: Boolean(flags.json),
        human: `proposals reject id=${flags.id} status=not_found db_exists=false`,
      });
      return 1;
    }
    if (!found.validSchema) {
      const payload = {
        command: 'proposals reject',
        ok: false,
        status: 'invalid_proposal_db',
        db_exists: true,
        replayed: false,
        proposal_id: flags.id,
      };
      emit(io, payload, {
        json: Boolean(flags.json),
        human: `proposals reject id=${flags.id} status=invalid_proposal_db db_exists=true`,
      });
      return 1;
    }
    if (found.rows.length === 0) {
      const payload = {
        command: 'proposals reject',
        ok: false,
        status: 'not_found',
        db_exists: true,
        replayed: false,
        proposal_id: flags.id,
      };
      emit(io, payload, {
        json: Boolean(flags.json),
        human: `proposals reject id=${flags.id} status=not_found db_exists=true`,
      });
      return 1;
    }
    const queue = createProposalQueue({ dbPath: proposalDbPath });
    let res;
    try {
      res = rejectPendingProposal({
        proposalQueue: queue,
        proposalId: flags.id,
        reviewer: flags.reviewer,
        reason: flags.reason ?? 'rejected-by-cli',
      });
    } finally {
      queue.close();
    }
    const ok = res.status === 'rejected';
    const payload = { command: 'proposals reject', ok, status: res.status, replayed: Boolean(res.replayed), proposal_id: flags.id };
    emit(io, payload, {
      json: Boolean(flags.json),
      human: `proposals reject id=${flags.id} status=${res.status} replayed=${Boolean(res.replayed)}`,
    });
    return ok ? 0 : 1;
  }

  if (sub === 'apply') {
    assertAllowedFlags(flags, [
      'proposal-db',
      'id',
      'manifest',
      'actor',
      'repo',
      'source-store',
      'repo-id',
      'scope',
      'requests-db',
      'lease-db',
      'allowed-root',
      'db',
      'auto-seal',
      'reviewer',
    ]);
    for (const req of ['id', 'actor', 'requests-db', 'lease-db', 'allowed-root']) {
      if (!flags[req]) throw new UsageError(`proposals apply requires --${req}`);
    }
    const hasForest = Boolean(flags.manifest);
    const hasSingle = Boolean(flags.repo || flags['source-store'] || flags['repo-id'] || flags.scope);
    if (hasForest && hasSingle) {
      throw new UsageError('cannot mix --manifest with --repo / --source-store / --repo-id / --scope');
    }
    if (!hasForest && !hasSingle) {
      throw new UsageError('proposals apply requires either --manifest or --repo/--source-store/--repo-id/--scope');
    }
    const found = readProposalsReadOnly(proposalDbPath, { id: flags.id });
    if (!found.exists) {
      const payload = {
        command: 'proposals apply',
        ok: false,
        status: 'not_found',
        db_exists: false,
        proposal_id: flags.id,
      };
      emit(io, payload, {
        json: Boolean(flags.json),
        human: `proposals apply id=${flags.id} status=not_found db_exists=false`,
      });
      return 1;
    }
    if (!found.validSchema) {
      const payload = {
        command: 'proposals apply',
        ok: false,
        status: 'invalid_proposal_db',
        db_exists: true,
        proposal_id: flags.id,
      };
      emit(io, payload, {
        json: Boolean(flags.json),
        human: `proposals apply id=${flags.id} status=invalid_proposal_db db_exists=true`,
      });
      return 1;
    }
    if (found.rows.length === 0) {
      const payload = {
        command: 'proposals apply',
        ok: false,
        status: 'not_found',
        db_exists: true,
        proposal_id: flags.id,
      };
      emit(io, payload, {
        json: Boolean(flags.json),
        human: `proposals apply id=${flags.id} status=not_found db_exists=true`,
      });
      return 1;
    }
    const existing = found.rows[0];
    if (existing.status !== 'pending') {
      const payload = {
        command: 'proposals apply',
        ok: false,
        status: existing.status,
        replayed: true,
        reason: existing.resolution_reason ?? null,
        proposal_id: flags.id,
        request_id: existing.linked_request_id ?? null,
        memory_id: existing.applied_memory_id ?? null,
        c1: existing.c1_commit ?? null,
        c2: existing.c2_commit ?? null,
        index_state: null,
        forest_revision: null,
      };
      emit(io, payload, {
        json: Boolean(flags.json),
        human: `proposals apply id=${flags.id} status=${existing.status} replayed=true${existing.resolution_reason ? ` reason=${existing.resolution_reason}` : ''}`,
      });
      return 1;
    }
    const allowedRoots = [path.resolve(flags['allowed-root'])];
    const queue = createProposalQueue({ dbPath: proposalDbPath });
    const store = createRequestStore({ dbPath: path.resolve(flags['requests-db']) });
    const lease = createLeaseManager({ path: path.resolve(flags['lease-db']) });
    try {
      const proposal = queue.getProposal(flags.id);
      if (!proposal) {
        const payload = { command: 'proposals apply', ok: false, status: 'not_found', proposal_id: flags.id };
        emit(io, payload, { json: Boolean(flags.json), human: `proposals apply id=${flags.id} status=not_found` });
        return 1;
      }

      let manifest = null;
      let targetRepoPath;
      let targetSourceStore;
      let targetRepoId;
      let targetScope;
      if (hasForest) {
        manifest = loadForestManifest(flags.manifest);
        const foundRepo = manifest.repositories.find((r) => r.repo_id === proposal.repo_id);
        if (!foundRepo) {
          const payload = { command: 'proposals apply', ok: false, status: 'denied', reason: 'repo-not-found', proposal_id: flags.id };
          emit(io, payload, { json: Boolean(flags.json), human: `proposals apply id=${flags.id} status=denied reason=repo-not-found` });
          return 1;
        }
        targetRepoPath = foundRepo.path;
        targetSourceStore = foundRepo.source_store;
        targetRepoId = foundRepo.repo_id;
        targetScope = proposal.scope;
      } else {
        for (const req of ['repo', 'source-store', 'repo-id', 'scope']) {
          if (!flags[req]) throw new UsageError(`single-repo proposals apply requires --${req}`);
        }
        targetRepoPath = path.resolve(flags.repo);
        targetSourceStore = path.resolve(flags['source-store']);
        targetRepoId = flags['repo-id'];
        targetScope = flags.scope;
      }

      const principal = await createIsolatedMaintenancePrincipal({
        repoPath: targetRepoPath,
        sourceStore: targetSourceStore,
        repoId: targetRepoId,
        scope: targetScope,
        agentId: flags.actor,
        allowedRoots,
      });
      const res = await applyPendingProposal({
        proposalQueue: queue,
        proposalId: flags.id,
        manifest,
        repoPath: hasForest ? null : targetRepoPath,
        sourceStore: hasForest ? null : targetSourceStore,
        dbPath: flags.db ? path.resolve(flags.db) : null,
        store,
        lease,
        principal,
        allowedRoots,
        autoSeal: Boolean(flags['auto-seal']),
        actor: flags.actor,
        reviewer: flags.reviewer ?? flags.actor,
      });
      const ok = res.status === 'applied';
      const payload = {
        command: 'proposals apply',
        ok,
        status: res.status,
        reason: res.reason ?? null,
        proposal_id: flags.id,
        request_id: res.request_id ?? null,
        memory_id: res.unit?.memory_id ?? res.proposal?.applied_memory_id ?? null,
        c1: res.c1 ?? res.proposal?.c1_commit ?? null,
        c2: res.c2 ?? res.proposal?.c2_commit ?? null,
        index_state: res.index_state ?? null,
        forest_revision: res.forest_revision ?? null,
      };
      emit(io, payload, {
        json: Boolean(flags.json),
        human: `proposals apply id=${flags.id} status=${res.status}${res.reason ? ` reason=${res.reason}` : ''}${payload.memory_id ? ` memory_id=${payload.memory_id}` : ''}`,
      });
      return ok ? 0 : 1;
    } finally {
      store.close();
      queue.close();
    }
  }

  throw new UsageError(`unknown proposals subcommand "${sub}" (expected list, reject, or apply)`);
}

async function handleDiff(tokens, io) {
  const { flags, positionals } = parseFlags(tokens);
  if (flags.help) {
    io.stdout(HELP_TEXT);
    return 0;
  }
  if (positionals.length > 0) throw new UsageError(`unexpected positional argument: ${positionals[0]}`);
  assertAllowedFlags(flags, ['manifest', 'repo', 'repo-id', 'from', 'to', 'fail-on-diff']);

  if (!flags.from) throw new UsageError('diff requires --from <rev>');
  if (!flags['repo-id']) throw new UsageError('diff requires --repo-id <id>');
  const hasForest = Boolean(flags.manifest);
  const hasSingle = Boolean(flags.repo);
  if (hasForest && hasSingle) throw new UsageError('cannot mix --manifest with --repo');
  if (!hasForest && !hasSingle) throw new UsageError('diff requires either --manifest or --repo');

  let repoPath;
  let mode;
  if (hasForest) {
    mode = 'forest';
    const manifest = loadForestManifest(flags.manifest);
    const entry = manifest.repositories.find((r) => r.repo_id === flags['repo-id'] && r.source_of_truth === 'canonical');
    if (!entry) {
      const payload = { command: 'diff', mode, ok: false, status: 'repo_not_found', repo_id: flags['repo-id'] };
      emit(io, payload, { json: Boolean(flags.json), human: `diff [forest] status=repo_not_found repo_id=${flags['repo-id']}` });
      return 1;
    }
    repoPath = entry.path;
  } else {
    mode = 'single';
    repoPath = path.resolve(flags.repo);
  }

  const diff = await diffMemoryRepo({
    repoPath,
    repoId: flags['repo-id'],
    fromRev: flags.from,
    toRev: flags.to ?? 'HEAD',
  });
  const ok = !flags['fail-on-diff'] || diff.identical;
  const payload = { command: 'diff', mode, ok, ...diff };
  const human = `diff [${mode}] ok=${ok} repo_id=${diff.repo_id} from=${diff.from_commit.slice(0, 8)} to=${diff.to_commit.slice(0, 8)} added=${diff.added.length} removed=${diff.removed.length} modified=${diff.modified.length} unchanged=${diff.unchanged_count} manifest_changes=${diff.manifest_changes.length}`;
  emit(io, payload, { json: Boolean(flags.json), human });
  return ok ? 0 : 1;
}

async function handleExport(tokens, io) {
  const { flags, positionals } = parseFlags(tokens);
  if (flags.help) {
    io.stdout(HELP_TEXT);
    return 0;
  }
  if (positionals.length > 0) throw new UsageError(`unexpected positional argument: ${positionals[0]}`);
  assertAllowedFlags(flags, ['manifest', 'repo', 'source-store', 'repo-id', 'scope', 'out', 'allow-unverified']);

  if (!flags.out) throw new UsageError('export requires --out <dir>');
  const hasForest = Boolean(flags.manifest);
  const hasSingle = Boolean(flags.repo || flags['source-store'] || flags['repo-id'] || flags.scope);
  if (hasForest && hasSingle) {
    throw new UsageError('cannot mix --manifest with --repo / --source-store / --repo-id / --scope');
  }
  if (!hasForest && !hasSingle) {
    throw new UsageError('export requires either --manifest <forest.json> or --repo + --source-store + --repo-id');
  }

  let mode;
  let manifest = null;
  let repos;
  if (hasForest) {
    mode = 'forest';
    manifest = loadForestManifest(flags.manifest);
    repos = manifest.repositories.filter((r) => r.source_of_truth === 'canonical');
  } else {
    mode = 'single';
    if (!flags.repo) throw new UsageError('single-repo export requires --repo');
    if (!flags['source-store']) throw new UsageError('single-repo export requires --source-store');
    if (!flags['repo-id']) throw new UsageError('single-repo export requires --repo-id');
    repos = [{
      repo_id: flags['repo-id'],
      path: path.resolve(flags.repo),
      source_store: path.resolve(flags['source-store']),
      scope: flags.scope ?? 'project',
      writable: true,
      readers: ['*'],
      writers: ['*'],
      precedence: 100,
      source_of_truth: 'canonical',
      conflict_policy: 'preserve',
    }];
  }

  const res = await exportMemoryBundle({
    mode,
    manifest,
    repos,
    outDir: flags.out,
    allowUnverified: Boolean(flags['allow-unverified']),
  });
  const payload = { command: 'export', ...res };
  const human = res.ok
    ? `export [${res.mode}] ok=true repos=${res.repo_count} units=${res.total_units} verified_pointers=${res.verified_pointers} unverified=${res.unverified_pointers.length} files=${res.file_count} out=${res.out_dir}`
    : `export [${mode}] ok=false status=${res.status}`;
  emit(io, payload, { json: Boolean(flags.json), human });
  return res.ok ? 0 : 1;
}

async function handleImport(tokens, io) {
  const { flags, positionals } = parseFlags(tokens);
  if (flags.help) {
    io.stdout(HELP_TEXT);
    return 0;
  }
  if (positionals.length > 0) throw new UsageError(`unexpected positional argument: ${positionals[0]}`);
  assertAllowedFlags(flags, ['from', 'dest', 'db', 'dry-run', 'allow-unverified']);

  if (!flags.from) throw new UsageError('import requires --from <export-dir>');
  if (!flags.dest) throw new UsageError('import requires --dest <dir>');

  const res = await importMemoryBundle({
    fromDir: flags.from,
    destDir: flags.dest,
    dbPath: flags.db ? path.resolve(flags.db) : null,
    dryRun: Boolean(flags['dry-run']),
    allowUnverified: Boolean(flags['allow-unverified']),
  });
  const payload = { command: 'import', ...res };
  const human = res.ok
    ? (res.status === 'dry_run_ok'
      ? `import [${res.mode}] ok=true status=dry_run_ok repos=${res.repo_count} units=${res.total_units} verified_files=${res.verified_files}`
      : `import [${res.mode}] ok=true repos=${res.repos.length} units=${res.total_units} verified_pointers=${res.verified_pointers} broken=${res.broken_pointers} index_rebuilt=${res.index_rebuilt}`)
    : `import ok=false status=${res.status}${res.reason ? ` reason=${res.reason}` : ''}`;
  emit(io, payload, { json: Boolean(flags.json), human });
  return res.ok ? 0 : 1;
}

async function handleRollback(tokens, io) {
  const { flags, positionals } = parseFlags(tokens);
  if (flags.help) {
    io.stdout(HELP_TEXT);
    return 0;
  }
  if (positionals.length > 0) throw new UsageError(`unexpected positional argument: ${positionals[0]}`);
  assertAllowedFlags(flags, ['manifest', 'repo', 'source-store', 'repo-id', 'to', 'actor', 'allowed-root', 'reason', 'db', 'dry-run']);

  for (const req of ['repo-id', 'to', 'actor', 'allowed-root']) {
    if (!flags[req]) throw new UsageError(`rollback requires --${req}`);
  }
  const hasForest = Boolean(flags.manifest);
  const hasSingle = Boolean(flags.repo || flags['source-store']);
  if (hasForest && hasSingle) throw new UsageError('cannot mix --manifest with --repo / --source-store');
  if (!hasForest && !flags.repo) throw new UsageError('rollback requires either --manifest or --repo');

  let manifest = null;
  let repoPath;
  let sourceStore = null;
  let mode;
  if (hasForest) {
    mode = 'forest';
    manifest = loadForestManifest(flags.manifest);
    const entry = manifest.repositories.find((r) => r.repo_id === flags['repo-id'] && r.source_of_truth === 'canonical');
    if (!entry) {
      const payload = { command: 'rollback', mode, ok: false, status: 'denied', reason: 'repo-not-found', repo_id: flags['repo-id'] };
      emit(io, payload, { json: Boolean(flags.json), human: `rollback [forest] ok=false status=denied reason=repo-not-found repo_id=${flags['repo-id']}` });
      return 1;
    }
    repoPath = entry.path;
    sourceStore = entry.source_store;
  } else {
    mode = 'single';
    repoPath = path.resolve(flags.repo);
    sourceStore = flags['source-store'] ? path.resolve(flags['source-store']) : null;
  }

  const res = await rollbackMemoryRepo({
    repoPath,
    repoId: flags['repo-id'],
    sourceStore,
    manifest,
    dbPath: flags.db ? path.resolve(flags.db) : null,
    targetRev: flags.to,
    actor: flags.actor,
    reason: flags.reason ?? 'rollback-by-cli',
    allowedRoots: [path.resolve(flags['allowed-root'])],
    dryRun: Boolean(flags['dry-run']),
  });
  const payload = { command: 'rollback', mode, ...res };
  const human = res.ok
    ? (res.status === 'dry_run_ok'
      ? `rollback [${mode}] ok=true status=dry_run_ok repo_id=${res.repo_id} from=${res.from_commit.slice(0, 8)} target=${res.target_commit.slice(0, 8)} removed=${res.diff.removed.length} added=${res.diff.added.length} modified=${res.diff.modified.length}`
      : `rollback [${mode}] ok=true repo_id=${res.repo_id} from=${res.from_commit.slice(0, 8)} target=${res.target_commit.slice(0, 8)} rollback_commit=${res.rollback_commit.slice(0, 8)} index_rebuilt=${res.index_rebuilt}`)
    : `rollback [${mode}] ok=false status=${res.status}${res.reason ? ` reason=${res.reason}` : ''}`;
  emit(io, payload, { json: Boolean(flags.json), human });
  return res.ok ? 0 : 1;
}

export async function runMemoryCli(argv, io = {
  stdout: (s) => process.stdout.write(s),
  stderr: (s) => process.stderr.write(s),
}) {
  try {
    if (!Array.isArray(argv) || argv.length === 0 || argv[0] === '-h' || argv[0] === '--help' || argv[0] === 'help') {
      io.stdout(HELP_TEXT);
      return 0;
    }
    const [cmd, ...rest] = argv;
    if (cmd === 'doctor') return await handleDoctor(rest, io);
    if (cmd === 'rebuild-index') return await handleRebuildIndex(rest, io);
    if (cmd === 'verify-pointers') return await handleVerifyPointers(rest, io);
    if (cmd === 'check-conflicts') return await handleCheckConflicts(rest, io);
    if (cmd === 'diff') return await handleDiff(rest, io);
    if (cmd === 'export') return await handleExport(rest, io);
    if (cmd === 'import') return await handleImport(rest, io);
    if (cmd === 'rollback') return await handleRollback(rest, io);
    if (cmd === 'recallplan') return await runRecallPlanCli(rest, io);
    if (cmd === 'proposals') return await handleProposals(rest, io);
    throw new UsageError(`unknown command "${cmd}"`);
  } catch (error) {
    if (error instanceof UsageError) {
      io.stderr(`error: ${error.message}\n`);
      return 2;
    }
    io.stderr(`error: ${String(error?.message ?? error)}\n`);
    return 1;
  }
}

const isMain = process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
if (isMain) {
  runMemoryCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
