#!/usr/bin/env node
/**
 * RecallPlan 1.0 core CLI (`memory-recallplan`).
 *
 * Subcommands:
 *   freeze --plan <file> --out <dir> --packs-root <dir> --signoff <file> [--run-id <id>] [--request-id <id>] [--dsh-root <dir>] [--json]
 *   verify-lock --run-dir <dir> [--packs-root <dir> --signoff <file>] [--dsh-root <dir>] [--json]
 *   inspect --run-dir <dir> [--packs-root <dir>] [--signoff <file>] [--json]
 *   verify-host-frame [--dsh-root <dir>] [--json]
 *   obs init --window <dir> --window-id <id> --pack-id <id> --revision <rev> --lock-sha256 <sha> [--note <text>] [--json]
 *   obs record --window <dir> --event <json-file> [--json]
 *   obs report --window <dir> [--json]
 *   obs trace --window <dir> --request-id <id> [--json]
 *   obs extract-candidate --window <dir> --request-id <id> --out <file> [--json]
 *   obs verify-candidate --candidate <file> [--json]
 *
 * Exit codes: 0 ok | 1 blocked or verification failed / not_found | 2 usage / parse error
 */

import { readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  formatInspectorReport,
  inspectRunDir,
  verifyLockAgainstSource,
  verifyLockEnvelope,
} from './inspector.mjs';
import { freezeMountPlan } from './lock.mjs';
import {
  DSH_HOST_FRAME_VARIANTS,
  resolveDefaultDshRoot,
  verifyHostFrameAgainstDsh,
} from './pack.mjs';
import { extractRegressionCandidate, verifyCandidatePromotionGate } from './r5/candidate.mjs';
import { projectRuntimeToR5 } from './r5/projector.mjs';
import { summarizeObservationWindow, traceDelegation } from './r5/report.mjs';
import { initObservationWindow, recordWindowEvent } from './r5/window.mjs';

const HELP_TEXT = `recallplan — domain pack freeze, lock verification, run inspection, and R5 observation window CLI

Usage:
  recallplan freeze --plan <file> --out <dir> --packs-root <dir> --signoff <file> [--run-id <id>] [--request-id <id>] [--dsh-root <dir>] [--json]
  recallplan verify-lock --run-dir <dir> [--packs-root <dir> --signoff <file>] [--dsh-root <dir>] [--json]
  recallplan inspect --run-dir <dir> [--packs-root <dir>] [--signoff <file>] [--json]
  recallplan verify-host-frame [--dsh-root <dir>] [--json]
  recallplan obs init --window <dir> --window-id <id> --pack-id <id> --revision <rev> --lock-sha256 <sha> [--note <text>] [--json]
  recallplan obs record --window <dir> --event <json-file> [--json]
  recallplan obs report --window <dir> [--json]
  recallplan obs trace --window <dir> --request-id <id> [--json]
  recallplan obs extract-candidate --window <dir> --request-id <id> --out <file> [--json]
  recallplan obs verify-candidate --candidate <file> [--require-distinct-reviewers] [--require-verified-acceptance] [--json]
  recallplan obs project-runtime --window <dir> (--ledger-dir <dir> | --ledger <file>) [--pilot-trace <file>] [--reflection-trace <file>] [--task-summary <text>] [--json]

Exit codes:
  0  ok / locked / verified
  1  blocked / verification failed / not_found
  2  invalid CLI usage or arguments
`;

const ALLOWED_FLAGS = {
  freeze: new Set(['plan', 'out', 'packs-root', 'signoff', 'run-id', 'request-id', 'dsh-root', 'json', 'help']),
  'verify-lock': new Set(['run-dir', 'packs-root', 'signoff', 'dsh-root', 'json', 'help']),
  inspect: new Set(['run-dir', 'packs-root', 'signoff', 'json', 'help']),
  'verify-host-frame': new Set(['dsh-root', 'json', 'help']),
  'obs init': new Set(['window', 'window-id', 'pack-id', 'revision', 'lock-sha256', 'note', 'json', 'help']),
  'obs record': new Set(['window', 'event', 'json', 'help']),
  'obs report': new Set(['window', 'json', 'help']),
  'obs trace': new Set(['window', 'request-id', 'json', 'help']),
  'obs extract-candidate': new Set(['window', 'request-id', 'out', 'json', 'help']),
  'obs verify-candidate': new Set(['candidate', 'require-distinct-reviewers', 'require-verified-acceptance', 'json', 'help']),
  'obs project-runtime': new Set(['window', 'ledger-dir', 'ledger', 'pilot-trace', 'reflection-trace', 'task-summary', 'json', 'help']),
};

class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
  }
}

function parseFlags(tokens) {
  const flags = {};
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok === '--help' || tok === '-h') {
      flags.help = true;
      continue;
    }
    if (!tok.startsWith('--')) {
      throw new UsageError(`unexpected argument: ${tok}`);
    }
    const eqIdx = tok.indexOf('=');
    const key = eqIdx >= 0 ? tok.slice(2, eqIdx) : tok.slice(2);
    if (key === 'json' || key === 'help' || key === 'require-distinct-reviewers' || key === 'require-verified-acceptance') {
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
      throw new UsageError(`missing value for --${key}`);
    }
    flags[key] = val;
  }
  return flags;
}

function assertAllowedFlags(cmdKey, flags) {
  const allowed = ALLOWED_FLAGS[cmdKey];
  if (!allowed) throw new UsageError(`unknown command: ${cmdKey}`);
  for (const key of Object.keys(flags)) {
    if (!allowed.has(key)) {
      throw new UsageError(`unknown flag --${key} for command "${cmdKey}"`);
    }
  }
}

function readJsonFileStrict(filePath, label) {
  let raw;
  try {
    raw = readFileSync(filePath, 'utf8');
  } catch (err) {
    throw new UsageError(`failed to read ${label} "${filePath}": ${err.message}`);
  }
  try {
    return JSON.parse(raw);
  } catch (err) {
    throw new UsageError(`invalid JSON in ${label} "${filePath}": ${err.message}`);
  }
}

function emit(io, obj, human, json) {
  if (json) io.stdout(`${JSON.stringify(obj, null, 2)}\n`);
  else io.stdout(`${human}\n`);
}

function handleObs(subArgs, io) {
  const sub = subArgs[0];
  if (!sub || sub === '--help' || sub === '-h' || sub === 'help') {
    io.stdout(HELP_TEXT);
    return 0;
  }
  const cmdKey = `obs ${sub}`;
  if (!Object.hasOwn(ALLOWED_FLAGS, cmdKey)) {
    throw new UsageError(`unknown obs command: ${sub}`);
  }
  const flags = parseFlags(subArgs.slice(1));
  assertAllowedFlags(cmdKey, flags);
  if (flags.help) {
    io.stdout(HELP_TEXT);
    return 0;
  }

  if (sub === 'init') {
    for (const k of ['window', 'window-id', 'pack-id', 'revision', 'lock-sha256']) {
      if (!flags[k]) throw new UsageError(`obs init requires --${k}`);
    }
    const res = initObservationWindow({
      windowDir: flags.window,
      windowId: flags['window-id'],
      packId: flags['pack-id'],
      revision: flags.revision,
      lockContentSha256: flags['lock-sha256'],
      note: flags.note ?? '',
    });
    emit(io, res, `obs init window_id=${res.meta.window_id} dir=${res.window_dir}`, Boolean(flags.json));
    return 0;
  }

  if (sub === 'record') {
    if (!flags.window || !flags.event) {
      throw new UsageError('obs record requires --window and --event');
    }
    const event = readJsonFileStrict(path.resolve(flags.event), 'event');
    const res = recordWindowEvent({ windowDir: flags.window, event });
    emit(io, res, `obs record seq=${res.event_seq} type=${res.event_type}`, Boolean(flags.json));
    return 0;
  }

  if (sub === 'report') {
    if (!flags.window) throw new UsageError('obs report requires --window');
    const res = summarizeObservationWindow(flags.window);
    emit(io, res, `obs report window_id=${res.window_id} delegations=${res.denominator.total_delegations}`, Boolean(flags.json));
    return 0;
  }

  if (sub === 'trace') {
    if (!flags.window || !flags['request-id']) {
      throw new UsageError('obs trace requires --window and --request-id');
    }
    const traced = traceDelegation(flags.window, flags['request-id']);
    if (!traced) {
      emit(
        io,
        { ok: false, status: 'not_found', request_id: flags['request-id'] },
        `obs trace status=not_found request_id=${flags['request-id']}`,
        Boolean(flags.json),
      );
      return 1;
    }
    emit(io, traced, `obs trace request_id=${traced.request_id} final_state=${traced.final_state}`, Boolean(flags.json));
    return 0;
  }

  if (sub === 'extract-candidate') {
    if (!flags.window || !flags['request-id'] || !flags.out) {
      throw new UsageError('obs extract-candidate requires --window, --request-id, and --out');
    }
    const res = extractRegressionCandidate({
      windowDir: flags.window,
      requestId: flags['request-id'],
      outPath: flags.out,
      mode: 'anonymized',
    });
    emit(io, res, `obs extract-candidate id=${res.candidate_id} out=${path.resolve(flags.out)}`, Boolean(flags.json));
    return 0;
  }

  if (sub === 'verify-candidate') {
    if (!flags.candidate) throw new UsageError('obs verify-candidate requires --candidate');
    const res = verifyCandidatePromotionGate(flags.candidate, {
      requireDistinctReviewers: Boolean(flags['require-distinct-reviewers']),
      requireVerifiedAcceptance: Boolean(flags['require-verified-acceptance']),
    });
    emit(
      io,
      res,
      `obs verify-candidate ok=${res.ok} promotable=${res.promotable} state=${res.promotion_state ?? 'unknown'}`,
      Boolean(flags.json),
    );
    return res.ok ? 0 : 1;
  }

  if (sub === 'project-runtime') {
    if (!flags.window) throw new UsageError('obs project-runtime requires --window');
    if (!flags['ledger-dir'] && !flags.ledger) {
      throw new UsageError('obs project-runtime requires --ledger-dir or --ledger');
    }
    const res = projectRuntimeToR5({
      windowDir: flags.window,
      ledgerDir: flags['ledger-dir'] ?? null,
      ledgerPaths: flags.ledger ? [flags.ledger] : [],
      pilotTracePath: flags['pilot-trace'] ?? null,
      reflectionTracePath: flags['reflection-trace'] ?? null,
      taskSummaryDefault: flags['task-summary'] ?? null,
    });
    emit(
      io,
      res,
      `obs project-runtime ok=${res.ok} window=${res.window_id} projected=${res.delegations_projected} skipped_mismatch=${res.skipped_version_mismatch.length}`,
      Boolean(flags.json),
    );
    return 0;
  }

  throw new UsageError(`unknown obs command: ${sub}`);
}

export async function runRecallPlanCli(
  argv,
  io = {
    stdout: (s) => process.stdout.write(s),
    stderr: (s) => process.stderr.write(s),
  },
) {
  try {
    if (!Array.isArray(argv) || argv.length === 0 || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
      io.stdout(HELP_TEXT);
      return 0;
    }
    const [cmd, ...rest] = argv;
    if (cmd === 'obs') {
      return handleObs(rest, io);
    }
    if (!Object.hasOwn(ALLOWED_FLAGS, cmd)) {
      throw new UsageError(`unknown command: ${cmd}`);
    }
    const flags = parseFlags(rest);
    assertAllowedFlags(cmd, flags);
    if (flags.help) {
      io.stdout(HELP_TEXT);
      return 0;
    }

    if (cmd === 'verify-host-frame') {
      const res = verifyHostFrameAgainstDsh({
        dshRoot: flags['dsh-root'] ? path.resolve(flags['dsh-root']) : resolveDefaultDshRoot(),
      });
      const human = `verify-host-frame ok=${res.ok} dsh=${res.dsh_version ?? 'unknown'} expected=${res.expected_dsh_version}${res.reason ? ` reason=${res.reason}` : ''}`;
      emit(io, res, human, Boolean(flags.json));
      return res.ok ? 0 : 1;
    }

    if (cmd === 'freeze') {
      for (const req of ['plan', 'out', 'packs-root', 'signoff']) {
        if (!flags[req]) throw new UsageError(`freeze requires --${req}`);
      }
      const plan = readJsonFileStrict(path.resolve(flags.plan), 'plan');
      const res = freezeMountPlan({
        packsRoot: path.resolve(flags['packs-root']),
        signoffPath: path.resolve(flags.signoff),
        plan,
        runId: flags['run-id'] ?? `run-${Date.now()}`,
        requestId: flags['request-id'] ?? plan.request_id,
        outDir: path.resolve(flags.out),
        verifyHostFrame: true,
        dshRoot: flags['dsh-root'] ? path.resolve(flags['dsh-root']) : resolveDefaultDshRoot(),
      });
      const outObj = {
        status: res.status,
        lock_content_sha256: res.lock_content_sha256,
        reason: res.reason ?? null,
        detail: res.detail ?? null,
        enforcement: res.enforcement ?? null,
        downstream_calls: res.downstream_calls ?? 0,
        host_frame_verified: res.runMeta?.host_frame_verified ?? false,
        run_dir: path.resolve(flags.out),
      };
      const human = res.status === 'locked'
        ? `freeze status=locked lock=${res.lock_content_sha256} bytes=${res.runMeta.combined_bytes} host_frame_verified=${outObj.host_frame_verified} out=${path.resolve(flags.out)}`
        : `freeze status=blocked stage=${res.stage} reason=${res.reason} downstream_calls=0 detail="${res.detail}"`;
      emit(io, outObj, human, Boolean(flags.json));
      return res.status === 'locked' ? 0 : 1;
    }

    if (cmd === 'verify-lock') {
      if (!flags['run-dir']) throw new UsageError('verify-lock requires --run-dir');
      const hasPacksRoot = Boolean(flags['packs-root']);
      const hasSignoff = Boolean(flags.signoff);
      if (hasPacksRoot !== hasSignoff) {
        throw new UsageError('verify-lock requires BOTH --packs-root and --signoff when checking source drift');
      }
      const runDir = path.resolve(flags['run-dir']);
      const lockEnv = readJsonFileStrict(path.join(runDir, 'mount.lock.json'), 'mount.lock.json');
      const runMetaPath = path.join(runDir, 'mount.run.json');
      let expectedDshVersion = null;
      try {
        expectedDshVersion = JSON.parse(readFileSync(runMetaPath, 'utf8'))?.dsh_version ?? null;
      } catch {
        expectedDshVersion = null;
      }
      const envRes = verifyLockEnvelope(lockEnv, runDir, { expectedDshVersion });
      const hostRes = verifyHostFrameAgainstDsh({
        dshRoot: flags['dsh-root'] ? path.resolve(flags['dsh-root']) : resolveDefaultDshRoot(),
      });
      const hb = lockEnv?.host_frame_binding;
      const bindingMatchesConstants = Boolean(
        hb
        && hb.dsh_version === DSH_HOST_FRAME_VARIANTS.dsh_version
        && hb.first?.frame_overhead_bytes === DSH_HOST_FRAME_VARIANTS.first.frame_overhead_bytes
        && hb.subsequent?.frame_overhead_bytes === DSH_HOST_FRAME_VARIANTS.subsequent.frame_overhead_bytes,
      );
      const bindingOk = hostRes.ok && bindingMatchesConstants;
      const srcRes = hasPacksRoot
        ? verifyLockAgainstSource({
          lockEnvelope: lockEnv,
          packsRoot: path.resolve(flags['packs-root']),
          signoffPath: path.resolve(flags.signoff),
        })
        : null;
      const ok = envRes.ok && bindingOk && (srcRes ? srcRes.ok : true);
      const payload = {
        ok,
        envelope: envRes,
        host_frame: {
          ok: bindingOk,
          binding_matches_constants: bindingMatchesConstants,
          live_check: hostRes,
          note: 'host_frame_binding is unhashed outside lock_content_sha256; verified against live DSH and constants.',
        },
        source: srcRes,
      };
      const human = [
        `verify-lock ok=${ok} envelope=${envRes.ok} host_frame=${bindingOk} (binding_matches_constants=${bindingMatchesConstants}, live=${hostRes.ok})${srcRes ? ` source=${srcRes.ok}` : ''}${!envRes.ok ? ` (${envRes.reason})` : ''}${!bindingMatchesConstants ? ' (host-frame-binding-tampered)' : ''}${!hostRes.ok ? ` (${hostRes.reason})` : ''}${srcRes && !srcRes.ok ? ` (${srcRes.reason})` : ''}`,
        'note: host_frame_binding is not covered by lock_content_sha256 and was checked via verify-host-frame.',
      ].join('\n');
      emit(io, payload, human, Boolean(flags.json));
      return ok ? 0 : 1;
    }

    if (cmd === 'inspect') {
      if (!flags['run-dir']) throw new UsageError('inspect requires --run-dir');
      const runDir = path.resolve(flags['run-dir']);
      const insp = inspectRunDir(runDir, {
        packsRoot: flags['packs-root'] ? path.resolve(flags['packs-root']) : null,
        signoffPath: flags.signoff ? path.resolve(flags.signoff) : null,
      });
      emit(io, insp, formatInspectorReport(insp), Boolean(flags.json));
      return insp.status === 'locked' ? 0 : 1;
    }

    throw new UsageError(`unknown command: ${cmd}`);
  } catch (err) {
    if (err instanceof UsageError) {
      io.stderr(`error: ${err.message}\n`);
      return 2;
    }
    io.stderr(`error: ${String(err?.message ?? err)}\n`);
    return 1;
  }
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  const resolved = path.resolve(process.argv[1]);
  if (pathToFileURL(resolved).href === import.meta.url) return true;
  try {
    return pathToFileURL(realpathSync(resolved)).href === import.meta.url;
  } catch {
    return false;
  }
})();

if (isMain) {
  runRecallPlanCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
