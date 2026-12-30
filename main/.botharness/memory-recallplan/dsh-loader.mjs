/**
 * Dynamic, path-portable ESM loader for local @deepseek-ai/dsh@0.3.0-rc.5 packages.
 * Zero hardcoded user paths; resolves via `resolveDefaultDshRoot()` (`DSH_ROOT` env,
 * require resolution, or sibling node_modules next to active Node binary).
 */

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { resolveDefaultDshRoot } from './pack.mjs';

const REQUIRED_EXPORTS = [
  ['cordis', ['Context', 'Service']],
  ['dsh-agent', ['AgentRegistry']],
  ['dsh-agent-loop', ['AgentLoop']],
  ['dsh-session', ['isReplacementSurfaceEvent', 'SessionId']],
  ['dsh-session-store', ['SessionStore']],
  ['dsh-session-data-persisted', ['default']],
  ['dsh-session-projection', ['SessionProjectionRegistry']],
  ['dsh-system-prompt', ['SystemPrompt']],
  ['dsh-llm', ['LlmRuntime', 'LlmAdapter', 'LlmError', 'CONTEXT_WINDOW_EXCEEDED_CODE', 'createUserMessage', 'isAgentLoopRequest']],
  ['dsh-token-meter', ['TokenMeter']],
  ['dsh-tools', ['ToolsService']],
  ['dsh-tool-registry-native', ['apply', 'name']],
  ['dsh-compaction-basic', ['BasicCompactionEngine']],
];

const _cache = new Map();

async function importDshPackage(dshRoot, pkgName) {
  const pkgDir = path.join(dshRoot, 'node_modules', '@deepseek-ai', pkgName);
  const pkgJsonPath = path.join(pkgDir, 'package.json');
  if (!existsSync(pkgJsonPath)) {
    throw new Error(`loadDshRuntime: missing DSH package "${pkgName}" at ${pkgDir}`);
  }
  const pkgJson = JSON.parse(readFileSync(pkgJsonPath, 'utf8'));
  const relEntry = (typeof pkgJson.exports === 'object' && pkgJson.exports?.['.']?.default)
    || pkgJson.main
    || 'lib/index.js';
  const entryPath = path.resolve(pkgDir, relEntry);
  if (!existsSync(entryPath)) {
    throw new Error(`loadDshRuntime: missing entrypoint "${relEntry}" for "${pkgName}" at ${entryPath}`);
  }
  return import(pathToFileURL(entryPath).href);
}

/**
 * Zero-dependency semver range checker for DSH `engines.node` clauses (`^X.Y.Z`, `>=X.Y.Z`, `||`).
 * Returns `{ satisfied: boolean | null, node_version, dsh_engines_node }`.
 */
export function checkNodeEngineCompatibility(nodeVersion, enginesRange) {
  const resultBase = {
    node_version: String(nodeVersion ?? ''),
    dsh_engines_node: typeof enginesRange === 'string' ? enginesRange : null,
  };
  if (typeof enginesRange !== 'string' || enginesRange.trim().length === 0) {
    return { ...resultBase, satisfied: null };
  }
  const vMatch = /^v?(\d+)\.(\d+)\.(\d+)/.exec(String(nodeVersion ?? '').trim());
  if (!vMatch) {
    return { ...resultBase, satisfied: null };
  }
  const cur = [Number(vMatch[1]), Number(vMatch[2]), Number(vMatch[3])];
  const cmp = (a, b) => {
    for (let i = 0; i < 3; i += 1) {
      if (a[i] !== b[i]) return a[i] - b[i];
    }
    return 0;
  };

  const clauses = enginesRange.split('||').map((c) => c.trim()).filter(Boolean);
  let recognizedAny = false;
  for (const clause of clauses) {
    const caret = /^\^(\d+)\.(\d+)\.(\d+)$/.exec(clause);
    if (caret) {
      recognizedAny = true;
      const min = [Number(caret[1]), Number(caret[2]), Number(caret[3])];
      const upper = min[0] > 0
        ? [min[0] + 1, 0, 0]
        : (min[1] > 0 ? [0, min[1] + 1, 0] : [0, 0, min[2] + 1]);
      if (cmp(cur, min) >= 0 && cmp(cur, upper) < 0) {
        return { ...resultBase, satisfied: true };
      }
      continue;
    }
    const gte = /^>=\s*(\d+)\.(\d+)\.(\d+)$/.exec(clause);
    if (gte) {
      recognizedAny = true;
      const min = [Number(gte[1]), Number(gte[2]), Number(gte[3])];
      if (cmp(cur, min) >= 0) {
        return { ...resultBase, satisfied: true };
      }
    }
  }
  return { ...resultBase, satisfied: recognizedAny ? false : null };
}

/**
 * Load and memoize all real DSH runtime modules needed by RecallPlan R2.
 */
export async function loadDshRuntime({ dshRoot = resolveDefaultDshRoot() } = {}) {
  const resolvedRoot = path.resolve(dshRoot);
  if (_cache.has(resolvedRoot)) {
    return _cache.get(resolvedRoot);
  }
  const rootPkgPath = path.join(resolvedRoot, 'package.json');
  if (!existsSync(rootPkgPath)) {
    throw new Error(`loadDshRuntime: DSH root package.json not found at ${rootPkgPath}`);
  }
  const rootPkg = JSON.parse(readFileSync(rootPkgPath, 'utf8'));
  const dshVersion = typeof rootPkg.version === 'string' ? rootPkg.version : 'unknown';
  const dshEnginesNode = typeof rootPkg?.engines?.node === 'string' ? rootPkg.engines.node : null;
  const nodeEngineCheck = Object.freeze(checkNodeEngineCompatibility(process.version, dshEnginesNode));

  const mods = {};
  for (const [pkgName, requiredKeys] of REQUIRED_EXPORTS) {
    const mod = await importDshPackage(resolvedRoot, pkgName);
    for (const key of requiredKeys) {
      if (mod[key] === undefined) {
        throw new Error(`loadDshRuntime: package "${pkgName}" missing required export "${key}"`);
      }
    }
    mods[pkgName] = mod;
  }

  // Also ensure @deepseek-ai/dsh-session-data is loaded so its Session/Store augmentations apply
  const hasSessionData = existsSync(path.join(resolvedRoot, 'node_modules', '@deepseek-ai', 'dsh-session-data', 'package.json'));
  if (hasSessionData) {
    await importDshPackage(resolvedRoot, 'dsh-session-data');
  }

  const runtime = Object.freeze({
    dshRoot: resolvedRoot,
    dshVersion,
    dshEnginesNode,
    nodeEngineCheck,
    Context: mods['cordis'].Context,
    Service: mods['cordis'].Service,
    AgentRegistry: mods['dsh-agent'].AgentRegistry,
    AgentLoop: mods['dsh-agent-loop'].AgentLoop,
    isReplacementSurfaceEvent: mods['dsh-session'].isReplacementSurfaceEvent,
    SessionId: mods['dsh-session'].SessionId,
    SessionStore: mods['dsh-session-store'].SessionStore,
    PersistedSessionDataPlugin: mods['dsh-session-data-persisted'].default,
    SessionProjectionRegistry: mods['dsh-session-projection'].SessionProjectionRegistry,
    SystemPrompt: mods['dsh-system-prompt'].SystemPrompt,
    LlmRuntime: mods['dsh-llm'].LlmRuntime,
    LlmAdapter: mods['dsh-llm'].LlmAdapter,
    LlmError: mods['dsh-llm'].LlmError,
    CONTEXT_WINDOW_EXCEEDED_CODE: mods['dsh-llm'].CONTEXT_WINDOW_EXCEEDED_CODE,
    createUserMessage: mods['dsh-llm'].createUserMessage,
    isAgentLoopRequest: mods['dsh-llm'].isAgentLoopRequest,
    TokenMeter: mods['dsh-token-meter'].TokenMeter,
    ToolsService: mods['dsh-tools'].ToolsService,
    NativeToolRegistryPlugin: mods['dsh-tool-registry-native'],
    BasicCompactionEngine: mods['dsh-compaction-basic'].BasicCompactionEngine,
  });

  _cache.set(resolvedRoot, runtime);
  return runtime;
}
