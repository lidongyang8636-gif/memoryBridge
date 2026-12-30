import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { canonical, contentId } from './io.mjs';

const KIND_DIRECTORY = {
  fact: 'facts',
  decision: 'decisions',
  preference: 'preferences',
  episode: 'episodes',
  skill: 'skills',
  reflection: 'reflections',
};

const SOURCE_HASH = /^sha256:[a-f0-9]{64}$/;
const POINTER_ID = /^ptr_[0-9A-HJKMNP-TV-Z]{26}$/;

// A pointer identifies a logical location in an asset. Object bytes are a
// version of that asset and must not change the pointer identity.
export function pointerId(ref) {
  if (!ref || typeof ref !== 'object' || typeof ref.asset_id !== 'string' || typeof ref.locator !== 'string') {
    throw new TypeError('pointer_id requires asset_id and locator');
  }
  return contentId('ptr', canonical({ asset_id: ref.asset_id, locator: ref.locator }));
}

// Historical Units omit kind on strong refs. Treat that shape as strong while
// keeping weak refs explicit so they cannot silently enter canonical paths.
export function sourceRefKind(ref) {
  if (!ref || typeof ref !== 'object' || Array.isArray(ref)) return null;
  if (ref.kind === 'weak') return 'weak';
  if (ref.kind === undefined || ref.kind === 'strong') return 'strong';
  return null;
}

export function isWeakSourceRef(ref) {
  return sourceRefKind(ref) === 'weak';
}

export function isValidWeakSourceRef(ref) {
  return isWeakSourceRef(ref)
    && typeof ref.event_id === 'string' && ref.event_id.length > 0
    && typeof ref.session_id === 'string' && ref.session_id.length > 0
    && Number.isSafeInteger(ref.seq) && ref.seq >= 0
    && SOURCE_HASH.test(ref.event_hash ?? '')
    && (ref.segment_hash == null || SOURCE_HASH.test(ref.segment_hash))
    && !('object_hash' in ref) && !('asset_id' in ref)
    && !('capture_id' in ref) && !('locator' in ref)
    && !('repo_commit' in ref) && !('manifest_path' in ref);
}

export function isValidStrongSourceRef(ref, { requirePointer = true } = {}) {
  const hasPointer = Object.hasOwn(ref ?? {}, 'pointer_id');
  const derivedPointer = typeof ref?.asset_id === 'string' && typeof ref?.locator === 'string'
    ? pointerId(ref)
    : null;
  const pointerValid = requirePointer
    ? POINTER_ID.test(ref?.pointer_id ?? '') && ref.pointer_id === derivedPointer
    : !hasPointer || (POINTER_ID.test(ref.pointer_id) && ref.pointer_id === derivedPointer);
  return sourceRefKind(ref) === 'strong'
    && typeof ref.asset_id === 'string' && ref.asset_id.length > 0
    && SOURCE_HASH.test(ref.object_hash ?? '')
    && typeof ref.locator === 'string' && ref.locator.length > 0
    && pointerValid
    && (ref.segment_hash == null || SOURCE_HASH.test(ref.segment_hash));
}

export function validateSourceRef(ref, { allowWeak = false } = {}) {
  const kind = sourceRefKind(ref);
  if (kind === 'weak') {
    if (!isValidWeakSourceRef(ref)) throw new TypeError('invalid weak source_ref');
    if (!allowWeak) throw new TypeError('weak source_ref requires experimental mode');
    return kind;
  }
  if (kind !== 'strong' || !isValidStrongSourceRef(ref)) {
    if (kind === 'strong' && !Object.hasOwn(ref ?? {}, 'pointer_id')) {
      throw new TypeError('invalid strong source_ref: pointer_id required');
    }
    throw new TypeError('invalid strong source_ref');
  }
  return kind;
}

export function hasWeakSourceRefs(unit) {
  return Array.isArray(unit?.source_refs) && unit.source_refs.some(isWeakSourceRef);
}

export function parseUnit(text) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]*)$/.exec(text);
  if (!match) throw new Error('unit must contain a JSON frontmatter block');
  const metadata = JSON.parse(match[1]);
  return { ...metadata, body: match[2] };
}

export function serializeUnit(unit) {
  const { body, ...metadata } = unit;
  return `---\n${JSON.stringify(metadata, null, 2)}\n---\n${body ?? ''}`;
}

export function validateUnit(unit, { allowWeak = false } = {}) {
  if (!unit || typeof unit !== 'object') throw new TypeError('unit must be an object');
  if (typeof unit.memory_id !== 'string' || !/^mru_[A-Za-z0-9_-]+$/.test(unit.memory_id)) {
    throw new TypeError('unit.memory_id must match mru_<id>');
  }
  if (!KIND_DIRECTORY[unit.kind]) throw new TypeError(`unsupported unit kind: ${unit.kind}`);
  if (typeof unit.title !== 'string' || !unit.title.trim()) throw new TypeError('unit.title is required');
  if (typeof unit.recorded_at !== 'string' || Number.isNaN(Date.parse(unit.recorded_at))) {
    throw new TypeError('unit.recorded_at must be ISO-8601');
  }
  if (!unit.valid_time || !('from' in unit.valid_time) || !('to' in unit.valid_time)) {
    throw new TypeError('unit.valid_time must contain from and to');
  }
  if (!Array.isArray(unit.source_refs) || unit.source_refs.length === 0) {
    throw new TypeError('unit.source_refs must be non-empty');
  }
  for (const source of unit.source_refs) validateSourceRef(source, { allowWeak });
  if (!['explicit_statement', 'direct_observation', 'external_source', 'model_inference'].includes(unit.credibility)) {
    throw new TypeError('invalid credibility');
  }
  const validateRelationIds = (fieldName) => {
    const val = unit[fieldName];
    if (val === undefined) return [];
    if (!Array.isArray(val)) {
      throw new TypeError(`unit.${fieldName} must be an array of memory_id strings`);
    }
    for (const id of val) {
      if (typeof id !== 'string' || !/^mru_[A-Za-z0-9_-]+$/.test(id)) {
        throw new TypeError(`unit.${fieldName} contains invalid memory_id: ${String(id)}`);
      }
      if (id === unit.memory_id) {
        throw new TypeError(`unit.${fieldName} cannot reference itself (${unit.memory_id})`);
      }
    }
    return val;
  };
  const supIds = validateRelationIds('supersedes');
  const conIds = validateRelationIds('contradicts');
  if (supIds.some((id) => conIds.includes(id))) {
    throw new TypeError('unit.supersedes and unit.contradicts cannot intersect');
  }
}

async function walkUnitFiles(directory) {
  const files = [];
  const entries = await readdir(directory, { withFileTypes: true }).catch((error) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  for (const entry of entries) {
    const fullPath = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...await walkUnitFiles(fullPath));
    else if (entry.name.endsWith('.md')) files.push(fullPath);
  }
  return files;
}

export async function projectUnits({ outputDir, units, referenceMode = 'strong' }) {
  if (!['strong', 'weak'].includes(referenceMode)) throw new TypeError('referenceMode must be strong or weak');
  const allowWeak = referenceMode === 'weak';
  const ids = new Set();
  for (const unit of units) {
    validateUnit(unit, { allowWeak });
    if (ids.has(unit.memory_id)) throw new Error(`duplicate memory_id: ${unit.memory_id}`);
    ids.add(unit.memory_id);
  }

  const existingFiles = await walkUnitFiles(path.join(outputDir, 'memories'));
  const existingIds = new Set();
  for (const filePath of existingFiles) {
    const parsed = parseUnit(await readFile(filePath, 'utf8'));
    if (ids.has(parsed.memory_id)) throw new Error(`duplicate memory_id: ${parsed.memory_id}`);
    existingIds.add(parsed.memory_id);
  }

  const written = [];
  for (const unit of units) {
    const relative = path.join('memories', KIND_DIRECTORY[unit.kind], `${unit.memory_id}.md`);
    const target = path.join(outputDir, relative);
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, serializeUnit(unit), 'utf8');
    written.push(relative.replaceAll(path.sep, '/'));
  }
  return written;
}

export { KIND_DIRECTORY, walkUnitFiles };
