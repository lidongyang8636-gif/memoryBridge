/**
 * RFC 8785-compatible canonical JSON serialization and SHA-256 helpers.
 * Zero third-party dependencies.
 */

import { createHash } from 'node:crypto';

export function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function compareUtf16CodeUnits(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) return ca - cb;
  }
  return a.length - b.length;
}

function serializeCanonical(value, seen) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(`canonicalJson: non-finite number ${String(value)}`);
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t === 'string') return JSON.stringify(value);
  if (t === 'undefined') {
    throw new TypeError('canonicalJson: undefined is not valid in canonical JSON');
  }
  if (t !== 'object') {
    throw new TypeError(`canonicalJson: unsupported type "${t}"`);
  }
  if (seen.has(value)) {
    throw new TypeError('canonicalJson: circular reference');
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const items = value.map((item) => serializeCanonical(item, seen));
      return `[${items.join(',')}]`;
    }
    if (!isPlainObject(value)) {
      throw new TypeError('canonicalJson: only plain objects and arrays are allowed');
    }
    const keys = Object.keys(value).sort(compareUtf16CodeUnits);
    const pairs = [];
    for (const key of keys) {
      if (value[key] === undefined) {
        throw new TypeError(`canonicalJson: property "${key}" has undefined value`);
      }
      pairs.push(`${JSON.stringify(key)}:${serializeCanonical(value[key], seen)}`);
    }
    return `{${pairs.join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

export function canonicalJson(value) {
  return serializeCanonical(value, new WeakSet());
}

export function sha256Bytes(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function sha256Utf8(text) {
  return sha256Bytes(Buffer.from(String(text), 'utf8'));
}
