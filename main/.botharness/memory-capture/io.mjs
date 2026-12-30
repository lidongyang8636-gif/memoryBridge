import { createHash, randomUUID } from 'node:crypto';
import { mkdir, open, readFile, realpath, rename, rm, stat } from 'node:fs/promises';
import path from 'node:path';

export const digest = bytes => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
export const canonical = value => JSON.stringify(sort(value));
function sort(value) {
  if (Array.isArray(value)) return value.map(sort);
  if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map(k => [k, sort(value[k])]));
  return value;
}
export function contentId(prefix, value) {
  let n = BigInt(`0x${createHash('sha256').update(value).digest('hex').slice(0, 32)}`), s = '';
  const a = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  for (let i = 0; i < 26; i++) { s = a[Number(n & 31n)] + s; n >>= 5n; }
  return `${prefix}_${s}`;
}
export async function atomic(file, bytes) {
  await mkdir(path.dirname(file), { recursive: true });
  const tmp = `${file}.${randomUUID()}.tmp`;
  const h = await open(tmp, 'wx');
  try { await h.writeFile(bytes); await h.sync(); } finally { await h.close(); }
  await rename(tmp, file);
}
export async function exists(file) {
  try { await stat(file); return true; } catch (e) { if (e.code === 'ENOENT') return false; throw e; }
}
// Use a real per-root lock across instances/processes. A dead owner's record may
// be reclaimed; an incomplete record fails closed and is not guessed to be dead.
export async function exclusive(directory, fn) {
  await mkdir(directory, { recursive: true });
  const file = path.join(await realpath(directory), '.writer.lock');
  const owner = { pid: process.pid, nonce: randomUUID() };
  for (let attempt = 0; ; attempt++) {
    try {
      const h = await open(file, 'wx');
      try { await h.writeFile(JSON.stringify(owner)); await h.sync(); } finally { await h.close(); }
      break;
    } catch (e) {
      if (e.code !== 'EEXIST' || attempt > 1) throw e;
      let old;
      try { old = JSON.parse(await readFile(file, 'utf8')); } catch { throw new Error('writer lock incomplete; manual inspection required'); }
      let alive = true;
      try { process.kill(old.pid, 0); } catch (error) { if (error.code === 'ESRCH') alive = false; }
      if (alive) throw new Error('writer lock busy');
      await rm(file); // exact file under the checked directory, never recursive
    }
  }
  try { return await fn(); }
  finally {
    const current = JSON.parse(await readFile(file, 'utf8'));
    if (current.nonce === owner.nonce) await rm(file);
  }
}
