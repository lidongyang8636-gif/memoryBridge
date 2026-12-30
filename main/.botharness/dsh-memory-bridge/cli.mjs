#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { runMemoryCli } from '../memory-cli/cli.mjs';

export { runMemoryCli };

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
  runMemoryCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
