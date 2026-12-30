import { createMemoryTools } from './tools.mjs';

export const name = 'memory-bridge-tools';
export const inject = ['tools'];

export function apply(ctx, config) {
  if (!ctx || !ctx.tools || typeof ctx.tools.register !== 'function') {
    throw new TypeError('memory-bridge-tools requires ctx.tools.register()');
  }
  const tools = createMemoryTools(config);
  const disposers = [];
  try {
    for (const tool of tools) {
      disposers.push(ctx.tools.register(tool));
    }
  } catch (error) {
    while (disposers.length > 0) {
      const dispose = disposers.pop();
      try {
        if (typeof dispose === 'function') dispose();
      } catch {
        // Best-effort cleanup on partial registration failure.
      }
    }
    throw error;
  }
  return () => {
    while (disposers.length > 0) {
      const dispose = disposers.pop();
      if (typeof dispose === 'function') dispose();
    }
  };
}
