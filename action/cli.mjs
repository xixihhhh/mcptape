// Resolve the CLI's relative .js specifiers to the pinned TypeScript sources.
// Node 24 strips their types natively. No npm install or workspace build is needed.
import { registerHooks } from 'node:module';

const root = new URL('../src/', import.meta.url).href;
registerHooks({
  resolve(specifier, context, next) {
    if (context.parentURL?.startsWith(root) && specifier.startsWith('.')) {
      return next(specifier.replace(/\.js$/, '.ts'), context);
    }
    return next(specifier, context);
  },
});
// Do not auto-discover profiles from an untrusted checkout in a composite action.
process.env.MCPTAPE_ACTION = '1';
await import('../src/cli.ts');
