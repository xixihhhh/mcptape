import { defineConfig } from 'tsup';

export default defineConfig([
  {
    entry: { cli: 'src/cli.ts' },
    format: ['esm'],
    target: 'node20',
    platform: 'node',
    clean: true,
    splitting: false,
    noExternal: ['re2js'],
    sourcemap: true,
    dts: false,
    banner: {
      js: '#!/usr/bin/env node',
    },
  },
  {
    entry: { index: 'src/index.ts' },
    format: ['esm'],
    target: 'node20',
    platform: 'node',
    clean: false,
    splitting: false,
    noExternal: ['re2js'],
    sourcemap: true,
    dts: true,
  },
  {
    entry: { 'skill-audit-engine': 'src/browser/skill-audit-browser.ts' },
    outDir: 'docs/assets',
    format: ['iife'],
    globalName: 'MCPTapeSkillGate',
    target: 'es2020',
    platform: 'browser',
    clean: false,
    splitting: false,
    minify: true,
    sourcemap: false,
    dts: false,
    outExtension: () => ({ js: '.js' }),
  },
]);
