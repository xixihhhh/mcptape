import fs from 'node:fs';
import path from 'node:path';
import {
  GUARD_PRESETS,
  buildGuardPresetPolicy,
  parseGuardPresetName,
  validateGuardPolicy,
} from '../guard/presets.js';
import { ansi } from '../utils/ansi.js';

export interface GuardInitCommandOptions {
  preset?: string;
  outPath?: string;
  workspace?: string;
  force?: boolean;
  list?: boolean;
  json?: boolean;
}

export function runGuardInitCommand(opts: GuardInitCommandOptions): number {
  if (opts.list) {
    if (opts.json) {
      process.stdout.write(`${JSON.stringify({ presets: GUARD_PRESETS }, null, 2)}\n`);
      return 0;
    }
    const lines: string[] = [
      '',
      ansi.bold(ansi.cyan('mcptape guard-init — Built-in Runtime Guard Policy Presets (5)')),
      ansi.dim('─'.repeat(84)),
    ];
    for (const p of GUARD_PRESETS) {
      lines.push(`  ${ansi.bold(ansi.yellow(p.name.padEnd(22)))} ${ansi.bold(p.title)}`);
      lines.push(`  ${' '.repeat(22)} ${ansi.dim(p.summary)}`);
      lines.push(`  ${' '.repeat(22)} ${ansi.dim(`Use case: ${p.useCase}`)}`);
    }
    lines.push('');
    lines.push(
      ansi.dim('Example: mcptape guard-init --preset zero-trust-untrusted --out guard-policy.json')
    );
    lines.push('');
    process.stdout.write(lines.join('\n'));
    return 0;
  }

  const preset = parseGuardPresetName(opts.preset);
  const policy = buildGuardPresetPolicy(preset, { workspace: opts.workspace });
  const validation = validateGuardPolicy(policy);
  if (!validation.valid) {
    throw new Error(`Generated preset "${preset}" failed schema validation: ${validation.errors.join('; ')}`);
  }

  const serialized = `${JSON.stringify(policy, null, 2)}\n`;

  if (opts.outPath && opts.outPath !== '-') {
    const absOut = path.resolve(opts.outPath);
    if (fs.existsSync(absOut) && !opts.force) {
      throw new Error(`Refusing to overwrite existing policy file "${opts.outPath}" without --force.`);
    }
    fs.mkdirSync(path.dirname(absOut), { recursive: true });
    fs.writeFileSync(absOut, serialized, 'utf8');
    if (opts.json) {
      process.stdout.write(
        `${JSON.stringify({ written: true, preset, outPath: absOut, valid: true }, null, 2)}\n`
      );
    } else {
      process.stdout.write(
        `${ansi.green('✓')} Wrote guard policy preset ${ansi.bold(preset)} -> ${ansi.cyan(absOut)}\n` +
          `${ansi.dim(`Run with: mcptape guard --policy ${opts.outPath} --workspace . -- <mcp-server-cmd>`)}\n`
      );
    }
    return 0;
  }

  process.stdout.write(serialized);
  return 0;
}
