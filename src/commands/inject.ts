import fs from 'node:fs';
import path from 'node:path';
import { ansi } from '../utils/ansi.js';

export interface InjectOptions {
  configPath: string;
  apply?: boolean;
  lockPath?: string;
  readOnly?: boolean;
  deny?: string[];
  runner?: string;
  json?: boolean;
}

export interface InjectResult {
  configPath: string;
  backupPath?: string;
  applied: boolean;
  wrapped: string[];
  skipped: string[];
}

function isAlreadyWrapped(command: string, args: string[]): boolean {
  const base = path.basename(command).toLowerCase();
  if (base === 'mcptape' || base === 'mcptape.js' || base === 'mcptape.cmd') {
    return args.includes('wrap');
  }
  if ((base === 'npx' || base === 'node') && args.some((a) => a.includes('mcptape')) && args.includes('wrap')) {
    return true;
  }
  return false;
}

/**
 * Safely wraps stdio MCP servers inside a `.mcp.json` (or Cursor/VS Code JSON config)
 * with `mcptape wrap`. Defaults to `--dry-run` unless `apply: true` is passed,
 * and creates a `<file>.mcptape.bak` backup automatically before writing.
 */
export function runInjectCommand(opts: InjectOptions): number {
  const abs = path.resolve(opts.configPath);
  if (!fs.existsSync(abs)) {
    process.stderr.write(ansi.red(`Config file not found: ${abs}\n`));
    return 1;
  }

  const rawText = fs.readFileSync(abs, 'utf8');
  const parsed = JSON.parse(rawText) as Record<string, unknown>;
  const rootKey =
    parsed.mcpServers && typeof parsed.mcpServers === 'object'
      ? 'mcpServers'
      : parsed.servers && typeof parsed.servers === 'object'
        ? 'servers'
        : null;

  if (!rootKey) {
    process.stderr.write(ansi.red(`No "mcpServers" or "servers" object found in ${abs}\n`));
    return 1;
  }

  const serversObj = parsed[rootKey] as Record<string, Record<string, unknown>>;
  const wrapped: string[] = [];
  const skipped: string[] = [];
  const runner = opts.runner ?? 'npx';

  for (const [name, entry] of Object.entries(serversObj)) {
    if (!entry || typeof entry !== 'object' || typeof entry.command !== 'string') {
      skipped.push(`${name} (non-stdio)`);
      continue;
    }
    const origCmd = entry.command;
    const origArgs = Array.isArray(entry.args)
      ? entry.args.filter((a): a is string => typeof a === 'string')
      : [];

    if (isAlreadyWrapped(origCmd, origArgs)) {
      skipped.push(`${name} (already wrapped)`);
      continue;
    }

    const wrapArgs: string[] = [];
    if (runner === 'npx') {
      wrapArgs.push('-y', 'mcptape');
    }
    wrapArgs.push('wrap', '--name', name);
    if (opts.lockPath) {
      wrapArgs.push('--lock', opts.lockPath);
    }
    if (opts.readOnly) {
      wrapArgs.push('--read-only');
    }
    for (const d of opts.deny ?? []) {
      wrapArgs.push('--deny', d);
    }
    wrapArgs.push('--', origCmd, ...origArgs);

    entry.command = runner;
    entry.args = wrapArgs;
    wrapped.push(name);
  }

  let backupPath: string | undefined;
  if (opts.apply && wrapped.length > 0) {
    backupPath = `${abs}.mcptape.bak`;
    if (!fs.existsSync(backupPath)) {
      fs.writeFileSync(backupPath, rawText, 'utf8');
    }
    fs.writeFileSync(abs, `${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
  }

  const result: InjectResult = {
    configPath: abs,
    backupPath,
    applied: Boolean(opts.apply && wrapped.length > 0),
    wrapped,
    skipped,
  };

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    const modeTag = opts.apply ? ansi.green('APPLIED') : ansi.yellow('DRY-RUN (pass --apply to write)');
    process.stdout.write(`\n${ansi.bold('mcptape inject')} ${modeTag}\n`);
    process.stdout.write(`${ansi.dim('Target:')} ${abs}\n`);
    if (backupPath) process.stdout.write(`${ansi.dim('Backup:')} ${backupPath}\n`);
    if (wrapped.length > 0) {
      process.stdout.write(`${ansi.green('Wrapped:')} ${wrapped.join(', ')}\n`);
    }
    if (skipped.length > 0) {
      process.stdout.write(`${ansi.dim('Skipped:')} ${skipped.join(', ')}\n`);
    }
    process.stdout.write('\n');
  }

  return 0;
}

export interface RestoreOptions {
  configPath: string;
  json?: boolean;
}

/**
 * Restores an injected MCP config from `<file>.mcptape.bak` or cleanly unwraps
 * `mcptape wrap ... -- <origCmd> <origArgs...>` entries in-place.
 */
export function runRestoreCommand(opts: RestoreOptions): number {
  const abs = path.resolve(opts.configPath);
  const backupPath = `${abs}.mcptape.bak`;

  if (fs.existsSync(backupPath)) {
    const backupText = fs.readFileSync(backupPath, 'utf8');
    fs.writeFileSync(abs, backupText, 'utf8');
    fs.unlinkSync(backupPath);
    if (opts.json) {
      process.stdout.write(
        `${JSON.stringify({ configPath: abs, restoredFromBackup: true }, null, 2)}\n`
      );
    } else {
      process.stdout.write(`${ansi.green('✓')} Restored ${abs} from ${backupPath}\n`);
    }
    return 0;
  }

  if (!fs.existsSync(abs)) {
    process.stderr.write(ansi.red(`Config file not found: ${abs}\n`));
    return 1;
  }

  const parsed = JSON.parse(fs.readFileSync(abs, 'utf8')) as Record<string, unknown>;
  const rootKey =
    parsed.mcpServers && typeof parsed.mcpServers === 'object'
      ? 'mcpServers'
      : parsed.servers && typeof parsed.servers === 'object'
        ? 'servers'
        : null;
  if (!rootKey) {
    process.stderr.write(ansi.red(`No "mcpServers" or "servers" object found in ${abs}\n`));
    return 1;
  }

  const serversObj = parsed[rootKey] as Record<string, Record<string, unknown>>;
  const unwrapped: string[] = [];

  for (const [name, entry] of Object.entries(serversObj)) {
    if (!entry || typeof entry !== 'object' || typeof entry.command !== 'string') continue;
    const args = Array.isArray(entry.args)
      ? entry.args.filter((a): a is string => typeof a === 'string')
      : [];
    if (!isAlreadyWrapped(entry.command, args)) continue;

    const sepIdx = args.indexOf('--');
    if (sepIdx !== -1 && args[sepIdx + 1]) {
      entry.command = args[sepIdx + 1]!;
      entry.args = args.slice(sepIdx + 2);
      unwrapped.push(name);
    }
  }

  if (unwrapped.length > 0) {
    fs.writeFileSync(abs, `${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
  }

  if (opts.json) {
    process.stdout.write(
      `${JSON.stringify({ configPath: abs, restoredFromBackup: false, unwrapped }, null, 2)}\n`
    );
  } else if (unwrapped.length > 0) {
    process.stdout.write(`${ansi.green('✓')} Unwrapped ${unwrapped.join(', ')} in ${abs}\n`);
  } else {
    process.stdout.write(`${ansi.dim('No mcptape-wrapped servers found in')} ${abs}\n`);
  }
  return 0;
}
