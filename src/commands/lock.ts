import path from 'node:path';
import type { LockedServerEntry, McpServerConfig, McpToolDefinition, SchemaDiffResult } from '../types.js';
import {
  buildLockedServerEntry,
  createLockfile,
  diffLockfiles,
  diffServerAgainstLock,
  readLockfile,
  writeLockfile,
} from '../core/lockfile.js';
import { discoverLocalMcpConfigs, loadMcpConfigFile } from '../core/discovery.js';
import { probeMcpServer } from '../core/probe.js';
import { summarizeTape } from '../core/tape.js';
import { ansi, formatNumber, severityBadge, truncate } from '../utils/ansi.js';

export interface LockCommandOptions {
  outPath: string;
  serverName?: string;
  command?: string;
  args?: string[];
  url?: string;
  configPaths?: string[];
  tapePath?: string;
  timeoutMs?: number;
  json?: boolean;
}

export async function runLockCommand(opts: LockCommandOptions): Promise<number> {
  const lockedServers: LockedServerEntry[] = [];
  const timeoutMs = opts.timeoutMs ?? 8000;

  if (opts.tapePath) {
    const summary = summarizeTape(opts.tapePath);
    if (summary.tools.length === 0) {
      process.stderr.write(ansi.red(`No tools/list response found in tape: ${opts.tapePath}\n`));
      return 1;
    }
    const name = opts.serverName ?? summary.serverName;
    lockedServers.push(buildLockedServerEntry(name, summary.tools, `tape:${summary.id}`));
  } else {
    const configs: McpServerConfig[] = [];
    if (opts.command) {
      configs.push({
        name:
          opts.serverName ??
          path.basename(opts.command).replace(/\.(?:mjs|cjs|js|ts|exe|sh)$/i, ''),
        source: 'cli',
        transport: 'stdio',
        command: opts.command,
        args: opts.args ?? [],
      });
    } else if (opts.url) {
      const parsed = new URL(opts.url);
      configs.push({
        name: opts.serverName ?? parsed.hostname,
        source: 'cli',
        transport: 'http',
        url: opts.url,
      });
    } else if (opts.configPaths && opts.configPaths.length > 0) {
      for (const cp of opts.configPaths) {
        configs.push(...loadMcpConfigFile(cp));
      }
    } else {
      configs.push(...discoverLocalMcpConfigs().servers);
    }

    if (configs.length === 0) {
      process.stderr.write(
        ansi.red('No MCP server specified. Pass `-- <command> [args...]`, `--config <file>`, `--url <url>`, or `--tape <file>`.\n')
      );
      return 1;
    }

    for (const cfg of configs) {
      const probe = await probeMcpServer(cfg, { timeoutMs });
      if (probe.status !== 'ok') {
        process.stderr.write(
          ansi.yellow(`Warning: skipping "${cfg.name}" (${probe.status}: ${probe.error ?? 'unknown error'})\n`)
        );
        continue;
      }
      const cmdSummary =
        cfg.transport === 'http'
          ? cfg.url
          : [cfg.command ?? '', ...(cfg.args ?? [])].join(' ').trim();
      lockedServers.push(buildLockedServerEntry(cfg.name, probe.tools, cmdSummary));
    }
  }

  if (lockedServers.length === 0) {
    process.stderr.write(ansi.red('Failed to lock any MCP server (all probes failed).\n'));
    return 1;
  }

  const lockfile = createLockfile(lockedServers);
  writeLockfile(opts.outPath, lockfile);

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(lockfile, null, 2)}\n`);
  } else {
    const totalTools = lockedServers.reduce((sum, s) => sum + s.toolCount, 0);
    const totalTokens = lockedServers.reduce((sum, s) => sum + s.totalTokens, 0);
    process.stdout.write(
      `${ansi.green('✓')} Locked ${ansi.bold(String(totalTools))} tools across ${ansi.bold(
        String(lockedServers.length)
      )} server(s) (${formatNumber(totalTokens)} static tokens)\n` +
        `${ansi.dim('Lockfile:')} ${path.resolve(opts.outPath)}\n`
    );
  }
  return 0;
}

export interface DiffCommandOptions {
  lockPath?: string;
  compareLockPath?: string;
  tapePath?: string;
  serverName?: string;
  command?: string;
  args?: string[];
  url?: string;
  timeoutMs?: number;
  json?: boolean;
}

export function formatDiffReport(diff: SchemaDiffResult): string {
  const lines: string[] = [];
  if (!diff.hasDrift) {
    lines.push(`${ansi.green('✓')} No MCP contract drift detected. All tool SHA-256 hashes match.`);
    return `${lines.join('\n')}\n`;
  }

  lines.push('');
  lines.push(
    `${ansi.bold(ansi.yellow('MCP Contract Drift Detected'))} ${ansi.dim(
      `(${diff.items.length} change${diff.items.length === 1 ? '' : 's'}, token delta: ${
        diff.totalTokenDelta >= 0 ? '+' : ''
      }${formatNumber(diff.totalTokenDelta)} tok)`
    )}`
  );
  lines.push(ansi.dim('─'.repeat(84)));

  for (const item of diff.items) {
    const badge =
      item.change === 'added'
        ? ansi.green('+ ADDED   ')
        : item.change === 'removed'
          ? ansi.red('- REMOVED ')
          : ansi.bgYellow(' ~ MODIFIED ');
    const delta = `${item.tokenDelta >= 0 ? '+' : ''}${formatNumber(item.tokenDelta)} tok`;
    lines.push(`${badge} ${ansi.bold(`${item.serverName}/${item.toolName}`)} ${ansi.dim(`(${delta})`)}`);
    if (item.previousHash && item.currentHash) {
      lines.push(
        `   ${ansi.dim('SHA-256:')} ${item.previousHash.slice(0, 12)} -> ${ansi.yellow(item.currentHash.slice(0, 12))}`
      );
    }
    if (item.descriptionChanged) {
      lines.push(`   ${ansi.dim('Old desc:')} ${truncate(item.previousDescriptionPreview ?? '', 72)}`);
      lines.push(`   ${ansi.dim('New desc:')} ${ansi.yellow(truncate(item.currentDescriptionPreview ?? '', 72))}`);
    }
    if (item.addedProperties && item.addedProperties.length > 0) {
      lines.push(`   ${ansi.dim('Added props:')}   ${ansi.green(item.addedProperties.join(', '))}`);
    }
    if (item.removedProperties && item.removedProperties.length > 0) {
      lines.push(`   ${ansi.dim('Removed props:')} ${ansi.red(item.removedProperties.join(', '))}`);
    }
    for (const f of item.newFindings) {
      lines.push(`   ${severityBadge(f.severity)} ${f.title}`);
      if (f.evidence) lines.push(`      ${ansi.dim(truncate(f.evidence, 74))}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

export async function runDiffCommand(opts: DiffCommandOptions): Promise<number> {
  const lockPath = opts.lockPath ?? 'mcptape.lock.json';
  const baseLock = readLockfile(lockPath);
  let diff: SchemaDiffResult;

  if (opts.compareLockPath) {
    const nextLock = readLockfile(opts.compareLockPath);
    diff = diffLockfiles(baseLock, nextLock);
  } else {
    let serverName = opts.serverName;
    let tools: McpToolDefinition[] = [];

    if (opts.tapePath) {
      const summary = summarizeTape(opts.tapePath);
      serverName = serverName ?? summary.serverName;
      tools = summary.tools;
    } else if (opts.command || opts.url) {
      const cfg: McpServerConfig = opts.command
        ? {
            name:
              serverName ??
              path.basename(opts.command).replace(/\.(?:mjs|cjs|js|ts|exe|sh)$/i, ''),
            source: 'cli',
            transport: 'stdio',
            command: opts.command,
            args: opts.args ?? [],
          }
        : {
            name: serverName ?? new URL(opts.url!).hostname,
            source: 'cli',
            transport: 'http',
            url: opts.url!,
          };
      serverName = cfg.name;
      const probe = await probeMcpServer(cfg, { timeoutMs: opts.timeoutMs ?? 8000 });
      if (probe.status !== 'ok') {
        process.stderr.write(ansi.red(`Failed to probe server: ${probe.error ?? probe.status}\n`));
        return 2;
      }
      tools = probe.tools;
    } else {
      process.stderr.write(
        ansi.red(
          'Specify what to diff against the lockfile: `-- <command> [args...]`, `--tape <file>`, `--url <url>`, or a second lockfile path.\n'
        )
      );
      return 2;
    }

    const lockedServer =
      (serverName ? baseLock.servers[serverName] : undefined) ??
      (Object.keys(baseLock.servers).length === 1
        ? Object.values(baseLock.servers)[0]
        : undefined);
    diff = diffServerAgainstLock(serverName ?? lockedServer?.serverName ?? 'server', lockedServer, tools);
  }

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(diff, null, 2)}\n`);
  } else {
    process.stdout.write(formatDiffReport(diff));
  }

  return diff.hasDrift ? 1 : 0;
}
