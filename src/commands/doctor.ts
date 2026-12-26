import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { McpServerConfig, Severity } from '../types.js';
import {
  discoverLocalMcpConfigs,
  loadMcpConfigFile,
  type DiscoveredConfigSource,
} from '../core/discovery.js';
import { scanServerConfigSecurity } from '../core/security.js';
import { ansi, padLeft, padRight, severityBadge, truncate } from '../utils/ansi.js';
import { MCPTAPE_VERSION } from '../version.js';

export interface DoctorIssue {
  code:
    | 'DOC-UNWRAPPED'
    | 'DOC-UNPINNED'
    | 'DOC-SECRET-ARG'
    | 'DOC-PLAINTEXT-HTTP'
    | 'DOC-WRAP-NO-DIET';
  severity: Severity;
  title: string;
  message: string;
  evidence?: string;
  remediation: string;
}

export interface WrapperFeatureSummary {
  compressTools: boolean;
  maxResponseTokens?: number;
  policyPath?: string;
  lockPath?: string;
  readOnly: boolean;
}

export interface DoctorServerDiagnosis {
  name: string;
  client: string;
  configPath: string;
  format: 'json' | 'toml';
  transport: 'stdio' | 'http';
  commandSummary: string;
  wrapped: boolean;
  patchable: boolean;
  wrapperFeatures?: WrapperFeatureSummary;
  unpinnedPackage?: { runner: string; pkg: string };
  issues: DoctorIssue[];
}

export interface DoctorFileDiagnosis {
  client: string;
  configPath: string;
  format: 'json' | 'toml';
  patchable: boolean;
  serverCount: number;
  unwrappedCount: number;
  wrappedCount: number;
  unpinnedCount: number;
  issueCount: number;
}

export interface DoctorReport {
  version: string;
  generatedAt: string;
  files: DoctorFileDiagnosis[];
  servers: DoctorServerDiagnosis[];
  totals: {
    fileCount: number;
    serverCount: number;
    stdioCount: number;
    httpCount: number;
    wrappedCount: number;
    unwrappedCount: number;
    patchableCount: number;
    unpinnedCount: number;
    issueCount: number;
    issuesBySeverity: Record<Severity, number>;
  };
}

export interface DoctorOptions {
  configPaths?: string[];
  cwd?: string;
  homeDir?: string;
  json?: boolean;
  strict?: boolean;
}

export interface ApplyOptions {
  configPaths?: string[];
  cwd?: string;
  homeDir?: string;
  write?: boolean;
  servers?: string[];
  compressTools?: boolean;
  maxResponseTokens?: number;
  policyPath?: string;
  lockPath?: string;
  readOnly?: boolean;
  runner?: string;
  restorePath?: string;
  json?: boolean;
}

export interface ApplyFilePlan {
  configPath: string;
  client: string;
  format: 'json' | 'toml';
  changed: boolean;
  written: boolean;
  backupPath?: string;
  wrapped: string[];
  skipped: string[];
  diff: string;
  beforeText: string;
  afterText: string;
}

export interface ApplyResult {
  mode: 'dry-run' | 'write' | 'restore';
  files: ApplyFilePlan[];
  totalWrapped: number;
  totalSkipped: number;
  restored?: {
    backupPath: string;
    configPath: string;
  };
}

export function isWrappedWithMcptape(command: string, args: string[]): boolean {
  const base = path.basename(command).toLowerCase();
  if (base === 'mcptape' || base === 'mcptape.js' || base === 'mcptape.cmd' || base === 'mcptape.exe') {
    return args.includes('wrap') || args.includes('mux');
  }
  if (
    (base === 'npx' || base === 'node' || base === 'bunx' || base === 'pnpx') &&
    args.some((a) => a.toLowerCase().includes('mcptape')) &&
    (args.includes('wrap') || args.includes('mux'))
  ) {
    return true;
  }
  return false;
}

function parseWrapperFeatures(args: string[]): WrapperFeatureSummary {
  const sepIdx = args.indexOf('--');
  const wrapArgs = sepIdx === -1 ? args : args.slice(0, sepIdx);

  const getVal = (flag: string): string | undefined => {
    for (let i = 0; i < wrapArgs.length; i++) {
      const a = wrapArgs[i]!;
      if (a === flag && wrapArgs[i + 1] !== undefined) {
        return wrapArgs[i + 1];
      }
      if (a.startsWith(`${flag}=`)) {
        return a.slice(flag.length + 1);
      }
    }
    return undefined;
  };

  const maxRaw = getVal('--max-response-tokens');
  const maxParsed = maxRaw !== undefined ? Number.parseInt(maxRaw, 10) : undefined;

  return {
    compressTools: wrapArgs.includes('--compress-tools'),
    maxResponseTokens: Number.isFinite(maxParsed) ? maxParsed : undefined,
    policyPath: getVal('--policy'),
    lockPath: getVal('--lock'),
    readOnly: wrapArgs.includes('--read-only'),
  };
}

function unwrapInnerCommand(command: string, args: string[]): { command: string; args: string[] } {
  if (!isWrappedWithMcptape(command, args)) {
    return { command, args };
  }
  const sepIdx = args.indexOf('--');
  if (sepIdx !== -1 && args[sepIdx + 1]) {
    return {
      command: args[sepIdx + 1]!,
      args: args.slice(sepIdx + 2),
    };
  }
  return { command, args };
}

function detectUnpinnedRunnerPackage(
  command: string,
  args: string[]
): { runner: string; pkg: string } | undefined {
  const cmdBase = path.basename(command).toLowerCase();
  if (cmdBase !== 'npx' && cmdBase !== 'bunx' && cmdBase !== 'pnpx' && cmdBase !== 'uvx') {
    return undefined;
  }
  const hasAutoYes = args.includes('-y') || args.includes('--yes') || cmdBase === 'uvx';
  if (!hasAutoYes) return undefined;

  // Find package spec argument (skip flags and their values like --package <spec>)
  let pkgArg: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--package' || a === '-p') {
      const next = args[i + 1];
      if (next) {
        pkgArg = next;
        break;
      }
      continue;
    }
    if (a.startsWith('--package=')) {
      pkgArg = a.slice('--package='.length);
      break;
    }
    if (!a.startsWith('-')) {
      pkgArg = a;
      break;
    }
  }
  if (!pkgArg) return undefined;
  if (/^https?:\/\/|^\.|^\//.test(pkgArg)) return undefined;

  const strippedScope = pkgArg.replace(/^@[^/]+\//, '');
  const isPinned = /@(?:[0-9]+\.[0-9]+\.[0-9]+)|==[0-9]/.test(strippedScope);
  if (isPinned) return undefined;

  return { runner: cmdBase, pkg: pkgArg };
}

function inferClientLabel(filePath: string): string {
  const norm = filePath.replace(/\\/g, '/').toLowerCase();
  if (norm.endsWith('/.mcp.json') || norm.endsWith('/.claude.json')) return 'Claude Code';
  if (norm.includes('/.cursor/')) return 'Cursor';
  if (norm.includes('/.codex/') && norm.endsWith('.toml')) return 'Codex';
  if (norm.includes('windsurf')) return 'Windsurf';
  if (norm.includes('/.vscode/')) return 'VS Code';
  return 'Custom Config';
}

function stripSourceBracket(source: string): string {
  const idx = source.indexOf(' [');
  return idx === -1 ? source : source.slice(0, idx);
}

function collectSources(opts: {
  configPaths?: string[];
  cwd?: string;
  homeDir?: string;
}): DiscoveredConfigSource[] {
  const cwd = opts.cwd ?? process.cwd();
  const homeDir = opts.homeDir ?? os.homedir();

  if (opts.configPaths && opts.configPaths.length > 0) {
    const sources: DiscoveredConfigSource[] = [];
    for (const rawPath of opts.configPaths) {
      const abs = path.resolve(cwd, rawPath);
      const servers = loadMcpConfigFile(abs, cwd);
      sources.push({
        client: inferClientLabel(abs),
        filePath: abs,
        servers,
      });
    }
    return sources;
  }

  return discoverLocalMcpConfigs(cwd, homeDir).sources;
}

/**
 * Inspects local or custom MCP client configs to detect unwrapped stdio servers,
 * unpinned `npx -y` / `uvx` supply-chain risks, hardcoded CLI secrets, and
 * plaintext remote HTTP endpoints.
 */
export function runDoctor(opts: DoctorOptions = {}): DoctorReport {
  const sources = collectSources(opts);
  const files: DoctorFileDiagnosis[] = [];
  const servers: DoctorServerDiagnosis[] = [];

  for (const src of sources) {
    const format: 'json' | 'toml' = src.filePath.toLowerCase().endsWith('.toml') ? 'toml' : 'json';
    let unwrappedCount = 0;
    let wrappedCount = 0;
    let unpinnedCount = 0;
    let fileIssueCount = 0;

    for (const srv of src.servers) {
      const cfgPath = stripSourceBracket(srv.source);
      const cmd = srv.command ?? '';
      const args = srv.args ?? [];
      const wrapped = srv.transport === 'stdio' && cmd ? isWrappedWithMcptape(cmd, args) : false;
      const wrapperFeatures = wrapped ? parseWrapperFeatures(args) : undefined;
      const inner = srv.transport === 'stdio' && cmd ? unwrapInnerCommand(cmd, args) : { command: cmd, args };
      const unpinned =
        srv.transport === 'stdio' && inner.command
          ? detectUnpinnedRunnerPackage(inner.command, inner.args)
          : undefined;
      const patchable = format === 'json' && srv.transport === 'stdio' && !wrapped;

      const issues: DoctorIssue[] = [];

      if (srv.transport === 'stdio' && !wrapped) {
        unwrappedCount += 1;
        issues.push({
          code: 'DOC-UNWRAPPED',
          severity: 'medium',
          title: 'Unwrapped stdio MCP server',
          message: `Server "${srv.name}" runs directly without mcptape Token-Diet compression, redaction, or policy guard.`,
          evidence: [cmd, ...args].join(' ').trim(),
          remediation:
            format === 'json'
              ? `Run \`mcptape apply --config "${cfgPath}" --write\` to wrap with --compress-tools & --max-response-tokens.`
              : `Wrap command with \`mcptape wrap --compress-tools --max-response-tokens 1200 -- ${cmd} ${args.join(' ')}\`.`,
        });
      } else if (wrapped) {
        wrappedCount += 1;
        if (wrapperFeatures && !wrapperFeatures.compressTools && wrapperFeatures.maxResponseTokens === undefined) {
          issues.push({
            code: 'DOC-WRAP-NO-DIET',
            severity: 'low',
            title: 'Wrapped without Token-Diet flags',
            message: `Server "${srv.name}" is wrapped with mcptape, but neither --compress-tools nor --max-response-tokens is enabled.`,
            evidence: [cmd, ...args].join(' ').trim(),
            remediation: 'Add `--compress-tools --max-response-tokens 1200` to reduce static & runtime token burn.',
          });
        }
      }

      if (unpinned) {
        unpinnedCount += 1;
        issues.push({
          code: 'DOC-UNPINNED',
          severity: 'high',
          title: `Unpinned auto-fetched package (${unpinned.runner} ${unpinned.pkg})`,
          message: `Server "${srv.name}" launches an unpinned package on startup, exposing it to silent upstream rug-pulls.`,
          evidence: [inner.command, ...inner.args].join(' ').trim(),
          remediation: `Pin an exact version (e.g. ${unpinned.pkg}@1.0.0) and enforce \`mcptape lock\`.`,
        });
      }

      // Reuse core static config security scanner for hardcoded secrets & plaintext HTTP
      const innerConfig: McpServerConfig = {
        ...srv,
        command: inner.command || srv.command,
        args: inner.args,
      };
      for (const f of scanServerConfigSecurity(innerConfig)) {
        if (f.ruleId === 'MTP-SUP-002') {
          issues.push({
            code: 'DOC-SECRET-ARG',
            severity: 'high',
            title: f.title,
            message: f.message,
            evidence: f.evidence,
            remediation: f.remediation,
          });
        } else if (f.ruleId === 'MTP-SUP-003') {
          issues.push({
            code: 'DOC-PLAINTEXT-HTTP',
            severity: 'high',
            title: f.title,
            message: f.message,
            evidence: f.evidence,
            remediation: f.remediation,
          });
        }
      }

      fileIssueCount += issues.length;
      servers.push({
        name: srv.name,
        client: src.client,
        configPath: cfgPath,
        format,
        transport: srv.transport,
        commandSummary:
          srv.transport === 'http'
            ? srv.url ?? 'http://unknown'
            : [cmd, ...args].join(' ').trim(),
        wrapped,
        patchable,
        wrapperFeatures,
        unpinnedPackage: unpinned,
        issues,
      });
    }

    files.push({
      client: src.client,
      configPath: src.filePath,
      format,
      patchable: format === 'json' && unwrappedCount > 0,
      serverCount: src.servers.length,
      unwrappedCount,
      wrappedCount,
      unpinnedCount,
      issueCount: fileIssueCount,
    });
  }

  const issuesBySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const s of servers) {
    for (const iss of s.issues) {
      issuesBySeverity[iss.severity] += 1;
    }
  }

  const totalIssues =
    issuesBySeverity.critical +
    issuesBySeverity.high +
    issuesBySeverity.medium +
    issuesBySeverity.low;

  return {
    version: MCPTAPE_VERSION,
    generatedAt: new Date().toISOString(),
    files,
    servers,
    totals: {
      fileCount: files.length,
      serverCount: servers.length,
      stdioCount: servers.filter((s) => s.transport === 'stdio').length,
      httpCount: servers.filter((s) => s.transport === 'http').length,
      wrappedCount: servers.filter((s) => s.wrapped).length,
      unwrappedCount: servers.filter((s) => s.transport === 'stdio' && !s.wrapped).length,
      patchableCount: servers.filter((s) => s.patchable).length,
      unpinnedCount: servers.filter((s) => Boolean(s.unpinnedPackage)).length,
      issueCount: totalIssues,
      issuesBySeverity,
    },
  };
}

export function formatDoctorTerminalReport(report: DoctorReport): string {
  const lines: string[] = [];
  lines.push('');
  lines.push(
    `${ansi.bold(ansi.cyan('mcptape doctor'))} ${ansi.dim('• MCP Config Health & Auto-Patch Diagnostics')}`
  );
  lines.push(ansi.dim('─'.repeat(88)));

  if (report.files.length === 0) {
    lines.push(
      ansi.yellow(
        'No local MCP config files found (checked Claude Code, Cursor, Codex, Windsurf, VS Code).'
      )
    );
    lines.push(ansi.dim('Specify a custom file with: mcptape doctor --config .mcp.json'));
    lines.push('');
    return lines.join('\n');
  }

  lines.push(
    `${ansi.bold('Configs:')} ${report.totals.fileCount}  ${ansi.dim('|')}  ` +
      `${ansi.bold('Servers:')} ${report.totals.serverCount} (${report.totals.wrappedCount} wrapped, ` +
      `${report.totals.unwrappedCount > 0 ? ansi.yellow(`${report.totals.unwrappedCount} unwrapped`) : ansi.green('0 unwrapped')})  ` +
      `${ansi.dim('|')}  ${ansi.bold('Unpinned npx/uvx:')} ${
        report.totals.unpinnedCount > 0
          ? ansi.red(String(report.totals.unpinnedCount))
          : ansi.green('0')
      }  ${ansi.dim('|')}  ${ansi.bold('Issues:')} ${report.totals.issueCount}`
  );
  lines.push('');

  lines.push(
    ansi.dim(
      `${padRight('SERVER', 22)} ${padRight('CLIENT', 20)} ${padRight('STATE', 14)} ${padRight('RISKS', 28)}`
    )
  );
  lines.push(ansi.dim('─'.repeat(88)));

  for (const s of report.servers) {
    const stateLabel =
      s.transport === 'http'
        ? ansi.dim('http')
        : s.wrapped
          ? ansi.green('✓ wrapped')
          : ansi.yellow('○ unwrapped');

    const riskTokens: string[] = [];
    if (s.unpinnedPackage) riskTokens.push(ansi.red(`unpinned ${s.unpinnedPackage.runner}`));
    if (s.issues.some((i) => i.code === 'DOC-SECRET-ARG')) riskTokens.push(ansi.red('secret-arg'));
    if (s.issues.some((i) => i.code === 'DOC-PLAINTEXT-HTTP')) riskTokens.push(ansi.red('plaintext-http'));
    if (s.issues.some((i) => i.code === 'DOC-WRAP-NO-DIET')) riskTokens.push(ansi.dim('no-token-diet'));
    const riskText = riskTokens.length > 0 ? riskTokens.join(', ') : s.wrapped ? ansi.green('clean') : ansi.yellow('unguarded');

    lines.push(
      `${padRight(ansi.bold(truncate(s.name, 21)), 22)} ` +
        `${padRight(truncate(s.client, 19), 20)} ` +
        `${padRight(stateLabel, 14)} ` +
        `${riskText}`
    );
    lines.push(ansi.dim(`   └─ ${truncate(s.configPath, 46)} · ${truncate(s.commandSummary, 40)}`));
  }

  const allIssues = report.servers.flatMap((s) =>
    s.issues.map((iss) => ({ server: s, issue: iss }))
  );
  if (allIssues.length > 0) {
    lines.push('');
    lines.push(ansi.bold(`Diagnostics & Recommendations (${allIssues.length})`));
    lines.push(ansi.dim('─'.repeat(88)));
    for (const { server, issue } of allIssues) {
      lines.push(
        `  ${severityBadge(issue.severity)} ${ansi.bold(server.name)} ${ansi.dim(`[${issue.code}]`)} — ${issue.title}`
      );
      if (issue.evidence) {
        lines.push(`     ${ansi.dim('Found:')} ${truncate(issue.evidence, 76)}`);
      }
      lines.push(`     ${ansi.dim('Fix:')}   ${issue.remediation}`);
    }
  }

  if (report.totals.patchableCount > 0) {
    lines.push('');
    lines.push(
      `${ansi.cyan('Next step (preview diff):')} mcptape apply --dry-run` +
        (report.files.length === 1 && report.files[0]
          ? ` --config ${report.files[0].configPath}`
          : '')
    );
    lines.push(
      `${ansi.cyan('Apply with .bak backup:')}  mcptape apply --write --compress-tools --max-response-tokens 1200` +
        (report.files.length === 1 && report.files[0]
          ? ` --config ${report.files[0].configPath}`
          : '')
    );
  } else {
    lines.push('');
    lines.push(ansi.green('✓ All patchable stdio MCP servers are already wrapped by mcptape.'));
  }

  lines.push('');
  return lines.join('\n');
}

export function runDoctorCommand(opts: DoctorOptions): number {
  const report = runDoctor(opts);
  if (opts.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(formatDoctorTerminalReport(report));
  }

  if (
    opts.strict &&
    (report.totals.unwrappedCount > 0 ||
      report.totals.unpinnedCount > 0 ||
      report.totals.issuesBySeverity.critical > 0 ||
      report.totals.issuesBySeverity.high > 0)
  ) {
    return 1;
  }
  return 0;
}

/**
 * Produces a clean zero-dependency unified line diff comparing `beforeText` and `afterText`.
 */
export function computeUnifiedDiff(
  beforeText: string,
  afterText: string,
  fileLabel: string,
  contextLines = 3
): string {
  const a = beforeText.replace(/\r\n/g, '\n').split('\n');
  const b = afterText.replace(/\r\n/g, '\n').split('\n');
  if (beforeText === afterText) return '';

  // Trim trailing empty element caused by trailing newline
  if (a.length > 0 && a[a.length - 1] === '') a.pop();
  if (b.length > 0 && b[b.length - 1] === '') b.pop();

  const m = a.length;
  const n = b.length;

  // Classic LCS DP table (config JSON files are small; guard against huge files)
  type Op = { type: 'eq' | 'del' | 'add'; line: string; oldLine?: number; newLine?: number };
  const ops: Op[] = [];

  if (m * n > 250_000) {
    // Fallback simple whole-file diff for unexpectedly gigantic JSON files
    for (let i = 0; i < m; i++) ops.push({ type: 'del', line: a[i]!, oldLine: i + 1 });
    for (let j = 0; j < n; j++) ops.push({ type: 'add', line: b[j]!, newLine: j + 1 });
  } else {
    const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
    for (let i = m - 1; i >= 0; i--) {
      for (let j = n - 1; j >= 0; j--) {
        if (a[i] === b[j]) {
          dp[i]![j] = dp[i + 1]![j + 1]! + 1;
        } else {
          dp[i]![j] = Math.max(dp[i + 1]![j]!, dp[i]![j + 1]!);
        }
      }
    }

    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (a[i] === b[j]) {
        ops.push({ type: 'eq', line: a[i]!, oldLine: i + 1, newLine: j + 1 });
        i += 1;
        j += 1;
      } else if (dp[i + 1]![j]! >= dp[i]![j + 1]!) {
        ops.push({ type: 'del', line: a[i]!, oldLine: i + 1 });
        i += 1;
      } else {
        ops.push({ type: 'add', line: b[j]!, newLine: j + 1 });
        j += 1;
      }
    }
    while (i < m) {
      ops.push({ type: 'del', line: a[i]!, oldLine: i + 1 });
      i += 1;
    }
    while (j < n) {
      ops.push({ type: 'add', line: b[j]!, newLine: j + 1 });
      j += 1;
    }
  }

  // Group changed indices into hunks with `contextLines`
  const changedIdx: number[] = [];
  for (let idx = 0; idx < ops.length; idx++) {
    if (ops[idx]!.type !== 'eq') changedIdx.push(idx);
  }
  if (changedIdx.length === 0) return '';

  const hunks: Array<{ start: number; end: number }> = [];
  for (const idx of changedIdx) {
    const start = Math.max(0, idx - contextLines);
    const end = Math.min(ops.length - 1, idx + contextLines);
    const prev = hunks[hunks.length - 1];
    if (prev && start <= prev.end + 1) {
      prev.end = Math.max(prev.end, end);
    } else {
      hunks.push({ start, end });
    }
  }

  const out: string[] = [`--- a/${fileLabel}`, `+++ b/${fileLabel}`];
  for (const hunk of hunks) {
    const slice = ops.slice(hunk.start, hunk.end + 1);
    let oldStart = 1;
    let newStart = 1;
    let oldCount = 0;
    let newCount = 0;
    let foundOld = false;
    let foundNew = false;

    for (const op of slice) {
      if (op.type !== 'add') {
        if (!foundOld && op.oldLine !== undefined) {
          oldStart = op.oldLine;
          foundOld = true;
        }
        oldCount += 1;
      }
      if (op.type !== 'del') {
        if (!foundNew && op.newLine !== undefined) {
          newStart = op.newLine;
          foundNew = true;
        }
        newCount += 1;
      }
    }

    out.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    for (const op of slice) {
      const prefix = op.type === 'add' ? '+' : op.type === 'del' ? '-' : ' ';
      out.push(`${prefix}${op.line}`);
    }
  }

  return out.join('\n');
}

function formatColorizedDiff(diff: string): string {
  return diff
    .split('\n')
    .map((line) => {
      if (line.startsWith('+++') || line.startsWith('---')) return ansi.bold(line);
      if (line.startsWith('@@')) return ansi.cyan(line);
      if (line.startsWith('+')) return ansi.green(line);
      if (line.startsWith('-')) return ansi.red(line);
      return ansi.dim(line);
    })
    .join('\n');
}

function formatBackupTimestamp(now = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  const y = now.getFullYear();
  const mo = pad(now.getMonth() + 1);
  const d = pad(now.getDate());
  const h = pad(now.getHours());
  const mi = pad(now.getMinutes());
  const s = pad(now.getSeconds());
  return `${y}${mo}${d}-${h}${mi}${s}`;
}

export function createTimestampedBackupPath(configPath: string, now = new Date()): string {
  const ts = formatBackupTimestamp(now);
  const base = `${configPath}.${ts}.mcptape.bak`;
  if (!fs.existsSync(base)) return base;
  for (let i = 1; i < 1000; i++) {
    const candidate = `${configPath}.${ts}-${i}.mcptape.bak`;
    if (!fs.existsSync(candidate)) return candidate;
  }
  return `${configPath}.${ts}-${Date.now()}.mcptape.bak`;
}

/**
 * Infers the original MCP config file path from a mcptape backup path.
 * Supports `<file>.<YYYYMMDD-HHMMSS>.mcptape.bak`, `<file>.mcptape.bak`, and `<file>.bak`.
 */
export function inferOriginalConfigPathFromBackup(backupPath: string): string | null {
  const abs = path.resolve(backupPath);
  const tsMatch = /^(.+)\.\d{8}-\d{6}(?:-\d+)?\.mcptape\.bak$/.exec(abs);
  if (tsMatch && tsMatch[1]) return tsMatch[1];

  const legacyMatch = /^(.+)\.mcptape\.bak$/.exec(abs);
  if (legacyMatch && legacyMatch[1]) return legacyMatch[1];

  const plainBak = /^(.+)\.bak$/.exec(abs);
  if (plainBak && plainBak[1]) return plainBak[1];

  return null;
}

function buildWrapCommandAndArgs(
  serverName: string,
  origCmd: string,
  origArgs: string[],
  opts: ApplyOptions
): { command: string; args: string[] } {
  const runner = opts.runner ?? 'mcptape';
  const compressTools = opts.compressTools !== false;
  const maxResponseTokens =
    opts.maxResponseTokens !== undefined ? opts.maxResponseTokens : 1200;

  const wrapArgs: string[] = [];
  if (runner === 'npx') {
    wrapArgs.push('-y', 'mcptape');
  }
  wrapArgs.push('wrap', '--name', serverName);
  if (compressTools) {
    wrapArgs.push('--compress-tools');
  }
  if (maxResponseTokens > 0) {
    wrapArgs.push('--max-response-tokens', String(maxResponseTokens));
  }
  if (opts.policyPath) {
    wrapArgs.push('--policy', opts.policyPath);
  }
  if (opts.lockPath) {
    wrapArgs.push('--lock', opts.lockPath);
  }
  if (opts.readOnly) {
    wrapArgs.push('--read-only');
  }
  wrapArgs.push('--', origCmd, ...origArgs);

  return { command: runner, args: wrapArgs };
}

function patchServerMap(
  serversObj: Record<string, unknown>,
  opts: ApplyOptions,
  selectedSet: Set<string> | null
): { wrapped: string[]; skipped: string[] } {
  const wrapped: string[] = [];
  const skipped: string[] = [];

  for (const [name, rawEntry] of Object.entries(serversObj)) {
    if (!rawEntry || typeof rawEntry !== 'object') {
      skipped.push(`${name} (invalid)`);
      continue;
    }
    const entry = rawEntry as Record<string, unknown>;
    if (entry.disabled === true) {
      skipped.push(`${name} (disabled)`);
      continue;
    }
    if (typeof entry.command !== 'string') {
      skipped.push(`${name} (non-stdio)`);
      continue;
    }
    if (selectedSet && !selectedSet.has(name)) {
      skipped.push(`${name} (not selected)`);
      continue;
    }

    const origCmd = entry.command;
    const origArgs = Array.isArray(entry.args)
      ? entry.args.filter((a): a is string => typeof a === 'string')
      : [];

    if (isWrappedWithMcptape(origCmd, origArgs)) {
      skipped.push(`${name} (already wrapped)`);
      continue;
    }

    const next = buildWrapCommandAndArgs(name, origCmd, origArgs, opts);
    entry.command = next.command;
    entry.args = next.args;
    wrapped.push(name);
  }

  return { wrapped, skipped };
}

/**
 * Plans (and optionally writes with timestamped `.bak` backups) `mcptape wrap`
 * patches across one or more MCP JSON config files.
 */
export function planAndApplyPatches(opts: ApplyOptions): ApplyResult {
  const cwd = opts.cwd ?? process.cwd();
  const homeDir = opts.homeDir ?? os.homedir();

  if (opts.restorePath) {
    const absBackup = path.resolve(cwd, opts.restorePath);
    if (!fs.existsSync(absBackup)) {
      throw new Error(`Backup file not found: ${absBackup}`);
    }
    const explicitTarget =
      opts.configPaths && opts.configPaths.length > 0
        ? path.resolve(cwd, opts.configPaths[0]!)
        : null;
    const targetConfig = explicitTarget ?? inferOriginalConfigPathFromBackup(absBackup);
    if (!targetConfig) {
      throw new Error(
        `Could not infer target config path from "${absBackup}". Pass --config <target.json> explicitly.`
      );
    }

    const backupContent = fs.readFileSync(absBackup, 'utf8');
    fs.mkdirSync(path.dirname(targetConfig), { recursive: true });
    fs.writeFileSync(targetConfig, backupContent, 'utf8');

    return {
      mode: 'restore',
      files: [],
      totalWrapped: 0,
      totalSkipped: 0,
      restored: {
        backupPath: absBackup,
        configPath: targetConfig,
      },
    };
  }

  const sources = collectSources({ configPaths: opts.configPaths, cwd, homeDir });
  const selectedSet =
    opts.servers && opts.servers.length > 0 ? new Set(opts.servers) : null;

  const plans: ApplyFilePlan[] = [];
  let totalWrapped = 0;
  let totalSkipped = 0;

  for (const src of sources) {
    const abs = path.resolve(src.filePath);
    const isToml = abs.toLowerCase().endsWith('.toml');
    if (isToml) {
      plans.push({
        configPath: abs,
        client: src.client,
        format: 'toml',
        changed: false,
        written: false,
        wrapped: [],
        skipped: src.servers.map((s) => `${s.name} (toml manual patch)`),
        diff: '',
        beforeText: '',
        afterText: '',
      });
      totalSkipped += src.servers.length;
      continue;
    }

    const beforeText = fs.readFileSync(abs, 'utf8');
    const parsed = JSON.parse(beforeText) as Record<string, unknown>;
    const wrapped: string[] = [];
    const skipped: string[] = [];

    if (parsed.mcpServers && typeof parsed.mcpServers === 'object') {
      const r = patchServerMap(
        parsed.mcpServers as Record<string, unknown>,
        opts,
        selectedSet
      );
      wrapped.push(...r.wrapped);
      skipped.push(...r.skipped);
    }
    if (parsed.servers && typeof parsed.servers === 'object') {
      const r = patchServerMap(
        parsed.servers as Record<string, unknown>,
        opts,
        selectedSet
      );
      wrapped.push(...r.wrapped);
      skipped.push(...r.skipped);
    }
    if (parsed.projects && typeof parsed.projects === 'object') {
      const projects = parsed.projects as Record<string, unknown>;
      const normalizedCwd = path.resolve(cwd);
      for (const [projPath, projCfg] of Object.entries(projects)) {
        if (!projCfg || typeof projCfg !== 'object') continue;
        const resolvedProj = path.resolve(projPath);
        if (
          resolvedProj === normalizedCwd ||
          normalizedCwd.startsWith(`${resolvedProj}${path.sep}`)
        ) {
          const projMcp = (projCfg as { mcpServers?: unknown }).mcpServers;
          if (projMcp && typeof projMcp === 'object') {
            const r = patchServerMap(
              projMcp as Record<string, unknown>,
              opts,
              selectedSet
            );
            wrapped.push(...r.wrapped);
            skipped.push(...r.skipped);
          }
        }
      }
    }

    const changed = wrapped.length > 0;
    const afterText = changed ? `${JSON.stringify(parsed, null, 2)}\n` : beforeText;
    const diff = changed ? computeUnifiedDiff(beforeText, afterText, path.basename(abs)) : '';

    let backupPath: string | undefined;
    let written = false;
    if (opts.write && changed) {
      backupPath = createTimestampedBackupPath(abs);
      fs.writeFileSync(backupPath, beforeText, 'utf8');
      fs.writeFileSync(abs, afterText, 'utf8');
      written = true;
    }

    totalWrapped += wrapped.length;
    totalSkipped += skipped.length;

    plans.push({
      configPath: abs,
      client: src.client,
      format: 'json',
      changed,
      written,
      backupPath,
      wrapped,
      skipped,
      diff,
      beforeText,
      afterText,
    });
  }

  return {
    mode: opts.write ? 'write' : 'dry-run',
    files: plans,
    totalWrapped,
    totalSkipped,
  };
}

export function runApplyCommand(opts: ApplyOptions): number {
  const result = planAndApplyPatches(opts);

  if (opts.json) {
    const cleanJson = {
      mode: result.mode,
      totalWrapped: result.totalWrapped,
      totalSkipped: result.totalSkipped,
      ...(result.restored ? { restored: result.restored } : {}),
      files: result.files.map((f) => ({
        configPath: f.configPath,
        client: f.client,
        format: f.format,
        changed: f.changed,
        written: f.written,
        backupPath: f.backupPath,
        wrapped: f.wrapped,
        skipped: f.skipped,
        diff: f.diff,
      })),
    };
    process.stdout.write(`${JSON.stringify(cleanJson, null, 2)}\n`);
    return 0;
  }

  if (result.mode === 'restore' && result.restored) {
    process.stdout.write(
      `\n${ansi.green('✓')} ${ansi.bold('Restored MCP config')} from backup\n` +
        `  ${ansi.dim('Config:')} ${result.restored.configPath}\n` +
        `  ${ansi.dim('Backup:')} ${result.restored.backupPath}\n\n`
    );
    return 0;
  }

  const badge =
    result.mode === 'write'
      ? ansi.bgGreen(' WRITTEN ')
      : ansi.bgYellow(' DRY-RUN ');
  process.stdout.write(`\n${ansi.bold(ansi.cyan('mcptape apply'))} ${badge}\n`);
  process.stdout.write(ansi.dim('─'.repeat(88)) + '\n');

  if (result.files.length === 0) {
    process.stdout.write(
      ansi.yellow('No MCP config files found. Pass --config <path> to target a specific JSON file.\n\n')
    );
    return 0;
  }

  for (const f of result.files) {
    process.stdout.write(
      `${ansi.bold(f.client)} ${ansi.dim('·')} ${f.configPath} ` +
        `(${padLeft(String(f.wrapped.length), 1)} wrapped, ${f.skipped.length} skipped)\n`
    );
    if (f.wrapped.length > 0) {
      process.stdout.write(`  ${ansi.green('Wrap:')}    ${f.wrapped.join(', ')}\n`);
    }
    if (f.skipped.length > 0) {
      process.stdout.write(`  ${ansi.dim('Skip:')}    ${f.skipped.join(', ')}\n`);
    }
    if (f.backupPath) {
      process.stdout.write(`  ${ansi.cyan('Backup:')}  ${f.backupPath}\n`);
      process.stdout.write(
        `  ${ansi.dim('Undo:')}    mcptape apply --restore "${f.backupPath}"\n`
      );
    }
    if (f.diff) {
      process.stdout.write('\n' + formatColorizedDiff(f.diff) + '\n');
    }
    process.stdout.write('\n');
  }

  if (result.mode === 'dry-run' && result.totalWrapped > 0) {
    process.stdout.write(
      `${ansi.yellow('Dry-run only — no files modified.')} Re-run with ${ansi.bold('--write')} to create timestamped .bak backups and patch.\n\n`
    );
  } else if (result.totalWrapped === 0) {
    process.stdout.write(ansi.green('✓ No unwrapped stdio servers required patching.\n\n'));
  }

  return 0;
}
