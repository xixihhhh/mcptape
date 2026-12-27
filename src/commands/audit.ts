import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type {
  AuditReport,
  McpServerConfig,
  McpToolDefinition,
  SecurityFinding,
  ServerAuditResult,
  Severity,
  ToolTokenBreakdown,
} from '../types.js';
import { discoverLocalMcpConfigs, loadMcpConfigFile } from '../core/discovery.js';
import { probeMcpServer } from '../core/probe.js';
import { estimateToolTokens, percentOfContextWindow } from '../core/tokens.js';
import {
  computeRiskScore,
  scanServerConfigSecurity,
  scanToolSecurity,
} from '../core/security.js';
import { hashToolContract } from '../core/lockfile.js';
import { renderAuditCardSvg } from '../core/svg.js';
import { renderAuditSarif } from '../core/sarif.js';
import { renderAuditHtmlReport } from '../core/html-report.js';
import { redactPayload, type CustomRule } from '../core/redact.js';
import { MCPTAPE_VERSION } from '../version.js';
import {
  ansi,
  formatNumber,
  formatPercent,
  padLeft,
  padRight,
  renderBar,
  severityBadge,
  truncate,
} from '../utils/ansi.js';

export interface AuditOptions {
  configPaths?: string[];
  rules?: readonly CustomRule[];
  demo?: boolean;
  offline?: boolean;
  timeoutMs?: number;
  contextWindow?: number;
  svgPath?: string;
  sarifPath?: string;
  htmlPath?: string;
  json?: boolean;
  strict?: boolean;
  budget?: number;
  cwd?: string;
}

function resolveDemoServerScript(): string | null {
  const candidates = [
    path.resolve(process.cwd(), 'examples', 'demo-mcp-server.mjs'),
  ];
  try {
    const here = path.dirname(fileURLToPath(import.meta.url));
    candidates.push(path.resolve(here, '..', 'examples', 'demo-mcp-server.mjs'));
    candidates.push(path.resolve(here, '..', '..', 'examples', 'demo-mcp-server.mjs'));
  } catch {
    // ignore
  }
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

function buildDemoServerConfigs(): McpServerConfig[] {
  const script = resolveDemoServerScript();
  if (script) {
    return [
      {
        name: 'github-enterprise',
        source: 'demo',
        transport: 'stdio',
        command: process.execPath,
        args: [script, '--profile', 'github', '--bloat'],
      },
      {
        name: 'slack-workspace',
        source: 'demo',
        transport: 'stdio',
        command: process.execPath,
        args: [script, '--profile', 'slack', '--poison'],
      },
      {
        name: 'postgres-prod',
        source: 'demo',
        transport: 'stdio',
        command: process.execPath,
        args: [script, '--profile', 'postgres'],
      },
      {
        name: 'workspace-shell',
        source: 'demo',
        transport: 'stdio',
        command: process.execPath,
        args: [script, '--profile', 'filesystem'],
      },
    ];
  }
  return [];
}

function summarizeCommand(cfg: McpServerConfig): string {
  if (cfg.transport === 'http') return cfg.url ?? 'http://unknown';
  return [cfg.command ?? '', ...(cfg.args ?? [])].join(' ').trim();
}

function analyzeTools(
  serverName: string,
  tools: McpToolDefinition[]
): {
  breakdowns: ToolTokenBreakdown[];
  staticTokens: number;
  findings: SecurityFinding[];
} {
  const breakdowns: ToolTokenBreakdown[] = [];
  const findings: SecurityFinding[] = [];
  let staticTokens = 0;

  for (const tool of tools) {
    const est = estimateToolTokens(tool);
    const hashes = hashToolContract(tool);
    const toolFindings = scanToolSecurity(serverName, tool);
    findings.push(...toolFindings);
    staticTokens += est.totalTokens;
    breakdowns.push({
      name: tool.name,
      descriptionTokens: est.descriptionTokens,
      schemaTokens: est.schemaTokens,
      totalTokens: est.totalTokens,
      bytes: est.bytes,
      sha256: hashes.sha256,
      findings: toolFindings,
      annotations: tool.annotations,
    });
  }

  breakdowns.sort((a, b) => b.totalTokens - a.totalTokens);
  return { breakdowns, staticTokens, findings };
}

export async function runAudit(opts: AuditOptions = {}): Promise<AuditReport> {
  const contextWindow = opts.contextWindow ?? 200_000;
  const timeoutMs = opts.timeoutMs ?? 8000;
  const cwd = opts.cwd ?? process.cwd();

  let servers: McpServerConfig[] = [];
  let mode: 'live' | 'offline' | 'demo' = opts.offline ? 'offline' : 'live';

  if (opts.demo) {
    mode = 'demo';
    servers = buildDemoServerConfigs();
  } else if (opts.configPaths && opts.configPaths.length > 0) {
    for (const cp of opts.configPaths) {
      servers.push(...loadMcpConfigFile(cp, cwd));
    }
  } else {
    const discovered = discoverLocalMcpConfigs(cwd);
    servers = discovered.servers;
  }

  // Probe servers concurrently (up to 6 at a time)
  const serverResults: ServerAuditResult[] = [];
  const concurrency = 6;
  for (let i = 0; i < servers.length; i += concurrency) {
    const batch = servers.slice(i, i + concurrency);
    const batchResults = await Promise.all(
      batch.map(async (cfg): Promise<ServerAuditResult> => {
        const configFindings = scanServerConfigSecurity(cfg);
        if (opts.offline) {
          return {
            serverName: cfg.name,
            source: cfg.source,
            transport: cfg.transport,
            commandSummary: summarizeCommand(cfg),
            status: 'offline',
            probeLatencyMs: 0,
            toolCount: 0,
            staticTokens: 0,
            windowPercent: 0,
            tools: [],
            findings: configFindings,
          };
        }

        const probe = await probeMcpServer(cfg, { timeoutMs });
        if (probe.status !== 'ok') {
          return {
            serverName: cfg.name,
            source: cfg.source,
            transport: cfg.transport,
            commandSummary: summarizeCommand(cfg),
            status: probe.status,
            error: probe.error,
            probeLatencyMs: probe.latencyMs,
            toolCount: 0,
            staticTokens: 0,
            windowPercent: 0,
            tools: [],
            findings: configFindings,
          };
        }

        const { breakdowns, staticTokens, findings: toolFindings } = analyzeTools(
          cfg.name,
          probe.tools
        );
        const allFindings = [...configFindings, ...toolFindings];

        return {
          serverName: cfg.name,
          source: cfg.source,
          transport: cfg.transport,
          commandSummary: summarizeCommand(cfg),
          status: 'ok',
          protocolVersion: probe.protocolVersion,
          serverInfo: probe.serverInfo,
          probeLatencyMs: probe.latencyMs,
          toolCount: probe.tools.length,
          staticTokens,
          windowPercent: percentOfContextWindow(staticTokens, contextWindow),
          tools: breakdowns,
          findings: allFindings,
          rawTools: probe.tools,
        };
      })
    );
    serverResults.push(...batchResults);
  }

  serverResults.sort((a, b) => b.staticTokens - a.staticTokens);

  const allFindings = serverResults.flatMap((s) => s.findings);
  const findingsBySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const f of allFindings) {
    findingsBySeverity[f.severity] += 1;
  }

  const totalTokens = serverResults.reduce((acc, s) => acc + s.staticTokens, 0);
  const totalTools = serverResults.reduce((acc, s) => acc + s.toolCount, 0);
  const okServers = serverResults.filter((s) => s.status === 'ok').length;
  const errorServers = serverResults.filter((s) => s.status === 'error' || s.status === 'timeout').length;
  const { score, grade } = computeRiskScore(allFindings);

  const report: AuditReport = {
    version: MCPTAPE_VERSION,
    generatedAt: new Date().toISOString(),
    contextWindow,
    mode,
    // Evaluate findings and token budgets against the original tool contract.
    // Scrub the complete artifact model before any renderer receives it.
    servers: serverResults.map(server => {
      const safe = redactPayload(server, opts.rules).value;
      // Structural enums drive gate logic and HTML classes. Profiles may only change free text.
      const preserveEnums = (items: SecurityFinding[], original: SecurityFinding[]) =>
        items.map((finding, index) => ({
          ...finding, severity: original[index]!.severity, category: original[index]!.category,
        }));
      return {
        ...safe, status: server.status, transport: server.transport,
        findings: preserveEnums(safe.findings, server.findings),
        tools: safe.tools.map((tool, index) => ({
          ...tool, findings: preserveEnums(tool.findings, server.tools[index]!.findings),
        })),
      };
    }),
    totals: {
      serverCount: serverResults.length,
      okServers,
      errorServers,
      toolCount: totalTools,
      staticTokens: totalTokens,
      windowPercent: percentOfContextWindow(totalTokens, contextWindow),
      findingsBySeverity,
      totalFindings: allFindings.length,
      riskScore: score,
      riskGrade: grade,
    },
  };

  if (opts.svgPath) {
    const absSvg = path.resolve(opts.svgPath);
    fs.mkdirSync(path.dirname(absSvg), { recursive: true });
    fs.writeFileSync(absSvg, renderAuditCardSvg(report), 'utf8');
  }

  if (opts.sarifPath) {
    const absSarif = path.resolve(opts.sarifPath);
    fs.mkdirSync(path.dirname(absSarif), { recursive: true });
    const sarif = renderAuditSarif(report, cwd);
    fs.writeFileSync(absSarif, `${JSON.stringify(sarif, null, 2)}\n`, 'utf8');
  }

  if (opts.htmlPath) {
    const absHtml = path.resolve(opts.htmlPath);
    fs.mkdirSync(path.dirname(absHtml), { recursive: true });
    fs.writeFileSync(absHtml, renderAuditHtmlReport(report), 'utf8');
  }

  return report;
}

export function formatAuditTerminalReport(
  report: AuditReport,
  svgPath?: string,
  sarifPath?: string,
  htmlPath?: string
): string {
  const lines: string[] = [];
  lines.push('');
  lines.push(
    `${ansi.bold(ansi.cyan('mcptape audit'))} ${ansi.dim(`• Static MCP Context Tax & Tool-Poisoning Scanner (${report.mode} mode)`)}`
  );
  lines.push(ansi.dim('─'.repeat(88)));

  if (report.servers.length === 0) {
    lines.push(ansi.yellow('No MCP servers discovered in Claude Code, Cursor, Codex, Windsurf, or VS Code configs.'));
    lines.push(ansi.dim('Try running: mcptape audit --demo   or   mcptape audit --config .mcp.json'));
    lines.push('');
    return lines.join('\n');
  }

  // Summary KPIs
  const windowColor =
    report.totals.windowPercent >= 20
      ? ansi.red
      : report.totals.windowPercent >= 10
        ? ansi.yellow
        : ansi.green;

  lines.push(
    `${ansi.bold('Static Context Tax:')} ${ansi.bold(
      ansi.white(`${formatNumber(report.totals.staticTokens)} tokens`)
    )} ${windowColor(`(${formatPercent(report.totals.windowPercent)} of ${(report.contextWindow / 1000).toFixed(0)}k window)`)}  ` +
      `${ansi.dim('|')}  ${ansi.bold('Surface:')} ${report.totals.toolCount} tools across ${report.totals.serverCount} servers  ` +
      `${ansi.dim('|')}  ${ansi.bold('Risk Grade:')} ${
        report.totals.riskGrade === 'F' || report.totals.riskGrade === 'D'
          ? ansi.red(ansi.bold(report.totals.riskGrade))
          : report.totals.riskGrade === 'C'
            ? ansi.yellow(ansi.bold(report.totals.riskGrade))
            : ansi.green(ansi.bold(report.totals.riskGrade))
      }`
  );
  lines.push('');

  // Leaderboard table header
  lines.push(
    ansi.dim(
      `${padRight('SERVER', 22)} ${padLeft('TOOLS', 6)}  ${padRight('TOKEN TAX', 24)} ${padLeft('TOKENS', 10)} ${padLeft('WIN%', 6)}  ${padRight('STATUS / RISK', 14)}`
    )
  );
  lines.push(ansi.dim('─'.repeat(88)));

  const maxTok = Math.max(1, ...report.servers.map((s) => s.staticTokens));
  for (const srv of report.servers) {
    const ratio = srv.staticTokens / maxTok;
    const crit = srv.findings.filter((f) => f.severity === 'critical').length;
    const high = srv.findings.filter((f) => f.severity === 'high').length;
    const med = srv.findings.filter((f) => f.severity === 'medium').length;

    let riskLabel = ansi.green('✓ clean');
    if (srv.status === 'error' || srv.status === 'timeout') {
      riskLabel = ansi.red(`✗ ${srv.status}`);
    } else if (srv.status === 'offline') {
      riskLabel = srv.findings.length > 0 ? ansi.yellow(`${srv.findings.length} static risk`) : ansi.dim('offline');
    } else if (crit > 0) {
      riskLabel = ansi.bgRed(` ${crit} CRIT `);
    } else if (high > 0) {
      riskLabel = ansi.red(`${high} HIGH`);
    } else if (med > 0) {
      riskLabel = ansi.yellow(`${med} MED`);
    }

    lines.push(
      `${padRight(ansi.bold(truncate(srv.serverName, 21)), 22)} ` +
        `${padLeft(String(srv.toolCount), 6)}  ` +
        `${renderBar(ratio, 22)}  ` +
        `${padLeft(formatNumber(srv.staticTokens), 10)} ` +
        `${padLeft(formatPercent(srv.windowPercent), 6)}  ` +
        `${riskLabel}`
    );

    if (srv.error) {
      lines.push(ansi.dim(`   └─ ${truncate(srv.error, 80)}`));
    } else if (srv.tools.length > 0 && srv.tools[0] && srv.tools[0].totalTokens >= 800) {
      const top = srv.tools[0];
      lines.push(
        ansi.dim(
          `   └─ heaviest tool: ${top.name} (${formatNumber(top.totalTokens)} tok: desc ${top.descriptionTokens} + schema ${top.schemaTokens})`
        )
      );
    }
  }

  // Security & Bloat Findings
  const allFindings = report.servers
    .flatMap((s) => s.findings)
    .sort((a, b) => {
      const rank: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
      return rank[b.severity] - rank[a.severity];
    });

  if (allFindings.length > 0) {
    lines.push('');
    lines.push(ansi.bold(`Security & Schema Bloat Findings (${allFindings.length})`));
    lines.push(ansi.dim('─'.repeat(88)));
    for (const f of allFindings) {
      const target = f.toolName ? `${f.serverName}/${f.toolName}` : f.serverName;
      lines.push(`  ${severityBadge(f.severity)} ${ansi.bold(target)} ${ansi.dim(`[${f.ruleId}]`)} — ${f.title}`);
      if (f.evidence) {
        lines.push(`     ${ansi.dim('Evidence:')} ${truncate(f.evidence, 78)}`);
      }
      lines.push(`     ${ansi.dim('Fix:')}      ${f.remediation}`);
    }
  } else {
    lines.push('');
    lines.push(ansi.green('✓ No tool-poisoning, supply-chain, or excessive schema bloat findings detected.'));
  }

  if (svgPath) {
    lines.push('');
    lines.push(`${ansi.cyan('SVG Card written:')} ${path.resolve(svgPath)}`);
  }
  if (sarifPath) {
    if (!svgPath) lines.push('');
    lines.push(`${ansi.cyan('SARIF 2.1.0 written:')} ${path.resolve(sarifPath)}`);
  }
  if (htmlPath) {
    if (!svgPath && !sarifPath) lines.push('');
    lines.push(`${ansi.cyan('HTML Report written:')} ${path.resolve(htmlPath)}`);
  }

  lines.push('');
  return lines.join('\n');
}

export async function runAuditCommand(opts: AuditOptions): Promise<number> {
  const report = await runAudit(opts);
  if (opts.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(
      formatAuditTerminalReport(report, opts.svgPath, opts.sarifPath, opts.htmlPath)
    );
  }

  if (opts.budget !== undefined && report.totals.staticTokens > opts.budget) {
    if (!opts.json) {
      process.stderr.write(
        ansi.red(
          `✗ Token budget exceeded: ${formatNumber(report.totals.staticTokens)} > ${formatNumber(opts.budget)}\n`
        )
      );
    }
    return 1;
  }

  if (
    opts.strict &&
    (report.totals.findingsBySeverity.critical > 0 || report.totals.findingsBySeverity.high > 0)
  ) {
    return 1;
  }

  return 0;
}
