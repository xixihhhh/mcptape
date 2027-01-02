import type { AuditReport } from '../types.js';
import type { GuardLayer, GuardSummaryReport } from '../guard/types.js';
import {
  SKILL_AUDIT_RULES,
  SKILL_AUDIT_RULE_MAP,
  type SkillAuditReport,
  type SkillAuditSeverity,
} from './skill-audit-rules.js';

export interface PrCommentRenderOptions {
  title?: string;
  sarifPath?: string;
  maxFindings?: number;
  includeMarker?: boolean;
}

export type SupportedPrCommentReport = SkillAuditReport | GuardSummaryReport | AuditReport;

function escapeCell(raw: string, maxLen = 220): string {
  const flat = String(raw ?? '')
    .replace(/\r?\n/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const clipped = flat.length > maxLen ? `${flat.slice(0, maxLen - 1)}…` : flat;
  return clipped.replace(/\|/g, '\\|').replace(/`/g, "'");
}

function severityIcon(sev: SkillAuditSeverity): string {
  if (sev === 'critical') return '🔴 CRITICAL';
  if (sev === 'high') return '🟠 HIGH';
  if (sev === 'medium') return '🟡 MEDIUM';
  return '🔵 LOW';
}

function gradeBadgeLabel(grade: string, score: number, passed: boolean): string {
  const statusIcon = passed ? '✅' : '❌';
  return `${statusIcon} **Grade ${grade}** (${score}/100)`;
}

export function isSkillAuditReport(raw: unknown): raw is SkillAuditReport {
  if (!raw || typeof raw !== 'object') return false;
  const obj = raw as Record<string, unknown>;
  return (
    typeof obj.score === 'number' &&
    typeof obj.grade === 'string' &&
    typeof obj.rulesChecked === 'number' &&
    Array.isArray(obj.findings) &&
    typeof obj.findingsByRule === 'object' &&
    obj.findingsByRule !== null
  );
}

export function isGuardSummaryReport(raw: unknown): raw is GuardSummaryReport {
  if (!raw || typeof raw !== 'object') return false;
  const obj = raw as Record<string, unknown>;
  return (
    typeof obj.strictMode === 'boolean' &&
    typeof obj.totals === 'object' &&
    obj.totals !== null &&
    typeof (obj.totals as { toolCallsSeen?: unknown }).toolCallsSeen === 'number' &&
    typeof obj.blockedByLayer === 'object' &&
    obj.blockedByLayer !== null &&
    Array.isArray(obj.events)
  );
}

export function isMcpAuditReport(raw: unknown): raw is AuditReport {
  if (!raw || typeof raw !== 'object') return false;
  const obj = raw as Record<string, unknown>;
  return (
    Array.isArray(obj.servers) &&
    typeof obj.totals === 'object' &&
    obj.totals !== null &&
    typeof (obj.totals as { riskGrade?: unknown }).riskGrade === 'string' &&
    typeof (obj.totals as { serverCount?: unknown }).serverCount === 'number'
  );
}

export function renderSkillAuditPrComment(
  report: SkillAuditReport,
  opts: PrCommentRenderOptions = {}
): string {
  const maxFindings = opts.maxFindings ?? 25;
  const lines: string[] = [];

  if (opts.includeMarker !== false) {
    lines.push('<!-- mcptape-pr-comment -->');
  }

  const heading =
    opts.title ??
    `## 🛡️ MCPTape SkillGate Security Gate — ${report.passed ? '✅ PASS' : '❌ FAIL'}`;
  lines.push(heading);
  lines.push('');

  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(`| **Grade & Score** | ${gradeBadgeLabel(report.grade, report.score, report.passed)} |`);
  lines.push(`| **Target** | \`${escapeCell(report.target, 120)}\` |`);
  lines.push(
    `| **Coverage** | ${report.filesScanned} file(s) · ${report.rulesChecked} rules · fail-on \`${report.failOn}\` |`
  );
  lines.push(
    `| **Findings** | **${report.findings.length}** total (${report.findingsBySeverity.critical} critical · ${report.findingsBySeverity.high} high · ${report.findingsBySeverity.medium} medium · ${report.findingsBySeverity.low} low) |`
  );
  if (opts.sarifPath) {
    lines.push(`| **SARIF 2.1.0** | \`${escapeCell(opts.sarifPath, 140)}\` |`);
  }
  lines.push('');

  // Rule distribution table
  lines.push(`### Rule Distribution (${report.rulesChecked} Rules)`);
  lines.push('');
  lines.push('| Rule | Severity | Hits | Status |');
  lines.push('| --- | --- | ---: | --- |');
  for (const meta of SKILL_AUDIT_RULES) {
    const count = report.findingsByRule[meta.id] ?? 0;
    const status = count === 0 ? '✅ Pass' : meta.defaultSeverity === 'medium' ? '⚠️ Drift' : '❌ Blocked';
    lines.push(`| \`${meta.id}\` | ${meta.defaultSeverity.toUpperCase()} | ${count} | ${status} |`);
  }
  lines.push('');

  if (report.findings.length === 0) {
    lines.push(
      `> ✅ Clean scan — zero findings across all **${report.rulesChecked}** SkillGate security rules.`
    );
    lines.push('');
  } else {
    const shown = report.findings.slice(0, maxFindings);
    lines.push(`### Detailed Findings (${report.findings.length})`);
    lines.push('');
    lines.push('| Severity | Rule | Location | Issue & Remediation |');
    lines.push('| --- | --- | --- | --- |');
    for (const f of shown) {
      const loc = f.column ? `\`${escapeCell(f.file, 100)}:${f.line}:${f.column}\`` : `\`${escapeCell(f.file, 100)}:${f.line}\``;
      const snippetPart = f.snippet ? ` Code: \`${escapeCell(f.snippet, 80)}\`.` : '';
      const detail = `**${escapeCell(f.title, 120)}** — ${escapeCell(f.message, 180)}${snippetPart} **Fix:** ${escapeCell(f.remediation, 180)}`;
      lines.push(`| ${severityIcon(f.severity)} | \`${f.ruleId}\` | ${loc} | ${detail} |`);
    }
    if (report.findings.length > shown.length) {
      lines.push('');
      lines.push(
        `> …and ${report.findings.length - shown.length} more finding(s). Inspect the full JSON or SARIF 2.1.0 artifact for complete details.`
      );
    }
    lines.push('');
  }

  lines.push(
    `<sub>Generated offline by <code>mcptape v${report.version}</code> · Reproduce locally: <code>mcptape audit-skill ${escapeCell(report.target, 80)} --fail-on ${report.failOn}</code></sub>`
  );
  lines.push('');
  return lines.join('\n');
}

const GUARD_LAYER_LABELS: Record<GuardLayer, string> = {
  path_sandbox: 'Path & Workspace Sandbox',
  network_ssrf: 'Outbound Domain & IPv6 SSRF',
  response_secret: 'Response Secret Redaction',
  response_injection: 'Indirect Prompt Injection & BiDi',
  tool_circuit_breaker: 'Destructive Tool Circuit Breaker & Rate Limit',
  tool_poisoning: 'MCP Tool Poisoning Detection',
  rug_pull: 'Mid-Session Rug-Pull Schema Lock',
  obfuscated_payload: 'Obfuscated Payload Execution',
  annotations_mismatch: 'Tool Annotations Contract Guard',
};

export function renderGuardSummaryPrComment(
  report: GuardSummaryReport,
  opts: PrCommentRenderOptions = {}
): string {
  const maxFindings = opts.maxFindings ?? 25;
  const lines: string[] = [];

  if (opts.includeMarker !== false) {
    lines.push('<!-- mcptape-pr-comment -->');
  }

  const hasBlocks = report.totals.blocked > 0;
  const heading =
    opts.title ??
    `## 🛡️ MCPTape Runtime Guard Report — ${hasBlocks ? `🚫 ${report.totals.blocked} Threat(s) Blocked` : '✅ Clean Session'}`;
  lines.push(heading);
  lines.push('');

  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(`| **Posture** | ${report.strictMode ? 'Strict Mode' : 'Permissive Mode'} · ${report.durationMs} ms |`);
  lines.push(
    `| **Tool Calls** | ${report.totals.toolCallsSeen} seen · ${report.totals.toolCallsForwarded} forwarded · **${report.totals.blocked} blocked** |`
  );
  lines.push(
    `| **Response Protection** | ${report.totals.redactedSecrets} secret(s) redacted across ${report.totals.redactedResponses} response(s) · ${report.totals.warnedResponses} warning(s) |`
  );
  lines.push(
    `| **Discovered Tools** | ${report.discoveredTools.length} total (${report.destructiveTools.length} destructive) |`
  );
  lines.push('');

  // Layer distribution table
  const layerEntries = Object.entries(report.blockedByLayer) as Array<[GuardLayer, number]>;
  lines.push('### Firewall Layer Breakdown');
  lines.push('');
  lines.push('| Defense Layer | Key | Blocked | Status |');
  lines.push('| --- | --- | ---: | --- |');
  for (const [layer, count] of layerEntries) {
    const label = GUARD_LAYER_LABELS[layer] ?? layer;
    const status = count > 0 ? '🚫 Intercepted' : '✅ Clear';
    lines.push(`| ${label} | \`${layer}\` | ${count} | ${status} |`);
  }
  lines.push('');

  const incidents = report.events.filter(
    (e) => e.kind === 'block' || e.kind === 'warn' || e.kind === 'redact'
  );
  if (incidents.length === 0) {
    lines.push('> ✅ Zero runtime security blocks or redactions triggered during this guard session.');
    lines.push('');
  } else {
    const shown = incidents.slice(0, maxFindings);
    lines.push(`### Intercepted Events (${incidents.length})`);
    lines.push('');
    lines.push('| Action | Layer / Rule | Tool | Detail |');
    lines.push('| --- | --- | --- | --- |');
    for (const ev of shown) {
      const actionIcon =
        ev.kind === 'block' ? '🚫 BLOCK' : ev.kind === 'redact' ? '🔒 REDACT' : '⚠️ WARN';
      const ruleCell = `\`${escapeCell(ev.layer ?? 'guard', 40)} / ${escapeCell(ev.rule ?? ev.kind, 40)}\``;
      const toolCell = ev.toolName ? `\`${escapeCell(ev.toolName, 50)}\`` : `\`${escapeCell(ev.method ?? '-', 40)}\``;
      const ruleMeta = ev.rule && ev.rule in SKILL_AUDIT_RULE_MAP
        ? SKILL_AUDIT_RULE_MAP[ev.rule as keyof typeof SKILL_AUDIT_RULE_MAP]
        : undefined;
      const fix = ruleMeta ? ` **Fix:** ${escapeCell(ruleMeta.remediation, 140)}` : '';
      lines.push(
        `| ${actionIcon} | ${ruleCell} | ${toolCell} | ${escapeCell(ev.reason ?? 'Policy enforcement triggered', 200)}${fix} |`
      );
    }
    if (incidents.length > shown.length) {
      lines.push('');
      lines.push(`> …and ${incidents.length - shown.length} additional event(s) in the guard summary JSON.`);
    }
    lines.push('');
  }

  lines.push(
    `<sub>Generated offline by <code>mcptape v${report.version}</code> Runtime Guard</sub>`
  );
  lines.push('');
  return lines.join('\n');
}

export function renderMcpAuditPrComment(
  report: AuditReport,
  opts: PrCommentRenderOptions = {}
): string {
  const maxFindings = opts.maxFindings ?? 25;
  const lines: string[] = [];

  if (opts.includeMarker !== false) {
    lines.push('<!-- mcptape-pr-comment -->');
  }

  const passed =
    report.totals.findingsBySeverity.critical === 0 &&
    report.totals.findingsBySeverity.high === 0;
  const heading =
    opts.title ??
    `## 🛡️ MCPTape MCP Config Audit — ${passed ? '✅ PASS' : '❌ FAIL'}`;
  lines.push(heading);
  lines.push('');

  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(
    `| **Risk Grade** | ${gradeBadgeLabel(report.totals.riskGrade, report.totals.riskScore, passed)} |`
  );
  lines.push(`| **Mode & Servers** | \`${report.mode}\` · ${report.totals.serverCount} server(s) · ${report.totals.toolCount} tool(s) |`);
  lines.push(
    `| **Findings** | **${report.totals.totalFindings}** total (${report.totals.findingsBySeverity.critical} critical · ${report.totals.findingsBySeverity.high} high · ${report.totals.findingsBySeverity.medium} medium · ${report.totals.findingsBySeverity.low} low) |`
  );
  if (opts.sarifPath) {
    lines.push(`| **SARIF 2.1.0** | \`${escapeCell(opts.sarifPath, 140)}\` |`);
  }
  lines.push('');

  const allFindings = report.servers.flatMap((s) => s.findings);
  if (allFindings.length === 0) {
    lines.push('> ✅ No MCP configuration or tool security findings detected.');
    lines.push('');
  } else {
    const shown = allFindings.slice(0, maxFindings);
    lines.push(`### Security Findings (${allFindings.length})`);
    lines.push('');
    lines.push('| Severity | Rule | Server / Tool | Issue & Remediation |');
    lines.push('| --- | --- | --- | --- |');
    for (const f of shown) {
      const loc = f.toolName ? `\`${escapeCell(f.serverName, 40)}::${escapeCell(f.toolName, 40)}\`` : `\`${escapeCell(f.serverName, 50)}\``;
      const detail = `**${escapeCell(f.title, 120)}** — ${escapeCell(f.message, 180)} **Fix:** ${escapeCell(f.remediation, 160)}`;
      lines.push(`| ${severityIcon(f.severity)} | \`${escapeCell(f.ruleId, 32)}\` | ${loc} | ${detail} |`);
    }
    lines.push('');
  }

  lines.push(`<sub>Generated offline by <code>mcptape v${report.version}</code></sub>`);
  lines.push('');
  return lines.join('\n');
}

export function renderPrCommentMarkdown(
  report: unknown,
  opts: PrCommentRenderOptions = {}
): string {
  if (isSkillAuditReport(report)) {
    return renderSkillAuditPrComment(report, opts);
  }
  if (isGuardSummaryReport(report)) {
    return renderGuardSummaryPrComment(report, opts);
  }
  if (isMcpAuditReport(report)) {
    return renderMcpAuditPrComment(report, opts);
  }
  throw new Error(
    'Unsupported report JSON format. Expected output from `mcptape audit-skill --format json`, `mcptape guard --report <file>`, or `mcptape audit --json`.'
  );
}
