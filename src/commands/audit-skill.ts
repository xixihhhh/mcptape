import fs from 'node:fs';
import path from 'node:path';
import { auditSkillTarget } from '../core/skill-audit.js';
import { renderSkillAuditPrComment } from '../core/pr-comment.js';
import {
  renderSkillAuditMarkdown,
  renderSkillAuditSarif,
  SKILL_AUDIT_RULES,
  type SkillAuditReport,
  type SkillAuditSeverity,
} from '../core/skill-audit-rules.js';
import { ansi, severityBadge, truncate } from '../utils/ansi.js';

export type SkillAuditFormat = 'text' | 'json' | 'markdown' | 'sarif';

export interface AuditSkillCommandOptions {
  target: string;
  format?: SkillAuditFormat;
  failOn?: SkillAuditSeverity;
  outPath?: string;
  sarifPath?: string;
  baselinePath?: string;
  prCommentPath?: string;
}

export function parseSkillAuditSeverity(raw: string | undefined): SkillAuditSeverity {
  if (!raw) return 'high';
  const v = raw.toLowerCase();
  if (v === 'critical' || v === 'high' || v === 'medium' || v === 'low') {
    return v;
  }
  throw new Error(`Invalid --fail-on value "${raw}". Expected critical, high, medium, or low.`);
}

export function parseSkillAuditFormat(raw: string | undefined): SkillAuditFormat {
  if (!raw) return 'text';
  const v = raw.toLowerCase();
  if (v === 'text' || v === 'json' || v === 'markdown' || v === 'sarif') {
    return v;
  }
  throw new Error(`Invalid --format value "${raw}". Expected text, json, markdown, or sarif.`);
}

export function formatSkillAuditTerminalReport(
  report: SkillAuditReport,
  sarifPath?: string
): string {
  const lines: string[] = [];
  lines.push('');
  lines.push(
    `${ansi.bold(ansi.cyan('mcptape audit-skill'))} ${ansi.dim(`• SkillGate Static Security Audit (v${report.version})`)}`
  );
  lines.push(ansi.dim('─'.repeat(88)));

  const statusBadge = report.passed
    ? ansi.green(ansi.bold('PASS'))
    : ansi.bgRed(' FAIL ');
  const gradeColor =
    report.grade === 'A' || report.grade === 'B'
      ? ansi.green
      : report.grade === 'C'
        ? ansi.yellow
        : ansi.red;

  lines.push(
    `${ansi.bold('Target:')} ${report.target}  ${ansi.dim('|')}  ` +
      `${ansi.bold('Status:')} ${statusBadge} ${ansi.dim(`(fail-on >= ${report.failOn})`)}  ${ansi.dim('|')}  ` +
      `${ansi.bold('Score:')} ${gradeColor(ansi.bold(`${report.score}/100 (Grade ${report.grade})`))}`
  );
  lines.push(
    `${ansi.bold('Scanned:')} ${report.filesScanned} file(s), ${report.rulesChecked} rules  ${ansi.dim('|')}  ` +
      `${ansi.bold('Findings:')} ${report.findings.length} ` +
      `${ansi.dim(`(crit:${report.findingsBySeverity.critical} high:${report.findingsBySeverity.high} med:${report.findingsBySeverity.medium} low:${report.findingsBySeverity.low})`)}`
  );
  lines.push('');

  // Rule scorecard matrix
  lines.push(ansi.bold(`Rule Scorecard (${SKILL_AUDIT_RULES.length} Rules)`));
  lines.push(ansi.dim('─'.repeat(88)));
  for (const rule of SKILL_AUDIT_RULES) {
    const count = report.findingsByRule[rule.id];
    const indicator =
      count === 0
        ? ansi.green('✓ PASS')
        : rule.defaultSeverity === 'critical' || rule.defaultSeverity === 'high'
          ? ansi.red(`✗ ${count} HIT${count > 1 ? 'S' : ''}`)
          : ansi.yellow(`! ${count} HIT${count > 1 ? 'S' : ''}`);
    lines.push(
      `  ${indicator.padEnd(18)} ${ansi.bold(rule.id.padEnd(28))} ${ansi.dim(truncate(rule.title, 48))}`
    );
  }

  if (report.findings.length > 0) {
    lines.push('');
    lines.push(ansi.bold(`Detailed Findings (${report.findings.length})`));
    lines.push(ansi.dim('─'.repeat(88)));
    for (const f of report.findings) {
      const loc = f.column ? `${f.file}:${f.line}:${f.column}` : `${f.file}:${f.line}`;
      lines.push(
        `  ${severityBadge(f.severity)} ${ansi.bold(f.ruleId)} ${ansi.cyan(loc)} — ${f.title}`
      );
      lines.push(`     ${ansi.dim('Detail:')}  ${f.message}`);
      if (f.snippet) {
        lines.push(`     ${ansi.dim('Code:')}    ${truncate(f.snippet, 82)}`);
      }
      lines.push(`     ${ansi.dim('Fix:')}     ${f.remediation}`);
    }
  } else {
    lines.push('');
    lines.push(
      ansi.green(
        `✓ Clean! Zero security issues detected across all ${report.rulesChecked} SkillGate rules.`
      )
    );
  }

  if (sarifPath) {
    lines.push('');
    lines.push(`${ansi.cyan('SARIF 2.1.0 written:')} ${path.resolve(sarifPath)}`);
  }

  lines.push('');
  return lines.join('\n');
}

export function runAuditSkillCommand(opts: AuditSkillCommandOptions): number {
  const format = opts.format ?? 'text';
  const failOn = opts.failOn ?? 'high';
  const report = auditSkillTarget(opts.target, {
    failOn,
    baselinePath: opts.baselinePath,
  });

  if (opts.sarifPath) {
    const absSarif = path.resolve(opts.sarifPath);
    fs.mkdirSync(path.dirname(absSarif), { recursive: true });
    fs.writeFileSync(
      absSarif,
      `${JSON.stringify(renderSkillAuditSarif(report), null, 2)}\n`,
      'utf8'
    );
  }

  if (opts.prCommentPath) {
    const absPr = path.resolve(opts.prCommentPath);
    fs.mkdirSync(path.dirname(absPr), { recursive: true });
    fs.writeFileSync(
      absPr,
      renderSkillAuditPrComment(report, { sarifPath: opts.sarifPath }),
      'utf8'
    );
  }

  let outputText: string;
  if (format === 'json') {
    outputText = `${JSON.stringify(report, null, 2)}\n`;
  } else if (format === 'markdown') {
    outputText = renderSkillAuditMarkdown(report);
  } else if (format === 'sarif') {
    outputText = `${JSON.stringify(renderSkillAuditSarif(report), null, 2)}\n`;
  } else {
    outputText = formatSkillAuditTerminalReport(report, opts.sarifPath);
  }

  if (opts.outPath && opts.outPath !== '-') {
    const absOut = path.resolve(opts.outPath);
    fs.mkdirSync(path.dirname(absOut), { recursive: true });
    fs.writeFileSync(absOut, outputText, 'utf8');
  } else {
    process.stdout.write(outputText);
  }

  return report.passed ? 0 : 1;
}
