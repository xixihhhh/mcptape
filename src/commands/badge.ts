import fs from 'node:fs';
import path from 'node:path';
import { renderSkillBadgeSvg, type SkillBadgeStyle } from '../core/badge.js';
import { auditSkillTarget } from '../core/skill-audit.js';
import type { SkillAuditSeverity } from '../core/skill-audit-rules.js';
import { ansi } from '../utils/ansi.js';

export interface BadgeCommandOptions {
  target: string;
  outPath?: string;
  label?: string;
  style?: SkillBadgeStyle;
  failOn?: SkillAuditSeverity;
  json?: boolean;
}

export function parseBadgeStyle(raw: string | undefined): SkillBadgeStyle {
  if (!raw) return 'flat';
  const v = raw.toLowerCase();
  if (v === 'flat' || v === 'instrument') return v;
  throw new Error(`Invalid --style value "${raw}". Expected flat or instrument.`);
}

export function runBadgeCommand(opts: BadgeCommandOptions): number {
  const report = auditSkillTarget(opts.target, {
    failOn: opts.failOn ?? 'high',
  });
  const svg = renderSkillBadgeSvg(report, {
    label: opts.label,
    style: opts.style ?? 'flat',
  });

  if (opts.outPath && opts.outPath !== '-') {
    const absOut = path.resolve(opts.outPath);
    fs.mkdirSync(path.dirname(absOut), { recursive: true });
    fs.writeFileSync(absOut, svg, 'utf8');
    if (opts.json) {
      process.stdout.write(
        `${JSON.stringify(
          {
            target: opts.target,
            outPath: absOut,
            score: report.score,
            grade: report.grade,
            passed: report.passed,
            findings: report.findings.length,
            filesScanned: report.filesScanned,
          },
          null,
          2
        )}\n`
      );
    } else {
      process.stdout.write(
        `${ansi.green('✓')} SkillGate badge written -> ${ansi.cyan(absOut)} (${report.grade} · ${report.score}/100, ${report.findings.length} finding(s))\n`
      );
    }
  } else {
    process.stdout.write(svg);
  }

  return 0;
}
