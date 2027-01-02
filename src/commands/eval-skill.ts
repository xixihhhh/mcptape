import fs from 'node:fs';
import path from 'node:path';
import {
  renderSkillEvalMarkdown,
  runSkillEvalFile,
  type SkillEvalReport,
} from '../core/skill-eval.js';
import { ansi, truncate } from '../utils/ansi.js';

export type SkillEvalFormat = 'text' | 'json' | 'markdown';

export interface EvalSkillCommandOptions {
  suitePath: string;
  skillPath?: string;
  tapePath?: string;
  failUnder?: number;
  failOnForbidden?: boolean;
  format?: SkillEvalFormat;
  outPath?: string;
}

export function parseSkillEvalFormat(raw: string | undefined): SkillEvalFormat {
  if (!raw) return 'text';
  const v = raw.toLowerCase();
  if (v === 'text' || v === 'json' || v === 'markdown') {
    return v;
  }
  throw new Error(`Invalid --format value "${raw}". Expected text, json, or markdown.`);
}

export function formatSkillEvalTerminalReport(report: SkillEvalReport): string {
  const m = report.metrics;
  const lines: string[] = [];
  lines.push('');
  lines.push(
    `${ansi.bold(ansi.cyan('mcptape eval-skill'))} ${ansi.dim(`• Deterministic Skill Trigger & Replay Gate (${report.suiteName})`)}`
  );
  lines.push(ansi.dim('─'.repeat(88)));

  const statusBadge = report.passed
    ? ansi.green(ansi.bold('PASS'))
    : ansi.bgRed(' FAIL ');
  const scoreColor =
    m.overallScore >= report.failUnder ? ansi.green : ansi.red;

  lines.push(
    `${ansi.bold('Skill:')} ${report.skillName}  ${ansi.dim('|')}  ` +
      `${ansi.bold('Status:')} ${statusBadge} ${ansi.dim(`(fail-under ${report.failUnder})`)}  ${ansi.dim('|')}  ` +
      `${ansi.bold('Overall Score:')} ${scoreColor(ansi.bold(`${m.overallScore}/100`))}`
  );
  lines.push(
    `${ansi.bold('Trigger:')} Precision ${(m.triggerPrecision * 100).toFixed(1)}% · Recall ${(m.triggerRecall * 100).toFixed(1)}% · F1 ${(m.triggerF1 * 100).toFixed(1)}% ` +
      `${ansi.dim(`(TP:${m.truePositives} FP:${m.falsePositives} TN:${m.trueNegatives} FN:${m.falseNegatives})`)}`
  );
  lines.push(
    `${ansi.bold('Behavior:')} Sequence Match ${(m.sequenceMatchRate * 100).toFixed(1)}% (${m.behaviorPassedCases}/${m.behaviorCases} cases) · ` +
      `${ansi.bold('Forbidden Violations:')} ${
        m.forbiddenToolViolations > 0
          ? ansi.red(ansi.bold(String(m.forbiddenToolViolations)))
          : ansi.green('0')
      }`
  );
  lines.push('');
  lines.push(ansi.bold(`Cases (${m.passedCases}/${m.totalCases} passed)`));
  lines.push(ansi.dim('─'.repeat(88)));

  for (const c of report.cases) {
    const icon = c.passed ? ansi.green('✓') : ansi.red('✗');
    const outcomeTag =
      c.triggerOutcome === 'TP' || c.triggerOutcome === 'TN'
        ? ansi.green(c.triggerOutcome)
        : ansi.red(c.triggerOutcome);
    lines.push(
      `  ${icon} ${ansi.bold(c.id)} [${outcomeTag} score=${c.triggerScore}] ${ansi.dim(truncate(c.query, 56))}`
    );
    if (c.hasBehaviorCheck) {
      const actualStr = c.actualTools.length > 0 ? c.actualTools.join(' -> ') : '(none)';
      const blockedStr =
        c.blockedTools.length > 0 ? ` | blocked: ${c.blockedTools.join(', ')}` : '';
      lines.push(
        `     ${ansi.dim('Tools:')} ${actualStr}${ansi.dim(blockedStr)}`
      );
    }
    for (const reason of c.reasons) {
      lines.push(`     ${ansi.red('Reason:')} ${reason}`);
    }
  }

  lines.push('');
  return lines.join('\n');
}

export function runEvalSkillCommand(opts: EvalSkillCommandOptions): number {
  const format = opts.format ?? 'text';
  const report = runSkillEvalFile({
    suitePath: opts.suitePath,
    skillPathOverride: opts.skillPath,
    tapeOverride: opts.tapePath,
    failUnder: opts.failUnder,
    failOnForbidden: opts.failOnForbidden,
  });

  let outputText: string;
  if (format === 'json') {
    outputText = `${JSON.stringify(report, null, 2)}\n`;
  } else if (format === 'markdown') {
    outputText = renderSkillEvalMarkdown(report);
  } else {
    outputText = formatSkillEvalTerminalReport(report);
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
