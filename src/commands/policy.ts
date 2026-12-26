import fs from 'node:fs';
import path from 'node:path';
import type { PolicyDecision } from '../types.js';
import {
  PolicyEngine,
  generateDefaultPolicyJson,
  generateDefaultPolicyYaml,
  loadPolicyFile,
} from '../core/policy.js';
import { ansi } from '../utils/ansi.js';

export interface PolicyInitOptions {
  outPath?: string;
  force?: boolean;
  json?: boolean;
}

export function runPolicyInitCommand(opts: PolicyInitOptions = {}): number {
  const target = path.resolve(opts.outPath ?? 'mcptape.policy.yaml');
  if (fs.existsSync(target) && !opts.force) {
    process.stderr.write(
      ansi.red(`Policy file already exists: ${target} (pass --force to overwrite)\n`)
    );
    return 1;
  }

  fs.mkdirSync(path.dirname(target), { recursive: true });
  const content = target.toLowerCase().endsWith('.json')
    ? generateDefaultPolicyJson()
    : generateDefaultPolicyYaml();
  fs.writeFileSync(target, content, 'utf8');

  if (opts.json) {
    process.stdout.write(`${JSON.stringify({ policyPath: target, created: true }, null, 2)}\n`);
  } else {
    process.stdout.write(
      `${ansi.green('✓')} Created declarative policy template: ${ansi.bold(target)}\n` +
        `${ansi.dim('Test a rule:')} mcptape policy test --policy ${path.basename(target)} --server workspace-shell --tool run_command --args '{"command":"rm -rf /"}'\n`
    );
  }
  return 0;
}

export interface PolicyTestOptions {
  policyPath: string;
  serverName: string;
  toolName: string;
  argsJson?: string;
  calls?: number;
  responseBytes?: number;
  json?: boolean;
}

export interface PolicyTestReport {
  policyPath: string;
  serverName: string;
  toolName: string;
  callsTested: number;
  allowed: boolean;
  decision: PolicyDecision;
  responseSizeDecision?: PolicyDecision;
}

export function runPolicyTestCommand(opts: PolicyTestOptions): number {
  const absPath = path.resolve(opts.policyPath);
  const config = loadPolicyFile(absPath);
  const engine = new PolicyEngine({ policy: config });

  let parsedArgs: unknown = {};
  if (opts.argsJson !== undefined && opts.argsJson.trim().length > 0) {
    try {
      parsedArgs = JSON.parse(opts.argsJson);
    } catch (err) {
      process.stderr.write(
        ansi.red(`Invalid --args JSON: ${err instanceof Error ? err.message : String(err)}\n`)
      );
      return 2;
    }
  }

  const totalCalls = Math.max(1, opts.calls ?? 1);
  let lastDecision: PolicyDecision = { allowed: true };
  for (let i = 0; i < totalCalls; i++) {
    lastDecision = engine.evaluateToolCall({
      serverName: opts.serverName,
      toolName: opts.toolName,
      args: parsedArgs,
    });
    if (!lastDecision.allowed) break;
  }

  let responseSizeDecision: PolicyDecision | undefined;
  if (lastDecision.allowed && opts.responseBytes !== undefined) {
    responseSizeDecision = engine.evaluateResponseSize({
      serverName: opts.serverName,
      toolName: opts.toolName,
      responseBytes: opts.responseBytes,
    });
    if (!responseSizeDecision.allowed) {
      lastDecision = responseSizeDecision;
    }
  }

  const report: PolicyTestReport = {
    policyPath: absPath,
    serverName: opts.serverName,
    toolName: opts.toolName,
    callsTested: totalCalls,
    allowed: lastDecision.allowed,
    decision: lastDecision,
    ...(responseSizeDecision ? { responseSizeDecision } : {}),
  };

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    const verdict = report.allowed ? ansi.bgGreen(' ALLOW ') : ansi.bgRed(' DENY  ');
    process.stdout.write(
      `\n${ansi.bold(ansi.cyan('mcptape policy test'))} ${verdict} ${ansi.bold(
        `${opts.serverName}/${opts.toolName}`
      )}\n`
    );
    process.stdout.write(`${ansi.dim('Policy:')} ${absPath}\n`);
    if (totalCalls > 1) {
      process.stdout.write(`${ansi.dim('Calls simulated:')} ${totalCalls}\n`);
    }
    if (!report.allowed) {
      process.stdout.write(
        `${ansi.red('Blocked:')} [code ${lastDecision.code ?? -32090}, rule=${lastDecision.rule ?? 'policy'}] ${lastDecision.reason ?? ''}\n`
      );
    } else {
      process.stdout.write(`${ansi.green('✓')} Call satisfies all tool, argument, rate-limit, and size rules.\n`);
    }
    process.stdout.write('\n');
  }

  return report.allowed ? 0 : 1;
}
