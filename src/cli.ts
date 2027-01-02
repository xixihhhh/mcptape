import fs from 'node:fs';
import path from 'node:path';
import { readTapeRecords } from './core/tape.js';
import { exportOtlp } from './core/otlp.js';
import { diffPrefix, formatPrefixDiff } from './core/prefix.js';
import { loadRedactionConfig } from './core/redaction-config.js';
import { runAuditCommand } from './commands/audit.js';
import {
  parseSkillAuditFormat,
  parseSkillAuditSeverity,
  runAuditSkillCommand,
} from './commands/audit-skill.js';
import { parseBadgeStyle, runBadgeCommand } from './commands/badge.js';
import { runGuardCommand } from './commands/guard.js';
import { runGuardInitCommand } from './commands/guard-init.js';
import { runPrCommentCommand } from './commands/pr-comment.js';
import { parseSkillEvalFormat, runEvalSkillCommand } from './commands/eval-skill.js';
import { runWrapCommand } from './commands/wrap.js';
import { startHttpProxyServer } from './commands/proxy.js';
import { runDiffCommand, runLockCommand } from './commands/lock.js';
import { runReplayCommand, runVerifyCommand } from './commands/replay.js';
import { runInjectCommand, runRestoreCommand } from './commands/inject.js';
import { runApplyCommand, runDoctorCommand } from './commands/doctor.js';
import { runPolicyInitCommand, runPolicyTestCommand } from './commands/policy.js';
import { runMuxCommand } from './commands/mux.js';
import { startUiServer } from './commands/ui.js';
import { parseChaosDelayRange, parseChaosErrorRate } from './core/chaos.js';
import type { ChaosConfig, LockEnforcementMode } from './types.js';
import { ansi } from './utils/ansi.js';
import { MCPTAPE_VERSION } from './version.js';

function printHelp(): void {
  process.stdout.write(`
${ansi.bold(ansi.cyan('mcptape'))} ${ansi.dim(`v${MCPTAPE_VERSION}`)} — Token-Diet Proxy, Policy Firewall, Multi-Server Mux, Anti-Rug-Pull Lock & CI VCR for MCP

${ansi.bold('USAGE')}
  mcptape <command> [options] [-- <mcp-server-cmd> [args...]]

${ansi.bold('COMMANDS')}
  ${ansi.cyan('guard')} --policy <p.json> -- <cmd>  Runtime MCP sandbox firewall (path/SSRF/secret/injection/poisoning/rug-pull/obfuscation/annotations)
  ${ansi.cyan('guard-init')} --preset <name>        Generate ready-to-use guard policy JSON (5 presets: strict-readonly, workspace-coder, media-pipeline, network-allowlist, zero-trust-untrusted)
  ${ansi.cyan('pr-comment')} --input <report.json>  Render concise GitHub PR review comment Markdown from audit-skill / guard / audit JSON
  ${ansi.cyan('badge')} <dir|file> -o <badge.svg>   Run SkillGate audit & generate clean SVG score badge (e.g. A · 100/100)
  ${ansi.cyan('record')} -o <tape> -- <cmd>   Record a stdio server (alias of wrap)
  ${ansi.cyan('export')} <tape> --format otlp -o <trace.json>   Export OTLP/JSON spans locally
  ${ansi.cyan('diff-prefix')} <left> <right>  Locate the first ordered tool or template difference [--json]
  ${ansi.cyan('audit')}                       Measure static MCP token tax, scan Tool Poisoning, export --svg / --sarif / --html
  ${ansi.cyan('audit-skill')} <dir|file>      Static 12-rule security audit for Agent Skills & MCP plugins (text|json|markdown|sarif, --baseline)
  ${ansi.cyan('eval-skill')} <suite.json>     Deterministic trigger precision/recall & golden tape tool-sequence gate (--fail-under)
  ${ansi.cyan('doctor')}                      Scan Claude Code / Cursor / Codex / Windsurf configs for unwrapped & unpinned risks
  ${ansi.cyan('apply')} [--dry-run|--write]   Auto-patch MCP JSON configs with diff preview, timestamped .bak & --restore <bak>
  ${ansi.cyan('wrap')} -- <cmd> [args...]     Transparent stdio MITM proxy + Token-Diet compression + policy + chaos + lock
  ${ansi.cyan('mux')} --config <mcp.json>     Multiplex multiple stdio MCP servers behind ONE unified stdio MCP server
  ${ansi.cyan('policy')} <init|test>          Generate or test declarative mcptape.policy.yaml/.json firewall rules
  ${ansi.cyan('proxy')} --target <url>        Streamable HTTP / SSE MCP MITM proxy + policy + compression + chaos
  ${ansi.cyan('lock')} [options]              Generate SHA-256 contract lockfile (mcptape.lock.json)
  ${ansi.cyan('diff')} [options]              Detect schema drift / Rug-Pulls against a lockfile
  ${ansi.cyan('replay')} <tape.jsonl>         Deterministic offline CI VCR stdio MCP server (supports --chaos-*)
  ${ansi.cyan('verify')} <tape> -- <cmd>      Replay recorded calls against live server & check CI regressions
  ${ansi.cyan('ui')} [tape-dir-or-file]       Launch local zero-CDN Live-SSE DevTools Oscilloscope (http://127.0.0.1:7777)
  ${ansi.cyan('inject')} <config.json>        Safely wrap servers in .mcp.json (--dry-run default, --apply to write)
  ${ansi.cyan('restore')} <config.json>       Restore .mcp.json from backup or unwrap mcptape entries

${ansi.bold('REDACTION')}
  --redact-config <file.json>   Named RE2 rules for record/wrap, proxy, mux, audit, replay, export & diff-prefix
                                Defaults to .mcptape.redact.json in the current directory when present.

${ansi.bold('QUICK START')}
  $ mcptape guard-init --preset workspace-coder --out guard-policy.json
  $ mcptape guard --policy guard-policy.json --workspace . --record guard.jsonl --report guard-summary.json -- node examples/demo-mcp-server.mjs
  $ mcptape badge ./skills/mcptape --out skillgate-badge.svg
  $ mcptape audit-skill ./skills/mcptape --format text --fail-on high
  $ mcptape pr-comment --input audit.json --out pr-comment.md
  $ mcptape eval-skill examples/skill-eval-suite.json --fail-under 90
  $ mcptape audit --demo --svg token-tax-card.svg --sarif security.sarif --html report.html
  $ mcptape doctor && mcptape apply --dry-run
  $ mcptape apply --write --compress-tools --max-response-tokens 1200 --policy mcptape.policy.yaml
  $ mcptape policy init && mcptape policy test --policy mcptape.policy.yaml --server workspace-shell --tool run_command --args '{"command":"rm -rf /"}'
  $ mcptape wrap --compress-tools --max-response-tokens 600 --policy mcptape.policy.yaml -- node examples/demo-mcp-server.mjs
  $ mcptape mux --config examples/demo-mcp.json --compress-tools
  $ mcptape replay session.mcptape.jsonl --strict --chaos-delay-ms 40-120 --chaos-error-rate 0.2 --chaos-seed 42
  $ mcptape ui ~/.mcptape/tapes

`);
}

interface ParsedCliArgs {
  flags: Map<string, string[]>;
  booleans: Set<string>;
  positionals: string[];
  passthrough: string[];
}

const VALUE_FLAGS = new Set([
  '--redact-config',
  '--workspace',
  '--record',
  '--report',
  '--preset',
  '--input',
  '-i',
  '--title',
  '--max-findings',
  '--baseline',
  '--pr-comment',
  '--sarif-path',
  '--label',
  '--style',
  '--format',
  '--fail-on',
  '--fail-under',
  '--skill',
  '--config',
  '-c',
  '--svg',
  '--sarif',
  '--html',
  '--timeout',
  '--context-window',
  '--budget',
  '--out',
  '-o',
  '--name',
  '--lock',
  '--lock-mode',
  '--policy',
  '--server',
  '--servers',
  '--tool',
  '--args',
  '--calls',
  '--response-bytes',
  '--deny',
  '--allow',
  '--tape-dir',
  '--max-response-tokens',
  '--spill-dir',
  '--chaos-delay-ms',
  '--chaos-error-rate',
  '--chaos-seed',
  '--target',
  '--port',
  '-p',
  '--host',
  '--tape',
  '--url',
  '--match',
  '--delay',
  '--max-token-growth',
  '--max-latency-ms',
  '--runner',
  '--restore',
]);

function parseArgs(argv: string[]): ParsedCliArgs {
  const sepIdx = argv.indexOf('--');
  const mainArgs = sepIdx === -1 ? argv : argv.slice(0, sepIdx);
  const passthrough = sepIdx === -1 ? [] : argv.slice(sepIdx + 1);

  const flags = new Map<string, string[]>();
  const booleans = new Set<string>();
  const positionals: string[] = [];

  for (let i = 0; i < mainArgs.length; i++) {
    const arg = mainArgs[i]!;
    if (arg.startsWith('--') && arg.includes('=')) {
      const eq = arg.indexOf('=');
      const k = arg.slice(0, eq);
      const v = arg.slice(eq + 1);
      const arr = flags.get(k) ?? [];
      arr.push(v);
      flags.set(k, arr);
      continue;
    }

    if (VALUE_FLAGS.has(arg)) {
      const next = mainArgs[i + 1];
      if (next !== undefined) {
        const arr = flags.get(arg) ?? [];
        arr.push(next);
        flags.set(arg, arr);
        i += 1;
        continue;
      }
    }

    if (arg.startsWith('-')) {
      booleans.add(arg);
    } else {
      positionals.push(arg);
    }
  }

  return { flags, booleans, positionals, passthrough };
}

function getFlag(parsed: ParsedCliArgs, ...names: string[]): string | undefined {
  for (const n of names) {
    const arr = parsed.flags.get(n);
    if (arr && arr.length > 0) return arr[arr.length - 1];
  }
  return undefined;
}

function getFlagList(parsed: ParsedCliArgs, ...names: string[]): string[] {
  const out: string[] = [];
  for (const n of names) {
    const arr = parsed.flags.get(n);
    if (arr) {
      for (const item of arr) {
        out.push(...item.split(',').map((s) => s.trim()).filter(Boolean));
      }
    }
  }
  return out;
}

function hasBool(parsed: ParsedCliArgs, ...names: string[]): boolean {
  return names.some((n) => parsed.booleans.has(n));
}

function parseIntFlag(parsed: ParsedCliArgs, name: string): number | undefined {
  const raw = getFlag(parsed, name);
  if (raw === undefined) return undefined;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) ? n : undefined;
}

function parseFloatFlag(parsed: ParsedCliArgs, name: string): number | undefined {
  const raw = getFlag(parsed, name);
  if (raw === undefined) return undefined;
  const n = Number.parseFloat(raw);
  return Number.isFinite(n) ? n : undefined;
}

function parseChaosFlags(parsed: ParsedCliArgs): ChaosConfig | undefined {
  const delayRaw = getFlag(parsed, '--chaos-delay-ms');
  const errRaw = getFlag(parsed, '--chaos-error-rate');
  const seed = parseIntFlag(parsed, '--chaos-seed');

  if (delayRaw === undefined && errRaw === undefined) {
    return undefined;
  }

  const range = delayRaw !== undefined ? parseChaosDelayRange(delayRaw) : undefined;
  const errorRate = errRaw !== undefined ? parseChaosErrorRate(errRaw) : undefined;

  return {
    ...(range ? { minDelayMs: range.minDelayMs, maxDelayMs: range.maxDelayMs } : {}),
    ...(errorRate !== undefined ? { errorRate } : {}),
    ...(seed !== undefined ? { seed } : {}),
  };
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === '-h' || argv[0] === '--help' || argv[0] === 'help') {
    printHelp();
    process.exit(0);
  }
  if (argv[0] === '-v' || argv[0] === '--version') {
    process.stdout.write(`${MCPTAPE_VERSION}\n`);
    process.exit(0);
  }

  const cmd = argv[0]!;
  const parsed = parseArgs(argv.slice(1));

  if (hasBool(parsed, '-h', '--help')) {
    printHelp();
    process.exit(0);
  }

  try {
    const profile = getFlag(parsed, '--redact-config');
    const acceptsProfile = ['record','wrap','proxy','mux','replay','audit','export','diff-prefix'].includes(cmd);
    if (hasBool(parsed, '--redact-config') || (profile !== undefined && (!profile.trim() || profile.startsWith('-')))) {
      throw new Error('Provide --redact-config <file.json>.');
    }
    if (profile && !acceptsProfile) throw new Error('--redact-config is not supported by this command.');
    const rules = acceptsProfile && (profile || process.env.MCPTAPE_ACTION !== '1')
      ? await loadRedactionConfig(profile) : [];
    if (hasBool(parsed, '--no-redact') && rules.length) {
      throw new Error('Cannot use --no-redact with a redaction profile.');
    }
    switch (cmd) {
      case 'guard': {
        const command = parsed.passthrough[0] ?? parsed.positionals[0];
        const cmdArgs =
          parsed.passthrough.length > 0
            ? parsed.passthrough.slice(1)
            : parsed.positionals.slice(1);
        if (!command) {
          process.stderr.write(
            ansi.red(
              'Usage: mcptape guard --policy <policy.json> [--workspace <dir>] [--record <audit.jsonl>] [--report <summary.json>] -- <command> [args...]\n'
            )
          );
          process.exit(2);
        }
        const code = await runGuardCommand({
          command,
          args: cmdArgs,
          policyPath: getFlag(parsed, '--policy', '--config', '-c'),
          workspace: getFlag(parsed, '--workspace'),
          recordPath: getFlag(parsed, '--record', '--out', '-o'),
          reportPath: getFlag(parsed, '--report'),
          quiet: hasBool(parsed, '--quiet', '-q'),
        });
        process.exit(code);
      }

      case 'guard-init': {
        const code = runGuardInitCommand({
          preset: getFlag(parsed, '--preset') ?? parsed.positionals[0],
          outPath: getFlag(parsed, '--out', '-o'),
          workspace: getFlag(parsed, '--workspace'),
          force: hasBool(parsed, '--force', '-f'),
          list: hasBool(parsed, '--list'),
          json: hasBool(parsed, '--json'),
        });
        process.exitCode = code;
        return;
      }

      case 'pr-comment': {
        const inputPath = getFlag(parsed, '--input', '-i') ?? parsed.positionals[0];
        if (!inputPath) {
          throw new Error(
            'Usage: mcptape pr-comment --input <audit-or-guard-report.json> [--out <comment.md>] [--title <heading>] [--sarif-path <file>] [--max-findings <N>]'
          );
        }
        const code = runPrCommentCommand({
          inputPath,
          outPath: getFlag(parsed, '--out', '-o'),
          title: getFlag(parsed, '--title'),
          sarifPath: getFlag(parsed, '--sarif-path', '--sarif'),
          maxFindings: parseIntFlag(parsed, '--max-findings'),
        });
        process.exitCode = code;
        return;
      }

      case 'badge': {
        const target = parsed.positionals[0] ?? '.';
        const code = runBadgeCommand({
          target,
          outPath: getFlag(parsed, '--out', '-o'),
          label: getFlag(parsed, '--label'),
          style: parseBadgeStyle(getFlag(parsed, '--style')),
          failOn: parseSkillAuditSeverity(getFlag(parsed, '--fail-on')),
          json: hasBool(parsed, '--json'),
        });
        process.exitCode = code;
        return;
      }

      case 'export': {
        const tape = parsed.positionals[0];
        const out = getFlag(parsed, '--out', '-o');
        if (!tape || parsed.positionals.length !== 1 || getFlag(parsed, '--format') !== 'otlp' ||
            hasBool(parsed, '--out', '-o') || out === '') {
          throw new Error('Usage: mcptape export <tape> --format otlp [-o trace.otlp.json]');
        }
        const trace = exportOtlp(readTapeRecords(tape, true), rules);
        const json = JSON.stringify(trace, null, 2) + '\n';
        if (out && out !== '-') {
          const input = fs.statSync(tape);
          if (fs.existsSync(out)) {
            const existing = fs.statSync(out);
            if (existing.dev === input.dev && existing.ino === input.ino) throw new Error('Choose a different output file from the source tape.');
          }
          fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
          fs.writeFileSync(out, json, { mode: 0o600 });
        } else {
          process.stdout.write(json);
        }
        return;
      }

      case 'diff-prefix': {
        const [left, right] = parsed.positionals;
        if (!left || !right || parsed.positionals.length !== 2) {
          throw new Error('Usage: mcptape diff-prefix <tapeA> <tapeB> [--json]');
        }
        const report = diffPrefix(readTapeRecords(left, true), readTapeRecords(right, true), rules);
        process.stdout.write((hasBool(parsed, '--json') ? JSON.stringify(report, null, 2) : formatPrefixDiff(report)) + '\n');
        return;
      }

      case 'audit': {
        const code = await runAuditCommand({
          rules,
          configPaths: getFlagList(parsed, '--config', '-c'),
          demo: hasBool(parsed, '--demo'),
          offline: hasBool(parsed, '--offline'),
          timeoutMs: parseIntFlag(parsed, '--timeout'),
          contextWindow: parseIntFlag(parsed, '--context-window'),
          svgPath: getFlag(parsed, '--svg'),
          sarifPath: getFlag(parsed, '--sarif'),
          htmlPath: getFlag(parsed, '--html'),
          json: hasBool(parsed, '--json'),
          strict: hasBool(parsed, '--strict'),
          budget: parseIntFlag(parsed, '--budget'),
        });
        process.exitCode = code;
        return;
      }

      case 'audit-skill': {
        const target = parsed.positionals[0] ?? '.';
        const format = hasBool(parsed, '--json')
          ? 'json'
          : parseSkillAuditFormat(getFlag(parsed, '--format'));
        const failOn = parseSkillAuditSeverity(getFlag(parsed, '--fail-on'));
        const code = runAuditSkillCommand({
          target,
          format,
          failOn,
          outPath: getFlag(parsed, '--out', '-o'),
          sarifPath: getFlag(parsed, '--sarif'),
          baselinePath: getFlag(parsed, '--baseline'),
          prCommentPath: getFlag(parsed, '--pr-comment'),
        });
        process.exitCode = code;
        return;
      }

      case 'eval-skill': {
        const suitePath = parsed.positionals[0];
        if (!suitePath) {
          throw new Error(
            'Usage: mcptape eval-skill <suite.json> [--skill <path>] [--tape <tape.jsonl>] [--fail-under <score>] [--format text|json|markdown]'
          );
        }
        const format = hasBool(parsed, '--json')
          ? 'json'
          : parseSkillEvalFormat(getFlag(parsed, '--format'));
        const failUnder = parseFloatFlag(parsed, '--fail-under');
        const code = runEvalSkillCommand({
          suitePath,
          skillPath: getFlag(parsed, '--skill'),
          tapePath: getFlag(parsed, '--tape'),
          failUnder,
          failOnForbidden: !hasBool(parsed, '--allow-forbidden'),
          format,
          outPath: getFlag(parsed, '--out', '-o'),
        });
        process.exitCode = code;
        return;
      }

      case 'doctor': {
        const configPaths = getFlagList(parsed, '--config', '-c');
        if (parsed.positionals.length > 0) {
          configPaths.push(...parsed.positionals);
        }
        const code = runDoctorCommand({
          configPaths,
          json: hasBool(parsed, '--json'),
          strict: hasBool(parsed, '--strict'),
        });
        process.exit(code);
      }

      case 'apply': {
        const configPaths = getFlagList(parsed, '--config', '-c');
        if (parsed.positionals.length > 0) {
          configPaths.push(...parsed.positionals);
        }
        const restorePath = getFlag(parsed, '--restore');
        const write = hasBool(parsed, '--write', '--apply') && !hasBool(parsed, '--dry-run');
        const code = runApplyCommand({
          configPaths,
          write,
          servers: getFlagList(parsed, '--servers', '--server'),
          compressTools: !hasBool(parsed, '--no-compress-tools'),
          maxResponseTokens: parseIntFlag(parsed, '--max-response-tokens'),
          policyPath: getFlag(parsed, '--policy'),
          lockPath: getFlag(parsed, '--lock'),
          readOnly: hasBool(parsed, '--read-only'),
          runner: getFlag(parsed, '--runner'),
          restorePath,
          json: hasBool(parsed, '--json'),
        });
        process.exit(code);
      }

      case 'policy': {
        const sub = parsed.positionals[0];
        if (sub === 'init') {
          const code = runPolicyInitCommand({
            outPath: getFlag(parsed, '--out', '-o') ?? parsed.positionals[1],
            force: hasBool(parsed, '--force', '-f'),
            json: hasBool(parsed, '--json'),
          });
          process.exit(code);
        }
        if (sub === 'test') {
          const policyPath = getFlag(parsed, '--policy', '--config', '-c') ?? parsed.positionals[1] ?? 'mcptape.policy.yaml';
          const serverName = getFlag(parsed, '--server') ?? 'default';
          const toolName = getFlag(parsed, '--tool');
          if (!toolName) {
            process.stderr.write(
              ansi.red(
                'Usage: mcptape policy test --policy <file> --server <name> --tool <tool> [--args \'<json>\'] [--calls <N>]\n'
              )
            );
            process.exit(2);
          }
          const code = runPolicyTestCommand({
            policyPath,
            serverName,
            toolName,
            argsJson: getFlag(parsed, '--args'),
            calls: parseIntFlag(parsed, '--calls'),
            responseBytes: parseIntFlag(parsed, '--response-bytes'),
            json: hasBool(parsed, '--json'),
          });
          process.exit(code);
        }
        process.stderr.write(
          ansi.red('Usage: mcptape policy <init|test> [options]\n')
        );
        process.exit(2);
      }

      case 'record':
      case 'wrap': {
        const command = parsed.passthrough[0] ?? parsed.positionals[0];
        const cmdArgs =
          parsed.passthrough.length > 0
            ? parsed.passthrough.slice(1)
            : parsed.positionals.slice(1);
        if (!command) {
          process.stderr.write(ansi.red('Usage: mcptape wrap [options] -- <command> [args...]\n'));
          process.exit(2);
        }
        const lockModeRaw = getFlag(parsed, '--lock-mode');
        const lockMode: LockEnforcementMode =
          lockModeRaw === 'strip' || lockModeRaw === 'warn' ? lockModeRaw : 'block';
        const code = await runWrapCommand({
          command,
          args: cmdArgs,
          serverName: getFlag(parsed, '--name'),
          outPath: getFlag(parsed, '--out', '-o'),
          tapeDir: getFlag(parsed, '--tape-dir'),
          rules,
          redact: !hasBool(parsed, '--no-redact'),
          lockPath: getFlag(parsed, '--lock'),
          lockMode,
          policyPath: getFlag(parsed, '--policy'),
          policy: {
            readOnly: hasBool(parsed, '--read-only'),
            allow: getFlagList(parsed, '--allow'),
            deny: getFlagList(parsed, '--deny'),
          },
          compressTools: hasBool(parsed, '--compress-tools'),
          maxResponseTokens: parseIntFlag(parsed, '--max-response-tokens'),
          spillDir: getFlag(parsed, '--spill-dir'),
          chaos: parseChaosFlags(parsed),
          quiet: hasBool(parsed, '--quiet', '-q'),
        });
        process.exit(code);
      }

      case 'mux': {
        const configPaths = getFlagList(parsed, '--config', '-c');
        if (configPaths.length === 0 && parsed.positionals[0]) {
          configPaths.push(parsed.positionals[0]);
        }
        if (configPaths.length === 0) {
          process.stderr.write(
            ansi.red('Usage: mcptape mux --config <mcp.json> [options]\n')
          );
          process.exit(2);
        }
        const lockModeRaw = getFlag(parsed, '--lock-mode');
        const lockMode: LockEnforcementMode =
          lockModeRaw === 'strip' || lockModeRaw === 'warn' ? lockModeRaw : 'block';
        const code = await runMuxCommand({
          configPaths,
          serverName: getFlag(parsed, '--name'),
          outPath: getFlag(parsed, '--out', '-o'),
          tapeDir: getFlag(parsed, '--tape-dir'),
          rules,
          redact: !hasBool(parsed, '--no-redact'),
          lockPath: getFlag(parsed, '--lock'),
          lockMode,
          policyPath: getFlag(parsed, '--policy'),
          policy: {
            readOnly: hasBool(parsed, '--read-only'),
            allow: getFlagList(parsed, '--allow'),
            deny: getFlagList(parsed, '--deny'),
          },
          compressTools: hasBool(parsed, '--compress-tools'),
          maxResponseTokens: parseIntFlag(parsed, '--max-response-tokens'),
          spillDir: getFlag(parsed, '--spill-dir'),
          chaos: parseChaosFlags(parsed),
          timeoutMs: parseIntFlag(parsed, '--timeout'),
          quiet: hasBool(parsed, '--quiet', '-q'),
        });
        process.exit(code);
      }

      case 'proxy': {
        const target = getFlag(parsed, '--target');
        if (!target) {
          process.stderr.write(ansi.red('Usage: mcptape proxy --target <url> [--port 8787]\n'));
          process.exit(2);
        }
        const port = parseIntFlag(parsed, '--port') ?? parseIntFlag(parsed, '-p') ?? 8787;
        const lockModeRaw = getFlag(parsed, '--lock-mode');
        const lockMode: LockEnforcementMode =
          lockModeRaw === 'strip' || lockModeRaw === 'warn' ? lockModeRaw : 'block';

        const running = await startHttpProxyServer({
          target,
          port,
          host: getFlag(parsed, '--host'),
          serverName: getFlag(parsed, '--name'),
          outPath: getFlag(parsed, '--out', '-o'),
          tapeDir: getFlag(parsed, '--tape-dir'),
          rules,
          redact: !hasBool(parsed, '--no-redact'),
          lockPath: getFlag(parsed, '--lock'),
          lockMode,
          policyPath: getFlag(parsed, '--policy'),
          policy: {
            readOnly: hasBool(parsed, '--read-only'),
            allow: getFlagList(parsed, '--allow'),
            deny: getFlagList(parsed, '--deny'),
          },
          compressTools: hasBool(parsed, '--compress-tools'),
          maxResponseTokens: parseIntFlag(parsed, '--max-response-tokens'),
          spillDir: getFlag(parsed, '--spill-dir'),
          chaos: parseChaosFlags(parsed),
          quiet: hasBool(parsed, '--quiet', '-q'),
        });

        const shutdown = async () => {
          await running.close();
          process.exit(0);
        };
        process.once('SIGINT', () => void shutdown());
        process.once('SIGTERM', () => void shutdown());
        return;
      }

      case 'lock': {
        const code = await runLockCommand({
          outPath: getFlag(parsed, '--out', '-o') ?? 'mcptape.lock.json',
          serverName: getFlag(parsed, '--name'),
          command: parsed.passthrough[0],
          args: parsed.passthrough.slice(1),
          url: getFlag(parsed, '--url'),
          configPaths: getFlagList(parsed, '--config', '-c'),
          tapePath: getFlag(parsed, '--tape'),
          timeoutMs: parseIntFlag(parsed, '--timeout'),
          json: hasBool(parsed, '--json'),
        });
        process.exit(code);
      }

      case 'diff': {
        const lockPath = getFlag(parsed, '--lock') ?? parsed.positionals[0] ?? 'mcptape.lock.json';
        const compareLockPath =
          getFlag(parsed, '--lock') ? parsed.positionals[0] : parsed.positionals[1];
        const code = await runDiffCommand({
          lockPath,
          compareLockPath,
          tapePath: getFlag(parsed, '--tape'),
          serverName: getFlag(parsed, '--name'),
          command: parsed.passthrough[0],
          args: parsed.passthrough.slice(1),
          url: getFlag(parsed, '--url'),
          timeoutMs: parseIntFlag(parsed, '--timeout'),
          json: hasBool(parsed, '--json'),
        });
        process.exit(code);
      }

      case 'replay': {
        const tapePath = parsed.positionals[0];
        if (!tapePath) {
          process.stderr.write(ansi.red('Usage: mcptape replay <tape.mcptape.jsonl> [--strict]\n'));
          process.exit(2);
        }
        const matchRaw = getFlag(parsed, '--match');
        const code = await runReplayCommand({
          rules,
          tapePath,
          strict: hasBool(parsed, '--strict'),
          matchMode: matchRaw === 'exact' ? 'exact' : 'normalized',
          delayMs: parseIntFlag(parsed, '--delay'),
          realtime: hasBool(parsed, '--realtime'),
          chaos: parseChaosFlags(parsed),
          quiet: hasBool(parsed, '--quiet', '-q'),
        });
        process.exitCode = code;
        return;
      }

      case 'verify': {
        const tapePath = parsed.positionals[0];
        const command = parsed.passthrough[0];
        const cmdArgs = parsed.passthrough.slice(1);
        if (!tapePath || !command) {
          process.stderr.write(
            ansi.red('Usage: mcptape verify <tape.mcptape.jsonl> -- <command> [args...]\n')
          );
          process.exit(2);
        }
        const code = await runVerifyCommand({
          tapePath,
          command,
          args: cmdArgs,
          maxTokenGrowthPct: parseIntFlag(parsed, '--max-token-growth'),
          maxLatencyMs: parseIntFlag(parsed, '--max-latency-ms'),
          timeoutMs: parseIntFlag(parsed, '--timeout'),
          json: hasBool(parsed, '--json'),
        });
        process.exit(code);
      }

      case 'ui': {
        const port = parseIntFlag(parsed, '--port') ?? parseIntFlag(parsed, '-p') ?? 7777;
        const running = await startUiServer({
          targetPath: parsed.positionals[0],
          port,
          host: getFlag(parsed, '--host'),
          quiet: hasBool(parsed, '--quiet', '-q'),
        });
        const shutdown = async () => {
          await running.close();
          process.exit(0);
        };
        process.once('SIGINT', () => void shutdown());
        process.once('SIGTERM', () => void shutdown());
        return;
      }

      case 'inject': {
        const cfgPath = parsed.positionals[0] ?? '.mcp.json';
        const code = runInjectCommand({
          configPath: cfgPath,
          apply: hasBool(parsed, '--apply', '--write'),
          lockPath: getFlag(parsed, '--lock'),
          readOnly: hasBool(parsed, '--read-only'),
          deny: getFlagList(parsed, '--deny'),
          runner: getFlag(parsed, '--runner'),
          json: hasBool(parsed, '--json'),
        });
        process.exit(code);
      }

      case 'restore': {
        const cfgPath = parsed.positionals[0] ?? '.mcp.json';
        const code = runRestoreCommand({
          configPath: cfgPath,
          json: hasBool(parsed, '--json'),
        });
        process.exit(code);
      }

      default: {
        process.stderr.write(ansi.red(`Unknown command: "${cmd}"\n`));
        printHelp();
        process.exit(2);
      }
    }
  } catch (err) {
    process.stderr.write(
      `${ansi.red('Error:')} ${err instanceof Error ? err.message : String(err)}\n`
    );
    process.exit(1);
  }
}

void main();
