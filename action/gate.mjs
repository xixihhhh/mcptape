import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const env = process.env;
const workspace = fs.realpathSync(env.GITHUB_WORKSPACE);
const action = fileURLToPath(new URL('../', import.meta.url));
const scratch = fs.mkdtempSync(path.join(env.RUNNER_TEMP, 'mcptape-'));
const output = (name, value) => fs.appendFileSync(env.GITHUB_OUTPUT, name + '=' + value + '\n');
const summary = text => fs.appendFileSync(env.GITHUB_STEP_SUMMARY, '### MCPTape\n\n' + text + '\n');
class GateError extends Error {}
function requireValid(ok, reason) {
  if (!ok) throw new GateError(reason);
}

function fileInWorkspace(input, suffix, create = false) {
  const parts = (input || '').replace(/^\.\//, '').split('/');
  requireValid(parts.every(p => /^[\w.-]+$/.test(p) && !p.endsWith('.') && !/^\.git$/i.test(p))
    && suffix.test(parts.at(-1)), 'Use a workspace-relative file path with the expected extension.');
  let file = workspace;
  for (const part of parts.slice(0, -1)) {
    file = path.join(file, part);
    if (create && !fs.existsSync(file)) fs.mkdirSync(file);
    requireValid(fs.lstatSync(file).isDirectory(), 'Links in file paths are not allowed.');
  }
  return path.join(file, parts.at(-1));
}

function snapshot(input, stem, suffix, maxBytes = 1024 * 1024) {
  const src = fileInWorkspace(input, suffix);
  const stat = fs.lstatSync(src);
  requireValid(stat.isFile() && stat.nlink === 1 && stat.size > 0 && stat.size <= maxBytes,
    'Expected a non-empty regular file within the size limit.');
  const copy = path.join(scratch, stem + path.extname(src));
  fs.copyFileSync(src, copy, fs.constants.COPYFILE_EXCL);
  return copy;
}

function count(n) {
  requireValid(Number.isSafeInteger(n) && n >= 0, 'Invalid report count.');
  return n;
}

function run() {
  const mode = env.INPUT_MODE || 'audit';
  const offline = env.INPUT_OFFLINE ?? 'true';
  const strict = env.INPUT_STRICT ?? 'true';
  requireValid(['audit', 'diff', 'verify'].includes(mode), 'Choose audit, diff or verify.');
  requireValid([offline, strict].every(s => ['true', 'false'].includes(s)), 'Expected true or false.');
  requireValid(!env.INPUT_DEMO || env.INPUT_DEMO === 'false', 'Use an explicit config instead of demo.');
  const live = offline === 'false';
  if (live) {
    requireValid(env.INPUT_ALLOW_EXECUTION === 'true' && env.GITHUB_REF_PROTECTED === 'true'
      && ['push', 'workflow_dispatch'].includes(env.GITHUB_EVENT_NAME),
    'Live execution requires explicit consent and a protected push or manual run.');
  } else {
    requireValid(!env.INPUT_COMMAND && mode !== 'verify', 'Offline checks cannot start commands.');
    requireValid(!env.INPUT_BUDGET, 'Token budgets require a live measurement.');
  }

  const args = [mode, '--json'];
  const reports = [];
  if (mode === 'audit') {
    requireValid(env.INPUT_CONFIG && !env.INPUT_COMMAND, 'Audit requires config and does not accept command.');
    args.push('--config', snapshot(env.INPUT_CONFIG, 'config', /\.(json|toml)$/));
    if (!live) args.push('--offline');
    if (strict === 'true') args.push('--strict');
    if (env.INPUT_BUDGET) args.push('--budget', String(count(Number(env.INPUT_BUDGET))));
    for (const type of ['sarif', 'svg', 'html']) {
      const input = env['INPUT_' + type.toUpperCase() + '_FILE'];
      if (!input) continue;
      const target = fileInWorkspace(input, new RegExp('\\.' + type + '$'), true);
      const tmp = path.join(scratch, 'report.' + type);
      reports.push({ type, input, target, tmp });
      args.push('--' + type, tmp);
    }
  } else {
    if (mode === 'diff') args.push('--lock', snapshot(env.INPUT_LOCK_FILE, 'lock', /\.json$/));
    if (!live || mode === 'verify') {
      const tape = snapshot(env.INPUT_TAPE_FILE, 'recording', /\.jsonl$/, 16 * 1024 * 1024);
      if (mode === 'diff') args.push('--tape', tape);
      else args.push(tape, '--max-token-growth', String(count(Number(env.INPUT_MAX_TOKEN_GROWTH || '25'))));
    }
    if (live) {
      if (mode === 'verify' && env.INPUT_MAX_LATENCY_MS) {
        args.push('--max-latency-ms', String(count(Number(env.INPUT_MAX_LATENCY_MS))));
      }
      const command = JSON.parse(env.INPUT_COMMAND || '[]');
      requireValid(Array.isArray(command) && command.length && command.every(s => typeof s === 'string') && command[0],
        'Pass command as a JSON argument array.');
      args.push('--', ...command);
    }
  }

  // Only the wrapper can write workflow command files. The offline child also
  // runs without permission to spawn subprocesses or write to the checkout.
  const flags = live ? [] : ['--permission', '--allow-fs-read=' + action,
    '--allow-fs-read=' + scratch, '--allow-fs-write=' + scratch];
  const result = spawnSync(process.execPath, [...flags, path.join(action, 'action/cli.mjs'), ...args], {
    cwd: workspace, timeout: 120000, maxBuffer: 16 * 1024 * 1024, encoding: 'utf8',
    env: { PATH: env.PATH, SystemRoot: env.SystemRoot, PATHEXT: env.PATHEXT, HOME: scratch, USERPROFILE: scratch },
  });
  requireValid([0, 1].includes(result.status) && result.stdout, 'No usable report. Check the input file and mode.');
  const report = JSON.parse(result.stdout);
  let detail;
  if (mode === 'audit') {
    const t = report.totals;
    requireValid(report.mode === (live ? 'live' : 'offline') && count(t.serverCount) > 0
      && t.serverCount === report.servers.length, 'No enabled MCP servers found.');
    requireValid(report.servers.every(s => s.status === (live ? 'ok' : 'offline')), 'Incomplete server results.');
    requireValid(['A', 'B', 'C', 'D', 'F'].includes(t.riskGrade), 'Invalid risk grade.');
    const tokens = live ? count(t.staticTokens) : 'unmeasured';
    const findings = count(t.totalFindings);
    for (const { type, input, target, tmp } of reports) {
      fs.copyFileSync(tmp, target, fs.constants.COPYFILE_EXCL);
      output(type + '-file', input);
    }
    output('static-tokens', live ? tokens : '');
    output('risk-grade', t.riskGrade);
    output('total-findings', findings);
    detail = 'Servers: ' + t.serverCount + ' · Risk grade: ' + t.riskGrade + ' · Findings: ' + findings
      + ' · Static tokens: ' + tokens;
  } else if (mode === 'diff') {
    detail = 'Changes: ' + count(report.items.length);
  } else {
    requireValid(count(report.callsTotal) > 0, 'No recorded calls to verify.');
    detail = 'Calls: ' + report.callsTotal + ' · Failed: ' + count(report.callsFailed);
  }
  summary((live ? 'Live ' : 'Offline ') + mode + ' · ' + (result.status ? 'Failed' : 'Passed') + '\n\n' + detail);
  return result.status;
}

try {
  process.exitCode = run();
} catch (err) {
  const message = err instanceof GateError ? err.message : 'Check the input files and use new, writable report paths.';
  summary('Check incomplete. ' + message);
  console.error('::error::' + message);
  process.exitCode = 2;
} finally {
  fs.rmSync(scratch, { recursive: true, force: true });
}
