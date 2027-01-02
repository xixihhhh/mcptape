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

function pathInWorkspace(input) {
  const clean = (input || '.').trim().replace(/^\.\//, '').replace(/\/+$/, '');
  if (!clean || clean === '.') return workspace;
  const parts = clean.split('/');
  requireValid(parts.every(p => /^[\w.-]+$/.test(p) && !p.endsWith('.') && !/^\.git$/i.test(p)),
    'Use a workspace-relative skill path without traversal or .git segments.');
  let cur = workspace;
  for (const part of parts.slice(0, -1)) {
    cur = path.join(cur, part);
    requireValid(fs.lstatSync(cur).isDirectory(), 'Links in skill directory paths are not allowed.');
  }
  const target = path.join(cur, parts.at(-1));
  const stat = fs.lstatSync(target);
  requireValid(stat.isDirectory() || stat.isFile(), 'Skill target must be a regular file or directory.');
  return target;
}

const SKIP_SKILL_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'coverage', '__pycache__', '.venv', 'venv', 'tmp', '.tmp']);

function snapshotSkillTarget(input, maxFiles = 250, maxFileBytes = 1024 * 1024, maxTotalBytes = 8 * 1024 * 1024) {
  const src = pathInWorkspace(input);
  const stat = fs.lstatSync(src);
  const dstRoot = path.join(scratch, 'skill');
  fs.mkdirSync(dstRoot, { recursive: true });

  if (stat.isFile()) {
    requireValid(stat.nlink === 1 && stat.size > 0 && stat.size <= maxFileBytes,
      'Expected a non-empty regular skill file within the size limit.');
    const dst = path.join(dstRoot, path.basename(src));
    fs.copyFileSync(src, dst, fs.constants.COPYFILE_EXCL);
    return dst;
  }

  let fileCount = 0;
  let totalBytes = 0;
  function walk(curSrc, curDst) {
    for (const entry of fs.readdirSync(curSrc, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (SKIP_SKILL_DIRS.has(entry.name)) continue;
        const nextDst = path.join(curDst, entry.name);
        fs.mkdirSync(nextDst, { recursive: true });
        walk(path.join(curSrc, entry.name), nextDst);
        continue;
      }
      if (!entry.isFile()) continue;
      if (fileCount >= maxFiles) continue;
      const fileSrc = path.join(curSrc, entry.name);
      const fStat = fs.lstatSync(fileSrc);
      if (!fStat.isFile() || fStat.nlink !== 1 || fStat.size > maxFileBytes) continue;
      if (totalBytes + fStat.size > maxTotalBytes) continue;
      fs.copyFileSync(fileSrc, path.join(curDst, entry.name), fs.constants.COPYFILE_EXCL);
      fileCount += 1;
      totalBytes += fStat.size;
    }
  }
  walk(src, dstRoot);
  requireValid(fileCount > 0, 'No readable files found in the target skill directory.');
  return dstRoot;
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
  requireValid(['audit', 'audit-skill', 'diff', 'verify'].includes(mode), 'Choose audit, audit-skill, diff or verify.');
  requireValid([offline, strict].every(s => ['true', 'false'].includes(s)), 'Expected true or false.');
  requireValid(!env.INPUT_DEMO || env.INPUT_DEMO === 'false', 'Use an explicit config instead of demo.');
  const live = mode !== 'audit-skill' && offline === 'false';
  if (mode === 'audit-skill') {
    requireValid(!env.INPUT_COMMAND, 'audit-skill is strictly offline and does not accept command.');
  } else if (live) {
    requireValid(env.INPUT_ALLOW_EXECUTION === 'true' && env.GITHUB_REF_PROTECTED === 'true'
      && ['push', 'workflow_dispatch'].includes(env.GITHUB_EVENT_NAME),
    'Live execution requires explicit consent and a protected push or manual run.');
  } else {
    requireValid(!env.INPUT_COMMAND && mode !== 'verify', 'Offline checks cannot start commands.');
    requireValid(!env.INPUT_BUDGET, 'Token budgets require a live measurement.');
  }

  const args = [mode, '--json'];
  const reports = [];
  if (mode === 'audit-skill') {
    const failOn = (env.INPUT_FAIL_ON || 'high').toLowerCase();
    requireValid(['critical', 'high', 'medium', 'low'].includes(failOn),
      'fail-on must be critical, high, medium, or low.');
    const targetSnapshot = snapshotSkillTarget(env.INPUT_SKILL_DIR || '.');
    args.push(targetSnapshot, '--fail-on', failOn);
    if (env.INPUT_BASELINE_FILE) {
      args.push('--baseline', snapshot(env.INPUT_BASELINE_FILE, 'baseline', /\.json$/));
    }
    if (env.INPUT_SARIF_FILE) {
      const target = fileInWorkspace(env.INPUT_SARIF_FILE, /\.sarif$/, true);
      const tmp = path.join(scratch, 'skill-audit.sarif');
      reports.push({ type: 'sarif', input: env.INPUT_SARIF_FILE, target, tmp });
      args.push('--sarif', tmp);
    }
    if (env.INPUT_PR_COMMENT_FILE) {
      const target = fileInWorkspace(env.INPUT_PR_COMMENT_FILE, /\.md$/, true);
      const tmp = path.join(scratch, 'pr-comment.md');
      reports.push({ type: 'pr-comment', input: env.INPUT_PR_COMMENT_FILE, target, tmp });
      args.push('--pr-comment', tmp);
    }
  } else if (mode === 'audit') {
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
    if (env.INPUT_PR_COMMENT_FILE) {
      const target = fileInWorkspace(env.INPUT_PR_COMMENT_FILE, /\.md$/, true);
      const tmp = path.join(scratch, 'pr-comment.md');
      reports.push({ type: 'pr-comment', input: env.INPUT_PR_COMMENT_FILE, target, tmp, deferred: true });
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
  if (mode === 'audit-skill') {
    const filesScanned = count(report.filesScanned);
    const findings = count(report.findings.length);
    const score = count(report.score);
    requireValid(['A', 'B', 'C', 'D', 'F'].includes(report.grade), 'Invalid risk grade.');
    for (const { type, input, target, tmp } of reports) {
      fs.copyFileSync(tmp, target, fs.constants.COPYFILE_EXCL);
      output(type + '-file', input);
    }
    output('risk-grade', report.grade);
    output('skill-score', score);
    output('total-findings', findings);
    detail = 'Files: ' + filesScanned + ' · Score: ' + score + '/100 (Grade ' + report.grade + ') · Findings: ' + findings;
  } else if (mode === 'audit') {
    const t = report.totals;
    requireValid(report.mode === (live ? 'live' : 'offline') && count(t.serverCount) > 0
      && t.serverCount === report.servers.length, 'No enabled MCP servers found.');
    requireValid(report.servers.every(s => s.status === (live ? 'ok' : 'offline')), 'Incomplete server results.');
    requireValid(['A', 'B', 'C', 'D', 'F'].includes(t.riskGrade), 'Invalid risk grade.');
    const tokens = live ? count(t.staticTokens) : 'unmeasured';
    const findings = count(t.totalFindings);
    for (const { type, input, target, tmp, deferred } of reports) {
      if (deferred && type === 'pr-comment') {
        const auditJsonPath = path.join(scratch, 'audit-report.json');
        fs.writeFileSync(auditJsonPath, result.stdout, 'utf8');
        const prArgs = ['pr-comment', '--input', auditJsonPath, '--out', tmp];
        if (env.INPUT_SARIF_FILE) prArgs.push('--sarif-path', env.INPUT_SARIF_FILE);
        const prRes = spawnSync(process.execPath, [...flags, path.join(action, 'action/cli.mjs'), ...prArgs], {
          cwd: workspace, timeout: 60000, maxBuffer: 8 * 1024 * 1024, encoding: 'utf8',
          env: { PATH: env.PATH, SystemRoot: env.SystemRoot, PATHEXT: env.PATHEXT, HOME: scratch, USERPROFILE: scratch },
        });
        requireValid(prRes.status === 0 && fs.existsSync(tmp), 'Failed to render PR review comment.');
      }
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
