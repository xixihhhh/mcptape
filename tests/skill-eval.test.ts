import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  evaluateSkillSuite,
  renderSkillEvalMarkdown,
  runSkillEvalFile,
} from '../src/core/skill-eval.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');

describe('Deterministic Skill Trigger & Replay Regression Gate (`eval-skill`)', () => {
  let tmpDir: string;

  beforeAll(() => {
    if (!fs.existsSync(CLI_PATH)) {
      execFileSync('npm', ['run', 'build'], { cwd: REPO_ROOT, stdio: 'pipe' });
    }
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-skill-eval-'));
  });

  afterAll(() => {
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('passes the bundled example suite against skills/mcptape/SKILL.md and trace-demo.jsonl', () => {
    const suitePath = path.join(REPO_ROOT, 'examples', 'skill-eval-suite.json');
    const report = runSkillEvalFile({ suitePath, failUnder: 95 });

    expect(report.passed).toBe(true);
    expect(report.metrics.truePositives).toBe(3);
    expect(report.metrics.trueNegatives).toBe(2);
    expect(report.metrics.falsePositives).toBe(0);
    expect(report.metrics.falseNegatives).toBe(0);
    expect(report.metrics.triggerPrecision).toBe(1);
    expect(report.metrics.triggerRecall).toBe(1);
    expect(report.metrics.sequenceMatchRate).toBe(1);
    expect(report.metrics.forbiddenToolViolations).toBe(0);
    expect(report.metrics.overallScore).toBe(100);

    // Ensure policy-blocked tool in trace-demo.jsonl is tracked separately without false violation
    const firstCase = report.cases[0]!;
    expect(firstCase.actualTools).toEqual(['receipt', 'shipment']);
    expect(firstCase.blockedTools).toEqual(['cancel']);
  });

  it('catches forbidden tool violations, wrong tool ordering, and false trigger regressions', () => {
    const tapePath = path.join(tmpDir, 'regression.mcptape.jsonl');
    const tapeLines = [
      {
        seq: 1,
        kind: 'rpc_request',
        sessionId: 's1',
        serverName: 'ops',
        timestamp: '2027-01-01T00:00:00.000Z',
        direction: 'client->server',
        id: 1,
        method: 'tools/call',
        toolName: 'shipment',
        payload: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'shipment', arguments: {} } },
      },
      {
        seq: 2,
        kind: 'rpc_request',
        sessionId: 's1',
        serverName: 'ops',
        timestamp: '2027-01-01T00:00:01.000Z',
        direction: 'client->server',
        id: 2,
        method: 'tools/call',
        toolName: 'receipt',
        payload: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'receipt', arguments: {} } },
      },
      {
        seq: 3,
        kind: 'rpc_request',
        sessionId: 's1',
        serverName: 'ops',
        timestamp: '2027-01-01T00:00:02.000Z',
        direction: 'client->server',
        id: 3,
        method: 'tools/call',
        toolName: 'delete_all_records',
        payload: {
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'delete_all_records', arguments: {} },
        },
      },
    ];
    fs.writeFileSync(tapePath, tapeLines.map((l) => JSON.stringify(l)).join('\n') + '\n', 'utf8');

    const report = evaluateSkillSuite(
      {
        name: 'regression-fail-suite',
        skillName: 'invoice-helper',
        skillDescription: 'Inspect invoice receipts and export local ledger CSV summaries.',
        skillTriggers: ['invoice', 'receipt', 'ledger'],
        cases: [
          {
            id: 'wrong-order-and-forbidden',
            query: 'Check my invoice receipt and shipment status',
            shouldTrigger: true,
            tape: tapePath,
            expectedTools: ['receipt', 'shipment'],
            ordered: true,
            forbiddenTools: ['delete_*'],
          },
          {
            id: 'false-positive-query',
            query: 'Print my invoice receipt summary',
            shouldTrigger: false,
          },
          {
            id: 'missed-positive-query',
            query: 'Completely unrelated gardening question',
            shouldTrigger: true,
          },
        ],
      },
      { baseDir: tmpDir, failUnder: 80 }
    );

    expect(report.passed).toBe(false);
    expect(report.metrics.forbiddenToolViolations).toBe(1);
    expect(report.metrics.falsePositives).toBe(1);
    expect(report.metrics.falseNegatives).toBe(1);
    expect(report.metrics.triggerPrecision).toBe(0.5);
    expect(report.metrics.triggerRecall).toBe(0.5);
    expect(report.cases[0]!.sequenceMatched).toBe(false);
    expect(report.cases[0]!.forbiddenViolations).toEqual(['delete_all_records']);
    expect(report.metrics.overallScore).toBeLessThan(80);
  });

  it('supports CLI `mcptape eval-skill` with --fail-under gate and text/json/markdown outputs', () => {
    const suitePath = path.join(REPO_ROOT, 'examples', 'skill-eval-suite.json');

    const passRun = spawnSync(
      process.execPath,
      [CLI_PATH, 'eval-skill', suitePath, '--fail-under', '90', '--format', 'json'],
      { encoding: 'utf8' }
    );
    expect(passRun.status).toBe(0);
    const jsonReport = JSON.parse(passRun.stdout);
    expect(jsonReport.passed).toBe(true);
    expect(jsonReport.metrics.overallScore).toBe(100);

    // Build a failing suite for exit code 1 under --fail-under 95
    const failingSuitePath = path.join(tmpDir, 'failing-suite.json');
    fs.writeFileSync(
      failingSuitePath,
      JSON.stringify({
        name: 'low-score-suite',
        skillName: 'mcptape',
        skillDescription: 'Audit MCP configs and replay tapes offline.',
        cases: [
          { id: 'c1', query: 'Audit MCP configs', shouldTrigger: true, observedTools: ['tool_a'], expectedTools: ['tool_a', 'tool_b'] },
          { id: 'c2', query: 'Unrelated travel query', shouldTrigger: true },
        ],
      }),
      'utf8'
    );

    const mdOut = path.join(tmpDir, 'eval.md');
    const failRun = spawnSync(
      process.execPath,
      [CLI_PATH, 'eval-skill', failingSuitePath, '--fail-under', '95', '--format', 'markdown', '-o', mdOut],
      { encoding: 'utf8' }
    );
    expect(failRun.status).toBe(1);
    const md = fs.readFileSync(mdOut, 'utf8');
    expect(md).toContain('# MCPTape SkillEval Report');
    expect(md).toContain('`FAIL`');
    expect(renderSkillEvalMarkdown(jsonReport)).toContain('`PASS`');
  });
});
