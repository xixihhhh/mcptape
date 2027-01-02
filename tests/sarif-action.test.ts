import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runAudit } from '../src/commands/audit.js';
import { renderAuditSarif, type SarifLog } from '../src/core/sarif.js';
import { MCPTAPE_VERSION } from '../src/version.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');

describe('SARIF 2.1.0 Export & Composite GitHub Action', () => {
  let tmpDir: string;

  beforeAll(() => {
    if (!fs.existsSync(CLI_PATH)) {
      execFileSync('npm', ['run', 'build'], { cwd: REPO_ROOT, stdio: 'pipe' });
    }
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-sarif-'));
  });

  afterAll(() => {
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('emits valid SARIF 2.1.0 JSON via `mcptape audit --demo --sarif` compatible with GitHub Code Scanning', () => {
    const sarifOut = path.join(tmpDir, 'security.sarif');
    execFileSync(
      process.execPath,
      [CLI_PATH, 'audit', '--demo', '--json', '--sarif', sarifOut],
      { cwd: REPO_ROOT, encoding: 'utf8' }
    );

    expect(fs.existsSync(sarifOut)).toBe(true);
    const sarif = JSON.parse(fs.readFileSync(sarifOut, 'utf8')) as SarifLog;
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.$schema).toContain('sarif-2.1.0');
    expect(sarif.runs).toHaveLength(1);

    const run = sarif.runs[0]!;
    expect(run.tool.driver.name).toBe('mcptape');
    expect(run.tool.driver.version).toBe(MCPTAPE_VERSION);
    expect(run.tool.driver.rules.length).toBeGreaterThanOrEqual(5);
    expect(run.results.length).toBeGreaterThanOrEqual(7);

    // Every result references a declared rule and has valid fingerprint & POSIX relative URI
    const ruleIds = new Set(run.tool.driver.rules.map((r) => r.id));
    for (const r of run.results) {
      expect(ruleIds.has(r.ruleId)).toBe(true);
      expect(['error', 'warning', 'note']).toContain(r.level);
      expect(r.partialFingerprints.primaryLocationLineHash).toMatch(/^[a-f0-9]{32}$/);
      const uri = r.locations[0]!.physicalLocation.artifactLocation.uri;
      expect(uri.startsWith('/')).toBe(false);
      expect(uri).not.toContain('\\');
    }

    // Check critical rules carry high security-severity CVSS score
    const uniRule = run.tool.driver.rules.find((r) => r.id === 'MTP-UNI-001');
    expect(uniRule).toBeDefined();
    expect(Number(uniRule!.properties['security-severity'])).toBeGreaterThanOrEqual(9.0);
  });

  it('produces a valid empty-results SARIF 2.1.0 document when zero findings exist', async () => {
    const cleanCfg = path.join(tmpDir, 'clean.mcp.json');
    fs.writeFileSync(
      cleanCfg,
      JSON.stringify({
        mcpServers: {
          postgres: {
            command: process.execPath,
            args: [path.join(REPO_ROOT, 'examples', 'demo-mcp-server.mjs'), '--profile', 'postgres'],
          },
        },
      }),
      'utf8'
    );

    const report = await runAudit({ configPaths: [cleanCfg], cwd: tmpDir });
    const sarif = renderAuditSarif(report, tmpDir);
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]!.results).toEqual([]);
    expect(sarif.runs[0]!.tool.driver.rules).toEqual([]);
  });

  it('ships a valid root action.yml composite GitHub Action with audit/audit-skill/diff/verify inputs and outputs', () => {
    const actionPath = path.join(REPO_ROOT, 'action.yml');
    expect(fs.existsSync(actionPath)).toBe(true);
    const raw = fs.readFileSync(actionPath, 'utf8').replace(/\r\n/g, '\n');
    expect(raw).toContain("using: 'composite'");
    expect(raw).toContain('audit, audit-skill, diff, or verify');
    expect(raw).toContain('skill-dir:');
    expect(raw).toContain('fail-on:');
    expect(raw).toContain('sarif-file:');
    expect(raw).toContain('svg-file:');
    expect(raw).toContain('html-file:');
    expect(raw).toContain('lock-file:');
    expect(raw).toContain('tape-file:');
    expect(raw).toContain('static-tokens:');
    expect(raw).toContain('risk-grade:');
    expect(raw).toContain('skill-score:');
    expect(raw).toMatch(/actions\/setup-node@[a-f0-9]{40} # v7\./);
    expect(raw).toMatch(/offline:\n.*\n.*\n    default: 'true'/);
    expect(raw).not.toContain('CMD_PARTS');
  });
});
