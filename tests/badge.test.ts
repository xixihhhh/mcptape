import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { renderSkillBadgeSvg } from '../src/core/badge.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');

describe('SkillGate SVG Badge Generator (`mcptape badge`)', () => {
  let tmpDir: string;

  beforeAll(() => {
    if (!fs.existsSync(CLI_PATH)) {
      execFileSync('npm', ['run', 'build'], { cwd: REPO_ROOT, stdio: 'pipe' });
    }
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-badge-test-'));
  });

  afterAll(() => {
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('renders crisp XML-safe SVG badges in flat and instrument styles across grades', () => {
    const cleanSvg = renderSkillBadgeSvg({ score: 100, grade: 'A', passed: true });
    expect(cleanSvg).toContain('<svg');
    expect(cleanSvg).toContain('SkillGate');
    expect(cleanSvg).toContain('A · 100/100');
    expect(cleanSvg).toContain('#16A34A');

    const failSvg = renderSkillBadgeSvg(
      { score: 0, grade: 'F', passed: false },
      { label: 'Audit <Gate>', style: 'instrument' }
    );
    expect(failSvg).toContain('Audit &lt;Gate&gt;');
    expect(failSvg).toContain('F · 0/100');
    expect(failSvg).toContain('#DC2626');
  });

  it('runs `mcptape badge <dir> --out <badge.svg>` on clean skills and adversarial benchmarks', () => {
    const cleanOut = path.join(tmpDir, 'clean.svg');
    const cleanRun = spawnSync(
      process.execPath,
      [CLI_PATH, 'badge', path.join(REPO_ROOT, 'skills', 'mcptape'), '--out', cleanOut],
      { encoding: 'utf8' }
    );
    expect(cleanRun.status).toBe(0);
    const cleanSvg = fs.readFileSync(cleanOut, 'utf8');
    expect(cleanSvg).toContain('<svg');
    expect(cleanSvg).toContain('SkillGate');
    expect(cleanSvg).toContain('A · 100/100');

    const evilOut = path.join(tmpDir, 'trojan.svg');
    const evilRun = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        'badge',
        path.join(REPO_ROOT, 'examples', 'benchmarks', 'trojan-source-skill'),
        '--out',
        evilOut,
        '--style',
        'instrument',
      ],
      { encoding: 'utf8' }
    );
    expect(evilRun.status).toBe(0);
    const evilSvg = fs.readFileSync(evilOut, 'utf8');
    expect(evilSvg).toContain('F · 0/100');
    expect(evilSvg).toContain('#DC2626');

    // Verify stdout mode without --out
    const stdoutRun = spawnSync(
      process.execPath,
      [CLI_PATH, 'badge', path.join(REPO_ROOT, 'skills', 'mcptape')],
      { encoding: 'utf8' }
    );
    expect(stdoutRun.status).toBe(0);
    expect(stdoutRun.stdout).toContain('<svg');
    expect(stdoutRun.stdout).toContain('A · 100/100');
  });
});
