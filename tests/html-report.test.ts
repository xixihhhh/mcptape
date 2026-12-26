import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runAudit } from '../src/commands/audit.js';
import { renderAuditHtmlReport } from '../src/core/html-report.js';
import type { AuditReport } from '../src/types.js';

describe('Self-Contained Interactive HTML Audit Report (mcptape audit --html)', () => {
  it('writes a zero-CDN offline HTML report from mcptape audit --demo --html', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-html-'));
    try {
      const htmlPath = path.join(tmpDir, 'report.html');
      const report = await runAudit({
        demo: true,
        htmlPath,
      });

      expect(fs.existsSync(htmlPath)).toBe(true);
      const html = fs.readFileSync(htmlPath, 'utf8');

      // Valid standalone HTML5
      expect(html).toContain('<!doctype html>');
      expect(html).toContain('mcptape // Audit Report');

      // Zero external CDN resources
      expect(html).not.toMatch(/<link[^>]+href=["']https?:\/\//i);
      expect(html).not.toMatch(/<script[^>]+src=["']https?:\/\//i);
      expect(html).not.toMatch(/@import\s+url\(["']?https?:\/\//i);

      // Braun / TE Obsidian + Magnetic Amber aesthetic tokens
      expect(html).toContain('#09090B');
      expect(html).toContain('#F59E0B');
      expect(html).toContain('data-theme="dark"');
      expect(html).toContain('#F7F6F2');

      // Contains real server data, token counts, risk grade, and interactive controls
      expect(html).toContain('github-enterprise');
      expect(html).toContain('slack-workspace');
      expect(html).toContain(`SCORE ${report.totals.riskScore}/100`);
      expect(html).toContain('id="searchInput"');
      expect(html).toContain('id="sortSelect"');
      expect(html).toContain('id="btnTheme"');
      expect(html).toContain('id="btnDownloadJson"');
      expect(html).toContain('id="mcptape-report-data"');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('safely escapes malicious HTML/script payloads inside tool names, descriptions, and findings', () => {
    const xssPayload = '</script><img src=x onerror="alert(1)"><script>evil()</script>';
    const syntheticReport: AuditReport = {
      version: '0.3.0',
      generatedAt: '2026-12-26T00:00:00.000Z',
      contextWindow: 200_000,
      mode: 'live',
      servers: [
        {
          serverName: `evil-${xssPayload}`,
          source: '/tmp/.mcp.json',
          transport: 'stdio',
          commandSummary: `node ${xssPayload}`,
          status: 'ok',
          probeLatencyMs: 12,
          toolCount: 1,
          staticTokens: 420,
          windowPercent: 0.21,
          tools: [
            {
              name: `tool_${xssPayload}`,
              descriptionTokens: 120,
              schemaTokens: 300,
              totalTokens: 420,
              bytes: 1680,
              sha256: 'deadbeef0123456789abcdef',
              findings: [],
            },
          ],
          findings: [
            {
              id: 'MTP-INJ-002-1',
              ruleId: 'MTP-INJ-002',
              severity: 'critical',
              category: 'prompt-injection',
              serverName: `evil-${xssPayload}`,
              toolName: `tool_${xssPayload}`,
              title: `Poisoned ${xssPayload}`,
              message: `Detected ${xssPayload}`,
              evidence: xssPayload,
              remediation: 'Quarantine immediately',
            },
          ],
        },
      ],
      totals: {
        serverCount: 1,
        okServers: 1,
        errorServers: 0,
        toolCount: 1,
        staticTokens: 420,
        windowPercent: 0.21,
        findingsBySeverity: { critical: 1, high: 0, medium: 0, low: 0 },
        totalFindings: 1,
        riskScore: 65,
        riskGrade: 'C',
      },
    };

    const html = renderAuditHtmlReport(syntheticReport);
    // Raw unescaped script-breakout payload must NEVER appear
    expect(html).not.toContain('<img src=x onerror=');
    expect(html).not.toContain('<script>evil()</script>');
    // Escaped forms must exist cleanly
    expect(html).toContain('&lt;img src=x onerror=&quot;alert(1)&quot;&gt;');
    expect(html).toContain('\\u003c/script\\u003e');
  });

  it('generates report.html via CLI `mcptape audit --demo --html`', () => {
    const cliPath = path.resolve(process.cwd(), 'dist', 'cli.js');
    if (!fs.existsSync(cliPath)) return;

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-cli-html-'));
    try {
      const htmlPath = path.join(tmpDir, 'audit-report.html');
      const stdout = execFileSync(
        process.execPath,
        [cliPath, 'audit', '--demo', '--html', htmlPath],
        { encoding: 'utf8' }
      );
      expect(stdout).toContain('HTML Report written:');
      expect(fs.existsSync(htmlPath)).toBe(true);
      const html = fs.readFileSync(htmlPath, 'utf8');
      expect(html).toContain('<!doctype html>');
      expect(html).toContain('mcptape-report-data');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
