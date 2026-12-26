import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  computeUnifiedDiff,
  inferOriginalConfigPathFromBackup,
  planAndApplyPatches,
  runDoctor,
  runDoctorCommand,
  formatDoctorTerminalReport,
} from '../src/commands/doctor.js';
import { loadMcpConfigFile } from '../src/core/discovery.js';

describe('Auto-Patch Config Doctor (mcptape doctor & mcptape apply)', () => {
  it('scans Claude Code, Cursor, Codex, and Windsurf configs and flags unwrapped stdio & unpinned npx -y', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-doc-'));
    try {
      const homeDir = path.join(tmpRoot, 'home');
      const projectDir = path.join(tmpRoot, 'project');
      fs.mkdirSync(path.join(homeDir, '.cursor'), { recursive: true });
      fs.mkdirSync(path.join(homeDir, '.codex'), { recursive: true });
      fs.mkdirSync(path.join(homeDir, '.codeium', 'windsurf'), { recursive: true });
      fs.mkdirSync(projectDir, { recursive: true });

      // Claude Code project .mcp.json: 1 unpinned npx -y unwrapped, 1 already wrapped
      fs.writeFileSync(
        path.join(projectDir, '.mcp.json'),
        JSON.stringify(
          {
            mcpServers: {
              github: {
                command: 'npx',
                args: ['-y', '@modelcontextprotocol/server-github'],
              },
              already_safe: {
                command: 'mcptape',
                args: [
                  'wrap',
                  '--name',
                  'already_safe',
                  '--compress-tools',
                  '--max-response-tokens',
                  '800',
                  '--',
                  'node',
                  'server.mjs',
                ],
              },
            },
          },
          null,
          2
        )
      );

      // Cursor user mcp.json: pinned package but unwrapped
      fs.writeFileSync(
        path.join(homeDir, '.cursor', 'mcp.json'),
        JSON.stringify(
          {
            mcpServers: {
              postgres: {
                command: 'npx',
                args: ['-y', '@modelcontextprotocol/server-postgres@1.2.3'],
              },
            },
          },
          null,
          2
        )
      );

      // Windsurf mcp_config.json: plaintext remote HTTP + unwrapped node
      fs.writeFileSync(
        path.join(homeDir, '.codeium', 'windsurf', 'mcp_config.json'),
        JSON.stringify(
          {
            mcpServers: {
              remote_http: {
                url: 'http://mcp.insecure.example/sse',
              },
              local_tool: {
                command: 'node',
                args: ['tool.mjs'],
              },
            },
          },
          null,
          2
        )
      );

      // Codex config.toml: unpinned uvx
      fs.writeFileSync(
        path.join(homeDir, '.codex', 'config.toml'),
        `[mcp_servers.sqlite_codex]\ncommand = "uvx"\nargs = ["mcp-server-sqlite"]\n`
      );

      const report = runDoctor({ cwd: projectDir, homeDir });
      expect(report.totals.fileCount).toBe(4);
      expect(report.totals.serverCount).toBe(6);
      expect(report.totals.wrappedCount).toBe(1);
      expect(report.totals.unwrappedCount).toBe(4);
      expect(report.totals.patchableCount).toBe(3); // JSON unwrapped stdio only (excludes Codex TOML & HTTP)
      expect(report.totals.unpinnedCount).toBe(2); // github (npx -y) + sqlite_codex (uvx)

      const gh = report.servers.find((s) => s.name === 'github')!;
      expect(gh.wrapped).toBe(false);
      expect(gh.patchable).toBe(true);
      expect(gh.unpinnedPackage).toEqual({
        runner: 'npx',
        pkg: '@modelcontextprotocol/server-github',
      });
      expect(gh.issues.map((i) => i.code)).toContain('DOC-UNWRAPPED');
      expect(gh.issues.map((i) => i.code)).toContain('DOC-UNPINNED');

      const pg = report.servers.find((s) => s.name === 'postgres')!;
      expect(pg.unpinnedPackage).toBeUndefined();
      expect(pg.issues.map((i) => i.code)).toEqual(['DOC-UNWRAPPED']);

      const safe = report.servers.find((s) => s.name === 'already_safe')!;
      expect(safe.wrapped).toBe(true);
      expect(safe.wrapperFeatures?.compressTools).toBe(true);
      expect(safe.wrapperFeatures?.maxResponseTokens).toBe(800);
      expect(safe.issues).toHaveLength(0);

      const httpSrv = report.servers.find((s) => s.name === 'remote_http')!;
      expect(httpSrv.issues.map((i) => i.code)).toContain('DOC-PLAINTEXT-HTTP');

      const terminal = formatDoctorTerminalReport(report);
      expect(terminal).toContain('mcptape doctor');
      expect(terminal).toContain('github');
      expect(terminal).toContain('mcptape apply --dry-run');
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('previews clean unified diff in --dry-run, writes timestamped .bak in --write, supports --servers & --policy, and restores via --restore <bak>', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-apply-'));
    try {
      const cfgPath = path.join(tmpDir, '.mcp.json');
      const original = `${JSON.stringify(
        {
          mcpServers: {
            github: {
              command: 'npx',
              args: ['-y', '@modelcontextprotocol/server-github'],
            },
            filesystem: {
              command: 'node',
              args: ['fs-server.mjs'],
            },
            remote: {
              url: 'https://mcp.example.com/sse',
            },
          },
        },
        null,
        2
      )}\n`;
      fs.writeFileSync(cfgPath, original, 'utf8');

      // 1. Dry-run preview for selected server only
      const dryRes = planAndApplyPatches({
        configPaths: [cfgPath],
        write: false,
        servers: ['github'],
        compressTools: true,
        maxResponseTokens: 600,
        policyPath: 'mcptape.policy.yaml',
      });

      expect(dryRes.mode).toBe('dry-run');
      expect(dryRes.totalWrapped).toBe(1);
      expect(dryRes.files).toHaveLength(1);
      expect(dryRes.files[0]!.written).toBe(false);
      expect(dryRes.files[0]!.backupPath).toBeUndefined();
      expect(dryRes.files[0]!.wrapped).toEqual(['github']);
      expect(dryRes.files[0]!.skipped).toContain('filesystem (not selected)');
      expect(dryRes.files[0]!.skipped).toContain('remote (non-stdio)');
      expect(dryRes.files[0]!.diff).toContain('--- a/.mcp.json');
      expect(dryRes.files[0]!.diff).toContain('+++ b/.mcp.json');
      expect(dryRes.files[0]!.diff).toContain('+"command": "mcptape"'.replace(/"/g, '"').slice(0, 1));
      expect(dryRes.files[0]!.diff).toContain('--compress-tools');
      expect(dryRes.files[0]!.diff).toContain('--max-response-tokens');
      expect(dryRes.files[0]!.diff).toContain('mcptape.policy.yaml');
      // File on disk must be untouched
      expect(fs.readFileSync(cfgPath, 'utf8')).toBe(original);

      // 2. Write with timestamped .bak backup
      const writeRes = planAndApplyPatches({
        configPaths: [cfgPath],
        write: true,
        servers: ['github'],
        compressTools: true,
        maxResponseTokens: 600,
        policyPath: 'mcptape.policy.yaml',
      });

      expect(writeRes.mode).toBe('write');
      expect(writeRes.totalWrapped).toBe(1);
      const plan = writeRes.files[0]!;
      expect(plan.written).toBe(true);
      expect(plan.backupPath).toBeDefined();
      expect(plan.backupPath!).toMatch(/\.mcp\.json\.\d{8}-\d{6}(?:-\d+)?\.mcptape\.bak$/);
      expect(fs.existsSync(plan.backupPath!)).toBe(true);
      expect(fs.readFileSync(plan.backupPath!, 'utf8')).toBe(original);

      const patchedServers = loadMcpConfigFile(cfgPath);
      const gh = patchedServers.find((s) => s.name === 'github')!;
      expect(gh.command).toBe('mcptape');
      expect(gh.args).toEqual([
        'wrap',
        '--name',
        'github',
        '--compress-tools',
        '--max-response-tokens',
        '600',
        '--policy',
        'mcptape.policy.yaml',
        '--',
        'npx',
        '-y',
        '@modelcontextprotocol/server-github',
      ]);
      // Unselected server remains untouched
      const fsSrv = patchedServers.find((s) => s.name === 'filesystem')!;
      expect(fsSrv.command).toBe('node');
      expect(fsSrv.args).toEqual(['fs-server.mjs']);

      // 3. Re-running apply on github is idempotent (already wrapped)
      const secondRes = planAndApplyPatches({
        configPaths: [cfgPath],
        write: true,
        servers: ['github'],
      });
      expect(secondRes.totalWrapped).toBe(0);
      expect(secondRes.files[0]!.skipped).toContain('github (already wrapped)');

      // 4. Restore from timestamped .bak automatically infers original config path
      expect(inferOriginalConfigPathFromBackup(plan.backupPath!)).toBe(cfgPath);
      const restoreRes = planAndApplyPatches({
        restorePath: plan.backupPath!,
      });
      expect(restoreRes.mode).toBe('restore');
      expect(restoreRes.restored?.configPath).toBe(cfgPath);
      expect(fs.readFileSync(cfgPath, 'utf8')).toBe(original);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('supports strict exit code in doctor and computes unified diffs cleanly', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-doc-strict-'));
    try {
      const cfgPath = path.join(tmpDir, '.mcp.json');
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({ mcpServers: { demo: { command: 'node', args: ['s.mjs'] } } }),
        'utf8'
      );
      const code = runDoctorCommand({ configPaths: [cfgPath], strict: true, json: true });
      expect(code).toBe(1);

      const diff = computeUnifiedDiff('a\nb\nc\n', 'a\nB\nc\n', 'sample.json');
      expect(diff).toContain('-b');
      expect(diff).toContain('+B');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('executes doctor and apply CLI end-to-end via built binary or tsx/dist when built', () => {
    const cliPath = path.resolve(process.cwd(), 'dist', 'cli.js');
    if (!fs.existsSync(cliPath)) return;

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-cli-doc-'));
    try {
      const cfgPath = path.join(tmpDir, '.mcp.json');
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({
          mcpServers: {
            alpha: { command: 'npx', args: ['-y', 'demo-mcp-pkg'] },
          },
        }),
        'utf8'
      );

      const doctorOut = execFileSync(
        process.execPath,
        [cliPath, 'doctor', '--config', cfgPath, '--json'],
        { encoding: 'utf8' }
      );
      const docParsed = JSON.parse(doctorOut) as { totals: { unwrappedCount: number; unpinnedCount: number } };
      expect(docParsed.totals.unwrappedCount).toBe(1);
      expect(docParsed.totals.unpinnedCount).toBe(1);

      const applyOut = execFileSync(
        process.execPath,
        [
          cliPath,
          'apply',
          '--config',
          cfgPath,
          '--write',
          '--max-response-tokens',
          '500',
          '--json',
        ],
        { encoding: 'utf8' }
      );
      const applyParsed = JSON.parse(applyOut) as {
        mode: string;
        totalWrapped: number;
        files: Array<{ backupPath: string }>;
      };
      expect(applyParsed.mode).toBe('write');
      expect(applyParsed.totalWrapped).toBe(1);
      const bak = applyParsed.files[0]!.backupPath;
      expect(fs.existsSync(bak)).toBe(true);

      const restoreOut = execFileSync(
        process.execPath,
        [cliPath, 'apply', '--restore', bak, '--json'],
        { encoding: 'utf8' }
      );
      const restoreParsed = JSON.parse(restoreOut) as {
        mode: string;
        restored: { configPath: string };
      };
      expect(restoreParsed.mode).toBe('restore');
      expect(restoreParsed.restored.configPath).toBe(cfgPath);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('patches Claude Code ~/.claude.json per-project mcpServers and still flags unpinned npx -y inside already-wrapped entries', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-claude-proj-'));
    try {
      const homeDir = path.join(tmpRoot, 'home');
      const projectDir = path.join(tmpRoot, 'workspace', 'my-app');
      fs.mkdirSync(homeDir, { recursive: true });
      fs.mkdirSync(projectDir, { recursive: true });

      const claudeJson = path.join(homeDir, '.claude.json');
      fs.writeFileSync(
        claudeJson,
        JSON.stringify(
          {
            projects: {
              [projectDir]: {
                mcpServers: {
                  linear: {
                    command: 'npx',
                    args: ['-y', '@modelcontextprotocol/server-linear'],
                  },
                },
              },
            },
          },
          null,
          2
        ),
        'utf8'
      );

      // Apply with --write on auto-discovered ~/.claude.json
      const applied = planAndApplyPatches({
        cwd: projectDir,
        homeDir,
        write: true,
        compressTools: true,
        maxResponseTokens: 900,
      });
      expect(applied.totalWrapped).toBe(1);
      expect(applied.files[0]!.backupPath).toBeDefined();

      // Doctor should now see server as wrapped, yet STILL detect the inner unpinned npx -y risk
      const postDoctor = runDoctor({ cwd: projectDir, homeDir });
      const linear = postDoctor.servers.find((s) => s.name === 'linear')!;
      expect(linear.wrapped).toBe(true);
      expect(linear.wrapperFeatures?.compressTools).toBe(true);
      expect(linear.wrapperFeatures?.maxResponseTokens).toBe(900);
      expect(linear.unpinnedPackage).toEqual({
        runner: 'npx',
        pkg: '@modelcontextprotocol/server-linear',
      });
      expect(linear.issues.map((i) => i.code)).toEqual(['DOC-UNPINNED']);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
