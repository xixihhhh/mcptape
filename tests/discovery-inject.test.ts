import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  discoverLocalMcpConfigs,
  loadMcpConfigFile,
  parseCodexTomlMcpServers,
} from '../src/core/discovery.js';
import { runInjectCommand, runRestoreCommand } from '../src/commands/inject.js';

describe('Config Discovery (JSON + Codex TOML) & Inject/Restore', () => {
  it('parses Codex config.toml [mcp_servers.*] entries with env & headers', () => {
    const toml = `
model = "gpt-5"

[mcp_servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github@1.0.0"]
env = { GITHUB_TOKEN = "placeholder" }

[mcp_servers.remote_docs]
url = "https://mcp.example.com/sse"

[mcp_servers.remote_docs.headers]
Authorization = "Bearer xyz"
`;
    const servers = parseCodexTomlMcpServers(toml, '~/.codex/config.toml');
    expect(servers).toHaveLength(2);
    expect(servers[0]).toMatchObject({
      name: 'github',
      transport: 'stdio',
      command: 'npx',
      args: ['-y', '@modelcontextprotocol/server-github@1.0.0'],
      env: { GITHUB_TOKEN: 'placeholder' },
    });
    expect(servers[1]).toMatchObject({
      name: 'remote_docs',
      transport: 'http',
      url: 'https://mcp.example.com/sse',
      headers: { Authorization: 'Bearer xyz' },
    });
  });

  it('discovers configs across Claude Code, Cursor, Codex, and VS Code layouts', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-disc-'));
    try {
      const homeDir = path.join(tmpRoot, 'home');
      const projectDir = path.join(tmpRoot, 'project');
      fs.mkdirSync(path.join(homeDir, '.codex'), { recursive: true });
      fs.mkdirSync(path.join(projectDir, '.vscode'), { recursive: true });

      fs.writeFileSync(
        path.join(projectDir, '.mcp.json'),
        JSON.stringify({ mcpServers: { alpha: { command: 'node', args: ['a.js'] } } })
      );
      fs.writeFileSync(
        path.join(projectDir, '.vscode', 'mcp.json'),
        JSON.stringify({ servers: { beta: { command: 'python', args: ['b.py'] } } })
      );
      fs.writeFileSync(
        path.join(homeDir, '.codex', 'config.toml'),
        `[mcp_servers.gamma]\ncommand = "uvx"\nargs = ["mcp-server-sqlite"]\n`
      );

      const discovered = discoverLocalMcpConfigs(projectDir, homeDir);
      expect(discovered.sources).toHaveLength(3);
      expect(discovered.servers.map((s) => s.name).sort()).toEqual(['alpha', 'beta', 'gamma']);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('defaults inject to --dry-run, creates .mcptape.bak on --apply, and restores cleanly', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-inj-'));
    try {
      const cfgPath = path.join(tmpDir, '.mcp.json');
      const original = JSON.stringify(
        {
          mcpServers: {
            demo: { command: 'node', args: ['server.mjs'] },
            remote: { url: 'https://example.com/mcp' },
          },
        },
        null,
        2
      );
      fs.writeFileSync(cfgPath, original, 'utf8');

      // Dry-run must NOT modify file
      expect(runInjectCommand({ configPath: cfgPath, apply: false, json: true })).toBe(0);
      expect(fs.readFileSync(cfgPath, 'utf8')).toBe(original);
      expect(fs.existsSync(`${cfgPath}.mcptape.bak`)).toBe(false);

      // Apply wraps stdio server and writes backup
      expect(
        runInjectCommand({
          configPath: cfgPath,
          apply: true,
          readOnly: true,
          lockPath: 'mcptape.lock.json',
          json: true,
        })
      ).toBe(0);
      expect(fs.existsSync(`${cfgPath}.mcptape.bak`)).toBe(true);
      const wrappedCfg = loadMcpConfigFile(cfgPath);
      const demo = wrappedCfg.find((s) => s.name === 'demo')!;
      expect(demo.command).toBe('npx');
      expect(demo.args).toContain('wrap');
      expect(demo.args).toContain('--read-only');
      expect(demo.args).toContain('--');
      expect(demo.args).toContain('server.mjs');

      // Restore brings back original and removes .bak
      expect(runRestoreCommand({ configPath: cfgPath, json: true })).toBe(0);
      expect(fs.readFileSync(cfgPath, 'utf8')).toBe(original);
      expect(fs.existsSync(`${cfgPath}.mcptape.bak`)).toBe(false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
