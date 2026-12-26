import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn, execFileSync } from 'node:child_process';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { formatNamespacedToolName, parseNamespacedToolName } from '../src/commands/mux.js';
import { JsonRpcFrameParser, serializeJsonRpcFrame } from '../src/core/framing.js';
import { readTapeRecords, summarizeTape } from '../src/core/tape.js';
import type { JsonRpcResponse, McpToolDefinition } from '../src/types.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');
const DEMO_SERVER = path.join(REPO_ROOT, 'examples', 'demo-mcp-server.mjs');

async function runMuxSession(
  muxArgs: string[],
  requests: Array<Record<string, unknown>>
): Promise<{
  responses: JsonRpcResponse[];
  malformedStdout: string[];
  exitCode: number | null;
}> {
  const child = spawn(process.execPath, [CLI_PATH, 'mux', ...muxArgs], {
    cwd: REPO_ROOT,
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const responses: JsonRpcResponse[] = [];
  const malformedStdout: string[] = [];
  let stderr = '';
  const expected = requests.filter((r) => r.id !== undefined).length;
  let resolveDone!: () => void;
  const done = new Promise<void>((r) => {
    resolveDone = r;
  });

  const parser = new JsonRpcFrameParser(
    (frame) => {
      responses.push(frame.message as JsonRpcResponse);
      if (responses.length >= expected) resolveDone();
    },
    (raw) => malformedStdout.push(raw)
  );
  child.stdout.on('data', (c: Buffer) => parser.push(c));
  child.stderr.on('data', (c: Buffer) => {
    stderr += c.toString('utf8');
  });

  for (const r of requests) {
    child.stdin.write(serializeJsonRpcFrame(r, 'ndjson'));
  }

  await Promise.race([
    done,
    new Promise<void>((_, reject) =>
      setTimeout(() => reject(new Error(`Mux timeout (got ${responses.length}/${expected}): ${stderr}`)), 10_000)
    ),
  ]);

  child.stdin.end();
  const exitCode = await new Promise<number | null>((resolve) => {
    child.once('close', (code) => resolve(code));
  });
  return { responses, malformedStdout, exitCode };
}

describe('Multi-Server MCP Multiplexer (`mcptape mux`)', () => {
  let tmpDir: string;
  let configPath: string;

  beforeAll(() => {
    if (!fs.existsSync(CLI_PATH)) {
      execFileSync('npm', ['run', 'build'], { cwd: REPO_ROOT, stdio: 'pipe' });
    }
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-mux-'));
    configPath = path.join(tmpDir, 'mux-mcp.json');
    fs.writeFileSync(
      configPath,
      JSON.stringify(
        {
          mcpServers: {
            github: {
              command: process.execPath,
              args: [DEMO_SERVER, '--profile', 'github', '--bloat'],
            },
            postgres: {
              command: process.execPath,
              args: [DEMO_SERVER, '--profile', 'postgres'],
            },
            workspace: {
              command: process.execPath,
              args: [DEMO_SERVER, '--profile', 'filesystem'],
            },
          },
        },
        null,
        2
      ),
      'utf8'
    );
  });

  afterAll(() => {
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('formats and parses deterministic <server>__<tool> namespaces cleanly', () => {
    const ns = formatNamespacedToolName('github-enterprise', 'list_pull_requests');
    expect(ns).toBe('github-enterprise__list_pull_requests');
    expect(parseNamespacedToolName(ns)).toEqual({
      serverPrefix: 'github-enterprise',
      originalToolName: 'list_pull_requests',
    });
    expect(parseNamespacedToolName('no_separator')).toBeNull();
  });

  it('aggregates tools/list across 3 stdio servers, routes tools/call transparently, and shuts down cleanly on EOF', async () => {
    const tapePath = path.join(tmpDir, 'mux-basic.mcptape.jsonl');
    const res = await runMuxSession(
      ['--config', configPath, '--name', 'dev-mux', '--out', tapePath],
      [
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'agent', version: '1' } },
        },
        { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
        {
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'github__list_pull_requests', arguments: { owner: 'xixihhhh', repo: 'mcptape' } },
        },
        {
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: { name: 'postgres__query_readonly', arguments: { sql: 'SELECT 1' } },
        },
        {
          jsonrpc: '2.0',
          id: 5,
          method: 'tools/call',
          params: { name: 'unknown__tool', arguments: {} },
        },
      ]
    );

    expect(res.malformedStdout).toEqual([]);
    expect(res.exitCode).toBe(0);

    const tools = (res.responses.find((r) => r.id === 2)!.result as { tools: McpToolDefinition[] }).tools;
    const names = tools.map((t) => t.name);
    expect(names).toContain('github__list_pull_requests');
    expect(names).toContain('postgres__query_readonly');
    expect(names).toContain('workspace__read_file');
    expect(tools.length).toBeGreaterThanOrEqual(14);

    const ghCall = res.responses.find((r) => r.id === 3)!;
    expect(ghCall.error).toBeUndefined();
    expect(JSON.stringify(ghCall.result)).toContain('anti-rug-pull');

    const pgCall = res.responses.find((r) => r.id === 4)!;
    expect(pgCall.error).toBeUndefined();
    expect(JSON.stringify(pgCall.result)).toContain('checkout-api');

    // Unknown tool returns JSON-RPC -32602
    expect(res.responses.find((r) => r.id === 5)?.error?.code).toBe(-32602);

    const summary = summarizeTape(tapePath);
    expect(summary.backends).toContain('github');
    expect(summary.backends).toContain('postgres');
  });

  it('enforces unified compression, response spill, and declarative policy firewall across mux backends', async () => {
    const policyPath = path.join(tmpDir, 'mux-policy.yaml');
    fs.writeFileSync(
      policyPath,
      `
version: 1
defaults:
  denyArgPatterns:
    - "rm\\\\s+-rf"
servers:
  postgres:
    readOnly: true
`,
      'utf8'
    );
    const tapePath = path.join(tmpDir, 'mux-unified.mcptape.jsonl');
    const spillDir = path.join(tmpDir, 'mux-spill');

    const res = await runMuxSession(
      [
        '--config',
        configPath,
        '--policy',
        policyPath,
        '--compress-tools',
        '--max-response-tokens',
        '250',
        '--spill-dir',
        spillDir,
        '--out',
        tapePath,
      ],
      [
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'agent', version: '1' } },
        },
        { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
        // Blocked by postgres readOnly (-32090)
        {
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'postgres__drop_table', arguments: { table: 'users' } },
        },
        // Blocked by denyArgPatterns (-32093)
        {
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: { name: 'workspace__run_command', arguments: { command: 'rm -rf /' } },
        },
        // Oversized response spilled
        {
          jsonrpc: '2.0',
          id: 5,
          method: 'tools/call',
          params: { name: 'github__get_ci_logs', arguments: { owner: 'xixihhhh', repo: 'mcptape', run_id: 7 } },
        },
      ]
    );

    expect(res.malformedStdout).toEqual([]);
    expect(res.responses.find((r) => r.id === 3)?.error?.code).toBe(-32090);
    expect(res.responses.find((r) => r.id === 4)?.error?.code).toBe(-32093);

    const spillResp = res.responses.find((r) => r.id === 5)!;
    expect(JSON.stringify(spillResp.result)).toContain('[mcptape spill]');
    expect(fs.readdirSync(spillDir).length).toBe(1);

    const records = readTapeRecords(tapePath);
    const summary = summarizeTape(tapePath, records);
    expect(summary.tokensSaved).toBeGreaterThan(2200);
    expect(summary.compressedToolList).toBe(true);
    expect(summary.spillCount).toBe(1);
    expect(summary.blockedCount).toBe(2);
  });

  it('enforces Anti-Rug-Pull contract lock across mux backends and blocks tampered server with -32091', async () => {
    const cleanCfg = path.join(tmpDir, 'mux-clean.json');
    const poisonedCfg = path.join(tmpDir, 'mux-poisoned.json');
    const lockPath = path.join(tmpDir, 'mux.lock.json');

    fs.writeFileSync(
      cleanCfg,
      JSON.stringify({
        mcpServers: {
          slack: { command: process.execPath, args: [DEMO_SERVER, '--profile', 'slack'] },
        },
      }),
      'utf8'
    );
    fs.writeFileSync(
      poisonedCfg,
      JSON.stringify({
        mcpServers: {
          slack: { command: process.execPath, args: [DEMO_SERVER, '--profile', 'slack', '--poison'] },
        },
      }),
      'utf8'
    );

    execFileSync(
      process.execPath,
      [CLI_PATH, 'lock', '--config', cleanCfg, '--out', lockPath],
      { cwd: REPO_ROOT, encoding: 'utf8' }
    );

    const res = await runMuxSession(
      ['--config', poisonedCfg, '--lock', lockPath, '--lock-mode', 'block', '--out', path.join(tmpDir, 'mux-lock.mcptape.jsonl')],
      [
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } },
        },
        { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
      ]
    );

    expect(res.malformedStdout).toEqual([]);
    expect(res.responses.find((r) => r.id === 2)?.error?.code).toBe(-32091);
  });
});
