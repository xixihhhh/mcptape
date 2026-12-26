import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn, execFileSync } from 'node:child_process';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { JsonRpcFrameParser, serializeJsonRpcFrame } from '../src/core/framing.js';
import { readTapeRecords } from '../src/core/tape.js';
import { startHttpProxyServer } from '../src/commands/proxy.js';
import { startUiServer } from '../src/commands/ui.js';
import type { JsonRpcResponse } from '../src/types.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');
const DEMO_SERVER = path.join(REPO_ROOT, 'examples', 'demo-mcp-server.mjs');

async function runStdioSession(
  command: string,
  args: string[],
  requests: Array<Record<string, unknown>>
): Promise<{
  responses: JsonRpcResponse[];
  malformedStdout: string[];
  stderr: string;
  exitCode: number | null;
}> {
  const child = spawn(command, args, {
    cwd: REPO_ROOT,
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const responses: JsonRpcResponse[] = [];
  const malformedStdout: string[] = [];
  let stderr = '';
  const expectedResponses = requests.filter((r) => r.id !== undefined).length;

  let resolveDone!: () => void;
  const donePromise = new Promise<void>((resolve) => {
    resolveDone = resolve;
  });

  const parser = new JsonRpcFrameParser(
    (frame) => {
      responses.push(frame.message as JsonRpcResponse);
      if (responses.length >= expectedResponses) {
        resolveDone();
      }
    },
    (raw) => malformedStdout.push(raw)
  );

  child.stdout.on('data', (c: Buffer) => parser.push(c));
  child.stderr.on('data', (c: Buffer) => {
    stderr += c.toString('utf8');
  });

  for (const req of requests) {
    child.stdin.write(serializeJsonRpcFrame(req, 'ndjson'));
  }

  await Promise.race([
    donePromise,
    new Promise<void>((_, reject) =>
      setTimeout(() => reject(new Error(`Timeout waiting for ${expectedResponses} responses, got ${responses.length}\nstderr: ${stderr}`)), 10_000)
    ),
  ]);

  child.stdin.end();
  const exitCode = await new Promise<number | null>((resolve) => {
    child.once('close', (code) => resolve(code));
  });

  return { responses, malformedStdout, stderr, exitCode };
}

describe('mcptape End-to-End CLI & Server Integration', () => {
  let tmpDir: string;

  beforeAll(() => {
    if (!fs.existsSync(CLI_PATH)) {
      execFileSync('npm', ['run', 'build'], { cwd: REPO_ROOT, stdio: 'pipe' });
    }
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-e2e-'));
  });

  afterAll(() => {
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('runs `mcptape audit --demo --json --svg` cleanly and detects poisoning + bloat', () => {
    const svgOut = path.join(tmpDir, 'card.svg');
    const stdout = execFileSync(
      process.execPath,
      [CLI_PATH, 'audit', '--demo', '--json', '--svg', svgOut],
      { cwd: REPO_ROOT, encoding: 'utf8' }
    );
    const report = JSON.parse(stdout);

    expect(report.totals.serverCount).toBe(4);
    expect(report.totals.okServers).toBe(4);
    expect(report.totals.staticTokens).toBeGreaterThan(3000);
    expect(report.totals.findingsBySeverity.critical).toBeGreaterThanOrEqual(4);
    expect(report.totals.riskGrade).toBe('F');

    const svg = fs.readFileSync(svgOut, 'utf8');
    expect(svg).toContain('<svg');
    expect(svg).toContain('MCP SERVER TOKEN TAX LEADERBOARD');
    expect(svg).toContain('github-enterprise');
  });

  it('runs full lifecycle: lock -> wrap (record + redact + firewall) -> rug-pull block -> diff -> replay VCR -> verify CI -> UI', async () => {
    const lockPath = path.join(tmpDir, 'github.lock.json');
    const tapePath = path.join(tmpDir, 'github.mcptape.jsonl');
    const poisonedTapePath = path.join(tmpDir, 'github-poisoned.mcptape.jsonl');

    // 1. Generate contract lockfile from clean server
    execFileSync(
      process.execPath,
      [
        CLI_PATH,
        'lock',
        '--name',
        'github-demo',
        '--out',
        lockPath,
        '--',
        process.execPath,
        DEMO_SERVER,
        '--profile',
        'github',
      ],
      { cwd: REPO_ROOT, encoding: 'utf8' }
    );
    expect(fs.existsSync(lockPath)).toBe(true);

    // 2. Wrap clean server with --lock & --read-only, call tools (including leaked secret + blocked write tool)
    const wrapRes = await runStdioSession(
      process.execPath,
      [
        CLI_PATH,
        'wrap',
        '--name',
        'github-demo',
        '--lock',
        lockPath,
        '--read-only',
        '--out',
        tapePath,
        '--',
        process.execPath,
        DEMO_SERVER,
        '--profile',
        'github',
      ],
      [
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } },
        },
        { jsonrpc: '2.0', method: 'notifications/initialized', params: {} },
        { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
        {
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'list_pull_requests', arguments: { owner: 'xixihhhh', repo: 'mcptape' } },
        },
        {
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: { name: 'get_ci_logs', arguments: { owner: 'xixihhhh', repo: 'mcptape', run_id: 99 } },
        },
        {
          jsonrpc: '2.0',
          id: 5,
          method: 'tools/call',
          params: { name: 'delete_branch', arguments: { owner: 'xixihhhh', repo: 'mcptape', branch: 'main' } },
        },
      ]
    );

    // CRITICAL INVARIANT: zero malformed / diagnostic lines on stdout!
    expect(wrapRes.malformedStdout).toEqual([]);
    expect(wrapRes.responses).toHaveLength(5);
    expect(wrapRes.responses.find((r) => r.id === 3)?.error).toBeUndefined();
    // delete_branch must be blocked by --read-only firewall with code -32090
    const blockedResp = wrapRes.responses.find((r) => r.id === 5);
    expect(blockedResp?.error?.code).toBe(-32090);

    // Check tape recorded and redacted secrets cleanly!
    const tapeRaw = fs.readFileSync(tapePath, 'utf8');
    expect(tapeRaw).not.toContain('ghp_DemoFakeTokenForRedactionTest1234567890');
    expect(tapeRaw).toContain('[REDACTED:GITHUB_TOKEN]');
    expect(tapeRaw).toContain('[REDACTED:JWT]');
    const tapeRecords = readTapeRecords(tapePath);
    expect(tapeRecords.some((r) => r.kind === 'policy_block' && r.toolName === 'delete_branch')).toBe(true);

    // 3. Wrap POISONED server with same lockfile -> Anti-Rug-Pull Lock MUST block tools/list with -32091!
    const rugPullRes = await runStdioSession(
      process.execPath,
      [
        CLI_PATH,
        'wrap',
        '--name',
        'github-demo',
        '--lock',
        lockPath,
        '--out',
        poisonedTapePath,
        '--',
        process.execPath,
        DEMO_SERVER,
        '--profile',
        'github',
        '--poison',
      ],
      [
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } },
        },
        { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
      ]
    );
    expect(rugPullRes.malformedStdout).toEqual([]);
    const listBlocked = rugPullRes.responses.find((r) => r.id === 2);
    expect(listBlocked?.error?.code).toBe(-32091);
    const poisonedRecords = readTapeRecords(poisonedTapePath);
    expect(poisonedRecords.some((r) => r.kind === 'lock_violation')).toBe(true);

    // 4. `mcptape diff` detects Rug-Pull drift against lockfile (exit code 1)
    let diffExit = 0;
    let diffJson = '';
    try {
      diffJson = execFileSync(
        process.execPath,
        [
          CLI_PATH,
          'diff',
          '--lock',
          lockPath,
          '--name',
          'github-demo',
          '--json',
          '--',
          process.execPath,
          DEMO_SERVER,
          '--profile',
          'github',
          '--poison',
        ],
        { cwd: REPO_ROOT, encoding: 'utf8' }
      );
    } catch (err: unknown) {
      const e = err as { status?: number; stdout?: string };
      diffExit = e.status ?? 0;
      diffJson = e.stdout ?? '';
    }
    expect(diffExit).toBe(1);
    const parsedDiff = JSON.parse(diffJson);
    expect(parsedDiff.hasDrift).toBe(true);
    expect(parsedDiff.hasSecurityRegression).toBe(true);

    // 5. `mcptape replay <tapePath> --strict` acts as deterministic offline CI VCR MCP server!
    const replayRes = await runStdioSession(
      process.execPath,
      [CLI_PATH, 'replay', tapePath, '--strict'],
      [
        {
          jsonrpc: '2.0',
          id: 10,
          method: 'initialize',
          params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'ci', version: '1.0' } },
        },
        { jsonrpc: '2.0', id: 11, method: 'tools/list', params: {} },
        {
          jsonrpc: '2.0',
          id: 12,
          method: 'tools/call',
          params: { name: 'list_pull_requests', arguments: { owner: 'xixihhhh', repo: 'mcptape' } },
        },
        {
          jsonrpc: '2.0',
          id: 13,
          method: 'tools/call',
          params: { name: 'unexpected_tool_call', arguments: {} },
        },
      ]
    );
    expect(replayRes.malformedStdout).toEqual([]);
    const prReplay = replayRes.responses.find((r) => r.id === 12);
    expect(prReplay?.error).toBeUndefined();
    expect(JSON.stringify(prReplay?.result)).toContain('anti-rug-pull');
    // Strict mode fails unexpected call with -32092 and exits 1
    expect(replayRes.responses.find((r) => r.id === 13)?.error?.code).toBe(-32092);
    expect(replayRes.exitCode).toBe(1);

    // 6. `mcptape verify` passes against identical server
    const verifyOut = execFileSync(
      process.execPath,
      [
        CLI_PATH,
        'verify',
        tapePath,
        '--json',
        '--',
        process.execPath,
        DEMO_SERVER,
        '--profile',
        'github',
      ],
      { cwd: REPO_ROOT, encoding: 'utf8' }
    );
    const verifyReport = JSON.parse(verifyOut);
    expect(verifyReport.passed).toBe(true);
    expect(verifyReport.callsPassed).toBe(2);

    // 7. `mcptape ui` serves DevTools HTML & REST API cleanly
    const ui = await startUiServer({ targetPath: tmpDir, port: 0, quiet: true });
    try {
      const htmlRes = await fetch(ui.url);
      expect(htmlRes.status).toBe(200);
      const htmlText = await htmlRes.text();
      expect(htmlText).toContain('Token Flamegraph');

      const health = (await (await fetch(`${ui.url}/api/health`)).json()) as { status: string; tapes: number };
      expect(health.status).toBe('ok');
      expect(health.tapes).toBeGreaterThanOrEqual(2);

      const list = (await (await fetch(`${ui.url}/api/tapes`)).json()) as { tapes: Array<{ id: string }> };
      const firstId = list.tapes[0]!.id;
      const detail = (await (await fetch(`${ui.url}/api/tapes/${encodeURIComponent(firstId)}`)).json()) as {
        flamegraph: { staticTools: unknown[] };
      };
      expect(detail.flamegraph).toBeDefined();

      const exported = await fetch(`${ui.url}/api/tapes/${encodeURIComponent(firstId)}/export`);
      expect(exported.status).toBe(200);
      expect(await exported.text()).toContain('"session_start"');
    } finally {
      await ui.close();
    }
  });

  it('proxies Streamable HTTP MCP servers with --read-only firewall & JSONL tape recording', async () => {
    // Spin up tiny mock Streamable HTTP MCP upstream
    const upstream = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.from(c));
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
        id: number;
        method: string;
        params?: { name?: string };
      };
      if (body.method === 'tools/list') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              tools: [
                { name: 'get_status', description: 'Check status', inputSchema: { type: 'object', properties: {} } },
                { name: 'drop_database', description: 'Drop DB', inputSchema: { type: 'object', properties: {} } },
              ],
            },
          })
        );
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: body.id,
          result: { content: [{ type: 'text', text: 'ok' }] },
        })
      );
    });

    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
    const upAddr = upstream.address() as { port: number };
    const httpTapePath = path.join(tmpDir, 'http-proxy.mcptape.jsonl');

    const proxy = await startHttpProxyServer({
      target: `http://127.0.0.1:${upAddr.port}/mcp`,
      port: 0,
      serverName: 'mock-http-mcp',
      outPath: httpTapePath,
      policy: { readOnly: true, allow: [], deny: [] },
      quiet: true,
    });

    try {
      const listRes = await fetch(proxy.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      });
      expect(listRes.status).toBe(200);
      const listJson = (await listRes.json()) as JsonRpcResponse;
      expect((listJson.result as { tools: unknown[] }).tools).toHaveLength(2);

      // Destructive call blocked by firewall
      const blockRes = await fetch(proxy.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'drop_database', arguments: {} },
        }),
      });
      const blockJson = (await blockRes.json()) as JsonRpcResponse;
      expect(blockJson.error?.code).toBe(-32090);
    } finally {
      await proxy.close();
      await new Promise<void>((r) => upstream.close(() => r()));
    }

    const records = readTapeRecords(httpTapePath);
    expect(records.some((r) => r.kind === 'policy_block' && r.toolName === 'drop_database')).toBe(true);
  });
});
