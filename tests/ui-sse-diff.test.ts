import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startUiServer } from '../src/commands/ui.js';
import { TapeWriter } from '../src/core/tape.js';

function createSampleTape(
  filePath: string,
  opts: {
    serverName: string;
    toolDesc: string;
    callTokens: number;
    tokensSaved?: number;
    spilled?: boolean;
  }
) {
  const writer = new TapeWriter({
    filePath,
    serverName: opts.serverName,
    transport: 'stdio',
    updateIndex: false,
  });
  writer.append({ kind: 'session_start', direction: 'meta', meta: { transport: 'stdio' } });
  writer.append({
    kind: 'rpc_request',
    direction: 'client->server',
    id: 1,
    method: 'tools/list',
    payload: { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} },
  });
  writer.append({
    kind: 'rpc_response',
    direction: 'server->client',
    id: 1,
    method: 'tools/list',
    latencyMs: 22,
    estResTokens: 320,
    payload: {
      jsonrpc: '2.0',
      id: 1,
      result: {
        tools: [
          {
            name: 'get_ci_logs',
            description: opts.toolDesc,
            inputSchema: { type: 'object', properties: { run_id: { type: 'number' } }, required: ['run_id'] },
          },
        ],
      },
    },
  });
  writer.append({
    kind: 'rpc_request',
    direction: 'client->server',
    id: 2,
    method: 'tools/call',
    toolName: 'get_ci_logs',
    estReqTokens: 30,
    payload: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'get_ci_logs', arguments: { run_id: 10 } } },
  });
  writer.append({
    kind: 'rpc_response',
    direction: 'server->client',
    id: 2,
    method: 'tools/call',
    toolName: 'get_ci_logs',
    latencyMs: 45,
    estReqTokens: 30,
    estResTokens: opts.callTokens,
    tokensSaved: opts.tokensSaved,
    compression: opts.spilled
      ? {
          kind: 'response_spill',
          beforeTokens: opts.callTokens + (opts.tokensSaved ?? 0),
          afterTokens: opts.callTokens,
          tokensSaved: opts.tokensSaved ?? 0,
          savedPercent: 92.5,
          spillPath: '/tmp/spill-demo.txt',
        }
      : undefined,
    payload: {
      jsonrpc: '2.0',
      id: 2,
      result: { content: [{ type: 'text', text: opts.spilled ? '[mcptape spill] bounded preview' : 'full verbose logs' }] },
    },
  });
  writer.close();
}

describe('Live SSE Streaming & Enhanced 2026 DevTools UI', () => {
  let tmpDir: string;

  beforeAll(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-ui-sse-'));
    createSampleTape(path.join(tmpDir, 'base-github.mcptape.jsonl'), {
      serverName: 'github-raw',
      toolDesc: 'Fetch full workflow logs.',
      callTokens: 5200,
    });
    createSampleTape(path.join(tmpDir, 'head-github.mcptape.jsonl'), {
      serverName: 'github-diet',
      toolDesc: 'Fetch workflow logs (diet compressed).',
      callTokens: 240,
      tokensSaved: 4960,
      spilled: true,
    });
  });

  afterAll(() => {
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('streams `/api/events` SSE connected + live `tapes_updated` push when a new tape lands', async () => {
    const ui = await startUiServer({ targetPath: tmpDir, port: 0, pollIntervalMs: 120, quiet: true });
    try {
      const receivedEvents: string[] = [];
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`Timed out waiting for SSE push. Got: ${receivedEvents.join(' | ')}`)), 5000);
        const req = http.get(`${ui.url}/api/events`, (res) => {
          expect(res.statusCode).toBe(200);
          expect(res.headers['content-type']).toContain('text/event-stream');

          res.setEncoding('utf8');
          let buf = '';
          res.on('data', (chunk: string) => {
            buf += chunk;
            const frames = buf.split('\n\n');
            buf = frames.pop() ?? '';
            for (const f of frames) {
              if (!f.trim() || f.startsWith(':')) continue;
              receivedEvents.push(f);
              if (f.includes('event: connected')) {
                // Trigger a real filesystem tape write
                createSampleTape(path.join(tmpDir, 'live-streamed.mcptape.jsonl'), {
                  serverName: 'live-agent',
                  toolDesc: 'Live streamed tool',
                  callTokens: 120,
                });
              }
              if (f.includes('event: tapes_updated')) {
                clearTimeout(timer);
                req.destroy();
                resolve();
              }
            }
          });
        });
        req.on('error', () => {
          // ignore destroy abort
        });
      });

      const updateFrame = receivedEvents.find((e) => e.includes('event: tapes_updated'))!;
      expect(updateFrame).toBeDefined();
      expect(updateFrame).toContain('live-agent');
    } finally {
      await ui.close();
    }
  });

  it('computes Side-by-Side Tape Diff via `/api/tape-diff` including token deltas and aligned calls', async () => {
    const ui = await startUiServer({ targetPath: tmpDir, port: 0, quiet: true });
    try {
      const res = await fetch(`${ui.url}/api/tape-diff?base=base-github&head=head-github`);
      expect(res.status).toBe(200);
      const data = (await res.json()) as {
        deltas: { runtimeTokens: number; tokensSaved: number };
        schemaDiff: { hasDrift: boolean; items: unknown[] };
        alignedCalls: Array<{ toolName: string; change: string; tokenDelta: number }>;
      };
      expect(data.deltas.runtimeTokens).toBeLessThan(-4000);
      expect(data.deltas.tokensSaved).toBe(4960);
      expect(data.schemaDiff.hasDrift).toBe(true);
      expect(data.alignedCalls).toHaveLength(1);
      expect(data.alignedCalls[0]!.toolName).toBe('get_ci_logs');
      expect(data.alignedCalls[0]!.change).toBe('changed');
      expect(data.alignedCalls[0]!.tokenDelta).toBe(-4960);

      const notFound = await fetch(`${ui.url}/api/tape-diff?base=missing&head=head-github`);
      expect(notFound.status).toBe(404);
    } finally {
      await ui.close();
    }
  });

  it('side-by-side Tape Diff classifies added and removed tool calls accurately', async () => {
    const addedTapePath = path.join(tmpDir, 'extra-call.mcptape.jsonl');
    const w = new TapeWriter({
      filePath: addedTapePath,
      serverName: 'github-extra',
      transport: 'stdio',
      updateIndex: false,
    });
    w.append({ kind: 'session_start', direction: 'meta' });
    w.append({
      kind: 'rpc_response',
      direction: 'server->client',
      id: 1,
      method: 'tools/call',
      toolName: 'list_pull_requests',
      estResTokens: 180,
      latencyMs: 18,
      payload: { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'prs' }] } },
    });
    w.close();

    const ui = await startUiServer({ targetPath: tmpDir, port: 0, quiet: true });
    try {
      const res = await fetch(`${ui.url}/api/tape-diff?base=base-github&head=extra-call`);
      expect(res.status).toBe(200);
      const data = (await res.json()) as {
        alignedCalls: Array<{ toolName: string; change: string }>;
      };
      expect(data.alignedCalls.find((c) => c.toolName === 'get_ci_logs')?.change).toBe('removed');
      expect(data.alignedCalls.find((c) => c.toolName === 'list_pull_requests')?.change).toBe('added');
    } finally {
      await ui.close();
    }
  });

  it('renders 2026 Oscilloscope UI with Live SSE, Search/Filter bar, Token Savings KPI, and Tape Diff (zero forbidden gradients)', async () => {
    const ui = await startUiServer({ targetPath: tmpDir, port: 0, quiet: true });
    try {
      const html = await (await fetch(ui.url)).text();
      expect(html).toContain('LIVE SSE');
      expect(html).toContain('/api/events');
      expect(html).toContain('/api/tape-diff');
      expect(html).toContain('kpiSavingsCard');
      expect(html).toContain('06 · TOKEN SAVINGS');
      expect(html).toContain('fQuery');
      expect(html).toContain('fStatus');
      expect(html).toContain('fMinTok');
      expect(html).toContain('Side-by-Side Calls');
      // Strict visual discipline: pure obsidian & Braun/TE palette, zero linear-gradient/indigo/purple
      expect(html).toContain('#09090B');
      expect(html).toContain('#F7F6F2');
      expect(html).not.toContain('linear-gradient');

      const detail = (await (await fetch(`${ui.url}/api/tapes/head-github`)).json()) as {
        summary: { tokensSaved: number; spillCount: number };
      };
      expect(detail.summary.tokensSaved).toBe(4960);
      expect(detail.summary.spillCount).toBe(1);
    } finally {
      await ui.close();
    }
  });
});
