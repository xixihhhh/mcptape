import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  TapeWriter,
  discoverTapesInTarget,
  readTapeRecords,
  summarizeTape,
} from '../src/core/tape.js';
import { parseSseJsonRpcResponses } from '../src/core/probe.js';
import { renderAuditCardSvg } from '../src/core/svg.js';
import { runAudit } from '../src/commands/audit.js';

describe('Tape JSONL Storage, Index, SSE Parser & SVG Renderer', () => {
  it('writes redacted JSONL tapes, updates index.json atomically, and summarizes metrics', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-store-'));
    try {
      const writer = new TapeWriter({
        tapeDir: tmpDir,
        serverName: 'billing-mcp',
        transport: 'stdio',
        redact: true,
      });

      writer.append({ kind: 'session_start', direction: 'meta', meta: { transport: 'stdio' } });
      writer.append({
        kind: 'rpc_request',
        direction: 'client->server',
        id: 1,
        method: 'tools/call',
        toolName: 'get_invoice',
        estReqTokens: 32,
        payload: {
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'get_invoice', arguments: { api_key: 'sk-proj-secretValue123456789012345' } },
        },
      });
      writer.append({
        kind: 'rpc_response',
        direction: 'server->client',
        id: 1,
        method: 'tools/call',
        toolName: 'get_invoice',
        latencyMs: 44,
        estReqTokens: 32,
        estResTokens: 120,
        payload: { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'paid' }] } },
      });
      writer.close({ exitCode: 0 });

      const records = readTapeRecords(writer.filePath);
      expect(records).toHaveLength(4);
      expect(JSON.stringify(records)).not.toContain('sk-proj-secretValue');
      expect(JSON.stringify(records)).toContain('[REDACTED:API_KEY]');

      const indexPath = path.join(tmpDir, 'index.json');
      expect(fs.existsSync(indexPath)).toBe(true);
      const discovered = discoverTapesInTarget(tmpDir);
      expect(discovered).toHaveLength(1);
      expect(discovered[0]?.serverName).toBe('billing-mcp');
      expect(discovered[0]?.toolCallCount).toBe(1);
      expect(discovered[0]?.p95LatencyMs).toBe(44);

      const summary = summarizeTape(writer.filePath);
      expect(summary.runtimeTokens).toBe(152);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('parses text/event-stream SSE JSON-RPC frames cleanly', () => {
    const sse = [
      'event: message',
      'data: {"jsonrpc":"2.0","id":1,"result":{"tools":[]}}',
      '',
      'event: ping',
      'data: [DONE]',
      '',
    ].join('\n');
    const frames = parseSseJsonRpcResponses(sse);
    expect(frames).toHaveLength(1);
    expect(frames[0]?.id).toBe(1);
  });

  it('runs --offline static audit without spawning servers and renders valid SVG card', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-off-'));
    try {
      const cfgPath = path.join(tmpDir, 'mcp.json');
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({
          mcpServers: {
            unpinned_tool: { command: 'npx', args: ['-y', '@example/mcp-server'] },
            insecure_http: { url: 'http://remote.example.com/mcp' },
          },
        })
      );
      const report = await runAudit({ configPaths: [cfgPath], offline: true });
      expect(report.mode).toBe('offline');
      expect(report.servers).toHaveLength(2);
      expect(report.totals.totalFindings).toBeGreaterThanOrEqual(2);

      const svg = renderAuditCardSvg(report);
      expect(svg).toContain('<?xml version="1.0"');
      expect(svg).toContain('unpinned_tool');
      expect(svg).toContain('insecure_http');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
