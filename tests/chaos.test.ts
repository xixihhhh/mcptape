import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn, execFileSync } from 'node:child_process';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  CHAOS_ERROR_CODE,
  ChaosEngine,
  parseChaosDelayRange,
  parseChaosErrorRate,
} from '../src/core/chaos.js';
import { JsonRpcFrameParser, serializeJsonRpcFrame } from '../src/core/framing.js';
import { readTapeRecords, TapeWriter } from '../src/core/tape.js';
import type { JsonRpcResponse } from '../src/types.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');
const DEMO_SERVER = path.join(REPO_ROOT, 'examples', 'demo-mcp-server.mjs');

async function sendRpc(
  cmdArgs: string[],
  requests: Array<Record<string, unknown>>
): Promise<{ responses: JsonRpcResponse[]; elapsedMs: number }> {
  const t0 = Date.now();
  const child = spawn(process.execPath, [CLI_PATH, ...cmdArgs], {
    cwd: REPO_ROOT,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const responses: JsonRpcResponse[] = [];
  const expected = requests.filter((r) => r.id !== undefined).length;
  let resolveDone!: () => void;
  const done = new Promise<void>((r) => {
    resolveDone = r;
  });
  const parser = new JsonRpcFrameParser((f) => {
    responses.push(f.message as JsonRpcResponse);
    if (responses.length >= expected) resolveDone();
  });
  child.stdout.on('data', (c: Buffer) => parser.push(c));
  for (const r of requests) child.stdin.write(serializeJsonRpcFrame(r));
  await done;
  child.stdin.end();
  await new Promise<void>((r) => child.once('close', () => r()));
  return { responses, elapsedMs: Date.now() - t0 };
}

describe('Chaos & Resilience Proxy Engine', () => {
  let tmpDir: string;

  beforeAll(() => {
    if (!fs.existsSync(CLI_PATH)) {
      execFileSync('npm', ['run', 'build'], { cwd: REPO_ROOT, stdio: 'pipe' });
    }
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcptape-chaos-'));
  });

  afterAll(() => {
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('parses delay ranges and error rates and rejects invalid inputs', () => {
    expect(parseChaosDelayRange('50-250')).toEqual({ minDelayMs: 50, maxDelayMs: 250 });
    expect(parseChaosDelayRange('120')).toEqual({ minDelayMs: 120, maxDelayMs: 120 });
    expect(() => parseChaosDelayRange('300-100')).toThrow();
    expect(() => parseChaosDelayRange('abc')).toThrow();

    expect(parseChaosErrorRate('0.35')).toBe(0.35);
    expect(() => parseChaosErrorRate('1.5')).toThrow();
    expect(() => parseChaosErrorRate('-0.1')).toThrow();
  });

  it('produces 100% deterministic delay & error sequences when seeded', () => {
    const a = new ChaosEngine({ minDelayMs: 10, maxDelayMs: 100, errorRate: 0.4, seed: 1337 });
    const b = new ChaosEngine({ minDelayMs: 10, maxDelayMs: 100, errorRate: 0.4, seed: 1337 });

    const seqA = Array.from({ length: 20 }, () => a.nextDecision());
    const seqB = Array.from({ length: 20 }, () => b.nextDecision());
    expect(seqA).toEqual(seqB);

    for (const d of seqA) {
      expect(d.delayMs).toBeGreaterThanOrEqual(10);
      expect(d.delayMs).toBeLessThanOrEqual(100);
    }
    const errCount = seqA.filter((d) => d.injectError).length;
    expect(errCount).toBeGreaterThan(0);
    expect(errCount).toBeLessThan(20);
  });

  it('E2E: mcptape wrap injects deterministic chaos errors (-32096) & delays and records them to tape', async () => {
    const tapePath = path.join(tmpDir, 'chaos-wrap.mcptape.jsonl');
    const { responses, elapsedMs } = await sendRpc(
      [
        'wrap',
        '--name',
        'chaos-gh',
        '--chaos-delay-ms',
        '25-40',
        '--chaos-error-rate',
        '1',
        '--chaos-seed',
        '42',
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
          params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } },
        },
        {
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'get_issue', arguments: { owner: 'x', repo: 'y', issue_number: 1 } },
        },
      ]
    );

    expect(elapsedMs).toBeGreaterThanOrEqual(20);
    expect(responses.find((r) => r.id === 1)?.error).toBeUndefined();
    const chaosResp = responses.find((r) => r.id === 2)!;
    expect(chaosResp.error?.code).toBe(CHAOS_ERROR_CODE);
    expect(chaosResp.error?.message).toContain('[mcptape chaos]');

    const records = readTapeRecords(tapePath);
    const chaosRec = records.find((r) => r.chaosInjected);
    expect(chaosRec?.chaosInjected?.type).toBe('error');
    expect(chaosRec?.chaosInjected?.errorCode).toBe(CHAOS_ERROR_CODE);
  });

  it('E2E: mcptape wrap with delay-only chaos forwards response successfully and records chaos delay metadata', async () => {
    const tapePath = path.join(tmpDir, 'chaos-delay-only.mcptape.jsonl');
    const { responses, elapsedMs } = await sendRpc(
      [
        'wrap',
        '--name',
        'chaos-delay',
        '--chaos-delay-ms',
        '30-45',
        '--chaos-error-rate',
        '0',
        '--chaos-seed',
        '11',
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
          method: 'tools/call',
          params: { name: 'get_issue', arguments: { owner: 'x', repo: 'y', issue_number: 5 } },
        },
      ]
    );

    expect(elapsedMs).toBeGreaterThanOrEqual(25);
    const res = responses.find((r) => r.id === 1)!;
    expect(res.error).toBeUndefined();
    const rec = readTapeRecords(tapePath).find((r) => r.kind === 'rpc_response' && r.toolName === 'get_issue');
    expect(rec?.chaosInjected?.type).toBe('delay');
    expect(rec?.chaosInjected?.delayMs).toBeGreaterThanOrEqual(30);
  });

  it('E2E: mcptape replay reproduces deterministic chaos faults identically across runs with --chaos-seed', async () => {
    const tapePath = path.join(tmpDir, 'base-replay.mcptape.jsonl');
    const writer = new TapeWriter({
      filePath: tapePath,
      serverName: 'replay-chaos-test',
      transport: 'stdio',
      updateIndex: false,
    });
    writer.append({ kind: 'session_start', direction: 'meta' });
    writer.append({
      kind: 'rpc_request',
      direction: 'client->server',
      id: 1,
      method: 'tools/call',
      toolName: 'ping_tool',
      payload: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'ping_tool', arguments: {} } },
    });
    writer.append({
      kind: 'rpc_response',
      direction: 'server->client',
      id: 1,
      method: 'tools/call',
      toolName: 'ping_tool',
      payload: { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'pong' }] } },
    });
    writer.close();

    const batch = Array.from({ length: 6 }, (_, i) => ({
      jsonrpc: '2.0',
      id: i + 1,
      method: 'tools/call',
      params: { name: 'ping_tool', arguments: {} },
    }));

    const run1 = await sendRpc(
      ['replay', tapePath, '--chaos-delay-ms', '5-10', '--chaos-error-rate', '0.5', '--chaos-seed', '999'],
      batch
    );
    const run2 = await sendRpc(
      ['replay', tapePath, '--chaos-delay-ms', '5-10', '--chaos-error-rate', '0.5', '--chaos-seed', '999'],
      batch
    );

    const byId = (resps: JsonRpcResponse[]) =>
      [...resps]
        .sort((a, b) => Number(a.id) - Number(b.id))
        .map((r) => (r.error ? r.error.code : 'ok'));
    const status1 = byId(run1.responses);
    const status2 = byId(run2.responses);
    expect(status1).toEqual(status2);
    expect(status1).toContain(CHAOS_ERROR_CODE);
    expect(status1).toContain('ok');
  });
});
