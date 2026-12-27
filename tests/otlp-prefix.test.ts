import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { buildLockedServerEntry, diffPrefix, exportOtlp, readTapeRecords } from '../src/index.js';
import type { TapeRecord } from '../src/types.js';

const cli = path.resolve('dist/cli.js');
const tmp = path.resolve('tmp');
fs.mkdirSync(tmp, { recursive: true });
const dir = fs.mkdtempSync(path.join(tmp, 'otlp-'));
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));
const demo = readTapeRecords('examples/trace-demo.jsonl', true);
const prefix = (variant: string) => readTapeRecords(`examples/prefix-${variant}.jsonl`, true);
const call = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });

describe('OTLP JSON v1 trace export', () => {
  it('emits deterministic request and inline firewall spans with OTLP-native field types', () => {
    const result = exportOtlp(demo);
    expect(exportOtlp(demo)).toEqual(result);
    const scope = result.resourceSpans[0]!.scopeSpans[0]!;
    expect(scope.scope.name).toBe('mcptape');
    expect(scope.spans.map(s => s.status.code)).toEqual([1, 1, 2, 2]);
    expect(new Set(scope.spans.map(s => s.traceId)).size).toBe(1);
    expect(new Set(scope.spans.map(s => s.spanId)).size).toBe(4);
    for (const s of scope.spans) {
      expect(s.traceId).toMatch(/^[0-9a-f]{32}$/);
      expect(s.spanId).toMatch(/^[0-9a-f]{16}$/);
      expect(s.kind).toBe(3);
      expect(s.startTimeUnixNano).toMatch(/^\d{19}$/);
      expect(BigInt(s.endTimeUnixNano)).toBeGreaterThanOrEqual(BigInt(s.startTimeUnixNano));
      expect(new Set(s.attributes.map(a => a.key)).size).toBe(s.attributes.length);
      for (const { value } of s.attributes) {
        expect(Object.keys(value)).toHaveLength(1);
        if ('intValue' in value) expect(value.intValue).toMatch(/^-?\d+$/);
      }
    }
    const attributes = (i: number) => Object.fromEntries(scope.spans[i]!.attributes.map(a => [a.key, Object.values(a.value)[0]]));
    expect(attributes(1)).toMatchObject({
      'mcp.server': 'orders', 'mcp.method': 'tools/call', 'gen_ai.tool.name': 'receipt',
      'mcptape.tokens.request': '31', 'mcptape.tokens.before': '22', 'mcptape.tokens.after': '22',
      'mcptape.arguments.summary': '{"ref":"string"}', 'mcptape.duration_ms': '15',
    });
    expect(attributes(2)['rpc.jsonrpc.error_code']).toBe('-32602');
    expect(attributes(3)['mcptape.firewall.decision']).toBe('block');
    expect(JSON.stringify(result)).not.toMatch(/TEST-42|Unknown reference|Denied by policy/);
  });

  it('keeps typed IDs, sessions, out-of-order responses and reused IDs separate', () => {
    const create = (r: TapeRecord, id: number | string, sessionId: string, toolName?: string) =>
      ({ ...r, id, sessionId, toolName });
    const q = demo[2]!, a = demo[3]!;
    const tape = [create(q, 7, 'a', 'numeric'), create(q, '7', 'a', 'string'), create(q, 7, 'b', 'other'),
      create(a, 7, 'b'), create(a, '7', 'a'), create(a, 7, 'a'), create(q, 7, 'a', 'reused'),
      { ...create(a, 7, 'a'), payload: { result: { isError: true } } }];
    const spans = exportOtlp(tape).resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans.map(s => s.name)).toEqual(['tools/call numeric', 'tools/call string', 'tools/call other', 'tools/call reused']);
    expect(spans[2]!.traceId).not.toBe(spans[0]!.traceId);
    expect(spans[3]!.status.code).toBe(2);
  });

  it('keeps sub-ms timestamp precision and avoids a second span for response-size blocks', () => {
    const start = { ...demo[2]!, timestamp: '2026-01-01T00:00:00.012345678Z' };
    const end = { ...demo[6]!, id: start.id, timestamp: '2026-01-01T00:00:00.012345999Z' };
    const spans = exportOtlp([start, end]).resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans.length).toBe(1);
    expect(BigInt(spans[0]!.endTimeUnixNano) - BigInt(spans[0]!.startTimeUnixNano)).toBe(321n);
    expect(() => exportOtlp([start, { ...end, timestamp: 'unknown' }])).toThrow('timestamp');
  });

  it('handles JSON, JSONL, malformed input and prevents overwriting its own input', () => {
    const json = path.join(dir, 'tape.json');
    const out = path.join(dir, 'sub', 'trace.json');
    fs.writeFileSync(json, JSON.stringify({ records: demo }, null, 2));
    expect(call('export', '--format', 'otlp', json, '-o', out).status).toBe(0);
    expect(JSON.parse(fs.readFileSync(out, 'utf8'))).toEqual(exportOtlp(demo));
    expect(call('export', json, '--format', 'otlp', '-o', json).status).not.toBe(0);
    expect(JSON.parse(call('export', 'examples/trace-demo.jsonl', '--format', 'otlp').stdout)).toEqual(exportOtlp(demo));
    fs.writeFileSync(json, JSON.stringify(demo));
    expect(readTapeRecords(json, true)).toEqual(demo);
    fs.writeFileSync(json, JSON.stringify(demo[0]) + '\n{broken');
    expect(call('export', json, '--format', 'otlp').stderr).toContain('line 2');
    expect(readTapeRecords(json)).toEqual([demo[0]]);
  });
});

describe('observed prefix layers', () => {
  it('preserves original wire order while the lock remains order-insensitive', () => {
    const a = prefix('a'), b = prefix('order');
    const lock = (t: TapeRecord[]) => buildLockedServerEntry('local', t[1]!.wireTools!).tools;
    expect(lock(a)).toEqual(lock(b));
    expect(diffPrefix(a, b).first).toMatchObject({ layer: 'wire-tools', index: 0, snapshotIndex: 0, kind: 'order' });
    expect(diffPrefix(a, a).status).toBe('equal-observed');
    expect(diffPrefix([], []).status).toBe('unavailable');
    expect(diffPrefix(a, b).billing.usdDelta).toBeNull();
    expect(a[1]!.wireTools![0]!.name).toBe('shipment');
  });

  it('finds rendered trailing newlines and template drift without printing prompt contents', () => {
    const a = prefix('a'), b = prefix('newline');
    expect(diffPrefix(a, b).first).toMatchObject({ layer: 'rendered', index: 1, kind: 'newline', byteOffset: 10 });
    b[0]!.meta = { prefix: { template: ['Orders v2'] } };
    expect(diffPrefix(a, b).first).toMatchObject({ layer: 'template', index: 0, byteOffset: 8 });
    a[0]!.meta = { template: ['密文\r\n'] };
    b[0]!.meta = { template: ['密文\n'] };
    expect(diffPrefix(a, b).first).toMatchObject({ kind: 'newline', byteOffset: 6 });
    const result = call('diff-prefix', 'examples/prefix-a.jsonl', 'examples/prefix-newline.jsonl');
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('无账单证据，不估算美元差异');
    expect(result.stdout).not.toMatch(/Get order|\$\d/);
    expect(result.stdout).toContain('block[1]');
  });

  it('compares subsequent snapshots, client order and nested declarations without inventing missing layers', () => {
    const [meta, rec] = prefix('a');
    const other = structuredClone(rec!);
    other.wireTools![1]!.description = 'Get receipt.';
    const diff = diffPrefix([rec!, rec!], [rec!, other]);
    expect(diff.first).toMatchObject({ snapshotIndex: 1, index: 1, field: 'description', kind: 'newline' });
    const changed = structuredClone(meta!);
    changed.meta = { prefix: { clientTools: [{ name: 'receipt' }, { name: 'shipment' }] } };
    expect(diffPrefix([meta!], [changed]).first?.layer).toBe('client-tools');
    const legacy = { ...rec!, wireTools: undefined };
    expect(diffPrefix([legacy], [rec!]).layers[0]!.status).toBe('unavailable');
    expect(diffPrefix([legacy], [rec!]).layers[1]!.status).toBe('equal');
  });
});
