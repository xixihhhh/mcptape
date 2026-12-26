import { describe, expect, it } from 'vitest';
import {
  JsonRpcFrameParser,
  isJsonRpcRequest,
  isJsonRpcResponse,
  serializeJsonRpcFrame,
} from '../src/core/framing.js';
import type { JsonRpcMessage } from '../src/types.js';

describe('JsonRpcFrameParser & Serializer', () => {
  it('parses chunked NDJSON frames including multibyte UTF-8 characters', () => {
    const frames: JsonRpcMessage[] = [];
    const parser = new JsonRpcFrameParser((f) => frames.push(f.message));

    const msg1 = { jsonrpc: '2.0' as const, id: 1, method: 'tools/list', params: { note: '你好🚀' } };
    const msg2 = { jsonrpc: '2.0' as const, id: 2, result: { ok: true } };
    const combined = Buffer.concat([
      serializeJsonRpcFrame(msg1, 'ndjson'),
      serializeJsonRpcFrame(msg2, 'ndjson'),
    ]);

    // Feed 5 bytes at a time to verify split UTF-8 and split JSON lines
    for (let i = 0; i < combined.length; i += 5) {
      parser.push(combined.subarray(i, i + 5));
    }

    expect(frames).toHaveLength(2);
    expect(parser.framing).toBe('ndjson');
    expect(isJsonRpcRequest(frames[0]!)).toBe(true);
    expect(isJsonRpcResponse(frames[1]!)).toBe(true);
    expect((frames[0] as { params: { note: string } }).params.note).toBe('你好🚀');
  });

  it('parses Content-Length framed messages split across chunks', () => {
    const frames: JsonRpcMessage[] = [];
    const parser = new JsonRpcFrameParser((f) => frames.push(f.message));

    const msg = {
      jsonrpc: '2.0' as const,
      id: 'req-42',
      method: 'tools/call',
      params: { name: 'search', arguments: { q: '中文测试' } },
    };
    const encoded = serializeJsonRpcFrame(msg, 'content-length');
    expect(encoded.toString('utf8')).toContain('Content-Length:');

    // Split right in the middle of headers and body
    parser.push(encoded.subarray(0, 10));
    parser.push(encoded.subarray(10, 35));
    parser.push(encoded.subarray(35));

    expect(frames).toHaveLength(1);
    expect(parser.framing).toBe('content-length');
    expect((frames[0] as { id: string }).id).toBe('req-42');
  });

  it('handles malformed lines without crashing and recovers on subsequent valid frames', () => {
    const frames: JsonRpcMessage[] = [];
    const malformed: string[] = [];
    const parser = new JsonRpcFrameParser(
      (f) => frames.push(f.message),
      (raw) => malformed.push(raw)
    );

    parser.push('not json at all\n{"jsonrpc":"2.0","id":7,"result":{"ok":true}}\n');

    expect(malformed).toEqual(['not json at all']);
    expect(frames).toHaveLength(1);
    expect((frames[0] as { id: number }).id).toBe(7);
  });
});
