import type { FramingMode, JsonRpcMessage } from '../types.js';

export interface ParsedFrame {
  message: JsonRpcMessage;
  rawBytes: number;
  framing: FramingMode;
}

/**
 * Stateful Buffer-based JSON-RPC 2.0 stdio parser.
 * Seamlessly supports BOTH newline-delimited JSON (NDJSON, MCP standard)
 * and Content-Length header framing (LSP-compatible), including split UTF-8 chunks.
 */
export class JsonRpcFrameParser {
  private buffer: Buffer = Buffer.alloc(0);
  private detectedFraming: FramingMode | null = null;
  private readonly onFrame: (frame: ParsedFrame) => void;
  private readonly onMalformed?: (raw: string, err: Error) => void;

  constructor(
    onFrame: (frame: ParsedFrame) => void,
    onMalformed?: (raw: string, err: Error) => void
  ) {
    this.onFrame = onFrame;
    this.onMalformed = onMalformed;
  }

  public get framing(): FramingMode {
    return this.detectedFraming ?? 'ndjson';
  }

  public push(chunk: Buffer | string): void {
    const incoming = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    if (incoming.length === 0) return;
    this.buffer = this.buffer.length === 0 ? incoming : Buffer.concat([this.buffer, incoming]);
    this.drain();
  }

  public flush(): void {
    if (this.buffer.length === 0) return;
    const text = this.buffer.toString('utf8').trim();
    this.buffer = Buffer.alloc(0);
    if (!text) return;
    this.emitJson(text, Buffer.byteLength(text, 'utf8'), this.detectedFraming ?? 'ndjson');
  }

  private drain(): void {
    while (this.buffer.length > 0) {
      // Skip leading CR/LF/whitespace between frames
      let startIdx = 0;
      while (
        startIdx < this.buffer.length &&
        (this.buffer[startIdx] === 0x0a ||
          this.buffer[startIdx] === 0x0d ||
          this.buffer[startIdx] === 0x20 ||
          this.buffer[startIdx] === 0x09)
      ) {
        startIdx++;
      }
      if (startIdx > 0) {
        this.buffer = this.buffer.subarray(startIdx);
        if (this.buffer.length === 0) return;
      }

      // Check for Content-Length header framing (case-insensitive)
      const headPreview = this.buffer.subarray(0, Math.min(this.buffer.length, 32)).toString('ascii');
      if (/^content-length\s*:/i.test(headPreview) || /^content-type\s*:/i.test(headPreview)) {
        const headerEndCrlf = this.buffer.indexOf('\r\n\r\n');
        const headerEndLf = this.buffer.indexOf('\n\n');
        let sepIdx = -1;
        let sepLen = 0;

        if (headerEndCrlf !== -1 && (headerEndLf === -1 || headerEndCrlf < headerEndLf)) {
          sepIdx = headerEndCrlf;
          sepLen = 4;
        } else if (headerEndLf !== -1) {
          sepIdx = headerEndLf;
          sepLen = 2;
        } else {
          // Wait for complete headers
          return;
        }

        const headerText = this.buffer.subarray(0, sepIdx).toString('ascii');
        const match = /content-length\s*:\s*(\d+)/i.exec(headerText);
        if (!match || !match[1]) {
          // Malformed header block; discard up to separator
          this.buffer = this.buffer.subarray(sepIdx + sepLen);
          this.onMalformed?.(headerText, new Error('Missing Content-Length value in header'));
          continue;
        }

        const contentLength = Number.parseInt(match[1], 10);
        const bodyStart = sepIdx + sepLen;
        if (this.buffer.length < bodyStart + contentLength) {
          // Wait for full body
          return;
        }

        const bodyBuf = this.buffer.subarray(bodyStart, bodyStart + contentLength);
        this.buffer = this.buffer.subarray(bodyStart + contentLength);
        this.detectedFraming = 'content-length';
        this.emitJson(bodyBuf.toString('utf8'), bodyBuf.length, 'content-length');
        continue;
      }

      // Otherwise treat as NDJSON (newline-delimited JSON)
      const nlIdx = this.buffer.indexOf(0x0a);
      if (nlIdx === -1) {
        // Wait for newline
        return;
      }

      const lineBuf = this.buffer.subarray(0, nlIdx);
      this.buffer = this.buffer.subarray(nlIdx + 1);
      const line = lineBuf.toString('utf8').trim();
      if (!line) continue;
      this.detectedFraming = this.detectedFraming ?? 'ndjson';
      this.emitJson(line, Buffer.byteLength(line, 'utf8'), 'ndjson');
    }
  }

  private emitJson(raw: string, rawBytes: number, framing: FramingMode): void {
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (Array.isArray(parsed)) {
        // Support JSON-RPC batch arrays gracefully
        for (const item of parsed) {
          if (item && typeof item === 'object') {
            this.onFrame({
              message: item as JsonRpcMessage,
              rawBytes: Buffer.byteLength(JSON.stringify(item), 'utf8'),
              framing,
            });
          }
        }
        return;
      }
      if (parsed && typeof parsed === 'object') {
        this.onFrame({
          message: parsed as JsonRpcMessage,
          rawBytes,
          framing,
        });
      } else {
        this.onMalformed?.(raw, new Error('JSON-RPC payload is not an object'));
      }
    } catch (err) {
      this.onMalformed?.(raw, err instanceof Error ? err : new Error(String(err)));
    }
  }
}

/**
 * Serializes a JSON-RPC message using the target framing mode.
 */
export function serializeJsonRpcFrame(message: unknown, framing: FramingMode = 'ndjson'): Buffer {
  const json = JSON.stringify(message);
  if (framing === 'content-length') {
    const body = Buffer.from(json, 'utf8');
    const header = Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, 'ascii');
    return Buffer.concat([header, body]);
  }
  return Buffer.from(`${json}\n`, 'utf8');
}

export function isJsonRpcRequest(msg: JsonRpcMessage): msg is JsonRpcMessage & { method: string } {
  return typeof (msg as { method?: unknown }).method === 'string';
}

export function isJsonRpcResponse(msg: JsonRpcMessage): boolean {
  return (
    !isJsonRpcRequest(msg) &&
    ('result' in msg || 'error' in msg) &&
    'id' in msg
  );
}
