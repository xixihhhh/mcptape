import type {
  JsonRpcMessage,
  JsonRpcResponse,
  McpServerConfig,
  McpToolDefinition,
} from '../types.js';
import { JsonRpcFrameParser, serializeJsonRpcFrame } from './framing.js';
import { spawnMcpChild, terminateChildGracefully } from '../utils/process.js';
import { MCPTAPE_VERSION } from '../version.js';

export interface ProbeResult {
  status: 'ok' | 'error' | 'timeout';
  error?: string;
  protocolVersion?: string;
  serverInfo?: { name?: string; version?: string };
  tools: McpToolDefinition[];
  latencyMs: number;
  stderrLines: string[];
}

export interface ProbeOptions {
  timeoutMs?: number;
}

const CLIENT_INFO = { name: 'mcptape', version: MCPTAPE_VERSION };
const PROTOCOL_VERSION = '2025-03-26';

/**
 * Safely performs read-only MCP `initialize` + `notifications/initialized` + `tools/list`
 * against a stdio MCP server, with strict timeout and guaranteed child cleanup.
 */
export async function probeStdioServer(
  config: McpServerConfig,
  opts: ProbeOptions = {}
): Promise<ProbeResult> {
  const timeoutMs = opts.timeoutMs ?? 8000;
  const startedAt = Date.now();
  const stderrLines: string[] = [];

  if (!config.command) {
    return {
      status: 'error',
      error: 'Missing command in stdio MCP config',
      tools: [],
      latencyMs: 0,
      stderrLines,
    };
  }

  let child;
  try {
    child = spawnMcpChild({
      command: config.command,
      args: config.args,
      env: config.env,
      cwd: config.cwd,
    });
  } catch (err) {
    return {
      status: 'error',
      error: err instanceof Error ? err.message : String(err),
      tools: [],
      latencyMs: Date.now() - startedAt,
      stderrLines,
    };
  }

  let nextId = 1;
  const pending = new Map<
    number,
    { resolve: (res: JsonRpcResponse) => void; reject: (err: Error) => void }
  >();
  let framing: 'ndjson' | 'content-length' = 'ndjson';

  const parser = new JsonRpcFrameParser((frame) => {
    framing = frame.framing;
    const msg = frame.message as JsonRpcResponse;
    if ('id' in msg && typeof msg.id === 'number' && pending.has(msg.id)) {
      const waiter = pending.get(msg.id)!;
      pending.delete(msg.id);
      waiter.resolve(msg);
    }
  });

  child.stdout?.on('data', (chunk: Buffer) => {
    parser.push(chunk);
  });

  child.stderr?.on('data', (chunk: Buffer) => {
    const lines = chunk
      .toString('utf8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    stderrLines.push(...lines);
  });

  let exitError: Error | null = null;
  child.once('error', (err) => {
    exitError = err;
    for (const waiter of pending.values()) {
      waiter.reject(err);
    }
    pending.clear();
  });

  child.once('exit', (code, signal) => {
    if (pending.size > 0) {
      const msg = `Server exited prematurely (code=${code ?? 'null'}, signal=${signal ?? 'null'})${
        stderrLines.length > 0 ? `: ${stderrLines.slice(-2).join(' | ')}` : ''
      }`;
      const err = new Error(msg);
      exitError = err;
      for (const waiter of pending.values()) {
        waiter.reject(err);
      }
      pending.clear();
    }
  });

  const sendRequest = (method: string, params?: unknown): Promise<JsonRpcResponse> => {
    if (exitError) return Promise.reject(exitError);
    const id = nextId++;
    const payload: JsonRpcMessage = {
      jsonrpc: '2.0',
      id,
      method,
      ...(params !== undefined ? { params } : {}),
    };
    return new Promise<JsonRpcResponse>((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Timeout after ${timeoutMs}ms waiting for ${method}`));
      }, timeoutMs);
      timer.unref();

      pending.set(id, {
        resolve: (res) => {
          clearTimeout(timer);
          resolve(res);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });

      try {
        child.stdin?.write(serializeJsonRpcFrame(payload, framing));
      } catch (err) {
        clearTimeout(timer);
        pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  };

  try {
    const initRes = await sendRequest('initialize', {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: CLIENT_INFO,
    });

    if (initRes.error) {
      return {
        status: 'error',
        error: `initialize failed: ${initRes.error.message}`,
        tools: [],
        latencyMs: Date.now() - startedAt,
        stderrLines,
      };
    }

    const initResult = (initRes.result ?? {}) as {
      protocolVersion?: string;
      serverInfo?: { name?: string; version?: string };
    };

    // Send initialized notification
    child.stdin?.write(
      serializeJsonRpcFrame(
        { jsonrpc: '2.0', method: 'notifications/initialized', params: {} },
        framing
      )
    );

    // Fetch tools/list (supporting cursor pagination)
    const tools: McpToolDefinition[] = [];
    let cursor: string | undefined;
    let pages = 0;

    while (pages < 20) {
      pages += 1;
      const listRes = await sendRequest('tools/list', cursor ? { cursor } : {});
      if (listRes.error) {
        // Some MCP servers only expose resources/prompts and return method not found for tools/list
        if (listRes.error.code === -32601) {
          break;
        }
        return {
          status: 'error',
          error: `tools/list failed: ${listRes.error.message}`,
          protocolVersion: initResult.protocolVersion,
          serverInfo: initResult.serverInfo,
          tools,
          latencyMs: Date.now() - startedAt,
          stderrLines,
        };
      }

      const listResult = (listRes.result ?? {}) as {
        tools?: McpToolDefinition[];
        nextCursor?: string;
      };
      if (Array.isArray(listResult.tools)) {
        tools.push(...listResult.tools);
      }
      if (!listResult.nextCursor) break;
      cursor = listResult.nextCursor;
    }

    return {
      status: 'ok',
      protocolVersion: initResult.protocolVersion,
      serverInfo: initResult.serverInfo,
      tools,
      latencyMs: Date.now() - startedAt,
      stderrLines,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      status: message.toLowerCase().includes('timeout') ? 'timeout' : 'error',
      error: message,
      tools: [],
      latencyMs: Date.now() - startedAt,
      stderrLines,
    };
  } finally {
    await terminateChildGracefully(child, 1000);
  }
}

/**
 * Parses an SSE (`text/event-stream`) HTTP body into JSON-RPC response objects.
 */
export function parseSseJsonRpcResponses(sseText: string): JsonRpcResponse[] {
  const responses: JsonRpcResponse[] = [];
  const blocks = sseText.split(/\r?\n\r?\n/);
  for (const block of blocks) {
    const dataLines = block
      .split(/\r?\n/)
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).trim());
    if (dataLines.length === 0) continue;
    const raw = dataLines.join('\n').trim();
    if (!raw || raw === '[DONE]') continue;
    try {
      const parsed = JSON.parse(raw) as JsonRpcResponse;
      if (parsed && typeof parsed === 'object') {
        responses.push(parsed);
      }
    } catch {
      // Ignore non-JSON SSE events (e.g., endpoint URLs or pings)
    }
  }
  return responses;
}

/**
 * Safely performs read-only MCP `initialize` + `tools/list` against a Streamable HTTP MCP server.
 */
export async function probeHttpServer(
  config: McpServerConfig,
  opts: ProbeOptions = {}
): Promise<ProbeResult> {
  const timeoutMs = opts.timeoutMs ?? 8000;
  const startedAt = Date.now();
  if (!config.url) {
    return {
      status: 'error',
      error: 'Missing URL in HTTP MCP config',
      tools: [],
      latencyMs: 0,
      stderrLines: [],
    };
  }

  let sessionId: string | null = null;
  let nextId = 1;

  const rpcPost = async (
    method: string,
    params?: unknown,
    isNotification = false
  ): Promise<JsonRpcResponse | null> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const headers: Record<string, string> = {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        ...(config.headers ?? {}),
      };
      if (sessionId) {
        headers['mcp-session-id'] = sessionId;
      }

      const body = isNotification
        ? { jsonrpc: '2.0', method, ...(params !== undefined ? { params } : {}) }
        : { jsonrpc: '2.0', id: nextId++, method, ...(params !== undefined ? { params } : {}) };

      const res = await fetch(config.url!, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        signal: controller.signal,
      });

      const returnedSession = res.headers.get('mcp-session-id');
      if (returnedSession) sessionId = returnedSession;

      if (isNotification || res.status === 202 || res.status === 204) {
        return null;
      }

      if (!res.ok) {
        throw new Error(`HTTP ${res.status} ${res.statusText}`);
      }

      const contentType = res.headers.get('content-type') ?? '';
      const text = await res.text();
      if (contentType.includes('text/event-stream')) {
        const events = parseSseJsonRpcResponses(text);
        return events.find((e) => 'result' in e || 'error' in e) ?? null;
      }
      return JSON.parse(text) as JsonRpcResponse;
    } finally {
      clearTimeout(timer);
    }
  };

  try {
    const initRes = await rpcPost('initialize', {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: CLIENT_INFO,
    });
    if (!initRes || initRes.error) {
      return {
        status: 'error',
        error: initRes?.error?.message ?? 'Empty initialize response',
        tools: [],
        latencyMs: Date.now() - startedAt,
        stderrLines: [],
      };
    }

    const initResult = (initRes.result ?? {}) as {
      protocolVersion?: string;
      serverInfo?: { name?: string; version?: string };
    };

    await rpcPost('notifications/initialized', {}, true).catch(() => null);

    const listRes = await rpcPost('tools/list', {});
    if (!listRes || listRes.error) {
      return {
        status: 'error',
        error: listRes?.error?.message ?? 'Empty tools/list response',
        protocolVersion: initResult.protocolVersion,
        serverInfo: initResult.serverInfo,
        tools: [],
        latencyMs: Date.now() - startedAt,
        stderrLines: [],
      };
    }

    const listResult = (listRes.result ?? {}) as { tools?: McpToolDefinition[] };
    return {
      status: 'ok',
      protocolVersion: initResult.protocolVersion,
      serverInfo: initResult.serverInfo,
      tools: Array.isArray(listResult.tools) ? listResult.tools : [],
      latencyMs: Date.now() - startedAt,
      stderrLines: [],
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      status: msg.toLowerCase().includes('abort') ? 'timeout' : 'error',
      error: msg,
      tools: [],
      latencyMs: Date.now() - startedAt,
      stderrLines: [],
    };
  }
}

export async function probeMcpServer(
  config: McpServerConfig,
  opts: ProbeOptions = {}
): Promise<ProbeResult> {
  if (config.transport === 'http') {
    return probeHttpServer(config, opts);
  }
  return probeStdioServer(config, opts);
}
