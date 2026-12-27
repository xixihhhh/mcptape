import type {
  ChaosConfig,
  FramingMode,
  JsonRpcId,
  JsonRpcRequest,
  JsonRpcResponse,
  McpToolDefinition,
  TapeRecord,
} from '../types.js';
import {
  JsonRpcFrameParser,
  isJsonRpcRequest,
  serializeJsonRpcFrame,
} from '../core/framing.js';
import { redactPayload, type CustomRule } from '../core/redact.js';
import { readTapeRecords, redactRecord } from '../core/tape.js';
import { canonicalHash, canonicalJson, normalizeArgsForMatch } from '../utils/canonical.js';
import { buildLockedServerEntry, diffServerAgainstLock } from '../core/lockfile.js';
import { estimateJsonTokens } from '../core/tokens.js';
import { CHAOS_ERROR_CODE, createChaosEngine } from '../core/chaos.js';
import { spawnMcpChild, terminateChildGracefully } from '../utils/process.js';
import { ansi, formatNumber } from '../utils/ansi.js';
import { MCPTAPE_VERSION } from '../version.js';

export interface RecordedCallEntry {
  method: string;
  toolName?: string;
  requestPayload: JsonRpcRequest;
  responsePayload: JsonRpcResponse;
  exactArgsHash?: string;
  normalizedArgsHash?: string;
  latencyMs: number;
  estResTokens: number;
}

export interface CassetteIndex {
  serverName: string;
  initializeResponse?: JsonRpcResponse;
  toolsListResponse?: JsonRpcResponse;
  resourcesListResponse?: JsonRpcResponse;
  promptsListResponse?: JsonRpcResponse;
  tools: McpToolDefinition[];
  toolCalls: RecordedCallEntry[];
  otherCalls: Map<string, RecordedCallEntry[]>;
}

/**
 * Compiles a `.mcptape.jsonl` cassette into an in-memory deterministic replay index.
 */
export function loadCassette(
  tapePath: string,
  rules?: readonly CustomRule[],
  replayBlocked = false
): CassetteIndex {
  const records: TapeRecord[] = readTapeRecords(tapePath).flatMap(raw => {
    const rec = rules ? redactRecord(raw, rules) : raw;
    if (rec.kind !== 'policy_block') return [rec];
    // A recorded rejection is useful for offline simulation only. Never send a denied call upstream.
    if (!replayBlocked) return [];
    const body = rec.payload as { request?: JsonRpcRequest; response?: JsonRpcResponse };
    if (!body?.response) return [];
    const pair: TapeRecord[] = [{ ...rec, kind: 'rpc_response', payload: body.response }];
    if (body.request) pair.unshift({ ...rec, kind: 'rpc_request', payload: body.request });
    return pair;
  });
  const reqById = new Map<string, TapeRecord>();
  const toolCalls: RecordedCallEntry[] = [];
  const otherCalls = new Map<string, RecordedCallEntry[]>();

  let serverName = 'mcptape-vcr';
  let initializeResponse: JsonRpcResponse | undefined;
  let toolsListResponse: JsonRpcResponse | undefined;
  let resourcesListResponse: JsonRpcResponse | undefined;
  let promptsListResponse: JsonRpcResponse | undefined;
  let tools: McpToolDefinition[] = [];

  for (const rec of records) {
    if (rec.serverName) serverName = rec.serverName;
    const idKey = JSON.stringify([rec.sessionId, rec.serverName, rec.id]);

    if (rec.kind === 'rpc_request' && rec.id !== undefined) {
      reqById.set(idKey, rec);
      continue;
    }

    if (rec.kind === 'rpc_response' && rec.id !== undefined) {
      const reqRec = reqById.get(idKey);
      reqById.delete(idKey);
      const reqPayload = (reqRec?.payload ?? {
        jsonrpc: '2.0',
        id: rec.id,
        method: rec.method ?? '',
      }) as JsonRpcRequest;
      const resPayload = rec.payload as JsonRpcResponse | undefined;
      if (!resPayload || typeof resPayload !== 'object') continue;

      const method = rec.method ?? reqRec?.method ?? '';
      if (method === 'initialize') {
        initializeResponse = resPayload;
      } else if (method === 'tools/list') {
        toolsListResponse = resPayload;
        const listRes = (resPayload.result ?? {}) as { tools?: McpToolDefinition[] };
        if (Array.isArray(listRes.tools)) {
          tools = listRes.tools;
        }
      } else if (method === 'resources/list') {
        resourcesListResponse = resPayload;
      } else if (method === 'prompts/list') {
        promptsListResponse = resPayload;
      } else if (method === 'tools/call') {
        const paramsObj =
          reqPayload.params && typeof reqPayload.params === 'object'
            ? (reqPayload.params as { name?: string; arguments?: unknown })
            : {};
        const toolName = rec.toolName ?? paramsObj.name ?? '';
        const toolArgs = paramsObj.arguments ?? {};
        toolCalls.push({
          method: 'tools/call',
          toolName,
          requestPayload: reqPayload,
          responsePayload: resPayload,
          exactArgsHash: canonicalHash(toolArgs),
          normalizedArgsHash: canonicalHash(normalizeArgsForMatch(toolArgs)),
          latencyMs: rec.latencyMs ?? 0,
          estResTokens: rec.estResTokens ?? estimateJsonTokens(resPayload),
        });
      } else if (method) {
        const bucket = otherCalls.get(method) ?? [];
        bucket.push({
          method,
          requestPayload: reqPayload,
          responsePayload: resPayload,
          latencyMs: rec.latencyMs ?? 0,
          estResTokens: rec.estResTokens ?? estimateJsonTokens(resPayload),
        });
        otherCalls.set(method, bucket);
      }
    }
  }

  return {
    serverName,
    initializeResponse,
    toolsListResponse,
    resourcesListResponse,
    promptsListResponse,
    tools,
    toolCalls,
    otherCalls,
  };
}

export interface ReplayOptions {
  rules?: readonly CustomRule[];
  tapePath: string;
  strict?: boolean;
  matchMode?: 'exact' | 'normalized';
  delayMs?: number;
  realtime?: boolean;
  chaos?: ChaosConfig;
  quiet?: boolean;
}

/**
 * Deterministic Offline CI VCR stdio MCP Server.
 * Replays initialize, tools/list, and tools/call responses directly from a recorded `.mcptape.jsonl`.
 * Supports optional Chaos latency & error injection for stress-testing agent retries.
 * ZERO stdout pollution — all diagnostics go strictly to stderr.
 */
export async function runReplayCommand(opts: ReplayOptions): Promise<number> {
  const cassette = loadCassette(opts.tapePath, opts.rules ?? [], true);
  const matchMode = opts.strict ? 'exact' : opts.matchMode ?? 'normalized';
  const chaosEngine = createChaosEngine(opts.chaos);
  const consumedIndices = new Set<number>();
  const pendingWrites = new Set<Promise<void>>();
  let strictFailures = 0;

  const logStderr = (msg: string) => {
    if (!opts.quiet) {
      process.stderr.write(`[mcptape replay] ${msg}\n`);
    }
  };

  logStderr(
    `Serving VCR cassette "${cassette.serverName}" (${cassette.tools.length} tools, ${cassette.toolCalls.length} recorded calls, strict=${Boolean(
      opts.strict
    )}${chaosEngine ? ', chaos=enabled' : ''})`
  );

  const trackWrite = (p: Promise<void>) => {
    pendingWrites.add(p);
    void p.finally(() => pendingWrites.delete(p));
  };

  const sendResponse = (
    id: JsonRpcId,
    template: JsonRpcResponse,
    framing: FramingMode,
    recordedLatencyMs = 0,
    extraDelayMs = 0
  ) => {
    const task = (async () => {
      const baseDelay = opts.realtime ? recordedLatencyMs : opts.delayMs ?? 0;
      const totalDelay = baseDelay + extraDelayMs;
      if (totalDelay > 0) {
        await new Promise((r) => setTimeout(r, totalDelay));
      }
      const response: JsonRpcResponse = {
        ...template,
        jsonrpc: '2.0',
        id,
      };
      if (!process.stdout.writableEnded) {
        process.stdout.write(serializeJsonRpcFrame(response, framing));
      }
    })();
    trackWrite(task);
  };

  const findToolCallMatch = (
    toolName: string,
    args: unknown
  ): RecordedCallEntry | undefined => {
    const exactHash = canonicalHash(args ?? {});
    const normHash = canonicalHash(normalizeArgsForMatch(args ?? {}));

    // 1. Prefer unconsumed exact match
    for (let i = 0; i < cassette.toolCalls.length; i++) {
      const c = cassette.toolCalls[i]!;
      if (!consumedIndices.has(i) && c.toolName === toolName && c.exactArgsHash === exactHash) {
        consumedIndices.add(i);
        return c;
      }
    }

    // 2. Unconsumed normalized match (unless strict exact-only)
    if (matchMode === 'normalized') {
      for (let i = 0; i < cassette.toolCalls.length; i++) {
        const c = cassette.toolCalls[i]!;
        if (
          !consumedIndices.has(i) &&
          c.toolName === toolName &&
          c.normalizedArgsHash === normHash
        ) {
          consumedIndices.add(i);
          return c;
        }
      }
    }

    // 3. Fallback to repeatable match (non-strict mode only)
    if (!opts.strict) {
      const exactReuse = cassette.toolCalls.find(
        (c) => c.toolName === toolName && c.exactArgsHash === exactHash
      );
      if (exactReuse) return exactReuse;

      if (matchMode === 'normalized') {
        const normReuse = cassette.toolCalls.find(
          (c) => c.toolName === toolName && c.normalizedArgsHash === normHash
        );
        if (normReuse) return normReuse;
      }
    }

    return undefined;
  };

  const parser = new JsonRpcFrameParser((frame) => {
    const msg = frame.message;
    if (!isJsonRpcRequest(msg)) return;
    const req = redactPayload(msg as JsonRpcRequest, opts.rules).value;

    // Notifications require no response
    if (req.id === undefined) return;
    const reqId = (msg as JsonRpcRequest).id!;

    if (req.method === 'initialize') {
      const initTpl: JsonRpcResponse = cassette.initializeResponse ?? {
        jsonrpc: '2.0',
        id: reqId,
        result: {
          protocolVersion: '2025-03-26',
          capabilities: { tools: {} },
          serverInfo: { name: `${cassette.serverName}-vcr`, version: MCPTAPE_VERSION },
        },
      };
      void sendResponse(reqId, initTpl, frame.framing);
      return;
    }

    if (req.method === 'tools/list') {
      const listTpl: JsonRpcResponse = cassette.toolsListResponse ?? {
        jsonrpc: '2.0',
        id: reqId,
        result: { tools: cassette.tools },
      };
      void sendResponse(reqId, listTpl, frame.framing);
      return;
    }

    if (req.method === 'resources/list') {
      const resTpl: JsonRpcResponse = cassette.resourcesListResponse ?? {
        jsonrpc: '2.0',
        id: reqId,
        result: { resources: [] },
      };
      void sendResponse(reqId, resTpl, frame.framing);
      return;
    }

    if (req.method === 'prompts/list') {
      const prTpl: JsonRpcResponse = cassette.promptsListResponse ?? {
        jsonrpc: '2.0',
        id: reqId,
        result: { prompts: [] },
      };
      void sendResponse(reqId, prTpl, frame.framing);
      return;
    }

    if (req.method === 'ping') {
      void sendResponse(reqId, { jsonrpc: '2.0', id: reqId, result: {} }, frame.framing);
      return;
    }

    if (req.method === 'tools/call') {
      const params =
        req.params && typeof req.params === 'object'
          ? (req.params as { name?: string; arguments?: unknown })
          : {};
      const toolName = params.name ?? '';

      // Optional Chaos & Resilience fault/delay injection
      const chaosDecision = chaosEngine?.nextDecision();
      if (chaosDecision?.injectError) {
        logStderr(`CHAOS ERROR (${toolName}): ${chaosDecision.errorMessage}`);
        sendResponse(
          reqId,
          {
            jsonrpc: '2.0',
            id: reqId,
            error: {
              code: chaosDecision.errorCode ?? CHAOS_ERROR_CODE,
              message:
                chaosDecision.errorMessage ?? '[mcptape chaos] Simulated transient error',
            },
          },
          frame.framing,
          0,
          chaosDecision.delayMs
        );
        return;
      }

      const matched = findToolCallMatch(toolName, params.arguments ?? {});
      if (matched) {
        sendResponse(
          reqId,
          matched.responsePayload,
          frame.framing,
          matched.latencyMs,
          chaosDecision?.delayMs ?? 0
        );
        return;
      }

      strictFailures += 1;
      const errMsg = `No recorded cassette entry matched tools/call "${toolName}" with args ${canonicalJson(
        params.arguments ?? {}
      ).slice(0, 140)}`;
      logStderr(`MISS: ${errMsg}`);
      sendResponse(
        reqId,
        {
          jsonrpc: '2.0',
          id: reqId,
          error: { code: -32092, message: `[mcptape replay] ${errMsg}` },
        },
        frame.framing,
        0,
        chaosDecision?.delayMs ?? 0
      );
      return;
    }

    const otherList = cassette.otherCalls.get(req.method);
    if (otherList && otherList.length > 0) {
      void sendResponse(reqId, otherList[0]!.responsePayload, frame.framing);
      return;
    }

    if (opts.strict) strictFailures += 1;
    void sendResponse(
      reqId,
      {
        jsonrpc: '2.0',
        id: reqId,
        error: { code: -32601, message: `[mcptape replay] Unrecorded method: ${req.method}` },
      },
      frame.framing
    );
  });

  return await new Promise<number>((resolve) => {
    process.stdin.on('data', (chunk: Buffer) => {
      parser.push(chunk);
    });
    process.stdin.on('end', () => {
      parser.flush();
      const finish = async () => {
        if (pendingWrites.size > 0) {
          await Promise.allSettled(Array.from(pendingWrites));
        }
        resolve(opts.strict && strictFailures > 0 ? 1 : 0);
      };
      void finish();
    });
    process.once('SIGINT', () => resolve(0));
    process.once('SIGTERM', () => resolve(0));
  });
}

export interface VerifyOptions {
  tapePath: string;
  command: string;
  args: string[];
  maxTokenGrowthPct?: number;
  maxLatencyMs?: number;
  timeoutMs?: number;
  json?: boolean;
}

export interface VerifyCallResult {
  index: number;
  toolName: string;
  passed: boolean;
  reasons: string[];
  recordedTokens: number;
  liveTokens: number;
  tokenDeltaPct: number;
  recordedLatencyMs: number;
  liveLatencyMs: number;
}

export interface VerifyReport {
  tapePath: string;
  serverName: string;
  passed: boolean;
  schemaDrift: boolean;
  schemaChanges: number;
  callsTotal: number;
  callsPassed: number;
  callsFailed: number;
  calls: VerifyCallResult[];
}

/**
 * CI Regression Verifier:
 * Spawns a live MCP server, replays every recorded `tools/call` from a `.mcptape.jsonl` tape,
 * and flags contract/schema drift, error regressions, token bloat growth, and latency regressions.
 */
export async function runVerifyCommand(opts: VerifyOptions): Promise<number> {
  const cassette = loadCassette(opts.tapePath);
  const timeoutMs = opts.timeoutMs ?? 10_000;
  const maxTokenGrowthPct = opts.maxTokenGrowthPct ?? 25;
  const child = spawnMcpChild({ command: opts.command, args: opts.args });

  let nextId = 1;
  const pending = new Map<
    number,
    { resolve: (r: JsonRpcResponse) => void; reject: (e: Error) => void }
  >();
  const parser = new JsonRpcFrameParser((frame) => {
    const msg = frame.message as JsonRpcResponse;
    if ('id' in msg && typeof msg.id === 'number' && pending.has(msg.id)) {
      const p = pending.get(msg.id)!;
      pending.delete(msg.id);
      p.resolve(msg);
    }
  });

  child.stdout?.on('data', (chunk: Buffer) => parser.push(chunk));

  const send = (method: string, params?: unknown): Promise<JsonRpcResponse> => {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Timeout waiting for ${method}`));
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
      child.stdin?.write(
        serializeJsonRpcFrame({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) })
      );
    });
  };

  try {
    await send('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'mcptape-verify', version: MCPTAPE_VERSION },
    });
    child.stdin?.write(
      serializeJsonRpcFrame({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} })
    );

    const listRes = await send('tools/list', {});
    const liveTools =
      listRes.result && typeof listRes.result === 'object' && Array.isArray((listRes.result as { tools?: unknown }).tools)
        ? ((listRes.result as { tools: McpToolDefinition[] }).tools)
        : [];

    const baselineEntry = buildLockedServerEntry(cassette.serverName, cassette.tools);
    const schemaDiff = diffServerAgainstLock(cassette.serverName, baselineEntry, liveTools);

    const callResults: VerifyCallResult[] = [];
    for (let i = 0; i < cassette.toolCalls.length; i++) {
      const recorded = cassette.toolCalls[i]!;
      const t0 = Date.now();
      const liveRes = await send('tools/call', recorded.requestPayload.params);
      const liveLatencyMs = Date.now() - t0;
      const liveTokens = estimateJsonTokens(liveRes);
      const recTokens = Math.max(1, recorded.estResTokens);
      const tokenDeltaPct = Number((((liveTokens - recTokens) / recTokens) * 100).toFixed(1));

      const reasons: string[] = [];
      const recErr =
        Boolean(recorded.responsePayload.error) ||
        Boolean((recorded.responsePayload.result as { isError?: boolean } | undefined)?.isError);
      const liveErr =
        Boolean(liveRes.error) ||
        Boolean((liveRes.result as { isError?: boolean } | undefined)?.isError);

      if (!recErr && liveErr) {
        reasons.push(`Error regression: call succeeded on tape but failed live (${liveRes.error?.message ?? 'isError=true'})`);
      }
      if (tokenDeltaPct > maxTokenGrowthPct) {
        reasons.push(
          `Token regression: +${tokenDeltaPct}% (${formatNumber(recTokens)} -> ${formatNumber(liveTokens)} tok, limit +${maxTokenGrowthPct}%)`
        );
      }
      if (opts.maxLatencyMs !== undefined && liveLatencyMs > opts.maxLatencyMs) {
        reasons.push(`Latency regression: ${liveLatencyMs}ms > ${opts.maxLatencyMs}ms`);
      }

      callResults.push({
        index: i + 1,
        toolName: recorded.toolName ?? 'unknown',
        passed: reasons.length === 0,
        reasons,
        recordedTokens: recTokens,
        liveTokens,
        tokenDeltaPct,
        recordedLatencyMs: recorded.latencyMs,
        liveLatencyMs,
      });
    }

    const callsPassed = callResults.filter((c) => c.passed).length;
    const callsFailed = callResults.length - callsPassed;
    const report: VerifyReport = {
      tapePath: opts.tapePath,
      serverName: cassette.serverName,
      passed: !schemaDiff.hasDrift && callsFailed === 0,
      schemaDrift: schemaDiff.hasDrift,
      schemaChanges: schemaDiff.items.length,
      callsTotal: callResults.length,
      callsPassed,
      callsFailed,
      calls: callResults,
    };

    if (opts.json) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      process.stdout.write('\n');
      process.stdout.write(
        `${ansi.bold(ansi.cyan('mcptape verify'))} ${ansi.dim(`• ${cassette.serverName} (${callResults.length} replayed calls)`)}\n`
      );
      process.stdout.write(`${ansi.dim('─'.repeat(80))}\n`);
      process.stdout.write(
        `  Contract schema: ${
          schemaDiff.hasDrift
            ? ansi.red(`✗ DRIFT (${schemaDiff.items.length} changes)`)
            : ansi.green('✓ MATCH')
        }\n`
      );
      for (const c of callResults) {
        const icon = c.passed ? ansi.green('✓') : ansi.red('✗');
        process.stdout.write(
          `  ${icon} #${c.index} ${ansi.bold(c.toolName)}  ${ansi.dim(
            `${c.recordedTokens} -> ${c.liveTokens} tok (${c.tokenDeltaPct >= 0 ? '+' : ''}${c.tokenDeltaPct}%), ${c.liveLatencyMs}ms`
          )}\n`
        );
        for (const r of c.reasons) {
          process.stdout.write(`      ${ansi.red(r)}\n`);
        }
      }
      process.stdout.write('\n');
    }

    return report.passed ? 0 : 1;
  } finally {
    await terminateChildGracefully(child, 1000);
  }
}
