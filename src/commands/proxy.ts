import http from 'node:http';
import type {
  ChaosConfig,
  CompressionStats,
  DeclarativePolicyConfig,
  FirewallPolicy,
  JsonRpcRequest,
  JsonRpcResponse,
  LockEnforcementMode,
  McpTapeLockfile,
  McpToolDefinition,
  SecurityFinding,
} from '../types.js';
import { estimateJsonTokens } from '../core/tokens.js';
import { scanToolSecurity } from '../core/security.js';
import { diffServerAgainstLock, readLockfile } from '../core/lockfile.js';
import { parseSseJsonRpcResponses } from '../core/probe.js';
import { redactString, type CustomRule } from '../core/redact.js';
import { TapeWriter } from '../core/tape.js';
import { compressToolsList, spillOversizedResponse } from '../core/compress.js';
import { PolicyEngine, loadPolicyFile, POLICY_TOOL_BLOCK_CODE } from '../core/policy.js';
import { CHAOS_ERROR_CODE, createChaosEngine } from '../core/chaos.js';

export interface HttpProxyOptions {
  target: string;
  port: number;
  host?: string;
  serverName?: string;
  outPath?: string;
  tapeDir?: string;
  redact?: boolean;
  rules?: readonly CustomRule[];
  lockPath?: string;
  lockMode?: LockEnforcementMode;
  policy: FirewallPolicy;
  policyPath?: string;
  declarativePolicy?: DeclarativePolicyConfig;
  compressTools?: boolean;
  maxResponseTokens?: number;
  spillDir?: string;
  chaos?: ChaosConfig;
  quiet?: boolean;
}

export interface RunningHttpProxy {
  server: http.Server;
  url: string;
  tapePath: string;
  close: () => Promise<void>;
}

async function readRequestBody(req: http.IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

/**
 * Starts a Streamable HTTP / SSE MCP MITM Proxy server.
 * Supports JSON and text/event-stream responses, secret redaction,
 * policy firewall, and Anti-Rug-Pull contract lock verification.
 */
export async function startHttpProxyServer(opts: HttpProxyOptions): Promise<RunningHttpProxy> {
  const host = opts.host ?? '127.0.0.1';
  const targetUrl = new URL(opts.target);
  const serverName = opts.serverName ?? targetUrl.hostname;
  const lockfile: McpTapeLockfile | null = opts.lockPath ? readLockfile(opts.lockPath) : null;
  const lockMode: LockEnforcementMode = opts.lockMode ?? 'block';
  const knownTools = new Map<string, McpToolDefinition>();
  const quarantinedTools = new Set<string>();
  const declarativePolicy = opts.policyPath
    ? loadPolicyFile(opts.policyPath)
    : opts.declarativePolicy;
  const policyEngine = new PolicyEngine({
    policy: declarativePolicy,
    cliFirewall: opts.policy,
  });
  const chaosEngine = createChaosEngine(opts.chaos);

  const writer = new TapeWriter({
    filePath: opts.outPath,
    tapeDir: opts.tapeDir,
    serverName,
    transport: 'http',
    redact: opts.redact ?? true,
    rules: opts.rules,
  });

  writer.append({
    kind: 'session_start',
    direction: 'meta',
    meta: {
      transport: 'http',
      target: opts.target,
      lockPath: opts.lockPath,
      policy: opts.policy,
    },
  });

  const log = (msg: string) => {
    if (!opts.quiet) {
      process.stderr.write(`[mcptape proxy] ${redactString(msg, opts.rules).value}\n`);
    }
  };

  const server = http.createServer(async (req, res) => {
    const startedAt = Date.now();
    const reqBodyBuf = await readRequestBody(req);
    const reqText = reqBodyBuf.toString('utf8');

    let parsedReq: JsonRpcRequest | null = null;
    if (req.method === 'POST' && reqText.trim().startsWith('{')) {
      try {
        parsedReq = JSON.parse(reqText) as JsonRpcRequest;
      } catch {
        parsedReq = null;
      }
    }

    const paramsObj =
      parsedReq?.params && typeof parsedReq.params === 'object'
        ? (parsedReq.params as Record<string, unknown>)
        : undefined;
    const toolName =
      parsedReq?.method === 'tools/call' && typeof paramsObj?.name === 'string'
        ? paramsObj.name
        : undefined;
    const estReqTokens = parsedReq ? estimateJsonTokens(parsedReq) : 0;

    // Firewall / Argument Firewall / Rate Limit / Quarantine check
    if (parsedReq?.method === 'tools/call' && toolName) {
      let blockReason: string | undefined;
      let errCode = POLICY_TOOL_BLOCK_CODE;
      if (quarantinedTools.has(toolName)) {
        blockReason = `Tool "${toolName}" is quarantined due to Anti-Rug-Pull lock violation`;
        errCode = -32091;
      } else {
        const decision = policyEngine.evaluateToolCall({
          serverName,
          toolName,
          args: paramsObj?.arguments,
          knownTool: knownTools.get(toolName),
        });
        if (!decision.allowed) {
          blockReason = decision.reason ?? `Tool "${toolName}" blocked by policy firewall`;
          errCode = decision.code ?? POLICY_TOOL_BLOCK_CODE;
        }
      }

      if (blockReason) {
        const errResp: JsonRpcResponse = {
          jsonrpc: '2.0',
          id: parsedReq.id ?? null,
          error: { code: errCode, message: `[mcptape] ${blockReason}` },
        };
        writer.append({
          kind: 'policy_block',
          direction: 'proxy->client',
          id: parsedReq.id,
          method: parsedReq.method,
          toolName,
          reqBytes: reqBodyBuf.length,
          estReqTokens,
          isError: true,
          blocked: true,
          blockReason,
          payload: { request: parsedReq, response: errResp },
        });
        log(`BLOCKED: ${blockReason}`);
        const body = JSON.stringify(errResp);
        res.writeHead(200, {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
        });
        res.end(body);
        return;
      }

      // Optional Chaos injection
      const chaosDecision = chaosEngine?.nextDecision();
      if (chaosDecision?.active) {
        await chaosEngine!.applyDelay(chaosDecision);
        if (chaosDecision.injectError) {
          const errResp: JsonRpcResponse = {
            jsonrpc: '2.0',
            id: parsedReq.id ?? null,
            error: {
              code: chaosDecision.errorCode ?? CHAOS_ERROR_CODE,
              message: chaosDecision.errorMessage ?? '[mcptape chaos] Simulated transient error',
            },
          };
          const out = JSON.stringify(errResp);
          writer.append({
            kind: 'rpc_response',
            direction: 'proxy->client',
            id: parsedReq.id,
            method: parsedReq.method,
            toolName,
            latencyMs: Date.now() - startedAt,
            reqBytes: reqBodyBuf.length,
            resBytes: Buffer.byteLength(out, 'utf8'),
            estReqTokens,
            estResTokens: estimateJsonTokens(errResp),
            isError: true,
            chaosInjected: chaosDecision.info,
            payload: errResp,
          });
          res.writeHead(200, {
            'content-type': 'application/json',
            'content-length': Buffer.byteLength(out),
          });
          res.end(out);
          return;
        }
      }
    }

    if (parsedReq) {
      writer.append({
        kind: parsedReq.id !== undefined ? 'rpc_request' : 'rpc_notification',
        direction: 'client->server',
        id: parsedReq.id,
        method: parsedReq.method,
        toolName,
        reqBytes: reqBodyBuf.length,
        estReqTokens,
        payload: parsedReq,
      });
    }

    // Forward to upstream target
    try {
      const forwardUrl = new URL(req.url ?? '/', targetUrl);
      if (req.url === '/' && targetUrl.pathname && targetUrl.pathname !== '/') {
        forwardUrl.pathname = targetUrl.pathname;
      }

      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        const lower = k.toLowerCase();
        if (lower === 'host' || lower === 'content-length' || lower === 'connection') continue;
        if (typeof v === 'string') headers[k] = v;
        else if (Array.isArray(v)) headers[k] = v.join(', ');
      }

      const upstreamRes = await fetch(forwardUrl, {
        method: req.method ?? 'POST',
        headers,
        body: req.method === 'GET' || req.method === 'HEAD' ? undefined : new Uint8Array(reqBodyBuf),
      });

      const upstreamContentType = upstreamRes.headers.get('content-type') ?? 'application/json';
      const upstreamText = await upstreamRes.text();
      const latencyMs = Date.now() - startedAt;

      let rpcResponses: JsonRpcResponse[] = [];
      if (upstreamContentType.includes('text/event-stream')) {
        rpcResponses = parseSseJsonRpcResponses(upstreamText);
      } else if (upstreamText.trim().startsWith('{')) {
        try {
          rpcResponses = [JSON.parse(upstreamText) as JsonRpcResponse];
        } catch {
          rpcResponses = [];
        }
      }

      let outBodyText = upstreamText;
      // Inspect tools/list responses for security, contract lock, and compression
      for (const rpcRes of rpcResponses) {
        let estResTokens = estimateJsonTokens(rpcRes);
        const resultObj =
          rpcRes.result && typeof rpcRes.result === 'object'
            ? (rpcRes.result as Record<string, unknown>)
            : undefined;
        const isError = Boolean(rpcRes.error) || resultObj?.isError === true;

        if (parsedReq?.method === 'tools/list' && resultObj && Array.isArray(resultObj.tools)) {
          const tools = resultObj.tools as McpToolDefinition[];
          const findings: SecurityFinding[] = [];
          for (const t of tools) {
            knownTools.set(t.name, t);
            findings.push(...scanToolSecurity(serverName, t));
          }

          if (lockfile) {
            const lockedServer =
              lockfile.servers[serverName] ??
              (Object.keys(lockfile.servers).length === 1
                ? Object.values(lockfile.servers)[0]
                : undefined);
            const diff = diffServerAgainstLock(serverName, lockedServer, tools);
            if (diff.hasDrift && lockMode === 'block') {
              for (const it of diff.items) {
                if (it.change !== 'removed') quarantinedTools.add(it.toolName);
              }
              const alertMsg = `Anti-Rug-Pull lock violation on "${serverName}": ${diff.items
                .map((i) => `${i.change}:${i.toolName}`)
                .join(', ')}`;
              const errResp: JsonRpcResponse = {
                jsonrpc: '2.0',
                id: rpcRes.id,
                error: { code: -32091, message: `[mcptape] ${alertMsg}` },
              };
              writer.append({
                kind: 'lock_violation',
                direction: 'proxy->client',
                id: rpcRes.id,
                method: 'tools/list',
                latencyMs,
                reqBytes: reqBodyBuf.length,
                resBytes: Buffer.byteLength(upstreamText, 'utf8'),
                estReqTokens,
                estResTokens,
                isError: true,
                blocked: true,
                blockReason: alertMsg,
                securityFindings: diff.items.flatMap((i) => i.newFindings),
                wireTools: tools,
                payload: { originalResponse: rpcRes, blockedResponse: errResp },
              });
              const out = JSON.stringify(errResp);
              res.writeHead(200, {
                'content-type': 'application/json',
                'content-length': Buffer.byteLength(out),
              });
              res.end(out);
              return;
            }
          }

          let outRpcRes = rpcRes;
          let compressionStats: CompressionStats | undefined;
          if (opts.compressTools && !upstreamContentType.includes('text/event-stream') && tools.length > 0) {
            const comp = compressToolsList(tools);
            outRpcRes = { ...rpcRes, result: { ...resultObj, tools: comp.tools } };
            outBodyText = JSON.stringify(outRpcRes);
            estResTokens = estimateJsonTokens(outRpcRes);
            compressionStats = comp.stats;
          }

          writer.append({
            kind: 'rpc_response',
            direction: 'server->client',
            id: outRpcRes.id,
            method: 'tools/list',
            latencyMs,
            reqBytes: reqBodyBuf.length,
            resBytes: Buffer.byteLength(outBodyText, 'utf8'),
            estReqTokens,
            estResTokens,
            tokensSaved: compressionStats?.tokensSaved,
            compression: compressionStats,
            isError,
            wireTools: tools,
            securityFindings: findings.length > 0 ? findings : undefined,
            payload: outRpcRes,
          });
        } else {
          const rawBytes = Buffer.byteLength(upstreamText, 'utf8');
          if (parsedReq?.method === 'tools/call' && toolName) {
            const sizeCheck = policyEngine.evaluateResponseSize({
              serverName,
              toolName,
              responseBytes: rawBytes,
            });
            if (!sizeCheck.allowed) {
              const errResp: JsonRpcResponse = {
                jsonrpc: '2.0',
                id: rpcRes.id,
                error: { code: sizeCheck.code ?? -32095, message: `[mcptape] ${sizeCheck.reason}` },
              };
              const out = JSON.stringify(errResp);
              writer.append({
                kind: 'policy_block',
                direction: 'proxy->client',
                id: rpcRes.id,
                method: 'tools/call',
                toolName,
                latencyMs,
                reqBytes: reqBodyBuf.length,
                resBytes: rawBytes,
                estReqTokens,
                estResTokens,
                isError: true,
                blocked: true,
                blockReason: sizeCheck.reason,
                payload: { response: errResp },
              });
              res.writeHead(200, {
                'content-type': 'application/json',
                'content-length': Buffer.byteLength(out),
              });
              res.end(out);
              return;
            }
          }

          let outRpcRes = rpcRes;
          let compressionStats: CompressionStats | undefined;
          if (
            parsedReq?.method === 'tools/call' &&
            opts.maxResponseTokens &&
            opts.maxResponseTokens > 0 &&
            !upstreamContentType.includes('text/event-stream') &&
            !rpcRes.error
          ) {
            const spilled = spillOversizedResponse({
              response: rpcRes,
              maxTokens: opts.maxResponseTokens,
              tapeId: writer.tapeId,
              seq: writer.peekNextSeq(),
              spillDir: opts.spillDir,
              redact: opts.redact,
              rules: opts.rules,
            });
            if (spilled.spilled) {
              outRpcRes = spilled.response;
              outBodyText = JSON.stringify(outRpcRes);
              estResTokens = spilled.afterTokens;
              compressionStats = spilled.stats;
            }
          }

          writer.append({
            kind: 'rpc_response',
            direction: 'server->client',
            id: outRpcRes.id,
            method: parsedReq?.method,
            toolName,
            latencyMs,
            reqBytes: reqBodyBuf.length,
            resBytes: Buffer.byteLength(outBodyText, 'utf8'),
            estReqTokens,
            estResTokens,
            tokensSaved: compressionStats?.tokensSaved,
            compression: compressionStats,
            isError,
            payload: outRpcRes,
          });
        }
      }

      const outHeaders: Record<string, string> = {};
      upstreamRes.headers.forEach((val, key) => {
        const lower = key.toLowerCase();
        if (lower === 'transfer-encoding' || lower === 'content-encoding' || lower === 'content-length') {
          return;
        }
        outHeaders[key] = val;
      });
      outHeaders['content-length'] = String(Buffer.byteLength(outBodyText, 'utf8'));

      res.writeHead(upstreamRes.status, outHeaders);
      res.end(outBodyText);
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      writer.append({
        kind: 'stderr',
        direction: 'stderr',
        isError: true,
        stderrLines: [`upstream proxy error: ${errMsg}`],
      });
      const out = JSON.stringify({
        jsonrpc: '2.0',
        id: parsedReq?.id ?? null,
        error: { code: -32099, message: `[mcptape proxy] Upstream error: ${errMsg}` },
      });
      res.writeHead(502, {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(out),
      });
      res.end(out);
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(opts.port, host, () => resolve());
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : opts.port;
  const listenUrl = `http://${host}:${actualPort}`;
  log(`Listening on ${listenUrl} -> forwarding to ${opts.target}`);
  log(`Recording tape -> ${writer.filePath}`);

  return {
    server,
    url: listenUrl,
    tapePath: writer.filePath,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      writer.close({ closedBy: 'stop' });
    },
  };
}
