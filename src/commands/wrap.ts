import path from 'node:path';
import type {
  ChaosConfig,
  ChaosInjectionInfo,
  CompressionStats,
  DeclarativePolicyConfig,
  FirewallPolicy,
  FramingMode,
  JsonRpcId,
  JsonRpcRequest,
  JsonRpcResponse,
  LockEnforcementMode,
  McpTapeLockfile,
  McpToolDefinition,
  SecurityFinding,
} from '../types.js';
import {
  JsonRpcFrameParser,
  isJsonRpcRequest,
  isJsonRpcResponse,
  serializeJsonRpcFrame,
} from '../core/framing.js';
import { estimateJsonTokens } from '../core/tokens.js';
import { scanToolSecurity } from '../core/security.js';
import { diffServerAgainstLock, readLockfile } from '../core/lockfile.js';
import { redactString, type CustomRule } from '../core/redact.js';
import { readStderrLines } from '../core/stderr-lines.js';
import { TapeWriter } from '../core/tape.js';
import { compressToolsList, spillOversizedResponse } from '../core/compress.js';
import { PolicyEngine, loadPolicyFile, POLICY_TOOL_BLOCK_CODE } from '../core/policy.js';
import { CHAOS_ERROR_CODE, createChaosEngine } from '../core/chaos.js';
import { spawnMcpChild, terminateChildGracefully } from '../utils/process.js';

export interface WrapOptions {
  command: string;
  args: string[];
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
  cwd?: string;
  env?: Record<string, string>;
}

interface InFlightRequest {
  method: string;
  toolName?: string;
  startedAt: number;
  reqBytes: number;
  estReqTokens: number;
  framing: FramingMode;
  chaosInjected?: ChaosInjectionInfo;
}

/**
 * Transparent stdio MCP MITM Proxy + Anti-Rug-Pull Lock + Declarative Policy Firewall
 * + Active Token-Diet Compression + Chaos Proxy + JSONL Recorder.
 *
 * INVARIANT: stdout is 100% reserved for MCP JSON-RPC frames between client and upstream server.
 * Zero proxy diagnostics are ever emitted to stdout.
 */
export async function runWrapCommand(opts: WrapOptions): Promise<number> {
  const serverName =
    opts.serverName ??
    path.basename(opts.command).replace(/\.(?:mjs|cjs|js|ts|exe|sh)$/i, '') ??
    'mcp-server';

  let lockfile: McpTapeLockfile | null = null;
  if (opts.lockPath) {
    lockfile = readLockfile(opts.lockPath);
  }
  const lockMode: LockEnforcementMode = opts.lockMode ?? 'block';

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
    transport: 'stdio',
    redact: opts.redact ?? true,
    rules: opts.rules,
  });

  const logStderr = (msg: string) => {
    if (!opts.quiet) {
      process.stderr.write(`[mcptape] ${redactString(msg, opts.rules).value}\n`);
    }
  };

  writer.append({
    kind: 'session_start',
    direction: 'meta',
    meta: {
      transport: 'stdio',
      command: opts.command,
      args: opts.args,
      lockPath: opts.lockPath,
      lockMode: opts.lockPath ? lockMode : undefined,
      policyPath: opts.policyPath,
      policy: opts.policy,
      compressTools: Boolean(opts.compressTools),
      maxResponseTokens: opts.maxResponseTokens,
      chaos: opts.chaos,
    },
  });

  logStderr(`Recording "${serverName}" -> ${writer.filePath}`);

  const child = spawnMcpChild({
    command: opts.command,
    args: opts.args,
    cwd: opts.cwd,
    env: opts.env,
  });

  const inflight = new Map<string, InFlightRequest>();
  const knownTools = new Map<string, McpToolDefinition>();
  const quarantinedTools = new Set<string>();
  const pendingAsync = new Set<Promise<void>>();
  let clientFraming: FramingMode = 'ndjson';
  let shuttingDown = false;

  const idKey = (id: JsonRpcId | undefined): string => JSON.stringify(id);

  const sendToClient = (msg: unknown, framing: FramingMode = clientFraming) => {
    if (!process.stdout.writableEnded) {
      process.stdout.write(serializeJsonRpcFrame(msg, framing));
    }
  };

  const sendToServer = (msg: unknown, framing: FramingMode = clientFraming) => {
    if (child.stdin && !child.stdin.writableEnded) {
      child.stdin.write(serializeJsonRpcFrame(msg, framing));
    }
  };

  const trackAsync = (p: Promise<void>) => {
    pendingAsync.add(p);
    void p.finally(() => pendingAsync.delete(p));
  };

  // Client -> Proxy -> Server
  const clientParser = new JsonRpcFrameParser(
    (frame) => {
      clientFraming = frame.framing;
      const msg = frame.message;

      if (isJsonRpcRequest(msg)) {
        const req = msg as JsonRpcRequest;
        const paramsObj =
          req.params && typeof req.params === 'object'
            ? (req.params as Record<string, unknown>)
            : undefined;
        const toolName =
          req.method === 'tools/call' && typeof paramsObj?.name === 'string'
            ? paramsObj.name
            : undefined;
        const estReqTokens = estimateJsonTokens(req);

        // Policy Firewall + Argument Firewall + Rate Limit + Quarantine on tools/call
        if (req.method === 'tools/call' && toolName) {
          if (quarantinedTools.has(toolName)) {
            const reason = `Tool "${toolName}" is quarantined due to Anti-Rug-Pull Contract Lock violation`;
            const errResp: JsonRpcResponse = {
              jsonrpc: '2.0',
              id: req.id ?? null,
              error: { code: -32091, message: `[mcptape] ${reason}` },
            };
            writer.append({
              kind: 'policy_block',
              direction: 'proxy->client',
              id: req.id,
              method: req.method,
              toolName,
              reqBytes: frame.rawBytes,
              estReqTokens,
              isError: true,
              blocked: true,
              blockReason: reason,
              payload: { request: req, response: errResp },
            });
            logStderr(`BLOCKED (quarantined): ${toolName}`);
            if (req.id !== undefined) sendToClient(errResp, frame.framing);
            return;
          }

          const decision = policyEngine.evaluateToolCall({
            serverName,
            toolName,
            args: paramsObj?.arguments,
            knownTool: knownTools.get(toolName),
          });
          if (!decision.allowed) {
            const reason = decision.reason ?? `Tool "${toolName}" blocked by mcptape firewall`;
            const errResp: JsonRpcResponse = {
              jsonrpc: '2.0',
              id: req.id ?? null,
              error: {
                code: decision.code ?? POLICY_TOOL_BLOCK_CODE,
                message: `[mcptape] ${reason}`,
              },
            };
            writer.append({
              kind: 'policy_block',
              direction: 'proxy->client',
              id: req.id,
              method: req.method,
              toolName,
              reqBytes: frame.rawBytes,
              estReqTokens,
              isError: true,
              blocked: true,
              blockReason: reason,
              payload: { request: req, response: errResp },
            });
            logStderr(`FIREWALL BLOCKED (${decision.code ?? POLICY_TOOL_BLOCK_CODE}): ${reason}`);
            if (req.id !== undefined) sendToClient(errResp, frame.framing);
            return;
          }

          // Optional Chaos & Resilience injection on tools/call
          const chaosDecision = chaosEngine?.nextDecision();
          if (chaosDecision?.active) {
            const startedAt = Date.now();
            if (req.id !== undefined) {
              writer.append({
                kind: 'rpc_request',
                direction: 'client->server',
                id: req.id,
                method: req.method,
                toolName,
                reqBytes: frame.rawBytes,
                estReqTokens,
                payload: req,
              });
            }

            const task = (async () => {
              await chaosEngine!.applyDelay(chaosDecision);
              if (chaosDecision.injectError) {
                const errResp: JsonRpcResponse = {
                  jsonrpc: '2.0',
                  id: req.id ?? null,
                  error: {
                    code: chaosDecision.errorCode ?? CHAOS_ERROR_CODE,
                    message:
                      chaosDecision.errorMessage ?? '[mcptape chaos] Simulated transient error',
                  },
                };
                writer.append({
                  kind: 'rpc_response',
                  direction: 'proxy->client',
                  id: req.id,
                  method: req.method,
                  toolName,
                  latencyMs: Date.now() - startedAt,
                  reqBytes: frame.rawBytes,
                  resBytes: Buffer.byteLength(JSON.stringify(errResp), 'utf8'),
                  estReqTokens,
                  estResTokens: estimateJsonTokens(errResp),
                  isError: true,
                  chaosInjected: chaosDecision.info,
                  payload: errResp,
                });
                logStderr(`CHAOS ERROR (${toolName}): ${chaosDecision.errorMessage}`);
                if (req.id !== undefined) sendToClient(errResp, frame.framing);
                return;
              }

              // Delay-only chaos: forward to server after delay
              if (req.id !== undefined) {
                inflight.set(idKey(req.id), {
                  method: req.method,
                  toolName,
                  startedAt,
                  reqBytes: frame.rawBytes,
                  estReqTokens,
                  framing: frame.framing,
                  chaosInjected: chaosDecision.info,
                });
              }
              sendToServer(msg, frame.framing);
            })();
            trackAsync(task);
            return;
          }
        }

        if (req.id !== undefined) {
          inflight.set(idKey(req.id), {
            method: req.method,
            toolName,
            startedAt: Date.now(),
            reqBytes: frame.rawBytes,
            estReqTokens,
            framing: frame.framing,
          });
          writer.append({
            kind: 'rpc_request',
            direction: 'client->server',
            id: req.id,
            method: req.method,
            toolName,
            reqBytes: frame.rawBytes,
            estReqTokens,
            payload: req,
          });
        } else {
          writer.append({
            kind: 'rpc_notification',
            direction: 'client->server',
            method: req.method,
            reqBytes: frame.rawBytes,
            estReqTokens,
            payload: req,
          });
        }
      }

      sendToServer(msg, frame.framing);
    },
    (raw, err) => {
      logStderr(`Ignored malformed client frame (${err.message}): ${raw.slice(0, 80)}`);
    }
  );

  // Server -> Proxy -> Client
  const serverParser = new JsonRpcFrameParser(
    (frame) => {
      const msg = frame.message;

      if (isJsonRpcResponse(msg)) {
        const res = msg as JsonRpcResponse;
        const key = idKey(res.id);
        const reqMeta = inflight.get(key);
        if (reqMeta) inflight.delete(key);

        const latencyMs = reqMeta ? Date.now() - reqMeta.startedAt : undefined;
        let estResTokens = estimateJsonTokens(res);
        const resultObj =
          res.result && typeof res.result === 'object'
            ? (res.result as Record<string, unknown>)
            : undefined;
        const isToolError = Boolean(res.error) || resultObj?.isError === true;
        const outFraming = reqMeta?.framing ?? clientFraming;

        // Inspect tools/list responses for Security Scanning, Anti-Rug-Pull Lock, and Token-Diet Compression!
        if (reqMeta?.method === 'tools/list' && resultObj && Array.isArray(resultObj.tools)) {
          const tools = resultObj.tools as McpToolDefinition[];
          const scanFindings: SecurityFinding[] = [];
          for (const t of tools) {
            knownTools.set(t.name, t);
            scanFindings.push(...scanToolSecurity(serverName, t));
          }

          let toolsToEmit = tools;
          let lockViolationRecord: {
            blocked: boolean;
            blockReason: string;
            findings: SecurityFinding[];
          } | null = null;

          if (lockfile) {
            const lockedServer =
              lockfile.servers[serverName] ??
              (Object.keys(lockfile.servers).length === 1
                ? Object.values(lockfile.servers)[0]
                : undefined);

            const diff = diffServerAgainstLock(serverName, lockedServer, tools);
            if (diff.hasDrift) {
              const lockFindings = diff.items.flatMap((it) => it.newFindings);
              const changedNames = diff.items.map((it) => `${it.change}:${it.toolName}`);
              const alertMsg = `Anti-Rug-Pull Contract Lock violation on "${serverName}": ${changedNames.join(', ')}`;
              logStderr(`ALERT: ${alertMsg}`);

              if (lockMode === 'block') {
                for (const item of diff.items) {
                  if (item.change === 'modified' || item.change === 'added') {
                    quarantinedTools.add(item.toolName);
                  }
                }
                const errResp: JsonRpcResponse = {
                  jsonrpc: '2.0',
                  id: res.id,
                  error: {
                    code: -32091,
                    message: `[mcptape] ${alertMsg}`,
                    data: {
                      serverName,
                      lockMode,
                      changes: diff.items.map((i) => ({
                        tool: i.toolName,
                        change: i.change,
                        previousHash: i.previousHash,
                        currentHash: i.currentHash,
                        tokenDelta: i.tokenDelta,
                      })),
                    },
                  },
                };

                writer.append({
                  kind: 'lock_violation',
                  direction: 'proxy->client',
                  id: res.id,
                  method: 'tools/list',
                  latencyMs,
                  reqBytes: reqMeta.reqBytes,
                  resBytes: frame.rawBytes,
                  estReqTokens: reqMeta.estReqTokens,
                  estResTokens,
                  isError: true,
                  blocked: true,
                  blockReason: alertMsg,
                  securityFindings: lockFindings.length > 0 ? lockFindings : scanFindings,
                  wireTools: tools,
                  payload: { originalResponse: res, blockedResponse: errResp, diff },
                });

                sendToClient(errResp, outFraming);
                return;
              }

              if (lockMode === 'strip') {
                const blockedNames = new Set(
                  diff.items
                    .filter((i) => i.change === 'modified' || i.change === 'added')
                    .map((i) => i.toolName)
                );
                for (const name of blockedNames) quarantinedTools.add(name);
                toolsToEmit = tools.filter((t) => !blockedNames.has(t.name));
                lockViolationRecord = {
                  blocked: true,
                  blockReason: `Stripped tampered tools: ${Array.from(blockedNames).join(', ')}`,
                  findings: lockFindings.length > 0 ? lockFindings : scanFindings,
                };
              } else {
                lockViolationRecord = {
                  blocked: false,
                  blockReason: alertMsg,
                  findings: lockFindings.length > 0 ? lockFindings : scanFindings,
                };
              }
            }
          }

          // Active Token-Diet Compression on tools/list AFTER security & lock checks!
          let compressionStats: CompressionStats | undefined;
          let outRes: JsonRpcResponse =
            toolsToEmit === tools ? res : { ...res, result: { ...resultObj, tools: toolsToEmit } };

          if (opts.compressTools && toolsToEmit.length > 0) {
            const comp = compressToolsList(toolsToEmit);
            compressionStats = comp.stats;
            outRes = {
              ...res,
              result: { ...resultObj, tools: comp.tools },
            };
            estResTokens = estimateJsonTokens(outRes);
            logStderr(
              `Token-diet compressed tools/list: ${comp.beforeTokens} -> ${comp.afterTokens} tok (saved ${comp.tokensSaved} tok / ${comp.savedPercent}%)`
            );
          }

          const outBytes = Buffer.byteLength(JSON.stringify(outRes), 'utf8');
          if (lockViolationRecord) {
            writer.append({
              kind: 'lock_violation',
              direction: 'server->client',
              id: res.id,
              method: 'tools/list',
              latencyMs,
              reqBytes: reqMeta.reqBytes,
              resBytes: outBytes,
              estReqTokens: reqMeta.estReqTokens,
              estResTokens,
              tokensSaved: compressionStats?.tokensSaved,
              compression: compressionStats,
              isError: false,
              blocked: lockViolationRecord.blocked,
              blockReason: lockViolationRecord.blockReason,
              securityFindings: lockViolationRecord.findings,
              wireTools: tools,
              payload: outRes,
            });
          } else {
            writer.append({
              kind: 'rpc_response',
              direction: 'server->client',
              id: res.id,
              method: 'tools/list',
              latencyMs,
              reqBytes: reqMeta.reqBytes,
              resBytes: outBytes,
              estReqTokens: reqMeta.estReqTokens,
              estResTokens,
              tokensSaved: compressionStats?.tokensSaved,
              compression: compressionStats,
              isError: isToolError,
              securityFindings: scanFindings.length > 0 ? scanFindings : undefined,
              wireTools: tools,
              payload: outRes,
            });
          }
          sendToClient(outRes, outFraming);
          return;
        }

        // Policy maxResponseBytes check on tools/call responses
        if (reqMeta?.method === 'tools/call' && reqMeta.toolName) {
          const sizeDecision = policyEngine.evaluateResponseSize({
            serverName,
            toolName: reqMeta.toolName,
            responseBytes: frame.rawBytes,
          });
          if (!sizeDecision.allowed) {
            const errResp: JsonRpcResponse = {
              jsonrpc: '2.0',
              id: res.id,
              error: {
                code: sizeDecision.code ?? -32095,
                message: `[mcptape] ${sizeDecision.reason}`,
              },
            };
            writer.append({
              kind: 'policy_block',
              direction: 'proxy->client',
              id: res.id,
              method: 'tools/call',
              toolName: reqMeta.toolName,
              latencyMs,
              reqBytes: reqMeta.reqBytes,
              resBytes: frame.rawBytes,
              estReqTokens: reqMeta.estReqTokens,
              estResTokens,
              isError: true,
              blocked: true,
              blockReason: sizeDecision.reason,
              payload: { originalResponseBytes: frame.rawBytes, response: errResp },
            });
            logStderr(`RESPONSE SIZE BLOCKED: ${sizeDecision.reason}`);
            sendToClient(errResp, outFraming);
            return;
          }
        }

        // Active Token-Diet Spill Middleware on oversized tools/call responses
        let finalRes = res;
        let finalBytes = frame.rawBytes;
        let compressionStats: CompressionStats | undefined;

        if (
          reqMeta?.method === 'tools/call' &&
          opts.maxResponseTokens &&
          opts.maxResponseTokens > 0 &&
          !res.error
        ) {
          const spilled = spillOversizedResponse({
            response: res,
            maxTokens: opts.maxResponseTokens,
            tapeId: writer.tapeId,
            seq: writer.peekNextSeq(),
            spillDir: opts.spillDir,
            redact: opts.redact,
            rules: opts.rules,
          });
          if (spilled.spilled) {
            finalRes = spilled.response;
            finalBytes = Buffer.byteLength(JSON.stringify(finalRes), 'utf8');
            estResTokens = spilled.afterTokens;
            compressionStats = spilled.stats;
            logStderr(
              `Token-diet spilled "${reqMeta.toolName ?? 'tools/call'}": ${spilled.beforeTokens} -> ${spilled.afterTokens} tok (saved ${spilled.tokensSaved} tok) -> ${spilled.spillPath}`
            );
          }
        }

        writer.append({
          kind: 'rpc_response',
          direction: 'server->client',
          id: res.id,
          method: reqMeta?.method,
          toolName: reqMeta?.toolName,
          latencyMs,
          reqBytes: reqMeta?.reqBytes,
          resBytes: finalBytes,
          estReqTokens: reqMeta?.estReqTokens,
          estResTokens,
          tokensSaved: compressionStats?.tokensSaved,
          compression: compressionStats,
          chaosInjected: reqMeta?.chaosInjected,
          isError: isToolError,
          payload: finalRes,
        });

        sendToClient(finalRes, outFraming);
        return;
      }

      // Server-initiated notification or request
      writer.append({
        kind: 'rpc_notification',
        direction: 'server->client',
        method: isJsonRpcRequest(msg) ? msg.method : undefined,
        resBytes: frame.rawBytes,
        estResTokens: estimateJsonTokens(msg),
        payload: msg,
      });
      sendToClient(msg, clientFraming);
    },
    (raw) => {
      // Never leak raw malformed server stdout lines into client JSON-RPC stream; log to stderr & tape
      writer.append({
        kind: 'stderr',
        direction: 'stderr',
        stderrLines: [`[stdout non-json] ${raw}`],
      });
      logStderr('Upstream emitted invalid JSON. See the redacted tape for details.');
    }
  );

  process.stdin.on('data', (chunk: Buffer) => {
    clientParser.push(chunk);
  });

  process.stdin.on('end', () => {
    clientParser.flush();
    const endChildStdin = async () => {
      if (pendingAsync.size > 0) {
        await Promise.allSettled(Array.from(pendingAsync));
      }
      try {
        child.stdin?.end();
      } catch {
        // ignore
      }
    };
    void endChildStdin();
  });

  child.stdout?.on('data', (chunk: Buffer) => {
    serverParser.push(chunk);
  });

  readStderrLines(child.stderr, line => {
    const record = writer.append({ kind: 'stderr', direction: 'stderr', stderrLines: [line] });
    if (!opts.quiet) process.stderr.write(record.stderrLines![0] + '\n');
  });

  const handleSignal = async (signal: NodeJS.Signals) => {
    if (shuttingDown) return;
    shuttingDown = true;
    await terminateChildGracefully(child, 1500);
    writer.close({ signal });
    process.exit(signal === 'SIGINT' ? 130 : 143);
  };

  const onSigInt = () => void handleSignal('SIGINT');
  const onSigTerm = () => void handleSignal('SIGTERM');
  process.once('SIGINT', onSigInt);
  process.once('SIGTERM', onSigTerm);

  return await new Promise<number>((resolve) => {
    child.once('error', (err) => {
      logStderr(`Failed to launch upstream server "${opts.command}": ${err.message}`);
      writer.append({
        kind: 'stderr',
        direction: 'stderr',
        isError: true,
        stderrLines: [`spawn error: ${err.message}`],
      });
      writer.close({ exitCode: 1, error: err.message });
      process.off('SIGINT', onSigInt);
      process.off('SIGTERM', onSigTerm);
      resolve(1);
    });

    child.once('close', (code, signal) => {
      serverParser.flush();
      writer.close({ exitCode: code ?? 0, signal: signal ?? undefined });
      process.off('SIGINT', onSigInt);
      process.off('SIGTERM', onSigTerm);
      resolve(code ?? 0);
    });
  });
}
