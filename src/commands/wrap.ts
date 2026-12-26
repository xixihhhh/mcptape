import path from 'node:path';
import type {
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
import { evaluateToolFirewall, scanToolSecurity } from '../core/security.js';
import { diffServerAgainstLock, readLockfile } from '../core/lockfile.js';
import { TapeWriter } from '../core/tape.js';
import { spawnMcpChild, terminateChildGracefully } from '../utils/process.js';

export interface WrapOptions {
  command: string;
  args: string[];
  serverName?: string;
  outPath?: string;
  tapeDir?: string;
  redact?: boolean;
  lockPath?: string;
  lockMode?: LockEnforcementMode;
  policy: FirewallPolicy;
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
}

/**
 * Transparent stdio MCP MITM Proxy + Anti-Rug-Pull Lock + Policy Firewall + JSONL Recorder.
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

  const writer = new TapeWriter({
    filePath: opts.outPath,
    tapeDir: opts.tapeDir,
    serverName,
    transport: 'stdio',
    redact: opts.redact ?? true,
  });

  const logStderr = (msg: string) => {
    if (!opts.quiet) {
      process.stderr.write(`[mcptape] ${msg}\n`);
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
      policy: opts.policy,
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

        // Policy Firewall + Quarantine Enforcement on tools/call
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

          const decision = evaluateToolFirewall(toolName, opts.policy, knownTools.get(toolName));
          if (!decision.allowed) {
            const reason = decision.reason ?? `Tool "${toolName}" blocked by mcptape firewall`;
            const errResp: JsonRpcResponse = {
              jsonrpc: '2.0',
              id: req.id ?? null,
              error: { code: -32090, message: `[mcptape] ${reason}` },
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
            logStderr(`FIREWALL BLOCKED: ${reason}`);
            if (req.id !== undefined) sendToClient(errResp, frame.framing);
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
        const estResTokens = estimateJsonTokens(res);
        const resultObj =
          res.result && typeof res.result === 'object'
            ? (res.result as Record<string, unknown>)
            : undefined;
        const isToolError = Boolean(res.error) || resultObj?.isError === true;
        const outFraming = reqMeta?.framing ?? clientFraming;

        // Inspect tools/list responses for Security Scanning & Anti-Rug-Pull Contract Lock!
        if (reqMeta?.method === 'tools/list' && resultObj && Array.isArray(resultObj.tools)) {
          const tools = resultObj.tools as McpToolDefinition[];
          const scanFindings: SecurityFinding[] = [];
          for (const t of tools) {
            knownTools.set(t.name, t);
            scanFindings.push(...scanToolSecurity(serverName, t));
          }

          if (lockfile) {
            // Find matching server entry in lockfile (by serverName or single-server fallback)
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
                const safeTools = tools.filter((t) => !blockedNames.has(t.name));
                const filteredRes: JsonRpcResponse = {
                  ...res,
                  result: { ...resultObj, tools: safeTools },
                };

                writer.append({
                  kind: 'lock_violation',
                  direction: 'server->client',
                  id: res.id,
                  method: 'tools/list',
                  latencyMs,
                  reqBytes: reqMeta.reqBytes,
                  resBytes: frame.rawBytes,
                  estReqTokens: reqMeta.estReqTokens,
                  estResTokens,
                  isError: false,
                  blocked: true,
                  blockReason: `Stripped tampered tools: ${Array.from(blockedNames).join(', ')}`,
                  securityFindings: lockFindings.length > 0 ? lockFindings : scanFindings,
                  payload: filteredRes,
                });

                sendToClient(filteredRes, outFraming);
                return;
              }

              // lockMode === 'warn'
              writer.append({
                kind: 'lock_violation',
                direction: 'server->client',
                id: res.id,
                method: 'tools/list',
                latencyMs,
                reqBytes: reqMeta.reqBytes,
                resBytes: frame.rawBytes,
                estReqTokens: reqMeta.estReqTokens,
                estResTokens,
                isError: false,
                blocked: false,
                blockReason: alertMsg,
                securityFindings: lockFindings.length > 0 ? lockFindings : scanFindings,
                payload: res,
              });
              sendToClient(res, outFraming);
              return;
            }
          }

          writer.append({
            kind: 'rpc_response',
            direction: 'server->client',
            id: res.id,
            method: 'tools/list',
            latencyMs,
            reqBytes: reqMeta.reqBytes,
            resBytes: frame.rawBytes,
            estReqTokens: reqMeta.estReqTokens,
            estResTokens,
            isError: isToolError,
            securityFindings: scanFindings.length > 0 ? scanFindings : undefined,
            payload: res,
          });
          sendToClient(res, outFraming);
          return;
        }

        writer.append({
          kind: 'rpc_response',
          direction: 'server->client',
          id: res.id,
          method: reqMeta?.method,
          toolName: reqMeta?.toolName,
          latencyMs,
          reqBytes: reqMeta?.reqBytes,
          resBytes: frame.rawBytes,
          estReqTokens: reqMeta?.estReqTokens,
          estResTokens,
          isError: isToolError,
          payload: res,
        });

        sendToClient(res, outFraming);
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
    (raw, err) => {
      // Never leak raw malformed server stdout lines into client JSON-RPC stream; log to stderr & tape
      writer.append({
        kind: 'stderr',
        direction: 'stderr',
        stderrLines: [`[stdout non-json] ${raw}`],
      });
      logStderr(`Upstream emitted non-JSON on stdout (${err.message}): ${raw.slice(0, 80)}`);
    }
  );

  process.stdin.on('data', (chunk: Buffer) => {
    clientParser.push(chunk);
  });

  process.stdin.on('end', () => {
    clientParser.flush();
    try {
      child.stdin?.end();
    } catch {
      // ignore
    }
  });

  child.stdout?.on('data', (chunk: Buffer) => {
    serverParser.push(chunk);
  });

  child.stderr?.on('data', (chunk: Buffer) => {
    const text = chunk.toString('utf8');
    // Forward upstream stderr transparently to proxy stderr
    process.stderr.write(chunk);
    const lines = text
      .split(/\r?\n/)
      .map((l) => l.trimEnd())
      .filter(Boolean);
    if (lines.length > 0) {
      writer.append({
        kind: 'stderr',
        direction: 'stderr',
        stderrLines: lines,
      });
    }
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
