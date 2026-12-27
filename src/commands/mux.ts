import path from 'node:path';
import type { ChildProcess } from 'node:child_process';
import type {
  ChaosConfig,
  DeclarativePolicyConfig,
  FirewallPolicy,
  FramingMode,
  JsonRpcId,
  JsonRpcRequest,
  JsonRpcResponse,
  LockEnforcementMode,
  McpServerConfig,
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
import { loadMcpConfigFile } from '../core/discovery.js';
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
import { MCPTAPE_VERSION } from '../version.js';

export interface MuxOptions {
  configPaths: string[];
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
  timeoutMs?: number;
  quiet?: boolean;
  cwd?: string;
}

interface PendingRpc {
  resolve: (res: JsonRpcResponse) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

class MuxBackend {
  public readonly config: McpServerConfig;
  public readonly safePrefix: string;
  public child: ChildProcess | null = null;
  public initialized = false;
  public tools: McpToolDefinition[] = [];
  public quarantinedTools = new Set<string>();
  public readonly knownTools = new Map<string, McpToolDefinition>();
  private nextId = 1;
  private readonly pending = new Map<number, PendingRpc>();
  private framing: FramingMode = 'ndjson';
  private closed = false;
  private readonly onStderr: (serverName: string, lines: string[]) => void;

  constructor(config: McpServerConfig, onStderr: (serverName: string, lines: string[]) => void) {
    this.config = config;
    this.safePrefix = config.name.replace(/[^a-zA-Z0-9_-]/g, '_');
    this.onStderr = onStderr;
  }

  public start(): void {
    if (!this.config.command) {
      throw new Error(`Mux backend "${this.config.name}" is missing a stdio command`);
    }
    this.child = spawnMcpChild({
      command: this.config.command,
      args: this.config.args,
      env: this.config.env,
      cwd: this.config.cwd,
    });

    const parser = new JsonRpcFrameParser((frame) => {
      this.framing = frame.framing;
      if (isJsonRpcResponse(frame.message)) {
        const res = frame.message as JsonRpcResponse;
        if (typeof res.id === 'number' && this.pending.has(res.id)) {
          const entry = this.pending.get(res.id)!;
          this.pending.delete(res.id);
          clearTimeout(entry.timer);
          entry.resolve(res);
        }
      }
    });

    this.child.stdout?.on('data', (chunk: Buffer) => parser.push(chunk));
    readStderrLines(this.child.stderr, line => this.onStderr(this.config.name, [line]));

    this.child.once('error', (err) => {
      for (const p of this.pending.values()) {
        clearTimeout(p.timer);
        p.reject(err);
      }
      this.pending.clear();
    });

    this.child.once('close', (code, signal) => {
      parser.flush();
      const err = new Error(
        `Backend "${this.config.name}" exited (code=${code ?? 'null'}, signal=${signal ?? 'null'})`
      );
      for (const p of this.pending.values()) {
        clearTimeout(p.timer);
        p.reject(err);
      }
      this.pending.clear();
    });
  }

  public sendRequest(method: string, params: unknown, timeoutMs: number): Promise<JsonRpcResponse> {
    if (!this.child || !this.child.stdin || this.child.stdin.writableEnded || this.closed) {
      return Promise.reject(new Error(`Backend "${this.config.name}" is not running`));
    }
    const id = this.nextId++;
    const req: JsonRpcRequest = {
      jsonrpc: '2.0',
      id,
      method,
      ...(params !== undefined ? { params } : {}),
    };
    return new Promise<JsonRpcResponse>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Backend "${this.config.name}" timed out on ${method} (${timeoutMs}ms)`));
      }, timeoutMs);
      timer.unref();
      this.pending.set(id, { resolve, reject, timer });
      try {
        this.child!.stdin!.write(serializeJsonRpcFrame(req, this.framing));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  public sendNotification(method: string, params: unknown = {}): void {
    if (!this.child || !this.child.stdin || this.child.stdin.writableEnded || this.closed) return;
    try {
      this.child.stdin.write(
        serializeJsonRpcFrame({ jsonrpc: '2.0', method, params }, this.framing)
      );
    } catch {
      // ignore
    }
  }

  public async ensureInitialized(clientParams: unknown, timeoutMs: number): Promise<void> {
    if (this.initialized) return;
    const params =
      clientParams && typeof clientParams === 'object'
        ? clientParams
        : {
            protocolVersion: '2025-03-26',
            capabilities: {},
            clientInfo: { name: 'mcptape-mux', version: MCPTAPE_VERSION },
          };
    const res = await this.sendRequest('initialize', params, timeoutMs);
    if (res.error) {
      throw new Error(`Backend "${this.config.name}" initialize failed: ${res.error.message}`);
    }
    this.sendNotification('notifications/initialized', {});
    this.initialized = true;
  }

  public async shutdown(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    for (const p of this.pending.values()) {
      clearTimeout(p.timer);
      p.reject(new Error(`Mux shutting down backend "${this.config.name}"`));
    }
    this.pending.clear();
    if (this.child) {
      await terminateChildGracefully(this.child, 1500);
      this.child = null;
    }
  }
}

export function formatNamespacedToolName(serverPrefix: string, toolName: string): string {
  return `${serverPrefix}__${toolName}`;
}

export function parseNamespacedToolName(
  namespaced: string
): { serverPrefix: string; originalToolName: string } | null {
  const sep = namespaced.indexOf('__');
  if (sep <= 0 || sep >= namespaced.length - 2) return null;
  return {
    serverPrefix: namespaced.slice(0, sep),
    originalToolName: namespaced.slice(sep + 2),
  };
}

/**
 * Multi-Server MCP Multiplexer (`mcptape mux --config <mcp.json>`).
 * Exposes N backend stdio MCP servers behind ONE unified stdio MCP server with
 * deterministic `<server>__<tool>` namespacing, aggregated `tools/list`,
 * transparent `tools/call` routing, unified compression/lock/policy/chaos/tape recording,
 * and clean child shutdown on EOF/SIGTERM/SIGINT.
 *
 * INVARIANT: stdout is 100% reserved for MCP JSON-RPC frames.
 */
export async function runMuxCommand(opts: MuxOptions): Promise<number> {
  const cwd = opts.cwd ?? process.cwd();
  const timeoutMs = opts.timeoutMs ?? 10_000;
  const muxName = opts.serverName ?? 'mcptape-mux';

  const allConfigs: McpServerConfig[] = [];
  for (const cp of opts.configPaths) {
    allConfigs.push(...loadMcpConfigFile(cp, cwd));
  }

  const stdioConfigs = allConfigs.filter((c) => c.transport === 'stdio' && c.command);
  if (stdioConfigs.length === 0) {
    process.stderr.write('[mcptape mux] No stdio MCP servers found in the provided --config file(s).\n');
    return 1;
  }

  const lockfile: McpTapeLockfile | null = opts.lockPath ? readLockfile(opts.lockPath) : null;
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
    serverName: muxName,
    transport: 'stdio',
    redact: opts.redact ?? true,
    rules: opts.rules,
  });

  const logStderr = (msg: string) => {
    if (!opts.quiet) {
      process.stderr.write(`[mcptape mux] ${redactString(msg, opts.rules).value}\n`);
    }
  };

  writer.append({
    kind: 'session_start',
    direction: 'meta',
    meta: {
      transport: 'stdio',
      mode: 'mux',
      backends: stdioConfigs.map((c) => c.name),
      configPaths: opts.configPaths.map((p) => path.resolve(p)),
      lockPath: opts.lockPath,
      lockMode: opts.lockPath ? lockMode : undefined,
      policyPath: opts.policyPath,
      policy: opts.policy,
      compressTools: Boolean(opts.compressTools),
      maxResponseTokens: opts.maxResponseTokens,
      chaos: opts.chaos,
    },
  });

  const backends: MuxBackend[] = [];
  const backendByPrefix = new Map<string, MuxBackend>();

  for (const cfg of stdioConfigs) {
    const backend = new MuxBackend(cfg, (srvName, lines) => {
      if (!opts.quiet) {
        for (const l of lines) {
          process.stderr.write(redactString(`[mcptape mux:${srvName}] ${l}\n`, opts.rules).value);
        }
      }
      writer.append({
        kind: 'stderr',
        direction: 'stderr',
        muxBackend: srvName,
        stderrLines: lines,
      });
    });
    backend.start();
    backends.push(backend);
    backendByPrefix.set(backend.safePrefix, backend);
    backendByPrefix.set(cfg.name, backend);
  }

  logStderr(
    `Multiplexing ${backends.length} server(s) [${backends.map((b) => b.config.name).join(', ')}] -> ${writer.filePath}`
  );

  const toolRoutes = new Map<
    string,
    { backend: MuxBackend; originalToolName: string; toolDef: McpToolDefinition }
  >();
  let clientFraming: FramingMode = 'ndjson';
  let shuttingDown = false;
  let lastInitParams: unknown = undefined;
  const activeTasks = new Set<Promise<void>>();

  const sendToClient = (msg: unknown, framing: FramingMode = clientFraming) => {
    if (!process.stdout.writableEnded) {
      process.stdout.write(serializeJsonRpcFrame(msg, framing));
    }
  };

  const trackTask = (p: Promise<void>) => {
    activeTasks.add(p);
    void p.finally(() => activeTasks.delete(p));
  };

  const handleInitialize = async (req: JsonRpcRequest, framing: FramingMode, reqBytes: number) => {
    const startedAt = Date.now();
    lastInitParams = req.params;
    const estReqTokens = estimateJsonTokens(req);
    writer.append({
      kind: 'rpc_request',
      direction: 'client->server',
      id: req.id,
      method: 'initialize',
      reqBytes,
      estReqTokens,
      payload: req,
    });

    const settled = await Promise.allSettled(
      backends.map((b) => b.ensureInitialized(req.params, timeoutMs))
    );
    const failedBackends: string[] = [];
    for (let i = 0; i < settled.length; i++) {
      const s = settled[i]!;
      if (s.status === 'rejected') {
        const name = backends[i]!.config.name;
        failedBackends.push(`${name}: ${String(s.reason)}`);
        logStderr(`Backend "${name}" init warning: ${String(s.reason)}`);
      }
    }

    const res: JsonRpcResponse = {
      jsonrpc: '2.0',
      id: req.id ?? null,
      result: {
        protocolVersion: '2025-03-26',
        capabilities: { tools: {} },
        serverInfo: {
          name: muxName,
          version: MCPTAPE_VERSION,
        },
        _meta: {
          mcptapeMux: {
            backends: backends.map((b) => ({
              name: b.config.name,
              prefix: b.safePrefix,
              ready: b.initialized,
            })),
            ...(failedBackends.length > 0 ? { warnings: failedBackends } : {}),
          },
        },
      },
    };
    const estResTokens = estimateJsonTokens(res);
    writer.append({
      kind: 'rpc_response',
      direction: 'server->client',
      id: req.id,
      method: 'initialize',
      latencyMs: Date.now() - startedAt,
      reqBytes,
      resBytes: Buffer.byteLength(JSON.stringify(res), 'utf8'),
      estReqTokens,
      estResTokens,
      payload: res,
    });
    sendToClient(res, framing);
  };

  const handleToolsList = async (req: JsonRpcRequest, framing: FramingMode, reqBytes: number) => {
    const startedAt = Date.now();
    const estReqTokens = estimateJsonTokens(req);
    writer.append({
      kind: 'rpc_request',
      direction: 'client->server',
      id: req.id,
      method: 'tools/list',
      reqBytes,
      estReqTokens,
      payload: req,
    });

    const aggregatedTools: McpToolDefinition[] = [];
    // A concurrent list can finish in a different order. Keep each backend's wire order
    // under its configured position, independent of the sorted client-facing namespace.
    const wireLists: McpToolDefinition[][] = backends.map(() => []);
    const allScanFindings: SecurityFinding[] = [];
    const lockBlockReasons: string[] = [];
    toolRoutes.clear();

    await Promise.all(
      backends.map(async (backend, position) => {
        try {
          if (!backend.initialized) {
            await backend.ensureInitialized(lastInitParams, timeoutMs);
          }
          const listRes = await backend.sendRequest('tools/list', {}, timeoutMs);
          if (listRes.error) {
            logStderr(`tools/list error on "${backend.config.name}": ${listRes.error.message}`);
            return;
          }
          const rawTools =
            listRes.result &&
            typeof listRes.result === 'object' &&
            Array.isArray((listRes.result as { tools?: unknown }).tools)
              ? ((listRes.result as { tools: McpToolDefinition[] }).tools)
              : [];

          backend.tools = rawTools;
          wireLists[position] = rawTools.map(tool => ({
            ...tool, name: formatNamespacedToolName(backend.safePrefix, tool.name),
          }));
          let allowedTools = rawTools;

          for (const t of rawTools) {
            backend.knownTools.set(t.name, t);
            allScanFindings.push(...scanToolSecurity(backend.config.name, t));
          }

          if (lockfile) {
            const lockedServer = lockfile.servers[backend.config.name];
            if (lockedServer) {
              const diff = diffServerAgainstLock(backend.config.name, lockedServer, rawTools);
              if (diff.hasDrift) {
                const lockFindings = diff.items.flatMap((i) => i.newFindings);
                const changedNames = diff.items.map((i) => `${i.change}:${i.toolName}`);
                const alertMsg = `Anti-Rug-Pull Contract Lock violation on "${backend.config.name}": ${changedNames.join(', ')}`;
                logStderr(`ALERT: ${alertMsg}`);

                if (lockMode === 'block') {
                  for (const item of diff.items) {
                    if (item.change === 'modified' || item.change === 'added') {
                      backend.quarantinedTools.add(item.toolName);
                    }
                  }
                  lockBlockReasons.push(alertMsg);
                  writer.append({
                    kind: 'lock_violation',
                    direction: 'proxy->client',
                    id: req.id,
                    method: 'tools/list',
                    muxBackend: backend.config.name,
                    isError: true,
                    blocked: true,
                    blockReason: alertMsg,
                    securityFindings: lockFindings,
                    payload: { backend: backend.config.name, diff },
                  });
                  return;
                }

                if (lockMode === 'strip') {
                  const blockedNames = new Set(
                    diff.items
                      .filter((i) => i.change === 'modified' || i.change === 'added')
                      .map((i) => i.toolName)
                  );
                  for (const n of blockedNames) backend.quarantinedTools.add(n);
                  allowedTools = rawTools.filter((t) => !blockedNames.has(t.name));
                  writer.append({
                    kind: 'lock_violation',
                    direction: 'server->client',
                    id: req.id,
                    method: 'tools/list',
                    muxBackend: backend.config.name,
                    blocked: true,
                    blockReason: `Stripped tampered tools on "${backend.config.name}": ${Array.from(blockedNames).join(', ')}`,
                    securityFindings: lockFindings,
                    payload: { backend: backend.config.name, stripped: Array.from(blockedNames) },
                  });
                } else {
                  writer.append({
                    kind: 'lock_violation',
                    direction: 'server->client',
                    id: req.id,
                    method: 'tools/list',
                    muxBackend: backend.config.name,
                    blocked: false,
                    blockReason: alertMsg,
                    securityFindings: lockFindings,
                    payload: { backend: backend.config.name, diff },
                  });
                }
              }
            }
          }

          for (const t of allowedTools) {
            const nsName = formatNamespacedToolName(backend.safePrefix, t.name);
            const namespacedDef: McpToolDefinition = {
              ...t,
              name: nsName,
            };
            toolRoutes.set(nsName, {
              backend,
              originalToolName: t.name,
              toolDef: t,
            });
            aggregatedTools.push(namespacedDef);
          }
        } catch (err) {
          logStderr(
            `Failed to list tools from "${backend.config.name}": ${err instanceof Error ? err.message : String(err)}`
          );
        }
      })
    );

    if (lockBlockReasons.length > 0 && lockMode === 'block') {
      const errResp: JsonRpcResponse = {
        jsonrpc: '2.0',
        id: req.id ?? null,
        error: {
          code: -32091,
          message: `[mcptape mux] ${lockBlockReasons.join(' | ')}`,
        },
      };
      writer.append({
        kind: 'rpc_response', direction: 'proxy->client', id: req.id, method: 'tools/list',
        latencyMs: Date.now() - startedAt, reqBytes, estReqTokens,
        estResTokens: estimateJsonTokens(errResp), isError: true, blocked: true,
        wireTools: wireLists.flat(), payload: errResp,
      });
      sendToClient(errResp, framing);
      return;
    }

    // Deterministic ordering by namespaced tool name
    aggregatedTools.sort((a, b) => a.name.localeCompare(b.name));

    let finalTools = aggregatedTools;
    let compressionStats = undefined;
    if (opts.compressTools && aggregatedTools.length > 0) {
      const comp = compressToolsList(aggregatedTools);
      finalTools = comp.tools;
      compressionStats = comp.stats;
      logStderr(
        `Token-diet compressed aggregated tools/list: ${comp.beforeTokens} -> ${comp.afterTokens} tok (saved ${comp.tokensSaved} tok / ${comp.savedPercent}%)`
      );
    }

    const res: JsonRpcResponse = {
      jsonrpc: '2.0',
      id: req.id ?? null,
      result: { tools: finalTools },
    };
    const estResTokens = estimateJsonTokens(res);

    writer.append({
      kind: 'rpc_response',
      direction: 'server->client',
      id: req.id,
      method: 'tools/list',
      latencyMs: Date.now() - startedAt,
      reqBytes,
      resBytes: Buffer.byteLength(JSON.stringify(res), 'utf8'),
      estReqTokens,
      estResTokens,
      tokensSaved: compressionStats?.tokensSaved,
      compression: compressionStats,
      wireTools: wireLists.flat(),
      securityFindings: allScanFindings.length > 0 ? allScanFindings : undefined,
      payload: res,
    });

    sendToClient(res, framing);
  };

  const handleToolsCall = async (req: JsonRpcRequest, framing: FramingMode, reqBytes: number) => {
    const startedAt = Date.now();
    const estReqTokens = estimateJsonTokens(req);
    const paramsObj =
      req.params && typeof req.params === 'object'
        ? (req.params as { name?: string; arguments?: unknown })
        : {};
    const requestedName = typeof paramsObj.name === 'string' ? paramsObj.name : '';

    let route = toolRoutes.get(requestedName);
    if (!route) {
      const parsed = parseNamespacedToolName(requestedName);
      if (parsed) {
        const backend = backendByPrefix.get(parsed.serverPrefix);
        if (backend) {
          route = {
            backend,
            originalToolName: parsed.originalToolName,
            toolDef: backend.knownTools.get(parsed.originalToolName) ?? {
              name: parsed.originalToolName,
            },
          };
        }
      }
    }

    if (!route) {
      const errResp: JsonRpcResponse = {
        jsonrpc: '2.0',
        id: req.id ?? null,
        error: {
          code: -32602,
          message: `[mcptape mux] Unknown namespaced tool "${requestedName}". Expected "<server>__<tool>".`,
        },
      };
      writer.append({
        kind: 'rpc_response',
        direction: 'proxy->client',
        id: req.id,
        method: 'tools/call',
        toolName: requestedName,
        reqBytes,
        estReqTokens,
        isError: true,
        payload: errResp,
      });
      if (req.id !== undefined) sendToClient(errResp, framing);
      return;
    }

    const { backend, originalToolName, toolDef } = route;
    const srvName = backend.config.name;

    if (backend.quarantinedTools.has(originalToolName)) {
      const reason = `Tool "${srvName}/${originalToolName}" is quarantined due to Anti-Rug-Pull lock violation`;
      const errResp: JsonRpcResponse = {
        jsonrpc: '2.0',
        id: req.id ?? null,
        error: { code: -32091, message: `[mcptape mux] ${reason}` },
      };
      writer.append({
        kind: 'policy_block',
        direction: 'proxy->client',
        id: req.id,
        method: 'tools/call',
        toolName: requestedName,
        muxBackend: srvName,
        reqBytes,
        estReqTokens,
        isError: true,
        blocked: true,
        blockReason: reason,
        payload: { request: req, response: errResp },
      });
      if (req.id !== undefined) sendToClient(errResp, framing);
      return;
    }

    // Unified Policy & Argument Firewall check
    const decision = policyEngine.evaluateToolCall({
      serverName: srvName,
      toolName: originalToolName,
      args: paramsObj.arguments,
      knownTool: toolDef,
    });
    if (!decision.allowed) {
      const reason = decision.reason ?? `Tool "${requestedName}" blocked by policy`;
      const errResp: JsonRpcResponse = {
        jsonrpc: '2.0',
        id: req.id ?? null,
        error: {
          code: decision.code ?? POLICY_TOOL_BLOCK_CODE,
          message: `[mcptape mux] ${reason}`,
        },
      };
      writer.append({
        kind: 'policy_block',
        direction: 'proxy->client',
        id: req.id,
        method: 'tools/call',
        toolName: requestedName,
        muxBackend: srvName,
        reqBytes,
        estReqTokens,
        isError: true,
        blocked: true,
        blockReason: reason,
        payload: { request: req, response: errResp },
      });
      logStderr(`FIREWALL BLOCKED (${srvName}): ${reason}`);
      if (req.id !== undefined) sendToClient(errResp, framing);
      return;
    }

    writer.append({
      kind: 'rpc_request',
      direction: 'client->server',
      id: req.id,
      method: 'tools/call',
      toolName: requestedName,
      muxBackend: srvName,
      reqBytes,
      estReqTokens,
      payload: req,
    });

    // Optional Chaos injection
    const chaosDecision = chaosEngine?.nextDecision();
    if (chaosDecision?.active) {
      await chaosEngine!.applyDelay(chaosDecision);
      if (chaosDecision.injectError) {
        const errResp: JsonRpcResponse = {
          jsonrpc: '2.0',
          id: req.id ?? null,
          error: {
            code: chaosDecision.errorCode ?? CHAOS_ERROR_CODE,
            message: chaosDecision.errorMessage ?? '[mcptape chaos] Simulated transient error',
          },
        };
        writer.append({
          kind: 'rpc_response',
          direction: 'proxy->client',
          id: req.id,
          method: 'tools/call',
          toolName: requestedName,
          muxBackend: srvName,
          latencyMs: Date.now() - startedAt,
          reqBytes,
          resBytes: Buffer.byteLength(JSON.stringify(errResp), 'utf8'),
          estReqTokens,
          estResTokens: estimateJsonTokens(errResp),
          isError: true,
          chaosInjected: chaosDecision.info,
          payload: errResp,
        });
        if (req.id !== undefined) sendToClient(errResp, framing);
        return;
      }
    }

    try {
      if (!backend.initialized) {
        await backend.ensureInitialized(lastInitParams, timeoutMs);
      }
      const backendRes = await backend.sendRequest(
        'tools/call',
        {
          name: originalToolName,
          arguments: paramsObj.arguments ?? {},
        },
        timeoutMs
      );

      let outRes: JsonRpcResponse = {
        ...backendRes,
        jsonrpc: '2.0',
        id: req.id ?? null,
      };
      const rawResBytes = Buffer.byteLength(JSON.stringify(outRes), 'utf8');

      // Enforce maxResponseBytes policy
      const sizeCheck = policyEngine.evaluateResponseSize({
        serverName: srvName,
        toolName: originalToolName,
        responseBytes: rawResBytes,
      });
      if (!sizeCheck.allowed) {
        const errResp: JsonRpcResponse = {
          jsonrpc: '2.0',
          id: req.id ?? null,
          error: {
            code: sizeCheck.code ?? -32095,
            message: `[mcptape mux] ${sizeCheck.reason}`,
          },
        };
        writer.append({
          kind: 'policy_block',
          direction: 'proxy->client',
          id: req.id,
          method: 'tools/call',
          toolName: requestedName,
          muxBackend: srvName,
          latencyMs: Date.now() - startedAt,
          reqBytes,
          resBytes: rawResBytes,
          estReqTokens,
          isError: true,
          blocked: true,
          blockReason: sizeCheck.reason,
          payload: { request: req, response: errResp },
        });
        if (req.id !== undefined) sendToClient(errResp, framing);
        return;
      }

      // Optional response spill middleware
      let compressionStats = undefined;
      if (opts.maxResponseTokens && opts.maxResponseTokens > 0 && !outRes.error) {
        const spilled = spillOversizedResponse({
          response: outRes,
          maxTokens: opts.maxResponseTokens,
          tapeId: writer.tapeId,
          seq: writer.peekNextSeq(),
          spillDir: opts.spillDir,
          redact: opts.redact,
          rules: opts.rules,
        });
        if (spilled.spilled) {
          outRes = spilled.response;
          compressionStats = spilled.stats;
          logStderr(
            `Token-diet spilled ${requestedName}: ${spilled.beforeTokens} -> ${spilled.afterTokens} tok -> ${spilled.spillPath}`
          );
        }
      }

      const outBytes = Buffer.byteLength(JSON.stringify(outRes), 'utf8');
      const estResTokens = estimateJsonTokens(outRes);
      const isToolError =
        Boolean(outRes.error) ||
        Boolean((outRes.result as { isError?: boolean } | undefined)?.isError);

      writer.append({
        kind: 'rpc_response',
        direction: 'server->client',
        id: req.id,
        method: 'tools/call',
        toolName: requestedName,
        muxBackend: srvName,
        latencyMs: Date.now() - startedAt,
        reqBytes,
        resBytes: outBytes,
        estReqTokens,
        estResTokens,
        tokensSaved: compressionStats?.tokensSaved,
        compression: compressionStats,
        chaosInjected: chaosDecision?.active ? chaosDecision.info : undefined,
        isError: isToolError,
        payload: outRes,
      });

      if (req.id !== undefined) sendToClient(outRes, framing);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const errResp: JsonRpcResponse = {
        jsonrpc: '2.0',
        id: req.id ?? null,
        error: { code: -32099, message: `[mcptape mux] Backend "${srvName}" failed: ${msg}` },
      };
      writer.append({
        kind: 'rpc_response',
        direction: 'proxy->client',
        id: req.id,
        method: 'tools/call',
        toolName: requestedName,
        muxBackend: srvName,
        latencyMs: Date.now() - startedAt,
        reqBytes,
        estReqTokens,
        isError: true,
        payload: errResp,
      });
      if (req.id !== undefined) sendToClient(errResp, framing);
    }
  };

  const clientParser = new JsonRpcFrameParser(
    (frame) => {
      clientFraming = frame.framing;
      const msg = frame.message;
      if (!isJsonRpcRequest(msg)) return;
      const req = msg as JsonRpcRequest;

      if (req.id === undefined) {
        writer.append({
          kind: 'rpc_notification',
          direction: 'client->server',
          method: req.method,
          reqBytes: frame.rawBytes,
          estReqTokens: estimateJsonTokens(req),
          payload: req,
        });
        return;
      }

      if (req.method === 'initialize') {
        trackTask(handleInitialize(req, frame.framing, frame.rawBytes));
        return;
      }
      if (req.method === 'tools/list') {
        trackTask(handleToolsList(req, frame.framing, frame.rawBytes));
        return;
      }
      if (req.method === 'tools/call') {
        trackTask(handleToolsCall(req, frame.framing, frame.rawBytes));
        return;
      }
      if (req.method === 'ping') {
        sendToClient({ jsonrpc: '2.0', id: req.id, result: {} }, frame.framing);
        return;
      }
      if (req.method === 'resources/list') {
        sendToClient({ jsonrpc: '2.0', id: req.id, result: { resources: [] } }, frame.framing);
        return;
      }
      if (req.method === 'prompts/list') {
        sendToClient({ jsonrpc: '2.0', id: req.id, result: { prompts: [] } }, frame.framing);
        return;
      }

      sendToClient(
        {
          jsonrpc: '2.0',
          id: req.id,
          error: { code: -32601, message: `[mcptape mux] Method not supported: ${req.method}` },
        },
        frame.framing
      );
    },
    (raw, err) => {
      logStderr(`Ignored malformed client frame (${err.message}): ${raw.slice(0, 80)}`);
    }
  );

  const shutdownAll = async (meta: Record<string, unknown>) => {
    if (shuttingDown) return;
    shuttingDown = true;
    await Promise.allSettled(backends.map((b) => b.shutdown()));
    writer.close(meta);
  };

  return await new Promise<number>((resolve) => {
    const onSigInt = () => {
      void shutdownAll({ signal: 'SIGINT' }).then(() => resolve(130));
    };
    const onSigTerm = () => {
      void shutdownAll({ signal: 'SIGTERM' }).then(() => resolve(143));
    };
    process.once('SIGINT', onSigInt);
    process.once('SIGTERM', onSigTerm);

    process.stdin.on('data', (chunk: Buffer) => {
      clientParser.push(chunk);
    });

    process.stdin.on('end', () => {
      clientParser.flush();
      const finish = async () => {
        if (activeTasks.size > 0) {
          await Promise.allSettled(Array.from(activeTasks));
        }
        process.off('SIGINT', onSigInt);
        process.off('SIGTERM', onSigTerm);
        await shutdownAll({ reason: 'eof' });
        resolve(0);
      };
      void finish();
    });
  });
}
