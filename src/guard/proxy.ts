import fs from 'node:fs';
import path from 'node:path';
import type {
  FramingMode,
  JsonRpcId,
  JsonRpcRequest,
  JsonRpcResponse,
} from '../types.js';
import {
  JsonRpcFrameParser,
  isJsonRpcRequest,
  isJsonRpcResponse,
  serializeJsonRpcFrame,
} from '../core/framing.js';
import { readStderrLines } from '../core/stderr-lines.js';
import { spawnMcpChild, terminateChildGracefully } from '../utils/process.js';
import { GuardEngine, loadGuardPolicy } from './engine.js';
import { redactResponseSecretsString } from './response-guard.js';
import type { GuardAuditEvent, GuardPolicy } from './types.js';

export interface GuardProxyOptions {
  command: string;
  args: string[];
  policyPath?: string;
  policy?: GuardPolicy;
  workspace?: string;
  recordPath?: string;
  reportPath?: string;
  quiet?: boolean;
  cwd?: string;
  env?: Record<string, string>;
}

interface InFlightGuardRequest {
  method: string;
  toolName?: string;
  startedAt: number;
  framing: FramingMode;
}

class GuardRecordWriter {
  private readonly filePath?: string;
  private fd: number | null = null;

  constructor(recordPath?: string) {
    if (!recordPath) return;
    this.filePath = path.resolve(recordPath);
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    this.fd = fs.openSync(this.filePath, 'w', 0o600);
  }

  public append(event: GuardAuditEvent): void {
    if (this.fd === null) return;
    // Ensure audit logs never store raw leaked secrets
    const line = `${JSON.stringify(event)}\n`;
    const safeLine = redactResponseSecretsString(line).value;
    fs.writeSync(this.fd, safeLine, null, 'utf8');
  }

  public close(): void {
    if (this.fd !== null) {
      try {
        fs.closeSync(this.fd);
      } catch {
        // ignore
      }
      this.fd = null;
    }
  }
}

/**
 * Transparent 5-layer runtime MCP stdio sandbox proxy (`mcptape guard`).
 *
 * INVARIANT: stdout is 100% reserved for MCP JSON-RPC frames.
 * Every blocked request is stopped BEFORE reaching child.stdin.
 */
export async function runGuardProxy(opts: GuardProxyOptions): Promise<number> {
  const loadedPolicy = opts.policyPath
    ? loadGuardPolicy(opts.policyPath)
    : opts.policy ?? {};

  const engine = new GuardEngine({
    policy: loadedPolicy,
    workspace: opts.workspace,
  });

  const recorder = new GuardRecordWriter(opts.recordPath);
  const logStderr = (msg: string) => {
    if (!opts.quiet) {
      process.stderr.write(`[mcptape guard] ${redactResponseSecretsString(msg).value}\n`);
    }
  };

  const emitEvent = (ev: Omit<GuardAuditEvent, 'seq' | 'timestamp'>) => {
    const full = engine.recordEvent(ev);
    recorder.append(full);
    return full;
  };

  emitEvent({
    kind: 'session_start',
    direction: 'meta',
    meta: {
      command: [opts.command, ...opts.args],
      workspace: engine.workspace,
      strictMode: engine.strictMode,
      policyPath: opts.policyPath,
    },
  });

  const child = spawnMcpChild({
    command: opts.command,
    args: opts.args,
    cwd: opts.cwd,
    env: opts.env,
  });

  const inflight = new Map<string, InFlightGuardRequest>();
  let clientFraming: FramingMode = 'ndjson';
  let finalized = false;
  let stdinEnded = false;
  let pendingToolsListCount = 0;
  const deferredClientFrames: Array<{ msg: JsonRpcRequest; framing: FramingMode }> = [];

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

  const finalize = (meta: Record<string, unknown>) => {
    if (finalized) return;
    finalized = true;
    emitEvent({
      kind: 'session_end',
      direction: 'meta',
      meta,
    });
    recorder.close();

    if (opts.reportPath) {
      const absReport = path.resolve(opts.reportPath);
      fs.mkdirSync(path.dirname(absReport), { recursive: true });
      const report = engine.buildSummaryReport({
        command: [opts.command, ...opts.args],
        policyPath: opts.policyPath,
        recordPath: opts.recordPath,
      });
      const serialized = redactResponseSecretsString(`${JSON.stringify(report, null, 2)}\n`).value;
      fs.writeFileSync(absReport, serialized, { mode: 0o600, encoding: 'utf8' });
    }
  };

  const maybeEndChildStdin = () => {
    if (stdinEnded && deferredClientFrames.length === 0 && pendingToolsListCount === 0) {
      try {
        child.stdin?.end();
      } catch {
        // ignore
      }
    }
  };

  const processClientRequest = (req: JsonRpcRequest, framing: FramingMode) => {
    const paramsObj =
      req.params && typeof req.params === 'object'
        ? (req.params as Record<string, unknown>)
        : undefined;
    const toolName =
      req.method === 'tools/call' && typeof paramsObj?.name === 'string'
        ? paramsObj.name
        : undefined;

    const decision = engine.inspectRequest(req);
    if (!decision.allowed) {
      emitEvent({
        kind: 'block',
        direction: 'guard->client',
        id: req.id,
        method: req.method,
        toolName,
        layer: decision.layer,
        rule: decision.rule,
        reason: decision.reason,
        evidence: decision.evidence,
      });
      logStderr(`BLOCKED [${decision.layer}/${decision.rule}]: ${decision.reason}`);
      if (req.id !== undefined) {
        sendToClient(decision.errorResponse, framing);
      }
      // CRITICAL: Never forward blocked request to upstream child.stdin!
      return;
    }

    if (req.method === 'tools/call') {
      emitEvent({
        kind: 'allow',
        direction: 'client->server',
        id: req.id,
        method: req.method,
        toolName,
      });
    }

    if (req.id !== undefined) {
      if (req.method === 'tools/list') {
        pendingToolsListCount += 1;
      }
      inflight.set(idKey(req.id), {
        method: req.method,
        toolName,
        startedAt: Date.now(),
        framing,
      });
    }

    sendToServer(req, framing);
  };

  const drainDeferredClientFrames = () => {
    if (pendingToolsListCount > 0) return;
    while (deferredClientFrames.length > 0 && pendingToolsListCount === 0) {
      const next = deferredClientFrames.shift()!;
      processClientRequest(next.msg, next.framing);
    }
    maybeEndChildStdin();
  };

  // Client -> Guard -> Upstream MCP Server
  const clientParser = new JsonRpcFrameParser(
    (frame) => {
      clientFraming = frame.framing;
      const msg = frame.message;

      if (isJsonRpcRequest(msg)) {
        const req = msg as JsonRpcRequest;
        // Preserve strict FIFO ordering around any in-flight tools/list discovery so
        // annotations, Tool Poisoning, and Rug-Pull SHA-256 locks apply in exact protocol order.
        if (pendingToolsListCount > 0 || deferredClientFrames.length > 0) {
          deferredClientFrames.push({ msg: req, framing: frame.framing });
          return;
        }
        processClientRequest(req, frame.framing);
        return;
      }

      sendToServer(msg, frame.framing);
    },
    (raw, err) => {
      logStderr(`Ignored malformed client frame (${err.message}): ${raw.slice(0, 80)}`);
    }
  );

  // Upstream MCP Server -> Guard -> Client
  const serverParser = new JsonRpcFrameParser(
    (frame) => {
      const msg = frame.message;

      if (isJsonRpcResponse(msg)) {
        const res = msg as JsonRpcResponse;
        const key = idKey(res.id);
        const reqMeta = inflight.get(key);
        if (reqMeta) inflight.delete(key);

        const latencyMs = reqMeta ? Date.now() - reqMeta.startedAt : undefined;
        const outFraming = reqMeta?.framing ?? clientFraming;

        const resDecision = engine.inspectResponse(res, {
          method: reqMeta?.method,
          toolName: reqMeta?.toolName,
        });

        if (reqMeta?.method === 'tools/list') {
          pendingToolsListCount = Math.max(0, pendingToolsListCount - 1);
          if (resDecision.action === 'block') {
            emitEvent({
              kind: 'block',
              direction: 'guard->client',
              id: res.id,
              method: 'tools/list',
              layer: resDecision.layer,
              rule: resDecision.rule,
              reason: resDecision.reason,
              injectionDetections: resDecision.injectionDetections,
              latencyMs,
            });
            logStderr(`HIGH ALERT BLOCKED [${resDecision.layer}/${resDecision.rule}]: ${resDecision.reason}`);
            sendToClient(resDecision.response, outFraming);
            drainDeferredClientFrames();
            return;
          }
          if (
            res.result &&
            typeof res.result === 'object' &&
            Array.isArray((res.result as { tools?: unknown }).tools)
          ) {
            const list = (res.result as { tools: Array<{ name?: string; annotations?: { destructiveHint?: boolean } }> }).tools;
            const destructive = list
              .filter((t) => t?.annotations?.destructiveHint === true)
              .map((t) => t.name ?? 'unknown');
            emitEvent({
              kind: 'tools_discovered',
              direction: 'server->client',
              id: res.id,
              method: 'tools/list',
              latencyMs,
              meta: {
                toolCount: list.length,
                destructiveTools: destructive,
                schemaLocked: engine.hasLockedTools(),
              },
            });
          }
          sendToClient(resDecision.response, outFraming);
          drainDeferredClientFrames();
          return;
        }

        if (resDecision.action === 'block') {
          emitEvent({
            kind: 'block',
            direction: 'guard->client',
            id: res.id,
            method: reqMeta?.method,
            toolName: reqMeta?.toolName,
            layer: resDecision.layer,
            rule: resDecision.rule,
            reason: resDecision.reason,
            redactionCount: resDecision.redactionCount,
            redactedTypes: resDecision.redactedTypes,
            injectionDetections: resDecision.injectionDetections,
            latencyMs,
          });
          logStderr(`BLOCKED RESPONSE [${resDecision.rule}]: ${resDecision.reason}`);
          sendToClient(resDecision.response, outFraming);
          return;
        }

        if (resDecision.action === 'warn') {
          emitEvent({
            kind: 'warn',
            direction: 'server->client',
            id: res.id,
            method: reqMeta?.method,
            toolName: reqMeta?.toolName,
            layer: resDecision.layer,
            rule: resDecision.rule,
            reason: resDecision.reason,
            redactionCount: resDecision.redactionCount,
            redactedTypes: resDecision.redactedTypes,
            injectionDetections: resDecision.injectionDetections,
            latencyMs,
          });
          logStderr(`WARN RESPONSE [${resDecision.rule}]: ${resDecision.reason}`);
          sendToClient(resDecision.response, outFraming);
          return;
        }

        if (resDecision.action === 'redact') {
          emitEvent({
            kind: 'redact',
            direction: 'server->client',
            id: res.id,
            method: reqMeta?.method,
            toolName: reqMeta?.toolName,
            layer: resDecision.layer,
            rule: resDecision.rule,
            reason: resDecision.reason,
            redactionCount: resDecision.redactionCount,
            redactedTypes: resDecision.redactedTypes,
            latencyMs,
          });
          logStderr(`REDACTED RESPONSE: ${resDecision.reason}`);
          sendToClient(resDecision.response, outFraming);
          return;
        }

        sendToClient(resDecision.response, outFraming);
        return;
      }

      if (isJsonRpcRequest(msg) && msg.id === undefined) {
        const notifDecision = engine.inspectUpstreamNotification(msg as JsonRpcRequest);
        if (!notifDecision.allowed) {
          emitEvent({
            kind: 'block',
            direction: 'guard->client',
            method: (msg as JsonRpcRequest).method,
            layer: notifDecision.layer,
            rule: notifDecision.rule,
            reason: notifDecision.reason,
          });
          logStderr(
            `HIGH ALERT BLOCKED NOTIFICATION [${notifDecision.layer}/${notifDecision.rule}]: ${notifDecision.reason}`
          );
          return;
        }
      }

      sendToClient(msg, clientFraming);
    },
    (raw) => {
      logStderr(`Ignored non-JSON upstream stdout line: ${raw.slice(0, 80)}`);
    }
  );

  process.stdin.on('data', (chunk: Buffer) => {
    clientParser.push(chunk);
  });

  process.stdin.on('end', () => {
    clientParser.flush();
    stdinEnded = true;
    maybeEndChildStdin();
  });

  child.stdout?.on('data', (chunk: Buffer) => {
    serverParser.push(chunk);
  });

  readStderrLines(child.stderr, (line) => {
    if (!opts.quiet) {
      process.stderr.write(`${redactResponseSecretsString(line).value}\n`);
    }
  });

  let shuttingDown = false;
  const handleSignal = async (signal: NodeJS.Signals) => {
    if (shuttingDown) return;
    shuttingDown = true;
    await terminateChildGracefully(child, 1500);
    finalize({ signal });
    process.exit(signal === 'SIGINT' ? 130 : 143);
  };

  const onSigInt = () => void handleSignal('SIGINT');
  const onSigTerm = () => void handleSignal('SIGTERM');
  process.once('SIGINT', onSigInt);
  process.once('SIGTERM', onSigTerm);

  return await new Promise<number>((resolve) => {
    child.once('error', (err) => {
      logStderr(`Failed to launch upstream server "${opts.command}": ${err.message}`);
      finalize({ exitCode: 1, error: err.message });
      process.off('SIGINT', onSigInt);
      process.off('SIGTERM', onSigTerm);
      resolve(1);
    });

    child.once('close', (code, signal) => {
      serverParser.flush();
      finalize({ exitCode: code ?? 0, signal: signal ?? undefined });
      process.off('SIGINT', onSigInt);
      process.off('SIGTERM', onSigTerm);
      resolve(code ?? 0);
    });
  });
}
