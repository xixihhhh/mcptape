import fs from 'node:fs';
import path from 'node:path';
import type { JsonRpcRequest, JsonRpcResponse, McpToolDefinition } from '../types.js';
import { MCPTAPE_VERSION } from '../version.js';
import { inspectArgumentsForNetwork } from './ip-ssrf.js';
import { inspectArgumentsForPaths } from './path-guard.js';
import { inspectToolCallResponse } from './response-guard.js';
import {
  GUARD_BLOCK_ERROR_CODE,
  type GuardAuditEvent,
  type GuardBlockResult,
  type GuardEngineOptions,
  type GuardLayer,
  type GuardPolicy,
  type GuardRequestDecision,
  type GuardResponseDecision,
  type GuardSummaryReport,
  type GuardToolAnnotationSnapshot,
} from './types.js';

function matchWildcard(pattern: string, value: string): boolean {
  if (pattern === '*') return true;
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`, 'i').test(value);
}

function matchesAny(patterns: readonly string[] | undefined, value: string): boolean {
  if (!patterns || patterns.length === 0) return false;
  return patterns.some((p) => matchWildcard(p, value));
}

export function loadGuardPolicy(filePath: string): GuardPolicy {
  const abs = path.resolve(filePath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Guard policy file not found: ${filePath}`);
  }
  const raw = fs.readFileSync(abs, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Failed to parse guard policy JSON "${filePath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Guard policy "${filePath}" must be a JSON object.`);
  }
  return parsed as GuardPolicy;
}

export class GuardEngine {
  public readonly policy: GuardPolicy;
  public readonly workspace?: string;
  public readonly strictMode: boolean;
  private readonly now: () => number;
  private readonly startedAtMs: number;
  private readonly startedAtIso: string;

  private readonly tools = new Map<string, GuardToolAnnotationSnapshot>();
  private readonly events: GuardAuditEvent[] = [];
  private readonly callTimestampsMs: number[] = [];
  private seq = 0;

  private requestsSeen = 0;
  private toolCallsSeen = 0;
  private toolCallsForwarded = 0;
  private allowedCount = 0;
  private blockedCount = 0;
  private redactedResponses = 0;
  private redactedSecrets = 0;
  private warnedResponses = 0;
  private readonly blockedByLayer: Record<GuardLayer, number> = {
    path_sandbox: 0,
    network_ssrf: 0,
    response_secret: 0,
    response_injection: 0,
    tool_circuit_breaker: 0,
  };

  constructor(opts: GuardEngineOptions = {}) {
    this.policy = opts.policy ?? {};
    this.strictMode = this.policy.strictMode !== false;
    const rawWs = opts.workspace ?? this.policy.workspace;
    this.workspace = rawWs ? path.resolve(rawWs) : undefined;
    this.now = opts.now ?? (() => Date.now());
    this.startedAtMs = this.now();
    this.startedAtIso = new Date(this.startedAtMs).toISOString();
  }

  public recordEvent(
    event: Omit<GuardAuditEvent, 'seq' | 'timestamp'>
  ): GuardAuditEvent {
    const full: GuardAuditEvent = {
      seq: ++this.seq,
      timestamp: new Date(this.now()).toISOString(),
      ...event,
    };
    this.events.push(full);
    return full;
  }

  public registerUpstreamTools(toolDefs: readonly McpToolDefinition[]): void {
    for (const def of toolDefs) {
      if (!def || typeof def.name !== 'string') continue;
      this.tools.set(def.name, {
        definition: def,
        destructiveHint: def.annotations?.destructiveHint === true,
        readOnlyHint: def.annotations?.readOnlyHint === true,
      });
    }
  }

  public getKnownTool(name: string): GuardToolAnnotationSnapshot | undefined {
    return this.tools.get(name);
  }

  private makeBlock(
    req: JsonRpcRequest,
    toolName: string,
    layer: GuardLayer,
    rule: string,
    reason: string,
    evidence?: string
  ): GuardBlockResult {
    this.blockedCount += 1;
    this.blockedByLayer[layer] += 1;

    const errorResponse: JsonRpcResponse = {
      jsonrpc: '2.0',
      id: req.id ?? null,
      error: {
        code: GUARD_BLOCK_ERROR_CODE,
        message: `[mcptape guard] ${reason}`,
        data: {
          guard: true,
          layer,
          rule,
          toolName,
          ...(evidence ? { evidence } : {}),
        },
      },
    };

    return {
      allowed: false,
      layer,
      rule,
      reason,
      evidence,
      errorResponse,
    };
  }

  /**
   * Evaluates an incoming client -> upstream JSON-RPC request across Layers 1, 2, and 4.
   * When blocked, the caller MUST NOT forward the frame to the upstream MCP server.
   */
  public inspectRequest(req: JsonRpcRequest): GuardRequestDecision {
    this.requestsSeen += 1;

    if (req.method !== 'tools/call') {
      this.allowedCount += 1;
      return { allowed: true };
    }

    const params =
      req.params && typeof req.params === 'object'
        ? (req.params as Record<string, unknown>)
        : {};
    const toolName = typeof params.name === 'string' ? params.name : '';
    const args = params.arguments;

    this.toolCallsSeen += 1;

    // Layer 4: Tool allow/deny, destructiveHint circuit breaker & session/minute rate limit
    const tp = this.policy.toolPolicy ?? {};
    if (matchesAny(tp.deny, toolName)) {
      return this.makeBlock(
        req,
        toolName,
        'tool_circuit_breaker',
        'TOOL_DENYLIST',
        `Tool "${toolName}" is blocked by toolPolicy.deny`
      );
    }

    if (tp.allow && tp.allow.length > 0 && !matchesAny(tp.allow, toolName)) {
      return this.makeBlock(
        req,
        toolName,
        'tool_circuit_breaker',
        'TOOL_NOT_ALLOWLISTED',
        `Tool "${toolName}" is not permitted by toolPolicy.allow`
      );
    }

    const blockDestructive = tp.blockDestructive ?? this.strictMode;
    const known = this.tools.get(toolName);
    if (
      blockDestructive &&
      known?.destructiveHint === true &&
      !matchesAny(tp.allowDestructive, toolName)
    ) {
      return this.makeBlock(
        req,
        toolName,
        'tool_circuit_breaker',
        'DESTRUCTIVE_HINT_BLOCKED',
        `Destructive tool "${toolName}" (annotations.destructiveHint=true) blocked by strict runtime circuit breaker`
      );
    }

    if (
      typeof tp.maxCallsPerSession === 'number' &&
      tp.maxCallsPerSession >= 0 &&
      this.toolCallsForwarded >= tp.maxCallsPerSession
    ) {
      return this.makeBlock(
        req,
        toolName,
        'tool_circuit_breaker',
        'SESSION_RATE_LIMIT',
        `Session call limit exceeded (${tp.maxCallsPerSession} tools/call per session) while invoking "${toolName}"`
      );
    }

    if (typeof tp.maxCallsPerMinute === 'number' && tp.maxCallsPerMinute >= 0) {
      const nowMs = this.now();
      const cutoff = nowMs - 60_000;
      while (this.callTimestampsMs.length > 0 && this.callTimestampsMs[0]! < cutoff) {
        this.callTimestampsMs.shift();
      }
      if (this.callTimestampsMs.length >= tp.maxCallsPerMinute) {
        return this.makeBlock(
          req,
          toolName,
          'tool_circuit_breaker',
          'MINUTE_RATE_LIMIT',
          `Rate limit exceeded (${tp.maxCallsPerMinute} calls/min) while invoking "${toolName}"`
        );
      }
    }

    // Layer 1: Sensitive path & workspace escape sandbox
    const pathViolation = inspectArgumentsForPaths(args, this.workspace, this.policy.pathPolicy);
    if (pathViolation) {
      return this.makeBlock(
        req,
        toolName,
        'path_sandbox',
        pathViolation.rule,
        pathViolation.reason,
        pathViolation.pathValue
      );
    }

    // Layer 2: Outbound URL domain allowlist & IPv4/IPv6 SSRF protection
    const netViolation = inspectArgumentsForNetwork(args, this.policy.networkPolicy);
    if (netViolation) {
      return this.makeBlock(
        req,
        toolName,
        'network_ssrf',
        netViolation.rule,
        netViolation.reason,
        netViolation.url
      );
    }

    this.toolCallsForwarded += 1;
    this.allowedCount += 1;
    this.callTimestampsMs.push(this.now());
    return { allowed: true };
  }

  /**
   * Evaluates an upstream -> client JSON-RPC response.
   * Captures tools/list annotations (destructiveHint) and enforces Layer 3 (secret redaction & indirect prompt injection).
   */
  public inspectResponse(
    response: JsonRpcResponse,
    context: { method?: string; toolName?: string }
  ): GuardResponseDecision {
    if (
      context.method === 'tools/list' &&
      response.result &&
      typeof response.result === 'object' &&
      Array.isArray((response.result as { tools?: unknown }).tools)
    ) {
      const toolList = (response.result as { tools: McpToolDefinition[] }).tools;
      this.registerUpstreamTools(toolList);
      return {
        action: 'allow',
        response,
        redactionCount: 0,
        redactedTypes: [],
        injectionDetections: [],
      };
    }

    if (context.method !== 'tools/call') {
      return {
        action: 'allow',
        response,
        redactionCount: 0,
        redactedTypes: [],
        injectionDetections: [],
      };
    }

    const decision = inspectToolCallResponse(
      response,
      context.toolName,
      this.policy.responsePolicy
    );

    if (decision.redactionCount > 0) {
      this.redactedResponses += 1;
      this.redactedSecrets += decision.redactionCount;
    }

    if (decision.action === 'block') {
      this.blockedCount += 1;
      this.blockedByLayer.response_injection += 1;
    } else if (decision.action === 'warn') {
      this.warnedResponses += 1;
    }

    return decision;
  }

  public buildSummaryReport(meta: {
    command?: string[];
    policyPath?: string;
    recordPath?: string;
  } = {}): GuardSummaryReport {
    const endedAtMs = this.now();
    const discoveredTools = Array.from(this.tools.values())
      .map((t) => ({
        name: t.definition.name,
        destructiveHint: t.destructiveHint,
        readOnlyHint: t.readOnlyHint,
      }))
      .sort((a, b) => a.name.localeCompare(b.name));

    return {
      version: MCPTAPE_VERSION,
      startedAt: this.startedAtIso,
      endedAt: new Date(endedAtMs).toISOString(),
      durationMs: Math.max(0, endedAtMs - this.startedAtMs),
      command: meta.command,
      workspace: this.workspace,
      strictMode: this.strictMode,
      policyPath: meta.policyPath,
      recordPath: meta.recordPath,
      totals: {
        requestsSeen: this.requestsSeen,
        toolCallsSeen: this.toolCallsSeen,
        toolCallsForwarded: this.toolCallsForwarded,
        allowed: this.allowedCount,
        blocked: this.blockedCount,
        redactedResponses: this.redactedResponses,
        redactedSecrets: this.redactedSecrets,
        warnedResponses: this.warnedResponses,
      },
      blockedByLayer: { ...this.blockedByLayer },
      discoveredTools,
      destructiveTools: discoveredTools.filter((t) => t.destructiveHint).map((t) => t.name),
      events: [...this.events],
    };
  }
}
