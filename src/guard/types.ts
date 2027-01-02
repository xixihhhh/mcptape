import type { JsonRpcId, JsonRpcResponse, McpToolDefinition } from '../types.js';

/** Standard JSON-RPC 2.0 application error code for MCPTape runtime guard blocks. */
export const GUARD_BLOCK_ERROR_CODE = -32003;

export type GuardLayer =
  | 'path_sandbox'
  | 'network_ssrf'
  | 'response_secret'
  | 'response_injection'
  | 'tool_circuit_breaker';

export type GuardPromptInjectionAction = 'block' | 'warn' | 'allow';

export interface GuardPathPolicy {
  enabled?: boolean;
  /** Enforce that relative traversal and absolute paths stay inside the configured workspace. */
  enforceWorkspace?: boolean;
  /** Additional sensitive path fragments or filenames to block. */
  blockedPaths?: string[];
  /** Explicit path prefixes allowed inside or outside default checks (still subject to traversal checks unless matched). */
  allowPaths?: string[];
  /** Allow `..` path segments when no workspace is set (default: false). */
  allowTraversal?: boolean;
}

export interface GuardNetworkPolicy {
  enabled?: boolean;
  /** Explicit allowlist of permitted outbound domains (e.g. "api.github.com", "*.example.org"). Empty/omitted allows public domains while still blocking SSRF IPs. */
  allowedDomains?: string[];
  /** Block all private, loopback, link-local, metadata, NAT64, 6to4, ULA & IPv4-mapped IPv6 targets (default: true). */
  blockPrivateIps?: boolean;
  /** Block non-HTTP(S) URL schemes like file://, gopher://, dict://, ftp:// (default: true). */
  blockNonHttp?: boolean;
}

export interface GuardResponsePolicy {
  enabled?: boolean;
  /** Irreversibly redact secret-like tokens in tool responses as [REDACTED:SECRET] (default: true). */
  redactSecrets?: boolean;
  /** Action when indirect prompt injection or Trojan Source BiDi characters appear in tool output (default: "block"). */
  promptInjectionAction?: GuardPromptInjectionAction;
  /** Strip BiDi/invisible Unicode characters in warn mode (default: true). */
  stripBidi?: boolean;
}

export interface GuardToolPolicy {
  /** Allowlist of permitted tool names (supports "*" wildcard). Empty/omitted allows all non-denied tools. */
  allow?: string[];
  /** Denylist of blocked tool names (supports "*" wildcard). */
  deny?: string[];
  /** Automatically block tools whose upstream tools/list annotations.destructiveHint === true unless listed in allowDestructive (default: follows strictMode, true). */
  blockDestructive?: boolean;
  /** Explicit destructive tool names permitted to run even when blockDestructive is true. */
  allowDestructive?: string[];
  /** Maximum total tools/call invocations allowed in a single guard session. */
  maxCallsPerSession?: number;
  /** Maximum tools/call invocations allowed in any 60-second sliding window. */
  maxCallsPerMinute?: number;
}

export interface GuardPolicy {
  version?: number;
  workspace?: string;
  /** Strict security posture (default: true). Enables automatic destructiveHint circuit breaking. */
  strictMode?: boolean;
  pathPolicy?: GuardPathPolicy;
  networkPolicy?: GuardNetworkPolicy;
  responsePolicy?: GuardResponsePolicy;
  toolPolicy?: GuardToolPolicy;
}

export interface GuardBlockResult {
  allowed: false;
  layer: GuardLayer;
  rule: string;
  reason: string;
  evidence?: string;
  errorResponse: JsonRpcResponse;
}

export interface GuardAllowResult {
  allowed: true;
}

export type GuardRequestDecision = GuardAllowResult | GuardBlockResult;

export interface GuardResponseDecision {
  action: 'allow' | 'redact' | 'warn' | 'block';
  response: JsonRpcResponse;
  redactionCount: number;
  redactedTypes: string[];
  injectionDetections: string[];
  layer?: GuardLayer;
  rule?: string;
  reason?: string;
}

export type GuardEventKind =
  | 'session_start'
  | 'tools_discovered'
  | 'allow'
  | 'block'
  | 'redact'
  | 'warn'
  | 'session_end';

export interface GuardAuditEvent {
  seq: number;
  timestamp: string;
  kind: GuardEventKind;
  direction: 'client->server' | 'server->client' | 'guard->client' | 'meta';
  id?: JsonRpcId;
  method?: string;
  toolName?: string;
  layer?: GuardLayer;
  rule?: string;
  reason?: string;
  evidence?: string;
  redactionCount?: number;
  redactedTypes?: string[];
  injectionDetections?: string[];
  latencyMs?: number;
  meta?: Record<string, unknown>;
}

export interface GuardSummaryReport {
  version: string;
  startedAt: string;
  endedAt: string;
  durationMs: number;
  command?: string[];
  workspace?: string;
  strictMode: boolean;
  policyPath?: string;
  recordPath?: string;
  totals: {
    requestsSeen: number;
    toolCallsSeen: number;
    toolCallsForwarded: number;
    allowed: number;
    blocked: number;
    redactedResponses: number;
    redactedSecrets: number;
    warnedResponses: number;
  };
  blockedByLayer: Record<GuardLayer, number>;
  discoveredTools: Array<{
    name: string;
    destructiveHint: boolean;
    readOnlyHint: boolean;
  }>;
  destructiveTools: string[];
  events: GuardAuditEvent[];
}

export interface GuardEngineOptions {
  policy?: GuardPolicy;
  workspace?: string;
  now?: () => number;
}

export interface GuardToolAnnotationSnapshot {
  definition: McpToolDefinition;
  destructiveHint: boolean;
  readOnlyHint: boolean;
}
