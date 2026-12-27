import type { JsonRpcRequest, JsonRpcResponse, TapeRecord } from '../types.js';
import { sha256Hex } from '../utils/canonical.js';
import { MCPTAPE_VERSION } from '../version.js';
import { redactRecord } from './tape.js';
import { redactString, type CustomRule } from './redact.js';
import { estimateJsonTokens } from './tokens.js';

type Attribute = {
  key: string;
  value: { stringValue: string } | { intValue: string } | { doubleValue: number } | { boolValue: boolean };
};
interface OtlpSpan {
  traceId: string;
  spanId: string;
  name: string;
  kind: 3;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: Attribute[];
  status: { code: 1 | 2; message?: string };
}

export interface OtlpTraces {
  resourceSpans: {
    resource: { attributes: Attribute[] };
    scopeSpans: { scope: { name: string; version: string }; spans: OtlpSpan[] }[];
  }[];
}

function attr(key: string, value: string | boolean | number): Attribute {
  if (typeof value === 'boolean') return { key, value: { boolValue: value } };
  if (typeof value === 'string') return { key, value: { stringValue: value } };
  return Number.isSafeInteger(value)
    ? { key, value: { intValue: String(value) } }
    : { key, value: { doubleValue: value } };
}

function timestamp(record: TapeRecord): bigint {
  const ms = Date.parse(record.timestamp);
  if (!Number.isFinite(ms) || ms < 0) throw new Error(`Invalid timestamp at tape sequence ${record.seq}.`);
  const fraction = record.timestamp.match(/\.(\d+)(?:Z|[+-]\d\d:\d\d)$/)?.[1] ?? '';
  const ns = BigInt(ms) * 1_000_000n + BigInt(fraction.slice(3, 9).padEnd(6, '0'));
  if (ns > 18_446_744_073_709_551_615n) throw new Error('Timestamp outside OTLP range.');
  return ns;
}

function argumentSummary(args: unknown, rules: readonly CustomRule[]): string {
  if (!args || typeof args !== 'object') return '{}';
  // No argument literals, response bodies, error text, credentials or correlation IDs in traces.
  const entries = Object.entries(args).slice(0, 24).map(([key, value]) => [
    redactString(key, rules).value.slice(0, 64),
    typeof value === 'string' && value.startsWith('[REDACTED:') ? 'redacted'
      : Array.isArray(value) ? 'array' : value === null ? 'null' : typeof value,
  ]);
  return JSON.stringify(Object.fromEntries(entries));
}

interface Exchange {
  request?: TapeRecord;
  response: TapeRecord;
  ordinal: number;
}

/** Correlate on session, server and the typed ID. Inline denials have no separate request. */
function exchanges(records: TapeRecord[]): Exchange[] {
  const pending = new Map<string, { request: TapeRecord; ordinal: number }>();
  const pairs: Exchange[] = [];
  for (const [ordinal, record] of records.entries()) {
    const payload = record.payload as { id?: unknown; request?: JsonRpcRequest; response?: JsonRpcResponse;
      blockedResponse?: JsonRpcResponse; result?: unknown; error?: unknown } | undefined;
    const id = record.id !== undefined ? record.id : payload?.id ?? payload?.request?.id ?? payload?.response?.id;
    if (id === undefined) continue;
    const key = JSON.stringify([record.sessionId, record.serverName, id]);
    if (record.kind === 'rpc_request') {
      pending.set(key, { request: record, ordinal });
      continue;
    }
    const lock = record.kind === 'lock_violation';
    if (record.kind !== 'rpc_response' && record.kind !== 'policy_block' && !lock) continue;
    // Mux can emit informational per-backend lock notices before the actual response.
    if (lock && !payload?.blockedResponse && !payload?.result && !payload?.error && (record.muxBackend || !record.blocked)) continue;
    const start = pending.get(key);
    pending.delete(key);
    pairs.push({ ...start, response: record, ordinal: start?.ordinal ?? ordinal });
  }
  return pairs.sort((a, b) => a.ordinal - b.ordinal);
}

/** A local ExportTraceServiceRequest following OTLP JSON protobuf encoding. */
export function exportOtlp(records: TapeRecord[], rules: readonly CustomRule[] = []): OtlpTraces {
  const groups = new Map<string, OtlpTraces['resourceSpans'][number]>();
  for (const pair of exchanges(records)) {
    const end = redactRecord(pair.response, rules);
    const start = pair.request && redactRecord(pair.request, rules);
    const body = end.payload as (JsonRpcResponse & {
      request?: JsonRpcRequest; response?: JsonRpcResponse; blockedResponse?: JsonRpcResponse;
    }) | undefined;
    const request = (start?.payload ?? body?.request) as JsonRpcRequest | undefined;
    const response = body?.response ?? body?.blockedResponse ?? body;
    const params = request?.params as { name?: string; arguments?: unknown } | undefined;
    const method = redactString(start?.method ?? end.method ?? request?.method ?? 'unknown', rules).value;
    const tool = start?.toolName ?? end.toolName ?? (method === 'tools/call' ? params?.name : undefined);
    const server = end.serverName || 'mcp';
    const stripped = end.kind === 'lock_violation' && end.blocked && !end.isError && !body?.blockedResponse;
    const blocked = end.kind === 'policy_block' || (Boolean(end.blocked) && !stripped);
    const error = response?.error;
    const failed = Boolean(blocked || error || end.isError || (response?.result as { isError?: boolean })?.isError);
    const endNs = timestamp(end);
    const elapsed = end.latencyMs;
    const elapsedNs = typeof elapsed === 'number' && Number.isFinite(elapsed) && elapsed >= 0
      ? BigInt(Math.round(elapsed * 1_000_000)) : 0n;
    const startNs = start ? timestamp(start) : endNs - elapsedNs;
    if (startNs < 0 || startNs > endNs) throw new Error(`Invalid span duration at sequence ${end.seq}.`);
    const requestTokens = start?.estReqTokens ?? end.estReqTokens ?? estimateJsonTokens(request);
    const after = end.compression?.afterTokens ?? end.estResTokens ?? estimateJsonTokens(response);
    const before = end.compression?.beforeTokens ?? after + (end.tokensSaved ?? 0);
    const attributes = [
      attr('mcp.server', server), attr('mcp.method', method), attr('rpc.method', method),
      attr('mcptape.duration_ms', Number(endNs - startNs) / 1e6),
      attr('mcptape.tokens.request', requestTokens), attr('mcptape.tokens.before', before),
      attr('mcptape.tokens.after', after), attr('mcptape.tokens.estimated', true),
      attr('mcptape.firewall.decision', blocked ? 'block' : stripped ? 'strip' : 'allow'),
      attr('mcptape.redacted', Boolean(start?.redacted || end.redacted)),
    ];
    if (typeof elapsed === 'number' && Number.isFinite(elapsed)) attributes.push(attr('mcptape.latency_ms', elapsed));
    if (tool) attributes.push(attr('gen_ai.tool.name', tool));
    if (params?.arguments !== undefined) attributes.push(attr('mcptape.arguments.summary', argumentSummary(params.arguments, rules)));
    if (error?.code !== undefined) attributes.push(attr('rpc.jsonrpc.error_code', error.code));
    if (failed) attributes.push(attr('error.type', String(error?.code ?? (blocked ? 'policy_block' : 'tool_error'))));
    const traceId = sha256Hex(JSON.stringify([pair.response.serverName, pair.response.sessionId])).slice(0, 32);
    const span: OtlpSpan = {
      traceId, spanId: sha256Hex(`${traceId}:${pair.ordinal}:${end.seq}`).slice(0, 16),
      name: tool ? `${method} ${tool}` : method, kind: 3,
      startTimeUnixNano: startNs.toString(), endTimeUnixNano: endNs.toString(), attributes,
      status: failed ? { code: 2, message: blocked ? 'Blocked by policy' : 'MCP request failed' } : { code: 1 },
    };
    if (!groups.has(server)) {
      groups.set(server, {
        resource: { attributes: [attr('service.name', server), attr('service.namespace', 'mcptape')] },
        scopeSpans: [{ scope: { name: 'mcptape', version: MCPTAPE_VERSION }, spans: [] }],
      });
    }
    groups.get(server)!.scopeSpans[0]!.spans.push(span);
  }
  return { resourceSpans: [...groups.values()] };
}
