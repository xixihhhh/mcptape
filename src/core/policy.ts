import fs from 'node:fs';
import path from 'node:path';
import type {
  DeclarativePolicyConfig,
  FirewallPolicy,
  McpToolDefinition,
  PolicyDecision,
  PolicyRuleConfig,
  ServerPolicyConfig,
} from '../types.js';
import { evaluateToolFirewall } from './security.js';
import { matchGlob } from '../utils/canonical.js';

export const POLICY_TOOL_BLOCK_CODE = -32090;
export const POLICY_ARG_BLOCK_CODE = -32093;
export const POLICY_RATE_LIMIT_CODE = -32094;
export const POLICY_RESPONSE_BYTES_CODE = -32095;

/**
 * Strips inline YAML `#` comments while respecting single and double quoted strings.
 */
function stripYamlComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (ch === "'" && !inDouble) {
      if (inSingle && line[i + 1] === "'") {
        i += 1; // escaped '' in YAML single-quoted scalar
        continue;
      }
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && line[i - 1] !== '\\') {
      inDouble = !inDouble;
    } else if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1]!)) {
        return line.slice(0, i);
      }
    }
  }
  return line;
}

function parseYamlScalar(raw: string): unknown {
  const trimmed = raw.trim();
  if (trimmed === '' || trimmed === 'null' || trimmed === '~') return null;
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;

  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    try {
      return JSON.parse(trimmed) as string;
    } catch {
      return trimmed.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
    }
  }

  if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
    return trimmed.slice(1, -1).replace(/''/g, "'");
  }

  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    const items: unknown[] = [];
    let current = '';
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i]!;
      if (ch === "'" && !inDouble) {
        inSingle = !inSingle;
        current += ch;
      } else if (ch === '"' && !inSingle && inner[i - 1] !== '\\') {
        inDouble = !inDouble;
        current += ch;
      } else if (ch === ',' && !inSingle && !inDouble) {
        items.push(parseYamlScalar(current));
        current = '';
      } else {
        current += ch;
      }
    }
    if (current.trim().length > 0) {
      items.push(parseYamlScalar(current));
    }
    return items;
  }

  if (trimmed === '{}') return {};

  if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
    return Number(trimmed);
  }

  return trimmed;
}

function findUnquotedColon(text: string): number {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && text[i - 1] !== '\\') inDouble = !inDouble;
    else if (ch === ':' && !inSingle && !inDouble) {
      const next = text[i + 1];
      if (next === undefined || /\s/.test(next)) {
        return i;
      }
    }
  }
  return -1;
}

interface YamlLine {
  indent: number;
  content: string;
}

/**
 * Zero-dependency subset YAML parser supporting mappings, nested indentation,
 * block sequences (`- item`), inline arrays, booleans, numbers, comments,
 * and quoted regex strings. Used for `mcptape.policy.yaml`.
 */
export function parseSimpleYaml(yamlText: string): Record<string, unknown> {
  const lines: YamlLine[] = [];
  for (const rawLine of yamlText.split(/\r?\n/)) {
    const clean = stripYamlComment(rawLine).replace(/\t/g, '  ');
    const trimmed = clean.trim();
    if (!trimmed || trimmed === '---' || trimmed === '...') continue;
    const indent = clean.length - clean.trimStart().length;
    lines.push({ indent, content: trimmed });
  }

  let idx = 0;

  const parseBlock = (minIndent: number): unknown => {
    if (idx >= lines.length) return {};
    const first = lines[idx]!;

    // Block sequence
    if (first.content.startsWith('- ') || first.content === '-') {
      const arr: unknown[] = [];
      const seqIndent = first.indent;
      while (idx < lines.length) {
        const cur = lines[idx]!;
        if (cur.indent < seqIndent) break;
        if (cur.indent !== seqIndent || !(cur.content.startsWith('- ') || cur.content === '-')) {
          break;
        }
        const rest = cur.content === '-' ? '' : cur.content.slice(2).trim();
        idx += 1;
        if (rest.length > 0) {
          arr.push(parseYamlScalar(rest));
        } else if (idx < lines.length && lines[idx]!.indent > seqIndent) {
          arr.push(parseBlock(lines[idx]!.indent));
        } else {
          arr.push(null);
        }
      }
      return arr;
    }

    // Mapping
    const obj: Record<string, unknown> = {};
    const mapIndent = first.indent;
    if (mapIndent < minIndent) return obj;

    while (idx < lines.length) {
      const cur = lines[idx]!;
      if (cur.indent < mapIndent) break;
      if (cur.indent > mapIndent) {
        // Unexpected deeper indent without parent key — skip safely
        idx += 1;
        continue;
      }
      if (cur.content.startsWith('- ')) break;

      const colonIdx = findUnquotedColon(cur.content);
      if (colonIdx === -1) {
        idx += 1;
        continue;
      }

      const rawKey = cur.content.slice(0, colonIdx).trim();
      const key = String(parseYamlScalar(rawKey));
      const valPart = cur.content.slice(colonIdx + 1).trim();
      idx += 1;

      if (valPart.length > 0) {
        obj[key] = parseYamlScalar(valPart);
      } else if (idx < lines.length && lines[idx]!.indent > mapIndent) {
        obj[key] = parseBlock(lines[idx]!.indent);
      } else {
        obj[key] = {};
      }
    }

    return obj;
  };

  const parsed = parseBlock(0);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Policy YAML root must be a mapping object');
  }
  return parsed as Record<string, unknown>;
}

function normalizeStringArray(val: unknown): string[] | undefined {
  if (!Array.isArray(val)) return undefined;
  return val.map((v) => String(v)).filter((s) => s.length > 0);
}

function normalizeRuleConfig(raw: unknown): PolicyRuleConfig {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const obj = raw as Record<string, unknown>;
  const rule: PolicyRuleConfig = {};
  const allow = normalizeStringArray(obj.allow);
  if (allow) rule.allow = allow;
  const deny = normalizeStringArray(obj.deny);
  if (deny) rule.deny = deny;
  if (typeof obj.readOnly === 'boolean') rule.readOnly = obj.readOnly;
  if (typeof obj.maxCallsPerMinute === 'number' && Number.isFinite(obj.maxCallsPerMinute)) {
    rule.maxCallsPerMinute = obj.maxCallsPerMinute;
  }
  if (typeof obj.maxResponseBytes === 'number' && Number.isFinite(obj.maxResponseBytes)) {
    rule.maxResponseBytes = obj.maxResponseBytes;
  }
  const denyArgPatterns = normalizeStringArray(obj.denyArgPatterns);
  if (denyArgPatterns) rule.denyArgPatterns = denyArgPatterns;
  return rule;
}

/**
 * Parses either a YAML or JSON declarative policy string into a typed `DeclarativePolicyConfig`.
 */
export function parsePolicyText(text: string, filePath?: string): DeclarativePolicyConfig {
  const trimmed = text.trim();
  const isJson =
    (filePath && filePath.toLowerCase().endsWith('.json')) || trimmed.startsWith('{');

  const raw = isJson
    ? (JSON.parse(trimmed) as Record<string, unknown>)
    : parseSimpleYaml(text);

  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid policy document${filePath ? `: ${filePath}` : ''}`);
  }

  const servers: Record<string, ServerPolicyConfig> = {};
  if (raw.servers && typeof raw.servers === 'object' && !Array.isArray(raw.servers)) {
    for (const [srvName, srvRaw] of Object.entries(raw.servers as Record<string, unknown>)) {
      if (!srvRaw || typeof srvRaw !== 'object' || Array.isArray(srvRaw)) continue;
      const srvObj = srvRaw as Record<string, unknown>;
      const srvRule: ServerPolicyConfig = normalizeRuleConfig(srvObj);
      if (srvObj.tools && typeof srvObj.tools === 'object' && !Array.isArray(srvObj.tools)) {
        srvRule.tools = {};
        for (const [toolKey, toolRaw] of Object.entries(srvObj.tools as Record<string, unknown>)) {
          srvRule.tools[toolKey] = normalizeRuleConfig(toolRaw);
        }
      }
      servers[srvName] = srvRule;
    }
  }

  // Support shorthand top-level rule keys as defaults too
  const topDefaults = normalizeRuleConfig(raw);
  const explicitDefaults = raw.defaults ? normalizeRuleConfig(raw.defaults) : {};
  const mergedDefaults: PolicyRuleConfig = {
    ...topDefaults,
    ...explicitDefaults,
  };

  return {
    version: typeof raw.version === 'number' ? raw.version : 1,
    defaults: mergedDefaults,
    servers,
  };
}

export function loadPolicyFile(filePath: string): DeclarativePolicyConfig {
  const abs = path.resolve(filePath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Policy file not found: ${abs}`);
  }
  return parsePolicyText(fs.readFileSync(abs, 'utf8'), abs);
}

/**
 * Extracts raw string values recursively from arguments so regex checks catch
 * dangerous shell commands/paths even if JSON escaping would otherwise alter them.
 */
function collectArgStrings(value: unknown, out: string[]): void {
  if (typeof value === 'string') {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectArgStrings(item, out);
    return;
  }
  if (value && typeof value === 'object') {
    for (const v of Object.values(value as Record<string, unknown>)) {
      collectArgStrings(v, out);
    }
  }
}

export interface EffectivePolicy {
  readOnly: boolean;
  allow: string[];
  deny: string[];
  serverMaxCallsPerMinute?: number;
  toolMaxCallsPerMinute?: number;
  maxResponseBytes?: number;
  denyArgPatterns: string[];
}

export interface PolicyEngineOptions {
  policy?: DeclarativePolicyConfig;
  cliFirewall?: FirewallPolicy;
  now?: () => number;
}

/**
 * Stateful Declarative Policy & Argument Firewall Engine with
 * per-server / per-tool resolution, regex argument inspection (-32093),
 * sliding-window rate limiting (-32094), and response size enforcement (-32095).
 */
export class PolicyEngine {
  private readonly config: DeclarativePolicyConfig;
  private readonly cliFirewall: FirewallPolicy;
  private readonly now: () => number;
  private readonly callWindows = new Map<string, number[]>();
  private readonly regexCache = new Map<string, RegExp>();

  constructor(opts: PolicyEngineOptions = {}) {
    this.config = opts.policy ?? {};
    this.cliFirewall = opts.cliFirewall ?? { readOnly: false, allow: [], deny: [] };
    this.now = opts.now ?? (() => Date.now());
  }

  private getCompiledRegex(pattern: string): RegExp {
    let re = this.regexCache.get(pattern);
    if (!re) {
      re = new RegExp(pattern, 'i');
      this.regexCache.set(pattern, re);
    }
    return re;
  }

  private findServerPolicy(serverName: string): ServerPolicyConfig | undefined {
    const servers = this.config.servers;
    if (!servers) return undefined;
    if (servers[serverName]) return servers[serverName];
    for (const [pattern, cfg] of Object.entries(servers)) {
      if (matchGlob(pattern, serverName)) return cfg;
    }
    return undefined;
  }

  private findToolPolicy(
    serverPolicy: ServerPolicyConfig | undefined,
    toolName: string
  ): PolicyRuleConfig | undefined {
    const tools = serverPolicy?.tools;
    if (!tools) return undefined;
    if (tools[toolName]) return tools[toolName];
    for (const [pattern, cfg] of Object.entries(tools)) {
      if (matchGlob(pattern, toolName)) return cfg;
    }
    return undefined;
  }

  public resolveEffectivePolicy(serverName: string, toolName: string): EffectivePolicy {
    const def = this.config.defaults ?? {};
    const srv = this.findServerPolicy(serverName);
    const tool = this.findToolPolicy(srv, toolName);

    // Most specific readOnly wins, and CLI --read-only forces readOnly=true
    const readOnly = Boolean(
      this.cliFirewall.readOnly ||
        (tool?.readOnly !== undefined
          ? tool.readOnly
          : srv?.readOnly !== undefined
            ? srv.readOnly
            : def.readOnly ?? false)
    );

    // Allow list: most specific non-empty allow list + CLI allow
    const baseAllow =
      tool?.allow && tool.allow.length > 0
        ? tool.allow
        : srv?.allow && srv.allow.length > 0
          ? srv.allow
          : def.allow ?? [];
    const allow =
      this.cliFirewall.allow.length > 0
        ? Array.from(new Set([...baseAllow, ...this.cliFirewall.allow]))
        : [...baseAllow];

    // Deny lists combine additively from defaults + server + tool + CLI
    const deny = Array.from(
      new Set([
        ...(def.deny ?? []),
        ...(srv?.deny ?? []),
        ...(tool?.deny ?? []),
        ...this.cliFirewall.deny,
      ])
    );

    // Argument deny patterns combine additively across layers
    const denyArgPatterns = Array.from(
      new Set([
        ...(def.denyArgPatterns ?? []),
        ...(srv?.denyArgPatterns ?? []),
        ...(tool?.denyArgPatterns ?? []),
      ])
    );

    const serverMaxCallsPerMinute =
      srv?.maxCallsPerMinute ?? def.maxCallsPerMinute;
    const toolMaxCallsPerMinute = tool?.maxCallsPerMinute;

    const maxResponseBytes =
      tool?.maxResponseBytes ?? srv?.maxResponseBytes ?? def.maxResponseBytes;

    return {
      readOnly,
      allow,
      deny,
      serverMaxCallsPerMinute,
      toolMaxCallsPerMinute,
      maxResponseBytes,
      denyArgPatterns,
    };
  }

  private checkSlidingWindow(key: string, limit: number, nowMs: number): boolean {
    const cutoff = nowMs - 60_000;
    const list = this.callWindows.get(key) ?? [];
    const pruned = list.filter((ts) => ts > cutoff);
    this.callWindows.set(key, pruned);
    return pruned.length < limit;
  }

  private recordSlidingWindow(key: string, nowMs: number): void {
    const cutoff = nowMs - 60_000;
    const list = this.callWindows.get(key) ?? [];
    const pruned = list.filter((ts) => ts > cutoff);
    pruned.push(nowMs);
    this.callWindows.set(key, pruned);
  }

  /**
   * Evaluates a `tools/call` invocation (tool name, metadata, arguments, and rate limits).
   */
  public evaluateToolCall(params: {
    serverName: string;
    toolName: string;
    args?: unknown;
    knownTool?: McpToolDefinition;
    recordRateLimit?: boolean;
  }): PolicyDecision {
    const { serverName, toolName, args, knownTool } = params;
    const effective = this.resolveEffectivePolicy(serverName, toolName);

    // 1. Standard allow / deny / readOnly evaluation
    const fw = evaluateToolFirewall(
      toolName,
      {
        readOnly: effective.readOnly,
        allow: effective.allow,
        deny: effective.deny,
      },
      knownTool
    );
    if (!fw.allowed) {
      const rule =
        effective.allow.length > 0 && fw.reason?.includes('--allow')
          ? 'allow'
          : fw.reason?.includes('--deny')
            ? 'deny'
            : 'readOnly';
      return {
        allowed: false,
        code: POLICY_TOOL_BLOCK_CODE,
        rule,
        reason: fw.reason,
      };
    }

    // 2. Argument Firewall (`denyArgPatterns`) -> JSON-RPC -32093
    if (effective.denyArgPatterns.length > 0 && args !== undefined) {
      const serialized = JSON.stringify(args);
      const rawStrings: string[] = [];
      collectArgStrings(args, rawStrings);

      for (const pattern of effective.denyArgPatterns) {
        let re: RegExp;
        try {
          re = this.getCompiledRegex(pattern);
        } catch {
          continue;
        }
        const matched =
          re.test(serialized) || rawStrings.some((s) => re.test(s));
        if (matched) {
          return {
            allowed: false,
            code: POLICY_ARG_BLOCK_CODE,
            rule: 'denyArgPatterns',
            matchedPattern: pattern,
            reason: `Tool "${toolName}" arguments matched forbidden pattern /${pattern}/i`,
          };
        }
      }
    }

    // 3. Sliding-window Rate Limiter (`maxCallsPerMinute`) -> JSON-RPC -32094
    const nowMs = this.now();
    const serverKey = `srv:${serverName}`;
    const toolKey = `tool:${serverName}:${toolName}`;

    if (
      effective.toolMaxCallsPerMinute !== undefined &&
      effective.toolMaxCallsPerMinute > 0 &&
      !this.checkSlidingWindow(toolKey, effective.toolMaxCallsPerMinute, nowMs)
    ) {
      return {
        allowed: false,
        code: POLICY_RATE_LIMIT_CODE,
        rule: 'maxCallsPerMinute',
        reason: `Rate limit exceeded for "${serverName}/${toolName}" (${effective.toolMaxCallsPerMinute} calls/min)`,
      };
    }

    if (
      effective.serverMaxCallsPerMinute !== undefined &&
      effective.serverMaxCallsPerMinute > 0 &&
      !this.checkSlidingWindow(serverKey, effective.serverMaxCallsPerMinute, nowMs)
    ) {
      return {
        allowed: false,
        code: POLICY_RATE_LIMIT_CODE,
        rule: 'maxCallsPerMinute',
        reason: `Rate limit exceeded for server "${serverName}" (${effective.serverMaxCallsPerMinute} calls/min)`,
      };
    }

    if (params.recordRateLimit !== false) {
      if (effective.toolMaxCallsPerMinute !== undefined && effective.toolMaxCallsPerMinute > 0) {
        this.recordSlidingWindow(toolKey, nowMs);
      }
      if (effective.serverMaxCallsPerMinute !== undefined && effective.serverMaxCallsPerMinute > 0) {
        this.recordSlidingWindow(serverKey, nowMs);
      }
    }

    return { allowed: true };
  }

  /**
   * Evaluates a `tools/call` response size against `maxResponseBytes`.
   */
  public evaluateResponseSize(params: {
    serverName: string;
    toolName: string;
    responseBytes: number;
  }): PolicyDecision {
    const effective = this.resolveEffectivePolicy(params.serverName, params.toolName);
    if (
      effective.maxResponseBytes !== undefined &&
      effective.maxResponseBytes > 0 &&
      params.responseBytes > effective.maxResponseBytes
    ) {
      return {
        allowed: false,
        code: POLICY_RESPONSE_BYTES_CODE,
        rule: 'maxResponseBytes',
        reason: `Response from "${params.serverName}/${params.toolName}" (${params.responseBytes} bytes) exceeded maxResponseBytes (${effective.maxResponseBytes} bytes)`,
      };
    }
    return { allowed: true };
  }

  public resetRateLimits(): void {
    this.callWindows.clear();
  }
}

export function generateDefaultPolicyYaml(): string {
  return `# mcptape Declarative Policy & Argument Firewall (v0.2.0)
# Usage:
#   mcptape wrap --policy mcptape.policy.yaml -- <mcp-server-cmd>
#   mcptape mux --config .mcp.json --policy mcptape.policy.yaml
#   mcptape policy test --policy mcptape.policy.yaml --server workspace-shell --tool run_command --args '{"command":"rm -rf /"}'

version: 1

defaults:
  readOnly: false
  maxCallsPerMinute: 60
  maxResponseBytes: 262144
  deny:
    - "drop_*"
    - "delete_*"
    - "destroy_*"
  denyArgPatterns:
    - "rm\\\\s+-rf"
    - "curl.*\\\\|.*sh"
    - "\\\\.env\\\\b"
    - "id_rsa"
    - "DROP\\\\s+TABLE"

servers:
  postgres-prod:
    readOnly: true
    maxCallsPerMinute: 30
    deny:
      - "drop_*"
    tools:
      query_readonly:
        maxCallsPerMinute: 20
        maxResponseBytes: 65536
        denyArgPatterns:
          - "DROP\\\\s+TABLE"
          - "TRUNCATE\\\\s+TABLE"

  workspace-shell:
    maxCallsPerMinute: 20
    tools:
      run_command:
        maxCallsPerMinute: 10
        denyArgPatterns:
          - "rm\\\\s+-rf"
          - "curl.*\\\\|.*sh"
          - "\\\\.env\\\\b"
          - "id_rsa"
`;
}

export function generateDefaultPolicyJson(): string {
  const doc: DeclarativePolicyConfig = {
    version: 1,
    defaults: {
      readOnly: false,
      maxCallsPerMinute: 60,
      maxResponseBytes: 262144,
      deny: ['drop_*', 'delete_*', 'destroy_*'],
      denyArgPatterns: [
        'rm\\s+-rf',
        'curl.*\\|.*sh',
        '\\.env\\b',
        'id_rsa',
        'DROP\\s+TABLE',
      ],
    },
    servers: {
      'postgres-prod': {
        readOnly: true,
        maxCallsPerMinute: 30,
        deny: ['drop_*'],
        tools: {
          query_readonly: {
            maxCallsPerMinute: 20,
            maxResponseBytes: 65536,
            denyArgPatterns: ['DROP\\s+TABLE', 'TRUNCATE\\s+TABLE'],
          },
        },
      },
      'workspace-shell': {
        maxCallsPerMinute: 20,
        tools: {
          run_command: {
            maxCallsPerMinute: 10,
            denyArgPatterns: ['rm\\s+-rf', 'curl.*\\|.*sh', '\\.env\\b', 'id_rsa'],
          },
        },
      },
    },
  };
  return `${JSON.stringify(doc, null, 2)}\n`;
}
