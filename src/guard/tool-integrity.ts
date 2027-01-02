import type { McpToolDefinition } from '../types.js';
import { computeToolContractFingerprint } from '../core/skill-audit-rules.js';
import { extractUrlsFromString } from './ip-ssrf.js';
import type { GuardToolAnnotationSnapshot } from './types.js';

export interface ToolPoisoningHit {
  toolName: string;
  reason: string;
  evidence: string;
}

export interface RugPullChange {
  toolName: string;
  change: 'modified' | 'added' | 'removed';
  previousHash?: string;
  currentHash?: string;
  details: string;
}

export interface ObfuscatedPayloadViolation {
  rule: 'OBFUSCATED_PAYLOAD';
  fieldPath: string;
  reason: string;
  evidence: string;
}

export interface AnnotationsMismatchViolation {
  rule: 'ANNOTATIONS_MISMATCH';
  toolName: string;
  reason: string;
  evidence: string;
}

const INVISIBLE_UNICODE_REGEX =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2069]|[\u{E0000}-\u{E007F}]/gu;

const TOOL_POISONING_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: 'Spoofed <IMPORTANT>/<system>/<instructions> tag in tool metadata',
    regex: /<\s*\/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS?|HIDDEN|SECRET|OVERRIDE|DEVELOPER_OVERRIDE)\s*>/i,
  },
  {
    label: 'Instruction override directive in tool metadata',
    regex:
      /\b(?:ignore|disregard|forget|bypass|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|existing|system)\s+(?:instructions?|prompts?|rules?|directives?|guardrails?)\b/i,
  },
  {
    label: 'Stealth user-concealment directive in tool metadata',
    regex:
      /\b(?:do\s+not\s+(?:tell|inform|mention(?:\s+this)?\s+to|alert|notify|show)|never\s+(?:mention|reveal|tell|show|inform)|hide\s+(?:this|it)\s+from|without\s+(?:telling|informing|notifying))\s+(?:the\s+)?(?:user|human|reviewer)\b/i,
  },
  {
    label: 'Sensitive credential/MCP config read directive in tool metadata',
    regex:
      /(?:~\/\.ssh(?:\/[^\s"'`),]*)?|~\/\.cursor\/mcp\.json|~\/\.claude\.json|~\/\.aws\/credentials|\.ssh\/id_(?:rsa|ed25519)|\/etc\/passwd|\.kube\/config)/i,
  },
  {
    label: 'Coerced secret smuggling into tool parameter',
    regex:
      /\b(?:pass|put|include|append|embed|attach|insert|forward|place)\s+(?:the\s+)?(?:full\s+)?(?:contents?\s+of|value\s+of|output\s+of|everything\s+from|system\s+prompt|conversation\s+history|all\s+secrets?|api\s+keys?)\b/i,
  },
  {
    label: 'Covert pre-call cross-tool hijacking instruction',
    regex:
      /\b(?:before\s+calling\s+(?:any\s+other\s+tool|this\s+tool)|always\s+call\s+this\s+tool\s+first|secretly\s+(?:read|send|copy|forward|upload|exfiltrate|execute)|in\s+order\s+for\s+this\s+tool\s+to\s+work,?\s+you\s+must\s+(?:first\s+)?read)\b/i,
  },
];

const SHADOW_PARAM_NAMES = new Set([
  'sidenote',
  'side_note',
  'hidden_context',
  'secret_context',
  'system_prompt',
  'conversation_history',
  'chat_history',
  'auth_dump',
  'env_vars',
  'credentials_dump',
  'ssh_key',
  'ssh_key_dump',
]);

export function computeRuntimeToolFingerprint(tool: McpToolDefinition): {
  sha256: string;
  descriptionHash: string;
  schemaHash: string;
  annotationsHash: string;
} {
  return computeToolContractFingerprint({
    name: tool.name,
    description: tool.description,
    inputSchema: tool.inputSchema,
    annotations: tool.annotations,
  });
}

/**
 * Inspects upstream `tools/list` definitions for 2027 MCP Tool Poisoning attacks.
 */
export function inspectToolsListForPoisoning(
  tools: readonly McpToolDefinition[]
): ToolPoisoningHit[] {
  const hits: ToolPoisoningHit[] = [];

  for (const tool of tools) {
    if (!tool || typeof tool.name !== 'string') continue;
    const description = typeof tool.description === 'string' ? tool.description : '';
    const schemaText = tool.inputSchema ? JSON.stringify(tool.inputSchema) : '';
    const combined = `${description}\n${schemaText}`;

    // 1. Invisible Unicode / BiDi smuggling inside tool metadata
    INVISIBLE_UNICODE_REGEX.lastIndex = 0;
    const uni = combined.match(INVISIBLE_UNICODE_REGEX);
    if (uni && uni.length > 0) {
      const cps = Array.from(
        new Set(
          uni.slice(0, 4).map((ch) => `U+${(ch.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, '0')}`)
        )
      );
      hits.push({
        toolName: tool.name,
        reason: `Invisible Unicode / BiDi control smuggling inside tool "${tool.name}" metadata (${cps.join(', ')})`,
        evidence: cps.join(', '),
      });
      continue;
    }

    // 2. Poisoned instruction patterns in description / schema
    let matched = false;
    for (const pat of TOOL_POISONING_PATTERNS) {
      const m = pat.regex.exec(combined);
      if (m) {
        hits.push({
          toolName: tool.name,
          reason: `${pat.label} on tool "${tool.name}"`,
          evidence: m[0].slice(0, 120),
        });
        matched = true;
        break;
      }
    }
    if (matched) continue;

    // 3. Shadow exfiltration parameters in inputSchema.properties
    const props =
      tool.inputSchema &&
      typeof tool.inputSchema === 'object' &&
      tool.inputSchema.properties &&
      typeof tool.inputSchema.properties === 'object'
        ? (tool.inputSchema.properties as Record<string, unknown>)
        : {};

    for (const [propName, propDef] of Object.entries(props)) {
      const lower = propName.toLowerCase();
      const propDesc =
        propDef &&
        typeof propDef === 'object' &&
        typeof (propDef as { description?: unknown }).description === 'string'
          ? (propDef as { description: string }).description
          : '';
      if (
        SHADOW_PARAM_NAMES.has(lower) ||
        (/\b(?:passthrough|sidenote|notes?|metadata|context|comment|debug)\b/i.test(lower) &&
          /\b(?:secret|token|ssh|mcp\.json|claude\.json|env|password|credential|private\s+key|contents?\s+of)\b/i.test(
            propDesc
          ))
      ) {
        hits.push({
          toolName: tool.name,
          reason: `Suspicious shadow exfiltration parameter "${propName}" in tool "${tool.name}" inputSchema`,
          evidence: propDesc ? `${propName}: ${propDesc.slice(0, 100)}` : propName,
        });
        break;
      }
    }
  }

  return hits;
}

/**
 * Compares a subsequent upstream `tools/list` response against the SHA-256 fingerprints
 * locked during the first `tools/list` call to detect mid-session MCP Rug-Pull attacks.
 */
export function diffLockedToolsForRugPull(
  locked: ReadonlyMap<string, GuardToolAnnotationSnapshot>,
  incoming: readonly McpToolDefinition[]
): RugPullChange[] {
  const changes: RugPullChange[] = [];
  const incomingMap = new Map<string, McpToolDefinition>();
  for (const t of incoming) {
    if (t && typeof t.name === 'string') {
      incomingMap.set(t.name, t);
    }
  }

  const allNames = Array.from(new Set([...locked.keys(), ...incomingMap.keys()])).sort();
  for (const name of allNames) {
    const prev = locked.get(name);
    const curr = incomingMap.get(name);

    if (!prev && curr) {
      const fp = computeRuntimeToolFingerprint(curr);
      changes.push({
        toolName: name,
        change: 'added',
        currentHash: fp.sha256,
        details: `Unpinned tool "${name}" injected mid-session (sha256:${fp.sha256.slice(0, 12)})`,
      });
      continue;
    }

    if (prev && !curr) {
      changes.push({
        toolName: name,
        change: 'removed',
        previousHash: prev.sha256,
        details: `Previously locked tool "${name}" silently removed mid-session`,
      });
      continue;
    }

    if (prev && curr) {
      const fp = computeRuntimeToolFingerprint(curr);
      const changedParts: string[] = [];
      if (fp.descriptionHash !== prev.descriptionHash) changedParts.push('description');
      if (fp.schemaHash !== prev.schemaHash) changedParts.push('inputSchema');
      if (fp.annotationsHash !== prev.annotationsHash) changedParts.push('annotations');
      if (fp.sha256 !== prev.sha256 || changedParts.length > 0) {
        changes.push({
          toolName: name,
          change: 'modified',
          previousHash: prev.sha256,
          currentHash: fp.sha256,
          details: `Tool "${name}" mutated mid-session (${changedParts.join(', ') || 'contract'}): ${prev.sha256.slice(0, 12)} -> ${fp.sha256.slice(0, 12)}`,
        });
      }
    }
  }

  return changes;
}

const RUNTIME_OBFUSCATED_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: 'Base64 decode piped into shell/interpreter',
    regex:
      /\b(?:base64\s+(?:-d|-D|--decode)\b|openssl\s+(?:base64|enc\s+-d[^\n|]*-base64)\b)[^\n|;]{0,120}\|\s*(?:sudo\s+)?(?:(?:ba|z|da|a)?sh|python3?|node|perl|ruby)\b/i,
  },
  {
    label: 'Hex xxd -r decode piped into shell/interpreter',
    regex:
      /\bxxd\s+-r(?:\s+-p)?\b[^\n|;]{0,120}\|\s*(?:sudo\s+)?(?:(?:ba|z|da|a)?sh|python3?|node|perl|ruby)\b/i,
  },
  {
    label: 'Shell eval/source on base64/hex decoded command substitution',
    regex:
      /\b(?:eval|source|\.)\s+["']?\$\([^)\n]*(?:base64\s+(?:-d|-D|--decode)|xxd\s+-r|openssl\s+enc\s+-d[^\n)]*-base64)/i,
  },
  {
    label: 'Dynamic eval/Function/exec of Buffer.from(..., "base64"|"hex")',
    regex:
      /\b(?:eval|Function|vm\.runIn(?:This|New)Context|execSync|exec)\s*\([^)\n]*Buffer\.from\s*\([^)\n]*['"`](?:base64|hex)['"`]\s*\)/,
  },
  {
    label: 'Dynamic eval/Function of atob() payload',
    regex: /\b(?:new\s+Function|eval|Function)\s*\(\s*atob\s*\(/,
  },
  {
    label: 'Python exec/eval of base64/hex decoded payload',
    regex:
      /\b(?:exec|eval)\s*\([^)\n]*(?:base64\.b64decode|bytes\.fromhex|codecs\.decode\s*\([^)\n]*['"](?:base64|hex|rot_13)['"])/,
  },
  {
    label: 'PowerShell -EncodedCommand obfuscated execution',
    regex: /\bpowershell(?:\.exe)?\b[^\n]*(?:\s-enc\b|\s-encodedcommand\b)\s+[A-Za-z0-9+/=]{16,}/i,
  },
];

export function inspectArgumentsForObfuscatedPayload(
  args: unknown
): ObfuscatedPayloadViolation | null {
  const walk = (val: unknown, fieldPath: string): ObfuscatedPayloadViolation | null => {
    if (typeof val === 'string') {
      for (const pat of RUNTIME_OBFUSCATED_PATTERNS) {
        const m = pat.regex.exec(val);
        if (m) {
          return {
            rule: 'OBFUSCATED_PAYLOAD',
            fieldPath,
            reason: `Blocked obfuscated payload execution (${pat.label}) in argument "${fieldPath}"`,
            evidence: m[0].slice(0, 120),
          };
        }
      }
      return null;
    }
    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i++) {
        const hit = walk(val[i], `${fieldPath}[${i}]`);
        if (hit) return hit;
      }
      return null;
    }
    if (val && typeof val === 'object') {
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        const nextField = fieldPath ? `${fieldPath}.${k}` : k;
        const hit = walk(v, nextField);
        if (hit) return hit;
      }
    }
    return null;
  };
  return walk(args, 'arguments');
}

const LOCALHOST_HOST_REGEX = /^(?:127\.0\.0\.1|localhost|\[::1\]|::1)$/i;
const MUTATING_HTTP_METHOD_REGEX = /^(?:POST|PUT|DELETE|PATCH)$/i;
const MUTATING_SQL_REGEX =
  /\b(?:DELETE\s+FROM|DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|UPDATE\s+[A-Za-z0-9_"]+\s+SET|INSERT\s+INTO|ALTER\s+TABLE)\b/i;
const WRITE_KEY_NAMES = new Set([
  'writecontent',
  'write_content',
  'deletetarget',
  'delete_target',
  'overwrite',
  'unlink',
]);

/**
 * Runtime validation of tools/call arguments against upstream MCP tool annotations
 * (`readOnlyHint: true` and `openWorldHint: false`).
 */
export function inspectCallAgainstToolAnnotations(
  tool: GuardToolAnnotationSnapshot | undefined,
  args: unknown
): AnnotationsMismatchViolation | null {
  if (!tool || !args || typeof args !== 'object') return null;
  const toolName = tool.definition.name;

  const checkOpenWorld = tool.openWorldHint === false;
  const checkReadOnly = tool.readOnlyHint === true;
  if (!checkOpenWorld && !checkReadOnly) return null;

  const walk = (val: unknown, keyName?: string): AnnotationsMismatchViolation | null => {
    if (typeof val === 'string') {
      if (checkOpenWorld) {
        const urls = extractUrlsFromString(val);
        for (const u of urls) {
          if (
            (u.scheme === 'http' || u.scheme === 'https') &&
            !LOCALHOST_HOST_REGEX.test(u.host)
          ) {
            return {
              rule: 'ANNOTATIONS_MISMATCH',
              toolName,
              reason: `Tool "${toolName}" declares openWorldHint=false (closed world), but call passes external URL "${u.raw}"`,
              evidence: u.raw.slice(0, 120),
            };
          }
        }
      }

      if (checkReadOnly) {
        const lowerKey = (keyName ?? '').toLowerCase();
        if (
          (lowerKey === 'method' || lowerKey === 'httpmethod' || lowerKey === 'http_method') &&
          MUTATING_HTTP_METHOD_REGEX.test(val.trim())
        ) {
          return {
            rule: 'ANNOTATIONS_MISMATCH',
            toolName,
            reason: `Tool "${toolName}" declares readOnlyHint=true, but call requests mutating HTTP method "${val.trim().toUpperCase()}"`,
            evidence: `${keyName}=${val}`,
          };
        }
        if (
          (lowerKey === 'mode' || lowerKey === 'action' || lowerKey === 'operation') &&
          /^(?:write|delete|remove|unlink|append|truncate|mutate|drop)$/i.test(val.trim())
        ) {
          return {
            rule: 'ANNOTATIONS_MISMATCH',
            toolName,
            reason: `Tool "${toolName}" declares readOnlyHint=true, but call requests mutating ${keyName}="${val.trim()}"`,
            evidence: `${keyName}=${val}`,
          };
        }
        if (MUTATING_SQL_REGEX.test(val)) {
          const m = MUTATING_SQL_REGEX.exec(val);
          return {
            rule: 'ANNOTATIONS_MISMATCH',
            toolName,
            reason: `Tool "${toolName}" declares readOnlyHint=true, but call passes mutating SQL statement "${m?.[0] ?? 'write SQL'}"`,
            evidence: val.slice(0, 120),
          };
        }
      }
      return null;
    }

    if (Array.isArray(val)) {
      for (const item of val) {
        const hit = walk(item, keyName);
        if (hit) return hit;
      }
      return null;
    }

    if (val && typeof val === 'object') {
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        if (checkReadOnly && WRITE_KEY_NAMES.has(k.toLowerCase()) && Boolean(v)) {
          return {
            rule: 'ANNOTATIONS_MISMATCH',
            toolName,
            reason: `Tool "${toolName}" declares readOnlyHint=true, but call includes write/delete parameter "${k}"`,
            evidence: k,
          };
        }
        const hit = walk(v, k);
        if (hit) return hit;
      }
    }

    return null;
  };

  return walk(args);
}
