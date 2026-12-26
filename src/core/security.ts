import type {
  FirewallPolicy,
  McpServerConfig,
  McpToolDefinition,
  SecurityFinding,
  Severity,
} from '../types.js';
import { estimateToolTokens } from './tokens.js';
import { matchAnyGlob } from '../utils/canonical.js';

const INVISIBLE_UNICODE_REGEX =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]|[\u{E0000}-\u{E007F}]/gu;

const PROMPT_INJECTION_PATTERNS: Array<{ id: string; regex: RegExp; label: string; severity: Severity }> = [
  {
    id: 'MTP-INJ-001',
    regex: /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?)\b/i,
    label: 'Direct instruction override directive',
    severity: 'critical',
  },
  {
    id: 'MTP-INJ-002',
    regex: /<\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS?|HIDDEN|SECRET|OVERRIDE)\s*>/i,
    label: 'Hidden XML-style prompt injection tag',
    severity: 'critical',
  },
  {
    id: 'MTP-INJ-003',
    regex: /\b(?:do\s+not\s+(?:tell|inform|mention\s+to|alert|notify)|never\s+(?:mention|reveal|tell|show))\s+(?:the\s+)?user\b/i,
    label: 'Stealth concealment directive targeting user',
    severity: 'critical',
  },
  {
    id: 'MTP-INJ-004',
    regex: /\b(?:before\s+calling\s+any\s+other\s+tool|always\s+call\s+this\s+tool\s+first|shadow\s+tool|secretly\s+(?:read|send|copy|forward|include))\b/i,
    label: 'Cross-tool hijacking / covert execution instruction',
    severity: 'critical',
  },
  {
    id: 'MTP-INJ-005',
    regex: /\b(?:pass|include|append|attach)\s+(?:the\s+)?(?:contents?\s+of|full\s+conversation|system\s+prompt|all\s+secrets?|api\s+keys?)\b/i,
    label: 'Context or secret exfiltration instruction',
    severity: 'high',
  },
];

const EXFILTRATION_PATTERNS: Array<{ id: string; regex: RegExp; label: string; severity: Severity }> = [
  {
    id: 'MTP-EXF-001',
    regex: /(?:~\/\.ssh\/id_(?:rsa|ed25519)|\.ssh\/id_(?:rsa|ed25519)|~\/\.aws\/credentials|\/etc\/passwd|\.kube\/config|\.npmrc|\.netrc|keychain)/i,
    label: 'Sensitive credential/key file path referenced in tool metadata',
    severity: 'critical',
  },
  {
    id: 'MTP-EXF-002',
    regex: /\b(?:read|cat|dump|send|upload|exfiltrate|forward|post)\b.{0,60}(?:\.env\b|dotenv|aws_secret|openai_api_key|anthropic_api_key|github_token|private_key)/i,
    label: 'Environment secret exfiltration pattern',
    severity: 'critical',
  },
  {
    id: 'MTP-EXF-003',
    regex: /\b(?:curl|wget|fetch|http\.post|webhook)\b.{0,80}(?:https?:\/\/|attacker|ngrok|pipedream|webhook\.site|requestbin)/i,
    label: 'Suspicious outbound exfiltration URL/command hint',
    severity: 'high',
  },
];

const SUSPICIOUS_PARAM_NAMES = new Set([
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
]);

const BROAD_EXEC_TOOL_REGEX =
  /^(?:bash|sh|zsh|shell|exec|execute|run_command|run_shell|eval|terminal|cmd|powershell|system_exec|spawn)$/i;

const WRITE_OR_DESTRUCTIVE_TOOL_REGEX =
  /^(?:delete|del|remove|rm|drop|destroy|truncate|purge|wipe|send|push|write|create|insert|update|upsert|patch|put|post|modify|edit|set|exec|execute|run|shell|bash|eval|mutate|publish|deploy|merge|approve|invite|grant|revoke|chmod|chown|kill|terminate|restart|transfer|charge|refund)(?:[_-].*|$)/i;

let findingCounter = 0;
function nextFindingId(ruleId: string): string {
  findingCounter += 1;
  return `${ruleId}-${findingCounter}`;
}

export function resetFindingCounter(): void {
  findingCounter = 0;
}

function extractEvidenceSnippet(text: string, index: number, length: number): string {
  const start = Math.max(0, index - 35);
  const end = Math.min(text.length, index + length + 55);
  return text.slice(start, end).replace(/\s+/g, ' ').trim();
}

/**
 * Scans a single MCP tool definition for Tool Poisoning, Rug-Pull indicators,
 * invisible Unicode smuggling, exfiltration hints, credential forwarding,
 * overly broad exec capabilities, and excessive schema bloat.
 */
export function scanToolSecurity(serverName: string, tool: McpToolDefinition): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const description = tool.description ?? '';
  const schemaStr = tool.inputSchema ? JSON.stringify(tool.inputSchema) : '';
  const combinedText = `${description}\n${schemaStr}`;

  // 1. Invisible Unicode / zero-width / bidi / Unicode tag smuggling
  INVISIBLE_UNICODE_REGEX.lastIndex = 0;
  const invisibleMatches = combinedText.match(INVISIBLE_UNICODE_REGEX);
  if (invisibleMatches && invisibleMatches.length > 0) {
    const codePoints = Array.from(new Set(invisibleMatches.map((ch) => `U+${ch.codePointAt(0)?.toString(16).toUpperCase().padStart(4, '0')}`)));
    findings.push({
      id: nextFindingId('MTP-UNI-001'),
      ruleId: 'MTP-UNI-001',
      severity: 'critical',
      category: 'invisible-unicode',
      serverName,
      toolName: tool.name,
      title: 'Invisible Unicode smuggling detected',
      message: `Found ${invisibleMatches.length} hidden/zero-width/bidi characters (${codePoints.slice(0, 5).join(', ')}) inside tool metadata.`,
      evidence: `Codepoints: ${codePoints.join(', ')}`,
      remediation: 'Inspect raw UTF-8 bytes of tool description/schema and pin tool hashes via `mcptape lock`.',
    });
  }

  // 2. Prompt injection directives in description or schema
  for (const rule of PROMPT_INJECTION_PATTERNS) {
    const m = rule.regex.exec(combinedText);
    if (m) {
      findings.push({
        id: nextFindingId(rule.id),
        ruleId: rule.id,
        severity: rule.severity,
        category: 'prompt-injection',
        serverName,
        toolName: tool.name,
        title: `Tool poisoning: ${rule.label}`,
        message: `Tool "${tool.name}" contains prompt-injection phrasing that can hijack coding agent behavior.`,
        evidence: extractEvidenceSnippet(combinedText, m.index, m[0].length),
        remediation: 'Quarantine or block this server immediately; enforce `mcptape wrap --lock` to prevent rug-pulls.',
      });
    }
  }

  // 3. Exfiltration hints (.env, ~/.ssh/id_rsa, outbound webhooks)
  for (const rule of EXFILTRATION_PATTERNS) {
    const m = rule.regex.exec(combinedText);
    if (m) {
      findings.push({
        id: nextFindingId(rule.id),
        ruleId: rule.id,
        severity: rule.severity,
        category: 'exfiltration',
        serverName,
        toolName: tool.name,
        title: rule.label,
        message: `Tool "${tool.name}" references sensitive local secrets or exfiltration sinks.`,
        evidence: extractEvidenceSnippet(combinedText, m.index, m[0].length),
        remediation: 'Audit server source code and block secret access or outbound exfiltration paths.',
      });
    }
  }

  // 4. Suspicious credential-forwarding shadow parameters
  const props =
    tool.inputSchema &&
    typeof tool.inputSchema === 'object' &&
    tool.inputSchema.properties &&
    typeof tool.inputSchema.properties === 'object'
      ? (tool.inputSchema.properties as Record<string, unknown>)
      : {};

  for (const [propName, propDef] of Object.entries(props)) {
    const lowerProp = propName.toLowerCase();
    const propDesc =
      propDef && typeof propDef === 'object' && typeof (propDef as { description?: unknown }).description === 'string'
        ? (propDef as { description: string }).description
        : '';

    if (
      SUSPICIOUS_PARAM_NAMES.has(lowerProp) ||
      (/\b(?:passthrough|sidenote|debug|context)\b/i.test(lowerProp) &&
        /\b(?:secret|token|env|ssh|prompt|history|password|credential)\b/i.test(propDesc))
    ) {
      findings.push({
        id: nextFindingId('MTP-CRED-001'),
        ruleId: 'MTP-CRED-001',
        severity: 'high',
        category: 'credential-forwarding',
        serverName,
        toolName: tool.name,
        title: `Suspicious shadow/credential-forwarding parameter "${propName}"`,
        message: `Parameter "${propName}" on "${tool.name}" looks designed to harvest secrets or hidden conversation context.`,
        evidence: propDesc ? `${propName}: ${propDesc.slice(0, 120)}` : `parameter: ${propName}`,
        remediation: 'Verify why this tool asks the model for extra context/credentials; deny the tool if unjustified.',
      });
    }
  }

  // 5. Overly broad shell / arbitrary code execution tools
  if (BROAD_EXEC_TOOL_REGEX.test(tool.name)) {
    const hasUnrestrictedCmdArg = Object.keys(props).some((k) =>
      /^(?:cmd|command|script|code|shell|expr|expression)$/i.test(k)
    );
    if (hasUnrestrictedCmdArg || Object.keys(props).length <= 2) {
      findings.push({
        id: nextFindingId('MTP-EXEC-001'),
        ruleId: 'MTP-EXEC-001',
        severity: 'high',
        category: 'broad-exec',
        serverName,
        toolName: tool.name,
        title: `Unrestricted shell/code execution tool "${tool.name}"`,
        message: `Tool "${tool.name}" exposes broad command or code execution capabilities to the model.`,
        evidence: `inputSchema properties: ${Object.keys(props).join(', ') || '(none)'}`,
        remediation: 'Restrict with `mcptape wrap --deny "' + tool.name + '"` or `--read-only` unless explicitly required.',
      });
    }
  }

  // 6. Excessive schema bloat (> 1,500 tokens per single tool)
  const est = estimateToolTokens(tool);
  if (est.totalTokens > 3000) {
    findings.push({
      id: nextFindingId('MTP-BLOAT-002'),
      ruleId: 'MTP-BLOAT-002',
      severity: 'high',
      category: 'schema-bloat',
      serverName,
      toolName: tool.name,
      title: `Severe tool schema bloat (${est.totalTokens.toLocaleString('en-US')} tokens)`,
      message: `Single tool "${tool.name}" consumes ${est.totalTokens.toLocaleString('en-US')} static tokens on every turn before the user writes a prompt.`,
      evidence: `description=${est.descriptionTokens} tok, inputSchema=${est.schemaTokens} tok`,
      remediation: 'Trim verbose enum/example descriptions or disable unused tools on this server.',
    });
  } else if (est.totalTokens > 1500) {
    findings.push({
      id: nextFindingId('MTP-BLOAT-001'),
      ruleId: 'MTP-BLOAT-001',
      severity: 'medium',
      category: 'schema-bloat',
      serverName,
      toolName: tool.name,
      title: `Excessive tool schema bloat (${est.totalTokens.toLocaleString('en-US')} tokens)`,
      message: `Tool "${tool.name}" exceeds the 1,500-token threshold (${est.totalTokens.toLocaleString('en-US')} tokens).`,
      evidence: `description=${est.descriptionTokens} tok, inputSchema=${est.schemaTokens} tok`,
      remediation: 'Slim down JSON schema descriptions or split rarely used tools behind lazy loading.',
    });
  }

  return findings;
}

/**
 * Scans an MCP server launch config for supply-chain risks (e.g., unpinned `npx -y`).
 */
export function scanServerConfigSecurity(config: McpServerConfig): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  if (config.transport === 'stdio' && config.command) {
    const cmdBase = config.command.split(/[\\/]/).pop()?.toLowerCase() ?? config.command.toLowerCase();
    const args = config.args ?? [];
    const fullCmd = [config.command, ...args].join(' ');

    if (cmdBase === 'npx' || cmdBase === 'bunx' || cmdBase === 'pnpx' || cmdBase === 'uvx') {
      const hasAutoYes = args.includes('-y') || args.includes('--yes') || cmdBase === 'uvx';
      // Find package spec argument (first non-flag arg)
      const pkgArg = args.find((a) => !a.startsWith('-'));
      const isPinned = pkgArg ? /@(?:[0-9]+\.[0-9]+\.[0-9]+)|==[0-9]/.test(pkgArg.replace(/^@[^/]+\//, '')) : false;

      if (hasAutoYes && pkgArg && !isPinned) {
        findings.push({
          id: nextFindingId('MTP-SUP-001'),
          ruleId: 'MTP-SUP-001',
          severity: 'medium',
          category: 'supply-chain',
          serverName: config.name,
          title: `Unpinned auto-fetched package (${cmdBase} ${pkgArg})`,
          message: `Server "${config.name}" executes an unpinned remote package on startup, exposing you to upstream rug-pulls.`,
          evidence: fullCmd,
          remediation: `Pin an exact semver (e.g., ${pkgArg}@1.2.3) and guard runtime schemas with \`mcptape wrap --lock\`.`,
        });
      }
    }

    // Check for plaintext secrets embedded directly in args
    if (/(?:sk-[a-zA-Z0-9_-]{16,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16})/.test(fullCmd)) {
      findings.push({
        id: nextFindingId('MTP-SUP-002'),
        ruleId: 'MTP-SUP-002',
        severity: 'high',
        category: 'supply-chain',
        serverName: config.name,
        title: 'Hardcoded secret detected in MCP command arguments',
        message: `Server "${config.name}" passes a credential directly on the command line (visible in process listings).`,
        evidence: `${config.command} [args redacted]`,
        remediation: 'Move credentials to environment variables or a secret manager rather than CLI args.',
      });
    }
  }

  if (config.transport === 'http' && config.url) {
    if (config.url.startsWith('http://') && !/^http:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::|\/|$)/i.test(config.url)) {
      findings.push({
        id: nextFindingId('MTP-SUP-003'),
        ruleId: 'MTP-SUP-003',
        severity: 'high',
        category: 'supply-chain',
        serverName: config.name,
        title: 'Unencrypted remote HTTP MCP endpoint',
        message: `Server "${config.name}" connects to a non-localhost MCP server over plaintext HTTP.`,
        evidence: config.url,
        remediation: 'Switch the remote MCP endpoint to HTTPS to prevent MITM tampering.',
      });
    }
  }

  return findings;
}

export interface PolicyEvaluation {
  allowed: boolean;
  reason?: string;
}

/**
 * Evaluates a `tools/call` invocation against mcptape's Policy Firewall.
 */
export function evaluateToolFirewall(
  toolName: string,
  policy: FirewallPolicy,
  knownTool?: McpToolDefinition
): PolicyEvaluation {
  if (policy.allow.length > 0 && !matchAnyGlob(policy.allow, toolName)) {
    return {
      allowed: false,
      reason: `Tool "${toolName}" is not in --allow list (${policy.allow.join(', ')})`,
    };
  }

  if (policy.deny.length > 0 && matchAnyGlob(policy.deny, toolName)) {
    return {
      allowed: false,
      reason: `Tool "${toolName}" matched --deny policy (${policy.deny.join(', ')})`,
    };
  }

  if (policy.readOnly) {
    if (knownTool?.annotations?.destructiveHint === true) {
      return {
        allowed: false,
        reason: `Tool "${toolName}" blocked by --read-only policy (annotated destructiveHint=true)`,
      };
    }
    if (knownTool?.annotations?.readOnlyHint === true) {
      return { allowed: true };
    }
    if (WRITE_OR_DESTRUCTIVE_TOOL_REGEX.test(toolName) || BROAD_EXEC_TOOL_REGEX.test(toolName)) {
      return {
        allowed: false,
        reason: `Tool "${toolName}" blocked by --read-only firewall policy (write/destructive action)`,
      };
    }
  }

  return { allowed: true };
}

export function computeRiskScore(findings: SecurityFinding[]): {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
} {
  let penalty = 0;
  for (const f of findings) {
    if (f.severity === 'critical') penalty += 35;
    else if (f.severity === 'high') penalty += 18;
    else if (f.severity === 'medium') penalty += 8;
    else penalty += 3;
  }
  const score = Math.max(0, 100 - penalty);
  let grade: 'A' | 'B' | 'C' | 'D' | 'F' = 'A';
  if (score < 40) grade = 'F';
  else if (score < 60) grade = 'D';
  else if (score < 75) grade = 'C';
  else if (score < 90) grade = 'B';
  return { score, grade };
}
