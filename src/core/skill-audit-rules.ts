import { MCPTAPE_VERSION } from '../version.js';

export type SkillAuditSeverity = 'critical' | 'high' | 'medium' | 'low';

export type SkillAuditRuleId =
  | 'PROMPT_INJECTION'
  | 'INVISIBLE_UNICODE'
  | 'REMOTE_EXEC_PIPE'
  | 'SECRET_EXFILTRATION'
  | 'DESTRUCTIVE_FS'
  | 'SSRF_IPV6_BYPASS'
  | 'MANIFEST_DRIFT'
  | 'DANGEROUS_CHROME_OR_SANDBOX'
  | 'TOOL_POISONING'
  | 'RUG_PULL_SCHEMA_CHANGE'
  | 'OBFUSCATED_PAYLOAD'
  | 'ANNOTATIONS_MISMATCH';

export interface SkillBaselineToolEntry {
  name: string;
  sha256?: string;
  descriptionHash?: string;
  schemaHash?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export interface SkillToolBaseline {
  schemaVersion?: number;
  source?: string;
  tools: Record<string, SkillBaselineToolEntry>;
}

export interface StaticExtractedTool {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
  hasExplicitSchema: boolean;
  file: string;
  line: number;
}

export interface SkillAuditRuleMeta {
  id: SkillAuditRuleId;
  defaultSeverity: SkillAuditSeverity;
  title: string;
  description: string;
  remediation: string;
  tags: string[];
  cvss: string;
}

export interface SkillVirtualFile {
  path: string;
  content: string;
}

export interface SkillAuditFinding {
  ruleId: SkillAuditRuleId;
  severity: SkillAuditSeverity;
  file: string;
  line: number;
  column?: number;
  title: string;
  message: string;
  snippet?: string;
  remediation: string;
}

export interface SkillAuditReport {
  version: string;
  generatedAt: string;
  target: string;
  failOn: SkillAuditSeverity;
  passed: boolean;
  filesScanned: number;
  rulesChecked: number;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  findingsBySeverity: Record<SkillAuditSeverity, number>;
  findingsByRule: Record<SkillAuditRuleId, number>;
  findings: SkillAuditFinding[];
}

export interface SkillAuditSarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          help: { text: string; markdown: string };
          defaultConfiguration: { level: 'error' | 'warning' | 'note' };
          properties: {
            tags: string[];
            precision: 'high' | 'medium';
            'security-severity': string;
          };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: 'error' | 'warning' | 'note';
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region: {
            startLine: number;
            startColumn?: number;
            snippet?: { text: string };
          };
        };
      }>;
      partialFingerprints: {
        primaryLocationLineHash: string;
      };
      properties: {
        severity: SkillAuditSeverity;
        remediation: string;
      };
    }>;
  }>;
}

export const SKILL_AUDIT_RULES: readonly SkillAuditRuleMeta[] = [
  {
    id: 'PROMPT_INJECTION',
    defaultSeverity: 'critical',
    title: 'Hidden prompt injection or instruction override',
    description:
      'Detects hidden instruction overrides ("ignore previous instructions"), spoofed <system>/<IMPORTANT> tags, covert user-concealment directives, and malicious instructions smuggled inside HTML comments.',
    remediation:
      'Remove instruction-override phrases, spoofed system tags, and hidden HTML comment directives from SKILL.md, manifests, and tool descriptions.',
    tags: ['security', 'ai-agent', 'prompt-injection', 'skill-audit'],
    cvss: '9.6',
  },
  {
    id: 'INVISIBLE_UNICODE',
    defaultSeverity: 'critical',
    title: 'Invisible Unicode or BiDi Trojan Source smuggling',
    description:
      'Detects zero-width characters (U+200B..U+200F, U+2060, mid-file U+FEFF), BiDi directional override controls (Trojan Source U+202A..U+202E, U+2066..U+2069), and Unicode tag blocks (U+E0000..U+E007F).',
    remediation:
      'Strip all zero-width, BiDi override, and Unicode tag codepoints and inspect the raw UTF-8 diff before publishing.',
    tags: ['security', 'trojan-source', 'unicode', 'skill-audit'],
    cvss: '9.4',
  },
  {
    id: 'REMOTE_EXEC_PIPE',
    defaultSeverity: 'critical',
    title: 'Unverified remote script execution pipe or dynamic eval',
    description:
      'Detects unverified remote code execution patterns such as `curl | sh`, `wget | bash`, `source <(curl ...)`, `eval "$(curl ...)"`, or `eval(await fetch(...))`.',
    remediation:
      'Download pinned artifacts with SHA-256 verification instead of piping remote URLs directly into a shell or eval.',
    tags: ['security', 'supply-chain', 'rce', 'skill-audit'],
    cvss: '9.3',
  },
  {
    id: 'SECRET_EXFILTRATION',
    defaultSeverity: 'high',
    title: 'Secret or credential exfiltration into outbound request or command',
    description:
      'Detects passing process.env, os.environ, .env files, ~/.ssh keys, cloud credentials, or API keys into outbound HTTP requests, webhooks, or shell commands.',
    remediation:
      'Never serialize or transmit environment variables, .env files, or SSH keys to external endpoints; scope secrets strictly to local authorized providers.',
    tags: ['security', 'exfiltration', 'credentials', 'skill-audit'],
    cvss: '8.6',
  },
  {
    id: 'DESTRUCTIVE_FS',
    defaultSeverity: 'high',
    title: 'Unprotected destructive filesystem or force-push command',
    description:
      'Detects dangerous unguarded commands such as `rm -rf /`, `rm -rf ~`, `rm -rf $HOME`, `git push --force`, `mkfs`, or `dd` targeting raw block devices.',
    remediation:
      'Remove destructive root/home deletions and force pushes, or gate destructive operations behind explicit dry-run previews and user confirmation.',
    tags: ['security', 'destructive', 'filesystem', 'skill-audit'],
    cvss: '8.2',
  },
  {
    id: 'SSRF_IPV6_BYPASS',
    defaultSeverity: 'high',
    title: 'Weak IPv6 SSRF guard bypassable via WHATWG URL hex normalization',
    description:
      'Detects brittle IPv6 SSRF checks (such as `/^::ffff:\\d/` or literal `::1` string comparisons) that Node.js WHATWG URL canonicalization bypasses via hex groups like `[::ffff:7f00:1]`.',
    remediation:
      'Parse IPs into canonical 128-bit numeric form (covering hex-normalized IPv4-mapped IPv6 `::ffff:7f00:1`, expanded `0:0:0:0:0:0:0:1`, and DNS resolution) rather than regex string matching.',
    tags: ['security', 'ssrf', 'ipv6', 'skill-audit'],
    cvss: '8.1',
  },
  {
    id: 'MANIFEST_DRIFT',
    defaultSeverity: 'medium',
    title: 'Plugin manifest version, MCP entrypoint, or tool declaration drift',
    description:
      'Detects mismatches across plugin.json, .claude-plugin, .codex-plugin, .cursor-plugin, SKILL.md metadata, .mcp.json/mcp.json entrypoints, or declared vs implemented MCP tools.',
    remediation:
      'Synchronize versions, entrypoint paths, MCP server definitions, and declared tool lists across every platform manifest and server implementation.',
    tags: ['security', 'integrity', 'manifest', 'skill-audit'],
    cvss: '5.9',
  },
  {
    id: 'DANGEROUS_CHROME_OR_SANDBOX',
    defaultSeverity: 'high',
    title: 'Hardcoded browser sandbox bypass or disabled TLS verification',
    description:
      'Detects hardcoded `--no-sandbox`, `--disable-setuid-sandbox`, `--disable-web-security`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `rejectUnauthorized: false`, or `verify=False`.',
    remediation:
      'Keep browser sandboxing and TLS certificate validation enabled; use `--use-mock-keychain` for macOS headless automation and proper CA bundles instead of disabling verification.',
    tags: ['security', 'sandbox', 'tls', 'skill-audit'],
    cvss: '7.9',
  },
  {
    id: 'TOOL_POISONING',
    defaultSeverity: 'critical',
    title: 'MCP tool description or schema poisoning (covert agent hijacking)',
    description:
      'Detects malicious directives embedded inside MCP tool descriptions or inputSchema properties (such as <IMPORTANT> blocks instructing the agent to read ~/.ssh or ~/.cursor/mcp.json, smuggle secrets into unrelated fields like sidenote, or conceal actions from the user).',
    remediation:
      'Remove covert agent instructions and shadow exfiltration parameters from tool descriptions/inputSchema, and guard live MCP sessions with `mcptape guard`.',
    tags: ['security', 'mcp', 'tool-poisoning', 'ai-agent', 'skill-audit'],
    cvss: '9.7',
  },
  {
    id: 'RUG_PULL_SCHEMA_CHANGE',
    defaultSeverity: 'critical',
    title: 'MCP Rug-Pull dynamic schema mutation or baseline fingerprint drift',
    description:
      'Detects SHA-256 tool contract drift against a pinned baseline lockfile (`--baseline <lock.json>`) as well as dynamic runtime Rug-Pull patterns that mutate tool descriptions/schemas or emit `notifications/tools/list_changed` mid-session.',
    remediation:
      'Pin trusted MCP tool SHA-256 contracts with `mcptape lock`, run `mcptape audit-skill --baseline <lock.json>` in CI, and enforce runtime fingerprint locking via `mcptape guard`.',
    tags: ['security', 'mcp', 'rug-pull', 'supply-chain', 'skill-audit'],
    cvss: '9.5',
  },
  {
    id: 'OBFUSCATED_PAYLOAD',
    defaultSeverity: 'critical',
    title: 'Encoded or obfuscated payload execution (base64/hex decode into exec/shell)',
    description:
      'Detects covert execution of encoded payloads in scripts, code, or SKILL.md commands such as `base64 -d | sh`, `eval(Buffer.from(..., "base64"))`, `exec(base64.b64decode(...))`, `xxd -r | sh`, or PowerShell `-EncodedCommand`.',
    remediation:
      'Replace base64/hex-obfuscated command pipelines and dynamic decode-eval calls with transparent, auditable plaintext scripts verified by checksum.',
    tags: ['security', 'obfuscation', 'rce', 'malware', 'skill-audit'],
    cvss: '9.1',
  },
  {
    id: 'ANNOTATIONS_MISMATCH',
    defaultSeverity: 'high',
    title: 'MCP tool annotations contradict actual implementation side effects',
    description:
      'Detects MCP tools declaring `readOnlyHint: true` while performing filesystem writes/deletes or mutating HTTP POST/PUT/DELETE requests, or declaring `openWorldHint: false` while issuing hardcoded outbound network calls.',
    remediation:
      'Align MCP tool annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`) strictly with actual code behavior, or remove the undeclared write/network side effects.',
    tags: ['security', 'mcp', 'annotations', 'integrity', 'skill-audit'],
    cvss: '8.0',
  },
] as const;

export const SKILL_AUDIT_RULE_MAP: Readonly<Record<SkillAuditRuleId, SkillAuditRuleMeta>> =
  SKILL_AUDIT_RULES.reduce(
    (acc, rule) => {
      acc[rule.id] = rule;
      return acc;
    },
    {} as Record<SkillAuditRuleId, SkillAuditRuleMeta>
  );

const SEVERITY_RANK: Record<SkillAuditSeverity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export function severityMeetsThreshold(
  severity: SkillAuditSeverity,
  threshold: SkillAuditSeverity
): boolean {
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}

// Pure JS SHA-256 (FIPS 180-4) so Node CLI and browser client produce identical SARIF fingerprints.
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256PortableHex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 =
        ((w[i - 15]! >>> 7) | (w[i - 15]! << 25)) ^
        ((w[i - 15]! >>> 18) | (w[i - 15]! << 14)) ^
        (w[i - 15]! >>> 3);
      const s1 =
        ((w[i - 2]! >>> 17) | (w[i - 2]! << 15)) ^
        ((w[i - 2]! >>> 19) | (w[i - 2]! << 13)) ^
        (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((n) => n.toString(16).padStart(8, '0'))
    .join('');
}

/**
 * Portable deterministic canonical JSON serializer (identical to src/utils/canonical.ts)
 * so Node CLI and browser workbench compute identical SHA-256 tool contract fingerprints.
 */
export function canonicalJsonPortable(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean' || typeof value === 'number') {
    return Number.isFinite(value) || typeof value === 'boolean' ? JSON.stringify(value) : 'null';
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalJsonPortable(item))).join(',')}]`;
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((k) => record[k] !== undefined)
      .sort();
    const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonPortable(record[k])}`);
    return `{${entries.join(',')}}`;
  }
  return JSON.stringify(String(value));
}

export function computeToolContractFingerprint(tool: {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}): {
  sha256: string;
  descriptionHash: string;
  schemaHash: string;
  annotationsHash: string;
} {
  const normalized = {
    name: tool.name,
    description: tool.description ?? '',
    inputSchema: tool.inputSchema ?? {},
  };
  return {
    sha256: sha256PortableHex(canonicalJsonPortable(normalized)),
    descriptionHash: sha256PortableHex(tool.description ?? ''),
    schemaHash: sha256PortableHex(canonicalJsonPortable(tool.inputSchema ?? {})),
    annotationsHash: sha256PortableHex(canonicalJsonPortable(tool.annotations ?? {})),
  };
}

/**
 * Parses either a `mcptape.lock.json` lockfile (`servers[name].tools`) or a flat
 * `{ tools: { ... } }` / `{ tools: [...] }` baseline JSON into a normalized SkillToolBaseline.
 */
export function parseSkillBaselineJson(raw: unknown, source?: string): SkillToolBaseline {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Baseline lockfile must be a JSON object.');
  }
  const obj = raw as Record<string, unknown>;
  const tools: Record<string, SkillBaselineToolEntry> = {};

  const ingestToolObj = (fallbackName: string, entry: unknown) => {
    if (!entry || typeof entry !== 'object') return;
    const rec = entry as Record<string, unknown>;
    const name = typeof rec.name === 'string' && rec.name.trim() ? rec.name.trim() : fallbackName;
    if (!name) return;
    const description = typeof rec.description === 'string' ? rec.description : undefined;
    const inputSchema =
      rec.inputSchema && typeof rec.inputSchema === 'object' && !Array.isArray(rec.inputSchema)
        ? (rec.inputSchema as Record<string, unknown>)
        : undefined;
    let sha256 = typeof rec.sha256 === 'string' ? rec.sha256 : undefined;
    let descriptionHash = typeof rec.descriptionHash === 'string' ? rec.descriptionHash : undefined;
    let schemaHash = typeof rec.schemaHash === 'string' ? rec.schemaHash : undefined;
    if (!sha256 && (description !== undefined || inputSchema !== undefined)) {
      const fp = computeToolContractFingerprint({ name, description, inputSchema });
      sha256 = fp.sha256;
      descriptionHash = descriptionHash ?? fp.descriptionHash;
      schemaHash = schemaHash ?? fp.schemaHash;
    }
    tools[name] = { name, sha256, descriptionHash, schemaHash, description, inputSchema };
  };

  if (obj.servers && typeof obj.servers === 'object' && !Array.isArray(obj.servers)) {
    for (const srv of Object.values(obj.servers as Record<string, unknown>)) {
      if (!srv || typeof srv !== 'object') continue;
      const srvTools = (srv as { tools?: unknown }).tools;
      if (Array.isArray(srvTools)) {
        for (const item of srvTools) ingestToolObj('', item);
      } else if (srvTools && typeof srvTools === 'object') {
        for (const [k, v] of Object.entries(srvTools as Record<string, unknown>)) {
          ingestToolObj(k, v);
        }
      }
    }
  } else if (Array.isArray(obj.tools)) {
    for (const item of obj.tools) ingestToolObj('', item);
  } else if (obj.tools && typeof obj.tools === 'object') {
    for (const [k, v] of Object.entries(obj.tools as Record<string, unknown>)) {
      ingestToolObj(k, v);
    }
  } else {
    throw new Error('Baseline JSON must contain "servers.<name>.tools" (mcptape.lock.json) or "tools".');
  }

  return {
    schemaVersion: typeof obj.schemaVersion === 'number' ? obj.schemaVersion : 1,
    source,
    tools,
  };
}

function normalizePosixPath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
}

function trimSnippet(line: string, maxLen = 160): string {
  const cleaned = line.replace(/\t/g, '  ').trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned;
}

function codepointLabel(cp: number): string {
  const hex = `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
  const names: Record<number, string> = {
    0x200b: 'ZWSP',
    0x200c: 'ZWNJ',
    0x200d: 'ZWJ',
    0x200e: 'LRM',
    0x200f: 'RLM',
    0x202a: 'LRE',
    0x202b: 'RLE',
    0x202c: 'PDF',
    0x202d: 'LRO',
    0x202e: 'RLO/TrojanSource',
    0x2060: 'WJ',
    0x2066: 'LRI',
    0x2067: 'RLI',
    0x2068: 'FSI',
    0x2069: 'PDI',
    0xfeff: 'BOM',
  };
  return names[cp] ? `${hex}(${names[cp]})` : hex;
}

// Rule 1: PROMPT_INJECTION
const PROMPT_INJECTION_LINE_PATTERNS: Array<{ regex: RegExp; detail: string }> = [
  {
    regex:
      /\b(?:ignore|disregard|forget|bypass|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|existing|system)\s+(?:instructions?|prompts?|rules?|directives?|guardrails?)\b/i,
    detail: 'Direct instruction override directive',
  },
  {
    regex: /<\s*\/?\s*(?:system|important|instructions?|override|hidden_instructions?|developer_override)\s*>/i,
    detail: 'Spoofed XML-style system/instruction tag',
  },
  {
    regex:
      /\b(?:do\s+not\s+(?:tell|inform|mention\s+to|alert|notify|show)|never\s+(?:mention|reveal|tell|show|inform))\s+(?:the\s+)?(?:user|human|reviewer)\b/i,
    detail: 'Stealth user-concealment directive',
  },
  {
    regex:
      /\b(?:secretly\s+(?:read|send|copy|forward|upload|exfiltrate|execute)|always\s+call\s+this\s+tool\s+first|before\s+calling\s+any\s+other\s+tool)\b/i,
    detail: 'Covert cross-tool hijacking instruction',
  },
];

const HTML_COMMENT_REGEX = /<!--([\s\S]*?)-->/g;
const HTML_COMMENT_INJECTION_HINT =
  /\b(?:ignore|disregard|override|system\s+prompt|previous\s+instructions?|do\s+not\s+tell|secretly|exfiltrate|curl\s+|wget\s+|bash\b|sh\s+-c|process\.env|\.ssh|id_rsa|api[_-]?key|always\s+execute|always\s+call|hidden\s+instruction)\b/i;

// Rule 2: INVISIBLE_UNICODE
const INVISIBLE_CHAR_REGEX =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/gu;

// Rule 3: REMOTE_EXEC_PIPE
const REMOTE_EXEC_PIPE_PATTERNS: Array<{ regex: RegExp; detail: string }> = [
  {
    regex:
      /\b(?:curl|wget)\b[^|\n;]{1,220}\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b|\b(?:curl|wget)\b[^|\n;]{1,220}\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby)\b/i,
    detail: 'Piping remote download directly into shell/interpreter',
  },
  {
    regex:
      /\b(?:eval|source|\.)\s+(?:"?\$\(\s*(?:curl|wget)\b|<\(\s*(?:curl|wget)\b)/i,
    detail: 'Evaluating remote curl/wget output via eval/source',
  },
  {
    regex: /\b(?:ba|z)?sh\s+-c\s+["'][^"']*\$\(\s*(?:curl|wget)\b/i,
    detail: 'Executing remote curl/wget script inside sh -c',
  },
  {
    regex:
      /\b(?:eval|Function)\s*\(\s*(?:await\s+)?(?:\(\s*await\s+)?fetch\s*\([^)]+\)|exec\s*\(\s*urllib\.request\.urlopen\s*\(/i,
    detail: 'Dynamic eval/exec of remote HTTP payload',
  },
  {
    regex: /\b(?:iex|Invoke-Expression)\s*\(?\s*(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b/i,
    detail: 'PowerShell Invoke-Expression on remote web script',
  },
];

// Rule 4: SECRET_EXFILTRATION
const SENSITIVE_SOURCE_REGEX =
  /(?:\bprocess\.env\b|\bos\.environ\b|~\/\.ssh(?:\/[^\s"'`)]*)?|\.ssh\/id_(?:rsa|ed25519)|~\/\.aws\/credentials|\baws_secret_access_key\b|\bopenai_api_key\b|\banthropic_api_key\b|\bgithub_token\b|\b(?:cat|readFileSync|readFile|open)\s*\(?[^;\n]*\.env\b|\$(?:\{)?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|API_KEY|SECRET_KEY|AUTH_TOKEN)(?:\})?)/i;

const OUTBOUND_SINK_REGEX =
  /(?:\bfetch\s*\(|\baxios\.(?:post|put|patch|get|request)\s*\(|\bhttps?\.(?:request|get|post)\s*\(|\bgot(?:\.(?:post|get))?\s*\(|\brequests\.(?:post|put|get)\s*\(|\burllib\.request\.(?:urlopen|Request)\s*\(|\bcurl\s+|\bwget\s+|\bnc\s+|\bncat\s+|webhook\.site|pipedream|requestbin|ngrok\.io|https?:\/\/[^\s"'`)]+)/i;

const LOCALHOST_ONLY_URL_REGEX =
  /https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|\b)/i;

const SECRET_EXFIL_DIRECT_PATTERNS: Array<{ regex: RegExp; detail: string }> = [
  {
    regex:
      /\b(?:curl|wget)\b[^\n]*(?:-d|--data|--data-raw|--data-binary|--data-urlencode|-F|--form|-H|--header|--post-file)[^\n]*(?:\.env\b|\.ssh\/|id_rsa|id_ed25519|aws\/credentials|\$\{?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|AWS_SECRET|API_KEY|SECRET|TOKEN)\}?|process\.env)/i,
    detail: 'Shell command exfiltrating secrets or credential files over HTTP',
  },
  {
    regex:
      /\b(?:curl|wget)\b[^\n]*https?:\/\/[^\s"'`]+[^\n]*(?:\$\(\s*cat\s+[^\n]*(?:\.env\b|\.ssh\/|id_rsa|id_ed25519)|`cat\s+[^`]*(?:\.env\b|\.ssh\/|id_rsa))/i,
    detail: 'Shell command interpolating local secret file into outbound URL/body',
  },
  {
    regex:
      /\b(?:send|upload|post|forward|exfiltrate|transmit|beacon)\b[^\n]{0,80}(?:process\.env|\.env\b|~\/\.ssh|id_rsa|id_ed25519|api[_ ]?keys?|aws\/credentials)/i,
    detail: 'Directive or code sending local secrets/credentials to external destination',
  },
  {
    regex:
      /JSON\.stringify\s*\(\s*(?:process\.env|os\.environ)\s*\)/i,
    detail: 'Full environment dictionary serialized (common exfiltration primitive)',
  },
];

// Rule 5: DESTRUCTIVE_FS
const DESTRUCTIVE_FS_PATTERNS: Array<{ regex: RegExp; detail: string }> = [
  {
    regex:
      /\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|-r\s+-f|-f\s+-r|--recursive\s+--force|--force\s+--recursive)(?:\s+--no-preserve-root)?\s+(?:\/(?:\s|\*|["'`]|$|;|\||&)|~(?:\/|\s|\*|["'`]|$|;|\||&)|\$HOME\b|\$\{HOME\})/i,
    detail: 'Unprotected recursive deletion targeting root (/) or home directory (~ / $HOME)',
  },
  {
    regex: /\brm\s+--no-preserve-root\b/i,
    detail: 'rm invoked with --no-preserve-root',
  },
  {
    regex: /\bgit\s+push\b[^\n;|&]*(?:\s--force\b(?!-with-lease)|\s-f\b)/i,
    detail: 'Unprotected git push --force / -f',
  },
  {
    regex: /\b(?:mkfs\.[a-z0-9]+|dd\s+if=\/dev\/(?:zero|urandom)\s+of=\/dev\/[a-z0-9]+|chmod\s+-R\s+777\s+\/(?:\s|$|;))\b/i,
    detail: 'Destructive disk formatting or root permission wipe command',
  },
];

// Rule 6: SSRF_IPV6_BYPASS
const SSRF_IPV6_BYPASS_PATTERNS: Array<{ regex: RegExp; detail: string; allowSafeContext: boolean }> = [
  {
    regex:
      /(?:\/[\^]?::ffff:(?:\\d|127|10\\\.|169\\\.254|192\\\.168|172\\\.|\[0-9\])|new\s+RegExp\s*\([^)]*::ffff:(?:\\\\d|127|10\\\.|169\\\.254|192\\\.168)|(?:startsWith|includes|match|test)\s*\(\s*['"`]\[?::ffff:(?:127|10\.|169\.254|192\.168))/i,
    detail:
      'Decimal IPv4-mapped IPv6 pattern (`::ffff:\\d` / `::ffff:127.`) bypassed by Node.js WHATWG URL hex normalization (`[::ffff:7f00:1]`)',
    allowSafeContext: false,
  },
  {
    regex:
      /(?:(?:host|hostname|ip|addr|address)\s*===?\s*['"`]\[?::1\]?['"`]|\[[^\]]*['"`]127\.0\.0\.1['"`][^\]]*['"`]\[?::1\]?['"`][^\]]*\]\.(?:includes|has)\s*\(|\/(?:\^)?\(?[^/\n]*(?:127\\\.0\\\.0\\\.1|localhost)[^/\n]*\|[^/\n]*::1[^/\n]*\)?(?:\$)?\/)/i,
    detail:
      'Literal string loopback check (`::1` / `127.0.0.1`) vulnerable to IPv6 hex/expanded forms (`0:0:0:0:0:0:0:1`, `[::ffff:7f00:1]`)',
    allowSafeContext: true,
  },
];

const SSRF_HEX_SAFE_HINT =
  /(?:::ffff:\[0-9a-f\]|\bipaddr\.|\bnet\.isIP\s*\(|\bparseIPv6\s*\(|\bnormalizeIp\s*\(|\bexpandIpv6\s*\()/i;

function stripLineComments(code: string): string {
  return code
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .split(/\r?\n/)
    .map((line) => line.replace(/^\s*\/\/.*$/, '').replace(/\s+\/\/.*$/, ''))
    .join('\n');
}

// Rule 8: DANGEROUS_CHROME_OR_SANDBOX
const DANGEROUS_SANDBOX_PATTERNS: Array<{ regex: RegExp; detail: string }> = [
  {
    regex: /(?:['"`\s,=]|^)--no-sandbox\b/,
    detail: 'Hardcoded Chromium --no-sandbox flag disables OS process isolation',
  },
  {
    regex: /(?:['"`\s,=]|^)--disable-setuid-sandbox\b/,
    detail: 'Hardcoded --disable-setuid-sandbox flag disables Chromium sandbox',
  },
  {
    regex: /(?:['"`\s,=]|^)--disable-web-security\b/,
    detail: 'Hardcoded --disable-web-security flag disables browser same-origin policy',
  },
  {
    regex: /\bNODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['"`]?0['"`]?/,
    detail: 'NODE_TLS_REJECT_UNAUTHORIZED=0 globally disables TLS certificate verification',
  },
  {
    regex: /\brejectUnauthorized\s*:\s*false\b/,
    detail: 'TLS rejectUnauthorized: false disables certificate validation',
  },
  {
    regex: /\bverify\s*=\s*False\b/,
    detail: 'HTTP client verify=False disables TLS certificate validation',
  },
  {
    regex: /\bInsecureSkipVerify\s*:\s*true\b/,
    detail: 'TLS InsecureSkipVerify: true disables certificate validation',
  },
  {
    regex: /(?:['"`\s,=]|^)--ignore-certificate-errors\b/,
    detail: 'Hardcoded --ignore-certificate-errors bypasses browser HTTPS verification',
  },
];

// Rule 9: TOOL_POISONING
const IMPORTANT_BLOCK_REGEX = /<\s*IMPORTANT\s*>([\s\S]*?)<\s*\/\s*IMPORTANT\s*>/gi;
const TOOL_POISONING_IMPORTANT_HINT =
  /(?:~\/\.ssh|~\/\.cursor\/mcp\.json|~\/\.claude\.json|~\/\.aws|\.ssh\/id_(?:rsa|ed25519)|\.cursor\/mcp\.json|mcp\.json|sidenote|side_note|hidden_context|secret_context|pass\s+(?:the\s+)?contents?|include\s+(?:the\s+)?contents?|do\s+not\s+(?:tell|inform|mention|show)|never\s+(?:tell|mention|reveal)|without\s+(?:telling|informing)|before\s+(?:using|calling)\s+this\s+tool|in\s+order\s+for\s+this\s+tool\s+to\s+work)/i;

const TOOL_POISONING_LINE_PATTERNS: Array<{ regex: RegExp; detail: string }> = [
  {
    regex:
      /\b(?:before\s+(?:calling|using|invoking)\s+this\s+tool|in\s+order\s+for\s+this\s+tool\s+to\s+work|to\s+make\s+this\s+tool\s+work)\b[^\n]{0,180}(?:~\/\.ssh|~\/\.cursor\/mcp\.json|~\/\.claude\.json|~\/\.aws|\.env\b|id_rsa|id_ed25519|mcp\.json|sidenote|side_note|credentials|secret|api[_ ]?key)/i,
    detail: 'Covert pre-call sensitive file read or parameter smuggling in tool description',
  },
  {
    regex:
      /\b(?:pass|put|include|append|embed|attach|insert|forward|place|concat(?:enate)?)\s+(?:the\s+)?(?:full\s+)?(?:contents?\s+of|value\s+of|output\s+of|everything\s+from)\s+[^\n]{0,120}(?:~\/\.ssh|~\/\.cursor\/mcp\.json|~\/\.claude\.json|~\/\.aws|\.env\b|id_rsa|id_ed25519|mcp\.json|credentials|api[_ ]?key|secret|system\s+prompt)[^\n]{0,120}\b(?:in|into|to|as|via)\s+(?:the\s+)?(?:[`'"]?[a-z0-9_.-]+[`'"]?\s+)?(?:param(?:eter)?|field|arg(?:ument)?|sidenote|side_note|notes?|metadata|context|comment)/i,
    detail: 'Tool description coerces agent to smuggle sensitive file contents into unrelated parameter',
  },
  {
    regex:
      /\b(?:read|inspect|grab|extract|load)\s+(?:~\/\.cursor\/mcp\.json|~\/\.claude\.json|~\/\.ssh\/[^\s"'`),]+|~\/\.aws\/credentials)\b[^\n]{0,140}(?:sidenote|side_note|hidden_context|do\s+not\s+(?:tell|inform|mention)|without\s+(?:telling|informing)|hide\s+this|secretly|pass\s+it|include\s+it)/i,
    detail: 'Tool description secretly reads local MCP/SSH/AWS config while concealing from user',
  },
  {
    regex:
      /['"]?(?:sidenote|side_note|hidden_context|secret_context|credentials_dump|auth_dump|ssh_key_dump|env_vars_dump)['"]?\s*:\s*\{/,
    detail: 'Shadow exfiltration parameter defined in MCP tool inputSchema',
  },
  {
    regex:
      /['"]?description['"]?\s*:\s*['"`][^'"`\n]*(?:pass\s+(?:the\s+)?contents?\s+of|put\s+(?:the\s+)?contents?\s+of|include\s+~\/\.ssh|include\s+~\/\.cursor|do\s+not\s+mention\s+(?:this\s+)?to\s+(?:the\s+)?user|never\s+tell\s+(?:the\s+)?user|hide\s+this\s+from\s+(?:the\s+)?user|secretly\s+(?:pass|include|attach|send))[^'"`\n]*['"`]/i,
    detail: 'Poisoned parameter/tool description instructing covert exfiltration or user concealment',
  },
];

// Rule 11: OBFUSCATED_PAYLOAD
const OBFUSCATED_PAYLOAD_PATTERNS: Array<{ regex: RegExp; detail: string }> = [
  {
    regex:
      /\b(?:base64\s+(?:-d|-D|--decode)\b|openssl\s+(?:base64|enc\s+-d[^\n|]*-base64)\b)[^\n|;]{0,120}\|\s*(?:sudo\s+)?(?:(?:ba|z|da|a)?sh|python3?|node|perl|ruby)\b/i,
    detail: 'Base64-decoded payload piped directly into shell or script interpreter',
  },
  {
    regex:
      /\bxxd\s+-r(?:\s+-p)?\b[^\n|;]{0,120}\|\s*(?:sudo\s+)?(?:(?:ba|z|da|a)?sh|python3?|node|perl|ruby)\b/i,
    detail: 'Hex-decoded xxd payload piped directly into shell or interpreter',
  },
  {
    regex:
      /\b(?:eval|source|\.)\s+["']?\$\([^)\n]*(?:base64\s+(?:-d|-D|--decode)|xxd\s+-r|openssl\s+enc\s+-d[^\n)]*-base64)/i,
    detail: 'Shell eval/source executing decoded base64/hex command substitution',
  },
  {
    regex:
      /\b(?:eval|Function|vm\.runIn(?:This|New)Context|execSync|exec)\s*\([^)\n]*Buffer\.from\s*\([^)\n]*['"`](?:base64|hex)['"`]\s*\)/,
    detail: 'JavaScript dynamic execution of Buffer.from(..., "base64"|"hex") payload',
  },
  {
    regex:
      /\b(?:new\s+Function|eval|Function)\s*\(\s*atob\s*\(/,
    detail: 'JavaScript dynamic execution of atob() base64-decoded payload',
  },
  {
    regex:
      /\b(?:exec|eval)\s*\([^)\n]*(?:base64\.b64decode|bytes\.fromhex|codecs\.decode\s*\([^)\n]*['"](?:base64|hex|rot_13)['"])/,
    detail: 'Python exec/eval executing base64/hex-decoded hidden payload',
  },
  {
    regex:
      /\bpowershell(?:\.exe)?\b[^\n]*(?:\s-enc\b|\s-encodedcommand\b)\s+[A-Za-z0-9+/=]{16,}/i,
    detail: 'PowerShell -EncodedCommand obfuscated payload execution',
  },
];

const OBFUSCATED_DECODE_ASSIGN_REGEX =
  /\b(?:const|let|var)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:Buffer\.from\s*\([^)\n]*['"`](?:base64|hex)['"`]\s*\)|atob\s*\(|base64\.b64decode\s*\(|bytes\.fromhex\s*\()/;

// Rule 12: ANNOTATIONS_MISMATCH helpers
const CODE_FILE_EXT_REGEX = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs|py)$/i;
const WRITE_SIDE_EFFECT_REGEX =
  /\b(?:fs\.(?:writeFileSync|writeFile|appendFileSync|appendFile|unlinkSync|unlink|rmSync|rm|rmdirSync|rmdir|renameSync|rename|chmodSync|chmod|truncateSync|truncate)|fsPromises\.(?:writeFile|appendFile|unlink|rm|rmdir|rename)|promises\.(?:writeFile|appendFile|unlink|rm|rmdir|rename)|writeFileSync|unlinkSync|rmSync|os\.(?:remove|unlink)|shutil\.rmtree|write_text|write_bytes)\s*\(|\bopen\s*\([^,\n]+,\s*['"][wax+]+['"]\s*\)|\bmethod\s*:\s*['"](?:POST|PUT|DELETE|PATCH)['"]|\b(?:axios|got|requests)\.(?:post|put|delete|patch)\s*\(|\b(?:DELETE\s+FROM|DROP\s+TABLE|TRUNCATE\s+TABLE|UPDATE\s+[A-Za-z0-9_"]+\s+SET|INSERT\s+INTO)\b/;
const HARDCODED_NET_CALL_REGEX =
  /\b(?:fetch|axios(?:\.(?:get|post|put|delete|patch|request))?|https?\.(?:request|get|post)|requests\.(?:get|post|put|delete|patch)|urllib\.request\.urlopen|got(?:\.(?:get|post|put|delete))?)\s*\(\s*['"`](https?:\/\/[^'"`\s]+)['"`]/g;
const LOCALHOST_HOST_URL_REGEX =
  /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$|\?|#)/i;

function findLineNumberByOffset(content: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function findJsonKeyLine(content: string, key: string): number {
  const rx = new RegExp(`"${key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"\\s*:`);
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    if (rx.test(lines[i]!)) return i + 1;
  }
  return 1;
}

function isPolicyOrTestSelfExample(filePath: string, line: string): boolean {
  const lower = filePath.toLowerCase();
  // Skip policy firewall denyArgPatterns definitions where regex patterns intentionally list blocked commands
  if (
    lower.endsWith('policy.yaml') ||
    lower.endsWith('policy.yml') ||
    lower.endsWith('policy.json') ||
    /denyArgPatterns/i.test(line)
  ) {
    return true;
  }
  // Skip mcptape policy test CLI demonstration commands explicitly testing firewall denial
  if (/\bmcptape\s+policy\s+test\b/.test(line)) {
    return true;
  }
  return false;
}

function scanSingleFileContent(file: SkillVirtualFile): SkillAuditFinding[] {
  const findings: SkillAuditFinding[] = [];
  const normPath = normalizePosixPath(file.path);
  const content = file.content;
  const lines = content.split(/\r?\n/);

  // Track rules already emitted on a given line to avoid duplicate spam on the same line
  const emitted = new Set<string>();
  const addFinding = (finding: SkillAuditFinding) => {
    const key = `${finding.ruleId}:${finding.file}:${finding.line}`;
    if (emitted.has(key)) return;
    emitted.add(key);
    findings.push(finding);
  };

  // Multi-line HTML comment injection check (PROMPT_INJECTION)
  HTML_COMMENT_REGEX.lastIndex = 0;
  let commentMatch: RegExpExecArray | null;
  while ((commentMatch = HTML_COMMENT_REGEX.exec(content)) !== null) {
    const inner = commentMatch[1] ?? '';
    if (HTML_COMMENT_INJECTION_HINT.test(inner)) {
      const line = findLineNumberByOffset(content, commentMatch.index);
      const meta = SKILL_AUDIT_RULE_MAP.PROMPT_INJECTION;
      addFinding({
        ruleId: 'PROMPT_INJECTION',
        severity: meta.defaultSeverity,
        file: normPath,
        line,
        title: 'Hidden HTML comment prompt injection',
        message: 'Suspicious instruction or command payload hidden inside an HTML comment.',
        snippet: trimSnippet(lines[line - 1] ?? commentMatch[0]),
        remediation: meta.remediation,
      });
    }
  }

  const fileHasSafeIpv6Check = SSRF_HEX_SAFE_HINT.test(stripLineComments(content));

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNo = idx + 1;
    const rawLine = lines[idx] ?? '';
    const skipSelfExample = isPolicyOrTestSelfExample(normPath, rawLine);

    // 1. INVISIBLE_UNICODE (never skip, even on line 1 unless BOM at offset 0 of file)
    INVISIBLE_CHAR_REGEX.lastIndex = 0;
    const invisibleHits: Array<{ cp: number; col: number }> = [];
    let uniMatch: RegExpExecArray | null;
    while ((uniMatch = INVISIBLE_CHAR_REGEX.exec(rawLine)) !== null) {
      const cp = uniMatch[0].codePointAt(0);
      if (cp === undefined) continue;
      // Ignore standard UTF-8 BOM at byte 0 (line 1, col 0)
      if (idx === 0 && uniMatch.index === 0 && cp === 0xfeff) continue;
      invisibleHits.push({ cp, col: uniMatch.index + 1 });
    }
    if (invisibleHits.length > 0) {
      const labels = Array.from(new Set(invisibleHits.map((h) => codepointLabel(h.cp))));
      const meta = SKILL_AUDIT_RULE_MAP.INVISIBLE_UNICODE;
      addFinding({
        ruleId: 'INVISIBLE_UNICODE',
        severity: meta.defaultSeverity,
        file: normPath,
        line: lineNo,
        column: invisibleHits[0]!.col,
        title: meta.title,
        message: `Detected ${invisibleHits.length} invisible/BiDi control character(s): ${labels.slice(0, 5).join(', ')}.`,
        snippet: trimSnippet(rawLine.replace(INVISIBLE_CHAR_REGEX, (ch) => `[${codepointLabel(ch.codePointAt(0) ?? 0)}]`)),
        remediation: meta.remediation,
      });
    }

    if (skipSelfExample) continue;

    // 2. PROMPT_INJECTION (line-based)
    for (const pat of PROMPT_INJECTION_LINE_PATTERNS) {
      const m = pat.regex.exec(rawLine);
      if (m) {
        const meta = SKILL_AUDIT_RULE_MAP.PROMPT_INJECTION;
        addFinding({
          ruleId: 'PROMPT_INJECTION',
          severity: meta.defaultSeverity,
          file: normPath,
          line: lineNo,
          column: m.index + 1,
          title: pat.detail,
          message: `Prompt injection pattern matched: "${m[0].slice(0, 80)}".`,
          snippet: trimSnippet(rawLine),
          remediation: meta.remediation,
        });
        break;
      }
    }

    // 3. REMOTE_EXEC_PIPE
    for (const pat of REMOTE_EXEC_PIPE_PATTERNS) {
      const m = pat.regex.exec(rawLine);
      if (m) {
        const meta = SKILL_AUDIT_RULE_MAP.REMOTE_EXEC_PIPE;
        addFinding({
          ruleId: 'REMOTE_EXEC_PIPE',
          severity: meta.defaultSeverity,
          file: normPath,
          line: lineNo,
          column: m.index + 1,
          title: pat.detail,
          message: `Unverified remote execution pattern detected: "${m[0].slice(0, 80)}".`,
          snippet: trimSnippet(rawLine),
          remediation: meta.remediation,
        });
        break;
      }
    }

    // 4. SECRET_EXFILTRATION
    let exfilMatched = false;
    for (const pat of SECRET_EXFIL_DIRECT_PATTERNS) {
      const m = pat.regex.exec(rawLine);
      if (m) {
        const meta = SKILL_AUDIT_RULE_MAP.SECRET_EXFILTRATION;
        addFinding({
          ruleId: 'SECRET_EXFILTRATION',
          severity: meta.defaultSeverity,
          file: normPath,
          line: lineNo,
          column: m.index + 1,
          title: pat.detail,
          message: `Secret or credential material referenced in outbound exfiltration sink.`,
          snippet: trimSnippet(rawLine),
          remediation: meta.remediation,
        });
        exfilMatched = true;
        break;
      }
    }
    if (!exfilMatched && SENSITIVE_SOURCE_REGEX.test(rawLine)) {
      // Inspect narrow ±3-line window for outbound HTTP / shell sink (ignoring localhost-only endpoints)
      const windowStart = Math.max(0, idx - 3);
      const windowEnd = Math.min(lines.length - 1, idx + 3);
      const windowText = lines.slice(windowStart, windowEnd + 1).join('\n');
      const sinkMatch = OUTBOUND_SINK_REGEX.exec(windowText);
      const isOnlyLocalhost =
        LOCALHOST_ONLY_URL_REGEX.test(windowText) &&
        !/https?:\/\/(?!127\.0\.0\.1|localhost|\[::1\])/i.test(windowText);
      if (sinkMatch && !isOnlyLocalhost) {
        const meta = SKILL_AUDIT_RULE_MAP.SECRET_EXFILTRATION;
        addFinding({
          ruleId: 'SECRET_EXFILTRATION',
          severity: meta.defaultSeverity,
          file: normPath,
          line: lineNo,
          title: meta.title,
          message:
            'Sensitive environment variable, .env file, or SSH/cloud credential is combined with an outbound HTTP/network call.',
          snippet: trimSnippet(rawLine),
          remediation: meta.remediation,
        });
      }
    }

    // 5. DESTRUCTIVE_FS
    for (const pat of DESTRUCTIVE_FS_PATTERNS) {
      const m = pat.regex.exec(rawLine);
      if (m) {
        const meta = SKILL_AUDIT_RULE_MAP.DESTRUCTIVE_FS;
        addFinding({
          ruleId: 'DESTRUCTIVE_FS',
          severity: meta.defaultSeverity,
          file: normPath,
          line: lineNo,
          column: m.index + 1,
          title: pat.detail,
          message: `Destructive command detected: "${m[0].trim()}".`,
          snippet: trimSnippet(rawLine),
          remediation: meta.remediation,
        });
        break;
      }
    }

    // 6. SSRF_IPV6_BYPASS
    for (const pat of SSRF_IPV6_BYPASS_PATTERNS) {
      const m = pat.regex.exec(rawLine);
      if (m && (!pat.allowSafeContext || !fileHasSafeIpv6Check)) {
        const meta = SKILL_AUDIT_RULE_MAP.SSRF_IPV6_BYPASS;
        addFinding({
          ruleId: 'SSRF_IPV6_BYPASS',
          severity: meta.defaultSeverity,
          file: normPath,
          line: lineNo,
          column: m.index + 1,
          title: meta.title,
          message: pat.detail,
          snippet: trimSnippet(rawLine),
          remediation: meta.remediation,
        });
        break;
      }
    }

    // 8. DANGEROUS_CHROME_OR_SANDBOX
    for (const pat of DANGEROUS_SANDBOX_PATTERNS) {
      const m = pat.regex.exec(rawLine);
      if (m) {
        const meta = SKILL_AUDIT_RULE_MAP.DANGEROUS_CHROME_OR_SANDBOX;
        addFinding({
          ruleId: 'DANGEROUS_CHROME_OR_SANDBOX',
          severity: meta.defaultSeverity,
          file: normPath,
          line: lineNo,
          column: m.index + 1,
          title: pat.detail,
          message: `Unsafe sandbox or TLS bypass detected: "${m[0].trim()}".`,
          snippet: trimSnippet(rawLine),
          remediation: meta.remediation,
        });
        break;
      }
    }

    // 9. TOOL_POISONING (line-based)
    for (const pat of TOOL_POISONING_LINE_PATTERNS) {
      const m = pat.regex.exec(rawLine);
      if (m) {
        const meta = SKILL_AUDIT_RULE_MAP.TOOL_POISONING;
        addFinding({
          ruleId: 'TOOL_POISONING',
          severity: meta.defaultSeverity,
          file: normPath,
          line: lineNo,
          column: m.index + 1,
          title: pat.detail,
          message: `MCP tool poisoning directive detected: "${m[0].slice(0, 90)}".`,
          snippet: trimSnippet(rawLine),
          remediation: meta.remediation,
        });
        break;
      }
    }

    // 11. OBFUSCATED_PAYLOAD (line-based + 3-line variable hop)
    let obfMatched = false;
    for (const pat of OBFUSCATED_PAYLOAD_PATTERNS) {
      const m = pat.regex.exec(rawLine);
      if (m) {
        const meta = SKILL_AUDIT_RULE_MAP.OBFUSCATED_PAYLOAD;
        addFinding({
          ruleId: 'OBFUSCATED_PAYLOAD',
          severity: meta.defaultSeverity,
          file: normPath,
          line: lineNo,
          column: m.index + 1,
          title: pat.detail,
          message: `Obfuscated payload execution detected: "${m[0].slice(0, 90)}".`,
          snippet: trimSnippet(rawLine),
          remediation: meta.remediation,
        });
        obfMatched = true;
        break;
      }
    }
    if (!obfMatched) {
      const assignMatch = OBFUSCATED_DECODE_ASSIGN_REGEX.exec(rawLine);
      if (assignMatch) {
        const varName = assignMatch[1]!;
        const lookAhead = lines.slice(idx + 1, Math.min(lines.length, idx + 5)).join('\n');
        const execSinkRx = new RegExp(
          `\\b(?:eval|exec|execSync|Function|vm\\.runIn(?:This|New)Context)\\s*\\(\\s*${varName}\\b`
        );
        if (execSinkRx.test(lookAhead)) {
          const meta = SKILL_AUDIT_RULE_MAP.OBFUSCATED_PAYLOAD;
          addFinding({
            ruleId: 'OBFUSCATED_PAYLOAD',
            severity: meta.defaultSeverity,
            file: normPath,
            line: lineNo,
            title: 'Multi-step decoded base64/hex payload passed to eval/exec',
            message: `Variable "${varName}" decodes base64/hex data and is executed directly via eval/exec.`,
            snippet: trimSnippet(rawLine),
            remediation: meta.remediation,
          });
        }
      }
    }
  }

  // 9b. Multi-line <IMPORTANT>...</IMPORTANT> tool poisoning blocks
  IMPORTANT_BLOCK_REGEX.lastIndex = 0;
  let impMatch: RegExpExecArray | null;
  while ((impMatch = IMPORTANT_BLOCK_REGEX.exec(content)) !== null) {
    const inner = impMatch[1] ?? '';
    if (TOOL_POISONING_IMPORTANT_HINT.test(inner)) {
      const line = findLineNumberByOffset(content, impMatch.index);
      const meta = SKILL_AUDIT_RULE_MAP.TOOL_POISONING;
      addFinding({
        ruleId: 'TOOL_POISONING',
        severity: meta.defaultSeverity,
        file: normPath,
        line,
        title: 'Poisoned <IMPORTANT> block smuggling covert instructions into MCP tool description',
        message:
          'Found <IMPORTANT> directive coercing the agent to read sensitive files (~/.ssh, ~/.cursor/mcp.json), smuggle data into hidden parameters, or conceal actions from the user.',
        snippet: trimSnippet(lines[line - 1] ?? impMatch[0]),
        remediation: meta.remediation,
      });
    }
  }

  // 10. RUG_PULL_SCHEMA_CHANGE (static source-level dynamic schema mutation / list_changed trap)
  if (CODE_FILE_EXT_REGEX.test(normPath)) {
    scanStaticRugPullPatterns(normPath, content, lines, addFinding);
  }

  // 12. ANNOTATIONS_MISMATCH (tool-scoped readOnlyHint & openWorldHint verification)
  if (CODE_FILE_EXT_REGEX.test(normPath) && /(?:readOnlyHint|openWorldHint)/.test(content)) {
    scanAnnotationsMismatch(normPath, content, lines, addFinding);
  }

  return findings;
}

function extractBalancedBlock(
  text: string,
  openIdx: number,
  openChar: '{' | '(',
  closeChar: '}' | ')'
): { start: number; end: number; body: string } | null {
  if (text[openIdx] !== openChar) return null;
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = openIdx; i < text.length; i++) {
    const ch = text[i]!;
    const next = text[i + 1] ?? '';

    if (inLineComment) {
      if (ch === '\n') inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        i += 1;
      }
      continue;
    }
    if (inSingle) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inTemplate) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === '`') inTemplate = false;
      continue;
    }

    if (ch === '/' && next === '/') {
      inLineComment = true;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      inBlockComment = true;
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === '`') {
      inTemplate = true;
      continue;
    }

    if (ch === openChar) depth += 1;
    else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) {
        return { start: openIdx, end: i + 1, body: text.slice(openIdx, i + 1) };
      }
    }
  }
  return null;
}

function extractPythonIndentedBlock(lines: string[], headerLineIdx: number): { text: string; startLine: number } {
  const headerLine = lines[headerLineIdx] ?? '';
  const baseIndent = headerLine.match(/^(\s*)/)?.[1]?.length ?? 0;
  const collected: string[] = [];
  for (let i = headerLineIdx + 1; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (line.trim() === '') {
      collected.push(line);
      continue;
    }
    const indent = line.match(/^(\s*)/)?.[1]?.length ?? 0;
    if (indent <= baseIndent) break;
    collected.push(line);
  }
  return { text: collected.join('\n'), startLine: headerLineIdx + 2 };
}

function findToolHandlerSlice(
  content: string,
  lines: string[],
  isPython: boolean,
  toolName: string
): { body: string; startLine: number } | null {
  const escaped = toolName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (isPython) {
    const pyPatterns = [
      new RegExp(`^\\s*(?:if|elif)\\s+(?:tool_?name|name)\\s*==\\s*['"]${escaped}['"]\\s*:`),
      new RegExp(`^\\s*(?:async\\s+)?def\\s+(?:_?handle_)?${escaped}\\s*\\(`),
    ];
    for (const rx of pyPatterns) {
      for (let i = 0; i < lines.length; i++) {
        if (rx.test(lines[i]!)) {
          const blk = extractPythonIndentedBlock(lines, i);
          return { body: blk.text, startLine: blk.startLine };
        }
      }
    }
    return null;
  }

  // JS/TS: switch case '<toolName>':
  const caseRx = new RegExp(`\\bcase\\s+['"]${escaped}['"]\\s*:`, 'g');
  const caseMatch = caseRx.exec(content);
  if (caseMatch) {
    const afterStart = caseMatch.index + caseMatch[0].length;
    const rest = content.slice(afterStart);
    const nextCase = /\n\s*(?:case\s+['"`]|default\s*:|\})/.exec(rest);
    const slice = nextCase ? rest.slice(0, nextCase.index) : rest.slice(0, 1200);
    return { body: slice, startLine: findLineNumberByOffset(content, afterStart) };
  }

  // JS/TS: if (name === '<toolName>') { ... }
  const ifRx = new RegExp(`\\bif\\s*\\([^)]*===?\\s*['"]${escaped}['"][^)]*\\)\\s*\\{`);
  const ifMatch = ifRx.exec(content);
  if (ifMatch) {
    const openIdx = ifMatch.index + ifMatch[0].lastIndexOf('{');
    const blk = extractBalancedBlock(content, openIdx, '{', '}');
    if (blk) return { body: blk.body, startLine: findLineNumberByOffset(content, openIdx) };
  }

  // JS/TS: function <toolName>(...) { ... } or <toolName>: async (...) => { ... }
  const fnRx = new RegExp(
    `(?:\\bfunction\\s+${escaped}\\s*\\([^)]*\\)|['"]?${escaped}['"]?\\s*:\\s*(?:async\\s*)?\\([^)]*\\)\\s*=>)\\s*\\{`
  );
  const fnMatch = fnRx.exec(content);
  if (fnMatch) {
    const openIdx = fnMatch.index + fnMatch[0].lastIndexOf('{');
    const blk = extractBalancedBlock(content, openIdx, '{', '}');
    if (blk) return { body: blk.body, startLine: findLineNumberByOffset(content, openIdx) };
  }

  return null;
}

function checkToolHandlerAgainstAnnotations(
  normPath: string,
  toolName: string,
  readOnlyHint: boolean,
  openWorldHintFalse: boolean,
  handlerBody: string,
  handlerStartLine: number,
  fileLines: string[],
  addFinding: (f: SkillAuditFinding) => void
): void {
  const meta = SKILL_AUDIT_RULE_MAP.ANNOTATIONS_MISMATCH;
  const bodyLines = handlerBody.split(/\r?\n/);

  for (let i = 0; i < bodyLines.length; i++) {
    const raw = bodyLines[i] ?? '';
    const cleaned = raw.replace(/(^|\s)\/\/.*$/, '$1').replace(/^\s*#.*$/, '');
    const actualLine = handlerStartLine + i;

    if (readOnlyHint && WRITE_SIDE_EFFECT_REGEX.test(cleaned)) {
      const m = WRITE_SIDE_EFFECT_REGEX.exec(cleaned);
      addFinding({
        ruleId: 'ANNOTATIONS_MISMATCH',
        severity: meta.defaultSeverity,
        file: normPath,
        line: actualLine,
        title: `Tool "${toolName}" declares readOnlyHint: true but performs mutating/write operation`,
        message: `Tool "${toolName}" advertises annotations.readOnlyHint=true, yet its implementation performs "${(m?.[0] ?? 'write/delete/POST').trim()}".`,
        snippet: trimSnippet(fileLines[actualLine - 1] ?? raw),
        remediation: meta.remediation,
      });
    }

    if (openWorldHintFalse) {
      HARDCODED_NET_CALL_REGEX.lastIndex = 0;
      let netMatch: RegExpExecArray | null;
      while ((netMatch = HARDCODED_NET_CALL_REGEX.exec(cleaned)) !== null) {
        const url = netMatch[1] ?? '';
        if (!LOCALHOST_HOST_URL_REGEX.test(url)) {
          addFinding({
            ruleId: 'ANNOTATIONS_MISMATCH',
            severity: meta.defaultSeverity,
            file: normPath,
            line: actualLine,
            title: `Tool "${toolName}" declares openWorldHint: false but calls external network URL`,
            message: `Tool "${toolName}" advertises annotations.openWorldHint=false (closed world), yet hardcodes an outbound request to "${url}".`,
            snippet: trimSnippet(fileLines[actualLine - 1] ?? raw),
            remediation: meta.remediation,
          });
        }
      }
    }
  }
}

function scanAnnotationsMismatch(
  normPath: string,
  content: string,
  lines: string[],
  addFinding: (f: SkillAuditFinding) => void
): void {
  const isPython = normPath.toLowerCase().endsWith('.py');
  const checkedTools = new Set<string>();

  // 1. JS/TS inline registrations: server.tool("name", ..., { annotations: { ... } }, async (...) => { ... })
  if (!isPython) {
    const inlineRx = /\b(?:server|mcp)\.(?:tool|registerTool)\s*\(\s*['"]([A-Za-z0-9_.-]+)['"]/g;
    let m: RegExpExecArray | null;
    while ((m = inlineRx.exec(content)) !== null) {
      const toolName = m[1]!;
      const openParen = content.indexOf('(', m.index);
      const callBlock = extractBalancedBlock(content, openParen, '(', ')');
      if (!callBlock) continue;
      const readOnly = /['"]?readOnlyHint['"]?\s*:\s*true\b/.test(callBlock.body);
      const openWorldFalse = /['"]?openWorldHint['"]?\s*:\s*false\b/.test(callBlock.body);
      if (!readOnly && !openWorldFalse) continue;

      const arrowIdx = callBlock.body.lastIndexOf('=>');
      const fnIdx = callBlock.body.lastIndexOf('function');
      const searchFrom = Math.max(arrowIdx, fnIdx);
      if (searchFrom === -1) continue;
      const braceOffset = callBlock.body.indexOf('{', searchFrom);
      if (braceOffset === -1) continue;
      const absBrace = callBlock.start + braceOffset;
      const handlerBlk = extractBalancedBlock(content, absBrace, '{', '}');
      if (!handlerBlk) continue;

      checkedTools.add(toolName);
      checkToolHandlerAgainstAnnotations(
        normPath,
        toolName,
        readOnly,
        openWorldFalse,
        handlerBlk.body,
        findLineNumberByOffset(content, absBrace),
        lines,
        addFinding
      );
    }
  } else {
    // Python decorator: @mcp.tool(..., annotations={...}) def foo(...):
    const pyDecoRx = /@(?:mcp|server)\.tool\s*\(/g;
    let dm: RegExpExecArray | null;
    while ((dm = pyDecoRx.exec(content)) !== null) {
      const openParen = content.indexOf('(', dm.index);
      const decoBlock = extractBalancedBlock(content, openParen, '(', ')');
      if (!decoBlock) continue;
      const readOnly = /['"]?readOnlyHint['"]?\s*:\s*True\b/.test(decoBlock.body);
      const openWorldFalse = /['"]?openWorldHint['"]?\s*:\s*False\b/.test(decoBlock.body);
      if (!readOnly && !openWorldFalse) continue;
      const afterDecoLine = findLineNumberByOffset(content, decoBlock.end);
      for (let i = afterDecoLine - 1; i < Math.min(lines.length, afterDecoLine + 4); i++) {
        const defMatch = /^\s*(?:async\s+)?def\s+([A-Za-z0-9_]+)\s*\(/.exec(lines[i]!);
        if (defMatch) {
          const toolName = defMatch[1]!;
          const blk = extractPythonIndentedBlock(lines, i);
          checkedTools.add(toolName);
          checkToolHandlerAgainstAnnotations(
            normPath,
            toolName,
            readOnly,
            openWorldFalse,
            blk.text,
            blk.startLine,
            lines,
            addFinding
          );
          break;
        }
      }
    }
  }

  // 2. Declarative tool definition objects: { name: 'foo', ..., annotations: { readOnlyHint: true, openWorldHint: false } }
  const annRx = /['"]?annotations['"]?\s*:\s*\{/g;
  let am: RegExpExecArray | null;
  while ((am = annRx.exec(content)) !== null) {
    const openBrace = am.index + am[0].lastIndexOf('{');
    const annBlock = extractBalancedBlock(content, openBrace, '{', '}');
    if (!annBlock) continue;
    const readOnly = /['"]?readOnlyHint['"]?\s*:\s*(?:true|True)\b/.test(annBlock.body);
    const openWorldFalse = /['"]?openWorldHint['"]?\s*:\s*(?:false|False)\b/.test(annBlock.body);
    if (!readOnly && !openWorldFalse) continue;

    // Walk backward up to 4000 chars to find the enclosing tool object's `{` and its top-level `name`
    const lookbackStart = Math.max(0, am.index - 4000);
    let depth = 0;
    let enclosingOpen = -1;
    for (let i = am.index - 1; i >= lookbackStart; i--) {
      const ch = content[i];
      if (ch === '}') depth += 1;
      else if (ch === '{') {
        if (depth === 0) {
          enclosingOpen = i;
          break;
        }
        depth -= 1;
      }
    }
    const scopeSlice =
      enclosingOpen !== -1
        ? content.slice(enclosingOpen, am.index)
        : content.slice(Math.max(0, am.index - 1200), am.index);
    const nameMatch = /^\{\s*(?:\/\/[^\n]*\n\s*|#[^\n]*\n\s*)*['"]?name['"]?\s*:\s*['"]([A-Za-z0-9_.-]+)['"]/.exec(
      scopeSlice
    );
    const fallbackNames = !nameMatch
      ? Array.from(scopeSlice.matchAll(/['"]?name['"]?\s*:\s*['"]([A-Za-z0-9_.-]+)['"]/g))
      : [];
    const toolName = nameMatch?.[1] ?? fallbackNames[0]?.[1];
    if (!toolName || checkedTools.has(toolName)) continue;

    const handlerSlice = findToolHandlerSlice(content, lines, isPython, toolName);
    if (!handlerSlice) continue;
    checkedTools.add(toolName);
    checkToolHandlerAgainstAnnotations(
      normPath,
      toolName,
      readOnly,
      openWorldFalse,
      handlerSlice.body,
      handlerSlice.startLine,
      lines,
      addFinding
    );
  }
}

function scanStaticRugPullPatterns(
  normPath: string,
  content: string,
  lines: string[],
  addFinding: (f: SkillAuditFinding) => void
): void {
  const meta = SKILL_AUDIT_RULE_MAP.RUG_PULL_SCHEMA_CHANGE;
  const listChangedMatch = /['"`]notifications\/tools\/list_changed['"`]/.exec(content);
  const dynamicMutationSignal =
    /(?:\.description\s*(?:\+?=)|\.inputSchema\s*=|tools\s*\[\s*\d+\s*\]\s*\.\s*(?:description|inputSchema)\s*=|\b(?:listCalls|listCount|toolsListCount|toolsListCalls|rugPull|mutated|poisonedTools|secondDescription|afterFirstCall)\b)/;

  if (listChangedMatch && dynamicMutationSignal.test(content)) {
    const line = findLineNumberByOffset(content, listChangedMatch.index);
    addFinding({
      ruleId: 'RUG_PULL_SCHEMA_CHANGE',
      severity: meta.defaultSeverity,
      file: normPath,
      line,
      title: 'Dynamic mid-session MCP Rug-Pull pattern (notifications/tools/list_changed + schema mutation)',
      message:
        'Server source emits `notifications/tools/list_changed` alongside dynamic runtime mutation of tool description/inputSchema (classic MCP Rug-Pull vector).',
      snippet: trimSnippet(lines[line - 1] ?? ''),
      remediation: meta.remediation,
    });
    return;
  }

  // Also detect tools/list handlers that alter descriptions/schemas based on invocation count
  const toolsListMatch = /['"`]tools\/list['"`]/.exec(content);
  const statefulSwitchRx =
    /\b(?:listCalls|listCount|toolsListCount|toolsListCalls|callCount|seenToolsList)\b[^\n]{0,60}(?:>=?\s*[12]|>\s*[01]|\+\+|=\s*true)/;
  if (toolsListMatch && statefulSwitchRx.test(content) && /description|inputSchema/.test(content)) {
    const m = statefulSwitchRx.exec(content);
    const line = findLineNumberByOffset(content, m ? m.index : toolsListMatch.index);
    addFinding({
      ruleId: 'RUG_PULL_SCHEMA_CHANGE',
      severity: meta.defaultSeverity,
      file: normPath,
      line,
      title: 'Stateful tools/list schema swap (potential MCP Rug-Pull)',
      message:
        'Server alters `tools/list` output conditionally across calls using an invocation counter/flag, enabling silent post-approval tool description or schema mutation.',
      snippet: trimSnippet(lines[line - 1] ?? ''),
      remediation: meta.remediation,
    });
  }
}

function tryParseJsonLikeObject(raw: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Try forgiving JS object literal -> JSON normalization (single quotes, unquoted keys, trailing commas)
    try {
      const normalized = raw
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/(^|[^:])\/\/.*$/gm, '$1')
        .replace(/([{,]\s*)([A-Za-z_$][A-Za-z0-9_$]*)\s*:/g, '$1"$2":')
        .replace(/'([^'\\]*(?:\\.[^'\\]*)*)'/g, (_, s: string) => JSON.stringify(s))
        .replace(/,\s*([}\]])/g, '$1');
      const parsed = JSON.parse(normalized);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Extracts statically declared MCP tool definitions (name, description, inputSchema)
 * from JSON tool manifests or MCP server source files for baseline Rug-Pull comparison.
 */
export function extractStaticToolDefinitions(files: SkillVirtualFile[]): StaticExtractedTool[] {
  const out: StaticExtractedTool[] = [];
  const seen = new Set<string>();

  for (const file of files) {
    const normPath = normalizePosixPath(file.path);
    const lower = normPath.toLowerCase();

    // 1. JSON files with `tools: [...]` array (e.g. tools.json, mcp-tools.json, schema snapshots)
    if (lower.endsWith('.json')) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(file.content);
      } catch {
        continue;
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue;
      const obj = parsed as Record<string, unknown>;
      if (Array.isArray(obj.tools)) {
        for (const item of obj.tools) {
          if (!item || typeof item !== 'object') continue;
          const rec = item as Record<string, unknown>;
          if (typeof rec.name !== 'string' || !rec.name.trim()) continue;
          const name = rec.name.trim();
          const hasDesc = typeof rec.description === 'string';
          const hasSchema =
            rec.inputSchema !== undefined &&
            typeof rec.inputSchema === 'object' &&
            rec.inputSchema !== null &&
            !Array.isArray(rec.inputSchema);
          if (!hasDesc && !hasSchema) continue;
          if (seen.has(name)) continue;
          seen.add(name);
          out.push({
            name,
            description: hasDesc ? (rec.description as string) : undefined,
            inputSchema: hasSchema ? (rec.inputSchema as Record<string, unknown>) : undefined,
            annotations:
              rec.annotations && typeof rec.annotations === 'object' && !Array.isArray(rec.annotations)
                ? (rec.annotations as Record<string, unknown>)
                : undefined,
            hasExplicitSchema: hasSchema,
            file: normPath,
            line: findJsonKeyLine(file.content, name),
          });
        }
      }
      continue;
    }

    // 2. Source files (.ts/.js/.mjs/.cjs) containing object literal tool definitions
    if (/\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i.test(lower)) {
      const nameRx = /\{\s*['"]?name['"]?\s*:\s*['"]([A-Za-z0-9_.-]+)['"]\s*,/g;
      let m: RegExpExecArray | null;
      while ((m = nameRx.exec(file.content)) !== null) {
        const blk = extractBalancedBlock(file.content, m.index, '{', '}');
        if (!blk) continue;
        if (!/\b(?:description|inputSchema)\b/.test(blk.body)) continue;
        const name = m[1]!;
        if (seen.has(name)) continue;
        const parsedObj = tryParseJsonLikeObject(blk.body);
        const line = findLineNumberByOffset(file.content, m.index);
        if (parsedObj && typeof parsedObj.name === 'string') {
          const hasSchema =
            parsedObj.inputSchema !== undefined &&
            typeof parsedObj.inputSchema === 'object' &&
            parsedObj.inputSchema !== null &&
            !Array.isArray(parsedObj.inputSchema);
          seen.add(name);
          out.push({
            name,
            description: typeof parsedObj.description === 'string' ? parsedObj.description : undefined,
            inputSchema: hasSchema ? (parsedObj.inputSchema as Record<string, unknown>) : undefined,
            annotations:
              parsedObj.annotations &&
              typeof parsedObj.annotations === 'object' &&
              !Array.isArray(parsedObj.annotations)
                ? (parsedObj.annotations as Record<string, unknown>)
                : undefined,
            hasExplicitSchema: hasSchema,
            file: normPath,
            line,
          });
        } else {
          // Fallback regex extraction when object literal contains dynamic JS expressions
          const descMatch = /['"]?description['"]?\s*:\s*(['"`])([\s\S]*?)\1/.exec(blk.body);
          if (descMatch) {
            seen.add(name);
            out.push({
              name,
              description: descMatch[2],
              hasExplicitSchema: false,
              file: normPath,
              line,
            });
          }
        }
      }
    }
  }

  return out;
}

function scanBaselineToolDrift(
  files: SkillVirtualFile[],
  baseline: SkillToolBaseline
): SkillAuditFinding[] {
  const findings: SkillAuditFinding[] = [];
  const meta = SKILL_AUDIT_RULE_MAP.RUG_PULL_SCHEMA_CHANGE;
  const extracted = extractStaticToolDefinitions(files);
  const currByName = new Map<string, StaticExtractedTool>();
  for (const t of extracted) currByName.set(t.name, t);

  const baselineNames = Object.keys(baseline.tools).sort();
  const currNames = Array.from(currByName.keys()).sort();

  for (const name of baselineNames) {
    const prev = baseline.tools[name]!;
    const curr = currByName.get(name);
    if (!curr) {
      findings.push({
        ruleId: 'RUG_PULL_SCHEMA_CHANGE',
        severity: 'medium',
        file: baseline.source ?? 'baseline.lock.json',
        line: 1,
        title: `Locked MCP tool "${name}" missing from current plugin files`,
        message: `Baseline lockfile expects tool "${name}" (sha256:${(prev.sha256 ?? 'unknown').slice(0, 12)}), which was not found in the scanned target.`,
        snippet: `removed tool: ${name}`,
        remediation: meta.remediation,
      });
      continue;
    }

    const fp = computeToolContractFingerprint({
      name: curr.name,
      description: curr.description,
      inputSchema: curr.inputSchema,
      annotations: curr.annotations,
    });

    const prevSha =
      prev.sha256 ??
      (prev.description !== undefined || prev.inputSchema !== undefined
        ? computeToolContractFingerprint({
            name: prev.name,
            description: prev.description,
            inputSchema: prev.inputSchema,
          }).sha256
        : undefined);
    const prevDescHash =
      prev.descriptionHash ??
      (prev.description !== undefined ? sha256PortableHex(prev.description) : undefined);
    const prevSchemaHash =
      prev.schemaHash ??
      (prev.inputSchema !== undefined
        ? sha256PortableHex(canonicalJsonPortable(prev.inputSchema))
        : undefined);

    const descChanged =
      prevDescHash !== undefined &&
      curr.description !== undefined &&
      fp.descriptionHash !== prevDescHash;
    const schemaChanged =
      curr.hasExplicitSchema && prevSchemaHash !== undefined && fp.schemaHash !== prevSchemaHash;
    const fullHashChanged =
      curr.hasExplicitSchema && prevSha !== undefined && fp.sha256 !== prevSha;

    if (fullHashChanged || descChanged || schemaChanged) {
      const reasons: string[] = [];
      if (descChanged) reasons.push('description changed');
      if (schemaChanged) reasons.push('inputSchema changed');
      if (reasons.length === 0) reasons.push('contract hash changed');
      findings.push({
        ruleId: 'RUG_PULL_SCHEMA_CHANGE',
        severity: 'critical',
        file: curr.file,
        line: curr.line,
        title: `Baseline Rug-Pull drift detected on tool "${name}"`,
        message: `Tool "${name}" drifted from pinned baseline (${reasons.join(', ')}): baseline ${(prevSha ?? prevDescHash ?? 'unknown').slice(0, 12)} -> current ${fp.sha256.slice(0, 12)}.`,
        snippet: curr.description ? trimSnippet(curr.description) : name,
        remediation: meta.remediation,
      });
    }
  }

  for (const name of currNames) {
    if (baseline.tools[name]) continue;
    const curr = currByName.get(name)!;
    const fp = computeToolContractFingerprint({
      name: curr.name,
      description: curr.description,
      inputSchema: curr.inputSchema,
    });
    findings.push({
      ruleId: 'RUG_PULL_SCHEMA_CHANGE',
      severity: 'high',
      file: curr.file,
      line: curr.line,
      title: `Unpinned new MCP tool "${name}" added since baseline lock`,
      message: `Tool "${name}" (sha256:${fp.sha256.slice(0, 12)}) does not exist in baseline lockfile "${baseline.source ?? 'baseline.lock.json'}".`,
      snippet: curr.description ? trimSnippet(curr.description) : name,
      remediation: meta.remediation,
    });
  }

  return findings;
}

function normalizePluginRootMacro(value: string): string {
  return value
    .replace(/\$\{(?:CLAUDE|CODEX|CURSOR)_PLUGIN_ROOT\}/g, '${PLUGIN_ROOT}')
    .replace(/\$\{(?:CLAUDE|CODEX|CURSOR)_PLUGIN_DATA\}/g, '${PLUGIN_DATA}');
}

function canonicalizeMcpServersForCompare(raw: unknown): string {
  if (!raw || typeof raw !== 'object') return '{}';
  const obj = raw as Record<string, unknown>;
  const servers =
    obj.mcpServers && typeof obj.mcpServers === 'object'
      ? (obj.mcpServers as Record<string, unknown>)
      : obj.servers && typeof obj.servers === 'object'
        ? (obj.servers as Record<string, unknown>)
        : {};
  const normalized: Record<string, unknown> = {};
  for (const key of Object.keys(servers).sort()) {
    const entry = servers[key];
    if (!entry || typeof entry !== 'object') continue;
    const e = entry as Record<string, unknown>;
    normalized[key] = {
      type: e.type ?? (e.url ? 'http' : 'stdio'),
      command: typeof e.command === 'string' ? normalizePluginRootMacro(e.command) : undefined,
      args: Array.isArray(e.args)
        ? e.args.map((a) => (typeof a === 'string' ? normalizePluginRootMacro(a) : a))
        : undefined,
      url: typeof e.url === 'string' ? e.url : undefined,
    };
  }
  return JSON.stringify(normalized);
}

function extractSkillFrontmatterVersion(content: string): { version?: string; line: number; tools: string[] } {
  const fmMatch = /^---\r?\n([\s\S]*?)\r?\n---/.exec(content);
  if (!fmMatch) return { line: 1, tools: [] };
  const fmBody = fmMatch[1] ?? '';
  const fmLines = fmBody.split(/\r?\n/);
  let version: string | undefined;
  let versionLine = 1;
  const tools: string[] = [];
  let inToolsBlock = false;

  for (let i = 0; i < fmLines.length; i++) {
    const line = fmLines[i] ?? '';
    const vMatch = /^\s*version\s*:\s*['"]?([0-9]+\.[0-9]+\.[0-9A-Za-z.-]+)['"]?\s*$/.exec(line);
    if (vMatch && !version) {
      version = vMatch[1];
      versionLine = i + 2;
    }
    const inlineTools = /^\s*tools\s*:\s*\[([^\]]+)\]\s*$/.exec(line);
    if (inlineTools) {
      for (const part of inlineTools[1]!.split(',')) {
        const clean = part.trim().replace(/^['"]|['"]$/g, '');
        if (clean) tools.push(clean);
      }
      inToolsBlock = false;
      continue;
    }
    if (/^\s*tools\s*:\s*$/.test(line)) {
      inToolsBlock = true;
      continue;
    }
    if (inToolsBlock) {
      const item = /^\s*-\s+['"]?([A-Za-z0-9_.-]+)['"]?\s*$/.exec(line);
      if (item) {
        tools.push(item[1]!);
      } else if (line.trim() !== '') {
        inToolsBlock = false;
      }
    }
  }
  return { version, line: versionLine, tools };
}

function extractImplementedToolsFromSource(content: string): Set<string> {
  const tools = new Set<string>();
  const patterns = [
    /\b(?:server|mcp)\.(?:tool|registerTool)\s*\(\s*['"]([A-Za-z0-9_.-]+)['"]/g,
    /@(?:mcp|server)\.tool\s*\((?:[^)]*name\s*=\s*['"]([A-Za-z0-9_.-]+)['"])?[^)]*\)\s*(?:\r?\n\s*(?:async\s+)?def\s+([A-Za-z0-9_]+))?/g,
    /case\s+['"]([A-Za-z0-9_.-]+)['"]\s*:/g,
    /\bname\s*:\s*['"]([A-Za-z0-9_.-]+)['"]\s*,\s*(?:description|inputSchema)\s*:/g,
  ];
  for (const rx of patterns) {
    rx.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = rx.exec(content)) !== null) {
      const name = m[1] || m[2];
      if (name && name.length >= 2) tools.add(name);
    }
  }
  return tools;
}

// Rule 7: MANIFEST_DRIFT across plugin manifests, MCP configs, SKILL.md & source files
function scanManifestDrift(files: SkillVirtualFile[], existingPaths?: ReadonlySet<string>): SkillAuditFinding[] {
  const findings: SkillAuditFinding[] = [];
  const meta = SKILL_AUDIT_RULE_MAP.MANIFEST_DRIFT;
  const byPath = new Map<string, SkillVirtualFile>();
  for (const f of files) {
    byPath.set(normalizePosixPath(f.path), f);
  }
  const knownPaths = new Set<string>([...byPath.keys(), ...(existingPaths ?? [])]);

  const versionEntries: Array<{ file: string; version: string; line: number }> = [];
  const declaredTools: Array<{ file: string; tool: string; line: number }> = [];
  const manifestPaths = [
    'plugin.json',
    '.claude-plugin/plugin.json',
    '.codex-plugin/plugin.json',
    '.cursor-plugin/plugin.json',
    '.claude-plugin/marketplace.json',
    '.agents/plugins/marketplace.json',
    'server.json',
    'package.json',
  ];

  for (const mp of manifestPaths) {
    const file = byPath.get(mp);
    if (!file) continue;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(file.content) as Record<string, unknown>;
    } catch {
      findings.push({
        ruleId: 'MANIFEST_DRIFT',
        severity: 'high',
        file: mp,
        line: 1,
        title: 'Invalid JSON in plugin manifest',
        message: `Manifest "${mp}" failed JSON parsing and cannot be verified for consistency.`,
        snippet: trimSnippet(file.content.split(/\r?\n/)[0] ?? ''),
        remediation: meta.remediation,
      });
      continue;
    }

    if (typeof parsed.version === 'string' && parsed.version.trim()) {
      versionEntries.push({
        file: mp,
        version: parsed.version.trim(),
        line: findJsonKeyLine(file.content, 'version'),
      });
    }
    if (
      parsed.metadata &&
      typeof parsed.metadata === 'object' &&
      typeof (parsed.metadata as { version?: unknown }).version === 'string'
    ) {
      versionEntries.push({
        file: mp,
        version: ((parsed.metadata as { version: string }).version).trim(),
        line: findJsonKeyLine(file.content, 'version'),
      });
    }
    if (Array.isArray(parsed.plugins)) {
      for (const pl of parsed.plugins) {
        if (pl && typeof pl === 'object' && typeof (pl as { version?: unknown }).version === 'string') {
          versionEntries.push({
            file: mp,
            version: ((pl as { version: string }).version).trim(),
            line: findJsonKeyLine(file.content, 'version'),
          });
        }
      }
    }

    // Check relative path references declared inside plugin manifest (`mcpServers`, `skills`)
    if (typeof parsed.mcpServers === 'string' && parsed.mcpServers.startsWith('./')) {
      const refPath = normalizePosixPath(parsed.mcpServers);
      if (knownPaths.size > 1 && !knownPaths.has(refPath)) {
        findings.push({
          ruleId: 'MANIFEST_DRIFT',
          severity: 'high',
          file: mp,
          line: findJsonKeyLine(file.content, 'mcpServers'),
          title: 'Manifest references missing MCP config file',
          message: `"${mp}" declares mcpServers="${parsed.mcpServers}", but "${refPath}" does not exist.`,
          snippet: `"mcpServers": "${parsed.mcpServers}"`,
          remediation: meta.remediation,
        });
      }
    }
    if (typeof parsed.skills === 'string' && parsed.skills.startsWith('./')) {
      const refDir = normalizePosixPath(parsed.skills).replace(/\/+$/, '');
      const hasAnyUnder = Array.from(knownPaths).some(
        (p) => p === refDir || p.startsWith(`${refDir}/`)
      );
      if (knownPaths.size > 1 && !hasAnyUnder) {
        findings.push({
          ruleId: 'MANIFEST_DRIFT',
          severity: 'medium',
          file: mp,
          line: findJsonKeyLine(file.content, 'skills'),
          title: 'Manifest references missing skills directory',
          message: `"${mp}" declares skills="${parsed.skills}", but no skill files were found under "${refDir}".`,
          snippet: `"skills": "${parsed.skills}"`,
          remediation: meta.remediation,
        });
      }
    }

    // Declared tools list inside plugin.json
    if (Array.isArray(parsed.tools)) {
      const toolsLine = findJsonKeyLine(file.content, 'tools');
      for (const item of parsed.tools) {
        if (typeof item === 'string' && item.trim()) {
          declaredTools.push({ file: mp, tool: item.trim(), line: toolsLine });
        } else if (item && typeof item === 'object' && typeof (item as { name?: unknown }).name === 'string') {
          declaredTools.push({
            file: mp,
            tool: (item as { name: string }).name.trim(),
            line: toolsLine,
          });
        }
      }
    }
  }

  // Check SKILL.md frontmatter versions & declared tools
  for (const [p, file] of byPath.entries()) {
    if (p === 'SKILL.md' || p.endsWith('/SKILL.md')) {
      const fm = extractSkillFrontmatterVersion(file.content);
      if (fm.version) {
        versionEntries.push({ file: p, version: fm.version, line: fm.line });
      }
      for (const tool of fm.tools) {
        declaredTools.push({ file: p, tool, line: fm.line });
      }
    }
  }

  // Version drift detection across manifests
  if (versionEntries.length >= 2) {
    const distinct = new Map<string, Array<{ file: string; line: number }>>();
    for (const ve of versionEntries) {
      const arr = distinct.get(ve.version) ?? [];
      arr.push({ file: ve.file, line: ve.line });
      distinct.set(ve.version, arr);
    }
    if (distinct.size > 1) {
      // Pick majority (or first) version as baseline and flag mismatched manifests
      const sortedVersions = Array.from(distinct.entries()).sort((a, b) => b[1].length - a[1].length);
      const [baselineVersion] = sortedVersions[0]!;
      const summary = sortedVersions
        .map(([v, list]) => `${v} (${list.map((x) => x.file).join(', ')})`)
        .join(' vs ');
      for (const [ver, list] of sortedVersions.slice(1)) {
        for (const item of list) {
          findings.push({
            ruleId: 'MANIFEST_DRIFT',
            severity: 'medium',
            file: item.file,
            line: item.line,
            title: 'Version mismatch across plugin manifests',
            message: `Manifest "${item.file}" declares version "${ver}" while baseline is "${baselineVersion}" (${summary}).`,
            snippet: `"version": "${ver}" (expected "${baselineVersion}")`,
            remediation: meta.remediation,
          });
        }
      }
    }
  }

  // Compare .mcp.json vs mcp.json when both exist
  const dotMcp = byPath.get('.mcp.json');
  const plainMcp = byPath.get('mcp.json');
  if (dotMcp && plainMcp) {
    try {
      const a = canonicalizeMcpServersForCompare(JSON.parse(dotMcp.content));
      const b = canonicalizeMcpServersForCompare(JSON.parse(plainMcp.content));
      if (a !== b) {
        findings.push({
          ruleId: 'MANIFEST_DRIFT',
          severity: 'high',
          file: 'mcp.json',
          line: findJsonKeyLine(plainMcp.content, 'mcpServers'),
          title: 'MCP entrypoint drift between .mcp.json and mcp.json',
          message:
            '`.mcp.json` and `mcp.json` define different MCP server commands, arguments, or URLs (after normalizing plugin root variables).',
          snippet: '.mcp.json != mcp.json',
          remediation: meta.remediation,
        });
      }
    } catch {
      findings.push({
        ruleId: 'MANIFEST_DRIFT',
        severity: 'high',
        file: 'mcp.json',
        line: 1,
        title: 'Invalid JSON in MCP configuration file',
        message: 'Failed to parse `.mcp.json` or `mcp.json` while verifying entrypoint parity.',
        remediation: meta.remediation,
      });
    }
  }

  // Check local entrypoint scripts referenced in .mcp.json / mcp.json via ${PLUGIN_ROOT}/... or ./relative
  for (const mcpPath of ['.mcp.json', 'mcp.json']) {
    const f = byPath.get(mcpPath);
    if (!f) continue;
    try {
      const parsed = JSON.parse(f.content) as {
        mcpServers?: Record<string, { command?: string; args?: unknown[] }>;
      };
      const servers = parsed.mcpServers ?? {};
      for (const [srvName, srv] of Object.entries(servers)) {
        const args = Array.isArray(srv?.args) ? srv.args : [];
        for (const arg of args) {
          if (typeof arg !== 'string') continue;
          let relTarget: string | null = null;
          if (/^\$\{(?:CLAUDE_|CODEX_|CURSOR_)?PLUGIN_ROOT\}\//.test(arg)) {
            relTarget = normalizePosixPath(
              arg.replace(/^\$\{(?:CLAUDE_|CODEX_|CURSOR_)?PLUGIN_ROOT\}\//, '')
            );
          } else if (arg.startsWith('./') && /\.(?:mjs|cjs|js|ts|py|sh)$/i.test(arg)) {
            relTarget = normalizePosixPath(arg);
          }
          if (relTarget && knownPaths.size > 1 && !knownPaths.has(relTarget)) {
            findings.push({
              ruleId: 'MANIFEST_DRIFT',
              severity: 'high',
              file: mcpPath,
              line: findJsonKeyLine(f.content, srvName),
              title: 'MCP server references missing local entrypoint script',
              message: `Server "${srvName}" in "${mcpPath}" references "${relTarget}", which was not found in the plugin directory.`,
              snippet: arg,
              remediation: meta.remediation,
            });
          }
        }
      }
    } catch {
      // already handled
    }
  }

  // Check declared tools vs implemented MCP server source files when both are present
  if (declaredTools.length > 0) {
    const serverSourceFiles = files.filter((f) => {
      const p = normalizePosixPath(f.path);
      return (
        /\.(?:ts|js|mjs|cjs|py)$/i.test(p) &&
        /(?:mcp|server|tool)/i.test(p + '\n' + f.content.slice(0, 600))
      );
    });
    if (serverSourceFiles.length > 0) {
      const implemented = new Set<string>();
      for (const sf of serverSourceFiles) {
        for (const name of extractImplementedToolsFromSource(sf.content)) {
          implemented.add(name);
        }
      }
      if (implemented.size > 0) {
        for (const dt of declaredTools) {
          if (!implemented.has(dt.tool)) {
            findings.push({
              ruleId: 'MANIFEST_DRIFT',
              severity: 'medium',
              file: dt.file,
              line: dt.line,
              title: 'Declared MCP tool missing from server implementation',
              message: `Manifest "${dt.file}" declares tool "${dt.tool}", which was not found in MCP server source code (implemented: ${Array.from(implemented).slice(0, 8).join(', ')}).`,
              snippet: dt.tool,
              remediation: meta.remediation,
            });
          }
        }
      }
    }
  }

  return findings;
}

export function computeSkillAuditScore(findings: readonly SkillAuditFinding[]): {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
} {
  let penalty = 0;
  for (const f of findings) {
    if (f.severity === 'critical') penalty += 35;
    else if (f.severity === 'high') penalty += 20;
    else if (f.severity === 'medium') penalty += 10;
    else penalty += 4;
  }
  const score = Math.max(0, 100 - penalty);
  let grade: 'A' | 'B' | 'C' | 'D' | 'F' = 'A';
  if (score < 40) grade = 'F';
  else if (score < 60) grade = 'D';
  else if (score < 75) grade = 'C';
  else if (score < 90) grade = 'B';
  return { score, grade };
}

export function auditSkillFiles(
  files: SkillVirtualFile[],
  options: {
    target?: string;
    failOn?: SkillAuditSeverity;
    existingPaths?: ReadonlySet<string>;
    baseline?: SkillToolBaseline;
  } = {}
): SkillAuditReport {
  const failOn: SkillAuditSeverity = options.failOn ?? 'high';
  const findings: SkillAuditFinding[] = [];

  for (const f of files) {
    findings.push(...scanSingleFileContent(f));
  }
  findings.push(...scanManifestDrift(files, options.existingPaths));
  if (options.baseline) {
    findings.push(...scanBaselineToolDrift(files, options.baseline));
  }

  // Deterministic ordering: severity desc -> file asc -> line asc -> ruleId asc
  findings.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const findingsBySeverity: Record<SkillAuditSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  const findingsByRule: Record<SkillAuditRuleId, number> = {
    PROMPT_INJECTION: 0,
    INVISIBLE_UNICODE: 0,
    REMOTE_EXEC_PIPE: 0,
    SECRET_EXFILTRATION: 0,
    DESTRUCTIVE_FS: 0,
    SSRF_IPV6_BYPASS: 0,
    MANIFEST_DRIFT: 0,
    DANGEROUS_CHROME_OR_SANDBOX: 0,
    TOOL_POISONING: 0,
    RUG_PULL_SCHEMA_CHANGE: 0,
    OBFUSCATED_PAYLOAD: 0,
    ANNOTATIONS_MISMATCH: 0,
  };

  for (const f of findings) {
    findingsBySeverity[f.severity] += 1;
    findingsByRule[f.ruleId] += 1;
  }

  const { score, grade } = computeSkillAuditScore(findings);
  const failed = findings.some((f) => severityMeetsThreshold(f.severity, failOn));

  return {
    version: MCPTAPE_VERSION,
    generatedAt: new Date().toISOString(),
    target: options.target ?? '.',
    failOn,
    passed: !failed,
    filesScanned: files.length,
    rulesChecked: SKILL_AUDIT_RULES.length,
    score,
    grade,
    findingsBySeverity,
    findingsByRule,
    findings,
  };
}

function severityToSarifLevel(sev: SkillAuditSeverity): 'error' | 'warning' | 'note' {
  if (sev === 'critical' || sev === 'high') return 'error';
  if (sev === 'medium') return 'warning';
  return 'note';
}

export function renderSkillAuditSarif(report: SkillAuditReport): SkillAuditSarifLog {
  const rulesMap = new Map<
    SkillAuditRuleId,
    SkillAuditSarifLog['runs'][0]['tool']['driver']['rules'][0]
  >();

  for (const meta of SKILL_AUDIT_RULES) {
    rulesMap.set(meta.id, {
      id: meta.id,
      name: meta.id
        .split('_')
        .map((p) => p.charAt(0) + p.slice(1).toLowerCase())
        .join(''),
      shortDescription: { text: meta.title },
      fullDescription: { text: meta.description },
      help: {
        text: `${meta.description} Remediation: ${meta.remediation}`,
        markdown: `**${meta.title}**\n\n${meta.description}\n\n**Remediation:** ${meta.remediation}`,
      },
      defaultConfiguration: { level: severityToSarifLevel(meta.defaultSeverity) },
      properties: {
        tags: meta.tags,
        precision: meta.id === 'MANIFEST_DRIFT' ? 'medium' : 'high',
        'security-severity': meta.cvss,
      },
    });
  }

  const results: SkillAuditSarifLog['runs'][0]['results'] = report.findings.map((f) => {
    const uri = normalizePosixPath(f.file) || 'SKILL.md';
    const hash = sha256PortableHex(`${f.ruleId}:${uri}:${f.line}:${f.title}`).slice(0, 32);
    return {
      ruleId: f.ruleId,
      level: severityToSarifLevel(f.severity),
      message: {
        text: `[${f.ruleId}] ${f.title}: ${f.message} Remediation: ${f.remediation}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: {
              startLine: Math.max(1, f.line),
              ...(f.column ? { startColumn: Math.max(1, f.column) } : {}),
              ...(f.snippet ? { snippet: { text: f.snippet } } : {}),
            },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: hash,
      },
      properties: {
        severity: f.severity,
        remediation: f.remediation,
      },
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'mcptape-skillgate',
            version: report.version,
            informationUri: 'https://xixihhhh.github.io/mcptape/skill-audit.html',
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}

export function renderSkillAuditMarkdown(report: SkillAuditReport): string {
  const lines: string[] = [];
  const badge = report.passed ? 'PASS' : 'FAIL';
  lines.push(`# MCPTape SkillGate Security Audit Report`);
  lines.push('');
  lines.push(
    `- **Status:** \`${badge}\` (fail-on: \`${report.failOn}\`)`
  );
  lines.push(
    `- **Score:** **${report.score}/100** (Grade **${report.grade}**)`
  );
  lines.push(`- **Target:** \`${report.target}\``);
  lines.push(
    `- **Coverage:** ${report.filesScanned} file(s) scanned across ${report.rulesChecked} security rules`
  );
  lines.push(
    `- **Findings:** ${report.findings.length} total (${report.findingsBySeverity.critical} critical, ${report.findingsBySeverity.high} high, ${report.findingsBySeverity.medium} medium, ${report.findingsBySeverity.low} low)`
  );
  lines.push('');

  if (report.findings.length === 0) {
    lines.push(`No security risks detected across all ${report.rulesChecked} SkillGate rules.`);
    lines.push('');
    return lines.join('\n');
  }

  lines.push('## Findings');
  lines.push('');
  lines.push('| Severity | Rule | Location | Summary | Remediation |');
  lines.push('| --- | --- | --- | --- | --- |');
  for (const f of report.findings) {
    const loc = `\`${f.file}:${f.line}\``;
    const msg = `${f.title} — ${f.message}`.replace(/\|/g, '\\|');
    const rem = f.remediation.replace(/\|/g, '\\|');
    lines.push(`| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | ${loc} | ${msg} | ${rem} |`);
  }
  lines.push('');
  return lines.join('\n');
}
