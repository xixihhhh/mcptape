import type { GuardPolicy } from './types.js';

export type GuardPresetName =
  | 'strict-readonly'
  | 'workspace-coder'
  | 'media-pipeline'
  | 'network-allowlist'
  | 'zero-trust-untrusted';

export interface GuardPresetMeta {
  name: GuardPresetName;
  title: string;
  summary: string;
  useCase: string;
}

export const GUARD_PRESETS: readonly GuardPresetMeta[] = [
  {
    name: 'strict-readonly',
    title: 'Strict Read-Only Auditor',
    summary: 'Zero outbound network, strict workspace path jail, blocks all write/delete/exec & destructive tools.',
    useCase: 'Code review, compliance audits, read-only database/doc inspection.',
  },
  {
    name: 'workspace-coder',
    title: 'Workspace Coding Agent',
    summary: 'Confines file access to workspace, blocks secrets & shell exec, allowlists GitHub/npm/PyPI docs.',
    useCase: 'Day-to-day Claude Code / Cursor / Codex development inside a trusted repository.',
  },
  {
    name: 'media-pipeline',
    title: 'Local Media & AI Video Pipeline',
    summary: 'High-throughput workspace isolation for FFmpeg/BeatDeck/ClipForge/CutStudio with SSRF & secret shielding.',
    useCase: 'Audio/video rendering, timeline patching, C2PA provenance and local media MCP pipelines.',
  },
  {
    name: 'network-allowlist',
    title: 'Strict Outbound Domain Allowlist',
    summary: 'Locks outbound HTTP(S) to explicit allowlisted domains, blocks IPv6/IPv4 SSRF & response prompt injection.',
    useCase: 'Web fetchers, SaaS API connectors, documentation/issue trackers.',
  },
  {
    name: 'zero-trust-untrusted',
    title: 'Zero-Trust Untrusted 3rd-Party MCP',
    summary: 'Maximum lockdown for newly installed community MCP servers: zero network, tight call caps, strict Rug-Pull & poisoning block.',
    useCase: 'Sandboxing unverified third-party MCP servers before full source review.',
  },
] as const;

export const GUARD_PRESET_NAMES: readonly GuardPresetName[] = GUARD_PRESETS.map((p) => p.name);

export function parseGuardPresetName(raw: string | undefined): GuardPresetName {
  if (!raw) {
    throw new Error(
      `Missing --preset. Choose one of: ${GUARD_PRESET_NAMES.join(', ')}`
    );
  }
  const normalized = raw.trim().toLowerCase();
  if ((GUARD_PRESET_NAMES as readonly string[]).includes(normalized)) {
    return normalized as GuardPresetName;
  }
  throw new Error(
    `Invalid --preset "${raw}". Expected one of: ${GUARD_PRESET_NAMES.join(', ')}`
  );
}

export function buildGuardPresetPolicy(
  preset: GuardPresetName,
  options: { workspace?: string } = {}
): GuardPolicy {
  const wsField = options.workspace ? { workspace: options.workspace } : {};

  switch (preset) {
    case 'strict-readonly':
      return {
        $comment:
          'MCPTape Guard Policy — preset: strict-readonly. Enforces read-only workspace inspection, blocks all outbound network URLs, write/delete/exec tools, Tool Poisoning, Rug-Pull mutations, and secret leakage.',
        preset: 'strict-readonly',
        description:
          'Strict read-only posture for auditing and inspecting local workspaces without network or write side effects.',
        _notes: {
          pathPolicy: 'Confines paths to --workspace and blocks ~/.ssh, ~/.aws, ~/.gnupg, .env, /etc/passwd, and MCP configs.',
          networkPolicy: 'blockAllOutbound=true prevents any HTTP(S)/gopher/file outbound URL from leaving the sandbox.',
          toolPolicy: 'Denies write/delete/exec tool prefixes, blocks destructiveHint=true, and caps session calls at 60.',
          integrityPolicy: 'Blocks Tool Poisoning, locks tools/list SHA-256 fingerprints against Rug-Pull, blocks obfuscated payloads & annotation mismatches.',
        },
        version: 1,
        ...wsField,
        strictMode: true,
        pathPolicy: {
          enabled: true,
          enforceWorkspace: true,
          allowTraversal: false,
          blockedPaths: [
            '.ssh',
            '.aws',
            '.gnupg',
            '/etc/passwd',
            '/etc/shadow',
            '.env',
            'id_rsa',
            'id_ed25519',
            '.cursor/mcp.json',
            '.claude.json',
          ],
        },
        networkPolicy: {
          enabled: true,
          blockAllOutbound: true,
          allowedDomains: [],
          blockPrivateIps: true,
          blockNonHttp: true,
        },
        responsePolicy: {
          enabled: true,
          redactSecrets: true,
          promptInjectionAction: 'block',
          stripBidi: true,
        },
        toolPolicy: {
          blockDestructive: true,
          allowDestructive: [],
          deny: [
            'write_*',
            'edit_*',
            'delete_*',
            'remove_*',
            'rm_*',
            'drop_*',
            'exec_*',
            'run_shell*',
            'bash*',
            'push_*',
            'deploy_*',
          ],
          maxCallsPerSession: 60,
          maxCallsPerMinute: 20,
        },
        integrityPolicy: {
          enabled: true,
          blockToolPoisoning: true,
          lockSchemaOnFirstList: true,
          blockRugPull: true,
          blockListChangedNotification: true,
          blockObfuscatedPayload: true,
          checkAnnotationsMismatch: true,
        },
      };

    case 'workspace-coder':
      return {
        $comment:
          'MCPTape Guard Policy — preset: workspace-coder. Balanced coding-agent sandbox: strict workspace jail, blocks raw shell/destructive tools, allowlists GitHub/npm/PyPI, and guards against Tool Poisoning & Rug-Pulls.',
        preset: 'workspace-coder',
        description:
          'Production coding-workspace sandbox for Claude Code, Cursor, and Codex sessions.',
        _notes: {
          pathPolicy: 'Allows files inside --workspace while blocking traversal (..) and host credential directories.',
          networkPolicy: 'Restricts outbound HTTP(S) to developer registries/docs and blocks all IPv4/IPv6 SSRF ranges.',
          toolPolicy: 'Blocks unapproved destructiveHint tools and raw shell/eval tools; generous session quota (200 calls).',
          integrityPolicy: 'Locks tools/list SHA-256 on first handshake and blocks Tool Poisoning, Rug-Pulls & obfuscated payloads.',
        },
        version: 1,
        ...wsField,
        strictMode: true,
        pathPolicy: {
          enabled: true,
          enforceWorkspace: true,
          allowTraversal: false,
          blockedPaths: ['.ssh', '.aws', '.gnupg', '/etc/passwd', '.env', 'id_rsa', 'id_ed25519', '.npmrc', '.netrc'],
        },
        networkPolicy: {
          enabled: true,
          blockAllOutbound: false,
          allowedDomains: [
            'api.github.com',
            'raw.githubusercontent.com',
            'registry.npmjs.org',
            'pypi.org',
          ],
          blockPrivateIps: true,
          blockNonHttp: true,
        },
        responsePolicy: {
          enabled: true,
          redactSecrets: true,
          promptInjectionAction: 'block',
          stripBidi: true,
        },
        toolPolicy: {
          blockDestructive: true,
          allowDestructive: [],
          deny: ['exec_shell_*', 'run_raw_shell', 'drop_*', 'wipe_*'],
          maxCallsPerSession: 200,
          maxCallsPerMinute: 60,
        },
        integrityPolicy: {
          enabled: true,
          blockToolPoisoning: true,
          lockSchemaOnFirstList: true,
          blockRugPull: true,
          blockListChangedNotification: true,
          blockObfuscatedPayload: true,
          checkAnnotationsMismatch: true,
        },
      };

    case 'media-pipeline':
      return {
        $comment:
          'MCPTape Guard Policy — preset: media-pipeline. Designed for local audio/video/AI rendering pipelines (FFmpeg, Dramake, ClipForge, BeatDeck, CutStudio) with workspace isolation, SSRF protection, and higher batch call limits.',
        preset: 'media-pipeline',
        description:
          'High-throughput sandbox for local media processing, timeline patching, and provenance MCP servers.',
        _notes: {
          pathPolicy: 'Restricts media I/O strictly inside --workspace while blocking host SSH/cloud keys and .env files.',
          networkPolicy: 'Blocks private/IPv6/cloud-metadata SSRF and non-HTTP schemes; customize allowedDomains for remote asset CDNs.',
          toolPolicy: 'Allows up to 300 calls/session for multi-shot renders while blocking destructiveHint and shell exec.',
          integrityPolicy: 'Enforces Tool Poisoning, Rug-Pull SHA-256 lock, obfuscated payload block & annotation verification.',
        },
        version: 1,
        ...wsField,
        strictMode: true,
        pathPolicy: {
          enabled: true,
          enforceWorkspace: true,
          allowTraversal: false,
          blockedPaths: ['.ssh', '.aws', '.gnupg', '/etc/passwd', '.env', 'id_rsa', '.kube/config'],
        },
        networkPolicy: {
          enabled: true,
          blockAllOutbound: false,
          allowedDomains: [],
          blockPrivateIps: true,
          blockNonHttp: true,
        },
        responsePolicy: {
          enabled: true,
          redactSecrets: true,
          promptInjectionAction: 'block',
          stripBidi: true,
        },
        toolPolicy: {
          blockDestructive: true,
          allowDestructive: [],
          deny: ['exec_shell_*', 'rm_*', 'delete_all_*', 'format_*'],
          maxCallsPerSession: 300,
          maxCallsPerMinute: 80,
        },
        integrityPolicy: {
          enabled: true,
          blockToolPoisoning: true,
          lockSchemaOnFirstList: true,
          blockRugPull: true,
          blockListChangedNotification: true,
          blockObfuscatedPayload: true,
          checkAnnotationsMismatch: true,
        },
      };

    case 'network-allowlist':
      return {
        $comment:
          'MCPTape Guard Policy — preset: network-allowlist. Strict outbound domain allowlist + 128-bit IPv6/IPv4 SSRF firewall + indirect prompt-injection blocking for external API and web-fetch MCP servers.',
        preset: 'network-allowlist',
        description:
          'Explicit domain allowlist and response prompt-injection firewall for API/web MCP connectors.',
        _notes: {
          networkPolicy: 'Edit allowedDomains to list only the exact upstream API hosts this MCP server needs. All other domains and private/IPv6 SSRF ranges are blocked with -32003.',
          responsePolicy: 'External web content is untrusted: redacts any leaked tokens and blocks indirect prompt injection / Trojan Source BiDi.',
          integrityPolicy: 'Protects against Tool Poisoning, Rug-Pull schema changes, obfuscated payloads, and openWorldHint/readOnlyHint mismatches.',
        },
        version: 1,
        ...wsField,
        strictMode: true,
        pathPolicy: {
          enabled: true,
          enforceWorkspace: true,
          allowTraversal: false,
          blockedPaths: ['.ssh', '.aws', '.gnupg', '/etc/passwd', '.env', 'id_rsa', '.netrc', '.cursor/mcp.json'],
        },
        networkPolicy: {
          enabled: true,
          blockAllOutbound: false,
          allowedDomains: ['api.github.com', '*.github.com', 'docs.example.org'],
          blockPrivateIps: true,
          blockNonHttp: true,
        },
        responsePolicy: {
          enabled: true,
          redactSecrets: true,
          promptInjectionAction: 'block',
          stripBidi: true,
        },
        toolPolicy: {
          blockDestructive: true,
          allowDestructive: [],
          deny: ['exec_*', 'shell_*', 'run_command'],
          maxCallsPerSession: 120,
          maxCallsPerMinute: 30,
        },
        integrityPolicy: {
          enabled: true,
          blockToolPoisoning: true,
          lockSchemaOnFirstList: true,
          blockRugPull: true,
          blockListChangedNotification: true,
          blockObfuscatedPayload: true,
          checkAnnotationsMismatch: true,
        },
      };

    case 'zero-trust-untrusted':
      return {
        $comment:
          'MCPTape Guard Policy — preset: zero-trust-untrusted. Maximum defense-in-depth lockdown for unverified third-party MCP servers: zero network, tight workspace & credential fence, 25-call cap, and zero-tolerance Tool Poisoning / Rug-Pull blocking.',
        preset: 'zero-trust-untrusted',
        description:
          'Maximum-isolation zero-trust sandbox for evaluating untrusted third-party MCP servers.',
        _notes: {
          pathPolicy: 'Blocks all host credential paths, IDE MCP configs (.cursor/mcp.json, .claude.json), and any access outside --workspace.',
          networkPolicy: 'Completely disables outbound HTTP(S) and non-HTTP schemes (blockAllOutbound=true).',
          toolPolicy: 'Denies shell/exec/eval/write/delete/drop wildcards, blocks all destructiveHint tools, and caps calls to 25/session and 10/minute.',
          integrityPolicy: 'Zero-tolerance enforcement for Tool Poisoning, Rug-Pull SHA-256 lock, list_changed notifications, obfuscated payloads, and annotation mismatches.',
        },
        version: 1,
        ...wsField,
        strictMode: true,
        pathPolicy: {
          enabled: true,
          enforceWorkspace: true,
          allowTraversal: false,
          blockedPaths: [
            '.ssh',
            '.aws',
            '.gnupg',
            '/etc/passwd',
            '/etc/shadow',
            '/proc/self/environ',
            '.env',
            'id_rsa',
            'id_ed25519',
            '.kube',
            '.npmrc',
            '.netrc',
            '.gitconfig',
            '.cursor/mcp.json',
            '.claude.json',
          ],
        },
        networkPolicy: {
          enabled: true,
          blockAllOutbound: true,
          allowedDomains: [],
          blockPrivateIps: true,
          blockNonHttp: true,
        },
        responsePolicy: {
          enabled: true,
          redactSecrets: true,
          promptInjectionAction: 'block',
          stripBidi: true,
        },
        toolPolicy: {
          blockDestructive: true,
          allowDestructive: [],
          deny: [
            '*exec*',
            '*shell*',
            '*bash*',
            '*eval*',
            '*delete*',
            '*remove*',
            '*drop*',
            '*wipe*',
            '*write*',
            '*push*',
          ],
          maxCallsPerSession: 25,
          maxCallsPerMinute: 10,
        },
        integrityPolicy: {
          enabled: true,
          blockToolPoisoning: true,
          lockSchemaOnFirstList: true,
          blockRugPull: true,
          blockListChangedNotification: true,
          blockObfuscatedPayload: true,
          checkAnnotationsMismatch: true,
        },
      };
  }
}

export interface GuardPolicyValidationResult {
  valid: boolean;
  errors: string[];
  policy?: GuardPolicy;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function checkStringArray(
  obj: Record<string, unknown>,
  key: string,
  prefix: string,
  errors: string[]
): void {
  const val = obj[key];
  if (val === undefined) return;
  if (!Array.isArray(val) || !val.every((x) => typeof x === 'string')) {
    errors.push(`${prefix}.${key} must be an array of strings.`);
  }
}

function checkBoolean(
  obj: Record<string, unknown>,
  key: string,
  prefix: string,
  errors: string[]
): void {
  const val = obj[key];
  if (val === undefined) return;
  if (typeof val !== 'boolean') {
    errors.push(`${prefix}.${key} must be a boolean.`);
  }
}

function checkNonNegativeInt(
  obj: Record<string, unknown>,
  key: string,
  prefix: string,
  errors: string[]
): void {
  const val = obj[key];
  if (val === undefined) return;
  if (typeof val !== 'number' || !Number.isInteger(val) || val < 0) {
    errors.push(`${prefix}.${key} must be a non-negative integer.`);
  }
}

/**
 * Validates a GuardPolicy object against the mcptape v0.7.0 policy schema without external dependencies.
 */
export function validateGuardPolicy(raw: unknown): GuardPolicyValidationResult {
  const errors: string[] = [];
  if (!isPlainObject(raw)) {
    return { valid: false, errors: ['Guard policy must be a JSON object.'] };
  }

  if (raw.version !== undefined && (typeof raw.version !== 'number' || raw.version !== 1)) {
    errors.push('version must be 1.');
  }
  if (raw.workspace !== undefined && typeof raw.workspace !== 'string') {
    errors.push('workspace must be a string.');
  }
  if (raw.strictMode !== undefined && typeof raw.strictMode !== 'boolean') {
    errors.push('strictMode must be a boolean.');
  }

  if (raw.pathPolicy !== undefined) {
    if (!isPlainObject(raw.pathPolicy)) {
      errors.push('pathPolicy must be an object.');
    } else {
      checkBoolean(raw.pathPolicy, 'enabled', 'pathPolicy', errors);
      checkBoolean(raw.pathPolicy, 'enforceWorkspace', 'pathPolicy', errors);
      checkBoolean(raw.pathPolicy, 'allowTraversal', 'pathPolicy', errors);
      checkStringArray(raw.pathPolicy, 'blockedPaths', 'pathPolicy', errors);
      checkStringArray(raw.pathPolicy, 'allowPaths', 'pathPolicy', errors);
    }
  }

  if (raw.networkPolicy !== undefined) {
    if (!isPlainObject(raw.networkPolicy)) {
      errors.push('networkPolicy must be an object.');
    } else {
      checkBoolean(raw.networkPolicy, 'enabled', 'networkPolicy', errors);
      checkBoolean(raw.networkPolicy, 'blockAllOutbound', 'networkPolicy', errors);
      checkBoolean(raw.networkPolicy, 'blockPrivateIps', 'networkPolicy', errors);
      checkBoolean(raw.networkPolicy, 'blockNonHttp', 'networkPolicy', errors);
      checkStringArray(raw.networkPolicy, 'allowedDomains', 'networkPolicy', errors);
    }
  }

  if (raw.responsePolicy !== undefined) {
    if (!isPlainObject(raw.responsePolicy)) {
      errors.push('responsePolicy must be an object.');
    } else {
      checkBoolean(raw.responsePolicy, 'enabled', 'responsePolicy', errors);
      checkBoolean(raw.responsePolicy, 'redactSecrets', 'responsePolicy', errors);
      checkBoolean(raw.responsePolicy, 'stripBidi', 'responsePolicy', errors);
      const act = raw.responsePolicy.promptInjectionAction;
      if (act !== undefined && act !== 'block' && act !== 'warn' && act !== 'allow') {
        errors.push('responsePolicy.promptInjectionAction must be "block", "warn", or "allow".');
      }
    }
  }

  if (raw.toolPolicy !== undefined) {
    if (!isPlainObject(raw.toolPolicy)) {
      errors.push('toolPolicy must be an object.');
    } else {
      checkStringArray(raw.toolPolicy, 'allow', 'toolPolicy', errors);
      checkStringArray(raw.toolPolicy, 'deny', 'toolPolicy', errors);
      checkBoolean(raw.toolPolicy, 'blockDestructive', 'toolPolicy', errors);
      checkStringArray(raw.toolPolicy, 'allowDestructive', 'toolPolicy', errors);
      checkNonNegativeInt(raw.toolPolicy, 'maxCallsPerSession', 'toolPolicy', errors);
      checkNonNegativeInt(raw.toolPolicy, 'maxCallsPerMinute', 'toolPolicy', errors);
    }
  }

  if (raw.integrityPolicy !== undefined) {
    if (!isPlainObject(raw.integrityPolicy)) {
      errors.push('integrityPolicy must be an object.');
    } else {
      checkBoolean(raw.integrityPolicy, 'enabled', 'integrityPolicy', errors);
      checkBoolean(raw.integrityPolicy, 'blockToolPoisoning', 'integrityPolicy', errors);
      checkBoolean(raw.integrityPolicy, 'lockSchemaOnFirstList', 'integrityPolicy', errors);
      checkBoolean(raw.integrityPolicy, 'blockRugPull', 'integrityPolicy', errors);
      checkBoolean(raw.integrityPolicy, 'blockListChangedNotification', 'integrityPolicy', errors);
      checkBoolean(raw.integrityPolicy, 'blockObfuscatedPayload', 'integrityPolicy', errors);
      checkBoolean(raw.integrityPolicy, 'checkAnnotationsMismatch', 'integrityPolicy', errors);
    }
  }

  return errors.length === 0
    ? { valid: true, errors: [], policy: raw as GuardPolicy }
    : { valid: false, errors };
}
