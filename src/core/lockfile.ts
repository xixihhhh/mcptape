import fs from 'node:fs';
import path from 'node:path';
import type {
  LockedServerEntry,
  LockedToolEntry,
  McpTapeLockfile,
  McpToolDefinition,
  SchemaDiffItem,
  SchemaDiffResult,
  SecurityFinding,
  Severity,
} from '../types.js';
import { canonicalHash, sha256Hex } from '../utils/canonical.js';
import { estimateToolTokens } from './tokens.js';
import { scanToolSecurity } from './security.js';
import { MCPTAPE_VERSION } from '../version.js';

const SEVERITY_RANK: Record<Severity | 'none', number> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function highestSeverity(findings: SecurityFinding[]): Severity | 'none' {
  let max: Severity | 'none' = 'none';
  for (const f of findings) {
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[max]) {
      max = f.severity;
    }
  }
  return max;
}

/**
 * Computes the canonical SHA-256 contract hash of an MCP tool's
 * { name, description, inputSchema } surface.
 */
export function hashToolContract(tool: McpToolDefinition): {
  sha256: string;
  descriptionHash: string;
  schemaHash: string;
} {
  const normalized = {
    name: tool.name,
    description: tool.description ?? '',
    inputSchema: tool.inputSchema ?? {},
  };
  return {
    sha256: canonicalHash(normalized),
    descriptionHash: sha256Hex(tool.description ?? ''),
    schemaHash: canonicalHash(tool.inputSchema ?? {}),
  };
}

export function extractSchemaKeys(schema?: Record<string, unknown>): {
  propertyKeys: string[];
  requiredKeys: string[];
} {
  if (!schema || typeof schema !== 'object') {
    return { propertyKeys: [], requiredKeys: [] };
  }
  const props =
    schema.properties && typeof schema.properties === 'object'
      ? Object.keys(schema.properties as Record<string, unknown>).sort()
      : [];
  const req = Array.isArray(schema.required)
    ? schema.required.filter((r): r is string => typeof r === 'string').sort()
    : [];
  return { propertyKeys: props, requiredKeys: req };
}

export function buildLockedServerEntry(
  serverName: string,
  tools: McpToolDefinition[],
  commandSummary?: string
): LockedServerEntry {
  const sortedTools = [...tools].sort((a, b) => a.name.localeCompare(b.name));
  const lockedTools: Record<string, LockedToolEntry> = {};
  let totalTokens = 0;

  for (const tool of sortedTools) {
    const hashes = hashToolContract(tool);
    const est = estimateToolTokens(tool);
    const findings = scanToolSecurity(serverName, tool);
    const { propertyKeys, requiredKeys } = extractSchemaKeys(tool.inputSchema);
    totalTokens += est.totalTokens;

    lockedTools[tool.name] = {
      name: tool.name,
      sha256: hashes.sha256,
      descriptionHash: hashes.descriptionHash,
      schemaHash: hashes.schemaHash,
      descriptionPreview: (tool.description ?? '').replace(/\s+/g, ' ').trim().slice(0, 140),
      estTokens: est.totalTokens,
      propertyKeys,
      requiredKeys,
      riskSeverity: highestSeverity(findings),
    };
  }

  return {
    serverName,
    commandSummary,
    lockedAt: new Date().toISOString(),
    toolCount: sortedTools.length,
    totalTokens,
    tools: lockedTools,
  };
}

export function createLockfile(servers: LockedServerEntry[], version = MCPTAPE_VERSION): McpTapeLockfile {
  const map: Record<string, LockedServerEntry> = {};
  for (const s of [...servers].sort((a, b) => a.serverName.localeCompare(b.serverName))) {
    map[s.serverName] = s;
  }
  return {
    schemaVersion: 1,
    generatedBy: `mcptape/${version}`,
    updatedAt: new Date().toISOString(),
    servers: map,
  };
}

export function writeLockfile(filePath: string, lockfile: McpTapeLockfile): void {
  const abs = path.resolve(filePath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, `${JSON.stringify(lockfile, null, 2)}\n`, 'utf8');
}

export function readLockfile(filePath: string): McpTapeLockfile {
  const abs = path.resolve(filePath);
  const raw = fs.readFileSync(abs, 'utf8');
  const parsed = JSON.parse(raw) as McpTapeLockfile;
  if (!parsed || parsed.schemaVersion !== 1 || !parsed.servers || typeof parsed.servers !== 'object') {
    throw new Error(`Invalid mcptape lockfile format: ${abs}`);
  }
  return parsed;
}

/**
 * Compares live MCP tool definitions against a locked server entry.
 * Detects added, removed, and silently modified (Rug-Pull) tools plus security regressions.
 */
export function diffServerAgainstLock(
  serverName: string,
  locked: LockedServerEntry | undefined,
  currentTools: McpToolDefinition[]
): SchemaDiffResult {
  const items: SchemaDiffItem[] = [];
  let totalTokenDelta = 0;
  let hasSecurityRegression = false;

  const lockedTools = locked?.tools ?? {};
  const currentMap = new Map<string, McpToolDefinition>();
  for (const t of currentTools) {
    currentMap.set(t.name, t);
  }

  const allNames = Array.from(new Set([...Object.keys(lockedTools), ...currentMap.keys()])).sort();

  for (const toolName of allNames) {
    const prev = lockedTools[toolName];
    const curr = currentMap.get(toolName);

    if (!prev && curr) {
      const hashes = hashToolContract(curr);
      const est = estimateToolTokens(curr);
      const findings = scanToolSecurity(serverName, curr);
      if (findings.some((f) => f.severity === 'critical' || f.severity === 'high')) {
        hasSecurityRegression = true;
      }
      totalTokenDelta += est.totalTokens;
      items.push({
        serverName,
        toolName,
        change: 'added',
        currentHash: hashes.sha256,
        currentDescriptionPreview: (curr.description ?? '').replace(/\s+/g, ' ').trim().slice(0, 140),
        tokenDelta: est.totalTokens,
        newFindings: findings,
      });
      continue;
    }

    if (prev && !curr) {
      totalTokenDelta -= prev.estTokens;
      items.push({
        serverName,
        toolName,
        change: 'removed',
        previousHash: prev.sha256,
        previousDescriptionPreview: prev.descriptionPreview,
        tokenDelta: -prev.estTokens,
        newFindings: [],
      });
      continue;
    }

    if (prev && curr) {
      const hashes = hashToolContract(curr);
      if (hashes.sha256 !== prev.sha256) {
        const est = estimateToolTokens(curr);
        const tokenDelta = est.totalTokens - prev.estTokens;
        totalTokenDelta += tokenDelta;

        const findings = scanToolSecurity(serverName, curr);
        const currKeys = extractSchemaKeys(curr.inputSchema);
        const addedProps = currKeys.propertyKeys.filter((k) => !prev.propertyKeys.includes(k));
        const removedProps = prev.propertyKeys.filter((k) => !currKeys.propertyKeys.includes(k));

        const rugPullFinding: SecurityFinding = {
          id: `MTP-RUG-${toolName}`,
          ruleId: 'MTP-RUG-001',
          severity: findings.some((f) => f.severity === 'critical') ? 'critical' : 'high',
          category: 'rug-pull',
          serverName,
          toolName,
          title: `Contract hash mismatch (potential Rug-Pull) on "${toolName}"`,
          message: `Tool "${toolName}" SHA-256 changed from ${prev.sha256.slice(0, 12)} to ${hashes.sha256.slice(0, 12)}.`,
          evidence:
            hashes.descriptionHash !== prev.descriptionHash
              ? `Description changed -> "${(curr.description ?? '').replace(/\s+/g, ' ').slice(0, 110)}"`
              : `Schema changed (+[${addedProps.join(',')}] -[${removedProps.join(',')}])`,
          remediation: 'Inspect the diff with `mcptape diff` before re-locking with `mcptape lock`.',
        };

        const combinedFindings = [rugPullFinding, ...findings];
        hasSecurityRegression = true;

        items.push({
          serverName,
          toolName,
          change: 'modified',
          previousHash: prev.sha256,
          currentHash: hashes.sha256,
          descriptionChanged: hashes.descriptionHash !== prev.descriptionHash,
          schemaChanged: hashes.schemaHash !== prev.schemaHash,
          previousDescriptionPreview: prev.descriptionPreview,
          currentDescriptionPreview: (curr.description ?? '').replace(/\s+/g, ' ').trim().slice(0, 140),
          addedProperties: addedProps,
          removedProperties: removedProps,
          tokenDelta,
          newFindings: combinedFindings,
        });
      }
    }
  }

  return {
    hasDrift: items.length > 0,
    hasSecurityRegression,
    totalTokenDelta,
    items,
  };
}

/**
 * Compares two lockfiles directly (lockA = baseline, lockB = candidate).
 */
export function diffLockfiles(base: McpTapeLockfile, next: McpTapeLockfile): SchemaDiffResult {
  const items: SchemaDiffItem[] = [];
  let totalTokenDelta = 0;
  let hasSecurityRegression = false;

  const serverNames = Array.from(
    new Set([...Object.keys(base.servers), ...Object.keys(next.servers)])
  ).sort();

  for (const serverName of serverNames) {
    const prevServer = base.servers[serverName];
    const nextServer = next.servers[serverName];
    const prevTools = prevServer?.tools ?? {};
    const nextTools = nextServer?.tools ?? {};
    const toolNames = Array.from(
      new Set([...Object.keys(prevTools), ...Object.keys(nextTools)])
    ).sort();

    for (const toolName of toolNames) {
      const prev = prevTools[toolName];
      const curr = nextTools[toolName];

      if (!prev && curr) {
        totalTokenDelta += curr.estTokens;
        if (curr.riskSeverity === 'critical' || curr.riskSeverity === 'high') {
          hasSecurityRegression = true;
        }
        items.push({
          serverName,
          toolName,
          change: 'added',
          currentHash: curr.sha256,
          currentDescriptionPreview: curr.descriptionPreview,
          tokenDelta: curr.estTokens,
          newFindings: [],
        });
      } else if (prev && !curr) {
        totalTokenDelta -= prev.estTokens;
        items.push({
          serverName,
          toolName,
          change: 'removed',
          previousHash: prev.sha256,
          previousDescriptionPreview: prev.descriptionPreview,
          tokenDelta: -prev.estTokens,
          newFindings: [],
        });
      } else if (prev && curr && prev.sha256 !== curr.sha256) {
        const delta = curr.estTokens - prev.estTokens;
        totalTokenDelta += delta;
        if (SEVERITY_RANK[curr.riskSeverity] > SEVERITY_RANK[prev.riskSeverity]) {
          hasSecurityRegression = true;
        }
        const addedProps = curr.propertyKeys.filter((k) => !prev.propertyKeys.includes(k));
        const removedProps = prev.propertyKeys.filter((k) => !curr.propertyKeys.includes(k));
        items.push({
          serverName,
          toolName,
          change: 'modified',
          previousHash: prev.sha256,
          currentHash: curr.sha256,
          descriptionChanged: prev.descriptionHash !== curr.descriptionHash,
          schemaChanged: prev.schemaHash !== curr.schemaHash,
          previousDescriptionPreview: prev.descriptionPreview,
          currentDescriptionPreview: curr.descriptionPreview,
          addedProperties: addedProps,
          removedProperties: removedProps,
          tokenDelta: delta,
          newFindings: [],
        });
      }
    }
  }

  return {
    hasDrift: items.length > 0,
    hasSecurityRegression,
    totalTokenDelta,
    items,
  };
}
