import path from 'node:path';
import type { AuditReport, SecurityFinding, ServerAuditResult, Severity } from '../types.js';
import { sha256Hex } from '../utils/canonical.js';
import { MCPTAPE_VERSION } from '../version.js';

export interface SarifLog {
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
          region: { startLine: number };
        };
        logicalLocations?: Array<{
          name: string;
          fullyQualifiedName: string;
          kind: string;
        }>;
      }>;
      partialFingerprints: {
        primaryLocationLineHash: string;
      };
      properties: {
        severity: Severity;
        category: SecurityFinding['category'];
        serverName: string;
        toolName?: string;
        evidence?: string;
      };
    }>;
  }>;
}

function severityToSarifLevel(sev: Severity): 'error' | 'warning' | 'note' {
  switch (sev) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
      return 'note';
  }
}

function severityToCvssScore(sev: Severity): string {
  switch (sev) {
    case 'critical':
      return '9.5';
    case 'high':
      return '7.8';
    case 'medium':
      return '5.3';
    case 'low':
      return '2.5';
  }
}

function ruleNameFromId(ruleId: string, category: SecurityFinding['category']): string {
  const camel = category
    .split('-')
    .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
    .join('');
  return `Mcptape${camel}${ruleId.replace(/[^A-Za-z0-9]/g, '')}`;
}

function normalizeArtifactUri(server: ServerAuditResult | undefined, cwd: string): string {
  const rawSource = server?.source;
  if (rawSource && rawSource !== 'demo' && rawSource !== 'cli') {
    // Strip Claude project bracket suffixes like `/path/.claude.json [/proj]`
    const cleanSource = rawSource.replace(/\s+\[[^\]]+\]$/, '');
    if (path.isAbsolute(cleanSource)) {
      const rel = path.relative(cwd, cleanSource);
      if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
        return rel.split(path.sep).join('/');
      }
      return path.basename(cleanSource);
    }
    return cleanSource.split(path.sep).join('/').replace(/^\/+/, '');
  }
  return '.mcp.json';
}

/**
 * Renders an `AuditReport` into a GitHub Code Scanning compatible SARIF 2.1.0 document.
 */
export function renderAuditSarif(report: AuditReport, cwd = process.cwd()): SarifLog {
  const serverByName = new Map<string, ServerAuditResult>();
  for (const s of report.servers) {
    serverByName.set(s.serverName, s);
  }

  const allFindings = report.servers.flatMap((s) => s.findings);
  const rulesMap = new Map<
    string,
    SarifLog['runs'][0]['tool']['driver']['rules'][0]
  >();

  const results: SarifLog['runs'][0]['results'] = [];

  for (const f of allFindings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: ruleNameFromId(f.ruleId, f.category),
        shortDescription: { text: f.title },
        fullDescription: { text: f.message },
        help: {
          text: `${f.message} Remediation: ${f.remediation}`,
          markdown: `**${f.title}**\n\n${f.message}\n\n**Remediation:** ${f.remediation}`,
        },
        defaultConfiguration: { level: severityToSarifLevel(f.severity) },
        properties: {
          tags: ['security', 'mcp', 'ai-agent', f.category],
          precision: f.category === 'schema-bloat' ? 'medium' : 'high',
          'security-severity': severityToCvssScore(f.severity),
        },
      });
    }

    const server = serverByName.get(f.serverName);
    const artifactUri = normalizeArtifactUri(server, cwd);
    const qualified = f.toolName ? `${f.serverName}/${f.toolName}` : f.serverName;
    const messageParts = [`[${f.serverName}${f.toolName ? `/${f.toolName}` : ''}] ${f.title}: ${f.message}`];
    if (f.evidence) messageParts.push(`Evidence: ${f.evidence}`);
    messageParts.push(`Remediation: ${f.remediation}`);

    const fingerprint = sha256Hex(`${f.ruleId}:${f.serverName}:${f.toolName ?? ''}:${f.title}`).slice(0, 32);

    results.push({
      ruleId: f.ruleId,
      level: severityToSarifLevel(f.severity),
      message: { text: messageParts.join(' ') },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
            region: { startLine: 1 },
          },
          logicalLocations: [
            {
              name: f.toolName ?? f.serverName,
              fullyQualifiedName: qualified,
              kind: f.toolName ? 'function' : 'module',
            },
          ],
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprint,
      },
      properties: {
        severity: f.severity,
        category: f.category,
        serverName: f.serverName,
        ...(f.toolName ? { toolName: f.toolName } : {}),
        ...(f.evidence ? { evidence: f.evidence } : {}),
      },
    });
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'mcptape',
            version: MCPTAPE_VERSION,
            informationUri: 'https://github.com/xixihhhh/mcptape',
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}
