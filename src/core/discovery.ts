import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { McpServerConfig } from '../types.js';

export interface DiscoveredConfigSource {
  client: string;
  filePath: string;
  servers: McpServerConfig[];
}

function parseJsonServerMap(
  rawMap: Record<string, unknown>,
  sourceLabel: string
): McpServerConfig[] {
  const servers: McpServerConfig[] = [];

  for (const [name, entry] of Object.entries(rawMap)) {
    if (!entry || typeof entry !== 'object') continue;
    const obj = entry as Record<string, unknown>;
    if (obj.disabled === true) continue;

    const url =
      typeof obj.url === 'string'
        ? obj.url
        : typeof obj.serverUrl === 'string'
          ? obj.serverUrl
          : typeof obj.httpUrl === 'string'
            ? obj.httpUrl
            : undefined;

    const command = typeof obj.command === 'string' ? obj.command : undefined;
    const args = Array.isArray(obj.args)
      ? obj.args.filter((a): a is string => typeof a === 'string')
      : [];
    const env =
      obj.env && typeof obj.env === 'object'
        ? Object.fromEntries(
            Object.entries(obj.env as Record<string, unknown>)
              .filter(([, v]) => typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean')
              .map(([k, v]) => [k, String(v)])
          )
        : undefined;
    const headers =
      obj.headers && typeof obj.headers === 'object'
        ? Object.fromEntries(
            Object.entries(obj.headers as Record<string, unknown>)
              .filter(([, v]) => typeof v === 'string')
              .map(([k, v]) => [k, v as string])
          )
        : undefined;
    const cwd = typeof obj.cwd === 'string' ? obj.cwd : undefined;

    if (url && !command) {
      servers.push({
        name,
        source: sourceLabel,
        transport: 'http',
        url,
        headers,
      });
    } else if (command) {
      servers.push({
        name,
        source: sourceLabel,
        transport: 'stdio',
        command,
        args,
        env,
        cwd,
      });
    }
  }

  return servers;
}

/**
 * Parses Codex `~/.codex/config.toml` `[mcp_servers.<name>]` sections cleanly
 * with zero external dependencies.
 */
export function parseCodexTomlMcpServers(tomlText: string, sourceLabel: string): McpServerConfig[] {
  const servers: Record<
    string,
    {
      command?: string;
      args?: string[];
      url?: string;
      cwd?: string;
      env: Record<string, string>;
      headers: Record<string, string>;
      disabled?: boolean;
    }
  > = {};

  let currentServer: string | null = null;
  let currentSubtable: 'root' | 'env' | 'headers' = 'root';

  const ensureServer = (name: string) => {
    if (!servers[name]) {
      servers[name] = { env: {}, headers: {} };
    }
    return servers[name]!;
  };

  const parseTomlString = (val: string): string => {
    const trimmed = val.trim();
    if (
      (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'"))
    ) {
      return trimmed.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
    }
    return trimmed;
  };

  const parseTomlStringArray = (val: string): string[] => {
    const trimmed = val.trim();
    if (!trimmed.startsWith('[') || !trimmed.endsWith(']')) return [];
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    const items: string[] = [];
    const tokenRegex = /"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^,\s]+/g;
    let m: RegExpExecArray | null;
    while ((m = tokenRegex.exec(inner)) !== null) {
      items.push(parseTomlString(m[0]));
    }
    return items;
  };

  const parseInlineTable = (val: string): Record<string, string> => {
    const trimmed = val.trim();
    const out: Record<string, string> = {};
    if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return out;
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return out;
    const pairRegex = /([A-Za-z0-9_.-]+|"[^"]+")\s*=\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^,}]+)/g;
    let m: RegExpExecArray | null;
    while ((m = pairRegex.exec(inner)) !== null) {
      const k = parseTomlString(m[1] ?? '');
      const v = parseTomlString(m[2] ?? '');
      if (k) out[k] = v;
    }
    return out;
  };

  for (const rawLine of tomlText.split(/\r?\n/)) {
    // Strip comments outside quotes
    let line = '';
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < rawLine.length; i++) {
      const ch = rawLine[i]!;
      if (ch === "'" && !inDouble) inSingle = !inSingle;
      else if (ch === '"' && !inSingle && rawLine[i - 1] !== '\\') inDouble = !inDouble;
      else if (ch === '#' && !inSingle && !inDouble) break;
      line += ch;
    }
    line = line.trim();
    if (!line) continue;

    // Section headers
    const sectionMatch = /^\[([^\]]+)\]$/.exec(line);
    if (sectionMatch && sectionMatch[1]) {
      const header = sectionMatch[1].trim();
      const mcpMatch = /^mcp_servers\.([A-Za-z0-9_-]+|"[^"]+")(?:\.(env|http_headers|headers))?$/.exec(header);
      if (mcpMatch && mcpMatch[1]) {
        currentServer = parseTomlString(mcpMatch[1]);
        ensureServer(currentServer);
        const sub = mcpMatch[2];
        currentSubtable = sub === 'env' ? 'env' : sub === 'headers' || sub === 'http_headers' ? 'headers' : 'root';
      } else {
        currentServer = null;
        currentSubtable = 'root';
      }
      continue;
    }

    if (!currentServer) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) continue;
    const key = parseTomlString(line.slice(0, eqIdx).trim());
    const value = line.slice(eqIdx + 1).trim();
    const target = ensureServer(currentServer);

    if (currentSubtable === 'env') {
      target.env[key] = parseTomlString(value);
      continue;
    }
    if (currentSubtable === 'headers') {
      target.headers[key] = parseTomlString(value);
      continue;
    }

    if (key === 'command') target.command = parseTomlString(value);
    else if (key === 'args') target.args = parseTomlStringArray(value);
    else if (key === 'url') target.url = parseTomlString(value);
    else if (key === 'cwd') target.cwd = parseTomlString(value);
    else if (key === 'enabled' && value === 'false') target.disabled = true;
    else if (key === 'disabled' && value === 'true') target.disabled = true;
    else if (key === 'env' && value.startsWith('{')) Object.assign(target.env, parseInlineTable(value));
    else if ((key === 'headers' || key === 'http_headers') && value.startsWith('{')) {
      Object.assign(target.headers, parseInlineTable(value));
    }
  }

  const out: McpServerConfig[] = [];
  for (const [name, cfg] of Object.entries(servers)) {
    if (cfg.disabled) continue;
    if (cfg.url && !cfg.command) {
      out.push({
        name,
        source: sourceLabel,
        transport: 'http',
        url: cfg.url,
        headers: Object.keys(cfg.headers).length > 0 ? cfg.headers : undefined,
      });
    } else if (cfg.command) {
      out.push({
        name,
        source: sourceLabel,
        transport: 'stdio',
        command: cfg.command,
        args: cfg.args ?? [],
        env: Object.keys(cfg.env).length > 0 ? cfg.env : undefined,
        cwd: cfg.cwd,
      });
    }
  }
  return out;
}

/**
 * Loads MCP server entries from a specific JSON or TOML configuration file.
 */
export function loadMcpConfigFile(filePath: string, cwd = process.cwd()): McpServerConfig[] {
  const abs = path.resolve(filePath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Config file not found: ${abs}`);
  }
  const content = fs.readFileSync(abs, 'utf8');
  if (abs.endsWith('.toml')) {
    return parseCodexTomlMcpServers(content, abs);
  }

  const parsed = JSON.parse(content) as Record<string, unknown>;
  const results: McpServerConfig[] = [];

  if (parsed.mcpServers && typeof parsed.mcpServers === 'object') {
    results.push(...parseJsonServerMap(parsed.mcpServers as Record<string, unknown>, abs));
  }
  if (parsed.servers && typeof parsed.servers === 'object') {
    results.push(...parseJsonServerMap(parsed.servers as Record<string, unknown>, abs));
  }

  // Claude Code ~/.claude.json per-project mcpServers
  if (parsed.projects && typeof parsed.projects === 'object') {
    const projects = parsed.projects as Record<string, unknown>;
    const normalizedCwd = path.resolve(cwd);
    for (const [projPath, projCfg] of Object.entries(projects)) {
      if (!projCfg || typeof projCfg !== 'object') continue;
      const resolvedProj = path.resolve(projPath);
      if (resolvedProj === normalizedCwd || normalizedCwd.startsWith(`${resolvedProj}${path.sep}`)) {
        const projMcp = (projCfg as { mcpServers?: unknown }).mcpServers;
        if (projMcp && typeof projMcp === 'object') {
          results.push(
            ...parseJsonServerMap(projMcp as Record<string, unknown>, `${abs} [${projPath}]`)
          );
        }
      }
    }
  }

  return results;
}

/**
 * Auto-discovers MCP client configs on the local machine:
 * Claude Code (~/.claude.json, ./.mcp.json), Cursor (~/.cursor/mcp.json, ./.cursor/mcp.json),
 * Codex (~/.codex/config.toml), Windsurf (~/.codeium/windsurf/mcp_config.json),
 * and VS Code (./.vscode/mcp.json).
 */
export function discoverLocalMcpConfigs(cwd = process.cwd(), homeDir = os.homedir()): {
  sources: DiscoveredConfigSource[];
  servers: McpServerConfig[];
} {
  const candidates: Array<{ client: string; filePath: string }> = [
    { client: 'Claude Code (project)', filePath: path.join(cwd, '.mcp.json') },
    { client: 'Claude Code (user)', filePath: path.join(homeDir, '.claude.json') },
    { client: 'Cursor (project)', filePath: path.join(cwd, '.cursor', 'mcp.json') },
    { client: 'Cursor (user)', filePath: path.join(homeDir, '.cursor', 'mcp.json') },
    { client: 'Codex', filePath: path.join(homeDir, '.codex', 'config.toml') },
    { client: 'Windsurf', filePath: path.join(homeDir, '.codeium', 'windsurf', 'mcp_config.json') },
    { client: 'VS Code (workspace)', filePath: path.join(cwd, '.vscode', 'mcp.json') },
  ];

  const sources: DiscoveredConfigSource[] = [];
  const servers: McpServerConfig[] = [];
  const seen = new Set<string>();

  for (const c of candidates) {
    if (!fs.existsSync(c.filePath)) continue;
    try {
      const found = loadMcpConfigFile(c.filePath, cwd);
      if (found.length === 0) continue;
      sources.push({ client: c.client, filePath: c.filePath, servers: found });
      for (const srv of found) {
        const dedupKey = `${srv.name}::${srv.command ?? ''}::${(srv.args ?? []).join(' ')}::${srv.url ?? ''}`;
        if (!seen.has(dedupKey)) {
          seen.add(dedupKey);
          servers.push(srv);
        }
      }
    } catch {
      // Ignore unreadable or malformed user config files during auto-discovery
    }
  }

  return { sources, servers };
}
