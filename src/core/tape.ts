import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import type {
  McpToolDefinition,
  SecurityFinding,
  TapeIndexEntry,
  TapeIndexFile,
  TapeRecord,
} from '../types.js';
import { estimateJsonTokens, estimateToolTokens } from './tokens.js';
import { redactPayload, redactString, type CustomRule } from './redact.js';

export function getDefaultTapeDir(): string {
  const custom = process.env.MCPTAPE_HOME;
  if (custom) {
    return path.join(path.resolve(custom), 'tapes');
  }
  return path.join(os.homedir(), '.mcptape', 'tapes');
}

export function sanitizeSlug(name: string): string {
  return (
    name
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 40) || 'mcp-server'
  );
}

export function createSessionId(): string {
  return `${Date.now().toString(36)}-${randomBytes(3).toString('hex')}`;
}

export function createDefaultTapePath(serverName: string, tapeDir = getDefaultTapeDir()): string {
  fs.mkdirSync(tapeDir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const slug = sanitizeSlug(serverName);
  const suffix = randomBytes(2).toString('hex');
  return path.join(tapeDir, `${stamp}-${slug}-${suffix}.mcptape.jsonl`);
}

/** Keep protocol metadata intact even for broad (e.g. digit-matching) profiles. */
export function redactRecord(record: TapeRecord, rules: readonly CustomRule[] = []): TapeRecord {
  const { seq, timestamp, kind, direction, sessionId, method, ...data } = record;
  const cleaned = redactPayload(data, rules);
  return {
    seq, timestamp, kind, direction, sessionId, method,
    ...cleaned.value,
    redacted: record.redacted || cleaned.redacted || undefined,
    redactionCount: ((record.redactionCount ?? 0) + cleaned.count) || undefined,
  };
}

export class TapeWriter {
  public readonly filePath: string;
  public readonly sessionId: string;
  public readonly serverName: string;
  public readonly transport: 'stdio' | 'http';
  public readonly startedAt: string;
  private seq = 0;
  private fd: number;
  private closed = false;
  private readonly redactEnabled: boolean;
  private readonly rules: readonly CustomRule[];
  private readonly updateIndexDir?: string;

  // Running summary counters
  private requestCount = 0;
  private toolCallCount = 0;
  private errorCount = 0;
  private blockedCount = 0;
  private findingCount = 0;
  private staticTokens = 0;
  private runtimeTokens = 0;
  private tokensSaved = 0;
  private spillCount = 0;
  private compressedToolList = false;

  public get tapeId(): string {
    return path.basename(this.filePath).replace(/\.mcptape\.jsonl$|\.jsonl$/i, '');
  }

  public peekNextSeq(): number {
    return this.seq + 1;
  }

  constructor(opts: {
    filePath?: string;
    serverName: string;
    transport: 'stdio' | 'http';
    redact?: boolean;
    rules?: readonly CustomRule[];
    sessionId?: string;
    tapeDir?: string;
    updateIndex?: boolean;
  }) {
    this.rules = opts.rules ?? [];
    this.serverName = opts.redact === false ? opts.serverName : redactString(opts.serverName, this.rules).value;
    this.transport = opts.transport;
    this.sessionId = opts.sessionId ?? createSessionId();
    this.startedAt = new Date().toISOString();
    this.redactEnabled = opts.redact ?? true;

    const dir = opts.tapeDir ?? getDefaultTapeDir();
    this.filePath = opts.filePath
      ? path.resolve(opts.filePath)
      : createDefaultTapePath(this.serverName, dir);
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    this.fd = fs.openSync(this.filePath, 'a', 0o600);
    if (opts.updateIndex !== false) {
      this.updateIndexDir = path.dirname(this.filePath);
    }
  }

  public append(partial: Omit<TapeRecord, 'seq' | 'timestamp' | 'sessionId' | 'serverName'>): TapeRecord {
    this.seq += 1;
    const raw: TapeRecord = {
      seq: this.seq,
      timestamp: new Date().toISOString(),
      sessionId: this.sessionId,
      serverName: this.serverName,
      ...partial,
    };
    const record = this.redactEnabled ? redactRecord(raw, this.rules) : raw;

    // Update running stats
    if (record.kind === 'rpc_request') {
      this.requestCount += 1;
      if (record.method === 'tools/call') {
        this.toolCallCount += 1;
      }
    }
    if (record.kind === 'policy_block') {
      this.blockedCount += 1;
    }
    if (record.isError) {
      this.errorCount += 1;
    }
    if (record.securityFindings && record.securityFindings.length > 0) {
      this.findingCount += record.securityFindings.length;
    }
    if (record.kind === 'rpc_response') {
      if (record.method === 'tools/list') {
        this.staticTokens = Math.max(this.staticTokens, record.estResTokens ?? 0);
      } else {
        this.runtimeTokens += (record.estReqTokens ?? 0) + (record.estResTokens ?? 0);
      }
    }
    if (typeof record.tokensSaved === 'number' && record.tokensSaved > 0) {
      this.tokensSaved += record.tokensSaved;
    } else if (record.compression && record.compression.tokensSaved > 0) {
      this.tokensSaved += record.compression.tokensSaved;
    }
    if (record.compression?.kind === 'response_spill') {
      this.spillCount += 1;
    }
    if (record.compression?.kind === 'tools_schema') {
      this.compressedToolList = true;
    }

    if (!this.closed) {
      fs.writeSync(this.fd, `${JSON.stringify(record)}\n`, undefined, 'utf8');
    }
    return record;
  }

  public close(meta?: Record<string, unknown>): void {
    if (this.closed) return;
    this.append({
      kind: 'session_end',
      direction: 'meta',
      meta,
    });
    this.closed = true;
    try {
      fs.closeSync(this.fd);
    } catch {
      // ignore
    }

    if (this.updateIndexDir) {
      try {
        upsertTapeIndex(this.updateIndexDir, {
          id: path.basename(this.filePath, '.mcptape.jsonl'),
          filePath: this.filePath,
          serverName: this.serverName,
          transport: this.transport,
          startedAt: this.startedAt,
          endedAt: new Date().toISOString(),
          requestCount: this.requestCount,
          toolCallCount: this.toolCallCount,
          errorCount: this.errorCount,
          blockedCount: this.blockedCount,
          findingCount: this.findingCount,
          staticTokens: this.staticTokens,
          runtimeTokens: this.runtimeTokens,
          totalTokens: this.staticTokens + this.runtimeTokens,
          tokensSaved: this.tokensSaved > 0 ? this.tokensSaved : undefined,
          spillCount: this.spillCount > 0 ? this.spillCount : undefined,
          compressedToolList: this.compressedToolList || undefined,
          sizeBytes: fs.existsSync(this.filePath) ? fs.statSync(this.filePath).size : 0,
        });
      } catch {
        // Non-fatal index update failure
      }
    }
  }
}

export function readTapeRecords(filePath: string, strict = false): TapeRecord[] {
  const content = fs.readFileSync(path.resolve(filePath), 'utf8').trim();
  const records: TapeRecord[] = [];
  const accept = (item: unknown, index: number) => {
    if (item && typeof item === 'object' && typeof (item as TapeRecord).kind === 'string') {
      records.push(item as TapeRecord);
    } else if (strict) {
      throw new Error(`Invalid tape record ${index + 1}. Expected an object with a kind.`);
    }
  };
  let doc: unknown;
  try { doc = JSON.parse(content); } catch { /* JSONL below */ }
  const entries = Array.isArray(doc) ? doc : (doc as { records?: unknown } | null)?.records;
  if (Array.isArray(entries)) {
    entries.forEach(accept);
  } else if (doc !== undefined) {
    accept(doc, 0);
  } else {
    for (const [i, line] of content.split(/\r?\n/).entries()) {
      if (!line.trim()) continue;
      let value: unknown;
      try { value = JSON.parse(line); }
      catch {
        // Live UI readers may encounter an incomplete final write.
        if (strict) throw new Error(`Invalid tape JSON at line ${i + 1}. Finish recording before exporting.`);
        continue;
      }
      accept(value, i);
    }
  }
  if (strict && !records.length) throw new Error('The tape contains no records.');
  return records;
}

export function upsertTapeIndex(dir: string, entry: TapeIndexEntry): void {
  const indexPath = path.join(dir, 'index.json');
  let index: TapeIndexFile = { version: 1, updatedAt: new Date().toISOString(), tapes: [] };
  if (fs.existsSync(indexPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(indexPath, 'utf8')) as TapeIndexFile;
      if (parsed && Array.isArray(parsed.tapes)) {
        index = parsed;
      }
    } catch {
      // Reset corrupt index cleanly
    }
  }

  const filtered = index.tapes.filter((t) => t.filePath !== entry.filePath);
  filtered.unshift(entry);
  index.tapes = filtered.slice(0, 500);
  index.updatedAt = new Date().toISOString();

  const tmpPath = `${indexPath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(index, null, 2)}\n`, 'utf8');
  fs.renameSync(tmpPath, indexPath);
}

export interface TapeSummary {
  id: string;
  filePath: string;
  serverName: string;
  transport: 'stdio' | 'http';
  startedAt: string;
  endedAt?: string;
  requestCount: number;
  toolCallCount: number;
  errorCount: number;
  blockedCount: number;
  findingCount: number;
  staticTokens: number;
  runtimeTokens: number;
  totalTokens: number;
  tokensSaved: number;
  spillCount: number;
  compressedToolList: boolean;
  chaosCount: number;
  p95LatencyMs: number;
  sizeBytes: number;
  backends: string[];
  tools: McpToolDefinition[];
  findings: SecurityFinding[];
}

export function summarizeTape(filePath: string, records?: TapeRecord[]): TapeSummary {
  const abs = path.resolve(filePath);
  const recs = records ?? readTapeRecords(abs);
  const id = path.basename(abs).replace(/\.mcptape\.jsonl$|\.jsonl$/i, '');

  let serverName = id;
  let transport: 'stdio' | 'http' = 'stdio';
  let startedAt = fs.existsSync(abs) ? fs.statSync(abs).mtime.toISOString() : new Date().toISOString();
  let endedAt: string | undefined;
  let requestCount = 0;
  let toolCallCount = 0;
  let errorCount = 0;
  let blockedCount = 0;
  let staticTokens = 0;
  let runtimeTokens = 0;
  let tokensSaved = 0;
  let spillCount = 0;
  let compressedToolList = false;
  let chaosCount = 0;
  const latencies: number[] = [];
  const findings: SecurityFinding[] = [];
  const backendSet = new Set<string>();
  let tools: McpToolDefinition[] = [];

  for (const r of recs) {
    if (r.serverName) serverName = r.serverName;
    if (r.muxBackend) backendSet.add(r.muxBackend);
    if (r.kind === 'session_start') {
      startedAt = r.timestamp;
      if (r.meta && (r.meta.transport === 'http' || r.meta.transport === 'stdio')) {
        transport = r.meta.transport;
      }
    }
    if (r.kind === 'session_end') {
      endedAt = r.timestamp;
    }
    if (r.kind === 'rpc_request') {
      requestCount += 1;
      if (r.method === 'tools/call') toolCallCount += 1;
    }
    if (r.kind === 'policy_block') {
      blockedCount += 1;
    }
    if (r.isError) errorCount += 1;
    if (typeof r.latencyMs === 'number') latencies.push(r.latencyMs);
    if (r.securityFindings) findings.push(...r.securityFindings);
    if (r.chaosInjected) chaosCount += 1;

    if (typeof r.tokensSaved === 'number' && r.tokensSaved > 0) {
      tokensSaved += r.tokensSaved;
    } else if (r.compression && r.compression.tokensSaved > 0) {
      tokensSaved += r.compression.tokensSaved;
    }
    if (r.compression?.kind === 'response_spill') {
      spillCount += 1;
    }
    if (r.compression?.kind === 'tools_schema') {
      compressedToolList = true;
    }

    if (r.kind === 'rpc_response') {
      if (r.method === 'tools/list') {
        const resultObj =
          r.payload && typeof r.payload === 'object'
            ? ((r.payload as { result?: { tools?: McpToolDefinition[] } }).result ?? undefined)
            : undefined;
        if (resultObj && Array.isArray(resultObj.tools)) {
          tools = resultObj.tools;
          const computed = tools.reduce((sum, t) => sum + estimateToolTokens(t).totalTokens, 0);
          staticTokens = Math.max(staticTokens, computed);
        } else {
          staticTokens = Math.max(staticTokens, r.estResTokens ?? estimateJsonTokens(r.payload));
        }
      } else {
        runtimeTokens += (r.estReqTokens ?? 0) + (r.estResTokens ?? 0);
      }
    }
  }

  latencies.sort((a, b) => a - b);
  const p95Idx = latencies.length > 0 ? Math.min(latencies.length - 1, Math.floor(latencies.length * 0.95)) : 0;
  const p95LatencyMs = latencies.length > 0 ? (latencies[p95Idx] ?? 0) : 0;
  if (backendSet.size === 0 && serverName) backendSet.add(serverName);

  return {
    id,
    filePath: abs,
    serverName,
    transport,
    startedAt,
    endedAt,
    requestCount,
    toolCallCount,
    errorCount,
    blockedCount,
    findingCount: findings.length,
    staticTokens,
    runtimeTokens,
    totalTokens: staticTokens + runtimeTokens,
    tokensSaved,
    spillCount,
    compressedToolList,
    chaosCount,
    p95LatencyMs,
    sizeBytes: fs.existsSync(abs) ? fs.statSync(abs).size : 0,
    backends: Array.from(backendSet).sort(),
    tools,
    findings,
  };
}

export function discoverTapesInTarget(targetPath?: string): TapeSummary[] {
  const target = targetPath ? path.resolve(targetPath) : getDefaultTapeDir();
  if (!fs.existsSync(target)) return [];

  const stat = fs.statSync(target);
  if (stat.isFile()) {
    return [summarizeTape(target)];
  }

  const files = fs
    .readdirSync(target)
    .filter((f) => f.endsWith('.mcptape.jsonl') || f.endsWith('.jsonl'))
    .map((f) => path.join(target, f));

  return files
    .map((fp) => summarizeTape(fp))
    .sort((a, b) => b.startedAt.localeCompare(a.startedAt));
}
