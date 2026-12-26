import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import type { TapeRecord } from '../types.js';
import {
  discoverTapesInTarget,
  getDefaultTapeDir,
  readTapeRecords,
  summarizeTape,
  type TapeSummary,
} from '../core/tape.js';
import { estimateToolTokens } from '../core/tokens.js';
import { redactPayload } from '../core/redact.js';
import { buildLockedServerEntry, diffServerAgainstLock } from '../core/lockfile.js';
import { renderDevToolsHtml } from '../ui/html.js';
import { MCPTAPE_VERSION } from '../version.js';

export interface UiServerOptions {
  targetPath?: string;
  port?: number;
  host?: string;
  pollIntervalMs?: number;
  quiet?: boolean;
}

export interface RunningUiServer {
  server: http.Server;
  url: string;
  close: () => Promise<void>;
}

interface CallSnapshot {
  seq: number;
  toolName: string;
  muxBackend?: string;
  status: 'ok' | 'error' | 'blocked' | 'chaos';
  tokens: number;
  tokensSaved: number;
  latencyMs?: number;
  redacted?: boolean;
  spilled?: boolean;
  payload: unknown;
}

export interface AlignedCallDiff {
  key: string;
  toolName: string;
  occurrence: number;
  change: 'matched' | 'added' | 'removed' | 'changed';
  base?: CallSnapshot;
  head?: CallSnapshot;
  tokenDelta: number;
  latencyDeltaMs?: number;
}

function extractCallSnapshots(records: TapeRecord[]): CallSnapshot[] {
  const calls: CallSnapshot[] = [];
  for (const r of records) {
    if (
      (r.kind === 'rpc_response' || r.kind === 'policy_block') &&
      r.method === 'tools/call'
    ) {
      const status: CallSnapshot['status'] =
        r.kind === 'policy_block'
          ? 'blocked'
          : r.chaosInjected?.type === 'error'
            ? 'chaos'
            : r.isError
              ? 'error'
              : 'ok';
      calls.push({
        seq: r.seq,
        toolName: r.toolName ?? 'tools/call',
        muxBackend: r.muxBackend,
        status,
        tokens: (r.estReqTokens ?? 0) + (r.estResTokens ?? 0),
        tokensSaved: r.tokensSaved ?? r.compression?.tokensSaved ?? 0,
        latencyMs: r.latencyMs,
        redacted: r.redacted,
        spilled: r.compression?.kind === 'response_spill',
        payload: r.payload,
      });
    }
  }
  return calls;
}

export function computeSideBySideTapeDiff(
  baseTape: TapeSummary,
  headTape: TapeSummary,
  baseRecords: TapeRecord[],
  headRecords: TapeRecord[]
) {
  const lockedBase = buildLockedServerEntry(baseTape.serverName, baseTape.tools);
  const schemaDiff = diffServerAgainstLock(headTape.serverName, lockedBase, headTape.tools);

  const baseCalls = extractCallSnapshots(baseRecords);
  const headCalls = extractCallSnapshots(headRecords);

  // Pair calls by (toolName, occurrence index)
  const baseBuckets = new Map<string, CallSnapshot[]>();
  for (const c of baseCalls) {
    const arr = baseBuckets.get(c.toolName) ?? [];
    arr.push(c);
    baseBuckets.set(c.toolName, arr);
  }
  const headBuckets = new Map<string, CallSnapshot[]>();
  for (const c of headCalls) {
    const arr = headBuckets.get(c.toolName) ?? [];
    arr.push(c);
    headBuckets.set(c.toolName, arr);
  }

  const allToolNames = Array.from(
    new Set([...baseBuckets.keys(), ...headBuckets.keys()])
  );

  const alignedCalls: AlignedCallDiff[] = [];
  for (const toolName of allToolNames) {
    const bArr = baseBuckets.get(toolName) ?? [];
    const hArr = headBuckets.get(toolName) ?? [];
    const count = Math.max(bArr.length, hArr.length);
    for (let i = 0; i < count; i++) {
      const b = bArr[i];
      const h = hArr[i];
      const tokenDelta = (h?.tokens ?? 0) - (b?.tokens ?? 0);
      const latencyDeltaMs =
        b?.latencyMs !== undefined && h?.latencyMs !== undefined
          ? h.latencyMs - b.latencyMs
          : undefined;

      let change: AlignedCallDiff['change'] = 'matched';
      if (!b && h) change = 'added';
      else if (b && !h) change = 'removed';
      else if (
        b &&
        h &&
        (b.status !== h.status || b.tokens !== h.tokens || b.spilled !== h.spilled)
      ) {
        change = 'changed';
      }

      alignedCalls.push({
        key: `${toolName}#${i + 1}`,
        toolName,
        occurrence: i + 1,
        change,
        base: b,
        head: h,
        tokenDelta,
        latencyDeltaMs,
      });
    }
  }

  return {
    base: {
      id: baseTape.id,
      serverName: baseTape.serverName,
      staticTokens: baseTape.staticTokens,
      runtimeTokens: baseTape.runtimeTokens,
      totalTokens: baseTape.totalTokens,
      tokensSaved: baseTape.tokensSaved,
      toolCallCount: baseTape.toolCallCount,
      errorCount: baseTape.errorCount,
      blockedCount: baseTape.blockedCount,
      findingCount: baseTape.findingCount,
      p95LatencyMs: baseTape.p95LatencyMs,
    },
    head: {
      id: headTape.id,
      serverName: headTape.serverName,
      staticTokens: headTape.staticTokens,
      runtimeTokens: headTape.runtimeTokens,
      totalTokens: headTape.totalTokens,
      tokensSaved: headTape.tokensSaved,
      toolCallCount: headTape.toolCallCount,
      errorCount: headTape.errorCount,
      blockedCount: headTape.blockedCount,
      findingCount: headTape.findingCount,
      p95LatencyMs: headTape.p95LatencyMs,
    },
    deltas: {
      staticTokens: headTape.staticTokens - baseTape.staticTokens,
      runtimeTokens: headTape.runtimeTokens - baseTape.runtimeTokens,
      totalTokens: headTape.totalTokens - baseTape.totalTokens,
      tokensSaved: headTape.tokensSaved - baseTape.tokensSaved,
      p95LatencyMs: headTape.p95LatencyMs - baseTape.p95LatencyMs,
      errorCount: headTape.errorCount - baseTape.errorCount,
      blockedCount: headTape.blockedCount - baseTape.blockedCount,
    },
    schemaDiff,
    alignedCalls,
  };
}

function computeTargetFingerprint(targetPath?: string): string {
  const target = targetPath ? path.resolve(targetPath) : getDefaultTapeDir();
  if (!fs.existsSync(target)) return 'empty';
  try {
    const stat = fs.statSync(target);
    if (stat.isFile()) {
      return `${target}:${stat.size}:${Math.floor(stat.mtimeMs)}`;
    }
    const entries = fs
      .readdirSync(target)
      .filter((f) => f.endsWith('.mcptape.jsonl') || f.endsWith('.jsonl'))
      .sort()
      .map((f) => {
        const full = path.join(target, f);
        try {
          const s = fs.statSync(full);
          return `${f}:${s.size}:${Math.floor(s.mtimeMs)}`;
        } catch {
          return `${f}:missing`;
        }
      });
    return entries.join('|');
  } catch {
    return 'error';
  }
}

/**
 * Starts the local zero-CDN mcptape DevTools Inspector HTTP server (default 127.0.0.1:7777)
 * with `/api/events` SSE live push, `/api/tape-diff`, and full REST inspection APIs.
 */
export async function startUiServer(opts: UiServerOptions = {}): Promise<RunningUiServer> {
  const host = opts.host ?? '127.0.0.1';
  const port = opts.port ?? 7777;
  const html = renderDevToolsHtml();

  const sseClients = new Set<http.ServerResponse>();
  let lastFingerprint = computeTargetFingerprint(opts.targetPath);
  let debounceTimer: NodeJS.Timeout | null = null;
  let watcher: fs.FSWatcher | null = null;

  const broadcastUpdate = (reason: string) => {
    if (sseClients.size === 0) return;
    const tapes = discoverTapesInTarget(opts.targetPath);
    const payload = JSON.stringify({
      reason,
      timestamp: new Date().toISOString(),
      tapes,
    });
    const frame = `event: tapes_updated\ndata: ${payload}\n\n`;
    for (const client of sseClients) {
      if (!client.writableEnded) {
        client.write(frame);
      }
    }
  };

  const checkForChanges = (reason: string) => {
    const nextFp = computeTargetFingerprint(opts.targetPath);
    if (nextFp !== lastFingerprint) {
      lastFingerprint = nextFp;
      broadcastUpdate(reason);
    }
  };

  const scheduleCheck = (reason: string) => {
    if (debounceTimer) clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => {
      debounceTimer = null;
      checkForChanges(reason);
    }, 80);
    debounceTimer.unref();
  };

  // Attach fs.watch on target directory (if it exists)
  const resolvedTarget = opts.targetPath ? path.resolve(opts.targetPath) : getDefaultTapeDir();
  const watchDir =
    fs.existsSync(resolvedTarget) && fs.statSync(resolvedTarget).isFile()
      ? path.dirname(resolvedTarget)
      : resolvedTarget;

  if (fs.existsSync(watchDir)) {
    try {
      watcher = fs.watch(watchDir, (_eventType, filename) => {
        if (
          !filename ||
          filename.endsWith('.jsonl') ||
          filename.endsWith('.mcptape.jsonl') ||
          filename === 'index.json'
        ) {
          scheduleCheck('fs_watch');
        }
      });
      watcher.on('error', () => {
        // Fallback poll timer continues handling updates cleanly
      });
    } catch {
      // Ignore watch setup failures on unsupported platforms
    }
  }

  // Lightweight fallback poll + SSE heartbeat
  const pollMs = opts.pollIntervalMs ?? 1000;
  const pollTimer = setInterval(() => {
    checkForChanges('poll');
  }, pollMs);
  pollTimer.unref();

  const heartbeatTimer = setInterval(() => {
    for (const client of sseClients) {
      if (!client.writableEnded) {
        client.write(`: heartbeat ${Date.now()}\n\n`);
      }
    }
  }, 15_000);
  heartbeatTimer.unref();

  const findTapeById = (id: string) => {
    const tapes = discoverTapesInTarget(opts.targetPath);
    return tapes.find((t) => t.id === id);
  };

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url ?? '/', `http://${host}:${port}`);
    const pathname = reqUrl.pathname;

    if (pathname === '/' || pathname === '/index.html') {
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
      });
      res.end(html);
      return;
    }

    if (pathname === '/api/health') {
      const tapes = discoverTapesInTarget(opts.targetPath);
      const body = JSON.stringify({
        status: 'ok',
        version: MCPTAPE_VERSION,
        tapes: tapes.length,
        sseClients: sseClients.size,
      });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(body);
      return;
    }

    if (pathname === '/api/events') {
      res.writeHead(200, {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-transform',
        connection: 'keep-alive',
        'x-accel-buffering': 'no',
      });
      const tapes = discoverTapesInTarget(opts.targetPath);
      res.write(
        `event: connected\ndata: ${JSON.stringify({
          status: 'connected',
          version: MCPTAPE_VERSION,
          tapes: tapes.length,
          timestamp: new Date().toISOString(),
        })}\n\n`
      );
      sseClients.add(res);
      req.on('close', () => {
        sseClients.delete(res);
      });
      return;
    }

    if (pathname === '/api/tapes') {
      const tapes = discoverTapesInTarget(opts.targetPath);
      const body = JSON.stringify({ tapes });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(body);
      return;
    }

    if (pathname === '/api/diff') {
      const baseId = reqUrl.searchParams.get('base');
      const headId = reqUrl.searchParams.get('head');
      const baseTape = baseId ? findTapeById(baseId) : undefined;
      const headTape = headId ? findTapeById(headId) : undefined;
      if (!baseTape || !headTape) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Tape not found' }));
        return;
      }
      const lockedBase = buildLockedServerEntry(baseTape.serverName, baseTape.tools);
      const diff = diffServerAgainstLock(headTape.serverName, lockedBase, headTape.tools);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(diff));
      return;
    }

    if (pathname === '/api/tape-diff') {
      const baseId = reqUrl.searchParams.get('base');
      const headId = reqUrl.searchParams.get('head');
      const baseTape = baseId ? findTapeById(baseId) : undefined;
      const headTape = headId ? findTapeById(headId) : undefined;
      if (!baseTape || !headTape) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Tape not found' }));
        return;
      }
      const baseRecords = readTapeRecords(baseTape.filePath);
      const headRecords = readTapeRecords(headTape.filePath);
      const sideBySide = computeSideBySideTapeDiff(baseTape, headTape, baseRecords, headRecords);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(sideBySide));
      return;
    }

    const exportMatch = /^\/api\/tapes\/([^/]+)\/export$/.exec(pathname);
    if (exportMatch && exportMatch[1]) {
      const id = decodeURIComponent(exportMatch[1]);
      const tape = findTapeById(id);
      if (!tape) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Tape not found' }));
        return;
      }
      const records = readTapeRecords(tape.filePath).map((r) => redactPayload(r).value);
      const jsonl = `${records.map((r) => JSON.stringify(r)).join('\n')}\n`;
      res.writeHead(200, {
        'content-type': 'application/x-ndjson; charset=utf-8',
        'content-disposition': `attachment; filename="${tape.id}.redacted.mcptape.jsonl"`,
      });
      res.end(jsonl);
      return;
    }

    const detailMatch = /^\/api\/tapes\/([^/]+)$/.exec(pathname);
    if (detailMatch && detailMatch[1]) {
      const id = decodeURIComponent(detailMatch[1]);
      const tape = findTapeById(id);
      if (!tape) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Tape not found' }));
        return;
      }
      const records = readTapeRecords(tape.filePath);
      const summary = summarizeTape(tape.filePath, records);

      // Build flamegraph breakdown
      const staticTools = summary.tools.map((t) => ({
        name: t.name,
        tokens: estimateToolTokens(t).totalTokens,
      }));
      const callAgg = new Map<string, number>();
      for (const r of records) {
        if (r.kind === 'rpc_response' && r.method === 'tools/call') {
          const name = r.toolName ?? 'tools/call';
          callAgg.set(name, (callAgg.get(name) ?? 0) + (r.estReqTokens ?? 0) + (r.estResTokens ?? 0));
        }
      }
      const runtimeCalls = Array.from(callAgg.entries()).map(([name, tokens]) => ({
        name,
        tokens,
      }));

      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          summary,
          records,
          flamegraph: { staticTools, runtimeCalls },
        })
      );
      return;
    }

    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve());
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  const listenUrl = `http://${host}:${actualPort}`;
  if (!opts.quiet) {
    process.stdout.write(`mcptape DevTools UI running at ${listenUrl}\n`);
  }

  return {
    server,
    url: listenUrl,
    close: async () => {
      if (debounceTimer) clearTimeout(debounceTimer);
      clearInterval(pollTimer);
      clearInterval(heartbeatTimer);
      if (watcher) {
        try {
          watcher.close();
        } catch {
          // ignore
        }
        watcher = null;
      }
      for (const client of sseClients) {
        try {
          client.end();
        } catch {
          // ignore
        }
      }
      sseClients.clear();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
