import http from 'node:http';
import { discoverTapesInTarget, readTapeRecords, summarizeTape } from '../core/tape.js';
import { estimateToolTokens } from '../core/tokens.js';
import { redactPayload } from '../core/redact.js';
import { buildLockedServerEntry, diffServerAgainstLock } from '../core/lockfile.js';
import { renderDevToolsHtml } from '../ui/html.js';

export interface UiServerOptions {
  targetPath?: string;
  port?: number;
  host?: string;
  quiet?: boolean;
}

export interface RunningUiServer {
  server: http.Server;
  url: string;
  close: () => Promise<void>;
}

/**
 * Starts the local zero-CDN mcptape DevTools Inspector HTTP server (default 127.0.0.1:7777).
 */
export async function startUiServer(opts: UiServerOptions = {}): Promise<RunningUiServer> {
  const host = opts.host ?? '127.0.0.1';
  const port = opts.port ?? 7777;
  const html = renderDevToolsHtml();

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
      const body = JSON.stringify({ status: 'ok', version: '0.1.0', tapes: tapes.length });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(body);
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
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
