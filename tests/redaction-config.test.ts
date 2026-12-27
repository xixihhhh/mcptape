import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { compileRedactionRules, loadRedactionConfig, redactPayload, readTapeRecords,
  spillOversizedResponse, TapeWriter, loadCassette } from '../src/index.js';

const bin = path.resolve('dist/cli.js');
const tmp = path.resolve('tmp');
fs.mkdirSync(tmp, { recursive: true });
const dir = fs.mkdtempSync(path.join(tmp, 'profiles-'));
afterAll(() => fs.rmSync(dir, { force: true, recursive: true }));
const profile = path.resolve('examples/redact.json');
const secret = 'corp_' + 'z'.repeat(24);
const tenant = 'tenant-82919';
const marker = '[REDACTED:INTERNAL_KEY]';

function call(args: string[], input = '', cwd = dir) {
  return spawnSync(process.execPath, [bin, ...args], { cwd, input, timeout: 15_000, encoding: 'utf8' });
}

const method = 'tools/call';
function request(id: number, name: string, key: string) {
  return { jsonrpc: '2.0', id, method, params: { name, arguments: { key, password: 'demo-secret' } } };
}
function frames(...messages: object[]) {
  return messages.map(m => JSON.stringify(m)).join('\n') + '\n';
}

describe('enterprise redaction without untrusted JS regex execution', () => {
  it('keeps literal replacements, Unicode, built-ins, prototype keys and neighboring values intact', async () => {
    const rules = await compileRedactionRules({ rules: [
      { name: 'number', pattern: 'org-\\d+', flags: 'ig', replacement: '$&:hidden' },
      { name: 'payment', pattern: 'pay_[a-z]{4}' },
    ] });
    const original = JSON.parse('{"__proto__":"org-33","data":["😃ORG-123 and org-2","pay_abcd",{"api_key":"raw"},true]}');
    const result = redactPayload(original, rules);
    expect(result.count).toBe(5);
    expect(result.value.data).toEqual(['😃$&:hidden and $&:hidden', '[REDACTED:payment]', { api_key: '[REDACTED:API_KEY]' }, true]);
    expect(Object.hasOwn(result.value, '__proto__')).toBe(true);
    expect(result.value.__proto__).toBe('$&:hidden');
    expect(original.data[0]).toContain('ORG-123');
    expect(redactPayload({ token: 'Bearer ' + 'x'.repeat(24) }, rules).value.token).toBe('Bearer [REDACTED:BEARER_TOKEN]');
  });

  it('rejects empty, ambiguous, expensive and unsupported patterns and invalid files before execution', async () => {
    for (const pattern of ['', ' ', '^$', '\\b', 'a*', '(', '(a+)+$', '(a|aa)*b', 'x'.repeat(513),
      '(?=x)', '(foo)\\1', '[a-z]{3000}', 'a{900}b{900}c{900}']) {
      await expect(compileRedactionRules([{ name: 'bad', pattern }])).rejects.toThrow(/rule/i);
    }
    await expect(compileRedactionRules([{ name: 'n', pattern: 'x' }, { name: 'n', pattern: 'y' }])).rejects.toThrow('unique');
    expect(call(['audit', '--demo', '--redact-config', 'missing.json']).stderr).toContain('Cannot read redaction config');
    expect(call(['record', '--redact-config']).status).not.toBe(0);
    fs.writeFileSync(path.join(dir, 'bad.json'), '[{"name":"bad","pattern":"(a+)+"}]');
    const result = call(['record', '--redact-config', 'bad.json', '--out', 'never.json', '--', process.execPath, '-e', 'process.exit(0)']);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('unsafe');
    expect(fs.existsSync(path.join(dir, 'never.json'))).toBe(false);
    expect(call(['record', '--no-redact', '--redact-config', profile]).stderr).toContain('--no-redact');
  });

  it('bounds large output expansion and does not backtrack on near misses', async () => {
    const rules = await compileRedactionRules([{ name: 'long', pattern: 'a+a+b' }]);
    expect(redactPayload('a'.repeat(50_000), rules).count).toBe(0);
    const many = await compileRedactionRules([{ name: 'many', pattern: 'a', replacement: 'c'.repeat(100) }]);
    expect(redactPayload('a'.repeat(2000), many).value).toBe('[REDACTED:LIMIT]');
  });

  it('redacts the complete recording and spill files while leaving live JSON-RPC traffic unchanged', async () => {
    const upstream = path.join(dir, 'upstream.mjs');
    fs.writeFileSync(upstream, `
      import { createInterface } from 'node:readline';
      process.stderr.write('corp_');
      setTimeout(() => process.stderr.write('z'.repeat(24) + '\\n'), 20);
      for await (const line of createInterface({ input: process.stdin })) {
        const req = JSON.parse(line);
        const msg = { jsonrpc: '2.0', id: req.id };
        if (req.method === 'tools/list') {
          msg.result = { tools: ['zulu','alpha'].map(name => ({name,description: 'tenant-82919',inputSchema:{type:'object'}})) };
        } else if (req.params.name === 'failure') {
          msg.error = { code: -32000, message: req.params.arguments.key, data: { tenant: 'tenant-82919' } };
        } else {
          msg.result = { content: [{ type: 'text', text: 'reply=' + req.params.arguments.key }] };
        }
        console.log(JSON.stringify(msg));
      }`);
    const tape = path.join(dir, 'session.jsonl');
    const input = frames({ jsonrpc: '2.0', id: 1, method: 'tools/list' },
      request(2, 'echo', secret), request(3, 'failure', secret), request(4, 'cancel', secret));
    const result = call(['record', '--out', tape, '--name', tenant, '--deny', 'cancel', '--compress-tools',
      '--redact-config', profile, '--', process.execPath, upstream, secret], input);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain(secret);
    expect(result.stderr).not.toContain(secret);
    const recorded = fs.readFileSync(tape, 'utf8');
    const index = fs.readFileSync(path.join(dir, 'index.json'), 'utf8');
    for (const output of [recorded, index, result.stderr]) {
      expect(output).not.toContain(secret);
      expect(output).not.toContain(tenant);
      expect(output).not.toContain('demo-secret');
    }
    expect(recorded).toContain(marker);
    expect(recorded).toContain('[REDACTED:PASSWORD]');
    expect(recorded).toContain('[REDACTED:TENANT]');
    const rows = readTapeRecords(tape, true);
    expect(rows.find(r => r.wireTools)?.wireTools?.map(t => t.name)).toEqual(['zulu', 'alpha']);
    expect(rows.some(r => r.stderrLines?.includes(marker))).toBe(true);
    expect(rows.some(r => r.kind === 'policy_block')).toBe(true);
    expect(loadCassette(tape).toolCalls.map(c => c.toolName)).toEqual(['echo', 'failure']);
    const replay = call(['replay', tape, '--strict', '--redact-config', profile], input);
    expect(replay.status, replay.stderr).toBe(0);
    expect(replay.stdout).toContain(marker);
    expect(replay.stdout).not.toContain(secret);
    const replies = replay.stdout.trim().split('\n').map(line => JSON.parse(line));
    expect(replies.find(r => r.id === 3).error.message).toBe(marker);
    expect(replies.find(r => r.id === 4).error.code).toBeDefined();
    const otlp = call(['export', tape, '--format', 'otlp', '--redact-config', profile]);
    expect(JSON.parse(otlp.stdout).resourceSpans[0].scopeSpans[0].spans).toHaveLength(4);
    expect(otlp.stdout).not.toContain(secret);
    const spilled = spillOversizedResponse({
      response: { jsonrpc: '2.0', id: 5, result: { content: [{ type: 'text', text: (secret + ' ').repeat(500) }] } },
      maxTokens: 300, tapeId: 'data', seq: 1, spillDir: dir, rules: await loadRedactionConfig(profile),
    });
    expect(fs.readFileSync(spilled.spillPath!, 'utf8')).not.toContain(secret);
    expect(JSON.stringify(spilled.response)).not.toContain(secret);
  });

  it('auto-loads a profile during audit, replay and export of a legacy unsanitized cassette', () => {
    const cwd = path.join(dir, 'automatic');
    fs.mkdirSync(cwd);
    fs.copyFileSync(profile, path.join(cwd, '.mcptape.redact.json'));
    const input = request(1, tenant, secret);
    const tape = path.join(cwd, 'legacy.jsonl');
    const writer = new TapeWriter({ filePath: tape, serverName: tenant, transport: 'stdio', redact: false });
    writer.append({ kind: 'rpc_request', direction: 'client->server', id: 1, method, toolName: tenant, payload: input });
    writer.append({ kind: 'rpc_response', direction: 'server->client', id: 1, method, toolName: tenant,
      payload: { jsonrpc: '2.0', id: 1, result: { content: [{ text: secret }] } } });
    writer.close();
    const replay = call(['replay', tape, '--strict'], frames(input), cwd);
    expect(replay.status).toBe(0);
    expect(replay.stdout).toContain(marker);
    const missed = call(['replay', tape, '--strict'], frames(request(2, 'noMatch', secret)), cwd);
    expect(missed.status).toBe(1);
    const trace = call(['export', tape, '--format', 'otlp'], '', cwd);
    expect(trace.stdout).toContain('[REDACTED:TENANT]');
    fs.writeFileSync(path.join(cwd, 'config.json'), JSON.stringify({
      mcpServers: { [tenant]: { command: 'example', args: [secret] } },
    }));
    const audit = call(['audit', '-c', 'config.json', '--offline', '--json', '--svg', 'a.svg', '--html', 'a.html', '--sarif', 'a.sarif'], '', cwd);
    expect(audit.status, audit.stderr).toBe(0);
    expect(JSON.parse(audit.stdout).servers[0].serverName).toBe('[REDACTED:TENANT]');
    for (const output of [replay.stdout, replay.stderr, missed.stdout, missed.stderr, trace.stdout, audit.stdout,
      ...['a.svg','a.html','a.sarif'].map(f => fs.readFileSync(path.join(cwd, f), 'utf8'))]) {
      expect(output).not.toContain(secret);
      expect(output).not.toContain(tenant);
      expect(output).not.toContain('demo-secret');
    }
  });
});
