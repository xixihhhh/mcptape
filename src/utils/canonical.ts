import { createHash } from 'node:crypto';

/**
 * Deterministic canonical JSON serializer with sorted object keys.
 * Ensures identical structures always produce identical SHA-256 hashes.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value === 'boolean' || typeof value === 'number') {
    return Number.isFinite(value) || typeof value === 'boolean' ? JSON.stringify(value) : 'null';
  }
  if (typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',')}]`;
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((k) => record[k] !== undefined)
      .sort();
    const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(record[k])}`);
    return `{${entries.join(',')}}`;
  }
  return JSON.stringify(String(value));
}

export function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

export function canonicalHash(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}

/**
 * Matches a simple glob pattern (* and ?) case-insensitively against a tool name.
 */
export function matchGlob(pattern: string, target: string): boolean {
  const escaped = pattern
    .trim()
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  const regex = new RegExp(`^${escaped}$`, 'i');
  return regex.test(target);
}

export function matchAnyGlob(patterns: string[], target: string): boolean {
  return patterns.some((p) => p.trim().length > 0 && matchGlob(p, target));
}

/**
 * Normalizes tool arguments by stripping volatile timestamp/request-id keys
 * for resilient VCR replay matching.
 */
const VOLATILE_ARG_KEYS = new Set([
  'timestamp',
  'ts',
  'requestId',
  'request_id',
  'traceId',
  'trace_id',
  'nonce',
  'correlationId',
  'correlation_id',
  'now',
  'currentTime',
]);

export function normalizeArgsForMatch(value: unknown): unknown {
  if (value === null || value === undefined || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map(normalizeArgsForMatch);
  }
  const out: Record<string, unknown> = {};
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record).sort()) {
    if (VOLATILE_ARG_KEYS.has(key)) continue;
    const val = record[key];
    if (val === undefined) continue;
    out[key] = normalizeArgsForMatch(val);
  }
  return out;
}
