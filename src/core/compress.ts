import fs from 'node:fs';
import { redactPayload, type CustomRule } from './redact.js';
import os from 'node:os';
import path from 'node:path';
import type { CompressionStats, JsonRpcResponse, McpToolDefinition } from '../types.js';
import { estimateJsonTokens, estimateToolTokens } from './tokens.js';

export const DEFAULT_MAX_DESCRIPTION_CHARS = 180;

/**
 * Returns the spill directory (`~/.mcptape/spill` or `$MCPTAPE_HOME/spill`).
 */
export function getDefaultSpillDir(): string {
  const custom = process.env.MCPTAPE_HOME;
  if (custom) {
    return path.join(path.resolve(custom), 'spill');
  }
  return path.join(os.homedir(), '.mcptape', 'spill');
}

const NOISE_SCHEMA_KEYS = new Set([
  'examples',
  'example',
  '$comment',
  '$schema',
  '$id',
]);

/**
 * Trims verbose boilerplate descriptions cleanly while preserving semantic meaning.
 */
export function trimDescriptionText(text: string, maxChars = DEFAULT_MAX_DESCRIPTION_CHARS): string {
  const normalized = text.replace(/\s+/g, ' ').trim();
  if (normalized.length <= maxChars) return normalized;

  // Strip common verbose boilerplate suffixes first if they push length over maxChars
  let cleaned = normalized
    .replace(/\s*(?:Example values?|Examples?|e\.g\.|For example)\s*:.*$/i, '')
    .replace(/\s*Leave unset to\b.*$/i, '')
    .replace(/\s*WARNING:\s*This intentionally demonstrates.*$/i, '')
    .trim();

  if (cleaned.length > 0 && cleaned.length <= maxChars) {
    return cleaned;
  }

  const target = cleaned.length >= 40 ? cleaned : normalized;
  if (target.length <= maxChars) return target;

  // Try to cut at the end of a sentence within [maxChars * 0.55, maxChars]
  const slice = target.slice(0, maxChars - 1);
  const sentenceEnd = Math.max(slice.lastIndexOf('. '), slice.lastIndexOf('! '), slice.lastIndexOf('? '));
  if (sentenceEnd >= Math.floor(maxChars * 0.5)) {
    return slice.slice(0, sentenceEnd + 1).trim();
  }

  // Otherwise break cleanly on a word boundary
  const lastSpace = slice.lastIndexOf(' ');
  const cut = lastSpace >= Math.floor(maxChars * 0.6) ? slice.slice(0, lastSpace) : slice;
  return `${cut.replace(/[,;:\s]+$/, '')}…`;
}

/**
 * Recursively trims redundant JSON Schema metadata (`examples`, `$comment`, `$schema`,
 * verbose descriptions > 180 chars) while strictly preserving ALL parameter names,
 * types, enums, `required` arrays, nested schemas, and constraints.
 */
export function compressJsonSchema(
  schema: unknown,
  maxDescChars = DEFAULT_MAX_DESCRIPTION_CHARS
): unknown {
  if (schema === null || schema === undefined || typeof schema !== 'object') {
    return schema;
  }

  if (Array.isArray(schema)) {
    return schema.map((item) => compressJsonSchema(item, maxDescChars));
  }

  const input = schema as Record<string, unknown>;
  const out: Record<string, unknown> = {};

  for (const [key, val] of Object.entries(input)) {
    if (NOISE_SCHEMA_KEYS.has(key)) {
      continue;
    }

    if (key === 'description' && typeof val === 'string') {
      out[key] = trimDescriptionText(val, maxDescChars);
      continue;
    }

    // Preserve ALL property names verbatim inside `properties` / `patternProperties` / `$defs` / `definitions`
    if (
      (key === 'properties' ||
        key === 'patternProperties' ||
        key === '$defs' ||
        key === 'definitions') &&
      val &&
      typeof val === 'object' &&
      !Array.isArray(val)
    ) {
      const mapOut: Record<string, unknown> = {};
      for (const [propName, propSchema] of Object.entries(val as Record<string, unknown>)) {
        mapOut[propName] = compressJsonSchema(propSchema, maxDescChars);
      }
      out[key] = mapOut;
      continue;
    }

    // Preserve `required`, `enum`, `type`, `const` verbatim without mangling
    if (key === 'required' || key === 'enum' || key === 'type' || key === 'const') {
      out[key] = Array.isArray(val) ? [...val] : val;
      continue;
    }

    // Recurse into sub-schemas (`items`, `additionalProperties`, `anyOf`, `oneOf`, `allOf`, etc.)
    if (val && typeof val === 'object') {
      out[key] = compressJsonSchema(val, maxDescChars);
    } else {
      out[key] = val;
    }
  }

  return out;
}

export interface CompressedToolEntry {
  tool: McpToolDefinition;
  beforeTokens: number;
  afterTokens: number;
  tokensSaved: number;
}

export interface CompressToolsResult {
  tools: McpToolDefinition[];
  perTool: CompressedToolEntry[];
  beforeTokens: number;
  afterTokens: number;
  tokensSaved: number;
  savedPercent: number;
  stats: CompressionStats;
}

export function compressToolDefinition(
  tool: McpToolDefinition,
  maxDescChars = DEFAULT_MAX_DESCRIPTION_CHARS
): CompressedToolEntry {
  const beforeTokens = estimateToolTokens(tool).totalTokens;
  const compressed: McpToolDefinition = {
    ...tool,
    ...(typeof tool.description === 'string'
      ? { description: trimDescriptionText(tool.description, maxDescChars) }
      : {}),
    ...(tool.inputSchema && typeof tool.inputSchema === 'object'
      ? { inputSchema: compressJsonSchema(tool.inputSchema, maxDescChars) as Record<string, unknown> }
      : {}),
  };
  const afterTokens = estimateToolTokens(compressed).totalTokens;
  const tokensSaved = Math.max(0, beforeTokens - afterTokens);
  return {
    tool: compressed,
    beforeTokens,
    afterTokens,
    tokensSaved,
  };
}

/**
 * Compresses an entire MCP `tools/list` array safely and computes exact token savings.
 */
export function compressToolsList(
  tools: McpToolDefinition[],
  maxDescChars = DEFAULT_MAX_DESCRIPTION_CHARS
): CompressToolsResult {
  const perTool = tools.map((t) => compressToolDefinition(t, maxDescChars));
  const compressedTools = perTool.map((p) => p.tool);

  const beforeTokens = perTool.reduce((sum, p) => sum + p.beforeTokens, 0);
  const afterTokens = perTool.reduce((sum, p) => sum + p.afterTokens, 0);
  const tokensSaved = Math.max(0, beforeTokens - afterTokens);
  const savedPercent =
    beforeTokens > 0 ? Number(((tokensSaved / beforeTokens) * 100).toFixed(1)) : 0;

  return {
    tools: compressedTools,
    perTool,
    beforeTokens,
    afterTokens,
    tokensSaved,
    savedPercent,
    stats: {
      kind: 'tools_schema',
      beforeTokens,
      afterTokens,
      tokensSaved,
      savedPercent,
    },
  };
}

export interface SpillResponseOptions {
  response: JsonRpcResponse;
  maxTokens: number;
  tapeId: string;
  seq: number;
  spillDir?: string;
  redact?: boolean;
  rules?: readonly CustomRule[];
}

export interface SpillResponseResult {
  spilled: boolean;
  response: JsonRpcResponse;
  beforeTokens: number;
  afterTokens: number;
  tokensSaved: number;
  savedPercent: number;
  spillPath?: string;
  stats?: CompressionStats;
}

function extractResponseTextForSpill(response: JsonRpcResponse): string {
  const resObj =
    response.result && typeof response.result === 'object'
      ? (response.result as Record<string, unknown>)
      : undefined;

  if (resObj && Array.isArray(resObj.content)) {
    const textChunks: string[] = [];
    for (const item of resObj.content) {
      if (item && typeof item === 'object') {
        const rec = item as Record<string, unknown>;
        if (rec.type === 'text' && typeof rec.text === 'string') {
          textChunks.push(rec.text);
        } else {
          textChunks.push(JSON.stringify(rec, null, 2));
        }
      }
    }
    if (textChunks.length > 0) {
      return textChunks.join('\n\n');
    }
  }

  return JSON.stringify(response.result ?? response, null, 2);
}

function sanitizeFilePart(name: string): string {
  return (
    name
      .replace(/[^a-zA-Z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 64) || 'tape'
  );
}

/**
 * Checks whether a `tools/call` JSON-RPC response exceeds `maxTokens`.
 * When oversized, writes the complete payload to `<spillDir>/<tape>-<seq>.txt`
 * and returns a clean bounded preview + spill file pointer + exact token savings.
 */
export function spillOversizedResponse(opts: SpillResponseOptions): SpillResponseResult {
  const beforeTokens = estimateJsonTokens(opts.response);
  if (opts.maxTokens <= 0 || opts.response.error || beforeTokens <= opts.maxTokens) {
    return {
      spilled: false,
      response: opts.response,
      beforeTokens,
      afterTokens: beforeTokens,
      tokensSaved: 0,
      savedPercent: 0,
    };
  }

  const spillDir = path.resolve(opts.spillDir ?? getDefaultSpillDir());
  fs.mkdirSync(spillDir, { recursive: true });
  const fileName = `${sanitizeFilePart(opts.tapeId)}-${opts.seq}.txt`;
  const spillPath = path.join(spillDir, fileName);

  const safe = opts.redact === false ? opts.response : redactPayload(opts.response, opts.rules).value;
  const fullText = extractResponseTextForSpill(safe);
  fs.writeFileSync(spillPath, fullText, { encoding: 'utf8', mode: 0o600 });

  const isErrorFlag =
    opts.response.result &&
    typeof opts.response.result === 'object' &&
    (opts.response.result as { isError?: boolean }).isError === true;

  const makeBoundedResponse = (previewCharLimit: number): JsonRpcResponse => {
    const preview =
      previewCharLimit > 0
        ? fullText.slice(0, previewCharLimit).trimEnd() +
          (fullText.length > previewCharLimit ? '\n… [truncated]' : '')
        : '[preview omitted to satisfy strict token cap]';

    const footer =
      `\n\n[mcptape spill] Response exceeded --max-response-tokens ${opts.maxTokens} ` +
      `(original ~${beforeTokens.toLocaleString('en-US')} tokens).\n` +
      `Full output written to: ${spillPath}`;

    return {
      jsonrpc: '2.0',
      id: opts.response.id,
      result: {
        content: [{ type: 'text', text: `${preview}${footer}` }],
        ...(isErrorFlag ? { isError: true } : {}),
        _meta: {
          mcptapeSpill: {
            spillPath,
            beforeTokens,
            maxTokens: opts.maxTokens,
          },
        },
      },
    };
  };

  // Start with a generous estimate (~3.2 chars/token minus ~70 tokens for JSON & pointer overhead)
  let previewChars = Math.max(0, Math.floor((opts.maxTokens - 75) * 3.2));
  let bounded = makeBoundedResponse(previewChars);
  let afterTokens = estimateJsonTokens(bounded);

  // Iteratively trim preview to respect maxTokens tightly when feasible
  let guard = 0;
  while (afterTokens > opts.maxTokens && previewChars > 40 && guard < 8) {
    guard += 1;
    const ratio = opts.maxTokens / Math.max(1, afterTokens);
    previewChars = Math.max(0, Math.floor(previewChars * ratio * 0.78) - 24);
    bounded = makeBoundedResponse(previewChars);
    afterTokens = estimateJsonTokens(bounded);
  }

  const tokensSaved = Math.max(0, beforeTokens - afterTokens);
  const savedPercent =
    beforeTokens > 0 ? Number(((tokensSaved / beforeTokens) * 100).toFixed(1)) : 0;

  // Record final exact token metrics inside _meta.mcptapeSpill
  const resultObj = bounded.result as {
    _meta?: { mcptapeSpill?: Record<string, unknown> };
  };
  if (resultObj._meta?.mcptapeSpill) {
    resultObj._meta.mcptapeSpill.afterTokens = afterTokens;
    resultObj._meta.mcptapeSpill.tokensSaved = tokensSaved;
  }

  return {
    spilled: true,
    response: bounded,
    beforeTokens,
    afterTokens,
    tokensSaved,
    savedPercent,
    spillPath,
    stats: {
      kind: 'response_spill',
      beforeTokens,
      afterTokens,
      tokensSaved,
      savedPercent,
      spillPath,
    },
  };
}
