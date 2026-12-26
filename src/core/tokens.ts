import type { McpToolDefinition } from '../types.js';

/**
 * Pure-JS BPE-calibrated cl100k_base / o200k_base token estimator.
 * Zero native addons, zero WASM startup latency, calibrated across English prose,
 * JSON Schemas, TypeScript/Python code, URLs, numbers, and CJK text.
 */
export function estimateTokens(text: string): number {
  if (!text) return 0;

  let tokens = 0;
  // Split into meaningful tokenizable chunks modeled on cl100k/o200k regex pre-tokenization
  const pattern =
    /(\r\n|\n|\t| +)|([A-Za-z]+(?:['’][A-Za-z]+)?)|(\d+)|([\u3040-\u30FF\u3400-\u4DBF\u4E00-\u9FFF\uAC00-\uD7AF])|([^\sA-Za-z0-9\u3040-\u30FF\u3400-\u4DBF\u4E00-\u9FFF\uAC00-\uD7AF]+)/g;

  let match: RegExpExecArray | null;
  while ((match = pattern.exec(text)) !== null) {
    const [, ws, word, digits, cjk, punct] = match;

    if (ws) {
      // Single spaces usually merge with the following word in BPE; indentation/newlines cost tokens
      if (ws.includes('\n') || ws.includes('\t')) {
        tokens += Math.ceil(ws.length / 2);
      } else if (ws.length > 1) {
        tokens += Math.ceil((ws.length - 1) / 4);
      }
      continue;
    }

    if (word) {
      // Common short words (<= 7 chars) are typically 1 token; longer words & camelCase split
      const camelParts = word.split(/(?=[A-Z][a-z])|(?<=[a-z])(?=[A-Z])/);
      for (const part of camelParts) {
        if (part.length <= 6) {
          tokens += 1;
        } else {
          tokens += Math.ceil(part.length / 4.3);
        }
      }
      continue;
    }

    if (digits) {
      // cl100k/o200k groups up to 3 digits per token
      tokens += Math.ceil(digits.length / 3);
      continue;
    }

    if (cjk) {
      // CJK characters average ~1.3-1.5 tokens in cl100k/o200k
      tokens += 1.4;
      continue;
    }

    if (punct) {
      // JSON syntax clusters like `": "`, `","`, `{"`, `"}` merge efficiently
      if (punct.length <= 2) {
        tokens += 1;
      } else {
        tokens += Math.ceil(punct.length / 2.2);
      }
    }
  }

  return Math.max(1, Math.round(tokens));
}

export function estimateJsonTokens(value: unknown): number {
  if (value === undefined || value === null) return 0;
  if (typeof value === 'string') return estimateTokens(value);
  try {
    const serialized = JSON.stringify(value);
    if (!serialized) return 0;
    // JSON structural compression factor calibrated against cl100k/o200k on MCP schemas & payloads
    return Math.max(1, Math.round(estimateTokens(serialized) * 0.88));
  } catch {
    return estimateTokens(String(value));
  }
}

export interface ToolTokenEstimate {
  descriptionTokens: number;
  schemaTokens: number;
  overheadTokens: number;
  totalTokens: number;
  bytes: number;
}

/**
 * Estimates the static context window tax of a single MCP tool definition
 * as injected into an LLM system prompt (name + description + JSON inputSchema + framing).
 */
export function estimateToolTokens(tool: McpToolDefinition): ToolTokenEstimate {
  const nameTokens = estimateTokens(tool.name ?? '') + 6; // tool wrapper framing overhead
  const descriptionTokens = tool.description ? estimateTokens(tool.description) : 0;
  const schemaTokens = tool.inputSchema ? estimateJsonTokens(tool.inputSchema) : 4;
  const bytes = Buffer.byteLength(
    JSON.stringify({
      name: tool.name,
      description: tool.description ?? '',
      inputSchema: tool.inputSchema ?? {},
    }),
    'utf8'
  );

  return {
    descriptionTokens,
    schemaTokens,
    overheadTokens: nameTokens,
    totalTokens: nameTokens + descriptionTokens + schemaTokens,
    bytes,
  };
}

export function percentOfContextWindow(tokens: number, contextWindow = 200_000): number {
  if (contextWindow <= 0) return 0;
  return Number(((tokens / contextWindow) * 100).toFixed(2));
}
