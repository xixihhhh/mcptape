import fs from 'node:fs';
import path from 'node:path';
import type { CustomRule } from './redact.js';

const DEFAULT_FILE = '.mcptape.redact.json';
const MAX_BYTES = 64 * 1024;

/** Loaded only for profiles. The offline composite reads only its explicitly selected inputs. */
export async function loadRedactionConfig(file?: string, cwd = process.cwd()): Promise<CustomRule[]> {
  const fullPath = path.resolve(cwd, file ?? DEFAULT_FILE);
  if (file === undefined && !fs.existsSync(fullPath)) return [];
  let source: string;
  try {
    const stat = fs.statSync(fullPath);
    if (!stat.isFile() || stat.size > MAX_BYTES) throw new Error();
    source = fs.readFileSync(fullPath, 'utf8');
  } catch {
    throw new Error(`Cannot read redaction config at ${fullPath}. Use a regular JSON file up to 64 KiB.`);
  }
  let data: unknown;
  try {
    data = JSON.parse(source);
  } catch {
    throw new Error(`Invalid redaction config at ${fullPath}. Check the JSON and escape backslashes.`);
  }
  return compileRedactionRules(data);
}

export async function compileRedactionRules(data: unknown): Promise<CustomRule[]> {
  const rules = Array.isArray(data) ? data : (data as { rules?: unknown } | null)?.rules;
  if (!Array.isArray(rules) || !rules.length || rules.length > 32) {
    throw new Error('Redaction config must contain an array of 1–32 named rules.');
  }
  const { RE2JS } = await import('re2js');
  const used = new Set<string>();
  return rules.map((item, index) => {
    const label = `Redaction rule ${index + 1}`;
    if (!item || typeof item.name !== 'string' || !/^[\w.-]{1,64}$/.test(item.name) || used.has(item.name)) {
      throw new Error(`${label} needs a unique name (letters, digits, _, . or -).`);
    }
    used.add(item.name);
    const { name, pattern, flags = '', replacement = `[REDACTED:${item.name}]` } = item;
    if (Object.keys(item).some(k => !['name', 'pattern', 'flags', 'replacement'].includes(k))) {
      throw new Error(`${label} (${name}) only accepts name, pattern, flags and replacement.`);
    }
    if (typeof pattern !== 'string' || !pattern.trim() || pattern.length > 512 ||
        typeof flags !== 'string' || !/^(?:i?g?|gi)$/.test(flags)) {
      throw new Error(`${label} (${name}) needs a non-empty pattern up to 512 characters and optional i or g flags.`);
    }
    if (typeof replacement !== 'string' || !replacement.trim() || replacement.length > 128 ||
        /[\u0000-\u001f\u007f]/.test(replacement)) {
      throw new Error(`${label} (${name}) needs a printable replacement up to 128 characters.`);
    }
    // Reject nested or ambiguous repeated groups before compiling, including oversized expansions.
    // Matching uses RE2JS throughout, never the backtracking JS RegExp engine.
    if (/\)[+*{]/.test(pattern) || /\\[1-9]|\(\?[!=<]/.test(pattern)) {
      throw new Error(`${label} (${name}) uses an unsafe or unsupported repeated group, backreference or lookaround.`);
    }
    let compiled: ReturnType<typeof RE2JS.compile>;
    try {
      compiled = RE2JS.compile(pattern, flags.includes('i') ? RE2JS.CASE_INSENSITIVE : 0);
    } catch {
      throw new Error(`${label} (${name}) has an invalid regular expression. Use RE2 syntax.`);
    }
    if (compiled.programSize() > 2048 || ['', 'a !\n0'].some(probe => {
      const m = compiled.matcher(probe);
      while (m.find()) if (m.start() === m.end()) return true;
      return false;
    })) {
      throw new Error(`${label} (${name}) may match empty text or is too complex.`);
    }
    return {
      name,
      apply(value: string, limit: number) {
        const matcher = compiled.matcher(value);
        let pos = 0;
        let count = 0;
        let out = '';
        while (matcher.find()) {
          if (matcher.end() <= matcher.start()) throw new Error(`${label} (${name}) matched empty text.`);
          out += value.slice(pos, matcher.start()) + replacement;
          pos = matcher.end();
          count++;
          // Bound cumulative output expansion even when placeholders trigger subsequent rules.
          if (out.length > limit || count > 100_000) return { value: '[REDACTED:LIMIT]', count };
        }
        return { value: out + value.slice(pos), count };
      },
    };
  });
}
