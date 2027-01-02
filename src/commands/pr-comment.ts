import fs from 'node:fs';
import path from 'node:path';
import { renderPrCommentMarkdown } from '../core/pr-comment.js';

export interface PrCommentCommandOptions {
  inputPath: string;
  outPath?: string;
  title?: string;
  sarifPath?: string;
  maxFindings?: number;
}

export function runPrCommentCommand(opts: PrCommentCommandOptions): number {
  const absIn = path.resolve(opts.inputPath);
  if (!fs.existsSync(absIn)) {
    throw new Error(`Input report file not found: ${opts.inputPath}`);
  }
  const raw = fs.readFileSync(absIn, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Failed to parse JSON report "${opts.inputPath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }

  const markdown = renderPrCommentMarkdown(parsed, {
    title: opts.title,
    sarifPath: opts.sarifPath,
    maxFindings: opts.maxFindings,
  });

  if (opts.outPath && opts.outPath !== '-') {
    const absOut = path.resolve(opts.outPath);
    fs.mkdirSync(path.dirname(absOut), { recursive: true });
    fs.writeFileSync(absOut, markdown, 'utf8');
  } else {
    process.stdout.write(markdown);
  }

  return 0;
}
