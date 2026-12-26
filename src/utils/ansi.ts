import type { Severity } from '../types.js';

function colorsEnabled(): boolean {
  if (process.env.NO_COLOR !== undefined) return false;
  if (process.env.FORCE_COLOR !== undefined && process.env.FORCE_COLOR !== '0') return true;
  return Boolean(process.stdout.isTTY);
}

function wrap(code: string, text: string): string {
  if (!colorsEnabled()) return text;
  return `\x1b[${code}m${text}\x1b[0m`;
}

export const ansi = {
  bold: (s: string) => wrap('1', s),
  dim: (s: string) => wrap('2', s),
  italic: (s: string) => wrap('3', s),
  cyan: (s: string) => wrap('36', s),
  blue: (s: string) => wrap('34', s),
  green: (s: string) => wrap('32', s),
  yellow: (s: string) => wrap('33', s),
  red: (s: string) => wrap('31', s),
  magenta: (s: string) => wrap('35', s),
  gray: (s: string) => wrap('90', s),
  white: (s: string) => wrap('97', s),
  bgRed: (s: string) => wrap('41;97;1', s),
  bgYellow: (s: string) => wrap('43;30;1', s),
  bgGreen: (s: string) => wrap('42;30;1', s),
  bgCyan: (s: string) => wrap('46;30;1', s),
  bgMagenta: (s: string) => wrap('45;97;1', s),
};

export function formatNumber(n: number): string {
  return Math.round(n).toLocaleString('en-US');
}

export function formatTokens(n: number): string {
  if (n >= 1000) {
    return `${formatNumber(n)} tok`;
  }
  return `${Math.round(n)} tok`;
}

export function formatPercent(pct: number): string {
  return `${pct.toFixed(1)}%`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function renderBar(ratio: number, width = 22): string {
  const clamped = Math.max(0, Math.min(1, ratio));
  const filled = Math.round(clamped * width);
  const empty = Math.max(0, width - filled);
  const bar = '█'.repeat(filled) + '░'.repeat(empty);
  if (clamped >= 0.25) return ansi.red(bar);
  if (clamped >= 0.1) return ansi.yellow(bar);
  return ansi.cyan(bar);
}

export function severityBadge(sev: Severity): string {
  switch (sev) {
    case 'critical':
      return ansi.bgRed(' CRITICAL ');
    case 'high':
      return ansi.red(ansi.bold('HIGH'));
    case 'medium':
      return ansi.yellow('MEDIUM');
    case 'low':
      return ansi.dim('LOW');
  }
}

export function padRight(str: string, width: number): string {
  // Strip ANSI escape codes when calculating visual width
  const plain = str.replace(/\x1b\[[0-9;]*m/g, '');
  if (plain.length >= width) return str;
  return str + ' '.repeat(width - plain.length);
}

export function padLeft(str: string, width: number): string {
  const plain = str.replace(/\x1b\[[0-9;]*m/g, '');
  if (plain.length >= width) return str;
  return ' '.repeat(width - plain.length) + str;
}

export function truncate(str: string, max: number): string {
  if (str.length <= max) return str;
  return `${str.slice(0, Math.max(1, max - 1))}…`;
}
