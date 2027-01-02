import fs from 'node:fs';
import path from 'node:path';
import {
  auditSkillFiles,
  parseSkillBaselineJson,
  type SkillAuditReport,
  type SkillAuditSeverity,
  type SkillToolBaseline,
  type SkillVirtualFile,
} from './skill-audit-rules.js';

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '.next',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  '.tmp',
  'tmp',
]);

const TEXT_EXTENSIONS = new Set([
  '.md',
  '.mdx',
  '.txt',
  '.json',
  '.jsonc',
  '.yaml',
  '.yml',
  '.toml',
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.sh',
  '.bash',
  '.zsh',
  '.ps1',
  '.rb',
  '.go',
  '.rs',
  '.env',
  '.cfg',
  '.ini',
]);

const ALWAYS_SCAN_BASENAMES = new Set([
  'SKILL.md',
  'plugin.json',
  'marketplace.json',
  '.mcp.json',
  'mcp.json',
  'package.json',
  'server.json',
  'Dockerfile',
  'Makefile',
]);

const MAX_FILE_BYTES = 1024 * 1024; // 1 MiB per file
const MAX_FILES = 500;

function isLikelyBinary(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function shouldScanFile(fileName: string): boolean {
  if (ALWAYS_SCAN_BASENAMES.has(fileName)) return true;
  const ext = path.extname(fileName).toLowerCase();
  return TEXT_EXTENSIONS.has(ext);
}

export interface AuditSkillDirectoryOptions {
  failOn?: SkillAuditSeverity;
  maxFiles?: number;
  maxFileBytes?: number;
  baselinePath?: string;
  baseline?: SkillToolBaseline;
}

export function loadSkillBaselineFile(baselinePath: string): SkillToolBaseline {
  const abs = path.resolve(baselinePath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Baseline lockfile not found: ${baselinePath}`);
  }
  const raw = fs.readFileSync(abs, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Failed to parse baseline JSON "${baselinePath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }
  return parseSkillBaselineJson(parsed, path.basename(abs));
}

export function collectSkillDirectoryFiles(
  targetPath: string,
  options: { maxFiles?: number; maxFileBytes?: number } = {}
): {
  files: SkillVirtualFile[];
  existingPaths: Set<string>;
  displayTarget: string;
} {
  const absTarget = path.resolve(targetPath);
  if (!fs.existsSync(absTarget)) {
    throw new Error(`Target path does not exist: ${targetPath}`);
  }

  const maxFiles = options.maxFiles ?? MAX_FILES;
  const maxFileBytes = options.maxFileBytes ?? MAX_FILE_BYTES;
  const stat = fs.lstatSync(absTarget);

  if (stat.isFile()) {
    const buf = fs.readFileSync(absTarget);
    if (buf.length > maxFileBytes) {
      throw new Error(`Target file exceeds ${maxFileBytes} bytes limit: ${targetPath}`);
    }
    if (isLikelyBinary(buf)) {
      throw new Error(`Target file appears to be binary: ${targetPath}`);
    }
    const base = path.basename(absTarget);
    return {
      files: [{ path: base, content: buf.toString('utf8') }],
      existingPaths: new Set([base]),
      displayTarget: targetPath,
    };
  }

  if (!stat.isDirectory()) {
    throw new Error(`Target must be a regular file or directory: ${targetPath}`);
  }

  const files: SkillVirtualFile[] = [];
  const existingPaths = new Set<string>();

  const walk = (dir: string, relPrefix: string) => {
    const entries = fs
      .readdirSync(dir, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(dir, entry.name);
      const relPosix = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;

      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        existingPaths.add(relPosix);
        walk(fullPath, relPosix);
        continue;
      }

      if (!entry.isFile()) continue;
      existingPaths.add(relPosix);

      if (files.length >= maxFiles) continue;
      if (!shouldScanFile(entry.name)) continue;

      let fileStat: fs.Stats;
      try {
        fileStat = fs.lstatSync(fullPath);
      } catch {
        continue;
      }
      if (!fileStat.isFile() || fileStat.size > maxFileBytes) continue;

      const buf = fs.readFileSync(fullPath);
      if (isLikelyBinary(buf)) continue;
      files.push({ path: relPosix, content: buf.toString('utf8') });
    }
  };

  walk(absTarget, '');

  return {
    files,
    existingPaths,
    displayTarget: targetPath,
  };
}

export function auditSkillTarget(
  targetPath: string,
  options: AuditSkillDirectoryOptions = {}
): SkillAuditReport {
  const { files, existingPaths, displayTarget } = collectSkillDirectoryFiles(targetPath, {
    maxFiles: options.maxFiles,
    maxFileBytes: options.maxFileBytes,
  });
  const baseline =
    options.baseline ??
    (options.baselinePath ? loadSkillBaselineFile(options.baselinePath) : undefined);
  return auditSkillFiles(files, {
    target: displayTarget,
    failOn: options.failOn ?? 'high',
    existingPaths,
    baseline,
  });
}
