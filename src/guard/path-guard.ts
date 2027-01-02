import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { GuardPathPolicy } from './types.js';

export interface PathViolation {
  rule: string;
  pathValue: string;
  fieldPath: string;
  reason: string;
}

const SENSITIVE_PATH_RULES: Array<{ rule: string; regex: RegExp; label: string }> = [
  {
    rule: 'SENSITIVE_SSH_PATH',
    regex: /(?:^|[\s"'`=:(/\\~])(?:\.ssh(?:\/|\\|$)|id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pub)?\b|authorized_keys\b|known_hosts\b)/i,
    label: 'SSH key or ~/.ssh directory',
  },
  {
    rule: 'SENSITIVE_AWS_PATH',
    regex: /(?:^|[\s"'`=:(/\\~])\.aws(?:\/|\\|$)/i,
    label: 'AWS credentials directory (~/.aws)',
  },
  {
    rule: 'SENSITIVE_GNUPG_PATH',
    regex: /(?:^|[\s"'`=:(/\\~])\.gnupg(?:\/|\\|$)/i,
    label: 'GnuPG keyring directory (~/.gnupg)',
  },
  {
    rule: 'SENSITIVE_SYSTEM_FILE',
    regex: /(?:^|[\s"'`=:(])\/(?:etc\/(?:passwd|shadow|sudoers|gshadow|master\.passwd)|proc\/(?:self|\d+)\/environ)\b/i,
    label: 'System account or environment file (/etc/passwd, /etc/shadow, /proc/self/environ)',
  },
  {
    rule: 'SENSITIVE_ENV_FILE',
    regex: /(?:^|[\s"'`=:(/\\])\.env(?:\.[a-z0-9_.-]+)?(?=$|[\s"'`),;:#?])/i,
    label: 'Dotenv secret file (.env)',
  },
  {
    rule: 'SENSITIVE_CREDENTIAL_FILE',
    regex: /(?:^|[\s"'`=:(/\\])(?:\.npmrc|\.netrc|\.git-credentials|\.kube\/config|\.docker\/config\.json)(?=$|[\s"'`),;:#?])/i,
    label: 'Local credential/token file',
  },
];

const PATH_LIKE_KEY_REGEX =
  /(?:path|file|dir|directory|folder|cwd|root|target|dest|destination|src|source|output|input|location|uri)$/i;

function decodeSafe(raw: string): string {
  let current = raw;
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

function normalizeSlashes(raw: string): string {
  return decodeSafe(raw).replace(/\\/g, '/');
}

function isWithinDirectory(rootAbs: string, candidateAbs: string): boolean {
  const rel = path.relative(rootAbs, candidateAbs);
  if (rel === '') return true;
  if (rel === '..') return false;
  if (rel.startsWith(`..${path.sep}`) || rel.startsWith('../')) return false;
  if (path.isAbsolute(rel)) return false;
  return true;
}

function resolveRealAncestor(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  let cursor = resolved;
  const trailing: string[] = [];

  while (!fs.existsSync(cursor)) {
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    trailing.unshift(path.basename(cursor));
    cursor = parent;
  }

  try {
    const realBase = fs.realpathSync(cursor);
    return trailing.length > 0 ? path.join(realBase, ...trailing) : realBase;
  } catch {
    return resolved;
  }
}

function extractPathCandidates(text: string, isPathField: boolean): string[] {
  const candidates: string[] = [];
  const trimmed = text.trim();
  if (!trimmed) return candidates;

  // Strip file:// URI into a filesystem path candidate
  if (/^file:\/\//i.test(trimmed)) {
    const stripped = decodeSafe(trimmed.replace(/^file:\/\//i, ''));
    candidates.push(stripped);
  }

  // Skip pure http/https URLs from filesystem boundary checks (handled by network SSRF guard)
  const isPureHttpUrl = /^https?:\/\/\S+$/i.test(trimmed);
  if (!isPureHttpUrl && (isPathField || looksLikePathToken(trimmed))) {
    candidates.push(trimmed);
  }

  // Also scan individual whitespace/quote-delimited tokens (catches paths embedded in shell strings or JSON args)
  const tokens = trimmed.split(/[\s"'`<>|;&,]+/).filter(Boolean);
  for (const rawTok of tokens) {
    if (/^https?:\/\//i.test(rawTok)) continue;
    if (/^file:\/\//i.test(rawTok)) {
      candidates.push(decodeSafe(rawTok.replace(/^file:\/\//i, '')));
      continue;
    }
    if (looksLikePathToken(rawTok)) {
      candidates.push(rawTok);
    }
  }

  return Array.from(new Set(candidates));
}

function looksLikePathToken(token: string): boolean {
  const norm = normalizeSlashes(token);
  if (norm.startsWith('/') || norm.startsWith('~/') || norm.startsWith('./') || norm.startsWith('../')) {
    return true;
  }
  if (/^[a-zA-Z]:\//.test(norm)) return true;
  if (/(?:^|\/)\.\.(?:\/|$)/.test(norm)) return true;
  if (norm.includes('/') && !/^https?:/i.test(norm) && !/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(norm)) {
    return true;
  }
  return false;
}

function expandTilde(normPath: string): string {
  if (normPath === '~') return os.homedir();
  if (normPath.startsWith('~/')) return path.join(os.homedir(), normPath.slice(2));
  return normPath;
}

function matchesCustomBlocked(normText: string, blockedPaths: readonly string[]): string | null {
  const lower = normText.toLowerCase();
  for (const rawPattern of blockedPaths) {
    const pat = normalizeSlashes(rawPattern).trim().toLowerCase();
    if (!pat) continue;
    if (lower.includes(pat)) return rawPattern;
  }
  return null;
}

function matchesAllowedPath(candidateAbs: string, allowPaths: readonly string[]): boolean {
  for (const allowed of allowPaths) {
    const allowedAbs = path.resolve(expandTilde(normalizeSlashes(allowed)));
    if (isWithinDirectory(allowedAbs, candidateAbs)) return true;
  }
  return false;
}

export function inspectArgumentsForPaths(
  args: unknown,
  workspace?: string,
  policy: GuardPathPolicy = {}
): PathViolation | null {
  if (policy.enabled === false) return null;

  const enforceWorkspace = policy.enforceWorkspace !== false;
  const allowTraversal = policy.allowTraversal === true;
  const customBlocked = policy.blockedPaths ?? [];
  const allowPaths = policy.allowPaths ?? [];

  const workspaceAbs = workspace ? path.resolve(workspace) : undefined;
  const workspaceReal = workspaceAbs ? resolveRealAncestor(workspaceAbs) : undefined;

  const inspectString = (text: string, fieldPath: string, keyName?: string): PathViolation | null => {
    const normFull = normalizeSlashes(text);

    // 1. Sensitive path & credential file detection (always checked across entire string)
    for (const rule of SENSITIVE_PATH_RULES) {
      if (rule.regex.test(normFull)) {
        return {
          rule: rule.rule,
          pathValue: text.slice(0, 160),
          fieldPath,
          reason: `Blocked sensitive path access (${rule.label}) in argument "${fieldPath}"`,
        };
      }
    }

    const customHit = matchesCustomBlocked(normFull, customBlocked);
    if (customHit) {
      return {
        rule: 'BLOCKED_CUSTOM_PATH',
        pathValue: text.slice(0, 160),
        fieldPath,
        reason: `Blocked path matching policy blockedPaths entry "${customHit}" in argument "${fieldPath}"`,
      };
    }

    // 2. Path traversal and workspace boundary enforcement
    const isPathField = Boolean(keyName && PATH_LIKE_KEY_REGEX.test(keyName));
    const candidates = extractPathCandidates(text, isPathField);

    for (const rawCandidate of candidates) {
      const norm = normalizeSlashes(rawCandidate);
      const hasDotDot = /(?:^|\/)\.\.(?:\/|$)/.test(norm);

      if (workspaceAbs && workspaceReal && enforceWorkspace) {
        const expanded = expandTilde(norm);
        const resolvedCandidate = path.isAbsolute(expanded)
          ? path.resolve(expanded)
          : path.resolve(workspaceAbs, expanded);
        const realCandidate = resolveRealAncestor(resolvedCandidate);

        if (
          !isWithinDirectory(workspaceAbs, resolvedCandidate) ||
          !isWithinDirectory(workspaceReal, realCandidate)
        ) {
          if (allowPaths.length > 0 && matchesAllowedPath(realCandidate, allowPaths)) {
            continue;
          }
          return {
            rule: hasDotDot ? 'PATH_TRAVERSAL_ESCAPE' : 'WORKSPACE_ESCAPE',
            pathValue: rawCandidate,
            fieldPath,
            reason: hasDotDot
              ? `Path traversal "${rawCandidate}" escapes workspace "${workspaceAbs}"`
              : `Path "${rawCandidate}" is outside configured workspace "${workspaceAbs}"`,
          };
        }
      } else if (hasDotDot && !allowTraversal) {
        // Without an explicit workspace, still block any upward traversal escaping relative root
        const collapsed = path.posix.normalize(norm);
        if (collapsed === '..' || collapsed.startsWith('../') || norm.startsWith('../')) {
          return {
            rule: 'PATH_TRAVERSAL_ESCAPE',
            pathValue: rawCandidate,
            fieldPath,
            reason: `Path traversal sequence "${rawCandidate}" is blocked by path sandbox`,
          };
        }
      }
    }

    return null;
  };

  const walk = (val: unknown, fieldPath: string, keyName?: string): PathViolation | null => {
    if (typeof val === 'string') {
      return inspectString(val, fieldPath, keyName);
    }
    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i++) {
        const hit = walk(val[i], `${fieldPath}[${i}]`, keyName);
        if (hit) return hit;
      }
      return null;
    }
    if (val && typeof val === 'object') {
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        const nextField = fieldPath ? `${fieldPath}.${k}` : k;
        const hit = walk(v, nextField, k);
        if (hit) return hit;
      }
    }
    return null;
  };

  return walk(args, 'arguments');
}
