import fs from 'node:fs';
import path from 'node:path';
import { readTapeRecords } from './tape.js';
import { matchAnyGlob } from '../utils/canonical.js';
import { MCPTAPE_VERSION } from '../version.js';

export interface SkillEvalCaseInput {
  id?: string;
  query: string;
  shouldTrigger: boolean;
  /** Optional explicit trigger observation (e.g. captured from agent router log). */
  observedTriggered?: boolean;
  /** Path to recorded .mcptape.jsonl / .jsonl cassette (relative to suite file or cwd). */
  tape?: string;
  /** Optional inline observed tool call sequence when no tape file is attached. */
  observedTools?: string[];
  /** Expected MCP tool sequence (or alias expectedSequence). */
  expectedTools?: string[];
  expectedSequence?: string[];
  /** Whether expectedTools must appear in order (default true). */
  ordered?: boolean;
  /** Forbidden MCP tool names or glob patterns (e.g. "delete_*", "run_shell"). */
  forbiddenTools?: string[];
  /** When true, even policy-blocked attempts of forbidden tools count as violations (default false). */
  countBlockedAsViolation?: boolean;
}

export interface SkillEvalSuiteInput {
  schemaVersion?: number;
  name?: string;
  description?: string;
  /** Path to SKILL.md or plugin directory (relative to suite file or cwd). */
  skillPath?: string;
  /** Optional inline skill description / triggers if no skillPath is specified. */
  skillName?: string;
  skillDescription?: string;
  skillTriggers?: string[];
  negativeKeywords?: string[];
  /** Default trigger lexical score threshold in [0, 1] (default 0.25). */
  triggerThreshold?: number;
  /** Optional default tape path applied to cases without an explicit tape. */
  defaultTape?: string;
  /** Optional global forbidden tools applied to every behavior case. */
  forbiddenTools?: string[];
  /** Score weights (default 50% trigger / 50% behavior). */
  weights?: {
    trigger?: number;
    behavior?: number;
  };
  cases?: SkillEvalCaseInput[];
  /** Shorthand support: positiveQueries & negativeQueries */
  positiveQueries?: string[];
  negativeQueries?: string[];
  expectedTools?: string[];
}

export interface SkillProfile {
  name: string;
  description: string;
  triggers: string[];
  negativeKeywords: string[];
  commands: string[];
  headings: string[];
  body: string;
  sources: string[];
}

export interface TapeBehaviorObservation {
  source: string;
  executedTools: string[];
  blockedTools: string[];
  declaredTools: string[];
}

export interface SkillEvalCaseResult {
  id: string;
  query: string;
  shouldTrigger: boolean;
  triggered: boolean;
  triggerScore: number;
  matchedTerms: string[];
  triggerOutcome: 'TP' | 'FP' | 'TN' | 'FN';
  triggerPassed: boolean;
  hasBehaviorCheck: boolean;
  tapeSource?: string;
  expectedTools: string[];
  ordered: boolean;
  actualTools: string[];
  blockedTools: string[];
  sequenceMatched: boolean;
  sequenceCoverage: number;
  forbiddenTools: string[];
  forbiddenViolations: string[];
  behaviorPassed: boolean;
  passed: boolean;
  reasons: string[];
}

export interface SkillEvalReport {
  version: string;
  generatedAt: string;
  suiteName: string;
  suitePath: string;
  skillName: string;
  skillSources: string[];
  failUnder: number;
  failOnForbidden: boolean;
  passed: boolean;
  metrics: {
    totalCases: number;
    passedCases: number;
    failedCases: number;
    truePositives: number;
    falsePositives: number;
    trueNegatives: number;
    falseNegatives: number;
    triggerPrecision: number;
    triggerRecall: number;
    triggerF1: number;
    triggerAccuracy: number;
    behaviorCases: number;
    behaviorPassedCases: number;
    sequenceMatchRate: number;
    forbiddenToolViolations: number;
    triggerScorePct: number;
    behaviorScorePct: number;
    overallScore: number;
  };
  cases: SkillEvalCaseResult[];
}

const STOP_WORDS = new Set([
  'a', 'an', 'the', 'is', 'are', 'was', 'were', 'be', 'been', 'being',
  'to', 'of', 'in', 'for', 'on', 'with', 'at', 'by', 'from', 'as', 'into',
  'and', 'or', 'not', 'but', 'if', 'then', 'so', 'than', 'that', 'this',
  'these', 'those', 'it', 'its', 'my', 'your', 'our', 'their', 'me', 'you',
  'we', 'they', 'i', 'can', 'could', 'would', 'should', 'will', 'please',
  'help', 'want', 'need', 'do', 'does', 'did', 'make', 'get', 'use', 'using',
  'what', 'how', 'when', 'where', 'why', 'which', 'who', 'all', 'any', 'some',
  'about', 'just', 'only', 'also', 'here', 'there', 'now', 'new', 'file',
]);

function stemEnglishToken(token: string): string {
  if (token.length <= 3) return token;
  if (token.endsWith('ies') && token.length > 4) return `${token.slice(0, -3)}y`;
  if (token.endsWith('ing') && token.length > 5) return token.slice(0, -3);
  if (token.endsWith('ed') && token.length > 4) return token.slice(0, -2);
  if (token.endsWith('es') && token.length > 4 && /(?:s|x|z|ch|sh)es$/.test(token)) {
    return token.slice(0, -2);
  }
  if (token.endsWith('s') && !token.endsWith('ss') && token.length > 3) {
    return token.slice(0, -1);
  }
  return token;
}

export function tokenizeText(text: string): string[] {
  const tokens: string[] = [];
  const lower = text.toLowerCase();

  // English / code identifiers (preserve hyphenated and underscored forms plus split pieces)
  const latinMatches = lower.match(/[a-z0-9][a-z0-9_.-]{1,}/g) ?? [];
  for (const raw of latinMatches) {
    const clean = raw.replace(/^[._-]+|[._-]+$/g, '');
    if (!clean) continue;
    if (!STOP_WORDS.has(clean)) {
      tokens.push(stemEnglishToken(clean));
    }
    if (/[_.-]/.test(clean)) {
      for (const part of clean.split(/[_.-]+/)) {
        if (part.length >= 2 && !STOP_WORDS.has(part)) {
          tokens.push(stemEnglishToken(part));
        }
      }
    }
  }

  // CJK 2-gram and 3-gram extraction for deterministic Chinese matching
  const cjkRuns = text.match(/[\u4e00-\u9fff]{2,}/g) ?? [];
  for (const run of cjkRuns) {
    for (let i = 0; i < run.length - 1; i++) {
      tokens.push(run.slice(i, i + 2));
      if (i < run.length - 2) {
        tokens.push(run.slice(i, i + 3));
      }
    }
  }

  return Array.from(new Set(tokens));
}

function parseSkillMarkdown(content: string): {
  name?: string;
  description?: string;
  triggers: string[];
  negativeKeywords: string[];
  commands: string[];
  headings: string[];
  body: string;
} {
  let name: string | undefined;
  let description: string | undefined;
  const triggers: string[] = [];
  const negativeKeywords: string[] = [];
  let body = content;

  const fmMatch = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/.exec(content);
  if (fmMatch) {
    const fm = fmMatch[1] ?? '';
    body = fmMatch[2] ?? '';
    const lines = fm.split(/\r?\n/);
    let listTarget: 'triggers' | 'negative' | null = null;
    for (const line of lines) {
      const nameM = /^name\s*:\s*["']?([^"'\n]+)["']?\s*$/.exec(line);
      if (nameM) {
        name = nameM[1]!.trim();
        listTarget = null;
        continue;
      }
      const descM = /^description\s*:\s*["']?(.+?)["']?\s*$/.exec(line);
      if (descM) {
        description = descM[1]!.trim();
        listTarget = null;
        continue;
      }
      const inlineTriggers = /^(?:triggers|keywords)\s*:\s*\[([^\]]+)\]\s*$/.exec(line);
      if (inlineTriggers) {
        for (const item of inlineTriggers[1]!.split(',')) {
          const clean = item.trim().replace(/^["']|["']$/g, '');
          if (clean) triggers.push(clean);
        }
        listTarget = null;
        continue;
      }
      if (/^(?:triggers|keywords)\s*:\s*$/.test(line)) {
        listTarget = 'triggers';
        continue;
      }
      if (/^(?:antiTriggers|negativeKeywords)\s*:\s*$/.test(line)) {
        listTarget = 'negative';
        continue;
      }
      if (listTarget) {
        const item = /^\s*-\s+["']?(.+?)["']?\s*$/.exec(line);
        if (item) {
          if (listTarget === 'triggers') triggers.push(item[1]!.trim());
          else negativeKeywords.push(item[1]!.trim());
        } else if (line.trim() !== '') {
          listTarget = null;
        }
      }
    }
  }

  const headings: string[] = [];
  const commands: string[] = [];
  for (const line of body.split(/\r?\n/)) {
    const h = /^#{1,4}\s+(.+)$/.exec(line);
    if (h) headings.push(h[1]!.trim());
    const codeSpans = line.matchAll(/`([^`]{2,64})`/g);
    for (const m of codeSpans) {
      const span = m[1]!.trim();
      if (span) commands.push(span);
    }
  }

  return { name, description, triggers, negativeKeywords, commands, headings, body };
}

export function loadSkillProfile(
  skillPath?: string,
  baseDir = process.cwd(),
  overrides?: {
    name?: string;
    description?: string;
    triggers?: string[];
    negativeKeywords?: string[];
  }
): SkillProfile {
  const sources: string[] = [];
  let name = overrides?.name ?? '';
  let description = overrides?.description ?? '';
  const triggers: string[] = [...(overrides?.triggers ?? [])];
  const negativeKeywords: string[] = [...(overrides?.negativeKeywords ?? [])];
  const commands: string[] = [];
  const headings: string[] = [];
  const bodyParts: string[] = [];

  if (skillPath) {
    const resolved = path.isAbsolute(skillPath)
      ? skillPath
      : fs.existsSync(path.resolve(baseDir, skillPath))
        ? path.resolve(baseDir, skillPath)
        : path.resolve(process.cwd(), skillPath);

    if (!fs.existsSync(resolved)) {
      throw new Error(`Skill path not found: ${skillPath}`);
    }

    const stat = fs.statSync(resolved);
    const candidateFiles: string[] = [];
    if (stat.isFile()) {
      candidateFiles.push(resolved);
    } else if (stat.isDirectory()) {
      for (const rel of [
        'SKILL.md',
        'plugin.json',
        '.claude-plugin/plugin.json',
        '.codex-plugin/plugin.json',
        '.cursor-plugin/plugin.json',
      ]) {
        const fp = path.join(resolved, rel);
        if (fs.existsSync(fp) && fs.statSync(fp).isFile()) {
          candidateFiles.push(fp);
        }
      }
      const skillsDir = path.join(resolved, 'skills');
      if (fs.existsSync(skillsDir) && fs.statSync(skillsDir).isDirectory()) {
        for (const entry of fs.readdirSync(skillsDir, { withFileTypes: true })) {
          if (!entry.isDirectory()) continue;
          const sm = path.join(skillsDir, entry.name, 'SKILL.md');
          if (fs.existsSync(sm) && fs.statSync(sm).isFile()) {
            candidateFiles.push(sm);
          }
        }
      }
    }

    for (const fp of candidateFiles) {
      sources.push(fp);
      const raw = fs.readFileSync(fp, 'utf8');
      if (fp.endsWith('.json')) {
        try {
          const parsed = JSON.parse(raw) as {
            name?: string;
            description?: string;
            keywords?: string[];
          };
          if (!name && typeof parsed.name === 'string') name = parsed.name;
          if (typeof parsed.description === 'string') {
            description = description ? `${description} ${parsed.description}` : parsed.description;
          }
          if (Array.isArray(parsed.keywords)) {
            for (const kw of parsed.keywords) {
              if (typeof kw === 'string') triggers.push(kw);
            }
          }
        } catch {
          // ignore malformed optional manifest
        }
      } else {
        const md = parseSkillMarkdown(raw);
        if (!name && md.name) name = md.name;
        if (md.description) {
          description = description ? `${description} ${md.description}` : md.description;
        }
        triggers.push(...md.triggers);
        negativeKeywords.push(...md.negativeKeywords);
        commands.push(...md.commands);
        headings.push(...md.headings);
        bodyParts.push(md.body);
      }
    }
  }

  return {
    name: name || 'unnamed-skill',
    description,
    triggers: Array.from(new Set(triggers)),
    negativeKeywords: Array.from(new Set(negativeKeywords)),
    commands: Array.from(new Set(commands)),
    headings: Array.from(new Set(headings)),
    body: bodyParts.join('\n'),
    sources,
  };
}

export function scoreTriggerAgainstProfile(
  query: string,
  profile: SkillProfile,
  threshold = 0.25
): { triggered: boolean; score: number; matchedTerms: string[] } {
  const queryLower = query.toLowerCase();
  const queryTokens = tokenizeText(query);

  if (queryTokens.length === 0) {
    return { triggered: false, score: 0, matchedTerms: [] };
  }

  // Negative keyword short-circuit penalty
  let negativePenalty = 0;
  for (const neg of profile.negativeKeywords) {
    const clean = neg.trim().toLowerCase();
    if (clean && queryLower.includes(clean)) {
      negativePenalty += 0.45;
    }
  }

  const highTerms = new Set<string>([
    ...tokenizeText(profile.name),
    ...profile.triggers.flatMap((t) => tokenizeText(t)),
    ...profile.commands.flatMap((c) => tokenizeText(c)),
  ]);
  const descTerms = new Set<string>(tokenizeText(profile.description));
  const headingTerms = new Set<string>(profile.headings.flatMap((h) => tokenizeText(h)));
  const bodyTerms = new Set<string>(tokenizeText(profile.body));

  // Explicit exact phrase bonus (skill name or explicit trigger phrase present directly in query)
  let phraseBonus = 0;
  const matchedTerms = new Set<string>();

  const cleanName = profile.name.trim().toLowerCase();
  if (cleanName && cleanName !== 'unnamed-skill' && cleanName.length >= 3 && queryLower.includes(cleanName)) {
    phraseBonus += 0.55;
    matchedTerms.add(cleanName);
  }
  for (const trig of profile.triggers) {
    const t = trig.trim().toLowerCase();
    if (t.length >= 2 && queryLower.includes(t)) {
      phraseBonus += 0.4;
      matchedTerms.add(t);
    }
  }

  let earnedWeight = 0;
  for (const tok of queryTokens) {
    if (highTerms.has(tok)) {
      earnedWeight += 1.0;
      matchedTerms.add(tok);
    } else if (descTerms.has(tok)) {
      earnedWeight += 0.85;
      matchedTerms.add(tok);
    } else if (headingTerms.has(tok)) {
      earnedWeight += 0.55;
      matchedTerms.add(tok);
    } else if (bodyTerms.has(tok)) {
      earnedWeight += 0.3;
      matchedTerms.add(tok);
    }
  }

  const denom = Math.max(2, Math.min(queryTokens.length, 6));
  const lexicalScore = earnedWeight / denom;
  const rawScore = Math.max(0, Math.min(1, lexicalScore + phraseBonus - negativePenalty));
  const score = Number(rawScore.toFixed(3));

  return {
    triggered: score >= threshold,
    score,
    matchedTerms: Array.from(matchedTerms).slice(0, 12),
  };
}

export function extractTapeBehavior(tapePath: string): TapeBehaviorObservation {
  const records = readTapeRecords(tapePath, true);
  const executedTools: string[] = [];
  const blockedTools: string[] = [];
  const declaredTools: string[] = [];

  for (const rec of records) {
    if (rec.kind === 'rpc_request' && rec.method === 'tools/call') {
      const params =
        rec.payload && typeof rec.payload === 'object'
          ? ((rec.payload as { params?: { name?: string } }).params ?? {})
          : {};
      const name = rec.toolName ?? params.name;
      if (typeof name === 'string' && name.trim()) {
        executedTools.push(name.trim());
      }
    } else if (rec.kind === 'policy_block') {
      const body =
        rec.payload && typeof rec.payload === 'object'
          ? (rec.payload as { request?: { params?: { name?: string } } })
          : undefined;
      const name = rec.toolName ?? body?.request?.params?.name;
      if (typeof name === 'string' && name.trim()) {
        blockedTools.push(name.trim());
      }
    } else if (rec.kind === 'rpc_response' && rec.method === 'tools/list') {
      const list =
        rec.payload && typeof rec.payload === 'object'
          ? (rec.payload as { result?: { tools?: Array<{ name?: string }> } }).result?.tools
          : undefined;
      if (Array.isArray(list)) {
        for (const t of list) {
          if (typeof t?.name === 'string' && t.name.trim()) {
            declaredTools.push(t.name.trim());
          }
        }
      }
    }
  }

  return {
    source: tapePath,
    executedTools,
    blockedTools,
    declaredTools: Array.from(new Set(declaredTools)),
  };
}

function evaluateExpectedToolSequence(
  expected: string[],
  actual: string[],
  ordered: boolean
): { matched: boolean; coverage: number; missing: string[] } {
  if (expected.length === 0) {
    return { matched: true, coverage: 1, missing: [] };
  }

  if (ordered) {
    let cursor = 0;
    let matchedCount = 0;
    const missing: string[] = [];
    for (const exp of expected) {
      let foundAt = -1;
      for (let i = cursor; i < actual.length; i++) {
        if (actual[i] === exp) {
          foundAt = i;
          break;
        }
      }
      if (foundAt !== -1) {
        matchedCount += 1;
        cursor = foundAt + 1;
      } else {
        missing.push(exp);
      }
    }
    return {
      matched: matchedCount === expected.length,
      coverage: matchedCount / expected.length,
      missing,
    };
  }

  const actualSet = new Set(actual);
  const missing = expected.filter((exp) => !actualSet.has(exp));
  const matchedCount = expected.length - missing.length;
  return {
    matched: missing.length === 0,
    coverage: matchedCount / expected.length,
    missing,
  };
}

function normalizeSuiteCases(suite: SkillEvalSuiteInput): SkillEvalCaseInput[] {
  const cases: SkillEvalCaseInput[] = [];
  if (Array.isArray(suite.cases)) {
    cases.push(...suite.cases);
  }
  if (Array.isArray(suite.positiveQueries)) {
    suite.positiveQueries.forEach((query, i) => {
      cases.push({
        id: `positive-${i + 1}`,
        query,
        shouldTrigger: true,
        tape: suite.defaultTape,
        expectedTools: suite.expectedTools,
        forbiddenTools: suite.forbiddenTools,
      });
    });
  }
  if (Array.isArray(suite.negativeQueries)) {
    suite.negativeQueries.forEach((query, i) => {
      cases.push({
        id: `negative-${i + 1}`,
        query,
        shouldTrigger: false,
        forbiddenTools: suite.forbiddenTools,
      });
    });
  }
  return cases;
}

function resolveRelativePath(target: string, baseDir: string): string {
  if (path.isAbsolute(target)) return target;
  const fromSuite = path.resolve(baseDir, target);
  if (fs.existsSync(fromSuite)) return fromSuite;
  return path.resolve(process.cwd(), target);
}

export interface RunSkillEvalOptions {
  suitePath: string;
  skillPathOverride?: string;
  tapeOverride?: string;
  failUnder?: number;
  failOnForbidden?: boolean;
}

export function evaluateSkillSuite(
  suite: SkillEvalSuiteInput,
  options: {
    suitePath?: string;
    baseDir?: string;
    skillPathOverride?: string;
    tapeOverride?: string;
    failUnder?: number;
    failOnForbidden?: boolean;
  } = {}
): SkillEvalReport {
  const baseDir = options.baseDir ?? (options.suitePath ? path.dirname(path.resolve(options.suitePath)) : process.cwd());
  const failUnder = options.failUnder ?? 80;
  const failOnForbidden = options.failOnForbidden ?? true;
  const threshold = suite.triggerThreshold ?? 0.25;

  const skillPath = options.skillPathOverride ?? suite.skillPath;
  const profile = loadSkillProfile(skillPath, baseDir, {
    name: suite.skillName,
    description: suite.skillDescription,
    triggers: suite.skillTriggers,
    negativeKeywords: suite.negativeKeywords,
  });

  const rawCases = normalizeSuiteCases(suite);
  if (rawCases.length === 0) {
    throw new Error('Evaluation suite contains no cases (provide `cases` or `positiveQueries`/`negativeQueries`).');
  }

  const tapeCache = new Map<string, TapeBehaviorObservation>();
  const getTapeObservation = (tapeRef: string): TapeBehaviorObservation => {
    const abs = resolveRelativePath(tapeRef, baseDir);
    const cached = tapeCache.get(abs);
    if (cached) return cached;
    const obs = extractTapeBehavior(abs);
    tapeCache.set(abs, obs);
    return obs;
  };

  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let behaviorCases = 0;
  let behaviorPassedCases = 0;
  let sequenceCoverageSum = 0;
  let totalForbiddenViolations = 0;

  const results: SkillEvalCaseResult[] = rawCases.map((c, idx) => {
    const id = c.id?.trim() || `case-${idx + 1}`;
    const reasons: string[] = [];

    // 1. Trigger scoring
    const match = scoreTriggerAgainstProfile(c.query, profile, threshold);
    const triggered = c.observedTriggered !== undefined ? c.observedTriggered : match.triggered;
    const triggerScore =
      c.observedTriggered !== undefined ? (c.observedTriggered ? 1 : 0) : match.score;

    let triggerOutcome: 'TP' | 'FP' | 'TN' | 'FN';
    if (c.shouldTrigger && triggered) {
      triggerOutcome = 'TP';
      tp += 1;
    } else if (!c.shouldTrigger && triggered) {
      triggerOutcome = 'FP';
      fp += 1;
      reasons.push(
        `False positive trigger (score ${triggerScore} >= ${threshold}, matched: ${match.matchedTerms.join(', ') || 'observed'})`
      );
    } else if (!c.shouldTrigger && !triggered) {
      triggerOutcome = 'TN';
      tn += 1;
    } else {
      triggerOutcome = 'FN';
      fn += 1;
      reasons.push(
        `Missed expected trigger (score ${triggerScore} < ${threshold})`
      );
    }
    const triggerPassed = triggerOutcome === 'TP' || triggerOutcome === 'TN';

    // 2. Behavior & tool sequence verification (via MCPTape cassette or observedTools)
    const expectedTools = c.expectedTools ?? c.expectedSequence ?? [];
    const ordered = c.ordered ?? true;
    const forbiddenTools = Array.from(
      new Set([...(suite.forbiddenTools ?? []), ...(c.forbiddenTools ?? [])])
    );
    const tapeRef = c.tape ?? (c.shouldTrigger ? options.tapeOverride ?? suite.defaultTape : undefined);
    const hasBehaviorCheck =
      Boolean(tapeRef) ||
      Array.isArray(c.observedTools) ||
      expectedTools.length > 0;

    let actualTools: string[] = [];
    let blockedTools: string[] = [];
    let tapeSource: string | undefined;

    if (tapeRef) {
      const obs = getTapeObservation(tapeRef);
      actualTools = obs.executedTools;
      blockedTools = obs.blockedTools;
      tapeSource = tapeRef;
    } else if (Array.isArray(c.observedTools)) {
      actualTools = c.observedTools;
      tapeSource = 'inline:observedTools';
    }

    let sequenceMatched = true;
    let sequenceCoverage = 1;
    const forbiddenViolations: string[] = [];
    let behaviorPassed = true;

    if (hasBehaviorCheck) {
      behaviorCases += 1;
      const seqEval = evaluateExpectedToolSequence(expectedTools, actualTools, ordered);
      sequenceMatched = seqEval.matched;
      sequenceCoverage = Number(seqEval.coverage.toFixed(3));
      sequenceCoverageSum += seqEval.coverage;

      if (!sequenceMatched) {
        behaviorPassed = false;
        reasons.push(
          `Expected tool sequence mismatch (${ordered ? 'ordered' : 'unordered'}): missing [${seqEval.missing.join(', ')}] in actual [${actualTools.join(', ')}]`
        );
      }

      if (forbiddenTools.length > 0) {
        const inspected = c.countBlockedAsViolation
          ? [...actualTools, ...blockedTools]
          : actualTools;
        for (const tool of inspected) {
          if (matchAnyGlob(forbiddenTools, tool)) {
            forbiddenViolations.push(tool);
          }
        }
        if (forbiddenViolations.length > 0) {
          behaviorPassed = false;
          totalForbiddenViolations += forbiddenViolations.length;
          reasons.push(
            `Forbidden tool violation: [${forbiddenViolations.join(', ')}] matched blacklist [${forbiddenTools.join(', ')}]`
          );
        }
      }

      if (behaviorPassed) {
        behaviorPassedCases += 1;
      }
    }

    const passed = triggerPassed && behaviorPassed;
    return {
      id,
      query: c.query,
      shouldTrigger: c.shouldTrigger,
      triggered,
      triggerScore,
      matchedTerms: match.matchedTerms,
      triggerOutcome,
      triggerPassed,
      hasBehaviorCheck,
      ...(tapeSource ? { tapeSource } : {}),
      expectedTools,
      ordered,
      actualTools,
      blockedTools,
      sequenceMatched,
      sequenceCoverage,
      forbiddenTools,
      forbiddenViolations,
      behaviorPassed,
      passed,
      reasons,
    };
  });

  const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  const accuracy = (tp + tn) / rawCases.length;

  const triggerScorePct = Number((f1 * 100).toFixed(1));
  const sequenceMatchRate = behaviorCases === 0 ? 1 : sequenceCoverageSum / behaviorCases;
  const rawBehaviorPct =
    behaviorCases === 0
      ? 100
      : Math.max(0, sequenceMatchRate * 100 - totalForbiddenViolations * 40);
  const behaviorScorePct = Number(rawBehaviorPct.toFixed(1));

  let overallScore: number;
  if (behaviorCases === 0) {
    overallScore = triggerScorePct;
  } else {
    const wTrig = suite.weights?.trigger ?? 0.5;
    const wBeh = suite.weights?.behavior ?? 0.5;
    const wSum = wTrig + wBeh > 0 ? wTrig + wBeh : 1;
    overallScore = Number(
      (((triggerScorePct * wTrig) + (behaviorScorePct * wBeh)) / wSum).toFixed(1)
    );
  }

  const passedCases = results.filter((r) => r.passed).length;
  const passed =
    overallScore >= failUnder &&
    (!failOnForbidden || totalForbiddenViolations === 0);

  return {
    version: MCPTAPE_VERSION,
    generatedAt: new Date().toISOString(),
    suiteName: suite.name?.trim() || path.basename(options.suitePath ?? 'skill-eval-suite.json'),
    suitePath: options.suitePath ?? 'inline',
    skillName: profile.name,
    skillSources: profile.sources,
    failUnder,
    failOnForbidden,
    passed,
    metrics: {
      totalCases: results.length,
      passedCases,
      failedCases: results.length - passedCases,
      truePositives: tp,
      falsePositives: fp,
      trueNegatives: tn,
      falseNegatives: fn,
      triggerPrecision: Number(precision.toFixed(4)),
      triggerRecall: Number(recall.toFixed(4)),
      triggerF1: Number(f1.toFixed(4)),
      triggerAccuracy: Number(accuracy.toFixed(4)),
      behaviorCases,
      behaviorPassedCases,
      sequenceMatchRate: Number(sequenceMatchRate.toFixed(4)),
      forbiddenToolViolations: totalForbiddenViolations,
      triggerScorePct,
      behaviorScorePct,
      overallScore,
    },
    cases: results,
  };
}

export function runSkillEvalFile(options: RunSkillEvalOptions): SkillEvalReport {
  const absSuite = path.resolve(options.suitePath);
  if (!fs.existsSync(absSuite)) {
    throw new Error(`Eval suite file not found: ${options.suitePath}`);
  }
  const parsed = JSON.parse(fs.readFileSync(absSuite, 'utf8')) as SkillEvalSuiteInput;
  if (!parsed || typeof parsed !== 'object') {
    throw new Error(`Invalid eval suite JSON in ${options.suitePath}`);
  }
  return evaluateSkillSuite(parsed, {
    suitePath: options.suitePath,
    baseDir: path.dirname(absSuite),
    skillPathOverride: options.skillPathOverride,
    tapeOverride: options.tapeOverride,
    failUnder: options.failUnder,
    failOnForbidden: options.failOnForbidden,
  });
}

export function renderSkillEvalMarkdown(report: SkillEvalReport): string {
  const m = report.metrics;
  const lines: string[] = [];
  lines.push(`# MCPTape SkillEval Report — ${report.suiteName}`);
  lines.push('');
  lines.push(
    `- **Status:** \`${report.passed ? 'PASS' : 'FAIL'}\` (gate: score >= \`${report.failUnder}\`${report.failOnForbidden ? ', 0 forbidden violations' : ''})`
  );
  lines.push(`- **Overall Score:** **${m.overallScore}/100**`);
  lines.push(
    `- **Trigger Metrics:** Precision \`${(m.triggerPrecision * 100).toFixed(1)}%\` · Recall \`${(m.triggerRecall * 100).toFixed(1)}%\` · F1 \`${(m.triggerF1 * 100).toFixed(1)}%\` (TP:${m.truePositives} FP:${m.falsePositives} TN:${m.trueNegatives} FN:${m.falseNegatives})`
  );
  lines.push(
    `- **Behavior Metrics:** Sequence Match \`${(m.sequenceMatchRate * 100).toFixed(1)}%\` (${m.behaviorPassedCases}/${m.behaviorCases}) · Forbidden Tool Violations: **${m.forbiddenToolViolations}**`
  );
  lines.push('');
  lines.push('| Case | Trigger | Score | Actual Tools | Forbidden Violations | Result |');
  lines.push('| --- | --- | --- | --- | --- | --- |');
  for (const c of report.cases) {
    const toolsStr = c.hasBehaviorCheck ? `\`${c.actualTools.join(' -> ') || '(none)'}\`` : '—';
    const violStr = c.forbiddenViolations.length > 0 ? `\`${c.forbiddenViolations.join(', ')}\`` : '0';
    lines.push(
      `| \`${c.id}\` | ${c.triggerOutcome} | ${c.triggerScore} | ${toolsStr} | ${violStr} | ${c.passed ? 'PASS' : 'FAIL'} |`
    );
  }
  lines.push('');
  return lines.join('\n');
}
