import type { ChaosConfig, ChaosInjectionInfo } from '../types.js';

export const CHAOS_ERROR_CODE = -32096;

const TRANSIENT_ERROR_MESSAGES = [
  'Simulated upstream transient failure (503 Service Unavailable)',
  'Simulated upstream rate limit exceeded (429 Too Many Requests)',
  'Simulated upstream gateway timeout (504 Gateway Timeout)',
  'Simulated upstream connection reset (ECONNRESET)',
];

/**
 * Deterministic Mulberry32 PRNG for reproducible chaos testing with `--chaos-seed`.
 */
export function createSeededRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Parses `--chaos-delay-ms <min-max>` (or single `<ms>` value) into `{ minDelayMs, maxDelayMs }`.
 */
export function parseChaosDelayRange(raw: string): { minDelayMs: number; maxDelayMs: number } {
  const trimmed = raw.trim();
  const single = /^(\d+)$/.exec(trimmed);
  if (single && single[1]) {
    const val = Number.parseInt(single[1], 10);
    return { minDelayMs: val, maxDelayMs: val };
  }

  const range = /^(\d+)\s*[-:,]\s*(\d+)$/.exec(trimmed);
  if (!range || !range[1] || !range[2]) {
    throw new Error(`Invalid --chaos-delay-ms range "${raw}". Expected "<min>-<max>" (e.g., 50-300).`);
  }

  const minDelayMs = Number.parseInt(range[1], 10);
  const maxDelayMs = Number.parseInt(range[2], 10);
  if (minDelayMs > maxDelayMs) {
    throw new Error(`Invalid --chaos-delay-ms range "${raw}": min (${minDelayMs}) > max (${maxDelayMs}).`);
  }
  return { minDelayMs, maxDelayMs };
}

export function parseChaosErrorRate(raw: string): number {
  const n = Number.parseFloat(raw.trim());
  if (!Number.isFinite(n) || n < 0 || n > 1) {
    throw new Error(`Invalid --chaos-error-rate "${raw}". Expected a number between 0 and 1.`);
  }
  return n;
}

export interface ChaosDecision {
  active: boolean;
  delayMs: number;
  injectError: boolean;
  errorCode?: number;
  errorMessage?: string;
  info?: ChaosInjectionInfo;
}

export class ChaosEngine {
  private readonly minDelayMs: number;
  private readonly maxDelayMs: number;
  private readonly errorRate: number;
  private readonly rand: () => number;

  constructor(config: ChaosConfig = {}) {
    this.minDelayMs = Math.max(0, config.minDelayMs ?? 0);
    this.maxDelayMs = Math.max(this.minDelayMs, config.maxDelayMs ?? this.minDelayMs);
    this.errorRate = Math.max(0, Math.min(1, config.errorRate ?? 0));
    this.rand = config.seed !== undefined ? createSeededRng(config.seed) : () => Math.random();
  }

  public get enabled(): boolean {
    return this.maxDelayMs > 0 || this.errorRate > 0;
  }

  public nextDecision(): ChaosDecision {
    if (!this.enabled) {
      return { active: false, delayMs: 0, injectError: false };
    }

    let delayMs = 0;
    if (this.maxDelayMs > 0) {
      const span = this.maxDelayMs - this.minDelayMs;
      delayMs = this.minDelayMs + Math.floor(this.rand() * (span + 1));
    }

    const injectError = this.errorRate > 0 && this.rand() < this.errorRate;
    if (injectError) {
      const msgIdx = Math.floor(this.rand() * TRANSIENT_ERROR_MESSAGES.length);
      const errorMessage = `[mcptape chaos] ${TRANSIENT_ERROR_MESSAGES[msgIdx] ?? TRANSIENT_ERROR_MESSAGES[0]!}`;
      return {
        active: true,
        delayMs,
        injectError: true,
        errorCode: CHAOS_ERROR_CODE,
        errorMessage,
        info: {
          type: 'error',
          delayMs,
          errorCode: CHAOS_ERROR_CODE,
          errorMessage,
        },
      };
    }

    if (delayMs > 0) {
      return {
        active: true,
        delayMs,
        injectError: false,
        info: {
          type: 'delay',
          delayMs,
        },
      };
    }

    return { active: false, delayMs: 0, injectError: false };
  }

  public async applyDelay(decision: ChaosDecision): Promise<void> {
    if (decision.delayMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, decision.delayMs));
    }
  }
}

export function createChaosEngine(config?: ChaosConfig): ChaosEngine | null {
  if (!config) return null;
  const engine = new ChaosEngine(config);
  return engine.enabled ? engine : null;
}
