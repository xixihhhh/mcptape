import { describe, expect, it } from 'vitest';
import {
  estimateJsonTokens,
  estimateTokens,
  estimateToolTokens,
  percentOfContextWindow,
} from '../src/core/tokens.js';

describe('Pure-JS Token Estimator', () => {
  it('returns 0 for empty string and calibrated counts for prose, code, digits, and CJK', () => {
    expect(estimateTokens('')).toBe(0);
    const prose = 'List open or recently merged pull requests for a GitHub repository.';
    const proseTok = estimateTokens(prose);
    expect(proseTok).toBeGreaterThanOrEqual(10);
    expect(proseTok).toBeLessThanOrEqual(18);

    const camel = 'searchEnterpriseRepoAnalyticsByCommitShaRange';
    expect(estimateTokens(camel)).toBeGreaterThanOrEqual(6);

    const cjk = '小加同学 MCP 协议令牌分析';
    expect(estimateTokens(cjk)).toBeGreaterThanOrEqual(10);
  });

  it('breaks down MCP tool description and inputSchema token costs', () => {
    const est = estimateToolTokens({
      name: 'list_pull_requests',
      description: 'List open pull requests for a repository.',
      inputSchema: {
        type: 'object',
        properties: {
          owner: { type: 'string', description: 'Org or user name' },
          repo: { type: 'string', description: 'Repo slug' },
        },
        required: ['owner', 'repo'],
      },
    });

    expect(est.descriptionTokens).toBeGreaterThan(5);
    expect(est.schemaTokens).toBeGreaterThan(15);
    expect(est.totalTokens).toBe(est.overheadTokens + est.descriptionTokens + est.schemaTokens);
    expect(est.bytes).toBeGreaterThan(100);
    expect(estimateJsonTokens({ a: 1, b: 'hello' })).toBeGreaterThan(0);
    expect(percentOfContextWindow(20_000, 200_000)).toBe(10);
  });
});
