export interface CustomRule {
  name: string;
  apply(input: string, limit: number): { value: string; count: number };
}

export interface RedactionRule {
  name: string;
  pattern: RegExp;
  replacement: string;
}

const STRING_REDACTION_RULES: RedactionRule[] = [
  {
    name: 'pem-private-key',
    pattern:
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: '[REDACTED:PRIVATE_KEY]',
  },
  {
    name: 'anthropic-api-key',
    pattern: /\bsk-ant-[a-zA-Z0-9_-]{16,}\b/g,
    replacement: '[REDACTED:ANTHROPIC_KEY]',
  },
  {
    name: 'openai-api-key',
    pattern: /\bsk-(?:proj-|svcacct-|admin-)?[a-zA-Z0-9_-]{20,}\b/g,
    replacement: '[REDACTED:OPENAI_KEY]',
  },
  {
    name: 'github-pat',
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
    replacement: '[REDACTED:GITHUB_TOKEN]',
  },
  {
    name: 'github-fine-grained-pat',
    pattern: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
    replacement: '[REDACTED:GITHUB_PAT]',
  },
  {
    name: 'aws-access-key',
    pattern: /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED:AWS_ACCESS_KEY]',
  },
  {
    name: 'slack-token',
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    replacement: '[REDACTED:SLACK_TOKEN]',
  },
  {
    name: 'google-api-key',
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    replacement: '[REDACTED:GOOGLE_API_KEY]',
  },
  {
    name: 'stripe-secret-key',
    pattern: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b/g,
    replacement: '[REDACTED:STRIPE_KEY]',
  },
  {
    name: 'jwt',
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replacement: '[REDACTED:JWT]',
  },
  {
    name: 'bearer-header',
    pattern: /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi,
    replacement: '$1[REDACTED:BEARER_TOKEN]',
  },
  {
    name: 'basic-auth-header',
    pattern: /\b(Basic\s+)[A-Za-z0-9+/=]{12,}/gi,
    replacement: '$1[REDACTED:BASIC_AUTH]',
  },
  {
    name: 'postgres-or-url-creds',
    pattern: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|https?):\/\/[^:\s/@]+:)([^@\s/]+)(@)/gi,
    replacement: '$1[REDACTED:PASSWORD]$3',
  },
];

const SENSITIVE_KEY_REGEX =
  /^(?:api[_-]?key|secret|secret[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|authorization|password|passwd|private[_-]?key|client[_-]?secret|x-api-key|cookie|set-cookie|aws_secret_access_key)$/i;

export interface RedactionResult<T> {
  value: T;
  redacted: boolean;
  count: number;
}

export function redactString(input: string, rules: readonly CustomRule[] = []): RedactionResult<string> {
  let out = input;
  let count = 0;

  for (const rule of STRING_REDACTION_RULES) {
    rule.pattern.lastIndex = 0;
    const matches = out.match(rule.pattern);
    if (matches && matches.length > 0) {
      count += matches.length;
      out = out.replace(rule.pattern, rule.replacement);
    }
  }

  const limit = Math.max(8192, input.length * 4);
  for (const rule of rules) {
    const result = rule.apply(out, limit);
    out = result.value;
    count += result.count;
    if (out.length > limit) return { value: '[REDACTED:LIMIT]', redacted: true, count };
  }
  return { value: out, redacted: count > 0, count };
}

/**
 * Recursively scrubs secrets from arbitrary JSON-compatible values before saving tapes
 * or exporting cassettes.
 */
export function redactPayload<T>(input: T, rules: readonly CustomRule[] = []): RedactionResult<T> {
  let totalCount = 0;

  const walk = (val: unknown, keyName?: string): unknown => {
    if (typeof val === 'string') {
      if (keyName && SENSITIVE_KEY_REGEX.test(keyName) && val.length > 0) {
        if (val !== `[REDACTED:${keyName.toUpperCase()}]`) {
          totalCount += 1;
          return `[REDACTED:${keyName.toUpperCase()}]`;
        }
        return val;
      }
      const res = redactString(val, rules);
      totalCount += res.count;
      return res.value;
    }

    if (Array.isArray(val)) {
      return val.map((item) => walk(item));
    }

    if (val && typeof val === 'object') {
      const record = val as Record<string, unknown>;
      return Object.fromEntries(Object.entries(record).map(([k, v]) => [k, walk(v, k)]));
    }

    return val;
  };

  const result = walk(input) as T;
  return {
    value: result,
    redacted: totalCount > 0,
    count: totalCount,
  };
}
