import type { GuardNetworkPolicy } from './types.js';

export interface NetworkViolation {
  rule: string;
  url: string;
  host: string;
  reason: string;
}

const URL_CANDIDATE_REGEX =
  /\b([a-z][a-z0-9+.-]{1,15}):\/\/(?:\[[^\]]+\]|[^\s"'`<>()[\]{},;]+)/gi;

const BLOCKED_LOCAL_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  'instance-data.ec2.internal',
]);

/**
 * Parse an IPv4 address (including decimal, hex 0x..., octal 0..., and short forms like 127.1 or 2130706433)
 * into a 32-bit unsigned integer. Returns null if not an IPv4 numeric literal.
 */
export function parseIPv4(rawHost: string): number | null {
  const host = rawHost.trim().replace(/\.+$/, '');
  if (!host) return null;

  const parts = host.split('.');
  if (parts.length < 1 || parts.length > 4) return null;

  const nums: number[] = [];
  for (const part of parts) {
    if (!part) return null;
    let val: number;
    if (/^0x[0-9a-f]+$/i.test(part)) {
      val = Number.parseInt(part.slice(2), 16);
    } else if (/^0[0-7]+$/.test(part)) {
      val = Number.parseInt(part, 8);
    } else if (/^\d+$/.test(part)) {
      val = Number.parseInt(part, 10);
    } else {
      return null;
    }
    if (!Number.isSafeInteger(val) || val < 0) return null;
    nums.push(val);
  }

  if (nums.length === 1) {
    const n = nums[0]!;
    if (n > 0xffffffff) return null;
    return n >>> 0;
  }
  if (nums.length === 2) {
    const [a, b] = nums as [number, number];
    if (a > 0xff || b > 0xffffff) return null;
    return ((a << 24) | b) >>> 0;
  }
  if (nums.length === 3) {
    const [a, b, c] = nums as [number, number, number];
    if (a > 0xff || b > 0xff || c > 0xffff) return null;
    return ((a << 24) | (b << 16) | c) >>> 0;
  }
  const [a, b, c, d] = nums as [number, number, number, number];
  if (a > 0xff || b > 0xff || c > 0xff || d > 0xff) return null;
  return (((a << 24) | (b << 16) | (c << 8) | d) >>> 0);
}

export function classifyIPv4(ip: number): string | null {
  const a = (ip >>> 24) & 0xff;
  const b = (ip >>> 16) & 0xff;
  const c = (ip >>> 8) & 0xff;

  if (a === 0) return 'ipv4-this-network (0.0.0.0/8)';
  if (a === 10) return 'ipv4-private-rfc1918 (10.0.0.0/8)';
  if (a === 100 && b >= 64 && b <= 127) return 'ipv4-cgnat (100.64.0.0/10)';
  if (a === 127) return 'ipv4-loopback (127.0.0.0/8)';
  if (a === 169 && b === 254) return 'ipv4-link-local-or-cloud-metadata (169.254.0.0/16)';
  if (a === 172 && b >= 16 && b <= 31) return 'ipv4-private-rfc1918 (172.16.0.0/12)';
  if (a === 192 && b === 0 && c === 0) return 'ipv4-ietf-protocol (192.0.0.0/24)';
  if (a === 192 && b === 0 && c === 2) return 'ipv4-test-net (192.0.2.0/24)';
  if (a === 192 && b === 168) return 'ipv4-private-rfc1918 (192.168.0.0/16)';
  if (a === 198 && (b === 18 || b === 19)) return 'ipv4-benchmark (198.18.0.0/15)';
  if (a === 198 && b === 51 && c === 100) return 'ipv4-test-net (198.51.100.0/24)';
  if (a === 203 && b === 0 && c === 113) return 'ipv4-test-net (203.0.113.0/24)';
  if (a >= 224) return 'ipv4-multicast-or-reserved (224.0.0.0/4+)';
  return null;
}

export interface ParsedIPv6 {
  groups: [number, number, number, number, number, number, number, number];
  zoneId?: string;
}

/**
 * Parse any IPv6 literal (bracketed or unbracketed, compressed ::, hex groups,
 * embedded dotted-quad IPv4, and %zone / %25zone identifiers) into 8x16-bit numeric groups.
 */
export function parseIPv6(rawHost: string): ParsedIPv6 | null {
  let host = rawHost.trim();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  if (!host.includes(':')) return null;

  let zoneId: string | undefined;
  const pct25Idx = host.toLowerCase().indexOf('%25');
  const pctIdx = host.indexOf('%');
  if (pct25Idx !== -1) {
    zoneId = host.slice(pct25Idx + 3);
    host = host.slice(0, pct25Idx);
  } else if (pctIdx !== -1) {
    zoneId = host.slice(pctIdx + 1);
    host = host.slice(0, pctIdx);
  }

  // Handle embedded dotted-quad IPv4 tail (e.g. ::ffff:127.0.0.1 or 64:ff9b::169.254.169.254 or ::127.0.0.1)
  let embeddedLow: [number, number] | null = null;
  const lastColon = host.lastIndexOf(':');
  const tail = host.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIPv4(tail);
    if (v4 === null) return null;
    embeddedLow = [(v4 >>> 16) & 0xffff, v4 & 0xffff];
    const beforeLastColon = host.slice(0, lastColon);
    if (beforeLastColon.endsWith(':')) {
      // Original had `::` right before the IPv4 literal (e.g. `64:ff9b::169.254.169.254` or `::127.0.0.1`)
      host = `${beforeLastColon}:`;
    } else {
      host = beforeLastColon;
    }
  }

  const targetGroups = embeddedLow ? 6 : 8;
  const doubleColonParts = host.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSegmentList = (seg: string): number[] | null => {
    if (!seg) return [];
    const items = seg.split(':');
    const out: number[] = [];
    for (const it of items) {
      if (!/^[0-9a-f]{1,4}$/i.test(it)) return null;
      out.push(Number.parseInt(it, 16));
    }
    return out;
  };

  let groups: number[];
  if (doubleColonParts.length === 2) {
    const left = parseSegmentList(doubleColonParts[0]!);
    const right = parseSegmentList(doubleColonParts[1]!);
    if (!left || !right) return null;
    const missing = targetGroups - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const parsed = parseSegmentList(doubleColonParts[0]!);
    if (!parsed || parsed.length !== targetGroups) return null;
    groups = parsed;
  }

  if (embeddedLow) {
    groups.push(embeddedLow[0], embeddedLow[1]);
  }

  if (groups.length !== 8) return null;
  return {
    groups: groups as [number, number, number, number, number, number, number, number],
    zoneId,
  };
}

export function classifyIPv6(parsed: ParsedIPv6): string | null {
  const [g0, g1, g2, g3, g4, g5, g6, g7] = parsed.groups;

  if (parsed.zoneId !== undefined) {
    return `ipv6-zone-scoped (%${parsed.zoneId || 'zone'})`;
  }

  // ::/128 (unspecified)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 0) {
    return 'ipv6-unspecified (::/128)';
  }

  // ::1/128 (loopback)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 1) {
    return 'ipv6-loopback (::1/128)';
  }

  // ::ffff:0:0/96 (IPv4-mapped IPv6, including WHATWG hex canonicalized ::ffff:7f00:1 / ::ffff:a9fe:a9fe)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    const embeddedV4 = (((g6 << 16) | g7) >>> 0);
    const v4Class = classifyIPv4(embeddedV4);
    if (v4Class) {
      return `ipv4-mapped-ipv6 -> ${v4Class}`;
    }
    return 'ipv4-mapped-ipv6 (::ffff:0:0/96)';
  }

  // ::ffff:0:0:0/96 (IPv4-translated)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) {
    return 'ipv4-translated-ipv6 (::ffff:0:0:0/96)';
  }

  // ::/96 (deprecated IPv4-compatible IPv6)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return 'ipv4-compatible-ipv6 (::/96)';
  }

  // 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64 prefixes)
  if (g0 === 0x0064 && g1 === 0xff9b) {
    return 'ipv6-nat64 (64:ff9b::/96)';
  }

  // 2002::/16 (6to4 tunneling)
  if (g0 === 0x2002) {
    return 'ipv6-6to4-tunnel (2002::/16)';
  }

  // 2001:0000::/32 (Teredo tunneling)
  if (g0 === 0x2001 && g1 === 0x0000) {
    return 'ipv6-teredo-tunnel (2001::/32)';
  }

  // fc00::/7 (Unique Local Addresses)
  if ((g0 & 0xfe00) === 0xfc00) {
    return 'ipv6-unique-local (fc00::/7)';
  }

  // fe80::/10 (Link-Local)
  if ((g0 & 0xffc0) === 0xfe80) {
    return 'ipv6-link-local (fe80::/10)';
  }

  // fec0::/10 (Deprecated Site-Local)
  if ((g0 & 0xffc0) === 0xfec0) {
    return 'ipv6-site-local (fec0::/10)';
  }

  // ff00::/8 (Multicast)
  if ((g0 & 0xff00) === 0xff00) {
    return 'ipv6-multicast (ff00::/8)';
  }

  return null;
}

export interface ParsedUrlCandidate {
  raw: string;
  scheme: string;
  host: string;
  zoneId?: string;
}

/**
 * Extracts scheme + host even when Node's WHATWG URL rejects unescaped IPv6 zone IDs
 * such as `http://[fe80::1%eth0]/latest`.
 */
export function parseUrlCandidate(rawUrl: string): ParsedUrlCandidate | null {
  const cleaned = rawUrl.replace(/[.,;:!?)'"]+$/, '');
  const schemeMatch = /^([a-z][a-z0-9+.-]{1,15}):\/\//i.exec(cleaned);
  if (!schemeMatch) return null;
  const scheme = schemeMatch[1]!.toLowerCase();

  // First try explicit bracketed IPv6 extraction so `%eth0` never slips through a URL parser throw.
  const bracketMatch = /^[a-z][a-z0-9+.-]{1,15}:\/\/(?:[^/@\s]+@)?(\[[^\]]+\])(?::\d+)?(?:[/?#]|$)/i.exec(
    cleaned
  );
  if (bracketMatch) {
    const bracketHost = bracketMatch[1]!;
    const pct = bracketHost.indexOf('%');
    return {
      raw: cleaned,
      scheme,
      host: bracketHost.toLowerCase(),
      zoneId: pct !== -1 ? bracketHost.slice(pct + 1, -1) : undefined,
    };
  }

  try {
    const parsed = new URL(cleaned);
    return {
      raw: cleaned,
      scheme: parsed.protocol.replace(/:$/, '').toLowerCase(),
      host: parsed.hostname.toLowerCase(),
    };
  } catch {
    // Fallback authority extraction for malformed/tricky host strings
    const authMatch = /^[a-z][a-z0-9+.-]{1,15}:\/\/(?:[^/@\s]+@)?([^/:?#\s]+)/i.exec(cleaned);
    if (!authMatch) return null;
    return {
      raw: cleaned,
      scheme,
      host: authMatch[1]!.toLowerCase(),
    };
  }
}

export function extractUrlsFromString(input: string): ParsedUrlCandidate[] {
  const out: ParsedUrlCandidate[] = [];
  URL_CANDIDATE_REGEX.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = URL_CANDIDATE_REGEX.exec(input)) !== null) {
    const candidate = parseUrlCandidate(m[0]);
    if (candidate) out.push(candidate);
  }
  return out;
}

export function isDomainAllowed(host: string, allowedDomains: readonly string[]): boolean {
  const normHost = host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  for (const rawRule of allowedDomains) {
    const rule = rawRule.trim().toLowerCase().replace(/\.+$/, '');
    if (!rule) continue;
    if (rule === '*') return true;
    if (rule.startsWith('*.')) {
      const suffix = rule.slice(2);
      if (normHost === suffix || normHost.endsWith(`.${suffix}`)) return true;
    } else if (rule.startsWith('.')) {
      const suffix = rule.slice(1);
      if (normHost === suffix || normHost.endsWith(`.${suffix}`)) return true;
    } else if (normHost === rule) {
      return true;
    }
  }
  return false;
}

export function checkHostForSsrf(rawHost: string): string | null {
  const host = rawHost.trim().toLowerCase().replace(/\.+$/, '');
  const unbracketed = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;

  if (
    BLOCKED_LOCAL_HOSTNAMES.has(unbracketed) ||
    unbracketed.endsWith('.localhost') ||
    unbracketed.endsWith('.local') ||
    unbracketed.endsWith('.internal')
  ) {
    return `blocked-internal-hostname (${unbracketed})`;
  }

  // Check IPv6 first (handles bracketed, compressed, hex IPv4-mapped, NAT64, 6to4, fe80%zone, etc.)
  const v6 = parseIPv6(host);
  if (v6) {
    return classifyIPv6(v6);
  }

  // Check numeric IPv4 (handles dotted-quad, short 127.1, octal 0177.0.0.1, hex 0x7f000001, decimal 2130706433)
  const v4 = parseIPv4(unbracketed);
  if (v4 !== null) {
    return classifyIPv4(v4);
  }

  return null;
}

function collectStrings(value: unknown, out: string[]): void {
  if (typeof value === 'string') {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
    return;
  }
  if (value && typeof value === 'object') {
    for (const v of Object.values(value as Record<string, unknown>)) {
      collectStrings(v, out);
    }
  }
}

export function inspectArgumentsForNetwork(
  args: unknown,
  policy: GuardNetworkPolicy = {}
): NetworkViolation | null {
  if (policy.enabled === false) return null;

  const blockAllOutbound = policy.blockAllOutbound === true;
  const blockPrivateIps = policy.blockPrivateIps !== false;
  const blockNonHttp = policy.blockNonHttp !== false;
  const allowedDomains = (policy.allowedDomains ?? []).filter((d) => d.trim().length > 0);

  const strings: string[] = [];
  collectStrings(args, strings);

  for (const text of strings) {
    const urls = extractUrlsFromString(text);
    for (const u of urls) {
      if (u.scheme !== 'http' && u.scheme !== 'https') {
        if (blockNonHttp && ['gopher', 'dict', 'ftp', 'ldap', 'ldaps', 'file', 'tftp'].includes(u.scheme)) {
          return {
            rule: 'SSRF_DISALLOWED_SCHEME',
            url: u.raw,
            host: u.host,
            reason: `Outbound URL scheme "${u.scheme}://" is blocked by network sandbox`,
          };
        }
        continue;
      }

      if (blockAllOutbound) {
        return {
          rule: 'OUTBOUND_BLOCKED_ZERO_TRUST',
          url: u.raw,
          host: u.host,
          reason: `All outbound network access is disabled by policy (blockAllOutbound=true); blocked "${u.raw}"`,
        };
      }

      if (blockPrivateIps) {
        if (u.zoneId !== undefined) {
          return {
            rule: 'SSRF_IPV6_ZONE',
            url: u.raw,
            host: u.host,
            reason: `Blocked SSRF target "${u.host}" (IPv6 zone-scoped address %${u.zoneId})`,
          };
        }
        const ssrfReason = checkHostForSsrf(u.host);
        if (ssrfReason) {
          return {
            rule: 'SSRF_PRIVATE_OR_IPV6',
            url: u.raw,
            host: u.host,
            reason: `Blocked SSRF target "${u.host}" (${ssrfReason})`,
          };
        }
      }

      if (allowedDomains.length > 0 && !isDomainAllowed(u.host, allowedDomains)) {
        return {
          rule: 'DOMAIN_NOT_ALLOWLISTED',
          url: u.raw,
          host: u.host,
          reason: `Outbound domain "${u.host}" is not in allowedDomains (${allowedDomains.join(', ')})`,
        };
      }
    }
  }

  return null;
}
