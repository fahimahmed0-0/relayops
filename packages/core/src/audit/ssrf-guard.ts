import dns from 'node:dns/promises';
import net from 'node:net';

export class SsrfBlockedError extends Error {
  readonly code = 'ERR_SSRF_BLOCKED';

  constructor(message: string) {
    super(message);
    this.name = 'SsrfBlockedError';
  }
}

export interface DnsRecord {
  address: string;
  family: number;
}

export interface SafeFetchOptions {
  fetchImpl?: typeof fetch;
  lookupImpl?: (hostname: string) => Promise<DnsRecord[]>;
  headers?: Record<string, string>;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  allowHttpForTest?: boolean;
}

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BYTES = 512 * 1024;
const DEFAULT_MAX_REDIRECTS = 3;

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata',
]);

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts as [number, number, number, number];

  if (a === 0) return true; // 0.0.0.0/8 ("this network")
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud IMDS
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF protocol / TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast + reserved

  return false;
}

function parseMappedIpv4Tail(cleanIpv6: string): string | null {
  if (!cleanIpv6.startsWith('::ffff:')) return null;
  const tail = cleanIpv6.slice('::ffff:'.length);
  if (net.isIPv4(tail)) return tail;
  const hexParts = tail.split(':');
  if (hexParts.length === 2) {
    const hi = Number.parseInt(hexParts[0]!, 16);
    const lo = Number.parseInt(hexParts[1]!, 16);
    if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
      return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    }
  }
  return null;
}

export function isPrivateOrReservedIp(rawIp: string): boolean {
  const clean = rawIp.trim().replace(/^\[|\]$/g, '').split('%')[0]!.toLowerCase();
  const kind = net.isIP(clean);
  if (kind === 4) {
    return isBlockedIpv4(clean);
  }
  if (kind === 6) {
    if (clean === '::' || clean === '::1') return true;
    const mappedV4 = parseMappedIpv4Tail(clean);
    if (mappedV4) return isBlockedIpv4(mappedV4);
    // Unique local fc00::/7 (fc.. or fd..), link-local fe80::/10, multicast ff00::/8
    if (/^(?:fc|fd|ff)/.test(clean)) return true;
    if (/^fe[89ab]/.test(clean)) return true;
    return false;
  }
  return true;
}

async function defaultDnsLookup(hostname: string): Promise<DnsRecord[]> {
  return dns.lookup(hostname, { all: true, verbatim: true });
}

export async function assertSafeExternalUrl(
  rawUrl: string,
  options: Pick<SafeFetchOptions, 'lookupImpl' | 'allowHttpForTest'> = {},
): Promise<URL> {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new SsrfBlockedError('Target URL is empty.');
  }
  const withDefaultScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(withDefaultScheme);
  } catch {
    throw new SsrfBlockedError('Malformed target URL.');
  }

  const allowHttp = Boolean(options.allowHttpForTest && process.env.VERCEL !== '1');
  const allowedProtocols = allowHttp ? ['https:', 'http:'] : ['https:'];
  if (!allowedProtocols.includes(parsed.protocol)) {
    throw new SsrfBlockedError(
      `Unsupported protocol "${parsed.protocol}" — only HTTPS external URLs are permitted.`,
    );
  }

  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError('Embedded URL credentials are not permitted.');
  }

  if (parsed.port && !['443', ...(allowHttp ? ['80'] : [])].includes(parsed.port)) {
    throw new SsrfBlockedError(`Non-standard port ":${parsed.port}" is blocked by SSRF policy.`);
  }

  const cleanHost = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (
    !cleanHost ||
    BLOCKED_HOSTNAMES.has(cleanHost) ||
    cleanHost.endsWith('.local') ||
    cleanHost.endsWith('.internal') ||
    cleanHost.endsWith('.localhost')
  ) {
    throw new SsrfBlockedError(`Internal hostname "${cleanHost}" is blocked by SSRF policy.`);
  }

  if (net.isIP(cleanHost) !== 0) {
    if (isPrivateOrReservedIp(cleanHost)) {
      throw new SsrfBlockedError(`Direct IP "${cleanHost}" falls inside a private or reserved CIDR.`);
    }
    return parsed;
  }

  const lookup = options.lookupImpl ?? defaultDnsLookup;
  let resolved: DnsRecord[];
  try {
    resolved = await lookup(cleanHost);
  } catch {
    throw new SsrfBlockedError(`DNS lookup failed for host "${cleanHost}".`);
  }

  if (!resolved || resolved.length === 0) {
    throw new SsrfBlockedError(`No DNS A/AAAA records resolved for "${cleanHost}".`);
  }

  for (const record of resolved) {
    if (isPrivateOrReservedIp(record.address)) {
      throw new SsrfBlockedError(
        `DNS resolution for "${cleanHost}" pointed to private/reserved IP (${record.address}).`,
      );
    }
  }

  return parsed;
}

async function readBoundedText(res: Response, maxBytes: number): Promise<{
  text: string;
  byteLength: number;
  truncated: boolean;
}> {
  if (!res.body) {
    const raw = await res.text();
    const buf = Buffer.from(raw, 'utf8');
    if (buf.byteLength <= maxBytes) {
      return { text: raw, byteLength: buf.byteLength, truncated: false };
    }
    return {
      text: buf.subarray(0, maxBytes).toString('utf8'),
      byteLength: buf.byteLength,
      truncated: true,
    };
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;

    if (total + value.byteLength > maxBytes) {
      const remaining = maxBytes - total;
      if (remaining > 0) {
        chunks.push(value.subarray(0, remaining));
        total += remaining;
      }
      truncated = true;
      await reader.cancel().catch(() => {});
      break;
    }

    chunks.push(value);
    total += value.byteLength;
  }

  return {
    text: Buffer.concat(chunks).toString('utf8'),
    byteLength: total,
    truncated,
  };
}

export async function safeExternalFetch(
  rawUrl: string,
  options: SafeFetchOptions = {},
): Promise<{
  finalUrl: string;
  status: number;
  headers: Headers;
  text: string;
  byteLength: number;
  truncated: boolean;
  redirectCount: number;
}> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxRedirects = options.maxRedirects ?? DEFAULT_MAX_REDIRECTS;

  let currentUrl = (await assertSafeExternalUrl(rawUrl, options)).toString();
  let redirectCount = 0;

  while (true) {
    const res = await fetchImpl(currentUrl, {
      method: 'GET',
      redirect: 'manual',
      headers: {
        'User-Agent': 'RelayOps-SecurityProber/1.0',
        ...options.headers,
      },
      signal: AbortSignal.timeout(timeoutMs),
    });

    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const location = res.headers.get('location');
      if (!location) {
        throw new SsrfBlockedError(`Redirect (${res.status}) missing Location header.`);
      }
      if (redirectCount >= maxRedirects) {
        throw new SsrfBlockedError(`Exceeded maximum redirect hops (${maxRedirects}).`);
      }
      const nextUrl = new URL(location, currentUrl).toString();
      currentUrl = (await assertSafeExternalUrl(nextUrl, options)).toString();
      redirectCount += 1;
      continue;
    }

    const body = await readBoundedText(res, maxBytes);
    return {
      finalUrl: currentUrl,
      status: res.status,
      headers: res.headers,
      text: body.text,
      byteLength: body.byteLength,
      truncated: body.truncated,
      redirectCount,
    };
  }
}
