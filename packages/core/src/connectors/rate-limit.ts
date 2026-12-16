export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  resetAfterSec: number;
  backend: 'upstash' | 'memory';
}

interface Bucket {
  count: number;
  expiresAtMs: number;
}

declare global {
  var __relayopsRateBuckets: Map<string, Bucket> | undefined;
}

const memoryBuckets = (globalThis.__relayopsRateBuckets ??= new Map<string, Bucket>());

export async function checkRateLimit(params: {
  key: string;
  limit: number;
  windowSec: number;
}): Promise<RateLimitResult> {
  const upstashUrl = process.env.UPSTASH_REDIS_REST_URL?.trim();
  const upstashToken = process.env.UPSTASH_REDIS_REST_TOKEN?.trim();

  if (upstashUrl && upstashToken) {
    try {
      const res = await fetch(`${upstashUrl}/pipeline`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${upstashToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify([
          ['INCR', params.key],
          ['EXPIRE', params.key, params.windowSec, 'NX'],
          ['TTL', params.key],
        ]),
        signal: AbortSignal.timeout(3000),
      });

      if (res.ok) {
        const data = (await res.json()) as Array<{ result?: number }>;
        const count = Number(data[0]?.result ?? 1);
        const ttl = Math.max(1, Number(data[2]?.result ?? params.windowSec));
        return {
          allowed: count <= params.limit,
          remaining: Math.max(0, params.limit - count),
          resetAfterSec: ttl,
          backend: 'upstash',
        };
      }
    } catch {
      // Fall back to local memory limiter if Upstash is temporarily unreachable
    }
  }

  const now = Date.now();
  const existing = memoryBuckets.get(params.key);
  if (!existing || existing.expiresAtMs <= now) {
    memoryBuckets.set(params.key, {
      count: 1,
      expiresAtMs: now + params.windowSec * 1000,
    });
    return {
      allowed: true,
      remaining: Math.max(0, params.limit - 1),
      resetAfterSec: params.windowSec,
      backend: 'memory',
    };
  }

  existing.count += 1;
  const remaining = Math.max(0, params.limit - existing.count);
  const resetAfterSec = Math.max(1, Math.ceil((existing.expiresAtMs - now) / 1000));

  return {
    allowed: existing.count <= params.limit,
    remaining,
    resetAfterSec,
    backend: 'memory',
  };
}

export function resetMemoryRateLimits(): void {
  memoryBuckets.clear();
}
