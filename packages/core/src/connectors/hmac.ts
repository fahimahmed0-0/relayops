import crypto from 'node:crypto';

export function getWebhookSecret(): string {
  return process.env.WEBHOOK_HMAC_SECRET?.trim() || 'relayops_dev_hmac_secret_do_not_use_in_prod';
}

export function signWebhookPayload(
  secret: string,
  timestampSec: number,
  rawBody: string,
): string {
  const signedContent = `${timestampSec}.${rawBody}`;
  const sig = crypto.createHmac('sha256', secret).update(signedContent).digest('hex');
  return `t=${timestampSec},v1=${sig}`;
}

export function verifyWebhookSignature(params: {
  secret: string;
  signatureHeader: string | null;
  rawBody: string;
  nowMs?: number;
  toleranceSec?: number;
}): { valid: true; timestampSec: number } | { valid: false; reason: string } {
  const { secret, signatureHeader, rawBody } = params;
  const nowSec = Math.floor((params.nowMs ?? Date.now()) / 1000);
  const toleranceSec = params.toleranceSec ?? 300;

  if (!signatureHeader) {
    return { valid: false, reason: 'Missing X-RelayOps-Signature header' };
  }

  const parts = Object.fromEntries(
    signatureHeader
      .split(',')
      .map((kv) => kv.trim().split('='))
      .filter(([k, v]) => Boolean(k) && Boolean(v))
      .map(([k, v]) => [k, v]),
  );

  const timestampSec = Number(parts.t);
  const providedSig = parts.v1;

  if (!Number.isInteger(timestampSec) || !providedSig || !/^[0-9a-f]{64}$/i.test(providedSig)) {
    return { valid: false, reason: 'Malformed signature header format' };
  }

  if (Math.abs(nowSec - timestampSec) > toleranceSec) {
    return { valid: false, reason: 'Replay window expired (>300s skew)' };
  }

  const expectedHex = crypto
    .createHmac('sha256', secret)
    .update(`${timestampSec}.${rawBody}`)
    .digest('hex');

  const providedBuf = Buffer.from(providedSig, 'hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');

  if (providedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(providedBuf, expectedBuf)) {
    return { valid: false, reason: 'Invalid HMAC signature' };
  }

  return { valid: true, timestampSec };
}
