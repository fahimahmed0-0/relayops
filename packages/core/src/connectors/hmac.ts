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

export function getGitHubWebhookSecret(): string {
  return process.env.GITHUB_WEBHOOK_SECRET?.trim() || getWebhookSecret();
}

export function signGitHubWebhookPayload(secret: string, rawBody: string): string {
  const sig = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  return `sha256=${sig}`;
}

export function verifyGitHubWebhookSignature(params: {
  secret: string;
  signatureHeader: string | null;
  rawBody: string;
}): { valid: true } | { valid: false; reason: string } {
  const { secret, signatureHeader, rawBody } = params;
  if (!signatureHeader) {
    return { valid: false, reason: 'Missing X-Hub-Signature-256 header' };
  }
  const match = /^sha256=([0-9a-f]{64})$/i.exec(signatureHeader.trim());
  if (!match) {
    return { valid: false, reason: 'Malformed X-Hub-Signature-256 format' };
  }
  const expectedHex = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  const providedBuf = Buffer.from(match[1]!, 'hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (providedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(providedBuf, expectedBuf)) {
    return { valid: false, reason: 'Invalid GitHub webhook HMAC signature' };
  }
  return { valid: true };
}
