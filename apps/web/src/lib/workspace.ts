import crypto from 'node:crypto';
import { cookies } from 'next/headers';
import { getDb, seedWorkspace } from '@relayops/core';

const COOKIE_NAME = 'relayops_ws';

function getCookieSecret(): string {
  return process.env.SANDBOX_COOKIE_SECRET?.trim() || 'relayops_dev_cookie_secret_change_in_prod';
}

function signId(id: string): string {
  const sig = crypto.createHmac('sha256', getCookieSecret()).update(id).digest('hex').slice(0, 24);
  return `${id}.${sig}`;
}

function verifySignedId(raw: string | undefined): string | null {
  if (!raw) return null;
  const dot = raw.lastIndexOf('.');
  if (dot <= 0) return null;
  const id = raw.slice(0, dot);
  const sig = raw.slice(dot + 1);
  if (!/^ws_[a-zA-Z0-9_-]{6,40}$/.test(id)) return null;
  const expected = crypto
    .createHmac('sha256', getCookieSecret())
    .update(id)
    .digest('hex')
    .slice(0, 24);
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  return id;
}

export async function getOrCreateWorkspace(explicitHeader?: string | null): Promise<{
  workspaceId: string;
  cookieValue: string;
  isNew: boolean;
}> {
  const { db } = await getDb();

  if (explicitHeader && /^ws_[a-zA-Z0-9_-]{6,40}$/.test(explicitHeader)) {
    await seedWorkspace(db, explicitHeader);
    return {
      workspaceId: explicitHeader,
      cookieValue: signId(explicitHeader),
      isNew: false,
    };
  }

  const jar = await cookies();
  const existing = verifySignedId(jar.get(COOKIE_NAME)?.value);

  if (existing) {
    await seedWorkspace(db, existing);
    return {
      workspaceId: existing,
      cookieValue: signId(existing),
      isNew: false,
    };
  }

  const freshId = `ws_${crypto.randomUUID().slice(0, 12)}`;
  await seedWorkspace(db, freshId);
  return {
    workspaceId: freshId,
    cookieValue: signId(freshId),
    isNew: true,
  };
}

export function workspaceCookieHeader(cookieValue: string): string {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  return `${COOKIE_NAME}=${cookieValue}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400${secure}`;
}
