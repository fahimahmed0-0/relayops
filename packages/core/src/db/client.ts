import path from 'node:path';
import fs from 'node:fs';
import { PGlite } from '@electric-sql/pglite';
import { drizzle as drizzlePglite, type PgliteDatabase } from 'drizzle-orm/pglite';
import { Pool as NeonPool } from '@neondatabase/serverless';
import { drizzle as drizzleNeon } from 'drizzle-orm/neon-serverless';
import { Pool as PgPool } from 'pg';
import { drizzle as drizzlePg } from 'drizzle-orm/node-postgres';
import * as schema from './schema';
import { ensureSchema } from './bootstrap';

export type RelayDb = PgliteDatabase<typeof schema>;
export type RelayTx = Parameters<Parameters<RelayDb['transaction']>[0]>[0];
export type DbEngine = 'neon' | 'supabase' | 'postgres' | 'pglite';

interface CachedConnection {
  db: RelayDb;
  engine: DbEngine;
  ready: Promise<void>;
  close: () => Promise<void>;
}

declare global {
  var __relayopsConn: CachedConnection | undefined;
}

export interface CreateDbOptions {
  databaseUrl?: string;
  pgliteDir?: string;
  inMemory?: boolean;
}

function resolvePgliteDataDir(customDir?: string): string {
  if (customDir) return customDir;
  return path.resolve(process.cwd(), '.pglite', 'relayops');
}

function resolveRemoteDatabaseUrl(explicit?: string): string {
  if (explicit !== undefined) return explicit;
  const direct =
    process.env.DATABASE_URL?.trim() ||
    process.env.POSTGRES_URL?.trim() ||
    process.env.POSTGRES_PRISMA_URL?.trim() ||
    process.env.POSTGRES_URL_NON_POOLING?.trim();
  if (direct) return direct;

  // Support custom Vercel Marketplace prefixes (e.g., SUPABASE_POSTGRES_URL)
  for (const [key, val] of Object.entries(process.env)) {
    if (
      /^(?:.+_)?(?:POSTGRES_URL|POSTGRES_PRISMA_URL|POSTGRES_URL_NON_POOLING|DATABASE_URL)$/i.test(
        key,
      ) &&
      val &&
      /^postgres(?:ql)?:\/\//i.test(val.trim())
    ) {
      return val.trim();
    }
  }
  return '';
}

function detectRemoteEngine(databaseUrl: string): Exclude<DbEngine, 'pglite'> {
  try {
    const host = new URL(databaseUrl).hostname.toLowerCase();
    if (host.endsWith('.neon.tech') || host.includes('.neon.')) return 'neon';
    if (host.includes('supabase.co') || host.includes('supabase.com')) return 'supabase';
  } catch {
    // Fallback to string check on unusual connection strings
    if (databaseUrl.includes('neon.tech')) return 'neon';
    if (databaseUrl.includes('supabase')) return 'supabase';
  }
  return 'postgres';
}

function normalizePgSslConnection(rawUrl: string): {
  connectionString: string;
  ssl?: { rejectUnauthorized: false };
} {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    if (host === 'localhost' || host === '127.0.0.1' || host === '::1') {
      return { connectionString: rawUrl };
    }
    // Strip sslmode / Vercel-Supabase query hints so pg@8 TLS honors rejectUnauthorized: false cleanly for pooler certs
    parsed.searchParams.delete('sslmode');
    parsed.searchParams.delete('supa');
    return {
      connectionString: parsed.toString(),
      ssl: { rejectUnauthorized: false },
    };
  } catch {
    return { connectionString: rawUrl, ssl: { rejectUnauthorized: false } };
  }
}

export async function createIsolatedTestDb(): Promise<{
  db: RelayDb;
  engine: DbEngine;
  close: () => Promise<void>;
}> {
  const client = new PGlite();
  const db = drizzlePglite(client, { schema });
  await ensureSchema(db);
  return {
    db,
    engine: 'pglite',
    close: async () => {
      await client.close();
    },
  };
}

export function initConnection(options: CreateDbOptions = {}): CachedConnection {
  const databaseUrl = resolveRemoteDatabaseUrl(options.databaseUrl);
  const isVercel = process.env.VERCEL === '1';

  if (isVercel && !databaseUrl) {
    throw new Error(
      'RelayOps Configuration Error: DATABASE_URL is required in Vercel production — attach Supabase or Neon Postgres (serverless instances do not share ephemeral PGlite storage).',
    );
  }

  if (databaseUrl) {
    const engine = detectRemoteEngine(databaseUrl);
    if (engine === 'neon') {
      const pool = new NeonPool({ connectionString: databaseUrl });
      const db = drizzleNeon(pool, { schema }) as unknown as RelayDb;
      const ready =
        process.env.AUTO_BOOTSTRAP_SCHEMA === 'false' ? Promise.resolve() : ensureSchema(db);
      return {
        db,
        engine,
        ready,
        close: async () => {
          await pool.end();
        },
      };
    }

    const pgCfg = normalizePgSslConnection(databaseUrl);
    const pool = new PgPool({
      connectionString: pgCfg.connectionString,
      ssl: pgCfg.ssl,
      max: 5,
      idleTimeoutMillis: 20_000,
      connectionTimeoutMillis: 10_000,
    });
    const db = drizzlePg(pool, { schema }) as unknown as RelayDb;
    const ready =
      process.env.AUTO_BOOTSTRAP_SCHEMA === 'false' ? Promise.resolve() : ensureSchema(db);
    return {
      db,
      engine,
      ready,
      close: async () => {
        await pool.end();
      },
    };
  }

  const useMemory = options.inMemory ?? process.env.NODE_ENV === 'test';
  let client: PGlite;
  if (useMemory) {
    client = new PGlite();
  } else {
    const dir = resolvePgliteDataDir(options.pgliteDir);
    fs.mkdirSync(dir, { recursive: true });
    client = new PGlite(dir);
  }

  const db = drizzlePglite(client, { schema });
  const ready = ensureSchema(db);
  return {
    db,
    engine: 'pglite',
    ready,
    close: async () => {
      await client.close();
    },
  };
}

export async function getDb(): Promise<{ db: RelayDb; engine: DbEngine }> {
  if (!globalThis.__relayopsConn) {
    globalThis.__relayopsConn = initConnection();
  }
  try {
    await globalThis.__relayopsConn.ready;
  } catch (err) {
    const conn = globalThis.__relayopsConn;
    globalThis.__relayopsConn = undefined;
    await conn?.close().catch((closeErr) => {
      console.warn(
        'DB connection close after failed init:',
        closeErr instanceof Error ? closeErr.message : 'unknown error',
      );
    });
    throw err;
  }
  return {
    db: globalThis.__relayopsConn.db,
    engine: globalThis.__relayopsConn.engine,
  };
}
