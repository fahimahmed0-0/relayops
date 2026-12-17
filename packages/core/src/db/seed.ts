import crypto from 'node:crypto';
import { eq, lt } from 'drizzle-orm';
import type { RelayDb } from './client';
import { auditLogs, runbooks, workspaces } from './schema';

function wsId(workspaceId: string, suffix: string): string {
  return `${workspaceId}:${suffix}`;
}

export async function seedWorkspace(
  db: RelayDb,
  workspaceId: string,
  label = 'sandbox',
): Promise<void> {
  await db.transaction(async (tx) => {
    const existing = await tx
      .select({ id: workspaces.id })
      .from(workspaces)
      .where(eq(workspaces.id, workspaceId))
      .limit(1);

    if (existing.length > 0) {
      await tx
        .update(workspaces)
        .set({ lastActiveAt: new Date() })
        .where(eq(workspaces.id, workspaceId));
      return;
    }

    await tx.insert(workspaces).values({
      id: workspaceId,
      label,
    });

    await tx.insert(runbooks).values([
      {
        id: wsId(workspaceId, 'rb_bundle_secrets'),
        workspaceId,
        slug: 'client-bundle-secret-exposure',
        title: 'Client JS Bundle Secret & Supabase Service-Role Guard',
        category: 'runtime_security',
        content:
          'Never embed sk-, ghp_, AKIA, or role=service_role JWTs into browser JS bundles or NEXT_PUBLIC_/VITE_ variables. Move server SDK calls behind Next.js Route Handlers and rotate leaked credentials.',
        policyRules: { blockClientServiceRoleJwt: true, allowPublishableAnonKey: true },
      },
      {
        id: wsId(workspaceId, 'rb_supply_chain'),
        workspaceId,
        slug: 'npm-slopsquatting-and-osv-cves',
        title: 'npm Slopsquatting & Google OSV.dev CVE Policy',
        category: 'supply_chain',
        content:
          'Verify all external package.json dependencies against registry.npmjs.org and api.osv.dev before deployment, skipping internal monorepo workspace packages cleanly.',
        policyRules: { failOn404ExternalPackage: true, batchOsvScan: true },
      },
      {
        id: wsId(workspaceId, 'rb_ast_patch_gate'),
        workspaceId,
        slug: 'zero-trust-ast-and-hitl-gate',
        title: 'Protected Path, Secret & TypeScript AST Patch Gate',
        category: 'patch_policy',
        content:
          'Reject automated edits touching .github/workflows/**, .env*, or lockfiles; enforce TypeScript AST 0-syntax errors and human approval prior to PR creation.',
        policyRules: { maxFiles: 3, maxChangedLines: 150, requireHitlBeforePr: true },
      },
    ]);

    await tx.insert(auditLogs).values({
      id: `aud_${crypto.randomUUID()}`,
      workspaceId,
      actor: 'system',
      action: 'WORKSPACE_SEEDED',
      detailJson: { label, runbooks: 3 },
    });
  });
}

export async function resetWorkspace(db: RelayDb, workspaceId: string): Promise<void> {
  await db.delete(workspaces).where(eq(workspaces.id, workspaceId));
  await seedWorkspace(db, workspaceId, 'sandbox');
}

export async function pruneStaleWorkspaces(db: RelayDb, maxAgeHours = 24): Promise<number> {
  const cutoff = new Date(Date.now() - maxAgeHours * 60 * 60 * 1000);
  const deleted = await db
    .delete(workspaces)
    .where(lt(workspaces.lastActiveAt, cutoff))
    .returning({ id: workspaces.id });
  return deleted.length;
}
