import { query } from '@bastion/database';
import type { AuditAction } from '@bastion/shared';
import type { AuthContext } from './context.js';

/** Write an immutable audit entry, optionally in the caller's transaction. */
export async function writeAudit(
  ctx: Pick<AuthContext, 'organizationId' | 'userId' | 'actorLabel'>,
  action: AuditAction,
  summary: string,
  target?: { type: string; id: string },
  metadata?: Record<string, unknown>,
  execute: (sql: string, params: unknown[]) => Promise<unknown> = query,
): Promise<void> {
  await execute(
    `INSERT INTO audit_logs(organization_id, actor_user_id, actor_label, action, summary, target_type, target_id, metadata)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
    [
      ctx.organizationId,
      ctx.userId,
      ctx.actorLabel,
      action,
      summary,
      target?.type ?? null,
      target?.id ?? null,
      metadata ? JSON.stringify(metadata) : null,
    ],
  );
}

/** Best-effort audit for existing interactive operations. */
export async function audit(...args: Parameters<typeof writeAudit>): Promise<void> {
  try {
    await writeAudit(...args);
  } catch (err) {
    console.error('[audit] failed to write entry', args[1], err);
  }
}
