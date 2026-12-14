import { query } from '@bastion/database';
import { notFound } from '@bastion/shared';
import { assertProjectScope, assertSameOrg, type AuthContext } from './context.js';

/** Resolve the real tenant for an authorized license operation, including platform superusers. */
export async function licenseContext(ctx: AuthContext, id: string): Promise<AuthContext> {
  const { rows } = await query<{ organization_id: string; project_id: string }>(
    'SELECT organization_id, project_id FROM licenses WHERE id=$1',
    [id],
  );
  const license = rows[0];
  if (!license) throw notFound('License');
  assertSameOrg(ctx, license.organization_id);
  assertProjectScope(ctx, license.project_id);
  return { ...ctx, organizationId: license.organization_id };
}

/** Callers must enforce license:read or platform.licenses.read before loading this workspace. */
export async function readLicenseWorkspace(id: string, organizationId?: string) {
  const { rows } = await query(
    `SELECT l.*, p.name AS project_name, o.name AS organization_name,
      (SELECT count(*) FROM license_activations a WHERE a.license_id=l.id AND a.status='active')::int AS active_activations,
      (SELECT count(*) FROM license_validations v WHERE v.license_id=l.id)::int AS total_validations,
      (SELECT count(*) FROM license_security_events e WHERE e.license_id=l.id)::int AS total_security_events
     FROM licenses l JOIN projects p ON p.id=l.project_id JOIN organizations o ON o.id=l.organization_id
     WHERE l.id=$1 AND ($2::uuid IS NULL OR l.organization_id=$2)`,
    [id, organizationId ?? null],
  );
  if (!rows[0]) throw notFound('License');
  const [activations, validations, events, installations] = await Promise.all([
    query(
      `SELECT id, device_id, device_name, app_version, ip_prefix, status, activated_at, last_seen_at
      FROM license_activations WHERE license_id=$1 ORDER BY last_seen_at DESC`,
      [id],
    ),
    query(
      `SELECT id, server_fingerprint, domain, app_version, ip_prefix, verdict, reason, created_at
      FROM license_validations WHERE license_id=$1 ORDER BY created_at DESC LIMIT 100`,
      [id],
    ),
    query(
      `SELECT id, event_type, server_fingerprint, app_version, detail, created_at
      FROM license_security_events WHERE license_id=$1 ORDER BY created_at DESC LIMIT 250`,
      [id],
    ),
    query(
      `SELECT installation_id, server_fingerprint, status, created_at, revoked_at
      FROM recovery_installations WHERE license_id=$1 ORDER BY created_at DESC`,
      [id],
    ),
  ]);
  return {
    license: rows[0],
    activations: activations.rows,
    validations: validations.rows,
    events: events.rows,
    installations: installations.rows,
  };
}
