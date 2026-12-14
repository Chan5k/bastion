import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createHash, createHmac, generateKeyPairSync, randomUUID, sign, type KeyObject } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { closePool, decryptSecret, encryptSecret, getPool, migrateUp } from '@bastion/database';
import { loadPrivateKey, signLicenseToken } from '@bastion/licensing';
import type { LicenseClaims } from '@bastion/shared';
import { generateTotpCode } from './lib/mfa.js';
import { MINECRAFT_PRESETS, PRESETS, ProtectionConfig } from '@bastion/shared';

/**
 * Full-stack integration tests. These require a Postgres reachable via
 * DATABASE_URL. When none is available (e.g. a laptop without Docker) the suite
 * skips itself rather than failing — CI provisions Postgres and runs it for real.
 *
 * Coverage includes the security-critical guarantees from the spec:
 *   - Customer A cannot read Customer B's projects/builds/artifacts.
 *   - Revoked/expired licenses cannot activate.
 *   - Unauthorized API requests fail.
 */
async function dbAvailable(): Promise<boolean> {
  try {
    await getPool().query('SELECT 1');
    return true;
  } catch {
    return false;
  }
}

const hasDb = await dbAvailable();
const suite = hasDb ? describe : describe.skip;

suite('API integration (requires Postgres)', () => {
  let app: FastifyInstance;
  let aCookie: string;
  let bCookie: string;
  let aProjectId: string;
  const queuedFixtureBuilds: string[] = [];

  const cookieFrom = (res: { headers: Record<string, unknown> }): string => {
    const raw = res.headers['set-cookie'];
    const arr = Array.isArray(raw) ? raw : [raw];
    return (arr.find((c) => String(c).startsWith('session=')) as string)
      .split(';')[0]!
      .split('=')[1]!;
  };

  beforeAll(async () => {
    process.env.DATA_ENCRYPTION_KEY = Buffer.alloc(32, 3).toString('base64');
    // The whole suite drives the app through one IP via app.inject; disable the
    // per-IP rate limiter for tests (real clients are keyed per-org via X-Org-Id).
    process.env.BASTION_DISABLE_RATE_LIMIT = '1';
    await migrateUp();
    const { buildApp } = await import('./app.js');
    app = await buildApp();

    const aEmail = `a-${Date.now()}@t.dev`;
    const regA = await app.inject({
      method: 'POST',
      url: '/auth/register',
      payload: { email: aEmail, name: 'A', password: 'password-a-123', organizationName: 'Org A' },
    });
    aCookie = cookieFrom(regA);
    const aOrgId = regA.json().organizationId as string;
    // Issuing licenses is platform-admin-only; promote A to platform admin so the
    // license-lifecycle tests can create licenses (the flag is read per request).
    await getPool().query(`UPDATE users SET is_platform_admin = true WHERE email = $1`, [aEmail]);
    // Give this specific test org ample plan headroom (project limits etc.). Scope
    // the update to THIS org only — a blanket `UPDATE organizations SET plan` would
    // flip every account in the database (including real free accounts if the suite
    // is ever pointed at a shared DB).
    await getPool().query(`UPDATE organizations SET plan = 'enterprise' WHERE id = $1`, [aOrgId]);
    const regB = await app.inject({
      method: 'POST',
      url: '/auth/register',
      payload: {
        email: `b-${Date.now()}@t.dev`,
        name: 'B',
        password: 'password-b-123',
        organizationName: 'Org B',
      },
    });
    bCookie = cookieFrom(regB);
    await getPool().query(`UPDATE organizations SET plan = 'enterprise' WHERE id = $1`, [
      regB.json().organizationId as string,
    ]);

    const proj = await app.inject({
      method: 'POST',
      url: '/projects',
      cookies: { session: aCookie },
      payload: { name: `Proj-${Date.now()}`, packageName: 'com.a.app' },
    });
    aProjectId = proj.json().project.id;
  });

  afterAll(async () => {
    // These deliberately upload non-JAR bytes to exercise API allocation only.
    // Do not leave them for a real worker to claim after the test run.
    if (queuedFixtureBuilds.length) {
      await getPool().query('DELETE FROM builds WHERE id=ANY($1::uuid[])', [queuedFixtureBuilds]);
    }
    await app?.close();
    await closePool();
  });

  it('rejects unauthenticated requests', async () => {
    const res = await app.inject({ method: 'GET', url: '/projects' });
    expect(res.statusCode).toBe(401);
    expect(res.json().error.code).toBe('unauthenticated');
  });

  it("isolates tenants: B cannot read A's project", async () => {
    const ok = await app.inject({
      method: 'GET',
      url: `/projects/${aProjectId}`,
      cookies: { session: aCookie },
    });
    expect(ok.statusCode).toBe(200);

    const denied = await app.inject({
      method: 'GET',
      url: `/projects/${aProjectId}`,
      cookies: { session: bCookie },
    });
    expect(denied.statusCode).toBe(404); // 404, not 403 — existence hidden
  });

  it('confines project-scoped API keys to their assigned project', async () => {
    const other = await app.inject({
      method: 'POST',
      url: '/projects',
      cookies: { session: aCookie },
      payload: { name: `Key-Scope-${Date.now()}`, packageName: 'com.a.other' },
    });
    expect(other.statusCode).toBe(201);
    const otherProjectId = other.json().project.id as string;

    const createdKey = await app.inject({
      method: 'POST',
      url: '/apikeys',
      cookies: { session: aCookie },
      payload: {
        name: `project-key-${Date.now()}`,
        projectId: aProjectId,
        scopes: ['project:read', 'build:read'],
      },
    });
    expect(createdKey.statusCode).toBe(201);
    const authorization = `Bearer ${createdKey.json().secret as string}`;

    const list = await app.inject({ method: 'GET', url: '/projects', headers: { authorization } });
    expect(list.statusCode).toBe(200);
    expect(list.json().projects.map((p: { id: string }) => p.id)).toEqual([aProjectId]);

    const denied = await app.inject({
      method: 'GET',
      url: `/projects/${otherProjectId}`,
      headers: { authorization },
    });
    expect(denied.statusCode).toBe(404);

    const overview = await app.inject({
      method: 'GET',
      url: '/overview',
      headers: { authorization },
    });
    expect(overview.statusCode).toBe(200);
    expect(Number(overview.json().stats.projects)).toBe(1);
  });

  it('accepts jar and aar library uploads (and rejects unknown types)', async () => {
    for (const kind of ['jar', 'aar'] as const) {
      const res = await app.inject({
        method: 'POST',
        url: '/uploads',
        cookies: { session: aCookie },
        payload: { projectId: aProjectId, filename: `lib.${kind}`, sizeBytes: 512 },
      });
      expect(res.statusCode).toBe(201);
    }
    const bad = await app.inject({
      method: 'POST',
      url: '/uploads',
      cookies: { session: aCookie },
      payload: { projectId: aProjectId, filename: 'thing.exe', sizeBytes: 512 },
    });
    expect(bad.statusCode).toBe(422);
    expect(bad.json().error.code).toBe('unsupported_artifact');
  });

  it('runs the full team-invitation lifecycle: preview, accept, single-use, revoke', async () => {
    const inviteeEmail = `invitee-${Date.now()}@t.dev`;

    // Org A owner invites a new developer; dev mode returns the raw token.
    const invited = await app.inject({
      method: 'POST',
      url: '/team/invitations',
      cookies: { session: aCookie },
      payload: { email: inviteeEmail, role: 'developer' },
    });
    expect(invited.statusCode).toBe(201);
    const token = invited.json().devToken as string;
    expect(typeof token).toBe('string');

    // Public preview needs only the token.
    const preview = await app.inject({ method: 'GET', url: `/invitations/${token}` });
    expect(preview.statusCode).toBe(200);
    expect(preview.json().invitation.status).toBe('valid');
    expect(preview.json().invitation.role).toBe('developer');
    expect(preview.json().invitation.email).toBe(inviteeEmail);

    // The invitee creates their own account (their own org), then joins Org A.
    const invitee = await register(inviteeEmail, 'Invitee Personal Org');

    // A signed-in user whose email does NOT match the invite cannot accept it.
    const wrongUser = await register(`other-${Date.now()}@t.dev`, 'Other Org');
    const wrongAccept = await app.inject({
      method: 'POST',
      url: '/invitations/accept',
      cookies: { session: wrongUser.cookie },
      payload: { token },
    });
    expect(wrongAccept.statusCode).toBe(403);

    // An API key (no user) cannot accept an invitation.
    const key = await app.inject({
      method: 'POST',
      url: '/apikeys',
      cookies: { session: aCookie },
      payload: { name: `inv-key-${Date.now()}`, scopes: ['project:read'] },
    });
    const keyAccept = await app.inject({
      method: 'POST',
      url: '/invitations/accept',
      headers: { authorization: `Bearer ${key.json().secret as string}` },
      payload: { token },
    });
    expect(keyAccept.statusCode).toBe(401);

    // The correct user accepts and joins Org A as a developer.
    const accept = await app.inject({
      method: 'POST',
      url: '/invitations/accept',
      cookies: { session: invitee.cookie },
      payload: { token },
    });
    expect(accept.statusCode).toBe(200);
    expect(accept.json().role).toBe('developer');

    // They now appear on Org A's team and the invite is no longer pending.
    const team = await app.inject({ method: 'GET', url: '/team', cookies: { session: aCookie } });
    expect(team.json().members.map((m: { email: string }) => m.email)).toContain(inviteeEmail);
    expect(team.json().invitations.map((i: { email: string }) => i.email)).not.toContain(
      inviteeEmail,
    );

    // Acceptance is single-use.
    const reAccept = await app.inject({
      method: 'POST',
      url: '/invitations/accept',
      cookies: { session: invitee.cookie },
      payload: { token },
    });
    expect(reAccept.statusCode).toBe(409);

    // Revoke a still-pending invitation, after which it cannot be accepted.
    const revokeEmail = `revoke-${Date.now()}@t.dev`;
    const toRevoke = await app.inject({
      method: 'POST',
      url: '/team/invitations',
      cookies: { session: aCookie },
      payload: { email: revokeEmail, role: 'viewer' },
    });
    const revokeToken = toRevoke.json().devToken as string;
    const revoked = await app.inject({
      method: 'DELETE',
      url: `/team/invitations/${toRevoke.json().invitationId}`,
      cookies: { session: aCookie },
    });
    expect(revoked.statusCode).toBe(200);
    const revokedUser = await register(revokeEmail, 'Revoked Org');
    const acceptRevoked = await app.inject({
      method: 'POST',
      url: '/invitations/accept',
      cookies: { session: revokedUser.cookie },
      payload: { token: revokeToken },
    });
    expect(acceptRevoked.statusCode).toBe(404);
  });

  it('requires and verifies MFA before issuing a login session', async () => {
    const email = `mfa-${Date.now()}@t.dev`;
    const password = 'password-mfa-123';
    const registration = await app.inject({
      method: 'POST',
      url: '/auth/register',
      payload: { email, name: 'MFA User', password, organizationName: 'MFA Org' },
    });
    expect(registration.statusCode).toBe(201);
    const cookie = cookieFrom(registration);

    const setup = await app.inject({
      method: 'POST',
      url: '/auth/mfa/setup',
      cookies: { session: cookie },
    });
    expect(setup.statusCode).toBe(200);
    const secret = setup.json().secret as string;
    expect(setup.json().otpauthUri).toMatch(/^otpauth:\/\/totp\//);

    const confirm = await app.inject({
      method: 'POST',
      url: '/auth/mfa/confirm',
      cookies: { session: cookie },
      payload: { code: await generateTotpCode(secret) },
    });
    expect(confirm.statusCode).toBe(200);
    expect(confirm.json().recoveryCodes).toHaveLength(10);

    const firstStep = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email, password },
    });
    expect(firstStep.statusCode).toBe(200);
    expect(firstStep.json()).toEqual({ mfaRequired: true });
    expect(firstStep.headers['set-cookie']).toBeUndefined();

    const completed = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email, password, mfaCode: await generateTotpCode(secret) },
    });
    expect(completed.statusCode).toBe(200);
    expect(completed.json().userId).toBe(registration.json().userId);
    expect(completed.headers['set-cookie']).toBeDefined();
  });

  it('manages cross-organization license workspaces and clears nullable access rules', async () => {
    const foreignProject = await app.inject({ method: 'POST', url: '/projects', cookies: { session: bCookie }, payload: { name: `License-workspace-${Date.now()}`, packageName: 'com.b.workspace' } });
    expect(foreignProject.statusCode).toBe(201);
    const projectId = foreignProject.json().project.id as string;
    const created = await app.inject({ method: 'POST', url: `/projects/${projectId}/licenses`, cookies: { session: aCookie }, payload: { product: 'Workspace Plugin', expiresAt: '2030-01-01T00:00:00Z', maxActivations: 3, maxDevices: 4, allowedVersions: '2.*' } });
    expect(created.statusCode).toBe(201);
    const license = created.json().license;
    const activate = await app.inject({ method: 'POST', url: '/v1/license/activate', payload: { licenseKey: license.license_key, deviceId: 'workspace-device', appVersion: '2.0.0' } });
    expect(activate.statusCode, activate.body).toBe(200);
    for (const prefix of ['', '/admin']) {
      const workspace = await app.inject({ method: 'GET', url: `${prefix}/licenses/${license.id}/workspace`, cookies: { session: aCookie } });
      expect(workspace.statusCode).toBe(200);
      expect(workspace.json().license.organization_id).toBe(license.organization_id);
      expect(workspace.json().activations).toHaveLength(1);
    }
    const totals = await app.inject({ method: 'GET', url: `/licenses/summary?projectId=${projectId}`, cookies: { session: aCookie } });
    expect(totals.json().summary.activations).toBe(1);
    const reset = await app.inject({ method: 'POST', url: `/admin/licenses/${license.id}/reset_activation`, cookies: { session: aCookie } });
    expect(reset.statusCode).toBe(200);
    const enrollAgain = await app.inject({ method: 'POST', url: '/v1/license/activate', payload: { licenseKey: license.license_key, deviceId: 'workspace-device', appVersion: '2.0.0' } });
    expect(enrollAgain.statusCode, enrollAgain.body).toBe(200);
    const edited = await app.inject({ method: 'PATCH', url: `/licenses/${license.id}`, cookies: { session: aCookie }, payload: { name: 'Updated workspace' } });
    expect(edited.statusCode).toBe(200);
    expect(edited.json().license.max_activations).toBe(3);
    const cleared = await app.inject({ method: 'PATCH', url: `/licenses/${license.id}`, cookies: { session: aCookie }, payload: { expiresAt: null, maxActivations: null, maxDevices: null, allowedVersions: null } });
    expect(cleared.statusCode).toBe(200);
    expect(cleared.json().license).toMatchObject({ expires_at: null, max_activations: null, max_devices: null, allowed_versions: null });
    const bulk = await app.inject({ method: 'POST', url: '/licenses/bulk', cookies: { session: aCookie }, payload: { projectId, ids: [license.id], action: 'suspend' } });
    expect(bulk.statusCode).toBe(200); expect(bulk.json().affected).toBe(1);
    const ordinaryWrite = await app.inject({ method: 'PATCH', url: `/licenses/${license.id}`, cookies: { session: bCookie }, payload: { name: 'Denied' } });
    expect(ordinaryWrite.statusCode).toBe(403);
    const audit = await getPool().query('SELECT organization_id FROM audit_logs WHERE target_id=$1 AND action=$2', [license.id, 'license.updated']);
    expect(audit.rows.length).toBeGreaterThan(0);
    expect(audit.rows.every(row => row.organization_id === license.organization_id)).toBe(true);
    const removed = await app.inject({ method: 'DELETE', url: `/licenses/${license.id}`, cookies: { session: aCookie } });
    expect(removed.statusCode).toBe(200);
  });

  it('enforces license lifecycle: revoked license cannot activate', async () => {
    const key = `TEST-${Date.now()}`;
    // Create a license directly (the org creator is an owner, who may assign
    // licenses; creating/assigning requires the admin-only license:assign perm).
    const created = await app.inject({
      method: 'POST',
      url: `/projects/${aProjectId}/licenses`,
      cookies: { session: aCookie },
      payload: { type: 'subscription', product: 'com.a.app', expiresAt: null },
    });
    expect(created.statusCode).toBe(201);
    const licenseId = created.json().license.id;
    const licenseKey = created.json().license.license_key;

    // Activation works while active.
    const act = await app.inject({
      method: 'POST',
      url: '/v1/license/activate',
      payload: { licenseKey, deviceId: 'device-xyz' },
    });
    expect(act.statusCode).toBe(200);
    expect(typeof act.json().token).toBe('string');

    // Revoke, then activation must fail.
    await app.inject({
      method: 'POST',
      url: `/licenses/${licenseId}/revoke`,
      cookies: { session: aCookie },
    });
    const denied = await app.inject({
      method: 'POST',
      url: '/v1/license/activate',
      payload: { licenseKey, deviceId: 'device-new' },
    });
    expect(denied.statusCode).toBe(403);
    expect(denied.json().error.code).toBe('license_revoked');
    void key;
  });

  it('requires proof-of-possession for license verification', async () => {
    const created = await app.inject({
      method: 'POST',
      url: `/projects/${aProjectId}/licenses`,
      cookies: { session: aCookie },
      payload: { type: 'subscription', product: 'com.a.secure', expiresAt: null },
    });
    expect(created.statusCode).toBe(201);
    const licenseKey = created.json().license.license_key as string;
    const activation = await app.inject({
      method: 'POST',
      url: '/v1/license/activate',
      payload: { licenseKey, deviceId: 'device-secure', appVersion: '1.0.0' },
    });
    expect(activation.statusCode).toBe(200);
    const token = activation.json().token as string;

    const unsigned = await app.inject({
      method: 'POST',
      url: '/v1/license/verify',
      payload: { licenseKey, serverFingerprint: 'device-secure', appVersion: '1.0.0' },
    });
    expect(unsigned.statusCode).toBe(422);

    const timestamp = Math.floor(Date.now() / 1000);
    const signatureKey = Buffer.from(token.slice(token.indexOf('.') + 1), 'base64url');
    const requestSignature = createHmac('sha256', signatureKey)
      .update(`${timestamp}\nverification\ndevice-secure\n1.0.0`)
      .digest('base64url');
    const verified = await app.inject({
      method: 'POST',
      url: '/v1/license/verify',
      payload: {
        licenseKey,
        serverFingerprint: 'device-secure',
        appVersion: '1.0.0',
        token,
        timestamp,
        requestSignature,
      },
    });
    expect(verified.statusCode).toBe(200);
  });

  it('releases a build key only for a signed, active loader entitlement', async () => {
    const created = await app.inject({
      method: 'POST', url: `/projects/${aProjectId}/licenses`,
      cookies: { session: aCookie },
      payload: { type: 'subscription', product: 'com.a.remote-loader', expiresAt: null },
    });
    expect(created.statusCode).toBe(201);
    const licenseId = created.json().license.id as string;
    const licenseKey = created.json().license.license_key as string;
    const activated = await app.inject({
      method: 'POST', url: '/v1/license/activate',
      payload: { licenseKey, deviceId: 'remote-loader-test' },
    });
    expect(activated.statusCode).toBe(200);
    const activationToken = activated.json().token as string;
    const claims = JSON.parse(Buffer.from(activationToken.split('.')[0]!, 'base64url')
      .toString('utf8')) as LicenseClaims;
    const buildId = randomUUID();
    const license = (await getPool().query<{ organization_id: string }>(
      `SELECT organization_id FROM licenses WHERE id=$1`, [licenseId],
    )).rows[0]!;
    const signing = (await getPool().query<{ private_key_enc: string }>(
      `SELECT private_key_enc FROM signing_keys WHERE project_id=$1 AND key_id=$2`,
      [aProjectId, claims.kid],
    )).rows[0]!;
    const token = signLicenseToken({ ...claims, bid: buildId },
      loadPrivateKey(decryptSecret(signing.private_key_enc)));
    const key = Buffer.alloc(32, 19);
    await getPool().query(
      `INSERT INTO builds(id,organization_id,project_id,build_number,license_id,
        config_snapshot,status) VALUES ($1,$2,$3,
        (SELECT coalesce(max(build_number),0)+1 FROM builds WHERE project_id=$3),$4,'{}','succeeded')`,
      [buildId, license.organization_id, aProjectId, licenseId],
    );
    await getPool().query(
      `INSERT INTO wholejar_remote_keys(build_id,license_id,key_enc) VALUES ($1,$2,$3)`,
      [buildId, licenseId, encryptSecret(key.toString('base64'))],
    );
    const timestamp = Math.floor(Date.now() / 1000);
    const requestSignature = createHmac('sha256',
      Buffer.from(token.split('.')[1]!, 'base64url'))
      .update(`${timestamp}\nloader-key\nremote-loader-test\n`)
      .digest('base64url');
    const body = { token, serverFingerprint: 'remote-loader-test', timestamp, requestSignature };
    const allowed = await app.inject({ method: 'POST', url: '/v1/license/loader-key', payload: body });
    expect(allowed.statusCode).toBe(200);
    expect(allowed.rawPayload).toEqual(key);

    const forged = await app.inject({ method: 'POST', url: '/v1/license/loader-key',
      payload: { ...body, requestSignature: 'A'.repeat(43) } });
    expect(forged.statusCode).toBe(403);
    await app.inject({ method: 'POST', url: `/licenses/${licenseId}/revoke`,
      cookies: { session: aCookie } });
    const revoked = await app.inject({ method: 'POST', url: '/v1/license/loader-key', payload: body });
    expect(revoked.statusCode).toBe(403);
    await getPool().query(`DELETE FROM builds WHERE id=$1`, [buildId]);
  });

  it('rejects build inputs and licenses from a different project', async () => {
    const other = await app.inject({
      method: 'POST',
      url: '/projects',
      cookies: { session: aCookie },
      payload: { name: `Build-Scope-${Date.now()}`, packageName: 'com.a.buildscope' },
    });
    expect(other.statusCode).toBe(201);
    const otherProject = other.json().project as { id: string; default_profile_id: string };
    const org = await getPool().query<{ organization_id: string }>(
      `SELECT organization_id FROM projects WHERE id=$1`,
      [aProjectId],
    );
    const orgId = org.rows[0]!.organization_id;
    const uploadId = randomUUID();
    await getPool().query(
      `INSERT INTO uploads(id,organization_id,project_id,filename,kind,size_bytes,storage_key,status,expires_at)
       VALUES ($1,$2,$3,'scope.jar','jar',1,'test/scope.jar','completed',now()+interval '1 hour')`,
      [uploadId, orgId, aProjectId],
    );
    const ownProfile = (
      await getPool().query<{ default_profile_id: string }>(
        `SELECT default_profile_id FROM projects WHERE id=$1`,
        [aProjectId],
      )
    ).rows[0]!.default_profile_id;

    const license = await app.inject({
      method: 'POST',
      url: `/projects/${otherProject.id}/licenses`,
      cookies: { session: aCookie },
      payload: { type: 'subscription', product: 'com.a.other', expiresAt: null },
    });
    expect(license.statusCode).toBe(201);

    const wrongProfile = await app.inject({
      method: 'POST',
      url: `/projects/${aProjectId}/builds`,
      cookies: { session: aCookie },
      payload: {
        uploadId,
        protectionProfileId: otherProject.default_profile_id,
        outputFormat: 'aab',
      },
    });
    expect(wrongProfile.statusCode).toBe(404);

    const wrongLicense = await app.inject({
      method: 'POST',
      url: `/projects/${aProjectId}/builds`,
      cookies: { session: aCookie },
      payload: {
        uploadId,
        protectionProfileId: ownProfile,
        licenseId: license.json().license.id,
        outputFormat: 'aab',
      },
    });
    expect(wrongLicense.statusCode).toBe(404);
  });

  it('forbids a non-platform-admin org owner from issuing licenses', async () => {
    // User B is the OWNER of their own org, but not a Bastion platform admin.
    const proj = await app.inject({
      method: 'POST',
      url: '/projects',
      cookies: { session: bCookie },
      payload: { name: `Proj-B-${Date.now()}`, packageName: 'com.b.app' },
    });
    expect(proj.statusCode).toBe(201);
    const bProjectId = proj.json().project.id;

    const res = await app.inject({
      method: 'POST',
      url: `/projects/${bProjectId}/licenses`,
      cookies: { session: bCookie },
      payload: { type: 'subscription', product: 'com.b.app', expiresAt: null },
    });
    // Only platform admins may issue licenses — even on one's own project.
    expect(res.statusCode).toBe(403);
  });

  it('starts builds and allocates sequential per-project build numbers', async () => {
    // Regression: build-number allocation once used `FOR UPDATE` alongside an
    // aggregate, which Postgres rejects — every build start returned 500.
    const bytes = Buffer.from('PKfake-jar');
    const startBuild = async () => {
      const created = await app.inject({
        method: 'POST',
        url: '/uploads',
        cookies: { session: aCookie },
        payload: { projectId: aProjectId, filename: 'app.jar', sizeBytes: bytes.length },
      });
      expect(created.statusCode).toBe(201);
      const { uploadId, upload } = created.json();
      await fetch(upload.url, { method: 'PUT', body: bytes });
      await app.inject({
        method: 'POST',
        url: `/uploads/${uploadId}/complete`,
        cookies: { session: aCookie },
        payload: {},
      });
      const profiles = await app.inject({
        method: 'GET',
        url: `/projects/${aProjectId}/profiles`,
        cookies: { session: aCookie },
      });
      const res = await app.inject({
        method: 'POST',
        url: `/projects/${aProjectId}/builds`,
        cookies: { session: aCookie },
        payload: {
          uploadId,
          protectionProfileId: profiles.json().profiles[0].id,
          outputFormat: 'aab',
        },
      });
      expect(res.statusCode).toBe(201);
      queuedFixtureBuilds.push(res.json().build.id as string);
      return res.json().build;
    };

    const first = await startBuild();
    const second = await startBuild();
    expect(second.build_number).toBe(first.build_number + 1);
    expect(second.status).toBe('queued');

    // A build cannot be read from another tenant.
    const denied = await app.inject({
      method: 'GET',
      url: `/builds/${first.id}`,
      cookies: { session: bCookie },
    });
    expect(denied.statusCode).toBe(404);
  });

  it('clamps the build config to the plan even when a profile holds more (free = no VM)', async () => {
    const f = await register(`bc-${Date.now()}@t.dev`, 'BuildClamp Org');
    await getPool().query(
      `UPDATE organizations SET plan='free' WHERE id IN (
         SELECT organization_id FROM organization_members WHERE user_id = $1)`,
      [f.userId],
    );
    const proj = await app.inject({
      method: 'POST',
      url: '/projects',
      cookies: { session: f.cookie },
      payload: { name: `BC-${Date.now()}`, packageName: 'com.bc.app' },
    });
    const projId = proj.json().project.id;
    const profileId = proj.json().project.default_profile_id;

    // Simulate a profile that (somehow) stores MAXIMUM techniques, bypassing the
    // API clamp — e.g. a legacy profile created before plan enforcement.
    await getPool().query(`UPDATE protection_profiles SET config = $2::jsonb WHERE id = $1`, [
      profileId,
      JSON.stringify({
        target: 'minecraft',
        code: {
          virtualization: true,
          identifierRenaming: true,
          controlFlowObfuscation: true,
          stringEncryption: true,
        },
        resources: { encryptAssets: true },
        integrity: { tamperDetection: true },
        minecraft: {},
      }),
    ]);

    // Upload + build.
    const bytes = Buffer.from('PKfakejar');
    const up = await app.inject({
      method: 'POST',
      url: '/uploads',
      cookies: { session: f.cookie },
      payload: { projectId: projId, filename: 'plugin.jar', sizeBytes: bytes.length },
    });
    const { uploadId, upload } = up.json();
    await fetch(upload.url, { method: 'PUT', body: bytes });
    await app.inject({
      method: 'POST',
      url: `/uploads/${uploadId}/complete`,
      cookies: { session: f.cookie },
      payload: {},
    });

    const build = await app.inject({
      method: 'POST',
      url: `/projects/${projId}/builds`,
      cookies: { session: f.cookie },
      payload: { uploadId, protectionProfileId: profileId, outputFormat: 'aab' },
    });
    expect(build.statusCode).toBe(201);
    queuedFixtureBuilds.push(build.json().build.id as string);
    const snap = build.json().build.config_snapshot;
    // The build config was clamped to the free plan: only string protection survives.
    expect(snap.code.stringEncryption).toBe(true);
    expect(snap.code.virtualization).toBe(false);
    expect(snap.code.identifierRenaming).toBe(false);
    expect(snap.code.controlFlowObfuscation).toBe(false);
    expect(snap.resources.encryptAssets).toBe(false);
    expect(snap.integrity.tamperDetection).toBe(false);
  });

  it('archives, trashes, restores and purges a project through the lifecycle', async () => {
    // Fresh org so the free-plan project limit doesn't interfere; trashing a
    // project frees the slot, which this test also exercises.
    const regC = await app.inject({
      method: 'POST',
      url: '/auth/register',
      payload: {
        email: `c-${Date.now()}@t.dev`,
        name: 'C',
        password: 'password-c-123',
        organizationName: 'Org C',
      },
    });
    const cCookie = cookieFrom(regC);
    const mk = async (name: string) =>
      (
        await app.inject({
          method: 'POST',
          url: '/projects',
          cookies: { session: cCookie },
          payload: { name, packageName: 'com.c.life' },
        })
      ).json().project.id as string;
    const list = async (status: string) =>
      (
        await app.inject({
          method: 'GET',
          url: `/projects?status=${status}`,
          cookies: { session: cCookie },
        })
      )
        .json()
        .projects.map((p: { id: string }) => p.id) as string[];

    const pid = await mk(`Life-${Date.now()}`);
    expect(await list('active')).toContain(pid);

    // Archive → leaves active, appears under archived; builds are blocked.
    await app.inject({
      method: 'POST',
      url: `/projects/${pid}/archive`,
      cookies: { session: cCookie },
    });
    expect(await list('active')).not.toContain(pid);
    expect(await list('archived')).toContain(pid);
    const blocked = await app.inject({
      method: 'POST',
      url: `/projects/${pid}/builds`,
      cookies: { session: cCookie },
      payload: {
        uploadId: crypto.randomUUID(),
        protectionProfileId: crypto.randomUUID(),
        outputFormat: 'aab',
      },
    });
    expect(blocked.statusCode).toBe(409);

    // Restore from archive.
    await app.inject({
      method: 'POST',
      url: `/projects/${pid}/restore`,
      cookies: { session: cCookie },
    });
    expect(await list('active')).toContain(pid);

    // Trash (soft delete) → only visible under trashed, still readable by id.
    const del = await app.inject({
      method: 'DELETE',
      url: `/projects/${pid}`,
      cookies: { session: cCookie },
    });
    expect(del.statusCode).toBe(200);
    expect(await list('active')).not.toContain(pid);
    expect(await list('trashed')).toContain(pid);

    // The name is freed while trashed: a new active project can reuse it.
    const trashed = (
      await app.inject({ method: 'GET', url: `/projects/${pid}`, cookies: { session: cCookie } })
    ).json().project;
    const reuse = await app.inject({
      method: 'POST',
      url: '/projects',
      cookies: { session: cCookie },
      payload: { name: trashed.name },
    });
    expect(reuse.statusCode).toBe(201);

    // Restore now conflicts with the reused name.
    const conflict = await app.inject({
      method: 'POST',
      url: `/projects/${pid}/restore`,
      cookies: { session: cCookie },
    });
    expect(conflict.statusCode).toBe(409);

    // Purge requires the project to be in trash; then it is gone for good.
    const purge = await app.inject({
      method: 'POST',
      url: `/projects/${pid}/purge`,
      cookies: { session: cCookie },
    });
    expect(purge.statusCode).toBe(200);
    const gone = await app.inject({
      method: 'GET',
      url: `/projects/${pid}`,
      cookies: { session: cCookie },
    });
    expect(gone.statusCode).toBe(404);
  });

  it('deletes a build and blocks deleting builds from another tenant', async () => {
    const upload = await app.inject({
      method: 'POST',
      url: '/uploads',
      cookies: { session: aCookie },
      payload: { projectId: aProjectId, filename: 'del.jar', sizeBytes: 6 },
    });
    const { uploadId, upload: u } = upload.json();
    await fetch(u.url, { method: 'PUT', body: Buffer.from('PKfake') });
    await app.inject({
      method: 'POST',
      url: `/uploads/${uploadId}/complete`,
      cookies: { session: aCookie },
      payload: {},
    });
    const profiles = await app.inject({
      method: 'GET',
      url: `/projects/${aProjectId}/profiles`,
      cookies: { session: aCookie },
    });
    const build = (
      await app.inject({
        method: 'POST',
        url: `/projects/${aProjectId}/builds`,
        cookies: { session: aCookie },
        payload: {
          uploadId,
          protectionProfileId: profiles.json().profiles[0].id,
          outputFormat: 'aab',
        },
      })
    ).json().build;

    // Another tenant cannot delete it.
    const denied = await app.inject({
      method: 'DELETE',
      url: `/builds/${build.id}`,
      cookies: { session: bCookie },
    });
    expect(denied.statusCode).toBe(404);

    // Queued build: deletion is blocked until cancelled, then succeeds.
    const early = await app.inject({
      method: 'DELETE',
      url: `/builds/${build.id}`,
      cookies: { session: aCookie },
    });
    expect(early.statusCode).toBe(409);
    await app.inject({
      method: 'POST',
      url: `/builds/${build.id}/cancel`,
      cookies: { session: aCookie },
    });
    const ok = await app.inject({
      method: 'DELETE',
      url: `/builds/${build.id}`,
      cookies: { session: aCookie },
    });
    expect(ok.statusCode).toBe(200);
    const gone = await app.inject({
      method: 'GET',
      url: `/builds/${build.id}`,
      cookies: { session: aCookie },
    });
    expect(gone.statusCode).toBe(404);
  });

  it('issues verifiable tokens that fail for the wrong product', async () => {
    const created = await app.inject({
      method: 'POST',
      url: `/projects/${aProjectId}/licenses`,
      cookies: { session: aCookie },
      payload: { type: 'lifetime', product: 'com.a.app', expiresAt: null },
    });
    const licenseKey = created.json().license.license_key;
    const act = await app.inject({
      method: 'POST',
      url: '/v1/license/activate',
      payload: { licenseKey, deviceId: 'dev-1' },
    });
    const token: string = act.json().token;

    // Fetch JWKS and verify offline with the licensing lib.
    const jwks = await app.inject({ method: 'GET', url: `/v1/projects/${aProjectId}/jwks` });
    const key = jwks.json().keys[0];
    const { verifyLicenseToken } = await import('@bastion/licensing');
    const { createPublicKey } = await import('node:crypto');
    const pub = createPublicKey(key.publicKeyPem);
    const good = verifyLicenseToken(token, {
      resolveKey: (kid) => (kid === key.kid ? pub : null),
      expectedProduct: 'com.a.app',
    });
    expect(good.ok).toBe(true);
    const bad = verifyLicenseToken(token, {
      resolveKey: (kid) => (kid === key.kid ? pub : null),
      expectedProduct: 'com.evil.app',
    });
    expect(bad.ok).toBe(false);
  });

  it('supports full plugin licensing lifecycle, bindings, and validation logging', async () => {
    // 1. Create a plugin license with version constraint and domain binding
    const created = await app.inject({
      method: 'POST',
      url: `/projects/${aProjectId}/licenses`,
      cookies: { session: aCookie },
      payload: {
        name: 'Enterprise AuraClimate License',
        customerName: 'Hypixel Network',
        type: 'per_server',
        product: 'AuraClimate',
        tier: 'enterprise',
        maxActivations: 2,
        allowedVersions: '1.6.*',
        serverBinding: [{ domain: 'play.auraclimate.net' }],
        gracePeriodSeconds: 86400,
        notes: 'Signed SLA agreement #4412',
      },
    });
    expect(created.statusCode).toBe(201);
    const lic = created.json().license;
    expect(lic.name).toBe('Enterprise AuraClimate License');
    expect(lic.customer_name).toBe('Hypixel Network');
    expect(lic.product).toBe('AuraClimate');

    // 2. Reject activation when version constraint doesn't match
    const badVersionAct = await app.inject({
      method: 'POST',
      url: '/v1/license/activate',
      payload: {
        licenseKey: lic.license_key,
        deviceId: 'srv_12345',
        appVersion: '2.0.0',
        domain: 'play.auraclimate.net',
      },
    });
    expect(badVersionAct.statusCode).toBe(403);

    // 3. Reject activation when domain binding doesn't match
    const badDomainAct = await app.inject({
      method: 'POST',
      url: '/v1/license/activate',
      payload: {
        licenseKey: lic.license_key,
        deviceId: 'srv_12345',
        appVersion: '1.6.0',
        domain: 'unauthorized.server.net',
      },
    });
    expect(badDomainAct.statusCode).toBe(403);

    // 4. Successful activation
    const validAct = await app.inject({
      method: 'POST',
      url: '/v1/license/activate',
      payload: {
        licenseKey: lic.license_key,
        deviceId: 'srv_12345',
        appVersion: '1.6.0',
        domain: 'play.auraclimate.net',
      },
    });
    expect(validAct.statusCode).toBe(200);
    expect(validAct.json().token).toBeTruthy();

    // Signed privacy-minimal telemetry: the token signature is the holder key,
    // and the HMAC covers timestamp/event/fingerprint/version.
    const activatedToken: string = validAct.json().token;
    const timestamp = Math.floor(Date.now() / 1000);
    const { createHmac } = await import('node:crypto');
    const { fromB64Url, toB64Url } = await import('@bastion/licensing');
    const tokenSig = activatedToken.slice(activatedToken.indexOf('.') + 1);
    const requestSignature = toB64Url(
      createHmac('sha256', fromB64Url(tokenSig))
        .update(`${timestamp}\ntamper_detected\nsrv_12345\n1.6.0`)
        .digest(),
    );
    const event = await app.inject({
      method: 'POST',
      url: '/v1/license/events',
      payload: {
        token: activatedToken,
        event: 'tamper_detected',
        serverFingerprint: 'srv_12345',
        appVersion: '1.6.0',
        detail: 'runtime_integrity',
        timestamp,
        requestSignature,
      },
    });
    expect(event.statusCode).toBe(200);
    const badEvent = await app.inject({
      method: 'POST',
      url: '/v1/license/events',
      payload: {
        token: activatedToken,
        event: 'integrity_mismatch',
        serverFingerprint: 'srv_12345',
        appVersion: '1.6.0',
        timestamp,
        requestSignature,
      },
    });
    expect(badEvent.statusCode).toBe(403);
    const securityEvents = await app.inject({
      method: 'GET',
      url: `/licenses/${lic.id}/security-events`,
      cookies: { session: aCookie },
    });
    expect(securityEvents.statusCode).toBe(200);
    expect(securityEvents.json().events[0].event_type).toBe('tamper_detected');

    // 5. Verification logging
    const validations = await app.inject({
      method: 'GET',
      url: `/licenses/${lic.id}/validations`,
      cookies: { session: aCookie },
    });
    expect(validations.statusCode).toBe(200);
    expect(validations.json().validations.length).toBeGreaterThanOrEqual(1);

    // 6. Suspend & Reactivate
    const susp = await app.inject({
      method: 'POST',
      url: `/licenses/${lic.id}/suspend`,
      cookies: { session: aCookie },
    });
    expect(susp.statusCode).toBe(200);
    expect(susp.json().status).toBe('suspended');

    const verifyTimestamp = Math.floor(Date.now() / 1000);
    const verifySignature = toB64Url(
      createHmac('sha256', fromB64Url(tokenSig))
        .update(`${verifyTimestamp}\nverification\nsrv_12345\n1.6.0`)
        .digest(),
    );
    const blockedVerify = await app.inject({
      method: 'POST',
      url: '/v1/license/verify',
      payload: {
        licenseKey: lic.license_key,
        serverFingerprint: 'srv_12345',
        appVersion: '1.6.0',
        token: activatedToken,
        timestamp: verifyTimestamp,
        requestSignature: verifySignature,
      },
    });
    expect(blockedVerify.statusCode).toBe(403);

    const react = await app.inject({
      method: 'POST',
      url: `/licenses/${lic.id}/reactivate`,
      cookies: { session: aCookie },
    });
    expect(react.statusCode).toBe(200);
    expect(react.json().status).toBe('active');

    // 7. Update licensing settings for project
    const settingsRes = await app.inject({
      method: 'PATCH',
      url: `/projects/${aProjectId}/licensing-settings`,
      cookies: { session: aCookie },
      payload: { licensingEnabled: true, defaultGracePeriodSeconds: 172800 },
    });
    expect(settingsRes.statusCode).toBe(200);
    expect(settingsRes.json().settings.licensing_enabled).toBe(true);
  });

  // ---- Platform administration RBAC + protections (§36 security tests) ----
  async function register(
    email: string,
    orgName: string,
  ): Promise<{ cookie: string; userId: string }> {
    const res = await app.inject({
      method: 'POST',
      url: '/auth/register',
      payload: { email, name: 'T', password: 'password-123456', organizationName: orgName },
    });
    // Keep this test org on a high-limit plan. Scope to the org just created — a
    // blanket `UPDATE organizations SET plan` would flip every account in the DB.
    await getPool().query(`UPDATE organizations SET plan = 'enterprise' WHERE id = $1`, [
      res.json().organizationId as string,
    ]);
    return { cookie: cookieFrom(res), userId: res.json().userId };
  }
  async function setPlatformRole(userId: string, role: string): Promise<void> {
    await getPool().query(
      `UPDATE users SET platform_role = $2, is_platform_admin = $3 WHERE id = $1`,
      [userId, role, role === 'owner'],
    );
  }

  it('reports effective platform-owner access when the legacy flag is stale', async () => {
    const owner = await register(`owner-role-${Date.now()}@t.dev`, 'Owner Role Org');
    const orgOwner = await app.inject({
      method: 'GET',
      url: '/auth/me',
      cookies: { session: owner.cookie },
    });
    expect(orgOwner.json().platformRole).toBe('user');
    expect(orgOwner.json().isPlatformAdmin).toBe(false);
    await getPool().query(
      `UPDATE users SET platform_role = 'owner', is_platform_admin = false WHERE id = $1`,
      [owner.userId],
    );
    const me = await app.inject({
      method: 'GET',
      url: '/auth/me',
      cookies: { session: owner.cookie },
    });
    expect(me.statusCode).toBe(200);
    expect(me.json().platformRole).toBe('owner');
    expect(me.json().isPlatformAdmin).toBe(true);
    expect(me.json().user.isPlatformAdmin).toBe(true);
    const admin = await app.inject({
      method: 'GET',
      url: '/admin/overview',
      cookies: { session: owner.cookie },
    });
    expect(admin.statusCode).toBe(200);
    const project = await app.inject({
      method: 'POST',
      url: '/projects',
      cookies: { session: owner.cookie },
      payload: { name: `Owner project ${Date.now()}`, packageName: 'com.owner.test' },
    });
    expect(project.statusCode).toBe(201);
    const profile = await app.inject({
      method: 'POST',
      url: `/projects/${project.json().project.id}/profiles`,
      cookies: { session: owner.cookie },
      payload: {
        name: 'Owner MAX profile',
        config: {
          ...PRESETS.maximum,
          target: 'minecraft',
          minecraft: { ...PRESETS.maximum.minecraft, stringClassification: true },
          nativeAot: { enabled: true, sensitiveMethods: [], nativeOnly: true },
        },
      },
    });
    expect(profile.statusCode).toBe(201);
    expect(profile.json().profile.config.minecraft.stringClassification).toBe(true);
    expect(profile.json().profile.config.nativeAot.enabled).toBe(true);
    expect(profile.json().profile.config.nativeAot.nativeOnly).toBe(true);
  });

  it('a normal user cannot reach any admin endpoint (direct access blocked)', async () => {
    const u = await register(`nu-${Date.now()}@t.dev`, 'NU Org');
    for (const url of [
      '/admin/overview',
      '/admin/users',
      '/admin/projects',
      '/admin/audit',
      '/admin/administrators',
    ]) {
      const res = await app.inject({ method: 'GET', url, cookies: { session: u.cookie } });
      expect(res.statusCode).toBe(403);
    }
    const suspend = await app.inject({
      method: 'POST',
      url: `/admin/users/${u.userId}/suspend`,
      cookies: { session: u.cookie },
      payload: { reason: 'should be blocked' },
    });
    expect(suspend.statusCode).toBe(403);
  });

  it('SUPPORT can read users but cannot suspend or manage roles', async () => {
    const sup = await register(`sup-${Date.now()}@t.dev`, 'Sup Org');
    await setPlatformRole(sup.userId, 'support');
    const victim = await register(`vic-${Date.now()}@t.dev`, 'Vic Org');

    const read = await app.inject({
      method: 'GET',
      url: '/admin/users',
      cookies: { session: sup.cookie },
    });
    expect(read.statusCode).toBe(200);
    expect(Array.isArray(read.json().users)).toBe(true);

    const suspend = await app.inject({
      method: 'POST',
      url: `/admin/users/${victim.userId}/suspend`,
      cookies: { session: sup.cookie },
      payload: { reason: 'abuse of infra' },
    });
    expect(suspend.statusCode).toBe(403);

    const role = await app.inject({
      method: 'PATCH',
      url: `/admin/users/${victim.userId}/role`,
      cookies: { session: sup.cookie },
      payload: { platformRole: 'admin' },
    });
    expect(role.statusCode).toBe(403);
  });

  it('ADMIN can suspend a user (session dies) but cannot promote to OWNER', async () => {
    const adm = await register(`adm-${Date.now()}@t.dev`, 'Adm Org');
    await setPlatformRole(adm.userId, 'admin');
    const victim = await register(`vic2-${Date.now()}@t.dev`, 'Vic2 Org');

    const suspend = await app.inject({
      method: 'POST',
      url: `/admin/users/${victim.userId}/suspend`,
      cookies: { session: adm.cookie },
      payload: { reason: 'policy violation' },
    });
    expect(suspend.statusCode).toBe(200);
    // The suspended user's session is terminated and they cannot authenticate.
    const me = await app.inject({
      method: 'GET',
      url: '/auth/me',
      cookies: { session: victim.cookie },
    });
    expect(me.statusCode).toBe(401);

    // Admin cannot manage platform roles at all (owner-only capability).
    const promote = await app.inject({
      method: 'PATCH',
      url: `/admin/users/${victim.userId}/role`,
      cookies: { session: adm.cookie },
      payload: { platformRole: 'owner' },
    });
    expect(promote.statusCode).toBe(403);
  });

  it('admin endpoints never expose cryptographic secrets, and the last owner is protected', async () => {
    const me = (
      await app.inject({ method: 'GET', url: '/auth/me', cookies: { session: aCookie } })
    ).json();
    const aId = me.user.id;
    expect(me.platformRole).toBe('owner');

    const detail = await app.inject({
      method: 'GET',
      url: `/admin/users/${aId}`,
      cookies: { session: aCookie },
    });
    expect(detail.statusCode).toBe(200);
    const body = JSON.stringify(detail.json());
    expect(body).not.toMatch(
      /password_hash|private_key_enc|private_key|mfa_secret|token_hash|DATA_ENCRYPTION/i,
    );
    // (Last-owner demotion protection is covered deterministically by the
    // canChangePlatformRole unit tests; the shared integration DB can accumulate
    // multiple owners across runs, so we don't assert single-owner state here.)
  });

  it('licensing enforcement is on by default and only platform admins can change it', async () => {
    // A brand-new project has enforcement ENABLED by default.
    const proj = await app.inject({
      method: 'POST',
      url: '/projects',
      cookies: { session: bCookie },
      payload: { name: `LE-${Date.now()}`, packageName: 'com.le.app' },
    });
    expect(proj.statusCode).toBe(201);
    const projId = proj.json().project.id;

    const settings = await app.inject({
      method: 'GET',
      url: `/projects/${projId}/licensing-settings`,
      cookies: { session: bCookie },
    });
    expect(settings.statusCode).toBe(200);
    expect(settings.json().licensingEnabled).toBe(true);

    // A normal org owner (B is not a platform admin) cannot disable it.
    const denied = await app.inject({
      method: 'PATCH',
      url: `/projects/${projId}/licensing-settings`,
      cookies: { session: bCookie },
      payload: { licensingEnabled: false },
    });
    expect(denied.statusCode).toBe(403);

    // A platform admin (A) can reconfigure it.
    const allowed = await app.inject({
      method: 'PATCH',
      url: `/projects/${projId}/licensing-settings`,
      cookies: { session: aCookie },
      payload: { licensingEnabled: false },
    });
    expect(allowed.statusCode).toBe(200);
    expect(allowed.json().settings.licensing_enabled).toBe(false);
  });

  it('protection is plan-based: free = string only, and customers cannot customize', async () => {
    const c = await register(`plan-${Date.now()}@t.dev`, 'Plan Org');
    // Force this customer's org onto the FREE plan.
    await getPool().query(
      `UPDATE organizations SET plan = 'free' WHERE id IN (
         SELECT organization_id FROM organization_members WHERE user_id = $1)`,
      [c.userId],
    );

    // The customer-facing capabilities endpoint reports the plan's entitlements.
    const caps = await app.inject({
      method: 'GET',
      url: '/me/plan-capabilities',
      cookies: { session: c.cookie },
    });
    expect(caps.statusCode).toBe(200);
    expect(caps.json().plan).toBe('free');
    expect(caps.json().capabilities).toEqual(['stringEncryption', 'fingerprintMinimization']);

    // A new project's default profile is already clamped to the plan.
    const proj = await app.inject({
      method: 'POST',
      url: '/projects',
      cookies: { session: c.cookie },
      payload: { name: `FP-${Date.now()}`, packageName: 'com.fp.app' },
    });
    expect(proj.statusCode).toBe(201);
    const projId = proj.json().project.id;

    const profs = await app.inject({
      method: 'GET',
      url: `/projects/${projId}/profiles`,
      cookies: { session: c.cookie },
    });
    const prof = profs.json().profiles[0];
    expect(prof.config.code.stringEncryption).toBe(true);
    expect(prof.config.code.virtualization).toBe(false);
    expect(prof.config.code.identifierRenaming).toBe(false);

    // The customer tries to customize to maximum — the server pins it to the plan.
    const maxCfg = {
      ...prof.config,
      code: {
        ...prof.config.code,
        virtualization: true,
        identifierRenaming: true,
        controlFlowObfuscation: true,
      },
    };
    const put = await app.inject({
      method: 'PUT',
      url: `/profiles/${prof.id}`,
      cookies: { session: c.cookie },
      payload: { config: maxCfg },
    });
    expect(put.statusCode).toBe(200);
    expect(put.json().profile.config.code.virtualization).toBe(false);
    expect(put.json().profile.config.code.identifierRenaming).toBe(false);
    expect(put.json().profile.config.code.stringEncryption).toBe(true);
  });

  it('admin user list is paginated and bounded (never the whole platform)', async () => {
    // An over-large pageSize is REJECTED, not honoured — you cannot ask for the
    // whole platform in one call.
    const huge = await app.inject({
      method: 'GET',
      url: '/admin/users?pageSize=100000',
      cookies: { session: aCookie },
    });
    expect(huge.statusCode).toBe(422);
    // A valid request is capped at the page size and reports a total for paging.
    const res = await app.inject({
      method: 'GET',
      url: '/admin/users?pageSize=100',
      cookies: { session: aCookie },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().users.length).toBeLessThanOrEqual(100);
    expect(res.json().pageSize).toBe(100);
    expect(typeof res.json().total).toBe('number');
  });

  it('platform owners can edit the plan capability ladder at runtime', async () => {
    // Ensure A is a platform OWNER (editing plans needs platform.settings.manage,
    // which is owner-only). The shared test DB can accumulate owners across runs,
    // so make A's ownership explicit here.
    const aId = (
      await app.inject({ method: 'GET', url: '/auth/me', cookies: { session: aCookie } })
    ).json().user.id;
    await getPool().query(
      `UPDATE users SET platform_role = 'owner', is_platform_admin = true WHERE id = $1`,
      [aId],
    );

    // A non-staff user cannot edit plans.
    const nu = await register(`plne-${Date.now()}@t.dev`, 'PLNE Org');
    const denied = await app.inject({
      method: 'PUT',
      url: '/admin/plans/free',
      cookies: { session: nu.cookie },
      payload: { capabilities: ['stringEncryption', 'identifierRenaming'] },
    });
    expect(denied.statusCode).toBe(403);

    try {
      // The owner (A) adds identifier renaming to the FREE plan at runtime.
      const put = await app.inject({
        method: 'PUT',
        url: '/admin/plans/free',
        cookies: { session: aCookie },
        payload: { capabilities: ['stringEncryption', 'identifierRenaming'] },
      });
      expect(put.statusCode).toBe(200);

      // A fresh free customer now receives identifier renaming in their profile.
      const c = await register(`plnf-${Date.now()}@t.dev`, 'PLNF Org');
      await getPool().query(
        `UPDATE organizations SET plan = 'free' WHERE id IN (
           SELECT organization_id FROM organization_members WHERE user_id = $1)`,
        [c.userId],
      );
      const proj = await app.inject({
        method: 'POST',
        url: '/projects',
        cookies: { session: c.cookie },
        payload: { name: `PF-${Date.now()}`, packageName: 'com.pf.app' },
      });
      const projId = proj.json().project.id;
      const profs = await app.inject({
        method: 'GET',
        url: `/projects/${projId}/profiles`,
        cookies: { session: c.cookie },
      });
      const cfg = profs.json().profiles[0].config.code;
      expect(cfg.identifierRenaming).toBe(true);
      expect(cfg.stringEncryption).toBe(true);
      expect(cfg.virtualization).toBe(false); // still not granted by the override
    } finally {
      // Reset so the free plan is string-only again for any other test.
      await app.inject({
        method: 'DELETE',
        url: '/admin/plans/free',
        cookies: { session: aCookie },
      });
    }
  });

  it("platform owners can change a user's plan from the user view", async () => {
    const aId = (
      await app.inject({ method: 'GET', url: '/auth/me', cookies: { session: aCookie } })
    ).json().user.id;
    await getPool().query(
      `UPDATE users SET platform_role='owner', is_platform_admin=true WHERE id=$1`,
      [aId],
    );

    const c = await register(`chpl-${Date.now()}@t.dev`, 'ChPlan Org');

    // A normal user cannot change plans.
    const denied = await app.inject({
      method: 'PATCH',
      url: `/admin/users/${c.userId}/plan`,
      cookies: { session: c.cookie },
      payload: { plan: 'pro' },
    });
    expect(denied.statusCode).toBe(403);

    // The owner changes the user's plan to pro.
    const changed = await app.inject({
      method: 'PATCH',
      url: `/admin/users/${c.userId}/plan`,
      cookies: { session: aCookie },
      payload: { plan: 'pro' },
    });
    expect(changed.statusCode).toBe(200);

    // The user detail reflects the new plan on their org.
    const detail = await app.inject({
      method: 'GET',
      url: `/admin/users/${c.userId}`,
      cookies: { session: aCookie },
    });
    expect(detail.statusCode).toBe(200);
    expect(detail.json().organizations[0].plan).toBe('pro');
  });

  it('fences stale worker artifacts after reassignment and isolates attempt storage', async () => {
    const { getStorage } = await import('@bastion/storage');
    const storage = getStorage();
    const orgId = (await getPool().query<{ organization_id: string }>(
      'SELECT organization_id FROM projects WHERE id=$1', [aProjectId],
    )).rows[0]!.organization_id;
    const uploadId = randomUUID(), buildId = randomUUID();
    const firstLease = randomUUID(), secondLease = randomUUID();
    const firstKey = storage.artifactKey(orgId, buildId, `attempts/${firstLease}/protected.jar`);
    const secondKey = storage.artifactKey(orgId, buildId, `attempts/${secondLease}/protected.jar`);
    const bytes = Buffer.from('validated second attempt');
    const digest = createHash('sha256').update(bytes).digest('hex');
    const headers = { authorization: `Bearer ${process.env.WORKER_API_TOKEN ?? 'dev-worker-token'}` };
    const register = (leaseToken: string, storageKey: string) => app.inject({
      method: 'POST', url: `/internal/builds/${buildId}/artifacts`, headers,
      payload: { leaseToken, storageKey, kind: 'protected_jar', filename: 'protected.jar',
        sizeBytes: bytes.length, sha256: digest },
    });
    await getPool().query(`INSERT INTO uploads
      (id,organization_id,project_id,filename,kind,size_bytes,sha256,storage_key,status,expires_at)
      VALUES ($1,$2,$3,'lease-test.jar','jar',1,$4,'test/lease-original','completed',now()+interval '1 hour')`,
    [uploadId, orgId, aProjectId, '0'.repeat(64)]);
    await getPool().query(`INSERT INTO builds
      (id,organization_id,project_id,build_number,upload_id,config_snapshot,status,lease_token,heartbeat_at)
      VALUES ($1,$2,$3,(SELECT coalesce(max(build_number),0)+1 FROM builds WHERE project_id=$3),
      $4,$5,'running',$6,now())`,
    [buildId, orgId, aProjectId, uploadId, JSON.stringify(PRESETS.standard), firstLease]);
    try {
      expect((await register(firstLease, firstKey)).statusCode).toBe(200);
      await getPool().query('UPDATE builds SET lease_token=$2 WHERE id=$1', [buildId, secondLease]);
      expect((await register(firstLease, firstKey)).statusCode).toBe(404);
      expect((await register(secondLease, firstKey)).statusCode).toBe(403);
      expect((await register(secondLease, `${secondKey}/../escape.jar`)).statusCode).toBe(403);
      await storage.putObject('artifacts', secondKey, bytes);
      expect((await register(secondLease, secondKey)).statusCode).toBe(200);
      // A surviving old process uploads after the new one. It cannot change the
      // object's bytes or metadata used by the active attempt.
      await storage.putObject('artifacts', firstKey, Buffer.from('stale output'));
      const row = (await getPool().query<{ storage_key: string }>(
        'SELECT storage_key FROM build_artifacts WHERE build_id=$1', [buildId],
      )).rows[0]!;
      expect(await storage.getObject('artifacts', row.storage_key)).toEqual(bytes);
      expect((await app.inject({ method: 'POST', url: `/internal/builds/${buildId}/heartbeat`,
        headers, payload: { leaseToken: firstLease } })).statusCode).toBe(409);
      expect((await app.inject({ method: 'POST', url: `/internal/builds/${buildId}/complete`,
        headers, payload: { leaseToken: firstLease, status: 'succeeded' } })).statusCode).toBe(409);
    } finally {
      await getPool().query('DELETE FROM builds WHERE id=$1', [buildId]);
      await getPool().query('DELETE FROM uploads WHERE id=$1', [uploadId]);
      await storage.delete('artifacts', firstKey);
      await storage.delete('artifacts', secondKey);
    }
  });

  it('authenticates recovery, rejects replay and forgery, and keeps one active job', async () => {
    const created = await app.inject({
      method: 'POST', url: `/projects/${aProjectId}/licenses`,
      cookies: { session: aCookie },
      payload: { type: 'subscription', product: 'com.a.recovery', expiresAt: null },
    });
    expect(created.statusCode).toBe(201);
    const licenseId = created.json().license.id as string;
    const fingerprint = 'e'.repeat(64);
    const activated = await app.inject({
      method: 'POST', url: '/v1/license/activate',
      payload: { licenseKey: created.json().license.license_key, deviceId: fingerprint },
    });
    expect(activated.statusCode).toBe(200);
    const claims = JSON.parse(Buffer.from((activated.json().token as string).split('.')[0]!,
      'base64url').toString('utf8')) as LicenseClaims;
    const signing = (await getPool().query<{ private_key_enc: string }>(
      `SELECT private_key_enc FROM signing_keys WHERE project_id=$1 AND key_id=$2`,
      [aProjectId, claims.kid],
    )).rows[0]!;
    const organizationId = (await getPool().query<{ organization_id: string }>(
      `SELECT organization_id FROM projects WHERE id=$1`, [aProjectId],
    )).rows[0]!.organization_id;
    const uploadId = randomUUID();
    const sourceBuildId = randomUUID();
    const config = ProtectionConfig.parse({
      ...MINECRAFT_PRESETS.minecraft_safe,
      integrity: { ...MINECRAFT_PRESETS.minecraft_safe.integrity,
        autoRecovery: { enabled: true, cooldownSeconds: 300, maxPerDay: 10 } },
    });
    await getPool().query(
      `INSERT INTO uploads(id,organization_id,project_id,filename,kind,size_bytes,sha256,
                           storage_key,status,expires_at)
       VALUES ($1,$2,$3,'recovery-test.jar','jar',1,$4,'test/recovery-original.jar',
               'completed',now()+interval '1 hour')`,
      [uploadId, organizationId, aProjectId, '0'.repeat(64)],
    );
    await getPool().query(
      `INSERT INTO builds(id,organization_id,project_id,build_number,upload_id,license_id,
                          config_snapshot,status,trusted_original_key)
       VALUES ($1,$2,$3,(SELECT coalesce(max(build_number),0)+1 FROM builds WHERE project_id=$3),
               $4,$5,$6,'succeeded','test/recovery-original.jar')`,
      [sourceBuildId, organizationId, aProjectId, uploadId, licenseId, JSON.stringify(config)],
    );
    const token = signLicenseToken({ ...claims, bid: sourceBuildId },
      loadPrivateKey(decryptSecret(signing.private_key_enc)));
    const installation = generateKeyPairSync('ed25519');
    const rawPublic = (key: KeyObject) => (key.export({ type: 'spki', format: 'der' }) as Buffer).subarray(-32);
    const identityFields = (key: typeof installation, credential: string, fp: string, operation: string,
      timestamp: number, nonce: string, digest = '', job = '', outcome = '') => {
      const installationPublicKey = rawPublic(key.publicKey).toString('base64url');
      const id = createHash('sha256').update(rawPublic(key.publicKey)).digest('hex');
      const canonical = ['recovery-v2', operation, aProjectId, sourceBuildId, licenseId,
        id, fp, String(timestamp), nonce, digest, job, outcome].join('\n');
      const requestSignature = createHmac('sha256', Buffer.from(credential.split('.')[1]!, 'base64url'))
        .update(['recovery-v1', operation, sourceBuildId, fp, String(timestamp), nonce,
          digest, job, ...(operation === 'outcome' ? [outcome] : [])].join('\n')).digest('base64url');
      return { installationPublicKey, installationSignature: sign(null, Buffer.from(canonical), key.privateKey)
        .toString('base64url'), requestSignature };
    };
    const observedDigest = 'a'.repeat(64);
    const body = (nonce: string, operation = 'request', digest = observedDigest) => {
      const timestamp = Math.floor(Date.now() / 1000);
      return { token, serverFingerprint: fingerprint, timestamp, nonce,
        observedDigest: digest,
        ...identityFields(installation, token, fingerprint, operation, timestamp, nonce, digest) };
    };
    const previousGate = process.env.BASTION_AUTO_RECOVERY_EXPERIMENTAL;
    try {
      delete process.env.BASTION_AUTO_RECOVERY_EXPERIMENTAL;
      const gated = await app.inject({ method: 'POST', url: '/v1/license/recovery/request',
        payload: body(randomUUID()) });
      expect(gated.statusCode).toBe(403);
      process.env.BASTION_AUTO_RECOVERY_EXPERIMENTAL = '1';
      const firstBody = body(randomUUID());
      const first = await app.inject({ method: 'POST', url: '/v1/license/recovery/request', payload: firstBody });
      expect(first.statusCode).toBe(200);
      const jobId = first.json().jobId as string;

      // Hold the organization fence until the route has already authenticated.
      // Committing revocation before releasing it must invalidate that snapshot.
      const installationIdForRace = createHash('sha256').update(rawPublic(installation.publicKey)).digest('hex');
      for (const { operation, change } of [
        { operation: 'request', change: 'license' }, { operation: 'status', change: 'key' },
        { operation: 'installed', change: 'activation' }, { operation: 'outcome', change: 'key' },
        { operation: 'request', change: 'proof-expiry' }, { operation: 'status', change: 'token-expiry' },
        { operation: 'status', change: 'license-expiry' },
      ]) {
        const blocker = await getPool().connect();
        let pending: Promise<{ statusCode: number }> | undefined;
        let clock: ReturnType<typeof vi.spyOn> | undefined;
        let released = false;
        try {
          await blocker.query('BEGIN');
          const blockerPid = (await blocker.query<{ pid: number }>('SELECT pg_backend_pid() AS pid')).rows[0]!.pid;
          await blocker.query('SELECT id FROM organizations WHERE id=$1 FOR UPDATE', [organizationId]);
          const timestamp = Math.floor(Date.now() / 1000), nonce = randomUUID();
          const credential = change === 'token-expiry'
            ? signLicenseToken({ ...claims, bid: sourceBuildId, exp: timestamp + 100, grc: 600 },
              loadPrivateKey(decryptSecret(signing.private_key_enc))) : token;
          const digest = operation === 'request' ? observedDigest : '';
          const boundJob = operation === 'request' ? '' : jobId;
          const boundOutcome = operation === 'outcome' ? 'install_failed' : '';
          pending = app.inject({ method: 'POST', url: `/v1/license/recovery/${operation}`,
            payload: { token: credential, serverFingerprint: fingerprint, timestamp, nonce,
              ...(digest ? { observedDigest: digest } : {}), ...(boundJob ? { jobId: boundJob } : {}),
              ...(boundOutcome ? { outcome: boundOutcome } : {}),
              ...identityFields(installation, credential, fingerprint, operation, timestamp, nonce,
                digest, boundJob, boundOutcome) } });
          const deadline = Date.now() + 5000;
          let waiting = false;
          while (!waiting && Date.now() < deadline) {
            waiting = (await getPool().query<{ waiting: boolean }>(
              'SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1::int=ANY(pg_blocking_pids(pid))) AS waiting',
              [blockerPid],
            )).rows[0]!.waiting;
            if (!waiting) await new Promise((ok) => setTimeout(ok, 20));
          }
          expect(waiting, `${operation}/${change}`).toBe(true);
          if (change === 'license') {
            await blocker.query("UPDATE licenses SET status='revoked' WHERE id=$1", [licenseId]);
          } else if (change === 'activation') {
            await blocker.query("UPDATE license_activations SET status='deactivated' WHERE license_id=$1 AND device_id=$2",
              [licenseId, fingerprint]);
          } else if (change === 'key') {
            await blocker.query("UPDATE recovery_installations SET status='revoked' WHERE license_id=$1 AND installation_id=$2",
              [licenseId, installationIdForRace]);
          } else {
            if (change === 'license-expiry') {
              await blocker.query("UPDATE licenses SET expires_at=now()+interval '100 seconds' WHERE id=$1", [licenseId]);
            }
            // Advance only the API clock while an actual database lock is held.
            const advanced = Date.now() + (change === 'proof-expiry' ? 301_000 : 200_000);
            clock = vi.spyOn(Date, 'now').mockReturnValue(advanced);
          }
          await blocker.query('COMMIT'); released = true;
          expect((await pending).statusCode, `${operation}/${change}`).toBe(403);
          expect((await getPool().query<{ status: string }>(
            'SELECT status FROM tamper_recovery_jobs WHERE id=$1', [jobId],
          )).rows[0]!.status).toBe('queued');
        } finally {
          if (!released) await blocker.query('ROLLBACK');
          blocker.release();
          if (pending) await pending;
          clock?.mockRestore();
          // These exact rows belong to this isolated test fixture.
          await getPool().query("UPDATE licenses SET status='active',expires_at=NULL WHERE id=$1", [licenseId]);
          await getPool().query("UPDATE license_activations SET status='active' WHERE license_id=$1 AND device_id=$2",
            [licenseId, fingerprint]);
          await getPool().query("UPDATE recovery_installations SET status='active' WHERE license_id=$1 AND installation_id=$2",
            [licenseId, installationIdForRace]);
        }
      }

      const replay = await app.inject({ method: 'POST', url: '/v1/license/recovery/request', payload: firstBody });
      expect(replay.statusCode).toBe(200);
      expect(replay.json().jobId).toBe(jobId);
      const conflictingDigest = await app.inject({
        method: 'POST', url: '/v1/license/recovery/request',
        payload: body(randomUUID(), 'request', 'b'.repeat(64)),
      });
      expect(conflictingDigest.statusCode).toBe(409);
      const forged = await app.inject({ method: 'POST', url: '/v1/license/recovery/request',
        payload: { ...body(randomUUID()), installationSignature: 'A'.repeat(86) } });
      expect(forged.statusCode).toBe(403);
      const copiedJarProof = body(randomUUID());
      const legacyOnly = { ...copiedJarProof, installationPublicKey: undefined, installationSignature: undefined };
      expect((await app.inject({ method: 'POST', url: '/v1/license/recovery/request',
        payload: legacyOnly })).statusCode).toBe(403);
      const stolenTokenKey = generateKeyPairSync('ed25519');
      const stolen = identityFields({ ...installation, privateKey: stolenTokenKey.privateKey }, token,
        fingerprint, 'request', copiedJarProof.timestamp, copiedJarProof.nonce, observedDigest);
      expect((await app.inject({ method: 'POST', url: '/v1/license/recovery/request',
        payload: { ...copiedJarProof, ...stolen } })).statusCode).toBe(403);
      expect((await app.inject({ method: 'POST', url: '/v1/license/recovery/request',
        payload: { ...copiedJarProof, observedDigest: 'c'.repeat(64) } })).statusCode).toBe(403);
      for (const payload of [null, [], 0, { ...claims, bid: 'not-a-uuid' }, { ...claims, lid: {} }]) {
        const malformed = `${Buffer.from(JSON.stringify(payload)).toString('base64url')}.${'a'.repeat(86)}`;
        expect((await app.inject({ method: 'POST', url: '/v1/license/recovery/request',
          payload: { ...body(randomUUID()), token: malformed } })).statusCode).toBe(403);
      }
      const staleTime = Math.floor(Date.now() / 1000) - 301, staleNonce = randomUUID();
      expect((await app.inject({ method: 'POST', url: '/v1/license/recovery/request',
        payload: { token, serverFingerprint: fingerprint, timestamp: staleTime, nonce: staleNonce, observedDigest,
          ...identityFields(installation, token, fingerprint, 'request', staleTime, staleNonce, observedDigest) } }))
        .statusCode).toBe(403);
      expect((await app.inject({ method: 'POST', url: '/v1/license/recovery/status',
        payload: { ...body(randomUUID()), jobId } })).statusCode).toBe(403);
      const wrongProjectToken = signLicenseToken({ ...claims, bid: sourceBuildId, pid: randomUUID() },
        loadPrivateKey(decryptSecret(signing.private_key_enc)));
      const crossProject = await app.inject({ method: 'POST', url: '/v1/license/recovery/request',
        payload: { ...body(randomUUID()), token: wrongProjectToken } });
      expect(crossProject.statusCode).toBe(403);

      const parallel = await Promise.all(Array.from({ length: 4 }, () => app.inject({
        method: 'POST', url: '/v1/license/recovery/request', payload: body(randomUUID()),
      })));
      expect(parallel.every((response) => response.statusCode === 200 && response.json().jobId === jobId))
        .toBe(true);
      for (let batch = 0; batch < 20; batch++) {
        const storm = await Promise.all(Array.from({ length: 50 }, () => app.inject({
          method: 'POST', url: '/v1/license/recovery/request', payload: firstBody,
        })));
        expect(storm.every((response) => response.statusCode === 200 && response.json().jobId === jobId))
          .toBe(true);
      }
      const count = (await getPool().query<{ n: string }>(
        `SELECT count(*)::text AS n FROM tamper_recovery_jobs WHERE source_build_id=$1`,
        [sourceBuildId],
      )).rows[0]!.n;
      expect(Number(count)).toBe(1);
      const consumedNonces = (await getPool().query<{ n: string }>(
        `SELECT count(*)::text AS n FROM tamper_recovery_nonces WHERE source_build_id=$1`,
        [sourceBuildId],
      )).rows[0]!.n;
      expect(Number(consumedNonces)).toBe(1);

      const secondFingerprint = 'f'.repeat(64);
      const secondActivation = await app.inject({ method: 'POST', url: '/v1/license/activate',
        payload: { licenseKey: created.json().license.license_key, deviceId: secondFingerprint } });
      expect(secondActivation.statusCode).toBe(200);
      const secondClaims = JSON.parse(Buffer.from((secondActivation.json().token as string).split('.')[0]!,
        'base64url').toString('utf8')) as LicenseClaims;
      const secondToken = signLicenseToken({ ...secondClaims, bid: sourceBuildId },
        loadPrivateKey(decryptSecret(signing.private_key_enc)));
      const secondTimestamp = Math.floor(Date.now() / 1000);
      const secondNonce = randomUUID();
      const secondInstallation = generateKeyPairSync('ed25519');
      const second = await app.inject({ method: 'POST', url: '/v1/license/recovery/request',
        payload: { token: secondToken, serverFingerprint: secondFingerprint,
          timestamp: secondTimestamp, nonce: secondNonce, observedDigest,
          ...identityFields(secondInstallation, secondToken, secondFingerprint, 'request',
            secondTimestamp, secondNonce, observedDigest) } });
      expect(second.statusCode).toBe(200);
      expect(second.json().jobId).not.toBe(jobId);
      const crossNonce = randomUUID();
      const crossStatus = await app.inject({ method: 'POST', url: '/v1/license/recovery/status',
        payload: { token: secondToken, serverFingerprint: secondFingerprint, timestamp: secondTimestamp,
          nonce: crossNonce, jobId,
          ...identityFields(secondInstallation, secondToken, secondFingerprint, 'status',
            secondTimestamp, crossNonce, '', jobId) } });
      expect(crossStatus.statusCode).toBe(404);
      const secondJobId = second.json().jobId as string;
      await getPool().query(`UPDATE tamper_recovery_jobs SET status='ready' WHERE id=$1`, [secondJobId]);
      const installedNonce = randomUUID(), installedTime = Math.floor(Date.now() / 1000);
      const installedBody = { token: secondToken, serverFingerprint: secondFingerprint,
        timestamp: installedTime, nonce: installedNonce, jobId: secondJobId,
        ...identityFields(secondInstallation, secondToken, secondFingerprint, 'installed',
          installedTime, installedNonce, '', secondJobId) };
      for (let attempt = 0; attempt < 2; attempt++) {
        expect((await app.inject({ method: 'POST', url: '/v1/license/recovery/installed',
          payload: installedBody })).statusCode).toBe(200);
      }
      const statusNonce = randomUUID();
      const installedStatus = await app.inject({ method: 'POST', url: '/v1/license/recovery/status',
        payload: { token: secondToken, serverFingerprint: secondFingerprint, timestamp: installedTime,
          nonce: statusNonce, jobId: secondJobId,
          ...identityFields(secondInstallation, secondToken, secondFingerprint, 'status',
            installedTime, statusNonce, '', secondJobId) } });
      expect(installedStatus.json().status).toBe('installed');
      const furtherInstallations = await Promise.all(Array.from({ length: 8 }, async () => {
        const key = generateKeyPairSync('ed25519');
        const nonce = randomUUID(), timestamp = Math.floor(Date.now() / 1000);
        return app.inject({ method: 'POST', url: '/v1/license/recovery/request',
          payload: { token, serverFingerprint: fingerprint, timestamp, nonce, observedDigest,
            ...identityFields(key, token, fingerprint, 'request', timestamp, nonce, observedDigest) } });
      }));
      expect(furtherInstallations.every((response) => response.statusCode === 200)).toBe(true);
      expect(new Set([jobId, second.json().jobId, ...furtherInstallations.map((r) => r.json().jobId)]).size)
        .toBe(10);

      await getPool().query(`UPDATE tamper_recovery_jobs SET status='ready' WHERE id=$1`, [jobId]);
      const outcomeNonce = randomUUID();
      const outcomeTimestamp = Math.floor(Date.now() / 1000);
      const outcome = await app.inject({ method: 'POST', url: '/v1/license/recovery/outcome',
        payload: { token, serverFingerprint: fingerprint, timestamp: outcomeTimestamp,
          nonce: outcomeNonce, jobId, outcome: 'superseded',
          ...identityFields(installation, token, fingerprint, 'outcome', outcomeTimestamp,
            outcomeNonce, '', jobId, 'superseded') } });
      expect(outcome.statusCode).toBe(200);
      const recordedOutcome = (await getPool().query<{ status: string; error_code: string }>(
        `SELECT status,error_code FROM tamper_recovery_jobs WHERE id=$1`, [jobId],
      )).rows[0]!;
      expect(recordedOutcome).toMatchObject({ status: 'failed', error_code: 'superseded' });
      const repeatedOutcome = await app.inject({ method: 'POST', url: '/v1/license/recovery/outcome',
        payload: { token, serverFingerprint: fingerprint, timestamp: outcomeTimestamp,
          nonce: outcomeNonce, jobId, outcome: 'superseded',
          ...identityFields(installation, token, fingerprint, 'outcome', outcomeTimestamp,
            outcomeNonce, '', jobId, 'superseded') } });
      expect(repeatedOutcome.statusCode).toBe(409);

      const replayAfterClose = await app.inject({ method: 'POST', url: '/v1/license/recovery/request',
        payload: firstBody });
      expect(replayAfterClose.statusCode).toBe(403);
      const cooled = await app.inject({ method: 'POST', url: '/v1/license/recovery/request',
        payload: body(randomUUID()) });
      expect(cooled.statusCode).toBe(429);

      await getPool().query(
        `UPDATE tamper_recovery_jobs SET status='ready',updated_at=now()-interval '25 hours' WHERE id=$1`,
        [jobId],
      );
      const { retireStaleRecoveryJobs } = await import('./lib/recovery-maintenance.js');
      expect(await retireStaleRecoveryJobs(sourceBuildId)).toBe(1);
      const retired = (await getPool().query<{ status: string; error_code: string }>(
        `SELECT status,error_code FROM tamper_recovery_jobs WHERE id=$1`, [jobId],
      )).rows[0]!;
      expect(retired).toMatchObject({ status: 'failed', error_code: 'stale' });
      const installations = await app.inject({ method: 'GET', url: `/licenses/${licenseId}/recovery-installations`,
        cookies: { session: aCookie } });
      expect(installations.statusCode).toBe(200);
      expect(installations.json().installations).toHaveLength(10);
      expect((await app.inject({ method: 'GET', url: `/licenses/${licenseId}/recovery-installations`,
        cookies: { session: bCookie } })).statusCode).toBe(404);
      const installationId = createHash('sha256').update(rawPublic(installation.publicKey)).digest('hex');
      const revoked = await app.inject({ method: 'POST',
        url: `/licenses/${licenseId}/recovery-installations/${installationId}/revoke`,
        cookies: { session: aCookie } });
      expect(revoked.statusCode).toBe(200);
      expect((await app.inject({ method: 'POST', url: '/v1/license/recovery/request',
        payload: body(randomUUID()) })).statusCode).toBe(403);
    } finally {
      if (previousGate == null) delete process.env.BASTION_AUTO_RECOVERY_EXPERIMENTAL;
      else process.env.BASTION_AUTO_RECOVERY_EXPERIMENTAL = previousGate;
      await getPool().query(`DELETE FROM builds WHERE recovery_of=$1`, [sourceBuildId]);
      await getPool().query(`DELETE FROM builds WHERE id=$1`, [sourceBuildId]);
      await getPool().query(`DELETE FROM uploads WHERE id=$1`, [uploadId]);
      await getPool().query(`DELETE FROM recovery_installations WHERE license_id=$1`, [licenseId]);
    }
  });
});

