import Fastify, { type FastifyInstance } from 'fastify';
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import { AppError, type PlatformRole } from '@bastion/shared';
import type { AuthContext } from '../lib/context.js';

const db = vi.hoisted(() => ({ query: vi.fn(), audit: vi.fn() }));
vi.mock('@bastion/database', () => ({
  query: db.query,
  withTransaction: async (run: (client: unknown) => unknown) => run({ query: db.query }),
}));
vi.mock('../lib/audit.js', () => ({ audit: db.audit }));
import { licenseRoutes } from './licenses.js';
import { adminRoutes } from './admin.js';

const org = '00000000-0000-4000-8000-000000000001';
const tenant = '00000000-0000-4000-8000-000000000002';
const project = '00000000-0000-4000-8000-000000000003';
const otherProject = '00000000-0000-4000-8000-000000000004';
const id = '00000000-0000-4000-8000-000000000005';
const activation = '00000000-0000-4000-8000-000000000006';
const record = {
  id,
  organization_id: tenant,
  project_id: project,
  license_key: 'FULL-LICENSE-KEY',
  expires_at: '2027-01-01T00:00:00Z',
  max_activations: 5,
  max_devices: 2,
  allowed_versions: '2.x',
  status: 'active',
};
const result = (rows: unknown[]) => ({ rows, rowCount: rows.length });
let ctx: AuthContext;
let app: FastifyInstance;

function role(platformRole: PlatformRole) {
  ctx = {
    kind: 'session',
    userId: id,
    actorLabel: 'Staff',
    organizationId: org,
    role: 'owner',
    platformRole,
    isPlatformAdmin: ['owner', 'admin'].includes(platformRole),
  };
}
beforeEach(async () => {
  role('owner');
  db.query.mockReset();
  db.audit.mockReset();
  db.query.mockImplementation(async (sql: string, params: unknown[] = []) => {
    if (sql.startsWith('SELECT organization_id, project_id')) return result([record]);
    if (sql.startsWith('SELECT * FROM projects'))
      return result([{ id: project, organization_id: tenant }]);
    if (sql.startsWith('SELECT license_key, organization_id')) return result([record]);
    if (sql.includes('SELECT l.*') && sql.includes('WHERE l.id=$1')) return result([record]);
    if (sql.includes('UPDATE licenses SET') && sql.includes('name = COALESCE')) {
      return result([
        {
          ...record,
          expires_at: params[12] ? params[3] : record.expires_at,
          max_activations: params[13] ? params[4] : record.max_activations,
          max_devices: params[14] ? params[11] : record.max_devices,
          allowed_versions: params[15] ? params[5] : record.allowed_versions,
        },
      ]);
    }
    if (sql.includes('UPDATE') || sql.includes('DELETE') || sql.includes('INSERT INTO licenses'))
      return result([record]);
    if (sql.includes('count(*)::text FROM license_activations')) return result([{ count: '0' }]);
    return result([]);
  });
  app = Fastify();
  app.addHook('onRequest', async (request) => {
    request.auth = ctx;
  });
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof AppError) return reply.status(error.status).send(error.toJSON());
    return reply
      .status(422)
      .send({ error: { message: error instanceof Error ? error.message : 'Invalid request' } });
  });
  await app.register(licenseRoutes);
  await app.register(adminRoutes);
});
afterEach(async () => {
  await app.close();
});

describe('license administration and tenant confinement', () => {
  it.each(['owner', 'admin'] as const)(
    'allows platform %s to edit another tenant and audits the actual tenant',
    async (platformRole) => {
      role(platformRole);
      const response = await app.inject({
        method: 'PATCH',
        url: `/licenses/${id}`,
        payload: { name: 'Updated' },
      });
      expect(response.statusCode).toBe(200);
      const update = db.query.mock.calls.find(([sql]) => sql.includes('name = COALESCE'))!;
      expect(update[1][10]).toBe(tenant);
      expect(db.audit.mock.calls[0]![0].organizationId).toBe(tenant);
    },
  );
  it('clears nullable access rules without overwriting omitted fields', async () => {
    const omitted = await app.inject({
      method: 'PATCH',
      url: `/licenses/${id}`,
      payload: { name: 'Label' },
    });
    expect(omitted.json().license).toMatchObject({
      expires_at: record.expires_at,
      max_activations: 5,
      max_devices: 2,
      allowed_versions: '2.x',
    });
    const cleared = await app.inject({
      method: 'PATCH',
      url: `/licenses/${id}`,
      payload: {
        expiresAt: null,
        maxActivations: null,
        maxDevices: null,
        allowedVersions: null,
        serverBinding: [],
      },
    });
    expect(cleared.statusCode).toBe(200);
    expect(cleared.json().license).toMatchObject({
      expires_at: null,
      max_activations: null,
      max_devices: null,
      allowed_versions: null,
    });
    const updates = db.query.mock.calls.filter(([sql]) => sql.includes('name = COALESCE'));
    expect(updates[0]![1].slice(12)).toEqual([false, false, false, false]);
    expect(updates[1]![1].slice(12)).toEqual([true, true, true, true]);
    expect(updates[1]![1][6]).toBe('[]');
  });
  it.each(['user', 'support', 'analyst'] as const)(
    'blocks %s from generic management before any database access',
    async (platformRole) => {
      role(platformRole);
      for (const [method, suffix, payload] of [
        ['PATCH', '', { name: 'Blocked' }],
        ['DELETE', '', undefined],
        ['POST', '/suspend', undefined],
        ['POST', '/activations/' + activation + '/deactivate', undefined],
      ] as const) {
        const response = await app.inject({ method, url: `/licenses/${id}${suffix}`, payload });
        expect(response.statusCode).toBe(403);
      }
      expect(db.query).not.toHaveBeenCalled();
    },
  );
  it('hides cross-tenant workspaces from organization owners', async () => {
    role('user');
    const response = await app.inject({ method: 'GET', url: `/licenses/${id}/workspace` });
    expect(response.statusCode).toBe(404);
    expect(db.query).toHaveBeenCalledTimes(1);
  });
  it('confines API key workspace access to its project', async () => {
    role('user');
    ctx = {
      ...ctx,
      kind: 'apikey',
      organizationId: tenant,
      apiKeyProjectId: otherProject,
      apiKeyScopes: ['license:read'],
    };
    expect((await app.inject({ method: 'GET', url: `/licenses/${id}/workspace` })).statusCode).toBe(
      404,
    );
    expect(db.query).toHaveBeenCalledTimes(1);
    db.query.mockClear();
    ctx.apiKeyProjectId = project;
    expect((await app.inject({ method: 'GET', url: `/licenses/${id}/workspace` })).statusCode).toBe(
      200,
    );
  });
  it.each(['support', 'analyst'] as const)(
    'allows %s to read global workspaces but respects action permissions',
    async (platformRole) => {
      role(platformRole);
      expect(
        (await app.inject({ method: 'GET', url: `/admin/licenses/${id}/workspace` })).statusCode,
      ).toBe(200);
      expect(
        (await app.inject({ method: 'POST', url: `/admin/licenses/${id}/revoke` })).statusCode,
      ).toBe(403);
      expect(
        (await app.inject({ method: 'POST', url: `/admin/licenses/${id}/reset_activation` }))
          .statusCode,
      ).toBe(platformRole === 'support' ? 200 : 403);
    },
  );
  it('denies global workspace access to ordinary accounts', async () => {
    role('user');
    expect(
      (await app.inject({ method: 'GET', url: `/admin/licenses/${id}/workspace` })).statusCode,
    ).toBe(403);
    expect(db.query).not.toHaveBeenCalled();
  });
  it('records global lifecycle actions in the license tenant', async () => {
    const response = await app.inject({ method: 'POST', url: `/admin/licenses/${id}/revoke` });
    expect(response.statusCode).toBe(200);
    expect(db.audit.mock.calls[0]![0].organizationId).toBe(tenant);
  });
  it.each(['suspend', 'revoke', 'reactivate'] as const)(
    'targets the actual tenant when performing %s',
    async (action) => {
      expect(
        (await app.inject({ method: 'POST', url: `/licenses/${id}/${action}` })).statusCode,
      ).toBe(200);
      const update = db.query.mock.calls.find(([sql]) => sql.includes('UPDATE licenses'))!;
      expect(update[1][2]).toBe(tenant);
    },
  );
  it.each(['extend', 'revoke'] as const)(
    'confines bulk %s to the requested project and tenant',
    async (action) => {
      expect(
        (
          await app.inject({
            method: 'POST',
            url: '/licenses/bulk',
            payload: { ids: [id], projectId: project, action, extendDays: 30 },
          })
        ).statusCode,
      ).toBe(200);
      const update = db.query.mock.calls.find(([sql]) => sql.includes('UPDATE licenses'))!;
      expect(update[0]).toContain('project_id=$4');
      expect(update[1].slice(2)).toEqual([tenant, project]);
    },
  );
  it('intersects both project restrictions when counting active servers', async () => {
    role('user');
    ctx = {
      ...ctx,
      kind: 'apikey',
      organizationId: tenant,
      apiKeyProjectId: project,
      apiKeyScopes: ['license:read'],
    };
    expect(
      (await app.inject({ method: 'GET', url: `/licenses/summary?projectId=${otherProject}` }))
        .statusCode,
    ).toBe(200);
    const count = db.query.mock.calls.find(([sql]) =>
      sql.includes('JOIN licenses l ON l.id=a.license_id'),
    )!;
    expect(count[1]).toEqual([tenant, project, otherProject]);
    expect(count[0]).toContain('l.project_id=$2');
    expect(count[0]).toContain('l.project_id=$3');
  });
  it('issues cross-tenant licenses and audits their project organization', async () => {
    const response = await app.inject({
      method: 'POST',
      url: `/projects/${project}/licenses`,
      payload: { product: 'Plugin', type: 'lifetime', expiresAt: null },
    });
    expect(response.statusCode).toBe(201);
    const insert = db.query.mock.calls.find(([sql]) => sql.includes('INSERT INTO licenses'))!;
    expect(insert[1][0]).toBe(tenant);
    expect(db.audit.mock.calls[0]![0].organizationId).toBe(tenant);
  });
});
