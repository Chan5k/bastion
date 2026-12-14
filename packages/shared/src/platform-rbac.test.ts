import { describe, expect, it } from 'vitest';
import {
  canChangePlatformRole,
  isPlatformStaff,
  isPlatformSuperuser,
  platformPermissionsFor,
  platformRoleHas,
} from './platform-rbac.js';

describe('platform RBAC matrix', () => {
  it('user has NO platform-admin permissions', () => {
    expect(platformPermissionsFor('user')).toHaveLength(0);
    expect(platformRoleHas('user', 'platform.users.read')).toBe(false);
    expect(isPlatformStaff('user')).toBe(false);
    expect(isPlatformSuperuser('user')).toBe(false);
  });

  it('analyst is read-only (no destructive/mutating permissions)', () => {
    expect(platformRoleHas('analyst', 'platform.users.read')).toBe(true);
    expect(platformRoleHas('analyst', 'platform.audit.read')).toBe(true);
    expect(platformRoleHas('analyst', 'platform.users.suspend')).toBe(false);
    expect(platformRoleHas('analyst', 'platform.users.delete')).toBe(false);
    expect(platformRoleHas('analyst', 'platform.credits.adjust')).toBe(false);
    expect(platformRoleHas('analyst', 'platform.support.access')).toBe(false);
    expect(isPlatformSuperuser('analyst')).toBe(false);
  });

  it('support gets non-destructive support actions but not suspend/delete/revoke/adjust', () => {
    expect(platformRoleHas('support', 'platform.support.access')).toBe(true);
    expect(platformRoleHas('support', 'platform.licenses.reactivate')).toBe(true);
    expect(platformRoleHas('support', 'platform.users.sessions.revoke')).toBe(true);
    expect(platformRoleHas('support', 'platform.users.suspend')).toBe(false);
    expect(platformRoleHas('support', 'platform.users.delete')).toBe(false);
    expect(platformRoleHas('support', 'platform.licenses.revoke')).toBe(false);
    expect(platformRoleHas('support', 'platform.credits.adjust')).toBe(false);
    expect(platformRoleHas('support', 'platform.admins.manage')).toBe(false);
  });

  it('admin gets broad operational control but NOT ownership/settings management', () => {
    expect(platformRoleHas('admin', 'platform.users.suspend')).toBe(true);
    expect(platformRoleHas('admin', 'platform.users.delete')).toBe(true);
    expect(platformRoleHas('admin', 'platform.licenses.create')).toBe(true);
    expect(platformRoleHas('admin', 'platform.credits.adjust')).toBe(true);
    expect(platformRoleHas('admin', 'platform.projects.transfer')).toBe(true);
    // Owner-only capabilities are denied to admin:
    expect(platformRoleHas('admin', 'platform.admins.manage')).toBe(false);
    expect(platformRoleHas('admin', 'platform.settings.manage')).toBe(false);
    expect(isPlatformSuperuser('admin')).toBe(true);
  });

  it('owner has every platform permission', () => {
    expect(platformRoleHas('owner', 'platform.admins.manage')).toBe(true);
    expect(platformRoleHas('owner', 'platform.settings.manage')).toBe(true);
    expect(platformRoleHas('owner', 'platform.users.delete')).toBe(true);
    expect(isPlatformSuperuser('owner')).toBe(true);
  });
});

describe('canChangePlatformRole — ownership protection', () => {
  const base = {
    actorUserId: 'actor',
    targetUserId: 'target',
    ownerCount: 2,
  };

  it('an ADMIN cannot create/grant an owner (privilege escalation blocked)', () => {
    const r = canChangePlatformRole({
      ...base,
      actorRole: 'admin',
      targetCurrentRole: 'user',
      nextRole: 'owner',
    });
    expect(r.allowed).toBe(false);
  });

  it('an ADMIN cannot promote themselves to OWNER', () => {
    const r = canChangePlatformRole({
      actorUserId: 'x',
      targetUserId: 'x',
      ownerCount: 2,
      actorRole: 'admin',
      targetCurrentRole: 'admin',
      nextRole: 'owner',
    });
    expect(r.allowed).toBe(false);
  });

  it('an ADMIN cannot alter an existing OWNER', () => {
    const r = canChangePlatformRole({
      ...base,
      actorRole: 'admin',
      targetCurrentRole: 'owner',
      nextRole: 'user',
    });
    expect(r.allowed).toBe(false);
  });

  it('the LAST owner cannot be demoted (even by an owner)', () => {
    const r = canChangePlatformRole({
      ...base,
      ownerCount: 1,
      actorRole: 'owner',
      targetCurrentRole: 'owner',
      nextRole: 'admin',
    });
    expect(r.allowed).toBe(false);
  });

  it('an owner CAN demote a non-final owner and promote users', () => {
    expect(
      canChangePlatformRole({ ...base, ownerCount: 2, actorRole: 'owner', targetCurrentRole: 'owner', nextRole: 'admin' }).allowed,
    ).toBe(true);
    expect(
      canChangePlatformRole({ ...base, actorRole: 'owner', targetCurrentRole: 'user', nextRole: 'admin' }).allowed,
    ).toBe(true);
  });

  it('a SUPPORT/ANALYST cannot manage roles at all', () => {
    expect(canChangePlatformRole({ ...base, actorRole: 'support', targetCurrentRole: 'user', nextRole: 'analyst' }).allowed).toBe(false);
    expect(canChangePlatformRole({ ...base, actorRole: 'analyst', targetCurrentRole: 'user', nextRole: 'support' }).allowed).toBe(false);
  });
});
