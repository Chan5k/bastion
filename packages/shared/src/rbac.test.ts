import { describe, expect, it } from 'vitest';
import { canManageRole, permissionsFor, roleHas } from './rbac.js';

describe('RBAC', () => {
  it('viewer cannot write projects or start builds', () => {
    expect(roleHas('viewer', 'project:read')).toBe(true);
    expect(roleHas('viewer', 'project:write')).toBe(false);
    expect(roleHas('viewer', 'build:start')).toBe(false);
  });

  it('developer can start builds and manage license lifecycle but not bill', () => {
    expect(roleHas('developer', 'build:start')).toBe(true);
    expect(roleHas('developer', 'license:write')).toBe(true);
    expect(roleHas('developer', 'billing:manage')).toBe(false);
    expect(roleHas('developer', 'license:revoke')).toBe(false);
  });

  it('owner has every permission', () => {
    expect(permissionsFor('owner')).toContain('org:manage');
    expect(permissionsFor('owner')).toContain('billing:manage');
  });

  it('role management respects rank and self-privilege limits', () => {
    expect(canManageRole('admin', 'developer')).toBe(true);
    expect(canManageRole('admin', 'admin')).toBe(false); // cannot manage equal rank
    expect(canManageRole('developer', 'viewer')).toBe(false); // developer is not a manager
    expect(canManageRole('owner', 'admin')).toBe(true);
  });
});
