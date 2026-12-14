import type { Permission } from '@bastion/shared';

export const CUSTOMER_SCOPES = [
  'project:read',
  'project:write',
  'project:delete',
  'build:read',
  'build:start',
  'license:read',
  'security:read',
  'billing:read',
  'sentinel:read',
  'sentinel:write',
  'sentinel:scan',
  'sentinel:delete',
] as const satisfies readonly Permission[];

export const ORGANIZATION_SCOPES: ReadonlySet<Permission> = new Set([
  'billing:read',
  'security:read',
  'sentinel:read',
  'sentinel:write',
  'sentinel:scan',
  'sentinel:delete',
]);
