/**
 * Plan definitions and limits. Limits are enforced server-side (API + worker
 * admission), never in the worker's protection logic and never client-side.
 */
// Order is tier rank, lowest → highest. `bastion_max` is the supreme tier and
// must remain LAST.
export const PLANS = ['free', 'developer', 'pro', 'team', 'enterprise', 'bastion_max'] as const;
export type Plan = (typeof PLANS)[number];

export interface PlanLimits {
  maxProjects: number;
  /** Build minutes per calendar month. */
  buildMinutesPerMonth: number;
  maxArtifactBytes: number;
  maxTeamMembers: number;
  /** Total license activations across all of the org's licenses. */
  maxLicenseActivations: number;
  /** API requests per minute (per org). */
  apiRequestsPerMinute: number;
  auditLogRetentionDays: number;
}

const GB = 1024 ** 3;

export const PLAN_LIMITS: Record<Plan, PlanLimits> = {
  free: {
    maxProjects: 1,
    buildMinutesPerMonth: 60,
    maxArtifactBytes: 1 * GB,
    maxTeamMembers: 1,
    maxLicenseActivations: 50,
    apiRequestsPerMinute: 60,
    auditLogRetentionDays: 7,
  },
  developer: {
    maxProjects: 3,
    buildMinutesPerMonth: 300,
    maxArtifactBytes: 2 * GB,
    maxTeamMembers: 2,
    maxLicenseActivations: 1_000,
    apiRequestsPerMinute: 120,
    auditLogRetentionDays: 30,
  },
  pro: {
    maxProjects: 15,
    buildMinutesPerMonth: 1_500,
    maxArtifactBytes: 4 * GB,
    maxTeamMembers: 8,
    maxLicenseActivations: 25_000,
    apiRequestsPerMinute: 600,
    auditLogRetentionDays: 180,
  },
  team: {
    maxProjects: 50,
    buildMinutesPerMonth: 6_000,
    maxArtifactBytes: 8 * GB,
    maxTeamMembers: 30,
    maxLicenseActivations: 250_000,
    apiRequestsPerMinute: 2_000,
    auditLogRetentionDays: 365,
  },
  // Enterprise is generous-but-FINITE. Truly unlimited (∞) quotas are reserved
  // for Bastion MAX, so the supreme tier is a real step up on limits, not just
  // capabilities.
  enterprise: {
    maxProjects: 500,
    buildMinutesPerMonth: 60_000,
    maxArtifactBytes: 32 * GB,
    maxTeamMembers: 500,
    maxLicenseActivations: 5_000_000,
    apiRequestsPerMinute: 10_000,
    auditLogRetentionDays: 730,
  },
  // Bastion MAX — the supreme tier. Strictly ≥ enterprise on every limit; the
  // only tier with unlimited (∞) core quotas.
  bastion_max: {
    maxProjects: Number.MAX_SAFE_INTEGER,
    buildMinutesPerMonth: Number.MAX_SAFE_INTEGER,
    maxArtifactBytes: 64 * GB,
    maxTeamMembers: Number.MAX_SAFE_INTEGER,
    maxLicenseActivations: Number.MAX_SAFE_INTEGER,
    apiRequestsPerMinute: 20_000,
    auditLogRetentionDays: 1_095,
  },
};
