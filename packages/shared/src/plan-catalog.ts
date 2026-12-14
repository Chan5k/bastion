import { PLANS, PLAN_LIMITS, type Plan, type PlanLimits } from './billing.js';
import {
  capabilitiesForPlan,
  type PlanCapabilityOverrides,
  type ProtectionCapability,
} from './plan-protection.js';

export interface PublicPlan {
  id: Plan;
  limits: PlanLimits;
  capabilities: ProtectionCapability[];
}

/** Public entitlements only: use the same ordered tiers and overrides as build admission. */
export function publicPlanCatalog(overrides?: PlanCapabilityOverrides): PublicPlan[] {
  return PLANS.map((id) => ({
    id,
    limits: PLAN_LIMITS[id],
    capabilities: capabilitiesForPlan(id, overrides).filter(
      (capability) => capability !== 'resistanceBenchmark',
    ),
  }));
}
