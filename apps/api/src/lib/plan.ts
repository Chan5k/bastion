import { parsePlanCapabilityOverrides, type PlanCapabilityOverrides } from '@bastion/shared';
import { query } from '@bastion/database';

/**
 * Platform-settings key holding the owner-editable plan → capability overrides.
 * When absent, the built-in defaults in @bastion/shared apply.
 */
export const PLAN_PROTECTION_SETTING = 'plan_protection';

/** Load the current plan capability overrides (empty object when unset/invalid). */
export async function loadPlanOverrides(): Promise<PlanCapabilityOverrides> {
  const { rows } = await query<{ value: unknown }>(
    `SELECT value FROM platform_settings WHERE key = $1`,
    [PLAN_PROTECTION_SETTING],
  );
  if (!rows[0]) return {};
  return parsePlanCapabilityOverrides(rows[0].value);
}
