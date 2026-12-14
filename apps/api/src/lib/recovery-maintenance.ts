import { query } from '@bastion/database';

/** Retire abandoned recovery reservations even when no client polls again. */
export async function retireStaleRecoveryJobs(sourceBuildId?: string): Promise<number> {
  const result = await query(
    `UPDATE tamper_recovery_jobs
        SET status='failed',error_code='stale',updated_at=now(),finished_at=now()
      WHERE ((status='ready' AND updated_at < now()-interval '1 day')
         OR (status IN ('queued','building') AND created_at < now()-interval '1 day'))
        AND ($1::uuid IS NULL OR source_build_id=$1)`,
    [sourceBuildId ?? null],
  );
  return result.rowCount ?? 0;
}
