import { createHash, randomUUID } from 'node:crypto';
import { query, withTransaction } from '@bastion/database';
import {
  sentinelConfig,
  planLimits,
  Report,
  GeminiProvider,
  ProviderFailure,
  investigationContext,
  validateInvestigations,
  type AIProvider,
} from '@bastion/sentinel';

/** PostgreSQL reservation serializes account-wide budgets across workers/restarts. Sent requests are never refunded. */
export async function reserveAI(investigationId: string, orgId: string, estimatedTokens: number) {
  const config = sentinelConfig();
  if (estimatedTokens > config.aiTokensPerMinute)
    throw new ProviderFailure('context_token_budget_exceeded');
  const account = createHash('sha256').update(`gemini:${config.aiAccount}`).digest('hex');
  return withTransaction(async (c) => {
    await c.query("SELECT pg_advisory_xact_lock(hashtext('sentinel-ai:'||$1))", [account]);
    if (config.aiPublicTestOnly) {
      const scan = (
        await c.query(
          'SELECT s.policy FROM sentinel_ai_investigations a JOIN sentinel_scans s ON s.id=a.scan_id WHERE a.id=$1 AND a.organization_id=$2',
          [investigationId, orgId],
        )
      ).rows[0];
      if (scan?.policy?.aiPublicTestConfirmed !== true)
        throw new ProviderFailure('public_test_confirmation_required');
    }
    const grant = (
      await c.query(
        "SELECT * FROM sentinel_entitlements WHERE organization_id=$1 AND status='active' AND ai_consent_at IS NOT NULL FOR UPDATE",
        [orgId],
      )
    ).rows[0];
    if (!grant) throw new ProviderFailure('not_authorized');
    const limits = planLimits(grant.plan);
    const used = Number(
      (
        await c.query(
          "SELECT coalesce(sum(quantity),0) total FROM sentinel_usage WHERE organization_id=$1 AND metric='ai' AND period=date_trunc('month',now())::date",
          [orgId],
        )
      ).rows[0].total,
    );
    const counts = (
      await c.query(
        `SELECT count(*) FILTER(WHERE created_at>now()-interval '60 seconds') minute_count,
      count(*) FILTER(WHERE (created_at AT TIME ZONE 'UTC')::date=(now() AT TIME ZONE 'UTC')::date) day_count,
      count(*) FILTER(WHERE status IN ('reserved','sent') AND created_at>now()-interval '120 seconds') concurrent,
      coalesce(sum(greatest(estimated_tokens,coalesce(actual_tokens,0))) FILTER(WHERE created_at>now()-interval '60 seconds'),0) tokens
      FROM sentinel_ai_requests WHERE provider_account=$1 AND created_at>now()-interval '2 days'`,
        [account],
      )
    ).rows[0];
    if (used >= limits.aiPerMonth) throw new ProviderFailure('organization_ai_quota', true, 3600);
    if (Number(counts.day_count) >= config.aiDaily)
      throw new ProviderFailure('daily_ai_quota', true, 3600);
    if (
      Number(counts.minute_count) >= config.aiRpm ||
      Number(counts.concurrent) >= config.aiConcurrent ||
      Number(counts.tokens) + estimatedTokens > config.aiTokensPerMinute
    )
      throw new ProviderFailure('minute_ai_quota', true, 60);
    const id = randomUUID();
    await c.query(
      'INSERT INTO sentinel_ai_requests(id,investigation_id,organization_id,provider_account,model,estimated_tokens) VALUES($1,$2,$3,$4,$5,$6)',
      [id, investigationId, orgId, account, config.aiModel, estimatedTokens],
    );
    await c.query("INSERT INTO sentinel_usage(organization_id,metric,quantity) VALUES($1,'ai',1)", [
      orgId,
    ]);
    return id;
  });
}

export async function processAI(provider?: AIProvider): Promise<boolean> {
  const config = sentinelConfig();
  if (!config.aiEnabled) return false;
  const token = randomUUID();
  const job = await withTransaction(async (c) => {
    await c.query(
      "UPDATE sentinel_ai_investigations SET status='pending',lease_token=NULL WHERE status='running' AND heartbeat_at<now()-interval '120 seconds'",
    );
    return (
      await c.query(
        `UPDATE sentinel_ai_investigations SET status='running',lease_token=$1,heartbeat_at=now() WHERE id=(
      SELECT a.id FROM sentinel_ai_investigations a JOIN sentinel_scans s ON s.id=a.scan_id JOIN sentinel_entitlements e ON e.organization_id=a.organization_id
      WHERE a.status='pending' AND a.next_attempt_at<=now() AND s.status IN ('succeeded','partial') AND s.expires_at>now() AND e.status='active' AND e.ai_consent_at IS NOT NULL
      ORDER BY a.created_at FOR UPDATE OF a SKIP LOCKED LIMIT 1) RETURNING *`,
        [token],
      )
    ).rows[0];
  });
  if (!job) return false;
  await query(
    "UPDATE sentinel_scans SET report=jsonb_set(report,'{ai}', $2::jsonb) WHERE id=$1 AND status IN ('succeeded','partial')",
    [
      job.scan_id,
      JSON.stringify({
        status: 'pending',
        investigations: [],
        detail: 'Gemini investigation is running.',
      }),
    ],
  );
  let requestId: string | undefined;
  try {
    const scan = (
      await query('SELECT report,policy FROM sentinel_scans WHERE id=$1', [job.scan_id])
    ).rows[0];
    if (config.aiPublicTestOnly && scan?.policy?.aiPublicTestConfirmed !== true)
      throw new ProviderFailure('public_test_confirmation_required');
    const report = Report.parse(scan?.report);
    const context = investigationContext(report, config.aiMaxContext);
    if (!(context.findings as unknown[]).length) {
      report.ai = {
        status: 'complete',
        investigations: [],
        detail: 'No deterministic candidates were selected for AI.',
      };
      await finalize(report, []);
      return true;
    }
    // Identical scans in one organization have the same evidence. Reuse only a
    // completed result from this model and the exact same policy and static report.
    const cached = (
      await query(
        `SELECT previous_ai.data FROM sentinel_scans current_scan
         JOIN sentinel_scans previous_scan ON previous_scan.organization_id=current_scan.organization_id
           AND previous_scan.sha256=current_scan.sha256
           AND previous_scan.id<>current_scan.id
           AND previous_scan.policy=current_scan.policy
           AND previous_scan.report-'ai'=current_scan.report-'ai'
         JOIN sentinel_ai_investigations previous_ai ON previous_ai.scan_id=previous_scan.id
         WHERE current_scan.id=$1 AND previous_ai.status='complete'
           AND previous_ai.data IS NOT NULL
           AND previous_scan.report->'ai'->>'status'='complete'
           AND EXISTS (SELECT 1 FROM sentinel_ai_requests request
             WHERE request.investigation_id=previous_ai.id AND request.model=$2 AND request.status='complete')
         ORDER BY previous_scan.created_at DESC LIMIT 1`,
        [job.scan_id, config.aiModel],
      )
    ).rows[0];
    if (cached) {
      const investigations = validateInvestigations({ investigations: cached.data }, report);
      report.ai = {
        status: 'complete',
        investigations,
        detail: 'Reused a completed Gemini investigation for this identical scan.',
      };
      await finalize(report, investigations);
      return true;
    }
    requestId = await reserveAI(
      job.id,
      job.organization_id,
      Buffer.byteLength(JSON.stringify(context), 'utf8') + 4096,
    );
    // Mark sent before network dispatch: an ambiguous crash still consumes the reserved budget.
    await query("UPDATE sentinel_ai_requests SET status='sent' WHERE id=$1", [requestId]);
    await query('UPDATE sentinel_ai_investigations SET attempts=attempts+1 WHERE id=$1', [job.id]);
    const result = await (
      provider ?? new GeminiProvider(config.geminiKey, config.aiModel)
    ).investigate(context);
    const investigations = validateInvestigations(result.data, report);
    report.ai = { status: 'complete', investigations };
    await query(
      "UPDATE sentinel_ai_requests SET status='complete',actual_tokens=$2,finished_at=now() WHERE id=$1",
      [requestId, Math.max(0, Math.ceil(result.tokens || 0))],
    );
    await finalize(report, investigations);
  } catch (error) {
    if (requestId)
      await query("UPDATE sentinel_ai_requests SET status='failed',finished_at=now() WHERE id=$1", [
        requestId,
      ]);
    const problem =
      error instanceof ProviderFailure ? error : new ProviderFailure('ai_processing_failed', false);
    const quota = problem.code.includes('quota');
    const retry = problem.retryable && (quota || Number(job.attempts) < 2);
    const delay = Math.max(
      problem.retryAfterSeconds,
      Math.min(3600, 30 * 2 ** Number(job.attempts) + Math.floor(Math.random() * 10)),
    );
    console.error(
      JSON.stringify({
        event: 'sentinel_ai_request_failed',
        scanId: job.scan_id,
        code: problem.code,
        httpStatus: problem.httpStatus,
        retryScheduled: retry,
      }),
    );
    await withTransaction(async (c) => {
      const changed = await c.query(
        "UPDATE sentinel_ai_investigations SET status=$3,error_code=$4,next_attempt_at=now()+$5*interval '1 second',lease_token=NULL WHERE id=$1 AND lease_token=$2 AND status='running' RETURNING id",
        [job.id, token, retry ? 'pending' : 'unavailable', problem.code, delay],
      );
      if (!changed.rowCount) return;
      await c.query(
        `UPDATE sentinel_scans SET report=jsonb_set(report,'{ai}', $2::jsonb) WHERE id=$1 AND status IN ('succeeded','partial')`,
        [
          job.scan_id,
          JSON.stringify({
            status: retry ? 'pending' : quota ? 'quota_exhausted' : 'unavailable',
            investigations: [],
            detail: retry
              ? quota
                ? 'The AI quota is temporarily exhausted. Investigation will retry automatically.'
                : 'Google could not complete this request. Investigation will retry automatically.'
              : problem.code === 'provider_temporarily_unavailable'
                ? 'Google could not complete the investigation after the automatic retry limit. Static findings remain available.'
                : problem.code,
          }),
        ],
      );
    });
  }
  return true;

  async function finalize(report: unknown, data: unknown) {
    await withTransaction(async (c) => {
      const current = (
        await c.query(
          "SELECT a.id FROM sentinel_ai_investigations a JOIN sentinel_entitlements e USING(organization_id) JOIN sentinel_scans s ON s.id=a.scan_id WHERE a.id=$1 AND a.lease_token=$2 AND a.status='running' AND e.ai_consent_at IS NOT NULL AND e.status='active' AND s.status IN ('succeeded','partial') FOR UPDATE OF a",
          [job.id, token],
        )
      ).rows[0];
      if (!current) return;
      await c.query(
        "UPDATE sentinel_ai_investigations SET status='complete',data=$2,lease_token=NULL,error_code=NULL WHERE id=$1",
        [job.id, JSON.stringify(data)],
      );
      await c.query('UPDATE sentinel_scans SET report=$2 WHERE id=$1', [
        job.scan_id,
        JSON.stringify(report),
      ]);
    });
  }
}
