// Failure counters that cannot be derived from accepted jobs. These are
// intentionally process-local to avoid a database write for every forged call.
const startedAt = new Date().toISOString();
let rateLimited = 0;
let signatureFailures = 0;
let requests = 0;

export function recoveryMetric(name: 'request' | 'rate_limited' | 'signature_failure'): void {
  if (name === 'rate_limited') rateLimited++;
  else if (name === 'signature_failure') signatureFailures++;
  else requests++;
}

export function recoveryProcessMetrics() {
  return {
    since: startedAt,
    recovery_requests_total: requests,
    recovery_rate_limited_total: rateLimited,
    recovery_signature_failure_total: signatureFailures,
  };
}
