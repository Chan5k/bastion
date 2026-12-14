-- Quota checks must not scan an organization's lifetime recovery history.
CREATE INDEX IF NOT EXISTS idx_recovery_org_time
  ON tamper_recovery_jobs(organization_id,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_recovery_org_active
  ON tamper_recovery_jobs(organization_id)
  WHERE status IN ('queued','building','ready');
CREATE INDEX IF NOT EXISTS idx_recovery_installation_time
  ON tamper_recovery_jobs(source_build_id,installation_fingerprint,created_at DESC);
