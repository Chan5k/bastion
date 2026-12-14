-- Recovery jobs reference immutable, server-held originals and the normal build queue.
ALTER TABLE builds
  ADD COLUMN IF NOT EXISTS build_seed TEXT,
  ADD COLUMN IF NOT EXISTS trusted_original_key TEXT,
  ADD COLUMN IF NOT EXISTS recovery_of UUID REFERENCES builds(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_builds_recovery_of ON builds(recovery_of)
  WHERE recovery_of IS NOT NULL;

CREATE TABLE IF NOT EXISTS tamper_recovery_jobs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  source_build_id UUID NOT NULL REFERENCES builds(id) ON DELETE CASCADE,
  replacement_build_id UUID REFERENCES builds(id) ON DELETE SET NULL,
  license_id UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  installation_fingerprint TEXT NOT NULL,
  request_nonce TEXT NOT NULL,
  observed_digest TEXT,
  status TEXT NOT NULL CHECK (status IN ('queued','building','ready','installed','failed')),
  error_code TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ,
  UNIQUE (source_build_id, installation_fingerprint, request_nonce)
);
CREATE INDEX IF NOT EXISTS idx_recovery_project_time
  ON tamper_recovery_jobs(project_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_recovery_single_flight
  ON tamper_recovery_jobs(source_build_id, installation_fingerprint)
  WHERE status IN ('queued','building','ready');

CREATE TABLE IF NOT EXISTS tamper_recovery_nonces (
  source_build_id UUID NOT NULL REFERENCES builds(id) ON DELETE CASCADE,
  installation_fingerprint TEXT NOT NULL,
  nonce TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (source_build_id, installation_fingerprint, nonce)
);
CREATE INDEX IF NOT EXISTS idx_recovery_nonces_created
  ON tamper_recovery_nonces(created_at);
