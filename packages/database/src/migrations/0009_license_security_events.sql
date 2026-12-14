-- Privacy-minimal runtime security telemetry. No full IP, hostname, usernames,
-- paths, logs, or arbitrary payloads are stored.
CREATE TABLE IF NOT EXISTS license_security_events (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  license_id          UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  organization_id     UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id          UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  event_type          TEXT NOT NULL CHECK (event_type IN ('activation','tamper_detected','integrity_mismatch')),
  server_fingerprint  TEXT NOT NULL,
  app_version         TEXT,
  detail              TEXT,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_license_security_events_license
  ON license_security_events(license_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_license_security_events_project
  ON license_security_events(project_id, created_at DESC);
