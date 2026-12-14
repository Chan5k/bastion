ALTER TABLE api_keys
  ADD COLUMN description TEXT,
  ADD COLUMN expires_at TIMESTAMPTZ,
  ADD COLUMN delegated_scopes BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE builds
  ADD COLUMN idempotency_key UUID,
  ADD COLUMN request_hash TEXT;

CREATE UNIQUE INDEX builds_project_idempotency
  ON builds(organization_id, project_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;
