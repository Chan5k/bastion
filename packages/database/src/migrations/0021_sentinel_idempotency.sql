ALTER TABLE sentinel_scans ADD COLUMN idempotency_key UUID;
CREATE UNIQUE INDEX sentinel_scan_idempotency ON sentinel_scans(organization_id,idempotency_key) WHERE idempotency_key IS NOT NULL;
