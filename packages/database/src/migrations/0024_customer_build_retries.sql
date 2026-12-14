ALTER TABLE builds ADD COLUMN retry_of UUID REFERENCES builds(id) ON DELETE SET NULL;

CREATE UNIQUE INDEX builds_one_retry_per_attempt ON builds(retry_of)
  WHERE retry_of IS NOT NULL;
