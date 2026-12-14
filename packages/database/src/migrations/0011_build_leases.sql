-- Per-attempt capabilities prevent a worker holding the shared bootstrap token
-- from mutating builds it did not claim. Stale attempts are recoverable and
-- bounded so an unhealthy job cannot remain running forever or retry forever.
ALTER TABLE builds
  ADD COLUMN IF NOT EXISTS lease_token UUID,
  ADD COLUMN IF NOT EXISTS attempt_count INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_builds_stale_running
  ON builds(heartbeat_at)
  WHERE status = 'running';
