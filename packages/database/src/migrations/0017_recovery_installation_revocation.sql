ALTER TABLE recovery_installations ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active'
  CHECK (status IN ('active','revoked'));
ALTER TABLE recovery_installations ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;
