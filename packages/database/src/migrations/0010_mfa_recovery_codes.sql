-- MFA secrets use users.mfa_secret and are encrypted by the API before storage.
-- Recovery codes are random bearer credentials; only SHA-256 hashes are retained.
CREATE TABLE mfa_recovery_codes (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash  TEXT NOT NULL,
  used_at    TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (user_id, code_hash)
);

CREATE INDEX idx_mfa_recovery_codes_active
  ON mfa_recovery_codes(user_id) WHERE used_at IS NULL;
