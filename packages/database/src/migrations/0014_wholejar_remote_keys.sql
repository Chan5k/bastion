-- Per-build class decryption keys stay on the platform, encrypted at rest.
CREATE TABLE IF NOT EXISTS wholejar_remote_keys (
  build_id UUID PRIMARY KEY REFERENCES builds(id) ON DELETE CASCADE,
  license_id UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  key_enc TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_wholejar_remote_keys_license
  ON wholejar_remote_keys(license_id);
