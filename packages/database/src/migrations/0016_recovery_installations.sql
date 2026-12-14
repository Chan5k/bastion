-- Recovery identity is independent of a copied protected JAR. The private key
-- remains in installation-side storage; only the raw Ed25519 public key is kept.
CREATE TABLE IF NOT EXISTS recovery_installations (
  license_id UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  installation_id TEXT NOT NULL CHECK (installation_id ~ '^[a-f0-9]{64}$'),
  public_key TEXT NOT NULL CHECK (public_key ~ '^[A-Za-z0-9_-]{43}$'),
  server_fingerprint TEXT NOT NULL CHECK (server_fingerprint ~ '^[a-f0-9]{64}$'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (license_id,installation_id)
);
CREATE INDEX IF NOT EXISTS idx_recovery_installations_org ON recovery_installations(organization_id);
