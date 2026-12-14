-- 0005_plugin_licensing.sql
-- Production-grade plugin licensing enhancements

-- 1. Project-level licensing configuration
ALTER TABLE projects ADD COLUMN IF NOT EXISTS licensing_enabled BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE projects ADD COLUMN IF NOT EXISTS default_grace_period_seconds INTEGER NOT NULL DEFAULT 259200;

-- 2. Enhanced license metadata, bindings, and constraints
ALTER TABLE licenses ADD COLUMN IF NOT EXISTS name TEXT;
ALTER TABLE licenses ADD COLUMN IF NOT EXISTS customer_name TEXT;
ALTER TABLE licenses ADD COLUMN IF NOT EXISTS allowed_versions TEXT;
ALTER TABLE licenses ADD COLUMN IF NOT EXISTS server_binding JSONB NOT NULL DEFAULT '[]';
ALTER TABLE licenses ADD COLUMN IF NOT EXISTS grace_period_seconds INTEGER NOT NULL DEFAULT 259200;
ALTER TABLE licenses ADD COLUMN IF NOT EXISTS notes TEXT;
ALTER TABLE licenses ADD COLUMN IF NOT EXISTS protected_build_id UUID REFERENCES builds(id) ON DELETE SET NULL;

-- 3. Build-to-license association
ALTER TABLE builds ADD COLUMN IF NOT EXISTS license_id UUID REFERENCES licenses(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_builds_license ON builds(license_id) WHERE license_id IS NOT NULL;

-- 4. License validation & audit history table
CREATE TABLE IF NOT EXISTS license_validations (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  license_id          UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  organization_id     UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id          UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  server_fingerprint  TEXT,
  domain              TEXT,
  app_version         TEXT,
  ip_prefix           TEXT,
  verdict             TEXT NOT NULL,
  reason              TEXT,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_validations_license ON license_validations(license_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_validations_project ON license_validations(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_validations_org ON license_validations(organization_id, created_at DESC);
