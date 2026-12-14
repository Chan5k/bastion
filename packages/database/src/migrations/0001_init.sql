-- ===========================================================================
-- Bastion core schema
--
-- Tenancy model: everything hangs off `organizations`. Every tenant-scoped
-- table carries `organization_id` and every query in the API filters on it.
-- Foreign keys cascade within an org so deleting an org is clean.
-- ===========================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS citext;

-- --- identity --------------------------------------------------------------
CREATE TABLE users (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email         CITEXT UNIQUE NOT NULL,
  name          TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  mfa_secret    TEXT,                 -- null until MFA enrolled
  mfa_enabled   BOOLEAN NOT NULL DEFAULT false,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE organizations (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name        TEXT NOT NULL,
  slug        CITEXT UNIQUE NOT NULL,
  plan        TEXT NOT NULL DEFAULT 'free',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE organization_members (
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role            TEXT NOT NULL CHECK (role IN ('owner','admin','developer','viewer')),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, user_id)
);
CREATE INDEX idx_org_members_user ON organization_members(user_id);

CREATE TABLE org_invitations (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  email           CITEXT NOT NULL,
  role            TEXT NOT NULL CHECK (role IN ('admin','developer','viewer')),
  token_hash      TEXT NOT NULL,
  invited_by      UUID REFERENCES users(id) ON DELETE SET NULL,
  accepted_at     TIMESTAMPTZ,
  expires_at      TIMESTAMPTZ NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_invitations_org ON org_invitations(organization_id);

-- --- projects --------------------------------------------------------------
CREATE TABLE projects (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name             TEXT NOT NULL,
  package_name     TEXT,
  application_id   TEXT,
  current_version  TEXT,
  default_profile_id UUID,             -- FK added after protection_profiles
  license_signing_key_id UUID,         -- FK added after signing_keys
  created_by       UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (organization_id, name)
);
CREATE INDEX idx_projects_org ON projects(organization_id);

-- --- protection profiles ---------------------------------------------------
CREATE TABLE protection_profiles (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id       UUID REFERENCES projects(id) ON DELETE CASCADE,
  name             TEXT NOT NULL,
  env              TEXT NOT NULL DEFAULT 'production'
                    CHECK (env IN ('development','staging','production')),
  -- Full ProtectionConfig JSON (validated by zod at the API boundary).
  config           JSONB NOT NULL,
  version          INTEGER NOT NULL DEFAULT 1,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_profiles_org ON protection_profiles(organization_id);
CREATE INDEX idx_profiles_project ON protection_profiles(project_id);

ALTER TABLE projects
  ADD CONSTRAINT fk_projects_default_profile
  FOREIGN KEY (default_profile_id) REFERENCES protection_profiles(id) ON DELETE SET NULL;

-- --- uploads ---------------------------------------------------------------
CREATE TABLE uploads (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id       UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  filename         TEXT NOT NULL,
  kind             TEXT NOT NULL CHECK (kind IN ('zip','apk','aab')),
  size_bytes       BIGINT NOT NULL,
  sha256           TEXT,
  storage_key      TEXT NOT NULL,       -- private object storage key
  status           TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','uploading','completed','failed','expired')),
  analysis         JSONB,               -- AnalysisResult once analyzed
  expires_at       TIMESTAMPTZ NOT NULL,
  created_by       UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_uploads_project ON uploads(project_id);
CREATE INDEX idx_uploads_expiry ON uploads(expires_at) WHERE status <> 'expired';

-- --- builds ----------------------------------------------------------------
CREATE TABLE builds (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id       UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  build_number     INTEGER NOT NULL,    -- monotonically increasing per project
  upload_id        UUID REFERENCES uploads(id) ON DELETE SET NULL,
  profile_id       UUID REFERENCES protection_profiles(id) ON DELETE SET NULL,
  -- Snapshot of config at build time so history is reproducible.
  config_snapshot  JSONB NOT NULL,
  env              TEXT NOT NULL DEFAULT 'production',
  output_format    TEXT NOT NULL DEFAULT 'aab',
  status           TEXT NOT NULL DEFAULT 'queued'
                    CHECK (status IN ('queued','running','succeeded','failed','cancelled')),
  stage            TEXT NOT NULL DEFAULT 'preparing',
  -- Worker coordination (claim + heartbeat).
  worker_id        TEXT,
  claimed_at       TIMESTAMPTZ,
  heartbeat_at     TIMESTAMPTZ,
  error_code       TEXT,
  error_message    TEXT,
  report           JSONB,
  version          TEXT,
  duration_ms      INTEGER,
  created_by       UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at       TIMESTAMPTZ,
  finished_at      TIMESTAMPTZ,
  UNIQUE (project_id, build_number)
);
CREATE INDEX idx_builds_org ON builds(organization_id);
CREATE INDEX idx_builds_project ON builds(project_id, build_number DESC);
-- Fast queue scan for the worker.
CREATE INDEX idx_builds_queue ON builds(created_at) WHERE status = 'queued';

CREATE TABLE build_logs (
  id          BIGSERIAL PRIMARY KEY,
  build_id    UUID NOT NULL REFERENCES builds(id) ON DELETE CASCADE,
  ts          TIMESTAMPTZ NOT NULL DEFAULT now(),
  stage       TEXT NOT NULL,
  level       TEXT NOT NULL CHECK (level IN ('debug','info','warn','error')),
  message     TEXT NOT NULL
);
CREATE INDEX idx_build_logs_build ON build_logs(build_id, id);

CREATE TABLE build_artifacts (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  build_id     UUID NOT NULL REFERENCES builds(id) ON DELETE CASCADE,
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  kind         TEXT NOT NULL
                CHECK (kind IN ('protected_apk','protected_aab','mapping','report','metadata','seeds')),
  filename     TEXT NOT NULL,
  size_bytes   BIGINT NOT NULL,
  sha256       TEXT NOT NULL,
  storage_key  TEXT NOT NULL,
  -- Mapping/seeds are sensitive; downloads are always gated + audited.
  sensitive    BOOLEAN NOT NULL DEFAULT false,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_artifacts_build ON build_artifacts(build_id);

-- --- licensing -------------------------------------------------------------
CREATE TABLE signing_keys (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id       UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  key_id           TEXT NOT NULL,        -- short public id embedded in tokens
  algorithm        TEXT NOT NULL DEFAULT 'ed25519',
  public_key_pem   TEXT NOT NULL,
  public_key_raw   TEXT NOT NULL,
  -- Encrypted with DATA_ENCRYPTION_KEY (AES-256-GCM). Never leaves the server.
  private_key_enc  TEXT NOT NULL,
  active           BOOLEAN NOT NULL DEFAULT true,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  rotated_at       TIMESTAMPTZ,
  UNIQUE (project_id, key_id)
);
CREATE INDEX idx_signing_keys_project ON signing_keys(project_id);

ALTER TABLE projects
  ADD CONSTRAINT fk_projects_signing_key
  FOREIGN KEY (license_signing_key_id) REFERENCES signing_keys(id) ON DELETE SET NULL;

CREATE TABLE licenses (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id       UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  license_key      TEXT NOT NULL UNIQUE,
  type             TEXT NOT NULL,
  product          TEXT NOT NULL,
  tier             TEXT NOT NULL DEFAULT 'standard',
  status           TEXT NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active','suspended','revoked','expired')),
  expires_at       TIMESTAMPTZ,
  max_activations  INTEGER,
  max_devices      INTEGER,
  features         JSONB NOT NULL DEFAULT '{}',
  metadata         JSONB NOT NULL DEFAULT '{}',
  subject_ref      TEXT,
  created_by       UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_licenses_project ON licenses(project_id);
CREATE INDEX idx_licenses_status ON licenses(organization_id, status);

CREATE TABLE license_activations (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  license_id    UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  device_id     TEXT NOT NULL,
  device_name   TEXT,
  app_version   TEXT,
  ip_prefix     TEXT,                   -- coarse network metadata only, never full PII
  status        TEXT NOT NULL DEFAULT 'active'
                 CHECK (status IN ('active','deactivated')),
  activated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (license_id, device_id)
);
CREATE INDEX idx_activations_license ON license_activations(license_id);

-- --- api keys --------------------------------------------------------------
CREATE TABLE api_keys (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id       UUID REFERENCES projects(id) ON DELETE CASCADE, -- null = org-scoped
  name             TEXT NOT NULL,
  prefix           TEXT NOT NULL,        -- shown in UI, e.g. "bpk_live_abcd"
  key_hash         TEXT NOT NULL,        -- sha256 of the full secret
  scopes           TEXT[] NOT NULL DEFAULT '{}',
  last_used_at     TIMESTAMPTZ,
  created_by       UUID REFERENCES users(id) ON DELETE SET NULL,
  revoked_at       TIMESTAMPTZ,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_apikeys_org ON api_keys(organization_id);
CREATE UNIQUE INDEX idx_apikeys_hash ON api_keys(key_hash);

-- --- billing / usage -------------------------------------------------------
CREATE TABLE subscriptions (
  organization_id  UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  plan             TEXT NOT NULL DEFAULT 'free',
  status           TEXT NOT NULL DEFAULT 'active',
  provider         TEXT NOT NULL DEFAULT 'none',
  external_id      TEXT,
  current_period_end TIMESTAMPTZ,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE usage_records (
  id               BIGSERIAL PRIMARY KEY,
  organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  metric           TEXT NOT NULL,        -- 'build_minutes','api_requests','storage_bytes'...
  quantity         NUMERIC NOT NULL,
  period           DATE NOT NULL,        -- month bucket (first of month)
  recorded_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_usage_org_period ON usage_records(organization_id, metric, period);

-- --- audit log (append-only) ----------------------------------------------
CREATE TABLE audit_logs (
  id               BIGSERIAL PRIMARY KEY,
  organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  actor_user_id    UUID REFERENCES users(id) ON DELETE SET NULL,
  actor_label      TEXT NOT NULL,        -- e.g. "Matei" or "api-key: ci-deploy"
  action           TEXT NOT NULL,
  summary          TEXT NOT NULL,
  target_type      TEXT,
  target_id        TEXT,
  metadata         JSONB,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_org ON audit_logs(organization_id, created_at DESC);

-- Enforce append-only at the DB layer: block UPDATE/DELETE on audit_logs.
CREATE OR REPLACE FUNCTION deny_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION deny_mutation();
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION deny_mutation();

CREATE TABLE user_sessions (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash    TEXT NOT NULL UNIQUE,
  user_agent    TEXT,
  expires_at    TIMESTAMPTZ NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_sessions_user ON user_sessions(user_id);
