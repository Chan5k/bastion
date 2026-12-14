-- ===========================================================================
-- Platform administration (extended)
--
-- Additive only. Introduces a proper PLATFORM role hierarchy (owner/admin/
-- support/analyst/user) alongside the existing is_platform_admin boolean, plus
-- account lifecycle/controls, a small credits ledger, internal admin notes,
-- account flags, platform settings, bounded project pins, and support sessions.
--
-- Nothing existing is removed or altered destructively:
--   * is_platform_admin is preserved and kept in sync via backfill;
--   * every new column has a safe default so existing rows/inserts are unchanged;
--   * audit_logs (append-only) is reused for platform-admin events — no second
--     audit system is created.
-- ===========================================================================

-- --- platform role + account lifecycle on users ----------------------------
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS platform_role TEXT NOT NULL DEFAULT 'user'
    CHECK (platform_role IN ('owner','admin','support','analyst','user')),
  ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active','suspended')),
  ADD COLUMN IF NOT EXISTS suspended_at       TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS suspended_reason   TEXT,
  ADD COLUMN IF NOT EXISTS suspended_by       UUID REFERENCES users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS last_login_at      TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS builds_disabled            BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS api_disabled               BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS project_creation_disabled  BOOLEAN NOT NULL DEFAULT false;

-- Existing platform owners (the is_platform_admin flag / email allowlist) become
-- platform OWNERs. Everyone else stays a normal USER. Idempotent.
UPDATE users SET platform_role = 'owner' WHERE is_platform_admin AND platform_role = 'user';

CREATE INDEX IF NOT EXISTS idx_users_platform_role ON users(platform_role)
  WHERE platform_role <> 'user';
CREATE INDEX IF NOT EXISTS idx_users_status ON users(status) WHERE status <> 'active';

-- --- credits ledger --------------------------------------------------------
-- Minimal credit balance on the organization (default 0 → no behavioural change)
-- plus an append-only adjustment ledger for accountability.
ALTER TABLE organizations
  ADD COLUMN IF NOT EXISTS credit_balance NUMERIC NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS credit_adjustments (
  id               BIGSERIAL PRIMARY KEY,
  organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  actor_user_id    UUID REFERENCES users(id) ON DELETE SET NULL,
  actor_label      TEXT NOT NULL,
  amount           NUMERIC NOT NULL,       -- signed: +grant / -deduction
  previous_balance NUMERIC NOT NULL,
  new_balance      NUMERIC NOT NULL,
  reason           TEXT NOT NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_credit_adj_org ON credit_adjustments(organization_id, created_at DESC);

-- --- internal admin notes (immutable, attributed) --------------------------
CREATE TABLE IF NOT EXISTS admin_notes (
  id            BIGSERIAL PRIMARY KEY,
  subject_type  TEXT NOT NULL CHECK (subject_type IN ('user','project','organization','license')),
  subject_id    UUID NOT NULL,
  author_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  author_label  TEXT NOT NULL,
  body          TEXT NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_admin_notes_subject ON admin_notes(subject_type, subject_id, created_at DESC);

-- --- account flags ---------------------------------------------------------
CREATE TABLE IF NOT EXISTS account_flags (
  id           BIGSERIAL PRIMARY KEY,
  user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  flag         TEXT NOT NULL,
  reason       TEXT,
  created_by   UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (user_id, flag)
);
CREATE INDEX IF NOT EXISTS idx_account_flags_user ON account_flags(user_id);

-- --- platform settings (single-row key/value) ------------------------------
CREATE TABLE IF NOT EXISTS platform_settings (
  key         TEXT PRIMARY KEY,
  value       JSONB NOT NULL,
  updated_by  UUID REFERENCES users(id) ON DELETE SET NULL,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- --- bounded platform project pins (per admin) -----------------------------
CREATE TABLE IF NOT EXISTS platform_project_pins (
  user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  project_id  UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, project_id)
);

-- --- controlled support sessions (impersonation-lite) ----------------------
CREATE TABLE IF NOT EXISTS support_sessions (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_user_id  UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reason         TEXT NOT NULL,
  actions_count  INTEGER NOT NULL DEFAULT 0,
  started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  ended_at       TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_support_sessions_admin ON support_sessions(admin_user_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_support_sessions_active ON support_sessions(target_user_id) WHERE ended_at IS NULL;

-- --- helpful admin indexes for platform-wide search/pagination -------------
CREATE INDEX IF NOT EXISTS idx_users_created ON users(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_projects_created ON projects(created_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_builds_created ON builds(created_at DESC);
