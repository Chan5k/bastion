-- ===========================================================================
-- Platform owners (super-admins)
--
-- Adds a platform-wide super-admin flag to users. This is deliberately NOT a
-- per-organization membership role: an org `owner` is powerful only inside its
-- own organization, whereas a platform owner can reach across every org and
-- manage all users, projects and licenses.
--
-- Platform privilege is bootstrapped explicitly by an operator after the user
-- account exists. Publicly known email addresses must never grant privilege.
-- ===========================================================================

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS is_platform_admin BOOLEAN NOT NULL DEFAULT false;

-- Fast lookup / listing of platform owners.
CREATE INDEX IF NOT EXISTS idx_users_platform_admin
  ON users(is_platform_admin) WHERE is_platform_admin;
