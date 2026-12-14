-- Project lifecycle: archive (reversible, keeps history) and soft-delete/trash
-- (reversible until purged). Both are nullable timestamps; NULL means "active".
ALTER TABLE projects ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ;
ALTER TABLE projects ADD COLUMN IF NOT EXISTS deleted_at  TIMESTAMPTZ;

-- The original UNIQUE(organization_id, name) would block reusing a name after a
-- project is trashed. Scope uniqueness to live (non-deleted) projects instead so
-- a trashed "MyPlugin" doesn't reserve the name forever.
ALTER TABLE projects DROP CONSTRAINT IF EXISTS projects_organization_id_name_key;
CREATE UNIQUE INDEX IF NOT EXISTS uniq_projects_org_name_live
  ON projects(organization_id, name) WHERE deleted_at IS NULL;

-- Fast lookups for the trash view and archive filters.
CREATE INDEX IF NOT EXISTS idx_projects_deleted  ON projects(organization_id) WHERE deleted_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_projects_archived ON projects(organization_id) WHERE archived_at IS NOT NULL;
