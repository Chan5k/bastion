-- ===========================================================================
-- Plugin licensing enforcement: on by default, platform-managed.
--
-- Policy change: cryptographic license signing/enforcement is now ENABLED for
-- every project by default and is configurable only by platform owners/admins
-- (enforced in the API). This migration:
--   * flips the column default to true (new projects are protected by default), and
--   * turns it on for every existing project, since ordinary users can no longer
--     toggle it and the platform policy is "on for everybody".
--
-- No licensing data is destroyed; this only sets the enforcement flag. Existing
-- signing keys, licenses and activations are untouched.
-- ===========================================================================

ALTER TABLE projects ALTER COLUMN licensing_enabled SET DEFAULT true;

UPDATE projects SET licensing_enabled = true WHERE licensing_enabled = false;
