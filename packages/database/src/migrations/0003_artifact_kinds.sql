-- New artifact kinds: an obfuscated JVM jar (from R8 --classfile, for jar/aar
-- inputs) and a structured security report produced by the security analyzer.
ALTER TABLE build_artifacts DROP CONSTRAINT IF EXISTS build_artifacts_kind_check;
ALTER TABLE build_artifacts
  ADD CONSTRAINT build_artifacts_kind_check
  CHECK (kind IN ('protected_apk','protected_aab','protected_jar','mapping','report','security_report','metadata','seeds'));

-- Store the structured security report alongside the protection report.
ALTER TABLE builds ADD COLUMN IF NOT EXISTS security_report JSONB;
