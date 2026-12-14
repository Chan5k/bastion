-- Accept JVM library artifacts (.jar / .aar) as upload kinds. These are the
-- natural inputs for the r8-direct protection path.
ALTER TABLE uploads DROP CONSTRAINT IF EXISTS uploads_kind_check;
ALTER TABLE uploads
  ADD CONSTRAINT uploads_kind_check
  CHECK (kind IN ('zip', 'apk', 'aab', 'jar', 'aar'));
