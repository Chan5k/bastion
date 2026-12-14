-- A worker may safely retry registration after a lost HTTP response.
DELETE FROM build_artifacts older
 USING build_artifacts newer
 WHERE older.build_id = newer.build_id
   AND older.kind = newer.kind
   AND older.filename = newer.filename
   AND (older.created_at, older.id) < (newer.created_at, newer.id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_artifacts_build_kind_filename
  ON build_artifacts(build_id, kind, filename);
