import { query, withTransaction } from '@bastion/database';
import { getSentinelStorage as getStorage } from '@bastion/storage';

export async function cleanupSentinel(): Promise<void> {
  await query(
    "UPDATE sentinel_scans SET status='deleting',lease_token=NULL WHERE expires_at<now() AND status NOT IN ('deleted','deleting')",
  );
  await query(
    "UPDATE sentinel_scans SET status='deleting' WHERE status='uploading' AND created_at<now()-interval '1 hour'",
  );
  const scans = (
    await query(
      "SELECT id,organization_id,storage_key FROM sentinel_scans WHERE status='deleting' LIMIT 20",
    )
  ).rows;
  for (const scan of scans) {
    try {
      const keys = (
        await query('SELECT storage_key FROM sentinel_scan_artifacts WHERE scan_id=$1', [scan.id])
      ).rows.map((r) => r.storage_key);
      for (const key of new Set([scan.storage_key, ...keys]))
        await getStorage().delete('uploads', key);
      await withTransaction(async (c) => {
        await c.query(
          'DELETE FROM sentinel_evidence WHERE finding_id IN (SELECT id FROM sentinel_findings WHERE scan_id=$1)',
          [scan.id],
        );
        await c.query('DELETE FROM sentinel_findings WHERE scan_id=$1', [scan.id]);
        await c.query('DELETE FROM sentinel_dependencies WHERE scan_id=$1', [scan.id]);
        await c.query('DELETE FROM sentinel_ai_investigations WHERE scan_id=$1', [scan.id]);
        await c.query('DELETE FROM sentinel_scan_artifacts WHERE scan_id=$1', [scan.id]);
        await c.query(
          "UPDATE sentinel_scans SET status='deleted',stage='deleted',report=NULL,policy='{}',stages='[]',filename='[deleted]',error_code=NULL,finished_at=coalesce(finished_at,now()) WHERE id=$1",
          [scan.id],
        );
      });
    } catch {
      console.error(JSON.stringify({ event: 'sentinel_deletion_retry', scanId: scan.id }));
    }
  }
}
