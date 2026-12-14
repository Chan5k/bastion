import { getPool,migrateUp,closePool } from '@bastion/database';
async function main(){
  const url=process.env.DATABASE_URL??'';if(!/\/bastion_sentinel_test_upgrade_/.test(url))throw new Error('Migration checks require an independent restored upgrade-test database.');
  const tables=['users','organizations','organization_members','projects','uploads','builds','build_artifacts','licenses','subscriptions','credit_adjustments','signing_keys'];
  const snapshot=async()=>{const values:Record<string,unknown>={};for(const table of tables)values[table]=(await getPool().query(`SELECT count(*)::text n,md5(coalesce(string_agg(md5(row_to_json(t)::text),'' ORDER BY md5(row_to_json(t)::text)),'')) digest FROM ${table} t`)).rows[0];return values;};
  const before=await snapshot();const migrations=await migrateUp();const after=await snapshot();
  if(JSON.stringify(before)!==JSON.stringify(after))throw new Error('Protect row fingerprint changed during additive upgrade.');
  console.log(JSON.stringify({protectTablesPreserved:tables.length,migrations,unchanged:true},null,2));
}
main().catch(error=>{console.error(error instanceof Error?error.message:'migration_check_failed');process.exitCode=1;}).finally(()=>closePool());
