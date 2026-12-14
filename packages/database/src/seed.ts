import { randomBytes } from 'node:crypto';
import { PRESETS } from '@bastion/shared';
import { generateSigningKeyPair, generateLicenseKey } from '@bastion/licensing';
import { closePool, getPool, withTransaction } from './client.js';
import { encryptSecret, hashPassword, sha256Hex } from './crypto.js';
import { migrateUp } from './migrate.js';

/**
 * Development seed data. Idempotent-ish: safe to run against a fresh DB.
 * Creates one org, an owner user, a project with a protection profile, a
 * signing key, and a couple of licenses so the dashboard has something to show.
 *
 * The local setup command generates the owner password into .env.
 */
async function seed() {
  const password = process.env.BASTION_SEED_PASSWORD;
  if (process.env.NODE_ENV === 'production' || !password || password.length < 20) {
    throw new Error('Seeding requires a private local environment and a generated BASTION_SEED_PASSWORD.');
  }
  await migrateUp();
  await withTransaction(async (c) => {
    const { rows: existing } = await c.query('SELECT id FROM organizations LIMIT 1');
    if (existing.length > 0) {
      console.log('[seed] data already present, skipping');
      return;
    }

    const userId = (
      await c.query(
        `INSERT INTO users(email, name, password_hash, is_platform_admin) VALUES ($1,$2,$3,true) RETURNING id`,
        ['owner@bastion.dev', 'Demo Owner', await hashPassword(password)],
      )
    ).rows[0].id;

    const orgId = (
      await c.query(
        `INSERT INTO organizations(name, slug, plan) VALUES ($1,$2,$3) RETURNING id`,
        ['Acme Studios', 'acme', 'pro'],
      )
    ).rows[0].id;

    await c.query(
      `INSERT INTO organization_members(organization_id, user_id, role) VALUES ($1,$2,'owner')`,
      [orgId, userId],
    );
    await c.query(`INSERT INTO subscriptions(organization_id, plan) VALUES ($1,'pro')`, [orgId]);

    const projectId = (
      await c.query(
        `INSERT INTO projects(organization_id, name, package_name, application_id, current_version, created_by)
         VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
        [orgId, 'Acme Plugin', 'com.acme.plugin', 'com.acme.plugin', '4.2.1', userId],
      )
    ).rows[0].id;

    const profileId = (
      await c.query(
        `INSERT INTO protection_profiles(organization_id, project_id, name, env, config)
         VALUES ($1,$2,$3,'production',$4) RETURNING id`,
        [orgId, projectId, 'Production — Strong', JSON.stringify(PRESETS.strong)],
      )
    ).rows[0].id;
    await c.query(`UPDATE projects SET default_profile_id=$1 WHERE id=$2`, [profileId, projectId]);

    const kp = generateSigningKeyPair();
    const keyRowId = (
      await c.query(
        `INSERT INTO signing_keys(organization_id, project_id, key_id, public_key_pem, public_key_raw, private_key_enc)
         VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
        [orgId, projectId, kp.keyId, kp.publicKeyPem, kp.publicKeyRaw, encryptSecret(kp.privateKeyPem)],
      )
    ).rows[0].id;
    await c.query(`UPDATE projects SET license_signing_key_id=$1 WHERE id=$2`, [keyRowId, projectId]);

    for (const [type, tier] of [
      ['subscription', 'pro'],
      ['lifetime', 'enterprise'],
    ] as const) {
      await c.query(
        `INSERT INTO licenses(organization_id, project_id, license_key, type, product, tier, features, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [
          orgId,
          projectId,
          generateLicenseKey(),
          type,
          'com.acme.plugin',
          tier,
          JSON.stringify({ premium: true }),
          userId,
        ],
      );
    }

    // A seeded API key can be rotated from the dashboard.
    const secret = `bpk_live_${randomBytes(16).toString('hex')}`;
    await c.query(
      `INSERT INTO api_keys(organization_id, project_id, name, prefix, key_hash, scopes, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [orgId, projectId, 'CI deploy key', secret.slice(0, 16), sha256Hex(secret), ['build:start', 'build:read'], userId],
    );

    await c.query(
      `INSERT INTO audit_logs(organization_id, actor_user_id, actor_label, action, summary, target_type, target_id)
       VALUES ($1,$2,$3,'org.created','created organization Acme Studios','organization',$4)`,
      [orgId, userId, 'Demo Owner', orgId],
    );

    console.log('[seed] created org, user, project, profile, signing key, licenses');
    console.log('[seed] login: owner@bastion.dev using BASTION_SEED_PASSWORD from your private .env.');
  });
  await closePool();
}

seed().catch(async (e) => {
  console.error(e);
  await closePool();
  process.exit(1);
});
