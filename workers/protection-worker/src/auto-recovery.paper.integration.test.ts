import { spawn, execFile } from 'node:child_process';
import { createHash, createPrivateKey, randomUUID } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { loadDotEnv } from '@bastion/shared/load-env';
import { generateSigningKeyPair, loadPrivateKey, rawPrivateKey, signLicenseToken } from '@bastion/licensing';
import { RecoveryServices } from './recovery-services.test-support.js';

const run = promisify(execFile);
const buildId = process.env.BASTION_PAPER_RECOVERY_BUILD_ID;
const paperJar = process.env.BASTION_PAPER_RECOVERY_SERVER_JAR;
const pluginName = process.env.BASTION_PAPER_RECOVERY_PLUGIN_NAME;
const suite = buildId && paperJar && pluginName ? describe : describe.skip;

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
  const port = (server.address() as { port: number }).port;
  await new Promise<void>((ok) => server.close(() => ok()));
  return port;
}

async function sha(path: string): Promise<string> {
  return createHash('sha256').update(await readFile(path)).digest('hex');
}

async function waitFor<T>(label: string, timeoutMs: number, read: () => Promise<T | null>): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const result = await read();
    if (result != null) return result;
    await new Promise((ok) => setTimeout(ok, 500));
  }
  throw new Error(`Timed out waiting for ${label}`);
}

async function logText(dir: string): Promise<string> {
  return readFile(join(dir, 'logs', 'latest.log'), 'utf8').catch(() => '');
}

function paper(dir: string) {
  const child = spawn('java', ['-Xms512M', '-Xmx1536M', '-jar', 'server.jar', 'nogui'], {
    cwd: dir, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true,
  });
  // Drain both pipes; the authoritative startup evidence is Paper's latest.log.
  child.stdout.on('data', () => {});
  child.stderr.on('data', () => {});
  return child;
}

async function stopPaper(child: ReturnType<typeof paper>): Promise<void> {
  if (child.exitCode != null) return;
  const exited = new Promise<void>((ok, reject) => {
    child.once('exit', (code) => code === 0 ? ok() : reject(new Error(`Paper exited ${code}`)));
    child.once('error', reject);
  });
  child.stdin.write('stop\n');
  await Promise.race([
    exited,
    new Promise<never>((_, reject) => setTimeout(() => reject(new Error('Paper did not stop cleanly')), 60_000)),
  ]);
}

suite('real Paper tamper recovery lifecycle', () => {
  it('loads, fails closed on resource tamper, swaps a diversified signed build, and loads after restart', async () => {
    loadDotEnv();
    const { query } = await import('@bastion/database');
    const { getStorage } = await import('@bastion/storage');
    const artifact = (await query<{ storage_key: string; sha256: string; size_bytes: string }>(
      `SELECT storage_key,sha256,size_bytes FROM build_artifacts
       WHERE build_id=$1 AND kind='protected_jar' LIMIT 1`, [buildId],
    )).rows[0];
    expect(artifact).toBeDefined();
    const source = (await query<{
      project_id: string;
      config_snapshot: { integrity: { autoRecovery: { cooldownSeconds: number; maxPerDay: number } } };
    }>(`SELECT project_id,config_snapshot FROM builds WHERE id=$1`, [buildId])).rows[0];
    expect(source).toBeDefined();
    const bytes = await getStorage().getObject('artifacts', artifact!.storage_key);
    expect(createHash('sha256').update(bytes).digest('hex')).toBe(artifact!.sha256);
    const dir = await mkdtemp(join(tmpdir(), 'bastion-paper-recovery-'));
    const plugins = join(dir, 'plugins');
    await mkdir(plugins);
    await copyFile(resolve(paperJar!), join(dir, 'server.jar'));
    const dependencies = (process.env.BASTION_PAPER_RECOVERY_DEPENDENCIES ?? '').split(';').filter(Boolean);
    for (const dependency of dependencies) {
      await copyFile(resolve(dependency), join(plugins, basename(dependency)));
    }
    const target = join(plugins, `${pluginName}.jar`);
    await writeFile(target, bytes);
    await writeFile(join(dir, 'eula.txt'), 'eula=true\n');
    await writeFile(join(dir, 'server.properties'),
      `online-mode=false\nserver-port=${await freePort()}\nspawn-protection=0\n`);
    console.log(`Paper test directory: ${dir}`);
    console.log(`Original build ${buildId}: ${artifact!.sha256}`);

    const services = process.env.BASTION_PAPER_RECOVERY_RESTART_SERVICES === '1'
      ? await RecoveryServices.start() : null;
    let child = paper(dir);
    try {
      let log = await waitFor('intact Paper startup', 90_000, async () => {
        const text = await logText(dir);
        return text.includes('Done (') ? text : null;
      });
      expect(log).toContain(`Enabling ${pluginName}`);
      expect(log).not.toContain(`Error occurred while enabling ${pluginName}`);
      const enableLog = process.env.BASTION_PAPER_RECOVERY_ENABLE_LOG;
      if (enableLog) expect(log).toContain(enableLog);
      console.log('Intact build: integrity passed and plugin enabled.');
      await stopPaper(child);

      const editDir = join(dir, 'edit');
      await mkdir(editDir);
      await run('jar', ['xf', target, 'plugin.yml'], { cwd: editDir });
      const descriptor = join(editDir, 'plugin.yml');
      await writeFile(descriptor, `${await readFile(descriptor, 'utf8')}\n# recovery integration tamper\n`);
      await run('jar', ['uf', target, '-C', editDir, 'plugin.yml']);
      const tamperedDigest = await sha(target);
      expect(tamperedDigest).not.toBe(artifact!.sha256);
      console.log(`Tampered resource: ${tamperedDigest}`);

      const recent = (await query<{ count: string }>(
        `SELECT count(*)::text AS count FROM tamper_recovery_jobs
         WHERE project_id=$1 AND created_at>now()-interval '1 day'`,
        [source!.project_id],
      )).rows[0]!;
      const policy = source!.config_snapshot.integrity.autoRecovery;
      if (Number(recent.count) >= policy.maxPerDay) {
        throw new Error('Project recovery quota has been reached; choose another test project');
      }
      // Each run has a new server directory and installation key. Cooldown for
      // another installation must not block this one; project budget still applies.

      await writeFile(join(dir, 'logs', 'latest.log'), '');
      child = paper(dir);
      log = await waitFor('tampered Paper startup', 90_000, async () => {
        const text = await logText(dir);
        return text.includes('Done (') ? text : null;
      });
      expect(log).toContain('Integrity verification failed');
      expect(log).toContain(`Could not load plugin '${pluginName}.jar'`);
      expect(log).not.toContain(`Enabling ${pluginName}`);
      expect(log).not.toContain(enableLog ?? `${pluginName} enabled`);
      expect(child.exitCode).toBeNull();
      console.log('Tampered build: plugin disabled; Paper remained alive.');

      if (services) await services.exercise(buildId!, query);

      let releasedServerLock = false;
      const job = await waitFor('recovery installation', 240_000, async () => {
        const recoveryLog = await logText(dir);
        if (recoveryLog.includes('Automatic recovery did not complete')) {
          throw new Error('Runtime recovery failed; see Paper latest.log in the test directory');
        }
        const row = (await query<{
          status: string; replacement_build_id: string; replacement_sha256: string | null;
        }>(
          `SELECT j.status,j.replacement_build_id,a.sha256 AS replacement_sha256
           FROM tamper_recovery_jobs j
           LEFT JOIN build_artifacts a ON a.build_id=j.replacement_build_id AND a.kind='protected_jar'
           WHERE j.source_build_id=$1 ORDER BY j.created_at DESC LIMIT 1`, [buildId],
        )).rows[0];
        if (row?.status === 'failed') throw new Error('Recovery build failed');
        if (!releasedServerLock && row?.status === 'ready' &&
            recoveryLog.includes('A verified replacement is staged')) {
          expect(child.exitCode).toBeNull();
          // Windows can retain the failed plugin's JarFile until server shutdown.
          // Release the real loader handle after staging; never force a hot reload.
          await stopPaper(child);
          releasedServerLock = true;
        }
        return row?.status === 'installed' && row.replacement_sha256 ? row : null;
      });
      expect(job.replacement_sha256).not.toBe(artifact!.sha256);
      expect(await sha(target)).toBe(job.replacement_sha256);
      console.log(`Installed replacement ${job.replacement_build_id}: ${job.replacement_sha256}`);
      await stopPaper(child);

      await writeFile(join(dir, 'logs', 'latest.log'), '');
      child = paper(dir);
      log = await waitFor('replacement Paper startup', 90_000, async () => {
        const text = await logText(dir);
        return text.includes('Done (') ? text : null;
      });
      expect(log).toContain(`Enabling ${pluginName}`);
      expect(log).not.toContain('Integrity verification failed');
      expect(log).not.toContain(`Error occurred while enabling ${pluginName}`);
      if (enableLog) expect(log).toContain(enableLog);
      console.log('Replacement: integrity passed and plugin enabled after restart.');
    } finally {
      try { await stopPaper(child); } finally { await services?.close(); }
    }
  }, 720_000);

  it.runIf(process.env.BASTION_PAPER_RECOVERY_OFFLINE === '1')(
    'keeps Paper alive and the tampered plugin disabled while Bastion is unreachable', async () => {
      loadDotEnv();
      const { query } = await import('@bastion/database');
      const { getStorage } = await import('@bastion/storage');
      const source = (await query<{ trusted_original_key: string; upload_sha256: string }>(
        `SELECT b.trusted_original_key,u.sha256 AS upload_sha256 FROM builds b
         JOIN uploads u ON u.id=b.upload_id WHERE b.id=$1`,
        [buildId],
      )).rows[0]!;
      const original = await getStorage().getObject('uploads', source.trusted_original_key);
      expect(createHash('sha256').update(original).digest('hex')).toBe(source.upload_sha256);
      const dir = await mkdtemp(join(tmpdir(), 'bastion-paper-offline-'));
      const originalJar = join(dir, 'original.jar');
      const hookedJar = join(dir, 'hooked.jar');
      const signedJar = join(dir, 'signed.jar');
      const components = join(dir, 'components.txt');
      await writeFile(originalJar, original);
      await writeFile(components, '');
      const keys = generateSigningKeyPair();
      const now = Math.floor(Date.now() / 1000);
      const token = signLicenseToken({
        v: 1, lid: randomUUID(), kid: keys.keyId, pid: randomUUID(), bid: randomUUID(),
        prd: pluginName!, typ: 'subscription', tier: 'pro', iat: now, exp: now + 3600,
        did: null, nonce: null, feat: {},
      }, loadPrivateKey(keys.privateKeyPem));
      const toolJar = resolve('tools/string-protector/string-protector.jar');
      const cp = `${toolJar}${process.platform === 'win32' ? ';' : ':'}${resolve('tools/string-protector/lib/*')}`;
      const offlineUrl = `http://127.0.0.1:${await freePort()}`;
      await run('java', [
        '-Dbastion.licensing.class=x/y/z',
        '-Dbastion.licensing.auto_recovery=true',
        '-Dbastion.licensing.recovery_local_http=true',
        '-Dbastion.licensing.require_signed_integrity=true',
        '-Dbastion.licensing.integrity_path=META-INF/x-offline-integrity',
        '-Dbastion.licensing.on_tamper=disable_licensing',
        '-cp', cp, 'dev.bastion.licensing.LicenseInjector', originalJar, hookedJar,
        keys.publicKeyRaw, token, offlineUrl, 'auto',
      ]);
      await run('java', ['-Dbastion.integrity.strict=true', '-cp', cp, 'dev.bastion.integrity.IntegrityTool',
        hookedJar, signedJar, components, rawPrivateKey(createPrivateKey(keys.privateKeyPem)),
        keys.publicKeyRaw, 'META-INF/x-offline-integrity', 'META-INF/bastion.lic']);
      const bytes = await readFile(signedJar);
      const plugins = join(dir, 'plugins');
      await mkdir(plugins);
      await copyFile(resolve(paperJar!), join(dir, 'server.jar'));
      for (const dependency of (process.env.BASTION_PAPER_RECOVERY_DEPENDENCIES ?? '').split(';').filter(Boolean)) {
        await copyFile(resolve(dependency), join(plugins, basename(dependency)));
      }
      const target = join(plugins, `${pluginName}.jar`);
      await writeFile(target, bytes);
      const editDir = join(dir, 'edit');
      await mkdir(editDir);
      await run('jar', ['xf', target, 'plugin.yml'], { cwd: editDir });
      const descriptor = join(editDir, 'plugin.yml');
      await writeFile(descriptor, `${await readFile(descriptor, 'utf8')}\n# offline tamper\n`);
      await run('jar', ['uf', target, '-C', editDir, 'plugin.yml']);
      const tamperedDigest = await sha(target);
      await writeFile(join(dir, 'eula.txt'), 'eula=true\n');
      await writeFile(join(dir, 'server.properties'),
        `online-mode=false\nserver-port=${await freePort()}\nspawn-protection=0\n`);
      console.log(`Offline Paper test directory: ${dir}`);
      const child = paper(dir);
      try {
        const log = await waitFor('offline tamper startup', 90_000, async () => {
          const text = await logText(dir);
          return text.includes('Done (') && text.includes('Automatic recovery did not complete')
            ? text : null;
        });
        expect(log).toContain('Integrity verification failed');
        expect(log).toContain(`Could not load plugin '${pluginName}.jar'`);
        expect(log).not.toContain(`Enabling ${pluginName}`);
        expect(child.exitCode).toBeNull();
        expect(await sha(target)).toBe(tamperedDigest);
        console.log('Offline recovery: plugin disabled, Paper alive, tampered file unchanged.');
      } finally {
        await stopPaper(child);
      }
    }, 150_000,
  );
});
