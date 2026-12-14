import { execFile, spawn } from 'node:child_process';
import { createPrivateKey, randomUUID } from 'node:crypto';
import { createServer } from 'node:net';
import { copyFile, mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { generateSigningKeyPair, loadPrivateKey, rawPrivateKey, signLicenseToken } from '@bastion/licensing';

const run = promisify(execFile);
const paperJar = process.env.BASTION_PAPER_LIFECYCLE_SERVER_JAR;
const paperApi = process.env.BASTION_PAPER_LIFECYCLE_API_JAR;
const suite = paperJar && paperApi ? describe : describe.skip;

async function freePort(): Promise<number> {
  const socket = createServer();
  await new Promise<void>((ok) => socket.listen(0, '127.0.0.1', ok));
  const port = (socket.address() as { port: number }).port;
  await new Promise<void>((ok) => socket.close(() => ok()));
  return port;
}

async function awaitLog(dir: string): Promise<string> {
  const path = join(dir, 'logs', 'latest.log');
  const until = Date.now() + 90_000;
  while (Date.now() < until) {
    const value = await readFile(path, 'utf8').catch(() => '');
    if (value.includes('Done (')) return value;
    await new Promise((ok) => setTimeout(ok, 400));
  }
  throw new Error(`Paper did not finish startup; see ${path}`);
}

function startPaper(dir: string) {
  const child = spawn('java', ['-Xms512M', '-Xmx1536M', '-jar', 'server.jar', 'nogui'], {
    cwd: dir, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true,
  });
  child.stdout.on('data', () => {});
  child.stderr.on('data', () => {});
  return child;
}

async function stopPaper(child: ReturnType<typeof startPaper>): Promise<void> {
  if (child.exitCode !== null) return;
  const exited = new Promise<void>((ok, reject) => {
    child.once('exit', (code) => code === 0 ? ok() : reject(new Error(`Paper exited ${code}`)));
    child.once('error', reject);
  });
  child.stdin.write('stop\n');
  await Promise.race([
    exited,
    new Promise<never>((_, reject) => setTimeout(() => reject(new Error('Paper stop timed out')), 60_000)),
  ]);
}

suite('Paper recovery lifecycle boundary', () => {
  it.each(['plugin.yml', 'paper-plugin.yml'])(
    'verifies before main-class static body and constructor with %s on the tested Paper build', async (descriptorName) => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-lifecycle-'));
    const classes = join(dir, 'classes');
    const plugins = join(dir, 'plugins');
    await mkdir(classes);
    await mkdir(plugins);
    await writeFile(join(dir, 'LifecycleProbe.java'), `import org.bukkit.plugin.java.JavaPlugin;
public final class LifecycleProbe extends JavaPlugin {
  static { System.out.println("LIFE:STATIC"); }
  public LifecycleProbe() { System.out.println("LIFE:CTOR"); }
  @Override public void onLoad() { System.out.println("LIFE:LOAD"); }
  @Override public void onEnable() { System.out.println("LIFE:ENABLE"); }
  @Override public void onDisable() { System.out.println("LIFE:DISABLE"); }
}`);
    const classpath = [resolve(paperApi!),
      ...(process.env.BASTION_PAPER_LIFECYCLE_COMPILE_JARS ?? '').split(';').filter(Boolean).map((path) => resolve(path))]
      .join(process.platform === 'win32' ? ';' : ':');
    await run('javac', ['--release', '17', '-cp', classpath, '-d', classes,
      join(dir, 'LifecycleProbe.java')]);
    await writeFile(join(classes, descriptorName),
      'name: LifecycleProbe\nversion: 1.0.0\nmain: LifecycleProbe\napi-version: "1.20"\n');
    if (descriptorName === 'paper-plugin.yml') {
      await writeFile(join(classes, 'plugin.yml'),
        'name: OtherDescriptor\nversion: 9.0.0\nmain: MissingMain\napi-version: "1.20"\n');
    }
    const original = join(dir, 'original.jar');
    const hooked = join(dir, 'hooked.jar');
    const signed = join(dir, 'signed.jar');
    await run('jar', ['cf', original, '-C', classes, '.']);
    const keys = generateSigningKeyPair();
    const now = Math.floor(Date.now() / 1000);
    const token = signLicenseToken({
      v: 1, lid: randomUUID(), kid: keys.keyId, pid: randomUUID(), bid: randomUUID(),
      prd: 'LifecycleProbe', typ: 'subscription', tier: 'pro', iat: now, exp: now + 3600,
      did: null, nonce: null, feat: {},
    }, loadPrivateKey(keys.privateKeyPem));
    const tool = resolve('tools/string-protector/string-protector.jar');
    const cp = `${tool}${process.platform === 'win32' ? ';' : ':'}${resolve('tools/string-protector/lib/*')}`;
    const offlineUrl = `http://127.0.0.1:${await freePort()}`;
    const injected = await run('java', [
      '-Dbastion.licensing.class=x/y/z',
      '-Dbastion.licensing.auto_recovery=true',
      '-Dbastion.licensing.recovery_local_http=true',
      '-Dbastion.licensing.require_signed_integrity=true',
      '-Dbastion.licensing.integrity_path=META-INF/x-life-integrity',
      '-Dbastion.licensing.on_tamper=disable_licensing',
      '-cp', cp, 'dev.bastion.licensing.LicenseInjector',
      original, hooked, keys.publicKeyRaw, token, offlineUrl, 'auto',
    ]);
    expect(injected.stdout).toMatch(/and 1 hook\(s\)/);
    const components = join(dir, 'components.txt');
    await writeFile(components, '');
    await run('java', ['-Dbastion.integrity.strict=true', '-cp', cp, 'dev.bastion.integrity.IntegrityTool',
      hooked, signed, components, rawPrivateKey(createPrivateKey(keys.privateKeyPem)),
      keys.publicKeyRaw, 'META-INF/x-life-integrity', 'META-INF/bastion.lic']);
    await copyFile(resolve(paperJar!), join(dir, 'server.jar'));
    const target = join(plugins, 'LifecycleProbe.jar');
    await copyFile(signed, target);
    await writeFile(join(dir, 'eula.txt'), 'eula=true\n');
    await writeFile(join(dir, 'server.properties'),
      `online-mode=false\nserver-port=${await freePort()}\nspawn-protection=0\n`);

    let child = startPaper(dir);
    try {
      const intact = await awaitLog(dir);
      const verified = intact.indexOf('License verified offline');
      const staticBody = intact.indexOf('LIFE:STATIC');
      const ctor = intact.indexOf('LIFE:CTOR');
      const onLoad = intact.indexOf('LIFE:LOAD');
      const onEnable = intact.indexOf('LIFE:ENABLE');
      expect(verified).toBeGreaterThanOrEqual(0);
      expect(staticBody).toBeGreaterThan(verified);
      expect(ctor).toBeGreaterThan(staticBody);
      expect(onLoad).toBeGreaterThan(ctor);
      expect(onEnable).toBeGreaterThan(onLoad);
      await stopPaper(child);

      const edit = join(dir, 'edit');
      await mkdir(edit);
      await run('jar', ['xf', target, descriptorName], { cwd: edit });
      const descriptor = join(edit, descriptorName);
      await writeFile(descriptor, `${await readFile(descriptor, 'utf8')}\n# tampered\n`);
      await run('jar', ['uf', target, '-C', edit, descriptorName]);
      await writeFile(join(dir, 'logs', 'latest.log'), '');
      child = startPaper(dir);
      const tampered = await awaitLog(dir);
      expect(tampered).toContain('Integrity verification failed');
      expect(tampered).not.toContain('LIFE:STATIC');
      expect(tampered).not.toContain('LIFE:CTOR');
      expect(tampered).not.toContain('LIFE:LOAD');
      expect(tampered).not.toContain('LIFE:ENABLE');
      expect(child.exitCode).toBeNull();
      console.log(`Lifecycle boundary confirmed on ${paperJar}; fixture: ${dir}`);
    } finally {
      await stopPaper(child);
    }
  }, 240_000);
});
