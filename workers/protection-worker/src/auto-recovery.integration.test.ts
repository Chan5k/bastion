import { execFile, spawn } from 'node:child_process';
import { createDecipheriv, createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { copyFile, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { Open } from 'unzipper';
import { describe, expect, it, onTestFinished } from 'vitest';
import { generateSigningKeyPair, loadPrivateKey, rawPrivateKey, signLicenseToken } from '@bastion/licensing';

const run = promisify(execFile);
const home = 'tools/string-protector';
const toolJar = join(home, 'string-protector.jar');
const suite = existsSync(toolJar) ? describe : describe.skip;
const sep = process.platform === 'win32' ? ';' : ':';

async function cp(): Promise<string> {
  const { readdir } = await import('node:fs/promises');
  return [toolJar, ...(await readdir(join(home, 'lib')))
    .filter((n) => n.endsWith('.jar')).map((n) => join(home, 'lib', n))].join(sep);
}

async function fixture(dir: string) {
  const classes = join(dir, 'classes');
  await mkdir(classes);
  await writeFile(join(dir, 'M.java'), 'public class M { public void onEnable() { System.out.println("BODY_RAN"); } }');
  await writeFile(join(dir, 'N.java'), 'public class N { public int n() { return 7; } }');
  await run('javac', ['--release', '17', '-d', classes, join(dir, 'M.java'), join(dir, 'N.java')]);
  await writeFile(join(classes, 'plugin.yml'), 'name: T\nversion: 1.0.0\nmain: M\n');
  const original = join(dir, 'original.jar');
  await run('jar', ['cf', original, '-C', classes, '.']);
  const keys = generateSigningKeyPair();
  const token = signLicenseToken({
    v: 1, lid: '00000000-0000-0000-0000-000000000001', kid: keys.keyId,
    pid: '00000000-0000-0000-0000-000000000002',
    bid: '00000000-0000-0000-0000-000000000003',
    prd: 'T', typ: 'subscription', tier: 'pro',
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 3600,
    did: null, nonce: null, feat: {},
  }, loadPrivateKey(keys.privateKeyPem));
  const hooked = join(dir, 'hooked.jar');
  const injected = await run('java', [
    '-Dbastion.licensing.class=q/r/Runtime',
    '-Dbastion.licensing.auto_recovery=true',
    '-Dbastion.licensing.recovery_local_http=true',
    '-Dbastion.licensing.require_signed_integrity=true',
    '-Dbastion.licensing.integrity_path=META-INF/x-integrity',
    '-Dbastion.licensing.on_tamper=disable_licensing',
    '-cp', await cp(), 'dev.bastion.licensing.LicenseInjector',
    original, hooked, keys.publicKeyRaw, token, 'http://localhost:4000', 'M',
  ]);
  expect(injected.stdout).toMatch(/and 1 hook\(s\)/);
  const list = join(dir, 'components.txt');
  await writeFile(list, '');
  const protectedJar = join(dir, 'protected.jar');
  await run('java', ['-Dbastion.integrity.strict=true', '-cp', await cp(), 'dev.bastion.integrity.IntegrityTool',
    hooked, protectedJar, list, rawPrivateKey(createPrivateKey(keys.privateKeyPem)),
    keys.publicKeyRaw, 'META-INF/x-integrity', 'META-INF/bastion.lic']);
  const probe = join(dir, 'probe');
  await mkdir(probe);
  await writeFile(join(dir, 'Probe.java'), `public class Probe { public static void main(String[] a) throws Exception {
    Class<?> r=Class.forName("q.r.Runtime");
    if (a.length>0 && a[0].equals("bad-key")) r.getField("PUBLIC_KEY_DATA").set(null, "bad");
    if (a.length>0 && a[0].equals("missing-key")) r.getField("PUBLIC_KEY_DATA").set(null, "");
    System.out.println("HELPER_PATH="+r.getField("RECOVERY_HELPER_PATH").get(null));
    System.out.println("HELPER_KEY="+r.getField("RECOVERY_HELPER_KEY").get(null));
    System.out.println("HELPER_CLASS="+r.getField("RECOVERY_HELPER_CLASS").get(null));
    try { M.class.getMethod("onEnable").invoke(new M()); System.out.println("RESULT=ENABLED"); }
    catch (ExceptionInInitializerError | java.lang.reflect.InvocationTargetException e) {
      System.out.println("RESULT=HALTED");
    }
  } }`);
  await run('javac', ['-cp', protectedJar, '-d', probe, join(dir, 'Probe.java')]);
  return { protectedJar, probe, keys, token };
}

async function probe(jar: string, classes: string, mode?: string): Promise<string> {
  return (await run('java', ['-cp', `${jar}${sep}${classes}`, 'Probe', ...(mode ? [mode] : [])])).stdout;
}

function utf(value: string): Buffer {
  const content = Buffer.from(value, 'utf8');
  const size = Buffer.alloc(2);
  size.writeUInt16BE(content.length);
  return Buffer.concat([size, content]);
}

suite('embedded recovery prerequisites', () => {
  it('rejects unguarded Paper bootstrap and versioned main layouts without rejecting versioned dependencies', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'recovery-layout-'));
    const f = await fixture(dir);
    const classes = join(dir, 'classes');
    const descriptor = join(classes, 'paper-plugin.yml');
    const base = 'name: T\nversion: 1.0.0\nmain: M\n';
    const original = join(dir, 'layout.jar');
    const output = join(dir, 'layout-hooked.jar');
    const inject = async (enabled = true) => run('java', [
      `-Dbastion.licensing.auto_recovery=${enabled}`,
      '-cp', await cp(), 'dev.bastion.licensing.LicenseInjector',
      original, output, f.keys.publicKeyRaw, f.token, 'https://example.invalid', 'auto',
    ]);
    for (const field of ['bootstrapper', 'loader']) {
      await writeFile(descriptor, `${base}${field}: N\n`);
      await run('jar', ['cf', original, '-C', classes, '.']);
      await rm(output, { force: true });
      await expect(inject()).rejects.toMatchObject({ stderr: expect.stringContaining('does not support Paper') });
      expect(existsSync(output)).toBe(false);
      expect((await inject(false)).stdout).toContain('and 1 hook(s)');
    }
    await writeFile(descriptor, base);
    const versioned = join(classes, 'META-INF', 'versions', '17');
    await mkdir(versioned, { recursive: true });
    await copyFile(join(classes, 'M.class'), join(versioned, 'M.class'));
    await run('jar', ['cf', original, '-C', classes, '.']);
    await rm(output, { force: true });
    await expect(inject()).rejects.toMatchObject({ stderr: expect.stringContaining('versioned main classes') });
    expect(existsSync(output)).toBe(false);
    await rm(join(versioned, 'M.class'));
    await copyFile(join(classes, 'N.class'), join(versioned, 'N.class'));
    await run('jar', ['cf', original, '-C', classes, '.']);
    expect((await inject()).stdout).toContain('and 1 hook(s)');
  }, 120_000);

  it('embeds a sealed randomized helper and halts before onEnable body on class tamper', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'recovery-hook-'));
    const { protectedJar, probe: probeDir } = await fixture(dir);
    expect(await probe(protectedJar, probeDir, 'bad-key')).toContain('RESULT=HALTED');
    expect(await probe(protectedJar, probeDir, 'missing-key')).toContain('RESULT=HALTED');
    const intact = await probe(protectedJar, probeDir);
    expect(intact).toContain('RESULT=ENABLED');
    expect(intact).toContain('BODY_RAN');
    const helperPath = /HELPER_PATH=(.+)/.exec(intact)?.[1]?.trim() ?? '';
    const helperKey = /HELPER_KEY=(.+)/.exec(intact)?.[1]?.trim() ?? '';
    const helperClass = /HELPER_CLASS=(.+)/.exec(intact)?.[1]?.trim() ?? '';
    expect(helperPath).toMatch(/^META-INF\/[a-f0-9]{24}\//);
    expect(Buffer.from(helperKey, 'base64url')).toHaveLength(32);
    expect(helperClass).toMatch(/^q\.r\.Runtime\$x/);
    const zip = await Open.file(protectedJar);
    const helper = zip.files.find((f) => f.path === helperPath);
    expect(helper).toBeDefined();
    expect((await helper!.buffer()).subarray(0, 4).toString('hex')).not.toBe('cafebabe');
    expect(zip.files.some((f) => f.path === 'bastion/RecoveryHelper.class')).toBe(false);

    const extracted = join(dir, 'tampered');
    await mkdir(extracted);
    await run('jar', ['xf', protectedJar], { cwd: extracted });
    await writeFile(join(extracted, 'N.class'), 'modified');
    const bad = join(dir, 'bad.jar');
    await run('jar', ['cf', bad, '-C', extracted, '.']);
    const tampered = await probe(bad, probeDir);
    expect(tampered).toContain('RESULT=HALTED');
    expect(tampered).not.toContain('BODY_RAN');

    const resourceDir = join(dir, 'resource-tampered');
    await mkdir(resourceDir);
    await run('jar', ['xf', protectedJar], { cwd: resourceDir });
    const descriptor = join(resourceDir, 'plugin.yml');
    await writeFile(descriptor, `${await readFile(descriptor, 'utf8')}\n# changed\n`);
    const resourceJar = join(dir, 'resource-bad.jar');
    await run('jar', ['cf', resourceJar, '-C', resourceDir, '.']);
    const resourceTampered = await probe(resourceJar, probeDir);
    expect(resourceTampered).toContain('RESULT=HALTED');
    expect(resourceTampered).not.toContain('BODY_RAN');
  }, 120_000);

  it('strictly rejects missing, malformed, empty, unsigned, and unexpected JAR entries', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'recovery-strict-'));
    const { protectedJar, probe: probeDir, keys } = await fixture(dir);
    const originalZip = await Open.file(protectedJar);
    const manifestName = 'META-INF/x-integrity';
    const manifest = (await originalZip.files.find((f) => f.path === manifestName)!.buffer()).toString('utf8');
    const signedMalformed = (json: string) => {
      const payload = Buffer.from(json, 'utf8').toString('base64url');
      const signature = sign(null, Buffer.from(payload, 'ascii'), loadPrivateKey(keys.privateKeyPem))
        .toString('base64url');
      return `${payload}.${signature}`;
    };
    const variants: Array<[string, (extracted: string) => Promise<void>]> = [
      ['missing-manifest', async (root) => { await rm(join(root, 'META-INF', 'x-integrity')); }],
      ['empty-manifest', async (root) => { await writeFile(join(root, manifestName), ''); }],
      ['oversized-manifest', async (root) => { await writeFile(join(root, manifestName), Buffer.alloc(13 * 1024 * 1024, 65)); }],
      ['malformed-manifest', async (root) => { await writeFile(join(root, manifestName), 'bad'); }],
      ['signed-noncanonical-manifest', async (root) => {
        const json = Buffer.from(manifest.split('.')[0]!, 'base64url').toString('utf8');
        await writeFile(join(root, manifestName), signedMalformed(json.replace('{"v":1,', '{"v":1,"v":1,')));
      }],
      ['invalid-signature', async (root) => {
        const [payload, signature] = manifest.split('.');
        await writeFile(join(root, manifestName), `${payload}.${signature![0] === 'A' ? 'B' : 'A'}${signature!.slice(1)}`);
      }],
      ['unsupported-signature', async (root) => {
        await writeFile(join(root, manifestName), `${manifest.split('.')[0]}.AQ`);
      }],
      ['missing-protected-entry', async (root) => { await rm(join(root, 'N.class')); }],
      ['unlisted-entry', async (root) => { await writeFile(join(root, 'extra.txt'), 'unsigned'); }],
      ['unlisted-license-suffix', async (root) => { await writeFile(join(root, 'extra.lic'), 'unsigned'); }],
      ['unlisted-runtime-metadata', async (root) => { await writeFile(join(root, 'META-INF', 'rt_extra'), 'unsigned'); }],
    ];
    for (const [name, edit] of variants) {
      const root = join(dir, name);
      await mkdir(root);
      await run('jar', ['xf', protectedJar], { cwd: root });
      await edit(root);
      const bad = join(dir, `${name}.jar`);
      await run('jar', ['cf', bad, '-C', root, '.']);
      const result = await probe(bad, probeDir);
      expect(result, name).toContain('RESULT=HALTED');
      expect(result, name).not.toContain('BODY_RAN');
    }
  }, 120_000);

  it('helper rejects forged, truncated, expired, and superseded replacements', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'recovery-helper-'));
    const sourceDir = join(dir, 'source');
    await mkdir(sourceDir);
    const injected = await fixture(sourceDir);
    const output = await probe(injected.protectedJar, injected.probe);
    const helperPath = /HELPER_PATH=(.+)/.exec(output)![1]!.trim();
    const helperKey = Buffer.from(/HELPER_KEY=(.+)/.exec(output)![1]!.trim(), 'base64url');
    const helperClass = /HELPER_CLASS=(.+)/.exec(output)![1]!.trim();
    const zip = await Open.file(injected.protectedJar);
    const sealed = await zip.files.find((f) => f.path === helperPath)!.buffer();
    const cipher = createDecipheriv('aes-256-gcm', helperKey, sealed.subarray(0, 12));
    cipher.setAAD(Buffer.from(helperPath));
    cipher.setAuthTag(sealed.subarray(-16));
    const helperBytes = Buffer.concat([cipher.update(sealed.subarray(12, -16)), cipher.final()]);
    expect(helperBytes.toString('latin1')).not.toContain('PLACEHOLDER_RECOVERY_PUBLIC_KEY');
    const installHelper = async (root: string) => {
      const classFile = join(root, `${helperClass.replaceAll('.', '/')}.class`);
      await mkdir(join(classFile, '..'), { recursive: true });
      await writeFile(classFile, helperBytes);
    };
    const target = join(dir, 'plugin.jar');
    const staged = join(dir, 'candidate.jar');
    const old = Buffer.from('tampered source');
    const clean = Buffer.from('signed clean replacement');
    const keys = injected.keys;
    const bid = '00000000-0000-0000-0000-000000000003';
    const pid = '00000000-0000-0000-0000-000000000002';
    const token = `${Buffer.from(JSON.stringify({ bid, pid })).toString('base64url')}.sig`;
    const fp = 'a'.repeat(64);
    const sourceDigest = createHash('sha256').update(old).digest('hex');
    const metadata = {
      v: 1, jobId: '00000000-0000-0000-0000-000000000005', sourceBuildId: bid,
      replacementBuildId: '00000000-0000-0000-0000-000000000004',
      projectId: pid, installationFingerprint: fp, requestNonce: 'a'.repeat(32),
      expectedSourceDigest: sourceDigest, sha256: createHash('sha256').update(clean).digest('hex'),
      sizeBytes: clean.length, issuedAt: Math.floor(Date.now() / 1000),
      expiresAt: Math.floor(Date.now() / 1000) + 600,
    };
    const payload = Buffer.from(JSON.stringify(metadata)).toString('base64url');
    const signature = sign(null, Buffer.from(payload, 'ascii'), loadPrivateKey(keys.privateKeyPem))
      .toString('base64url');
    const outcomes: Array<{ path: string; body: string }> = [];
    const reporter = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (part: Buffer) => chunks.push(part));
      req.on('end', () => {
        outcomes.push({ path: req.url ?? '', body: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200).end('{}');
      });
    });
    await new Promise<void>((ok) => reporter.listen(0, '127.0.0.1', ok));
    onTestFinished(() => new Promise<void>((ok) => reporter.close(() => ok())));
    const reporterPort = (reporter.address() as { port: number }).port;
    const attempt = async (name: string, envelope: string, source: Buffer,
      candidate: Buffer | null) => {
      const helperHome = join(dir, name);
      await mkdir(helperHome);
      await writeFile(join(helperHome, 'unrelated.txt'), 'owner data');
      await installHelper(helperHome);
      await writeFile(target, source);
      if (candidate) await writeFile(staged, candidate);
      else await rm(staged, { force: true });
      const ipc = join(helperHome, 'i');
      const fields = [target, staged, sourceDigest, envelope,
        token, fp, '00000000-0000-0000-0000-000000000005', `http://127.0.0.1:${reporterPort}`];
      await writeFile(ipc, Buffer.concat(fields.map(utf)));
      await run('java', ['-cp', helperHome, helperClass, ipc]);
      expect(await readFile(join(helperHome, 'unrelated.txt'), 'utf8')).toBe('owner data');
    };

    const attacker = generateSigningKeyPair();
    const fake = Buffer.from('attacker supplied jar');
    const fakePayload = Buffer.from(JSON.stringify({ ...metadata,
      sha256: createHash('sha256').update(fake).digest('hex'), sizeBytes: fake.length,
    })).toString('base64url');
    const fakeSignature = sign(null, Buffer.from(fakePayload, 'ascii'),
      loadPrivateKey(attacker.privateKeyPem)).toString('base64url');
    await attempt('forged', `${fakePayload}.${fakeSignature}`, old, fake);
    expect(await readFile(target)).toEqual(old);

    await attempt('truncated', `${payload}.${signature}`, old, clean.subarray(0, -1));
    expect(await readFile(target)).toEqual(old);

    const sameSizeCorruption = Buffer.from(clean);
    sameSizeCorruption[0] = sameSizeCorruption[0]! ^ 1;
    await attempt('corrupted-staged', `${payload}.${signature}`, old, sameSizeCorruption);
    expect(await readFile(target)).toEqual(old);
    expect(outcomes.at(-1)?.path).toBe('/v1/license/recovery/outcome');
    expect(JSON.parse(outcomes.at(-1)!.body).outcome).toBe('install_failed');

    await attempt('missing-staged', `${payload}.${signature}`, old, null);
    expect(await readFile(target)).toEqual(old);

    const expiredPayload = Buffer.from(JSON.stringify({ ...metadata,
      expiresAt: Math.floor(Date.now() / 1000) - 1,
    })).toString('base64url');
    const expiredSignature = sign(null, Buffer.from(expiredPayload, 'ascii'),
      loadPrivateKey(keys.privateKeyPem)).toString('base64url');
    await attempt('expired', `${expiredPayload}.${expiredSignature}`, old, clean);
    expect(await readFile(target)).toEqual(old);

    const ownerUpdate = Buffer.from('legitimate owner update');
    await attempt('superseded', `${payload}.${signature}`, ownerUpdate, clean);
    expect(await readFile(target)).toEqual(ownerUpdate);
    expect(outcomes.at(-1)?.path).toBe('/v1/license/recovery/outcome');
    expect(JSON.parse(outcomes.at(-1)!.body).outcome).toBe('superseded');

    await attempt('valid', `${payload}.${signature}`, old, clean);
    expect(await readFile(target)).toEqual(clean);
    expect(outcomes.at(-1)?.path).toBe('/v1/license/recovery/installed');
    if (process.platform === 'win32') {
      const lockScript = join(dir, 'lock.ps1');
      await writeFile(lockScript, `param([string]$target)
$handle = [IO.File]::Open($target, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
try { [Console]::WriteLine('LOCKED'); [Console]::Out.Flush(); [Console]::ReadLine() | Out-Null }
finally { $handle.Dispose() }
`);
      const waitFor = async (condition: () => Promise<boolean>) => {
        const deadline = Date.now() + 15000;
        while (Date.now() < deadline) {
          if (await condition()) return;
          await new Promise((ok) => setTimeout(ok, 25));
        }
        throw new Error('Timed out awaiting filesystem/process barrier');
      };
      for (const fault of ['release-lock', 'stage-mutation', 'owner-update', 'helper-killed', 'install-expired']) {
        const helperHome = join(dir, fault);
        await mkdir(helperHome);
        await installHelper(helperHome);
        await writeFile(target, old);
        await writeFile(staged, clean);
        const lock = spawn('powershell.exe', ['-NoProfile', '-File', lockScript, target],
          { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
        const locked = new Promise<void>((ok, reject) => {
          lock.stdout.on('data', (part: Buffer) => { if (part.toString().includes('LOCKED')) ok(); });
          lock.once('error', reject);
          lock.once('exit', (code) => { if (code !== 0) reject(new Error(`Lock process failed: ${code}`)); });
        });
        let child: ReturnType<typeof spawn> | undefined;
        try {
          await locked;
          const issued = Math.floor(Date.now() / 1000);
          const json = { ...metadata, issuedAt: issued, expiresAt: issued + 2,
            installBefore: issued + (fault === 'install-expired' ? 2 : 600) };
          const p = Buffer.from(JSON.stringify(json)).toString('base64url');
          const sig = sign(null, Buffer.from(p, 'ascii'), loadPrivateKey(keys.privateKeyPem)).toString('base64url');
          const ipc = join(helperHome, 'i');
          await writeFile(ipc, Buffer.concat([target, staged, sourceDigest, `${p}.${sig}`, token, fp,
            metadata.jobId, `http://127.0.0.1:${reporterPort}`].map(utf)));
          child = spawn('java', ['-cp', helperHome, helperClass, ipc],
            { windowsHide: true, stdio: 'ignore' });
          await waitFor(async () => (await readdir(dir)).some((name) => name.startsWith('.r-')));
          expect(await readFile(target)).toEqual(old);
          expect(child.exitCode).toBeNull();
          if (fault === 'stage-mutation') await writeFile(staged, sameSizeCorruption);
          if (fault === 'owner-update') await writeFile(target, ownerUpdate);
          if (fault === 'helper-killed') {
            child.kill();
            // Windows termination is asynchronous; retain the file lock until the helper has exited.
            await waitFor(async () => child!.exitCode !== null || child!.signalCode !== null);
          }
          if (fault === 'install-expired') await waitFor(async () => child!.exitCode !== null);
          lock.stdin.end('\n');
          await waitFor(async () => child!.exitCode !== null || child!.signalCode !== null);
          expect(await readFile(target), fault).toEqual(fault === 'release-lock' ? clean :
            fault === 'owner-update' ? ownerUpdate : old);
          if (fault === 'stage-mutation' || fault === 'install-expired') {
            expect(JSON.parse(outcomes.at(-1)!.body).outcome).toBe('install_failed');
          }
          if (fault === 'owner-update') expect(JSON.parse(outcomes.at(-1)!.body).outcome).toBe('superseded');
        } finally {
          child?.kill();
          lock.stdin.end('\n');
          lock.kill();
          // Forced termination may leave only private temporary state; never target damage.
          for (const name of await readdir(dir)) {
            if (name.startsWith('.r-')) await rm(join(dir, name), { recursive: true, force: true });
          }
        }
      }
    }
    await new Promise<void>((ok) => reporter.close(() => ok()));

    if (process.env.BASTION_WSL_LINUX === '1') {
      const linuxRoot = (await run('wsl.exe', ['-d', 'Ubuntu', '--', 'mktemp', '-d',
        '/tmp/bastion-linux-XXXXXX'])).stdout.trim();
      expect(linuxRoot).toMatch(/^\/tmp\/bastion-linux-[A-Za-z0-9]+$/);
      const runtime = `${linuxRoot}/runtime`;
      const artifacts = `${linuxRoot}/artifacts`;
      await run('wsl.exe', ['-d', 'Ubuntu', '--', 'mkdir', '-p', runtime, artifacts]);
      const exportDir = join(dir, 'linux-export');
      await mkdir(exportDir);
      const toLinux = async (name: string, data: Buffer): Promise<string> => {
        const winPath = join(exportDir, name);
        await writeFile(winPath, data);
        return winPath.replace(/^([A-Za-z]):/, (_, drive: string) => `/mnt/${drive.toLowerCase()}`)
          .replaceAll('\\', '/');
      };
      const targetLinux = `${artifacts}/plugin.jar`;
      const stagedLinux = `${artifacts}/candidate.jar`;
      await run('wsl.exe', ['-d', 'Ubuntu', '--', 'cp', await toLinux('helper.class', helperBytes), `${runtime}/h.class`]);
      await run('wsl.exe', ['-d', 'Ubuntu', '--', 'cp', await toLinux('target.jar', old), targetLinux]);
      await run('wsl.exe', ['-d', 'Ubuntu', '--', 'cp', await toLinux('candidate.jar', clean), stagedLinux]);
      const linuxIpc = Buffer.concat([targetLinux, stagedLinux, sourceDigest,
        `${payload}.${signature}`, token, fp, '00000000-0000-0000-0000-000000000005',
        'http://127.0.0.1:1'].map(utf));
      await run('wsl.exe', ['-d', 'Ubuntu', '--', 'cp', await toLinux('ipc', linuxIpc), `${runtime}/i`]);
      const script = `${linuxRoot}/run.sh`;
      expect(helperClass).toMatch(/^[A-Za-z0-9_.$]+$/);
      const relativeClass = `${helperClass.replaceAll('.', '/')}.class`;
      const relativeDir = relativeClass.slice(0, relativeClass.lastIndexOf('/'));
      await run('wsl.exe', ['-d', 'Ubuntu', '--', 'cp', await toLinux('run.sh', Buffer.from(
        `mkdir -p "$2/${relativeDir}"\nmv "$2/h.class" "$2/"'${relativeClass}'\nexec 3<"$1"\njava -cp "$2" '${helperClass}' "$3" || exit $?\ncat <&3\n`)), script]);
      const linuxRun = await run('wsl.exe', ['-d', 'Ubuntu', '--', 'bash', script,
        targetLinux, runtime, `${runtime}/i`]);
      expect(linuxRun.stdout).toBe(old.toString('utf8'));
      expect((await run('wsl.exe', ['-d', 'Ubuntu', '--', 'cat', targetLinux])).stdout)
        .toBe(clean.toString('utf8'));
      await run('wsl.exe', ['-d', 'Ubuntu', '--', 'rm', '-r', linuxRoot]);
    }
  }, 120_000);

  it.skipIf(process.env.BASTION_RECOVERY_FILESYSTEM_DOCKER !== '1')(
    'preserves the target on actual Linux ENOSPC and permission denial', async () => {
      const dir = await mkdtemp(join(tmpdir(), 'recovery-fs-'));
      const f = await fixture(dir);
      const result = await probe(f.protectedJar, f.probe);
      const helperPath = /HELPER_PATH=(.+)/.exec(result)![1]!.trim();
      const key = Buffer.from(/HELPER_KEY=(.+)/.exec(result)![1]!.trim(), 'base64url');
      const helperClass = /HELPER_CLASS=(.+)/.exec(result)![1]!.trim();
      const zip = await Open.file(f.protectedJar);
      const encrypted = await zip.files.find((entry) => entry.path === helperPath)!.buffer();
      const cipher = createDecipheriv('aes-256-gcm', key, encrypted.subarray(0, 12));
      cipher.setAAD(Buffer.from(helperPath)); cipher.setAuthTag(encrypted.subarray(-16));
      const bytes = Buffer.concat([cipher.update(encrypted.subarray(12, -16)), cipher.final()]);
      const classDir = join(dir, 'runtime');
      const classPath = join(classDir, `${helperClass.replaceAll('.', '/')}.class`);
      await mkdir(join(classPath, '..'), { recursive: true });
      await writeFile(classPath, bytes);
      const old = Buffer.from('complete old target'), clean = Buffer.from('complete authenticated replacement');
      await writeFile(join(dir, 'old'), old); await writeFile(join(dir, 'clean'), clean);
      const now = Math.floor(Date.now() / 1000);
      const metadata = {
        v: 1, jobId: '00000000-0000-0000-0000-000000000005',
        sourceBuildId: '00000000-0000-0000-0000-000000000003',
        replacementBuildId: '00000000-0000-0000-0000-000000000004',
        projectId: '00000000-0000-0000-0000-000000000002', installationFingerprint: 'a'.repeat(64),
        expectedSourceDigest: createHash('sha256').update(old).digest('hex'),
        sha256: createHash('sha256').update(clean).digest('hex'), sizeBytes: clean.length,
        issuedAt: now, expiresAt: now + 600,
      };
      const payload = Buffer.from(JSON.stringify(metadata)).toString('base64url');
      const envelope = `${payload}.${sign(null, Buffer.from(payload, 'ascii'),
        loadPrivateKey(f.keys.privateKeyPem)).toString('base64url')}`;
      const credential = `${Buffer.from(JSON.stringify({ bid: metadata.sourceBuildId,
        pid: metadata.projectId })).toString('base64url')}.sig`;
      await writeFile(join(dir, 'ipc'), Buffer.concat(['/work/artifacts/plugin.jar',
        '/work/artifacts/staged.jar', metadata.expectedSourceDigest, envelope, credential,
        metadata.installationFingerprint, metadata.jobId, 'http://127.0.0.1:1'].map(utf)));
      expect(helperClass).toMatch(/^[A-Za-z0-9_.$]+$/);
      for (const fault of ['full', 'denied']) {
        await writeFile(join(dir, 'run.sh'), `set -eu
mkdir /work/artifacts
cp /fixture/old /work/artifacts/plugin.jar
cp /fixture/clean /work/artifacts/staged.jar
${fault === 'full' ? `if dd if=/dev/zero of=/work/fill bs=4096 count=100 2>/tmp/fill-error; then exit 30; fi
grep 'No space left on device' /tmp/fill-error
` : 'chmod 0555 /work/artifacts\n'}
java -cp /fixture/runtime '${helperClass}' /fixture/ipc
cmp /fixture/old /work/artifacts/plugin.jar
echo TARGET_UNCHANGED
`);
        const execution = await run('docker', ['run', '--rm', '--network', 'none',
          '--mount', `type=bind,source=${dir},target=/fixture,readonly`,
          '--tmpfs', '/work:rw,size=65536,mode=1777', '--entrypoint', 'sh',
          'bastion-worker:verify', '/fixture/run.sh']);
        expect(execution.stdout, fault).toContain('TARGET_UNCHANGED');
        if (fault === 'full') expect(execution.stdout).toContain('No space left on device');
      }
    }, 120_000,
  );

  it('persists private installation identity outside the JAR and refuses corrupt state', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'recovery-identity-'));
    const f = await fixture(dir);
    const classes = join(dir, 'identity-probe');
    await mkdir(classes);
    await writeFile(join(dir, 'IdentityProbe.java'), `public class IdentityProbe {
public static void main(String[] args) throws Exception {
  if (args.length == 1) {
    System.out.println(java.nio.file.Files.getFileAttributeView(java.nio.file.Paths.get(args[0]),
      java.nio.file.attribute.AclFileAttributeView.class).getAcl().size()); return;
  }
  Class<?> runtime = Class.forName("q.r.Runtime");
  java.lang.reflect.Method load = runtime.getDeclaredMethod("loadInstallationKey", java.nio.file.Path.class, String.class);
  java.lang.reflect.Method id = runtime.getDeclaredMethod("installationId");
  load.setAccessible(true); id.setAccessible(true);
  load.invoke(null, java.nio.file.Paths.get(args[0]), args[1]);
  System.out.println("IDENTITY=" + id.invoke(null));
} }`);
    await run('javac', ['--release', '17', '-d', classes, join(dir, 'IdentityProbe.java')]);
    const check = async (jar: string) => (await run('java', ['-cp', `${jar}${sep}${classes}`,
      'IdentityProbe', jar, f.token])).stdout.trim();
    const first = await check(f.protectedJar);
    expect(first).toMatch(/^IDENTITY=[a-f0-9]{64}$/);
    expect(await check(f.protectedJar)).toBe(first);
    const secondHome = join(dir, 'second-server'); await mkdir(secondHome);
    const copiedJar = join(secondHome, 'plugin.jar'); await copyFile(f.protectedJar, copiedJar);
    expect(await check(copiedJar)).not.toBe(first);
    const stateName = (await readdir(dir)).find((name) => /^\.[a-f0-9]{24}$/.test(name))!;
    const state = join(dir, stateName, 'k');
    expect((await readFile(state)).length).toBeLessThan(1024);
    const zip = await Open.file(f.protectedJar);
    expect(zip.files.some((entry) => entry.path === stateName || entry.path.endsWith('/k'))).toBe(false);
    if (process.platform === 'win32') {
      const acl = await run('java', ['-cp', `${f.protectedJar}${sep}${classes}`, 'IdentityProbe', state]);
      expect(acl.stdout.trim()).toBe('1');
    }
    await writeFile(state, 'corrupt private state');
    await expect(check(f.protectedJar)).rejects.toThrow();
    expect(await readFile(state, 'utf8')).toBe('corrupt private state');
  }, 120_000);

  it('preserves critical recovery bytecode across structural CFG, IR, VM and JNI passes', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'recovery-policy-'));
    const f = await fixture(dir);
    const path = 'q/r/Runtime.class';
    const expected = await (await Open.file(f.protectedJar)).files.find((entry) => entry.path === path)!.buffer();
    const selector = join(dir, 'selectors.txt');
    await writeFile(selector, 'q/r/Runtime installationId ()Ljava/lang/String;\n');
    const env = { ...process.env, BASTION_CRITICAL_RUNTIME_CLASSES: 'q/r/Runtime' };
    const commands: Array<[string, string[]]> = [
      ['dev.bastion.cf.ControlFlow', ['123']], ['dev.bastion.flow.FlowObfuscation', ['123', 'true']],
      ['dev.bastion.vm.Virtualize', ['123']], ['dev.bastion.ir.AdvancedIR', ['123', selector]],
      ['dev.bastion.flatten.Flattening', ['123', selector]],
      ['dev.bastion.nativegen.DriverGenerator', ['123', '-', 'portable']],
    ];
    for (const [index, [tool, args]] of commands.entries()) {
      const out = join(dir, `stage-${index}.jar`);
      await run('java', ['-cp', await cp(), tool, f.protectedJar, out, ...args], { env });
      const actual = await (await Open.file(out)).files.find((entry) => entry.path === path)!.buffer();
      expect(actual, tool).toEqual(expected);
    }
  }, 120_000);

  it('reconciles a durable signed receipt after the installed acknowledgement is lost', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'recovery-receipt-'));
    const f = await fixture(dir);
    const intact = await readFile(f.protectedJar);
    const output = await probe(f.protectedJar, f.probe);
    const helperPath = /HELPER_PATH=(.+)/.exec(output)![1]!.trim();
    const helperClass = /HELPER_CLASS=(.+)/.exec(output)![1]!.trim();
    const key = Buffer.from(/HELPER_KEY=(.+)/.exec(output)![1]!.trim(), 'base64url');
    const encrypted = await (await Open.file(f.protectedJar)).files.find((entry) => entry.path === helperPath)!.buffer();
    const cipher = createDecipheriv('aes-256-gcm', key, encrypted.subarray(0, 12));
    cipher.setAAD(Buffer.from(helperPath)); cipher.setAuthTag(encrypted.subarray(-16));
    const helperBytes = Buffer.concat([cipher.update(encrypted.subarray(12, -16)), cipher.final()]);
    const home = join(dir, 'helper'), classes = join(dir, 'receipt-probe');
    await mkdir(classes); await mkdir(home);
    const classFile = join(home, `${helperClass.replaceAll('.', '/')}.class`);
    await mkdir(join(classFile, '..'), { recursive: true }); await writeFile(classFile, helperBytes);
    await writeFile(join(dir, 'ReceiptProbe.java'), `public class ReceiptProbe {
public static void main(String[] args) throws Exception {
  Class<?> runtime = Class.forName("q.r.Runtime");
  if (args[0].equals("setup")) {
    java.lang.reflect.Method load = runtime.getDeclaredMethod("loadInstallationKey", java.nio.file.Path.class, String.class);
    load.setAccessible(true); load.invoke(null, java.nio.file.Paths.get(args[1]), args[2]);
    java.lang.reflect.Method fp = runtime.getDeclaredMethod("getServerFingerprint"); fp.setAccessible(true);
    System.out.println(fp.invoke(null)); return;
  }
  runtime.getField("VALIDATION_URL").set(null, args[1]);
  runtime.getMethod("checkOrHalt", String.class, String.class).invoke(null, "T", "1.0.0");
  for (Thread thread : Thread.getAllStackTraces().keySet()) {
    if (thread.getName().equals("service-repair-status")) thread.join(15000);
  }
} }`);
    await run('javac', ['--release', '17', '-d', classes, join(dir, 'ReceiptProbe.java')]);
    const fp = (await run('java', ['-cp', `${f.protectedJar}${sep}${classes}`, 'ReceiptProbe',
      'setup', f.protectedJar, f.token])).stdout.trim();
    const stateName = (await readdir(dir)).find((name) => /^\.[a-f0-9]{24}$/.test(name))!;
    const state = await readFile(join(dir, stateName, 'k'));
    let offset = 0;
    const readUtf = () => {
      const size = state.readUInt16BE(offset); offset += 2;
      const value = state.subarray(offset, offset + size).toString('utf8'); offset += size; return value;
    };
    expect(readUtf()).toBe('1'); const publicText = readUtf(), privateText = readUtf();
    const identity = createHash('sha256').update(Buffer.from(publicText, 'base64url')).digest('hex');
    const old = Buffer.from('tampered source');
    const staged = join(dir, '.stage.jar'); await writeFile(staged, intact);
    await writeFile(f.protectedJar, old);
    const claims = JSON.parse(Buffer.from(f.token.split('.')[0]!, 'base64url').toString('utf8'));
    const now = Math.floor(Date.now() / 1000), jobId = '00000000-0000-0000-0000-000000000005';
    const metadata = { v: 1, jobId, sourceBuildId: claims.bid, projectId: claims.pid,
      replacementBuildId: '00000000-0000-0000-0000-000000000004', installationFingerprint: identity,
      expectedSourceDigest: createHash('sha256').update(old).digest('hex'), requestNonce: 'a'.repeat(32),
      sha256: createHash('sha256').update(intact).digest('hex'), sizeBytes: intact.length,
      issuedAt: now, expiresAt: now + 600 };
    const payload = Buffer.from(JSON.stringify(metadata)).toString('base64url');
    const envelope = `${payload}.${sign(null, Buffer.from(payload, 'ascii'),
      loadPrivateKey(f.keys.privateKeyPem)).toString('base64url')}`;
    let reports = 0, dropAcknowledgement = true, holdForKill = false;
    let installedBarrier: (() => void) | undefined;
    const server = createServer((request, response) => {
      const chunks: Buffer[] = [];
      request.on('data', (part: Buffer) => chunks.push(part));
      request.on('end', () => {
        if (!request.url?.endsWith('/recovery/installed')) { response.writeHead(503).end('{}'); return; }
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const canonical = ['recovery-v2', 'installed', claims.pid, claims.bid, claims.lid, identity,
          body.serverFingerprint, String(body.timestamp), body.nonce, '', jobId, ''].join('\n');
        const pub = createPublicKey({ format: 'der', type: 'spki', key: Buffer.concat([
          Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(publicText, 'base64url')]) });
        if (!verify(null, Buffer.from(canonical), pub, Buffer.from(body.installationSignature, 'base64url'))) {
          response.writeHead(403).end('{}'); return;
        }
        reports++;
        if (holdForKill) { installedBarrier?.(); return; }
        if (dropAcknowledgement) response.destroy(); // Swap completed, all responses lost.
        else response.end('{}');
      });
    });
    await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
    onTestFinished(() => new Promise<void>((ok) => server.close(() => ok())));
    const url = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    const ipc = join(home, 'i');
    await writeFile(ipc, Buffer.concat([f.protectedJar, staged, metadata.expectedSourceDigest, envelope,
      f.token, fp, jobId, url, publicText, privateText].map(utf)));
    await run('java', ['-cp', home, helperClass, ipc]);
    expect(await readFile(f.protectedJar)).toEqual(intact);
    expect(reports).toBeGreaterThanOrEqual(1);
    const initialReports = reports;
    expect((await readdir(dir)).filter((name) => name.startsWith('.r-'))).toHaveLength(1);
    dropAcknowledgement = false;
    await run('java', ['-cp', `${f.protectedJar}${sep}${classes}`, 'ReceiptProbe', 'resume', url]);
    expect(reports).toBe(initialReports + 1);
    expect((await readdir(dir)).filter((name) => name.startsWith('.r-'))).toHaveLength(0);
    expect(await readFile(f.protectedJar)).toEqual(intact);

    // Kill the actual helper after the atomic swap but before any acknowledgement.
    await writeFile(f.protectedJar, old); await writeFile(staged, intact);
    const secondHome = join(dir, 'post-swap-kill'); await mkdir(secondHome);
    const secondClass = join(secondHome, `${helperClass.replaceAll('.', '/')}.class`);
    await mkdir(join(secondClass, '..'), { recursive: true }); await writeFile(secondClass, helperBytes);
    const secondIpc = join(secondHome, 'i');
    await writeFile(secondIpc, Buffer.concat([f.protectedJar, staged, metadata.expectedSourceDigest, envelope,
      f.token, fp, jobId, url, publicText, privateText].map(utf)));
    holdForKill = true;
    const atReport = new Promise<void>((ok) => { installedBarrier = ok; });
    const child = spawn('java', ['-cp', secondHome, helperClass, secondIpc], { windowsHide: true, stdio: 'ignore' });
    const exited = new Promise<void>((ok) => child.once('exit', () => ok()));
    try {
      await Promise.race([atReport, new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('Helper did not reach post-swap barrier')), 15000))]);
      expect(await readFile(f.protectedJar)).toEqual(intact);
      child.kill(); await exited;
      expect((await readdir(dir)).filter((name) => name.startsWith('.r-'))).toHaveLength(1);
      holdForKill = false;
      await run('java', ['-cp', `${f.protectedJar}${sep}${classes}`, 'ReceiptProbe', 'resume', url]);
      expect((await readdir(dir)).filter((name) => name.startsWith('.r-'))).toHaveLength(0);
      expect(await readFile(f.protectedJar)).toEqual(intact);
    } finally { child.kill(); }
  }, 120_000);

  it.skipIf(process.env.BASTION_RECOVERY_FILESYSTEM_DOCKER !== '1')(
    'rejects real interrupted downloads at 1/25/50/99 percent and an untrusted TLS certificate', async () => {
      const dir = await mkdtemp(join(tmpdir(), 'recovery-network-'));
      const f = await fixture(dir);
      const original = await readFile(f.protectedJar);
      const replacement = Buffer.alloc(262144, 97);
      await run('docker', ['run', '--rm', '--network', 'none', '--mount',
        `type=bind,source=${dir},target=/out`, '--entrypoint', 'openssl', 'bastion-worker:verify',
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', '/out/key.pem',
        '-out', '/out/cert.pem', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost']);
      const tls = createHttpsServer({ key: await readFile(join(dir, 'key.pem')),
        cert: await readFile(join(dir, 'cert.pem')) }, (_, response) => response.end(replacement));
      await new Promise<void>((ok) => tls.listen(0, '127.0.0.1', ok));
      onTestFinished(() => new Promise<void>((ok) => tls.close(() => ok())));
      const tlsPort = (tls.address() as { port: number }).port;
      let fraction = 1, useTls = false, downloadReached = false;
      let requestNonce = '', identity = '';
      const outcomes: string[] = [];
      const jobId = '00000000-0000-0000-0000-000000000005';
      const api = createServer((request, response) => {
        if (request.url === '/download') {
          downloadReached = true;
          response.writeHead(200, { 'Content-Length': replacement.length });
          response.write(replacement.subarray(0, Math.floor(replacement.length * fraction / 100)),
            () => response.destroy());
          return;
        }
        const chunks: Buffer[] = [];
        request.on('data', (part: Buffer) => chunks.push(part));
        request.on('end', () => {
          try {
            const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            const claims = JSON.parse(Buffer.from(body.token.split('.')[0], 'base64url').toString('utf8'));
            const raw = Buffer.from(body.installationPublicKey, 'base64url');
            identity = createHash('sha256').update(raw).digest('hex');
            const operation = request.url!.split('/').at(-1)!;
            const canonical = ['recovery-v2', operation, claims.pid, claims.bid, claims.lid, identity,
              body.serverFingerprint, String(body.timestamp), body.nonce,
              body.observedDigest ?? '', body.jobId ?? '', body.outcome ?? ''].join('\n');
            const key = createPublicKey({ type: 'spki', format: 'der', key:
              Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]) });
            if (!verify(null, Buffer.from(canonical), key, Buffer.from(body.installationSignature, 'base64url'))) {
              response.writeHead(403).end('{}'); return;
            }
            if (operation === 'request') {
              requestNonce = body.nonce;
              response.end(JSON.stringify({ v: 1, jobId, status: 'queued', requestNonce }));
            } else if (operation === 'status') {
              const now = Math.floor(Date.now() / 1000);
              const metadata = { v: 1, jobId, sourceBuildId: claims.bid, projectId: claims.pid,
                replacementBuildId: '00000000-0000-0000-0000-000000000004',
                installationFingerprint: identity, requestNonce,
                expectedSourceDigest: createHash('sha256').update(original).digest('hex'),
                sha256: createHash('sha256').update(replacement).digest('hex'), sizeBytes: replacement.length,
                issuedAt: now, expiresAt: now + 600, installBefore: now + 86400 };
              const payload = Buffer.from(JSON.stringify(metadata)).toString('base64url');
              const signature = sign(null, Buffer.from(payload, 'ascii'), loadPrivateKey(f.keys.privateKeyPem))
                .toString('base64url');
              const apiPort = (api.address() as { port: number }).port;
              response.end(JSON.stringify({ status: 'ready', envelope: `${payload}.${signature}`,
                url: useTls ? `https://localhost:${tlsPort}/download` : `http://127.0.0.1:${apiPort}/download` }));
            } else if (operation === 'outcome') {
              outcomes.push(body.outcome); response.end('{}');
            } else response.writeHead(404).end('{}');
          } catch { response.writeHead(500).end('{}'); }
        });
      });
      await new Promise<void>((ok) => api.listen(0, '127.0.0.1', ok));
      onTestFinished(() => new Promise<void>((ok) => api.close(() => ok())));
      const apiPort = (api.address() as { port: number }).port;
      const classes = join(dir, 'network-probe'); await mkdir(classes);
      await writeFile(join(dir, 'NetworkProbe.java'), `public class NetworkProbe {
public static void main(String[] args) throws Exception {
  Class<?> runtime = Class.forName("q.r.Runtime");
  runtime.getField("VALIDATION_URL").set(null, args[0]);
  java.lang.reflect.Method recover = runtime.getDeclaredMethod("recoverArtifact", String.class, String.class);
  recover.setAccessible(true); recover.invoke(null, "T", args[1]);
} }`);
      await run('javac', ['--release', '17', '-d', classes, join(dir, 'NetworkProbe.java')]);
      const percentages = [1, 25, 50, 99, 100];
      for (const [index, percentage] of percentages.entries()) {
        fraction = percentage; useTls = percentage === 100; downloadReached = false;
        const result = await run('java', ['-cp', `${f.protectedJar}${sep}${classes}`, 'NetworkProbe',
          `http://127.0.0.1:${apiPort}`, f.token]);
        expect(result.stderr, String(percentage)).toContain('Automatic recovery did not complete');
        if (useTls) expect(result.stderr).toContain('SSLHandshakeException');
        else expect(downloadReached).toBe(true);
        expect(await readFile(f.protectedJar)).toEqual(original);
        expect(outcomes).toHaveLength(index + 1);
        expect(outcomes.at(-1)).toBe('install_failed');
        expect((await readdir(dir)).some((name) => name.startsWith('.') && name.endsWith('.jar'))).toBe(false);
      }
    }, 120_000,
  );
});
