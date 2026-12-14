import { spawn } from 'node:child_process';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { createWriteStream, existsSync } from 'node:fs';
import { readFile, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { Open } from 'unzipper';
import archiverImport from 'archiver';
import type { EngineContext } from '@bastion/protection-engine';

const archiver = archiverImport as unknown as (format: string, opts?: object) => import('archiver').Archiver;

export interface IntegrityEnv {
  home?: string;
  javaHome?: string;
}

export function integrityToolAvailable(env: IntegrityEnv): boolean {
  const home = resolve(env.home ?? 'tools/string-protector');
  return existsSync(join(home, 'string-protector.jar'));
}

const javaBin = (env: IntegrityEnv) => (env.javaHome ? join(env.javaHome, 'bin', 'java') : 'java');

async function classpath(home: string): Promise<string> {
  const libs = existsSync(join(home, 'lib'))
    ? (await readdir(join(home, 'lib'))).filter((f) => f.endsWith('.jar')).map((f) => join(home, 'lib', f))
    : [];
  const sep = process.platform === 'win32' ? ';' : ':';
  return [join(home, 'string-protector.jar'), ...libs].join(sep);
}

/**
 * Compute SHA-256 hashes of critical components, embed signed manifest into output JAR,
 * and run post-build self-test.
 */
export async function generateIntegrityManifest(
  ctx: EngineContext,
  env: IntegrityEnv,
  inputJar: string,
  outputJar: string,
  options?: {
    components?: string[];
    privateKeyB64?: string | null;
    publicKeyB64?: string | null;
    signPayload?: (payload: string) => Promise<string>;
    manifestPath?: string;
    tokenPath?: string;
    strict?: boolean;
  },
): Promise<number> {
  const home = resolve(env.home ?? 'tools/string-protector');
  const cp = await classpath(home);

  const listFile = join(ctx.workspaceDir, 'bastion-integrity-components.txt');
  const components = options?.components ?? [];
  await writeFile(listFile, components.join('\n'), 'utf8');

  const privKey = options?.privateKeyB64 ?? 'null';
  const pubKey = options?.publicKeyB64 ?? 'null';
  const manifestPath = options?.manifestPath ?? 'META-INF/bastion.integrity';
  const tokenPath = options?.tokenPath ?? 'META-INF/bastion.lic';

  const output = await runCapture(
    javaBin(env),
    [...(options?.strict ? ['-Dbastion.integrity.strict=true'] : []), '-cp', cp, 'dev.bastion.integrity.IntegrityTool', inputJar, outputJar, listFile, privKey, pubKey, manifestPath, tokenPath],
    ctx.workspaceDir,
  );

  if (options?.signPayload) {
    const directory = await Open.file(outputJar);
    const manifestEntry = directory.files.find(
      (entry) => canonicalizeJarEntryName(entry.path) === canonicalizeJarEntryName(manifestPath),
    );
    if (!manifestEntry) throw new Error(`Integrity manifest was not written to ${manifestPath}.`);
    const token = (await manifestEntry.buffer()).toString('utf8').trim();
    const dot = token.indexOf('.');
    if (dot <= 0) throw new Error('Integrity tool produced a malformed manifest token.');
    const payload = token.slice(0, dot);
    const signature = await options.signPayload(payload);
    if (!/^[A-Za-z0-9_-]{80,100}$/.test(signature)) {
      throw new Error('Integrity signing service returned an invalid Ed25519 signature.');
    }
    await replaceJarEntry(outputJar, manifestPath, Buffer.from(`${payload}.${signature}`, 'utf8'));
  }

  const m = /protected (\d+) component/.exec(output);
  const count = m ? Number(m[1]) : 0;
  await ctx.log('protecting', 'info', `Integrity protection: generated deterministic signed manifest for ${count} component(s).`);
  return count;
}

/**
 * Inject a STANDALONE runtime integrity self-check (no licensing) into a plugin:
 * embeds the integrity runtime and hooks the plugin's onEnable to verify its own
 * signed/hashed manifest at startup, applying the on-tamper policy. Runs BEFORE
 * R8; the manifest is generated afterwards (final step) so it covers this runtime.
 * Returns the number of onEnable/onLoad hooks injected.
 */
export async function injectIntegrityHook(
  ctx: EngineContext,
  env: IntegrityEnv,
  inputJar: string,
  outputJar: string,
  options: {
    onTamper: string;
    integrityPath: string;
    mainClass?: string;
    runtimeClass?: string;
  },
): Promise<number> {
  const home = resolve(env.home ?? 'tools/string-protector');
  const cp = await classpath(home);
  const args: string[] = [];
  if (options.runtimeClass) args.push(`-Dbastion.licensing.class=${options.runtimeClass}`);
  args.push(
    '-cp',
    cp,
    'dev.bastion.integrity.IntegrityHookInjector',
    inputJar,
    outputJar,
    options.onTamper,
    options.integrityPath,
    options.mainClass ?? 'auto',
  );
  const output = await runCapture(javaBin(env), args, ctx.workspaceDir);
  const m = /injected runtime and (\d+) hook/.exec(output);
  const hooks = m ? Number(m[1]) : 0;
  await ctx.log(
    'protecting',
    'info',
    `Standalone integrity guard: injected runtime + ${hooks} onEnable hook(s) (on-tamper policy: ${options.onTamper}).`,
  );
  return hooks;
}

/**
 * Canonical entry name normalizer matching Java Integrity.canonicalizeName.
 */
export function canonicalizeJarEntryName(name: string): string {
  return name.trim().replace(/\\/g, '/').replace(/^\/+/, '');
}

/**
 * Calculates SHA-256 hash over canonical entry name bytes + entry content bytes.
 */
export function computeCanonicalComponentHash(canonicalName: string, data: Buffer): string {
  const canon = canonicalizeJarEntryName(canonicalName);
  return createHash('sha256')
    .update(Buffer.from(canon, 'utf8'))
    .update(data)
    .digest('hex');
}

/**
 * Re-opens a protected JAR from disk, reads all entries, and independently verifies
 * the integrity manifest against the final stored bytes.
 */
export async function verifyJarIntegrity(
  jarPath: string,
  options?: { manifestPath?: string; tokenPath?: string; pubKeyB64?: string; strict?: boolean },
): Promise<{ ok: boolean; verifiedCount: number; error?: string; failedEntry?: string }> {
  const manifestPath = canonicalizeJarEntryName(options?.manifestPath ?? 'META-INF/bastion.integrity');
  const tokenPath = canonicalizeJarEntryName(options?.tokenPath ?? 'META-INF/bastion.lic');
  const buf = await readFile(jarPath);
  const zip = await Open.buffer(buf);

  const entries = new Map<string, Buffer>();
  let manifestToken: string | null = null;

  for (const file of zip.files) {
    if (file.type === 'Directory' || file.path.endsWith('/')) continue;
    const canon = canonicalizeJarEntryName(file.path);
    if (options?.strict && (canon !== file.path || !strictJarEntryName(canon)
        || (canon !== manifestPath && entries.has(canon))
        || (canon === manifestPath && manifestToken !== null))) {
      return { ok: false, verifiedCount: 0, error: `Invalid or duplicate JAR entry: ${file.path}` };
    }
    const content = await file.buffer();
    if (canon === manifestPath) {
      manifestToken = content.toString('utf8').trim();
    } else {
      entries.set(canon, content);
    }
  }

  if (!manifestToken) {
    return { ok: false, verifiedCount: 0, error: `Missing integrity manifest at ${manifestPath}` };
  }

  const dot = manifestToken.indexOf('.');
  if (dot <= 0 || (options?.strict && dot !== manifestToken.lastIndexOf('.'))) {
    return { ok: false, verifiedCount: 0, error: 'Malformed integrity token' };
  }

  const payloadB64 = manifestToken.substring(0, dot);
  const signatureB64 = manifestToken.substring(dot + 1);
  if (options?.pubKeyB64) {
    try {
      const supplied = Buffer.from(options.pubKeyB64, 'base64url');
      const spki = supplied.length === 32
        ? Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), supplied])
        : supplied;
      const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
      const valid = verify(
        null,
        Buffer.from(payloadB64, 'ascii'),
        key,
        Buffer.from(signatureB64, 'base64url'),
      );
      if (!valid) return { ok: false, verifiedCount: 0, error: 'Integrity manifest signature is invalid' };
    } catch (err) {
      return { ok: false, verifiedCount: 0, error: `Integrity signature verification failed: ${(err as Error).message}` };
    }
  }
  const payloadJson = Buffer.from(payloadB64.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
  let parsed: { components?: Record<string, string> };
  try {
    parsed = JSON.parse(payloadJson);
  } catch (e) {
    return { ok: false, verifiedCount: 0, error: `Invalid JSON in manifest payload: ${(e as Error).message}` };
  }

  const components = parsed.components ?? {};
  if (options?.strict) {
    if (!options.pubKeyB64 || !/^[A-Za-z0-9_-]+$/.test(payloadB64)
        || !/^[A-Za-z0-9_-]+$/.test(signatureB64)
        || Buffer.from(signatureB64, 'base64url').length !== 64) {
      return { ok: false, verifiedCount: 0, error: 'Strict integrity requires a valid Ed25519 signature and key' };
    }
    for (const name of entries.keys()) {
      if (name !== tokenPath && !Object.prototype.hasOwnProperty.call(components, name)) {
        return { ok: false, verifiedCount: 0, error: `Unsigned JAR entry: ${name}`, failedEntry: name };
      }
    }
    for (const name of Object.keys(components)) {
      if (!strictJarEntryName(name) || name === tokenPath || name === manifestPath) {
        return { ok: false, verifiedCount: 0, error: `Invalid manifest entry: ${name}`, failedEntry: name };
      }
    }
  }
  let count = 0;
  for (const [entryName, expectedHash] of Object.entries(components)) {
    const data = entries.get(entryName);
    if (!data) {
      return { ok: false, verifiedCount: count, error: `Missing protected component in JAR: ${entryName}`, failedEntry: entryName };
    }
    const actualHash = computeCanonicalComponentHash(entryName, data);
    if (actualHash.toLowerCase() !== expectedHash.toLowerCase()) {
      return {
        ok: false,
        verifiedCount: count,
        error: `Integrity hash mismatch for ${entryName}: expected ${expectedHash}, got ${actualHash}`,
        failedEntry: entryName,
      };
    }
    count++;
  }

  return { ok: true, verifiedCount: count };
}

function strictJarEntryName(name: string): boolean {
  return name.length > 0 && !name.startsWith('/') && !/[\\"]/.test(name)
    && Array.from(name).every((character) => character.charCodeAt(0) >= 0x20)
    && name.split('/').every((part) => part.length > 0 && part !== '.' && part !== '..');
}

async function replaceJarEntry(jarPath: string, entryPath: string, replacement: Buffer): Promise<void> {
  const source = await Open.file(jarPath);
  const tempPath = `${jarPath}.signed.tmp`;
  await new Promise<void>((resolvePromise, reject) => {
    const output = createWriteStream(tempPath, { mode: 0o600 });
    const archive = archiver('zip', { zlib: { level: 9 } });
    output.on('close', resolvePromise);
    output.on('error', reject);
    archive.on('error', reject);
    archive.pipe(output);
    for (const entry of source.files) {
      if (entry.type !== 'File') continue;
      const content = canonicalizeJarEntryName(entry.path) === canonicalizeJarEntryName(entryPath)
        ? replacement
        : entry.stream();
      archive.append(content, { name: canonicalizeJarEntryName(entry.path), date: new Date(0) });
    }
    void archive.finalize();
  });
  try {
    await rename(tempPath, jarPath);
  } catch (err) {
    await rm(tempPath, { force: true }).catch(() => {});
    throw err;
  }
}

function runCapture(cmd: string, args: string[], cwd: string): Promise<string> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(cmd, args, { cwd });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => (out += d.toString()));
    child.stderr.on('data', (d) => (err += d.toString()));
    child.on('error', reject);
    child.on('close', (code) =>
      code === 0
        ? resolvePromise(out)
        : reject(
            Object.assign(
              new Error(`integrity tool failed: ${err.trim() || `exit ${code}`}`),
              { code: 'build_failed' },
            ),
          ),
    );
  });
}
