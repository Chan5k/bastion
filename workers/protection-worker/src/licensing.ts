import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { readdir } from 'node:fs/promises';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import type { EngineContext } from '@bastion/protection-engine';
import { recoveryLocalHttpAllowed, recoveryTransportAllowed } from '@bastion/shared';

export interface LicensingEnv {
  home?: string;
  javaHome?: string;
}

export function licenseInjectorAvailable(env: LicensingEnv): boolean {
  const home = resolve(env.home ?? 'tools/string-protector');
  return existsSync(join(home, 'string-protector.jar'));
}

const javaBin = (env: LicensingEnv) => {
  if (env.javaHome) {
    const p = join(env.javaHome, 'bin', process.platform === 'win32' ? 'java.exe' : 'java');
    if (existsSync(p)) return p;
  }
  return 'java';
};

async function classpath(home: string): Promise<string> {
  const libs = existsSync(join(home, 'lib'))
    ? (await readdir(join(home, 'lib'))).filter((f) => f.endsWith('.jar')).map((f) => join(home, 'lib', f))
    : [];
  const sep = process.platform === 'win32' ? ';' : ':';
  return [join(home, 'string-protector.jar'), ...libs].join(sep);
}

export interface LicenseInjectionOptions {
  publicKeyB64: string;
  token: string;
  validationUrl?: string;
  mainClass?: string;
  licensingClass?: string;
  tokenPath?: string;
  integrityPath?: string;
  /** Runtime response when the injected runtime detects a tampered artifact. */
  onTamper?: 'warn' | 'restrict_feature' | 'require_revalidation' | 'disable_licensing';
  remoteHardening?: boolean;
  telemetry?: boolean;
  requireSignedIntegrity?: boolean;
  autoRecovery?: boolean;
  /** Keep the signed token only inside the injected runtime class. */
  embedOnly?: boolean;
}

/**
 * Inject the signed license token, public key, and BastionLicensing runtime into the target jar.
 */
export async function injectLicense(
  ctx: EngineContext,
  env: LicensingEnv,
  inputJar: string,
  outputJar: string,
  opts: LicenseInjectionOptions,
): Promise<boolean> {
  const home = resolve(env.home ?? 'tools/string-protector');
  const cp = await classpath(home);
  const valUrl = opts.validationUrl ?? 'http://localhost:4000';
  const localHttp = recoveryLocalHttpAllowed(process.env);
  if (opts.autoRecovery && !recoveryTransportAllowed(valUrl, localHttp)) {
    throw new Error('Auto-recovery requires HTTPS; loopback HTTP needs explicit development configuration.');
  }
  const mainCls = opts.mainClass ?? 'auto';

  const args: string[] = [];
  if (opts.licensingClass) {
    args.push(`-Dbastion.licensing.class=${opts.licensingClass}`);
  }
  if (opts.tokenPath) {
    args.push(`-Dbastion.licensing.token_path=${opts.tokenPath}`);
  }
  if (opts.integrityPath) {
    args.push(`-Dbastion.licensing.integrity_path=${opts.integrityPath}`);
  }
  if (opts.onTamper) {
    args.push(`-Dbastion.licensing.on_tamper=${opts.onTamper}`);
  }
  args.push(`-Dbastion.licensing.remote_hardening=${opts.remoteHardening === true}`);
  args.push(`-Dbastion.licensing.telemetry=${opts.telemetry === true}`);
  args.push(`-Dbastion.licensing.require_signed_integrity=${opts.requireSignedIntegrity === true}`);
  args.push(`-Dbastion.licensing.auto_recovery=${opts.autoRecovery === true}`);
  args.push(`-Dbastion.licensing.recovery_local_http=${localHttp}`);
  args.push(`-Dbastion.licensing.embed_only=${opts.embedOnly === true}`);
  args.push(
    '-cp',
    cp,
    'dev.bastion.licensing.LicenseInjector',
    inputJar,
    outputJar,
    opts.publicKeyB64,
    opts.token,
    valUrl,
    mainCls,
  );

  const output = await runCapture(
    javaBin(env),
    args,
    ctx.workspaceDir,
  );

  await ctx.log('protecting', 'info', `Licensing: injected signed license token and runtime.`);
  if (opts.autoRecovery && !/and [1-9]\d* hook\(s\)/.test(output)) {
    throw Object.assign(new Error('Auto-recovery requires a verified plugin lifecycle hook.'), {
      code: 'license_injection_failed',
    });
  }
  return output.includes('licensing: injected');
}

/**
 * Self-test verification gate (§18): verifies that the protected jar's embedded license
 * can be verified by the JVM runtime before shipping.
 */
export async function runLicenseSelfTest(
  env: LicensingEnv,
  jarPath: string,
  pluginName: string,
  pluginVersion = '1.0.0',
  options?: { licensingClass?: string; originalClass?: string; mappingText?: string; javaAgentJar?: string },
): Promise<{ ok: boolean; message: string }> {
  let testDir: string | null = null;
  try {
    const java = javaBin(env);
    const className = (options?.licensingClass ?? 'bastion.BastionLicensing').replace(/\//g, '.');
    const members = licensingMemberNames(options?.mappingText ?? '', options?.originalClass ?? className);
    // Source-file mode keeps the test independent of javac. The runtime class
    // may itself be renamed by later transforms, so discover it by its exact
    // verification API when the expected class name is no longer present.
    const script = `public final class BastionLicenseSelfTest {
      public static void main(String[] args) throws Exception {
        try {
          java.util.LinkedHashSet<String> names = new java.util.LinkedHashSet<>();
          names.add(args[1]);
          try (java.util.jar.JarFile jar = new java.util.jar.JarFile(args[0])) {
            java.util.Enumeration<java.util.jar.JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
              String name = entries.nextElement().getName();
              if (name.endsWith(".class") && !name.startsWith("META-INF/versions/")) {
                names.add(name.substring(0, name.length() - 6).replace('/', '.'));
              }
            }
          }
          Throwable last = null;
          for (String name : names) {
            Class<?> cls;
            try {
              cls = Class.forName(name, false, BastionLicenseSelfTest.class.getClassLoader());
            } catch (Throwable unloadable) {
              last = unloadable;
              continue;
            }
            java.lang.reflect.Method m;
            java.lang.reflect.Field tokenField;
            java.lang.reflect.Field keyField;
            try {
              m = cls.getMethod(args[4], String.class, String.class, String.class, String.class);
              tokenField = cls.getField(args[5]);
              keyField = cls.getField(args[6]);
            } catch (NoSuchMethodException | NoSuchFieldException unrelated) {
              last = unrelated;
              continue;
            }
            Object err = m.invoke(null, tokenField.get(null), keyField.get(null), args[2], args[3]);
            if (err != null) throw new IllegalStateException(String.valueOf(err));
            System.out.println("SELF_TEST_OK");
            return;
          }
          throw new IllegalStateException("No injected licensing runtime with the verification API was found", last);
        } catch (Throwable t) {
          t.printStackTrace();
          System.exit(2);
        }
      }
    }`;

    testDir = await mkdtemp(join(tmpdir(), 'bastion-license-selftest-'));
    const sourcePath = join(testDir, 'BastionLicenseSelfTest.java');
    await writeFile(sourcePath, script, { encoding: 'utf8', mode: 0o600 });
    const out = await runCapture(
      java,
      [...(options?.javaAgentJar ? [`-javaagent:${options.javaAgentJar}`] : []),
        '-cp', jarPath, sourcePath, jarPath, className, pluginName, pluginVersion,
        members.verifyLocal, members.LICENSE_TOKEN_DATA, members.PUBLIC_KEY_DATA],
      testDir,
    );
    if (!out.includes('SELF_TEST_OK')) {
      return { ok: false, message: 'License verification self-test did not produce a success marker.' };
    }
    return { ok: true, message: 'License runtime signature and claims verified.' };
  } catch (err) {
    return { ok: false, message: `License verification self-test failed: ${(err as Error).message}` };
  } finally {
    if (testDir) await rm(testDir, { recursive: true, force: true }).catch(() => {});
  }
}

export function licensingMemberNames(mapping: string, owner: string): {
  verifyLocal: string;
  LICENSE_TOKEN_DATA: string;
  PUBLIC_KEY_DATA: string;
} {
  const names = {
    verifyLocal: 'verifyLocal',
    LICENSE_TOKEN_DATA: 'LICENSE_TOKEN_DATA',
    PUBLIC_KEY_DATA: 'PUBLIC_KEY_DATA',
  };
  let inClass = false;
  for (const line of mapping.split(/\r?\n/)) {
    if (line && !/^\s/.test(line) && line.endsWith(':')) {
      inClass = line.slice(0, line.indexOf(' -> ')) === owner;
      continue;
    }
    if (!inClass || !line.includes(' -> ')) continue;
    const [left, right] = line.trim().split(' -> ');
    if (!left || !right) continue;
    const original = left.includes('(')
      ? left.slice(0, left.indexOf('(')).split(/\s+/).at(-1)
      : left.split(/\s+/).at(-1);
    if (original === 'verifyLocal' && left.includes('(')) names.verifyLocal = right;
    if (original === 'LICENSE_TOKEN_DATA') names.LICENSE_TOKEN_DATA = right;
    if (original === 'PUBLIC_KEY_DATA') names.PUBLIC_KEY_DATA = right;
  }
  return names;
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
        : reject(new Error(`Exit ${code}: ${err.trim() || out.trim() || cmd}`)),
    );
  });
}
