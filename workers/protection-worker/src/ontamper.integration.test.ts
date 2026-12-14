import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';

/**
 * Proves the integrity `onTamper` policy actually changes the injected runtime's
 * behavior. Drives BastionLicensing.handleTamper (the branch taken when the
 * runtime integrity check fails) for each policy and asserts the real outcome:
 * warn/restrict_feature continue, require_revalidation/disable_licensing halt.
 * Requires the built string-protector.jar + a JDK; skips otherwise.
 */
const run = promisify(execFile);
const HOME = process.env.STRING_PROTECTOR_HOME ?? 'tools/string-protector';
const jarPath = join(HOME, 'string-protector.jar');
const suite = existsSync(jarPath) ? describe : describe.skip;
const sep = process.platform === 'win32' ? ';' : ':';

async function classpath(): Promise<string> {
  const libs = (await readdir(join(HOME, 'lib'))).filter((f) => f.endsWith('.jar')).map((f) => join(HOME, 'lib', f));
  return [jarPath, ...libs].join(sep);
}

// Reflectively sets the policy + neutralises the online endpoint, resets the
// restricted flag, then calls handleTamper and reports the outcome.
const PROBE = `import java.lang.reflect.*;
public class Probe {
  public static void main(String[] a) throws Exception {
    Class<?> c = Class.forName("bastion.BastionLicensing");
    c.getField("ON_TAMPER").set(null, a[0]);
    c.getField("VALIDATION_URL").set(null, ""); // no online endpoint -> deterministic
    Field r = c.getDeclaredField("restricted"); r.setAccessible(true); r.setBoolean(null, false);
    Method h = c.getMethod("handleTamper", String.class, String.class, String.class);
    try {
      h.invoke(null, "P", "1.0.0", "claims.sig");
      boolean restricted = (Boolean) c.getMethod("isRestricted").invoke(null);
      System.out.println("CONTINUED restricted=" + restricted);
    } catch (InvocationTargetException e) {
      System.out.println("HALTED " + e.getCause().getClass().getSimpleName());
    }
  }
}`;

suite('integrity onTamper policy (requires built runtime + JDK)', () => {
  it('each policy produces its real runtime behavior', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-ontamper-'));
    await writeFile(join(dir, 'Probe.java'), PROBE);
    const cp = await classpath();
    await run('javac', ['-cp', cp, '-d', dir, join(dir, 'Probe.java')]);

    const probe = async (policy: string): Promise<string> =>
      (await run('java', ['-cp', `${cp}${sep}${dir}`, 'Probe', policy])).stdout.trim();

    // warn: plugin keeps running, not restricted.
    expect(await probe('warn')).toBe('CONTINUED restricted=false');
    // restrict_feature: keeps running but flags restricted mode.
    expect(await probe('restrict_feature')).toBe('CONTINUED restricted=true');
    // require_revalidation with no reachable endpoint: fails closed (halts).
    expect(await probe('require_revalidation')).toMatch(/^HALTED IllegalStateException$/);
    // disable_licensing: halts (plugin will not enable).
    expect(await probe('disable_licensing')).toMatch(/^HALTED IllegalStateException$/);
    // unknown/blank policy defaults to the safe require_revalidation (halts).
    expect(await probe('')).toMatch(/^HALTED IllegalStateException$/);
  }, 120_000);

  it('LicenseInjector patches the configured onTamper policy into the runtime', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-ontamper-inj-'));
    // Minimal input jar with one class + a plugin.yml (so the injector proceeds).
    await writeFile(join(dir, 'A.java'), 'package p; public class A {}');
    await run('javac', ['--release', '17', '-d', join(dir, 'c'), join(dir, 'A.java')]);
    await writeFile(join(dir, 'c', 'plugin.yml'), 'name: T\nversion: 1.0.0\nmain: p.A\n');
    await run('jar', ['cf', join(dir, 'in.jar'), '-C', join(dir, 'c'), '.']);

    const out = join(dir, 'out.jar');
    await run('java', [
      '-Dbastion.licensing.on_tamper=restrict_feature',
      '-cp', await classpath(),
      'dev.bastion.licensing.LicenseInjector',
      join(dir, 'in.jar'), out, 'PUBKEY', 'claims.sig', 'http://localhost:4000', 'p.A',
    ]);

    // Load the injected runtime from the output jar and read its patched field.
    await writeFile(
      join(dir, 'Read.java'),
      `public class Read { public static void main(String[] a) throws Exception {
         System.out.println((String) Class.forName("bastion.BastionLicensing").getField("ON_TAMPER").get(null)); } }`,
    );
    await run('javac', ['-cp', out, '-d', dir, join(dir, 'Read.java')]);
    const patched = (await run('java', ['-cp', `${out}${sep}${dir}`, 'Read'])).stdout.trim();
    expect(patched).toBe('restrict_feature'); // config value reached the runtime
  }, 120_000);
});
