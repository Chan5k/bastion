import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';

/**
 * Proves the STANDALONE integrity guard (no licensing): the injected onEnable
 * self-check enforces the on-tamper policy at runtime. Builds a tiny plugin,
 * injects the guard + integrity manifest, then runs onEnable on the intact jar
 * (enables) and on a tampered jar (policy fires). Requires the built jar + JDK.
 */
const run = promisify(execFile);
const HOME = process.env.STRING_PROTECTOR_HOME ?? 'tools/string-protector';
const jarPath = join(HOME, 'string-protector.jar');
const suite = existsSync(jarPath) ? describe : describe.skip;
const sep = process.platform === 'win32' ? ';' : ':';
const IPATH = 'META-INF/bastion.integrity';

async function classpath(): Promise<string> {
  const libs = (await readdir(join(HOME, 'lib'))).filter((f) => f.endsWith('.jar')).map((f) => join(HOME, 'lib', f));
  return [jarPath, ...libs].join(sep);
}

const M_SRC = 'public class M { public void onEnable(){ System.out.println("ENABLED_OK"); } }';
const N_SRC = 'public class N { public int f(){ return 42; } }';
const PROBE_SRC = `public class Probe { public static void main(String[] a) throws Exception {
  Object m = Class.forName("M").getDeclaredConstructor().newInstance();
  try { M.class.getMethod("onEnable").invoke(m); System.out.println("RESULT=ENABLED"); }
  catch (java.lang.reflect.InvocationTargetException e){ System.out.println("RESULT=HALTED"); }
}}`;

/** Build a protected jar (guard + manifest) for a given policy; returns paths. */
async function buildGuardedJar(dir: string, policy: string): Promise<{ finalJar: string; probeDir: string }> {
  const cp = await classpath();
  const c = join(dir, `c-${policy}`);
  await mkdir(c, { recursive: true });
  await writeFile(join(dir, 'M.java'), M_SRC);
  await writeFile(join(dir, 'N.java'), N_SRC);
  await run('javac', ['--release', '17', '-d', c, join(dir, 'M.java'), join(dir, 'N.java')]);
  await writeFile(join(c, 'plugin.yml'), 'name: T\nversion: 1.0.0\nmain: M\n');
  const inJar = join(dir, `in-${policy}.jar`);
  await run('jar', ['cf', inJar, '-C', c, '.']);

  const hooked = join(dir, `hooked-${policy}.jar`);
  await run('java', [
    '-cp', cp, 'dev.bastion.integrity.IntegrityHookInjector', inJar, hooked, policy, IPATH, 'M',
  ]);
  const comp = join(dir, 'comp.txt');
  await writeFile(comp, '');
  const finalJar = join(dir, `final-${policy}.jar`);
  await run('java', [
    '-cp', cp, 'dev.bastion.integrity.IntegrityTool', hooked, finalJar, comp, 'null', 'null', IPATH, 'META-INF/bastion.lic',
  ]);

  const probeDir = join(dir, `probe-${policy}`);
  await mkdir(probeDir, { recursive: true });
  await writeFile(join(dir, 'Probe.java'), PROBE_SRC);
  await run('javac', ['-cp', finalJar, '-d', probeDir, join(dir, 'Probe.java')]);
  return { finalJar, probeDir };
}

async function runProbe(finalJar: string, probeDir: string): Promise<string> {
  const { stdout } = await run('java', ['-cp', `${finalJar}${sep}${probeDir}`, 'Probe']);
  return (/RESULT=(\w+)/.exec(stdout)?.[1] ?? 'NONE');
}

/** Rebuild the jar with N.class replaced by junk (tamper a non-loaded component). */
async function tamper(dir: string, finalJar: string, tag: string): Promise<string> {
  const ext = join(dir, `ext-${tag}`);
  await rm(ext, { recursive: true, force: true });
  await mkdir(ext, { recursive: true });
  await run('jar', ['xf', finalJar], { cwd: ext });
  await writeFile(join(ext, 'N.class'), 'TAMPERED-NOT-A-CLASS');
  const tampered = join(dir, `tampered-${tag}.jar`);
  await run('jar', ['cf', tampered, '-C', ext, '.']);
  return tampered;
}

suite('standalone integrity guard (requires built runtime + JDK)', () => {
  it('injects an onEnable hook to checkIntegrityOnly', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-iguard-hook-'));
    const { finalJar } = await buildGuardedJar(dir, 'disable_licensing');
    const ext = join(dir, 'x');
    await mkdir(ext, { recursive: true });
    await run('jar', ['xf', finalJar], { cwd: ext });
    const disasm = (await run('javap', ['-c', '-p', '-cp', ext, 'M'])).stdout;
    expect(disasm).toMatch(/checkIntegrityOnly/);
  }, 120_000);

  it('disable_licensing: intact enables, tampered halts', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-iguard-disable-'));
    const { finalJar, probeDir } = await buildGuardedJar(dir, 'disable_licensing');
    expect(await runProbe(finalJar, probeDir)).toBe('ENABLED'); // intact
    const tampered = await tamper(dir, finalJar, 'disable');
    expect(await runProbe(tampered, probeDir)).toBe('HALTED'); // tamper refused
  }, 120_000);

  it('warn: tampered still enables (non-destructive, logs only)', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-iguard-warn-'));
    const { finalJar, probeDir } = await buildGuardedJar(dir, 'warn');
    const tampered = await tamper(dir, finalJar, 'warn');
    expect(await runProbe(tampered, probeDir)).toBe('ENABLED');
  }, 120_000);
});
