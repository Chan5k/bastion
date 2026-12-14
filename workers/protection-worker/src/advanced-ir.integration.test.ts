import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';

/**
 * Live integration test for the advanced-IR control-flow restructuring emitter.
 * REQUIRES THE EXTERNAL HARNESS: the built string-protector.jar plus javac/java/
 * jar on PATH. Skips otherwise — it never fakes tool results.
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

suite('advanced-ir (requires built tool + JDK)', () => {
  it('restructures control flow while preserving semantics under full verification', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-ir-'));
    const src = join(dir, 'com', 'acme');
    await mkdir(src, { recursive: true });
    await writeFile(
      join(src, 'M.java'),
      `package com.acme; public class M {
         public static int f(int a, int b){
           int s = 0;
           for (int i = 0; i < 25; i++) {
             if ((i & 1) == 0) s += a * i; else s -= b + i;
             switch (i % 3) { case 0: s += 2; break; case 1: s -= 1; break; default: s ^= i; }
             while (s > 5000) s -= 1000;
           }
           return s - a + b;
         }
       }`,
    );
    // Pin the target release so the test is deterministic across ambient JDKs.
    // Compile WITH full debug info (-g => LocalVariableTable): reordering blocks
    // must not corrupt those tables (regression guard for the string-protector
    // ArrayIndexOutOfBounds that unverified debug ranges used to cause).
    await run('javac', ['-g', '--release', '17', '-d', join(dir, 'classes'), join(src, 'M.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'classes'), '.']);

    // Select f(int,int) for advanced IR: "internalOwner name descriptor".
    const selectors = join(dir, 'selectors.txt');
    await writeFile(selectors, 'com/acme/M f (II)I\n');

    const out = join(dir, 'ir.jar');
    const stdout = (
      await run('java', [
        '-cp', await classpath(),
        'dev.bastion.ir.AdvancedIR',
        join(dir, 'app.jar'), out, 'deadbeefcafef00d', selectors,
      ])
    ).stdout;
    expect(stdout).toMatch(/advanced-ir: applied=1 skipped=0/);

    // The restructured method's disassembly must differ from the original and
    // must contain MORE gotos (block reordering stitches blocks with gotos).
    const extOrig = join(dir, 'orig');
    const extIr = join(dir, 'irext');
    await mkdir(extOrig, { recursive: true });
    await mkdir(extIr, { recursive: true });
    await run('jar', ['xf', join(dir, 'app.jar')], { cwd: extOrig });
    await run('jar', ['xf', out], { cwd: extIr });
    const disasm = async (root: string) =>
      (await run('javap', ['-c', '-p', '-cp', root, 'com.acme.M'])).stdout;
    const beforeAsm = await disasm(extOrig);
    const afterAsm = await disasm(extIr);
    const gotos = (s: string) => (s.match(/\bgoto\b/g) ?? []).length;
    expect(afterAsm).not.toBe(beforeAsm); // structure actually changed
    expect(gotos(afterAsm)).toBeGreaterThan(gotos(beforeAsm));

    // Semantic equivalence under -Xverify:all (full JVM bytecode verification).
    await writeFile(
      join(dir, 'T.java'),
      `public class T { public static void main(String[] x) throws Exception {
         java.lang.reflect.Method m = Class.forName("com.acme.M").getMethod("f", int.class, int.class);
         int bad = 0;
         for (int a = -200; a < 200; a += 9) for (int b = -200; b < 200; b += 13) {
           int got = (Integer) m.invoke(null, a, b);
           int s = 0;
           for (int i = 0; i < 25; i++) {
             if ((i & 1) == 0) s += a * i; else s -= b + i;
             switch (i % 3) { case 0: s += 2; break; case 1: s -= 1; break; default: s ^= i; }
             while (s > 5000) s -= 1000;
           }
           int ref = s - a + b;
           if (got != ref) bad++;
         }
         System.out.println("mismatches=" + bad);
       }}`,
    );
    await mkdir(join(dir, 't'), { recursive: true });
    await run('javac', ['-cp', out, '-d', join(dir, 't'), join(dir, 'T.java')]);
    const res = (await run('java', ['-Xverify:all', '-cp', `${out}${sep}${join(dir, 't')}`, 'T'])).stdout;
    expect(res.trim()).toBe('mismatches=0');
  }, 180_000);
});
