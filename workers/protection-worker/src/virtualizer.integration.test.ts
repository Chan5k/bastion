import { execFile } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';

/**
 * Real virtualization tests. Require the built tool + JDK. Verify: (1) an int
 * algorithm with a loop/branches is virtualized (original bytecode gone) yet
 * remains semantically identical, and (2) two builds are polymorphic.
 */
const run = promisify(execFile);
const HOME = process.env.STRING_PROTECTOR_HOME ?? 'tools/string-protector';
const jarPath = join(HOME, 'string-protector.jar');
const enabled = existsSync(jarPath);
const suite = enabled ? describe : describe.skip;
const sep = process.platform === 'win32' ? ';' : ':';

async function classpath(): Promise<string> {
  const libs = (await readdir(join(HOME, 'lib'))).filter((f) => f.endsWith('.jar')).map((f) => join(HOME, 'lib', f));
  return [jarPath, ...libs].join(sep);
}

async function makeAppJar(dir: string): Promise<string> {
  const src = join(dir, 'com', 'acme');
  await mkdir(src, { recursive: true });
  await writeFile(
    join(src, 'Algo.java'),
    `package com.acme; public class Algo {
       public static int hash(int seed, int salt){
         int h = seed ^ 305419896;
         for (int i=0;i<12;i++){ if((h&1)==0) h=(h>>1)^salt; else h=(h*31)+i-salt; h=h&0x7FFFFFFF; }
         return h % 100000;
       }
     }`,
  );
  await run('javac', ['-d', join(dir, 'classes'), join(src, 'Algo.java')]);
  await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'classes'), '.']);
  return join(dir, 'app.jar');
}

const sha = (p: string) => createHash('sha256').update(readFileSync(p)).digest('hex');

suite('virtualizer (requires built tool + JDK)', () => {
  it('virtualizes an int algorithm, preserves semantics, removes original bytecode', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-vm-'));
    const app = await makeAppJar(dir);
    const out = join(dir, 'v.jar');
    const stdout = (await run('java', ['-Dbastion.vm.class=probe/VM', '-cp', await classpath(), 'dev.bastion.vm.Virtualize', app, out, 'seedX'])).stdout;
    expect(stdout).toMatch(/virtualized 1 method/);

    // The method body is now a VM call; the magic constant is gone as code.
    const ext = join(dir, 'ext');
    await mkdir(ext, { recursive: true });
    await run('jar', ['xf', out], { cwd: ext });
    const disasm = (await run('javap', ['-c', '-p', '-cp', ext, 'com.acme.Algo'])).stdout;
    expect(disasm).toContain('probe/VM.run');
    expect(disasm).not.toContain('305419896'); // 0x12345678 magic no longer an operator
    expect(existsSync(join(ext, 'probe', 'VM.class'))).toBe(true);
    expect(existsSync(join(ext, 'bastion'))).toBe(false); // no vendor marker by default

    // Semantic equivalence over many inputs (original recomputed inline).
    await writeFile(
      join(dir, 'T.java'),
      `public class T { public static void main(String[] a) throws Exception {
         java.lang.reflect.Method m = Class.forName("com.acme.Algo").getMethod("hash", int.class, int.class);
         int bad=0;
         for (int s=-3; s<40000; s+=97) for (int salt=1; salt<9000; salt+=257) {
           int got=(Integer)m.invoke(null,s,salt);
           int h=s^305419896; for(int i=0;i<12;i++){ if((h&1)==0)h=(h>>1)^salt; else h=(h*31)+i-salt; h=h&0x7FFFFFFF;} int ref=h%100000;
           if(got!=ref) bad++;
         }
         System.out.println("mismatches="+bad);
       }}`,
    );
    await mkdir(join(dir, 't'), { recursive: true });
    await run('javac', ['-cp', out, '-d', join(dir, 't'), join(dir, 'T.java')]);
    const res = (await run('java', ['-cp', `${out}${sep}${join(dir, 't')}`, 'T'])).stdout;
    expect(res.trim()).toBe('mismatches=0');
  }, 180_000);

  it('produces polymorphic builds (different VM encoding per seed)', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-vm-poly-'));
    const app = await makeAppJar(dir);
    const cp = await classpath();
    await run('java', ['-cp', cp, 'dev.bastion.vm.Virtualize', app, join(dir, 'a.jar'), 'seedA']);
    await run('java', ['-cp', cp, 'dev.bastion.vm.Virtualize', app, join(dir, 'b.jar'), 'seedB']);
    const ea = join(dir, 'ea');
    const eb = join(dir, 'eb');
    await mkdir(ea, { recursive: true });
    await mkdir(eb, { recursive: true });
    await run('jar', ['xf', join(dir, 'a.jar')], { cwd: ea });
    await run('jar', ['xf', join(dir, 'b.jar')], { cwd: eb });
    // The virtualized method's class bytes must differ (different program encoding).
    expect(sha(join(ea, 'com', 'acme', 'Algo.class'))).not.toBe(sha(join(eb, 'com', 'acme', 'Algo.class')));
  }, 180_000);

  it('virtualizes universal instance methods and object handling with exact semantics', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-vm-universal-'));
    const src = join(dir, 'com', 'acme');
    await mkdir(src, { recursive: true });
    await writeFile(
      join(src, 'Formatter.java'),
      `package com.acme;
       public class Formatter {
         public Object checkAndFormat(Object a, Object b) {
           if (a == null) return "a_is_null";
           if (b == null) return "b_is_null";
           if (a == b) return "same_instance";
           return "valid_objects";
         }
       }`,
    );
    await run('javac', ['-d', join(dir, 'classes'), join(src, 'Formatter.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'classes'), '.']);

    const out = join(dir, 'v.jar');
    const stdout = (await run('java', ['-cp', await classpath(), 'dev.bastion.vm.Virtualize', join(dir, 'app.jar'), out, 'seedUniv'])).stdout;
    expect(stdout).toMatch(/virtualized 1 method/);

    // Verify runtime execution with test runner
    await writeFile(
      join(dir, 'TUniv.java'),
      `public class TUniv { public static void main(String[] a) throws Exception {
         Object formatter = Class.forName("com.acme.Formatter").getDeclaredConstructor().newInstance();
         java.lang.reflect.Method m = formatter.getClass().getMethod("checkAndFormat", Object.class, Object.class);
         Object res1 = m.invoke(formatter, null, "foo");
         Object res2 = m.invoke(formatter, "foo", null);
         String same = new String("x");
         Object res3 = m.invoke(formatter, same, same);
         Object res4 = m.invoke(formatter, new String("a"), new String("b"));
         if (!"a_is_null".equals(res1)) throw new RuntimeException("res1: " + res1);
         if (!"b_is_null".equals(res2)) throw new RuntimeException("res2: " + res2);
         if (!"same_instance".equals(res3)) throw new RuntimeException("res3: " + res3);
         if (!"valid_objects".equals(res4)) throw new RuntimeException("res4: " + res4);
         System.out.println("UNIVERSAL_VM_OK");
       }}`,
    );
    await mkdir(join(dir, 'tu'), { recursive: true });
    await run('javac', ['-cp', out, '-d', join(dir, 'tu'), join(dir, 'TUniv.java')]);
    const res = (await run('java', ['-cp', `${out}${sep}${join(dir, 'tu')}`, 'TUniv'])).stdout;
    expect(res.trim()).toBe('UNIVERSAL_VM_OK');
  }, 180_000);
});
