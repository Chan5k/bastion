import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';

const run = promisify(execFile);
const HOME = process.env.STRING_PROTECTOR_HOME ?? 'tools/string-protector';
const jarPath = join(HOME, 'string-protector.jar');
const suite = existsSync(jarPath) ? describe : describe.skip;
const sep = process.platform === 'win32' ? ';' : ':';

async function classpath(): Promise<string> {
  const libs = (await readdir(join(HOME, 'lib'))).filter((f) => f.endsWith('.jar')).map((f) => join(HOME, 'lib', f));
  return [jarPath, ...libs].join(sep);
}

suite('control-flow (requires built tool + JDK)', () => {
  it('obfuscates arithmetic + constants while preserving semantics', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-cf-'));
    const src = join(dir, 'com', 'acme');
    await mkdir(src, { recursive: true });
    await writeFile(
      join(src, 'M.java'),
      `package com.acme; public class M {
         public static int f(int a, int b){ int s=0; for(int i=0;i<20;i++){ s = s + (a*i) - (b^i) + 12345; } return s - a + b; }
       }`,
    );
    await run('javac', ['-d', join(dir, 'classes'), join(src, 'M.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'classes'), '.']);
    const out = join(dir, 'cf.jar');
    const stdout = (await run('java', ['-cp', await classpath(), 'dev.bastion.cf.ControlFlow', join(dir, 'app.jar'), out, 's'])).stdout;
    expect(stdout).toMatch(/transformed 1 method/);

    // literal 12345 no longer present as a code constant
    const ext = join(dir, 'ext');
    await mkdir(ext, { recursive: true });
    await run('jar', ['xf', out], { cwd: ext });
    const disasm = (await run('javap', ['-c', '-p', '-cp', ext, 'com.acme.M'])).stdout;
    expect(disasm).not.toMatch(/#.*12345|bipush.*12345|ldc.*12345/);

    // semantic equivalence
    await writeFile(
      join(dir, 'T.java'),
      `public class T { public static void main(String[] x) throws Exception {
         java.lang.reflect.Method m = Class.forName("com.acme.M").getMethod("f", int.class, int.class);
         int bad=0; for(int a=-300;a<300;a+=7) for(int b=-300;b<300;b+=11){ int got=(Integer)m.invoke(null,a,b);
           int s=0; for(int i=0;i<20;i++){ s=s+(a*i)-(b^i)+12345; } int ref=s-a+b; if(got!=ref)bad++; }
         System.out.println("mismatches="+bad); }}`,
    );
    await mkdir(join(dir, 't'), { recursive: true });
    await run('javac', ['-cp', out, '-d', join(dir, 't'), join(dir, 'T.java')]);
    const res = (await run('java', ['-cp', `${out}${sep}${join(dir, 't')}`, 'T'])).stdout;
    expect(res.trim()).toBe('mismatches=0');
  }, 180_000);
});
