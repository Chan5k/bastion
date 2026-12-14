import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';

const syntheticStripeKey = 'sk_live_' + 'deadbeefcafebabe0123456789';

/**
 * Real string-encryption test. Requires the built tool (STRING_PROTECTOR_HOME
 * with string-protector.jar) and a JDK (javac/java/jar). Skips otherwise — CI
 * builds the tool first, then runs it. Verifies: (1) plaintext is removed from
 * the bytecode, and (2) runtime behavior is preserved.
 */
const run = promisify(execFile);
const HOME = process.env.STRING_PROTECTOR_HOME ?? 'tools/string-protector';
const jarPath = join(HOME, 'string-protector.jar');
const enabled = existsSync(jarPath);
const suite = enabled ? describe : describe.skip;

const sep = process.platform === 'win32' ? ';' : ':';

async function classpath(): Promise<string> {
  const libs = (await readdir(join(HOME, 'lib')))
    .filter((f) => f.endsWith('.jar'))
    .map((f) => join(HOME, 'lib', f));
  return [jarPath, ...libs].join(sep);
}

suite('string-protector (requires built tool + JDK)', () => {
  it('removes plaintext strings and preserves runtime behavior', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-sp-'));
    const src = join(dir, 'com', 'acme');
    await mkdir(src, { recursive: true });
    const SECRET = 'UNIT-TEST-SECRET-8f3ac91';
    await writeFile(
      join(src, 'Widget.java'),
      `package com.acme;
       public class Widget {
         private final String token = "${SECRET}";
         public String token(){ return token; }
         public boolean tagged(){ String t = kind(); return t == "premium"; }
         public String kind(){ return "premium"; }
       }`,
    );
    await run('javac', ['-d', join(dir, 'classes'), join(src, 'Widget.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'classes'), '.']);

    // Sanity: secret present in the original class.
    const original = await readFile(join(dir, 'classes', 'com', 'acme', 'Widget.class'));
    expect(original.includes(Buffer.from(SECRET))).toBe(true);

    // Run the protector.
    const key = Array.from({ length: 16 }, () =>
      Math.floor(Math.random() * 256)
        .toString(16)
        .padStart(2, '0'),
    ).join('');
    await run('java', [
      '-Dbastion.strings.class=probe/Dec',
      '-cp',
      await classpath(),
      'dev.bastion.strings.Main',
      join(dir, 'app.jar'),
      join(dir, 'app-p.jar'),
      key,
    ]);

    // Extract and assert the secret is GONE from every class.
    const ext = join(dir, 'ext');
    await mkdir(ext, { recursive: true });
    await run('jar', ['xf', join(dir, 'app-p.jar')], { cwd: ext });
    const protectedClass = await readFile(join(ext, 'com', 'acme', 'Widget.class'));
    expect(protectedClass.includes(Buffer.from(SECRET))).toBe(false);
    // Decryptor is injected under the requested name; no vendor ("bastion") marker ships.
    expect(existsSync(join(ext, 'probe', 'Dec.class'))).toBe(true);
    expect(existsSync(join(ext, 'bastion'))).toBe(false);

    // Runtime: token() must still return the original, and `==` must hold.
    await writeFile(
      join(dir, 'Run.java'),
      `public class Run { public static void main(String[] a){
         com.acme.Widget w = new com.acme.Widget();
         System.out.println(w.token() + "|" + w.tagged());
       }}`,
    );
    await mkdir(join(dir, 'r'), { recursive: true });
    await run('javac', [
      '-cp',
      join(dir, 'app-p.jar'),
      '-d',
      join(dir, 'r'),
      join(dir, 'Run.java'),
    ]);
    const { stdout } = await run('java', [
      '-cp',
      `${join(dir, 'app-p.jar')}${sep}${join(dir, 'r')}`,
      'Run',
    ]);
    expect(stdout.trim()).toBe(`${SECRET}|true`);
  }, 120_000);

  it('does not leak crypto signatures or a recoverable key (red-team regression)', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-sp-rt-'));
    const src = join(dir, 'com', 'acme');
    await mkdir(src, { recursive: true });
    await writeFile(
      join(src, 'K.java'),
      `package com.acme; public class K {
         private final String a = "https://api.acme.example/v1";
         private final String b = "${syntheticStripeKey}";
         public String a(){ return a; } public String b(){ return b; }
       }`,
    );
    await run('javac', ['-d', join(dir, 'classes'), join(src, 'K.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'classes'), '.']);
    const key = Array.from({ length: 8 }, () =>
      Math.floor(Math.random() * 256)
        .toString(16)
        .padStart(2, '0'),
    ).join('');
    await run('java', [
      '-Dbastion.strings.class=probe/Dec',
      '-cp',
      await classpath(),
      'dev.bastion.strings.Main',
      join(dir, 'app.jar'),
      join(dir, 'app-p.jar'),
      key,
    ]);

    const ext = join(dir, 'ext');
    await mkdir(ext, { recursive: true });
    await run('jar', ['xf', join(dir, 'app-p.jar')], { cwd: ext });

    // Concatenate every class file's bytes and assert NO mechanism signature.
    const { readdirSync, readFileSync } = await import('node:fs');
    const walk = (d: string): string[] =>
      readdirSync(d, { withFileTypes: true }).flatMap((e) =>
        e.isDirectory()
          ? walk(join(d, e.name))
          : e.name.endsWith('.class')
            ? [join(d, e.name)]
            : [],
      );
    const blob = Buffer.concat(walk(ext).map((f) => readFileSync(f))).toString('latin1');
    for (const sig of [
      'AES/GCM/NoPadding',
      'SecretKeySpec',
      'GCMParameterSpec',
      'javax/crypto',
      'javax.crypto',
    ]) {
      expect(blob.includes(sig), `signature leaked: ${sig}`).toBe(false);
    }
    // The original secrets must be gone (encrypted).
    expect(blob.includes(syntheticStripeKey)).toBe(false);
    expect(blob.includes('https://api.acme.example/v1')).toBe(false);
    // Strings link through an invokedynamic bootstrap keyed by a per-site index —
    // there is no single universal `String decrypt(String)` to hook, and the plain
    // CLI ships no "bastion"-named class either.
    const { stdout } = await run('javap', ['-p', '-cp', ext, 'probe.Dec']);
    expect(stdout).toContain('bootstrap(');
    expect(/java\.lang\.String\s+decrypt\s*\(/.test(stdout)).toBe(false);
    // The protected class resolves its strings via invokedynamic call sites.
    const { stdout: appDis } = await run('javap', ['-c', '-p', '-cp', ext, 'com.acme.K']);
    const indyCount = (appDis.match(/invokedynamic/g) ?? []).length;
    expect(indyCount).toBeGreaterThanOrEqual(1);
  }, 120_000);
});
