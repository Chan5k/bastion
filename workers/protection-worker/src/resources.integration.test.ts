import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, readFile, writeFile } from 'node:fs/promises';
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

suite('resource protection (requires built tool + JDK)', () => {
  it('decrypts saveResource calls made inside an external Bukkit superclass and preserves custom plaintext fallback', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-res-bukkit-'));
    const framework = join(dir, 'framework'), classes = join(dir, 'classes');
    const stub = join(dir, 'org', 'bukkit', 'plugin', 'java');
    await mkdir(stub, { recursive: true }); await mkdir(join(classes, 'assets'), { recursive: true });
    // Compile this framework separately: it must NOT be rewritten by Resources.
    await writeFile(join(stub, 'JavaPlugin.java'), `package org.bukkit.plugin.java;
public class JavaPlugin {
  public java.io.InputStream getResource(String n) { return getClass().getClassLoader().getResourceAsStream(n); }
  public void saveResource(String n, String target) throws Exception {
    try (java.io.InputStream in=getResource(n)) {
      if (in==null) throw new java.io.FileNotFoundException(n);
      java.nio.file.Files.copy(in, java.nio.file.Paths.get(target));
    }
  }
}`);
    await run('javac', ['--release', '17', '-d', framework, join(stub, 'JavaPlugin.java')]);
    await writeFile(join(dir, 'Base.java'), `public class Base extends org.bukkit.plugin.java.JavaPlugin {
  @Override public java.io.InputStream getResource(String n) {
    if ("plain.txt".equals(n)) return new java.io.ByteArrayInputStream("custom fallback".getBytes());
    return super.getResource(n);
  }
}`);
    await writeFile(join(dir, 'Plugin.java'), `public class Plugin extends Base {
  public static void main(String[] args) throws Exception {
    Plugin p=new Plugin(); p.saveResource("assets/test.json",args[0]);
    System.out.println(new String(p.getResource("plain.txt").readAllBytes()));
  }
}`);
    await run('javac', ['--release', '17', '-cp', framework, '-d', classes, join(dir, 'Base.java'), join(dir, 'Plugin.java')]);
    const content = '{"saved":true}';
    await writeFile(join(classes, 'assets', 'test.json'), content);
    const original = join(dir, 'original.jar'), encrypted = join(dir, 'encrypted.jar');
    await run('jar', ['cf', original, '-C', classes, '.']);
    await run('java', ['-cp', await classpath(), 'dev.bastion.res.Resources', original, encrypted, 'resource-regression'],
      { env: { ...process.env, BASTION_AUX_CLASSPATH: `${original}${sep}${framework}` } });
    const listing = (await run('jar', ['tf', encrypted])).stdout.split(/\r?\n/);
    expect(listing).toContain('assets/test.json.benc');
    expect(listing).not.toContain('assets/test.json');
    const saved = join(dir, 'saved.json');
    const result = await run('java', ['-Xverify:all', '-cp', `${encrypted}${sep}${framework}`, 'Plugin', saved]);
    expect(await readFile(saved, 'utf8')).toBe(content);
    expect(result.stdout).toContain('custom fallback');
  }, 120_000);

  it('encrypts assets and preserves them via BastionResources.load, framework files untouched', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-res-'));
    await mkdir(join(dir, 'assets'), { recursive: true });
    await mkdir(join(dir, 'com', 'acme'), { recursive: true });
    const SECRET = '{"apiKey":"RES-SECRET-771122","u":"https://cfg.example"}';
    await writeFile(join(dir, 'assets', 'config.json'), SECRET);
    await writeFile(join(dir, 'AndroidManifest.xml'), '<manifest/>'); // must NOT be encrypted
    await writeFile(join(dir, 'com', 'acme', 'D.java'), 'package com.acme; public class D { public static int v(){return 1;} }');
    await run('javac', ['-d', join(dir, 'c'), join(dir, 'com', 'acme', 'D.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'c'), '.', 'assets', 'AndroidManifest.xml'], { cwd: dir });

    const out = join(dir, 'res.jar');
    const stdout = (await run('java', ['-Dbastion.resources.class=probe/Res', '-cp', await classpath(), 'dev.bastion.res.Resources', join(dir, 'app.jar'), out, 's'])).stdout;
    expect(stdout).toMatch(/protected 1 resource/);

    const ext = join(dir, 'ext');
    await mkdir(ext, { recursive: true });
    await run('jar', ['xf', out], { cwd: ext });
    // plaintext asset gone; encrypted blob present; manifest untouched.
    expect(existsSync(join(ext, 'assets', 'config.json'))).toBe(false);
    expect(existsSync(join(ext, 'assets', 'config.json.benc'))).toBe(true);
    expect((await readFile(join(ext, 'AndroidManifest.xml'), 'utf8'))).toBe('<manifest/>');
    const benc = await readFile(join(ext, 'assets', 'config.json.benc'));
    expect(benc.toString('latin1').includes('RES-SECRET-771122')).toBe(false);

    // runtime accessor returns the original content
    await writeFile(
      join(dir, 'R.java'),
      `public class R { public static void main(String[] a){
         byte[] b = probe.Res.load("assets/config.json");
         System.out.println(b==null?"NULL":new String(b)); }}`,
    );
    await mkdir(join(dir, 't'), { recursive: true });
    await run('javac', ['-cp', out, '-d', join(dir, 't'), join(dir, 'R.java')]);
    const res = (await run('java', ['-cp', `${out}${sep}${join(dir, 't')}`, 'R'])).stdout;
    expect(res.trim()).toBe(SECRET);
  }, 180_000);
});
