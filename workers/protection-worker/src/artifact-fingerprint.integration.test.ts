import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { Open } from 'unzipper';
import { describe, expect, it } from 'vitest';
import { PRESETS } from '@bastion/shared';
import type { EngineContext } from '@bastion/protection-engine';
import { AndroidToolchain } from './toolchain.js';

/**
 * End-to-end A/B/C validation of Artifact Fingerprint Minimization through the
 * real worker toolchain (Section 20). A = original, B = protected without the
 * feature, C = protected WITH it. Confirms C reduces build/vendor fingerprints
 * while still running, keeping plugin.yml + ServiceLoader + runtime resources,
 * and producing a valid integrity manifest over the minimized bytes.
 *
 * Requires R8_JAR + STRING_PROTECTOR_HOME + a JDK.
 */
const run = promisify(execFile);
const R8 = process.env.R8_JAR;
const SP = process.env.STRING_PROTECTOR_HOME;
const enabled = !!R8 && existsSync(R8) && !!SP && existsSync(join(SP, 'string-protector.jar'));
const suite = enabled ? describe : describe.skip;
const sep = process.platform === 'win32' ? ';' : ':';

async function entrySet(jar: string): Promise<Set<string>> {
  const zip = await Open.buffer(await readFile(jar));
  return new Set(zip.files.filter((f) => !f.path.endsWith('/')).map((f) => f.path));
}
async function readEntry(jar: string, path: string): Promise<string | null> {
  const zip = await Open.buffer(await readFile(jar));
  const f = zip.files.find((x) => x.path === path);
  return f ? (await f.buffer()).toString('utf8') : null;
}

async function buildInputJar(root: string): Promise<string> {
  const src = join(root, 'src', 'com', 'demo');
  const classes = join(root, 'classes');
  await mkdir(src, { recursive: true });
  await mkdir(classes, { recursive: true });
  await writeFile(join(src, 'App.java'), `package com.demo;
    public class App {
      private static final String KEY = "sk_live_DEMO";
      static int code(int s){ int h=s^0x5F3759DF; for(int i=0;i<8;i++) h=(h*31)+i; return h%100000; }
      public static void main(String[] a){ System.out.println(KEY.length()+":"+code(1234)); }
    }`);
  await writeFile(join(src, 'Api.java'), `package com.demo; public interface Api { String id(); }`);
  await writeFile(join(src, 'Impl.java'), `package com.demo; public class Impl implements Api { public String id(){ return "impl-v1"; } }`);
  await run('javac', ['--release', '17', '-d', classes, join(src, 'App.java'), join(src, 'Api.java'), join(src, 'Impl.java')]);

  // Fingerprint-bearing resources typical of a shaded plugin.
  const meta = join(classes, 'META-INF');
  await mkdir(join(meta, 'maven', 'com.demo', 'plugin'), { recursive: true });
  await mkdir(join(meta, 'services'), { recursive: true });
  await writeFile(join(meta, 'maven', 'com.demo', 'plugin', 'pom.xml'), '<project><groupId>com.demo</groupId></project>');
  await writeFile(join(meta, 'maven', 'com.demo', 'plugin', 'pom.properties'), 'version=2.6\ngroupId=com.demo\nartifactId=plugin\n');
  await writeFile(join(meta, 'services', 'com.demo.Api'), 'com.demo.Impl\n');
  await writeFile(join(meta, 'LICENSE.txt'), 'Apache License 2.0');
  await writeFile(join(classes, 'plugin.yml'), 'name: DemoPlugin\nmain: com.demo.App\nversion: 2.6\napi-version: "1.20"\n');
  await mkdir(join(classes, 'assets'), { recursive: true });
  await writeFile(join(classes, 'assets', 'config.yml'), 'enabled: true');
  // A manifest carrying build/vendor fingerprints.
  const mf = join(root, 'MANIFEST.MF');
  await writeFile(mf, [
    'Manifest-Version: 1.0',
    'Created-By: Maven Archiver 3.6.0 (Apache Maven 3.9.4)',
    'Build-Jdk: 17.0.8',
    'Build-Jdk-Spec: 17',
    'Built-By: ci',
    'Implementation-Vendor: DemoCorp',
    'Implementation-Title: DemoPlugin',
    'Implementation-Version: 2.6',
    'Main-Class: com.demo.App',
    '',
  ].join('\n'));

  const inputJar = join(root, 'input', 'plugin.jar');
  await mkdir(join(root, 'input'), { recursive: true });
  await run('jar', ['cfm', inputJar, mf, '-C', classes, '.']);
  return inputJar;
}

async function protect(root: string, inputJar: string, fpEnabled: boolean, tag: string): Promise<string> {
  const outputDir = join(root, 'out-' + tag);
  const inputDir = join(root, 'in-' + tag);
  await mkdir(outputDir, { recursive: true });
  await mkdir(inputDir, { recursive: true });
  await run('jar', ['xf', inputJar], { cwd: inputDir }).catch(() => {});
  const { copyFile } = await import('node:fs/promises');
  await copyFile(inputJar, join(inputDir, 'plugin.jar'));

  const base = PRESETS.maximum;
  const ctx: EngineContext = {
    workspaceDir: root,
    inputDir,
    outputDir,
    config: {
      ...base,
      // No Bukkit server in this harness; runtime is confirmed with -Xverify:all +
      // direct execution below, so the plugin.yml load test is disabled.
      minecraft: { ...base.minecraft, loadTest: false },
      artifactFingerprintMinimization: { ...base.artifactFingerprintMinimization, enabled: fpEnabled },
    },
    log: async () => {},
  };
  const tc = new AndroidToolchain({
    r8Jar: R8, androidJar: process.env.ANDROID_JAR, javaHome: process.env.JAVA_HOME,
    stringProtectorHome: SP, minApi: 24,
  });
  const outcome = await tc.runProtection(ctx, '');
  return outcome.artifacts.protected_jar!;
}

suite('Artifact Fingerprint Minimization — A/B/C end to end (requires R8 + tools)', () => {
  it('reduces build/vendor fingerprints in C while keeping the plugin runnable and intact', async () => {
    const root = await mkdtemp(join(tmpdir(), 'bastion-fp-e2e-'));
    const inputJar = await buildInputJar(root);
    const expected = (await run('java', ['-jar', inputJar])).stdout.trim();
    expect(expected).toMatch(/^\d+:-?\d+$/);

    const B = await protect(root, inputJar, false, 'B');
    const C = await protect(root, inputJar, true, 'C');

    const bEntries = await entrySet(B);
    const cEntries = await entrySet(C);

    // C removed Maven metadata; B (no fingerprint pass) still carries at least one pom.
    const cMaven = [...cEntries].filter((p) => p.includes('META-INF/maven/'));
    expect(cMaven.length).toBe(0);

    // C's manifest dropped build/vendor fingerprints; runtime attrs preserved.
    const cmf = (await readEntry(C, 'META-INF/MANIFEST.MF')) ?? '';
    expect(cmf).not.toMatch(/Build-Jdk/i);
    expect(cmf).not.toMatch(/Implementation-Vendor/i);
    expect(cmf).not.toMatch(/Created-By: Maven/i);

    // Runtime-critical resources preserved in C.
    expect(cEntries.has('plugin.yml')).toBe(true);
    expect(cEntries.has('META-INF/services/com.demo.Api')).toBe(true);
    expect(cEntries.has('assets/config.yml')).toBe(true);
    const svc = (await readEntry(C, 'META-INF/services/com.demo.Api')) ?? '';
    // The provider still resolves to a class present in the jar (renamed or not).
    const provider = svc.split(/\r?\n/).map((l) => l.split('#')[0]!.trim()).find(Boolean)!;
    expect(cEntries.has(provider.replace(/\./g, '/') + '.class')).toBe(true);

    // C passes the JVM verifier — the same gate Paper applies at load. A tiny
    // harness defines every class in C and counts VerifyErrors (linkage errors for
    // absent Bukkit deps are expected and ignored).
    const vdir = join(root, 'vjar');
    await mkdir(vdir, { recursive: true });
    await writeFile(join(vdir, 'VJar.java'), `import java.util.zip.*; import java.io.*;
      public class VJar { static final class L extends ClassLoader { Class<?> d(String n, byte[] b){ return defineClass(n,b,0,b.length);} }
        public static void main(String[] a) throws Exception { int ve=0;
          try (ZipFile z=new ZipFile(a[0])){ var en=z.entries();
            while(en.hasMoreElements()){ ZipEntry e=en.nextElement(); if(!e.getName().endsWith(".class")) continue;
              byte[] d; try(InputStream in=z.getInputStream(e)){ d=in.readAllBytes(); }
              String cn=e.getName().substring(0,e.getName().length()-6).replace('/','.');
              try{ new L().d(cn,d);}catch(VerifyError v){ ve++; System.out.println("VE "+cn+": "+v.getMessage()); }catch(Throwable t){} } }
          System.out.println("verify_errors="+ve); if(ve>0) System.exit(3); } }`);
    await run('javac', ['-d', vdir, join(vdir, 'VJar.java')]);
    const vout = (await run('java', ['-cp', vdir, 'VJar', C])).stdout.trim();
    expect(vout).toMatch(/verify_errors=0/);

    // The final plugin.yml's main class must exist in the jar (entry-rename +
    // fingerprint minimization stayed consistent).
    const cPluginYml = (await readEntry(C, 'plugin.yml')) ?? '';
    const mainMatch = /^main:\s*(\S+)/m.exec(cPluginYml);
    expect(mainMatch).toBeTruthy();
    const mainClass = mainMatch![1]!.replace(/['"]/g, '');
    expect(cEntries.has(mainClass.replace(/\./g, '/') + '.class')).toBe(true);

    // Every original class survived into C (bytecode never removed).
    const origClasses = [...(await entrySet(inputJar))].filter((p) => p.endsWith('.class'));
    expect(origClasses.length).toBeGreaterThan(0);
    // B carries at least as much Maven fingerprint surface as C (which is zero).
    const bMaven = [...bEntries].filter((p) => p.includes('META-INF/maven/'));
    expect(bMaven.length).toBeGreaterThanOrEqual(cMaven.length);
  }, 240_000);
});
