import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import unzipper from 'unzipper';
import { describe, expect, it } from 'vitest';
import { PRESETS, clampConfigToPlan } from '@bastion/shared';
import type { EngineContext } from '@bastion/protection-engine';
import { AndroidToolchain } from './toolchain.js';
import { generateRuntimeDescriptor } from './fingerprint-reduction.js';
import { scanJarFingerprints } from './fingerprint-scanner.js';
import { parseClassFile } from '@bastion/minecraft-analyzer';

import { resolve } from 'node:path';

const run = promisify(execFile);
const R8 = resolve(process.env.R8_JAR ?? 'tools/r8/r8.jar');
const SP = resolve(process.env.STRING_PROTECTOR_HOME ?? 'tools/string-protector');
const enabled = existsSync(R8) && existsSync(join(SP, 'string-protector.jar'));
const suite = enabled ? describe : describe.skip;
const sep = process.platform === 'win32' ? ';' : ':';

describe('Vendor Fingerprint Reduction Engine', () => {
  it('detects readable markers inside bundled JAR resources', async () => {
    const root = await mkdtemp(join(tmpdir(), 'fingerprint-nested-'));
    const inner = join(root, 'inner');
    const outer = join(root, 'outer');
    await Promise.all([inner, outer].map((path) => mkdir(path, { recursive: true })));
    await writeFile(join(inner, 'notice.txt'), 'Bastion internal marker');
    await run('jar', ['cf', join(outer, 'agent.jar'), '-C', inner, '.']);
    await writeFile(join(outer, 'opaque'), await readFile(join(outer, 'agent.jar')));
    const artifact = join(root, 'artifact.jar');
    await run('jar', ['cf', artifact, '-C', outer, '.']);

    const scan = await scanJarFingerprints(artifact);
    expect(scan.passed).toBe(false);
    expect(scan.internalMethodsRenamed).toBeNull();
    expect(scan.vendorStringsProtected).toBeNull();
    expect(scan.toolchainMetadataRemoved).toBeNull();
    expect(scan.vendorStringsFound.some((hit) => hit.includes('agent.jar!/notice.txt'))).toBe(true);
    expect(scan.vendorStringsFound.some((hit) => hit.includes('opaque!/notice.txt'))).toBe(true);
  });

  it('generates deterministic runtime namespaces per seed', () => {
    const desc1 = generateRuntimeDescriptor({ seed: 'BAS-TEST-1234', basePackage: 'com.example.plugin' });
    const desc2 = generateRuntimeDescriptor({ seed: 'BAS-TEST-1234', basePackage: 'com.example.plugin' });
    const descOther = generateRuntimeDescriptor({ seed: 'BAS-TEST-5678', basePackage: 'com.example.plugin' });

    expect(desc1.namespace).toBe(desc2.namespace);
    expect(desc1.vmClass).toBe(desc2.vmClass);
    expect(desc1.stringsClass).toBe(desc2.stringsClass);
    expect(desc1.resourcesClass).toBe(desc2.resourcesClass);
    expect(desc1.licensingClass).toBe(desc2.licensingClass);
    expect(desc1.licenseResourcePath).toBe(desc2.licenseResourcePath);
    expect(desc1.integrityResourcePath).toBe(desc2.integrityResourcePath);

    expect(desc1.namespace).not.toBe(descOther.namespace);
    expect(desc1.vmClass).not.toBe(descOther.vmClass);
    expect(desc1.namespace).toMatch(/^com\/example\/plugin\/x[0-9a-f]{8}$/);
    for (const className of [desc1.vmClass, desc1.stringsClass,
      desc1.resourcesClass, desc1.licensingClass]) {
      expect(className).toMatch(/^com\/example\/plugin\/x[0-9a-f]{8}\/x[0-9a-f]{12}$/);
    }
    expect(new Set([desc1.vmClass, desc1.stringsClass,
      desc1.resourcesClass, desc1.licensingClass]).size).toBe(4);
  });
});

suite('Plan enforcement in the R8 pipeline', () => {
  it('free plan does NOT rename classes (R8 obfuscation gated by plan), strings still protected', async () => {
    const root = await mkdtemp(join(tmpdir(), 'bastion-free-'));
    const inputDir = join(root, 'input');
    const outputDir = join(root, 'output');
    const src = join(root, 'src', 'com', 'freeco');
    await mkdir(src, { recursive: true });
    await mkdir(inputDir, { recursive: true });
    await mkdir(outputDir, { recursive: true });
    await writeFile(
      join(src, 'FreePlugin.java'),
      `package com.freeco;
       public class FreePlugin {
         private static final String SECRET = "FREE_PLAN_SECRET_STRING";
         public static void main(String[] a){ System.out.println(SECRET.length()); }
       }`,
    );
    await run('javac', ['-d', join(root, 'classes'), join(src, 'FreePlugin.java')]);
    await run('jar', ['cfe', join(inputDir, 'app.jar'), 'com.freeco.FreePlugin', '-C', join(root, 'classes'), '.']);

    // Exactly what a free-plan build receives after clamping.
    const freeConfig = clampConfigToPlan(PRESETS.maximum, 'free');
    const ctx: EngineContext = {
      workspaceDir: root, inputDir, outputDir, config: freeConfig, log: async () => {},
    } as unknown as EngineContext;
    const tc = new AndroidToolchain({ r8Jar: R8, javaHome: process.env.JAVA_HOME, stringProtectorHome: SP, minApi: 24 });

    const outcome = await tc.runProtection(ctx, '');
    const jarPath = outcome.artifacts.protected_jar!;
    const zip = await unzipper.Open.file(jarPath);
    const names = zip.files.map((f) => f.path);

    // Identifier renaming is OFF for free → the ORIGINAL plugin class name survives
    // (R8 did not rename it). (The injected runtime under rt_* is renamed by the
    // separate fingerprint pass regardless — that is not plugin obfuscation.)
    expect(names).toContain('com/freeco/FreePlugin.class');
    expect(names.some((n) => /^com\/freeco\/[a-z]\.class$/.test(n))).toBe(false);
    // R8 renaming was NOT reported as applied.
    expect(outcome.appliedTransformIds ?? []).not.toContain('identifier-renaming');
    // String protection IS allowed on free → the plaintext secret is gone.
    const cls = await zip.files.find((f) => f.path === 'com/freeco/FreePlugin.class')!.buffer();
    expect(cls.toString('latin1')).not.toContain('FREE_PLAN_SECRET_STRING');

    // Vendor-fingerprint reduction applies to the FREE plan too: no trace of
    // Bastion may survive in the deliverable, even though the plugin's own code
    // is left un-obfuscated. (This is what "no trace of bastion" requires.)
    expect(outcome.appliedTransformIds ?? []).toContain('vendor-fingerprint-reduction');
    const scan = await scanJarFingerprints(jarPath);
    expect(scan.passed).toBe(true);
    expect(scan.unnecessaryClasses).toEqual([]);
    expect(scan.unnecessaryResources).toEqual([]);
    expect(names.filter((n) => n.startsWith('bastion/') || n.includes('Bastion'))).toEqual([]);
  }, 180_000);
});

suite('Vendor Fingerprint Reduction Integration with Toolchain', () => {
  it('eliminates all bastion-named classes, resources, and preserves execution', async () => {
    const root = await mkdtemp(join(tmpdir(), 'bastion-fp-'));
    const inputDir = join(root, 'input');
    const outputDir = join(root, 'output');
    const src = join(root, 'src', 'com', 'vendorless');
    await mkdir(src, { recursive: true });
    await mkdir(outputDir, { recursive: true });

    await writeFile(
      join(src, 'MainPlugin.java'),
      `package com.vendorless;
       public class MainPlugin {
         private static final String SECRET_STRING = "PROTECTED_VENDORLESS_SECRET";
         public static int compute(int x) {
           int res = x * 3 + 7;
           for (int i = 0; i < 5; i++) res += (i * 2);
           return res;
         }
         public static void main(String[] a) {
           System.out.println(SECRET_STRING.length() + ":" + compute(10));
         }
       }`,
    );

    await run('javac', ['-d', join(root, 'classes'), join(src, 'MainPlugin.java')]);
    await mkdir(inputDir, { recursive: true });
    await run('jar', ['cfe', join(inputDir, 'plugin.jar'), 'com.vendorless.MainPlugin', '-C', join(root, 'classes'), '.']);

    const expected = (await run('java', ['-jar', join(inputDir, 'plugin.jar')])).stdout.trim();

    const logs: string[] = [];
    const ctx: EngineContext = {
      workspaceDir: root,
      inputDir,
      outputDir,
      seed: 'BAS-FINGERPRINT-TEST-1',
      config: {
        ...PRESETS.maximum,
        integrity: { signatureVerification: true, packageIdentityCheck: false, tamperDetection: true, autoRecovery: { enabled: false, cooldownSeconds: 3600, maxPerDay: 3 }, onTamper: 'restrict_feature' },
      },
      log: async (_s, _l, m) => void logs.push(m),
    };

    const tc = new AndroidToolchain({
      r8Jar: R8,
      androidJar: process.env.ANDROID_JAR,
      javaHome: process.env.JAVA_HOME,
      stringProtectorHome: SP,
      minApi: 24,
    });

    const outcome = await tc.runProtection(ctx, '');
    expect(outcome.appliedTransformIds).toContain('vendor-fingerprint-reduction');

    const protectedJar = outcome.artifacts.protected_jar!;
    expect(existsSync(protectedJar)).toBe(true);

    // 1. Static scan of the final jar
    const descriptor = generateRuntimeDescriptor({
      seed: 'BAS-FINGERPRINT-TEST-1',
      basePackage: 'com.vendorless',
    });
    const scanResult = await scanJarFingerprints(protectedJar, descriptor);

    expect(scanResult.passed).toBe(true);
    expect(scanResult.unnecessaryClasses.length).toBe(0);
    expect(scanResult.unnecessaryResources.length).toBe(0);

    // Verify raw jar entries
    const zipBuf = await readFile(protectedJar);
    const zip = await unzipper.Open.buffer(zipBuf);
    const entryNames = zip.files.map((f) => f.path);

    const bastionNamedEntries = entryNames.filter((e) => e.startsWith('bastion/') || e.includes('Bastion'));
    expect(bastionNamedEntries).toEqual([]);

    const legacyIntegrity = entryNames.filter((e) => e === 'META-INF/bastion.integrity');
    expect(legacyIntegrity).toEqual([]);

    // Verify execution of protected jar matches expected behavior
    const { stdout } = await run('java', ['-cp', protectedJar, 'com.vendorless.MainPlugin']).catch(
      async () => run('java', ['-jar', protectedJar]),
    );
    expect(stdout.trim()).toBe(expected);
  }, 240_000);

  it('preserves Ed25519 licensing and integrity invariants under randomized runtime namespace', async () => {
    const root = await mkdtemp(join(tmpdir(), 'bastion-lic-fp-'));
    const inputDir = join(root, 'input');
    const outputDir = join(root, 'output');
    const src = join(root, 'src', 'com', 'licensed');
    await mkdir(src, { recursive: true });
    await mkdir(outputDir, { recursive: true });

    await writeFile(
      join(src, 'PluginMain.java'),
      `package com.licensed;
       public class PluginMain {
         public static String getSecret() {
           return "LICENSED_SECRET_PAYLOAD";
         }
         public static void onEnable() {
           System.out.println("ENABLED:" + getSecret());
         }
         public static void main(String[] a) {
           onEnable();
         }
       }`,
    );

    await run('javac', ['-d', join(root, 'classes'), join(src, 'PluginMain.java')]);
    await mkdir(inputDir, { recursive: true });
    await run('jar', ['cfe', join(inputDir, 'licensed.jar'), 'com.licensed.PluginMain', '-C', join(root, 'classes'), '.']);

    const seed = 'BAS-LIC-TEST-SEED-999';
    const desc = generateRuntimeDescriptor({ seed, basePackage: 'com.licensed' });

    // Generate real Ed25519 keypair and signed token
    const crypto = await import('node:crypto');
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubRaw = publicKey.export({ type: 'spki', format: 'der' });
    const pubB64 = pubRaw.toString('base64url');

    const claims = JSON.stringify({
      lic: 'LIC-TEST-1234',
      name: 'PluginMain',
      ver: '1.0.0',
      exp: Math.floor(Date.now() / 1000) + 86400 * 30,
    });
    const claimsB64 = Buffer.from(claims, 'utf8').toString('base64url');
    const sig = crypto.sign(null, Buffer.from(claimsB64, 'ascii'), privateKey);
    const sigB64 = sig.toString('base64url');
    const token = `${claimsB64}.${sigB64}`;

    const logs: string[] = [];
    const ctx: EngineContext = {
      workspaceDir: root,
      inputDir,
      outputDir,
      seed,
      config: {
        ...PRESETS.maximum,
        integrity: { signatureVerification: true, packageIdentityCheck: false, tamperDetection: true, autoRecovery: { enabled: false, cooldownSeconds: 3600, maxPerDay: 3 }, onTamper: 'restrict_feature' },
      },
      log: async (_s, _l, m) => void logs.push(m),
    };

    const tc = new AndroidToolchain({
      r8Jar: R8,
      androidJar: process.env.ANDROID_JAR,
      javaHome: process.env.JAVA_HOME,
      stringProtectorHome: SP,
      minApi: 24,
      licensing: {
        enabled: true,
        licenseId: 'LIC-TEST-1234',
        licenseKey: 'KEY-TEST-1234',
        publicKeyRaw: pubB64,
        token,
        validationUrl: 'http://localhost:9999/api/v1/license/verify',
      },
    });

    const outcome = await tc.runProtection(ctx, '');
    const protectedJar = outcome.artifacts.protected_jar!;
    expect(existsSync(protectedJar)).toBe(true);

    // Static fingerprint scan
    const scanResult = await scanJarFingerprints(protectedJar, desc);
    expect(scanResult.passed).toBe(true);
    expect(scanResult.unnecessaryClasses).toEqual([]);
    expect(scanResult.unnecessaryResources).toEqual([]);
    expect(scanResult.vendorStringsFound).toEqual([]);

    // Check that randomized metadata paths exist and no bastion names exist
    const zipBuf = await readFile(protectedJar);
    const zip = await unzipper.Open.buffer(zipBuf);
    const entryNames = zip.files.map((f) => f.path);

    expect(entryNames.filter((e) => e.startsWith('bastion/') || e.includes('Bastion'))).toEqual([]);
    expect(entryNames).toContain(desc.licenseResourcePath);
    expect(entryNames).toContain(desc.integrityResourcePath);

    const shippedMethods = new Set<string>();
    for (const entry of zip.files) {
      if (!entry.path.endsWith('.class')) continue;
      const parsed = parseClassFile(await entry.buffer());
      if (!parsed) continue;
      for (const method of parsed.methods) shippedMethods.add(method.name);
      expect(parsed.allUtf8Constants).not.toContain('LineNumberTable');
    }
    for (const semantic of ['verifyLocal', 'verifyEd25519', 'handleTamper',
      'getServerFingerprint', 'checkIntegrityOnly', 'checkOrHalt']) {
      expect(shippedMethods.has(semantic)).toBe(false);
    }

    // Direct JVM execution of the protected artifact
    const { stdout } = await run('java', ['-cp', protectedJar, 'com.licensed.PluginMain']).catch(
      async () => run('java', ['-jar', protectedJar]),
    );
    expect(stdout).toContain('ENABLED:LICENSED_SECRET_PAYLOAD');
  }, 240_000);
});
