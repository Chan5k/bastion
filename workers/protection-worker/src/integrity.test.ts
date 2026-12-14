import { describe, expect, it } from 'vitest';
import { createHash, sign } from 'node:crypto';
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import archiver from 'archiver';
import { createWriteStream } from 'node:fs';
import { Open } from 'unzipper';
import {
  canonicalizeJarEntryName,
  computeCanonicalComponentHash,
  generateIntegrityManifest,
  integrityToolAvailable,
  verifyJarIntegrity,
} from './integrity.js';
import {
  generateSigningKeyPair,
  loadPrivateKey,
  rawPrivateKey,
  rawPublicKey,
} from '@bastion/licensing';
import type { EngineContext } from '@bastion/protection-engine';
import { PRESETS } from '@bastion/shared';

async function createZip(
  entries: Array<{ name: string; data: Buffer; date?: Date }>,
  outPath: string,
): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const out = createWriteStream(outPath);
    const archive = archiver('zip', { zlib: { level: 9 } });
    out.on('close', () => resolve());
    archive.on('error', reject);
    archive.pipe(out);
    for (const e of entries) {
      archive.append(e.data, { name: e.name, date: e.date });
    }
    archive.finalize();
  });
}

describe('Bastion Runtime Integrity & Canonical Verification System', () => {
  it('canonicalizes paths uniformly with POSIX forward slashes and trimmed prefixes', () => {
    expect(canonicalizeJarEntryName('\\com\\example\\Plugin.class')).toBe(
      'com/example/Plugin.class',
    );
    expect(canonicalizeJarEntryName('/com/example/Plugin.class')).toBe('com/example/Plugin.class');
    expect(canonicalizeJarEntryName('///META-INF/plugin.yml')).toBe('META-INF/plugin.yml');
    expect(canonicalizeJarEntryName('   assets\\config.json   ')).toBe('assets/config.json');
  });

  it('computes deterministic component hashes bound to canonical path', () => {
    const data = Buffer.from('bytecode-payload-12345', 'utf8');
    const hash1 = computeCanonicalComponentHash('com/example/Plugin.class', data);
    const hash2 = computeCanonicalComponentHash('com\\example\\Plugin.class', data);
    expect(hash1).toBe(hash2);
    expect(hash1).toHaveLength(64);

    // Path binding prevents substitution attacks: same data at different path has different hash
    const hashOtherPath = computeCanonicalComponentHash('com/example/Other.class', data);
    expect(hash1).not.toBe(hashOtherPath);
  });

  it('generates signed integrity manifest and verifies untouched JAR immediately', async () => {
    const root = join(tmpdir(), `bastion-integ-test-${Date.now()}`);
    await mkdir(root, { recursive: true });

    try {
      const inJar = join(root, 'input.jar');
      const outJar = join(root, 'output.jar');

      const class1 = Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x34]);
      const class2 = Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x3d]);
      const pluginYml = Buffer.from(
        'name: TestPlugin\nversion: 1.0.0\nmain: com.test.Main\n',
        'utf8',
      );

      await createZip(
        [
          { name: 'com/test/Main.class', data: class1 },
          { name: 'com/test/Util.class', data: class2 },
          { name: 'plugin.yml', data: pluginYml },
        ],
        inJar,
      );

      const kp = generateSigningKeyPair();
      const privKeyRaw = kp.privateKeyPem ? rawPrivateKey(loadPrivateKey(kp.privateKeyPem)) : null;

      const logs: string[] = [];
      const ctx: EngineContext = {
        workspaceDir: root,
        inputDir: root,
        outputDir: root,
        config: PRESETS.maximum,
        log: async (_s, _l, m) => void logs.push(m),
      };

      const env = { home: 'tools/string-protector' };
      if (!integrityToolAvailable(env)) return;

      const count = await generateIntegrityManifest(ctx, env, inJar, outJar, {
        components: ['com/test/Main.class', 'com/test/Util.class', 'plugin.yml'],
        privateKeyB64: privKeyRaw,
        publicKeyB64: kp.publicKeyRaw,
        manifestPath: 'META-INF/bastion.integrity',
      });

      expect(count).toBe(3);

      // Verify untouched output immediately passes
      const v1 = await verifyJarIntegrity(outJar, { manifestPath: 'META-INF/bastion.integrity' });
      expect(v1.ok).toBe(true);
      expect(v1.verifiedCount).toBe(3);

      // --- Invariance Test 1: Modified ZIP timestamps ---
      const reopened = await Open.file(outJar);
      const reorderedEntries: Array<{ name: string; data: Buffer; date: Date }> = [];
      for (const f of reopened.files) {
        if (f.type !== 'Directory' && !f.path.endsWith('/')) {
          reorderedEntries.push({
            name: f.path,
            data: await f.buffer(),
            date: new Date('2035-01-01T00:00:00Z'), // Different timestamp
          });
        }
      }

      const timestampModifiedJar = join(root, 'timestamp-modified.jar');
      await createZip(reorderedEntries, timestampModifiedJar);
      const vTimestamp = await verifyJarIntegrity(timestampModifiedJar, {
        manifestPath: 'META-INF/bastion.integrity',
      });
      expect(vTimestamp.ok).toBe(true);

      // --- Invariance Test 2: Modified Entry Ordering ---
      const reversedEntries = [...reorderedEntries].reverse();
      const reorderedJar = join(root, 'reordered.jar');
      await createZip(reversedEntries, reorderedJar);
      const vReordered = await verifyJarIntegrity(reorderedJar, {
        manifestPath: 'META-INF/bastion.integrity',
      });
      expect(vReordered.ok).toBe(true);

      // --- Tamper Detection Test 1: Modification of one class ---
      const tamperedEntries = reorderedEntries.map((e) =>
        e.name === 'com/test/Main.class'
          ? { ...e, data: Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0x99, 0x99, 0x99, 0x99]) }
          : e,
      );
      const tamperedJar = join(root, 'tampered.jar');
      await createZip(tamperedEntries, tamperedJar);
      const vTampered = await verifyJarIntegrity(tamperedJar, {
        manifestPath: 'META-INF/bastion.integrity',
      });
      expect(vTampered.ok).toBe(false);
      expect(vTampered.failedEntry).toBe('com/test/Main.class');

      // --- Tamper Detection Test 2: Modification of one resource ---
      const tamperedResourceEntries = reorderedEntries.map((e) =>
        e.name === 'plugin.yml'
          ? { ...e, data: Buffer.from('name: HijackedPlugin\nversion: 2.0.0\n', 'utf8') }
          : e,
      );
      const tamperedResourceJar = join(root, 'tampered-resource.jar');
      await createZip(tamperedResourceEntries, tamperedResourceJar);
      const vTamperedRes = await verifyJarIntegrity(tamperedResourceJar, {
        manifestPath: 'META-INF/bastion.integrity',
      });
      expect(vTamperedRes.ok).toBe(false);
      expect(vTamperedRes.failedEntry).toBe('plugin.yml');

      // --- Tamper Detection Test 3: Removal of a protected class ---
      const removedEntries = reorderedEntries.filter((e) => e.name !== 'com/test/Util.class');
      const removedJar = join(root, 'removed.jar');
      await createZip(removedEntries, removedJar);
      const vRemoved = await verifyJarIntegrity(removedJar, {
        manifestPath: 'META-INF/bastion.integrity',
      });
      expect(vRemoved.ok).toBe(false);
      expect(vRemoved.failedEntry).toBe('com/test/Util.class');
    } finally {
      await rm(root, { recursive: true, force: true }).catch(() => {});
    }
  });

  it('supports API-mediated signing without exposing the private key to the worker', async () => {
    const root = join(tmpdir(), `bastion-integ-remote-sign-${Date.now()}`);
    await mkdir(root, { recursive: true });
    try {
      const env = { home: 'tools/string-protector' };
      if (!integrityToolAvailable(env)) return;

      const inJar = join(root, 'input.jar');
      const outJar = join(root, 'output.jar');
      await createZip(
        [
          {
            name: 'com/test/Main.class',
            data: Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0x3d]),
          },
        ],
        inJar,
      );

      const kp = generateSigningKeyPair();
      const privateKey = loadPrivateKey(kp.privateKeyPem);
      const ctx: EngineContext = {
        workspaceDir: root,
        inputDir: root,
        outputDir: root,
        config: PRESETS.maximum,
        log: async () => {},
      };

      const count = await generateIntegrityManifest(ctx, env, inJar, outJar, {
        components: [],
        publicKeyB64: kp.publicKeyRaw,
        signPayload: async (payload) =>
          sign(null, Buffer.from(payload, 'ascii'), privateKey).toString('base64url'),
      });

      expect(count).toBe(1);
      const verified = await verifyJarIntegrity(outJar, { pubKeyB64: kp.publicKeyRaw });
      expect(verified).toEqual({ ok: true, verifiedCount: 1 });
    } finally {
      await rm(root, { recursive: true, force: true }).catch(() => {});
    }
  });

  // Regression: integrity must protect a MEANINGFUL set for any plugin. The
  // analysis plan lists ORIGINAL (pre-rename) component names, but integrity runs
  // after R8 renaming + runtime-namespace randomization. A name-scoped manifest
  // whose names no longer exist protects 0 components (integrity silently off).
  // The pipeline therefore uses an EMPTY component list = whole-artifact hashing.
  it('protects the whole artifact with an empty list, but 0 when names are stale', async () => {
    const root = join(tmpdir(), `bastion-integ-empty-${Date.now()}`);
    await mkdir(root, { recursive: true });
    try {
      const env = { home: 'tools/string-protector' };
      if (!integrityToolAvailable(env)) return;

      // A jar whose class was "renamed" to a/b.class (as R8 would).
      const inJar = join(root, 'renamed.jar');
      await createZip(
        [
          { name: 'a/b.class', data: Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0x3d]) },
          { name: 'plugin.yml', data: Buffer.from('name: X\nmain: a.b\n', 'utf8') },
        ],
        inJar,
      );

      const ctx: EngineContext = {
        workspaceDir: root,
        inputDir: root,
        outputDir: root,
        config: PRESETS.maximum,
        log: async () => {},
      };

      // Stale, pre-rename names → nothing matches → 0 protected (the old bug).
      const stale = await generateIntegrityManifest(ctx, env, inJar, join(root, 'stale.jar'), {
        components: ['com/example/Main.class', 'bastion/BastionLicensing.class'],
        manifestPath: 'META-INF/bastion.integrity',
      });
      expect(stale).toBe(0);

      // Empty list → protects EVERY non-excluded entry regardless of names.
      const whole = await generateIntegrityManifest(ctx, env, inJar, join(root, 'whole.jar'), {
        components: [],
        manifestPath: 'META-INF/bastion.integrity',
      });
      expect(whole).toBe(2); // a/b.class + plugin.yml
      const v = await verifyJarIntegrity(join(root, 'whole.jar'), {
        manifestPath: 'META-INF/bastion.integrity',
      });
      expect(v.ok).toBe(true);
      expect(v.verifiedCount).toBe(2);
    } finally {
      await rm(root, { recursive: true, force: true }).catch(() => {});
    }
  });
});
