import { createWriteStream } from 'node:fs';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import archiverImport from 'archiver';
import { Open } from 'unzipper';
import { describe, expect, it } from 'vitest';
import {
  auditArtifact,
  classifyEntry,
  minimizeArtifactFingerprints,
  type FingerprintOptions,
} from './artifact-fingerprint.js';

const archiver = archiverImport as unknown as (format: string, opts?: object) => import('archiver').Archiver;

const DEFAULTS: FingerprintOptions = {
  removeBuildMetadata: true,
  removeOptionalDependencyMetadata: true,
  reduceVendorFingerprints: true,
  reduceBastionFingerprints: true,
  preserveLicensingMetadata: true,
  preserveIntegrityMetadata: true,
  preserveServiceLoader: true,
  conservativeUnknownResources: true,
};

async function makeJar(entries: Record<string, string | Buffer>): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'fp-jar-'));
  const jar = join(dir, 'in.jar');
  await new Promise<void>((resolve, reject) => {
    const out = createWriteStream(jar);
    const a = archiver('zip', { zlib: { level: 9 } });
    out.on('close', () => resolve());
    a.on('error', reject);
    a.pipe(out);
    for (const [name, data] of Object.entries(entries)) {
      a.append(typeof data === 'string' ? Buffer.from(data, 'utf8') : data, { name });
    }
    a.finalize();
  });
  return jar;
}

async function listEntries(jar: string): Promise<Set<string>> {
  const zip = await Open.buffer(await readFile(jar));
  return new Set(zip.files.filter((f) => !f.path.endsWith('/')).map((f) => f.path));
}

async function readEntry(jar: string, path: string): Promise<string | null> {
  const zip = await Open.buffer(await readFile(jar));
  const f = zip.files.find((x) => x.path === path);
  return f ? (await f.buffer()).toString('utf8') : null;
}

const MANIFEST = [
  'Manifest-Version: 1.0',
  'Created-By: Maven Archiver 3.6.0',
  'Build-Jdk: 17.0.8',
  'Build-Jdk-Spec: 17',
  'Built-By: ci-runner',
  'Implementation-Vendor: ACME Corp',
  'Implementation-Title: SamplePlugin',
  'Implementation-Version: 2.6',
  'Main-Class: com.acme.Main',
  'Multi-Release: true',
  '',
  '',
].join('\r\n');

const set = <T>(...v: T[]) => new Set(v);

describe('artifact fingerprint classifier', () => {
  const es = set('a.class');
  it('classifies bytecode as untouchable', () => {
    expect(classifyEntry('com/acme/Main.class', DEFAULTS, es).disposition).toBe('MUST_PRESERVE');
  });
  it('classifies Maven metadata as removable', () => {
    const c = classifyEntry('META-INF/maven/com.acme/plugin/pom.xml', DEFAULTS, es);
    expect(c.category).toBe('optional-metadata');
    expect(c.disposition).toBe('SAFE_TO_REMOVE');
  });
  it('classifies ServiceLoader descriptors as rewrite-only', () => {
    const c = classifyEntry('META-INF/services/com.acme.Api', DEFAULTS, es);
    expect(c.category).toBe('serviceloader-required');
    expect(c.disposition).toBe('SAFE_TO_REWRITE');
  });
  it('classifies native libs / descriptors / runtime as MUST_PRESERVE', () => {
    expect(classifyEntry('natives/libfoo.so', DEFAULTS, es).category).toBe('native-loader-required');
    expect(classifyEntry('plugin.yml', DEFAULTS, es).category).toBe('minecraft-required');
    expect(classifyEntry('paper-plugin.yml', DEFAULTS, es).category).toBe('minecraft-required');
    expect(classifyEntry('META-INF/bastion.lic', DEFAULTS, es).category).toBe('licensing-integrity-required');
  });
  it('preserves Kotlin metadata and unknown resources', () => {
    expect(classifyEntry('com/acme/plugin.kotlin_module', DEFAULTS, es).disposition).toBe('MUST_PRESERVE');
    expect(classifyEntry('data/levels.dat', DEFAULTS, es).category).toBe('unknown');
    expect(classifyEntry('data/levels.dat', DEFAULTS, es).disposition).toBe('MUST_PRESERVE');
  });
  it('preserves LICENSE by default, marks README removable', () => {
    expect(classifyEntry('META-INF/LICENSE.txt', DEFAULTS, es).disposition).toBe('MUST_PRESERVE');
    expect(classifyEntry('README.md', DEFAULTS, es).disposition).toBe('SAFE_TO_REMOVE');
  });
});

describe('artifact fingerprint audit + minimization', () => {
  const base = {
    'com/acme/Main.class': Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61]),
    'com/acme/Impl.class': Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61]),
    'META-INF/MANIFEST.MF': MANIFEST,
    'META-INF/maven/com.acme/plugin/pom.xml': '<project/>',
    'META-INF/maven/com.acme/plugin/pom.properties': 'version=2.6\ngroupId=com.acme',
    'META-INF/services/com.acme.Api': '# providers\ncom.acme.Impl\n',
    'plugin.yml': 'name: Sample\nmain: com.acme.Main\nversion: 2.6\n',
    'META-INF/LICENSE': 'Apache 2.0',
    'META-INF/NOTICE': 'Contains ACME',
    'README.md': '# Sample plugin',
    'natives/libsample.so': Buffer.from([0x7f, 0x45, 0x4c, 0x46]),
    'META-INF/bastion.lic': Buffer.from([1, 2, 3]),
    'assets/config.yml': 'setting: true',
    'com/acme/x.kotlin_module': Buffer.from([9, 9]),
  };

  it('audits fingerprints truthfully (before)', async () => {
    const jar = await makeJar(base);
    const audit = await auditArtifact(jar, DEFAULTS);
    expect(audit.snapshot.mavenMetadata).toBe(true);
    expect(audit.snapshot.buildJdkManifest).toBe(true);
    expect(audit.snapshot.serviceDescriptors).toBe(1);
    expect(audit.snapshot.nativeLibraries).toBe(1);
    expect(audit.snapshot.licenseFiles).toBe(2); // LICENSE + NOTICE
    expect(audit.snapshot.manifestVendorAttrs).toContain('build-jdk');
    expect(audit.snapshot.manifestVendorAttrs).toContain('implementation-vendor');
  });

  it('removes Maven/build metadata, strips manifest fingerprints, preserves runtime', async () => {
    const jar = await makeJar(base);
    const out = jar + '.out.jar';
    const rep = await minimizeArtifactFingerprints(jar, out, DEFAULTS);
    expect(rep.committed).toBe(true);

    const entries = await listEntries(out);
    // Removed: maven metadata + README.
    expect(entries.has('META-INF/maven/com.acme/plugin/pom.xml')).toBe(false);
    expect(entries.has('META-INF/maven/com.acme/plugin/pom.properties')).toBe(false);
    expect(entries.has('README.md')).toBe(false);
    // Preserved: classes, plugin.yml, services, native, license, notice, runtime, kotlin, assets.
    expect(entries.has('com/acme/Main.class')).toBe(true);
    expect(entries.has('com/acme/Impl.class')).toBe(true);
    expect(entries.has('plugin.yml')).toBe(true);
    expect(entries.has('META-INF/services/com.acme.Api')).toBe(true);
    expect(entries.has('natives/libsample.so')).toBe(true);
    expect(entries.has('META-INF/LICENSE')).toBe(true);
    expect(entries.has('META-INF/NOTICE')).toBe(true);
    expect(entries.has('META-INF/bastion.lic')).toBe(true);
    expect(entries.has('assets/config.yml')).toBe(true);
    expect(entries.has('com/acme/x.kotlin_module')).toBe(true);

    // Manifest: build/vendor attrs gone, runtime attrs kept.
    const mf = (await readEntry(out, 'META-INF/MANIFEST.MF'))!;
    expect(mf).not.toMatch(/Build-Jdk/i);
    expect(mf).not.toMatch(/Created-By/i);
    expect(mf).not.toMatch(/Built-By/i);
    expect(mf).not.toMatch(/Implementation-Vendor/i);
    expect(mf).toMatch(/Main-Class: com\.acme\.Main/);
    expect(mf).toMatch(/Multi-Release: true/);
    expect(mf).toMatch(/Implementation-Version: 2\.6/);
    expect(mf).toMatch(/Manifest-Version: 1\.0/);

    // Truthful before/after.
    expect(rep.before.mavenMetadata).toBe(true);
    expect(rep.after!.mavenMetadata).toBe(false);
    expect(rep.after!.buildJdkManifest).toBe(false);
    expect(rep.removed.map((r) => r.path)).toContain('README.md');
    expect(rep.preservedRuntimeCount).toBeGreaterThan(0);
  });

  it('rewrites ServiceLoader providers through the R8 map and keeps them resolvable', async () => {
    // Simulate R8 having renamed com.acme.Impl -> a.b.c and the class present under the new name.
    const entries = { ...base } as Record<string, string | Buffer>;
    delete entries['com/acme/Impl.class'];
    entries['a/b/c.class'] = Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61]);
    const jar = await makeJar(entries);
    const dir = await mkdtemp(join(tmpdir(), 'fp-map-'));
    const mapping = join(dir, 'mapping.txt');
    const { writeFile } = await import('node:fs/promises');
    await writeFile(mapping, 'com.acme.Impl -> a.b.c:\ncom.acme.Main -> com.acme.Main:\n');

    const out = jar + '.out.jar';
    const rep = await minimizeArtifactFingerprints(jar, out, { ...DEFAULTS, mappingPath: mapping });
    expect(rep.committed).toBe(true);
    expect(rep.serviceDescriptorsRewritten).toBe(1);
    const svc = (await readEntry(out, 'META-INF/services/com.acme.Api'))!;
    expect(svc).toMatch(/^a\.b\.c$/m);
    expect(svc).not.toMatch(/com\.acme\.Impl/);
    expect(svc).toMatch(/# providers/); // comment preserved
  });

  it('never removes classes and keeps ServiceLoader when no mapping renames apply', async () => {
    const jar = await makeJar(base);
    const out = jar + '.out.jar';
    const rep = await minimizeArtifactFingerprints(jar, out, DEFAULTS);
    expect(rep.committed).toBe(true);
    expect(rep.serviceDescriptorsRewritten).toBe(0);
    const svc = (await readEntry(out, 'META-INF/services/com.acme.Api'))!;
    expect(svc).toMatch(/com\.acme\.Impl/); // unchanged provider preserved
  });

  it('preserves a signed jar\'s manifest and signature files', async () => {
    const signed = {
      ...base,
      'META-INF/MANIFEST.MF': [
        'Manifest-Version: 1.0', 'Created-By: 17', 'Build-Jdk: 17',
        '', 'Name: com/acme/Main.class', 'SHA-256-Digest: abc=', '', '',
      ].join('\r\n'),
      'META-INF/SIGNER.SF': 'Signature-Version: 1.0\n',
      'META-INF/SIGNER.RSA': Buffer.from([0x30, 0x82]),
    };
    const jar = await makeJar(signed);
    const out = jar + '.out.jar';
    const rep = await minimizeArtifactFingerprints(jar, out, DEFAULTS);
    expect(rep.committed).toBe(true);
    // Signed manifest kept verbatim (Build-Jdk NOT stripped) and signatures preserved.
    const mf = (await readEntry(out, 'META-INF/MANIFEST.MF'))!;
    expect(mf).toMatch(/Build-Jdk/);
    const entries = await listEntries(out);
    expect(entries.has('META-INF/SIGNER.SF')).toBe(true);
    expect(entries.has('META-INF/SIGNER.RSA')).toBe(true);
  });

  it('does not remove LICENSE/NOTICE when preserveLicensingMetadata is on', async () => {
    const jar = await makeJar(base);
    const out = jar + '.out.jar';
    const rep = await minimizeArtifactFingerprints(jar, out, DEFAULTS);
    expect(rep.removed.map((r) => r.path)).not.toContain('META-INF/LICENSE');
    expect(rep.removed.map((r) => r.path)).not.toContain('META-INF/NOTICE');
  });
});
