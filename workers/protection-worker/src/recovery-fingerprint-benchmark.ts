import { execFile } from 'node:child_process';
import { createHash, randomBytes, randomUUID, sign } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { Open } from 'unzipper';
import { loadDotEnv } from '@bastion/shared/load-env';
import { MINECRAFT_PRESETS, ProtectionConfig } from '@bastion/shared';
import { generateSigningKeyPair, loadPrivateKey, signLicenseToken } from '@bastion/licensing';
import { parseClassFile, parseR8ClassRenameMap } from '@bastion/minecraft-analyzer';
import type { EngineContext } from '@bastion/protection-engine';
import { AndroidToolchain } from './toolchain.js';
import { generateRuntimeDescriptor } from './fingerprint-reduction.js';
import { scanJarFingerprints } from './fingerprint-scanner.js';

const run = promisify(execFile);
const hash = (bytes: string | Buffer) => createHash('sha256').update(bytes).digest('hex');

/** Exact Code arrays. These contain CP indexes; equal bytes do not prove equal semantics. */
function methodCode(data: Buffer): Buffer[] {
  let off = 10;
  const utf = new Map<number, string>();
  for (let i = 1, count = data.readUInt16BE(8); i < count; i++) {
    const tag = data[off++]!;
    if (tag === 1) {
      const len = data.readUInt16BE(off); off += 2;
      utf.set(i, data.toString('utf8', off, off + len)); off += len;
    } else if (tag === 5 || tag === 6) { off += 8; i++; }
    else if ([7, 8, 16, 19, 20].includes(tag)) off += 2;
    else if (tag === 15) off += 3;
    else if ([3, 4, 9, 10, 11, 12, 17, 18].includes(tag)) off += 4;
    else throw new Error(`Unsupported constant pool tag ${tag}`);
  }
  off += 6;
  const interfaces = data.readUInt16BE(off); off += 2 + interfaces * 2;
  const methods: Buffer[] = [];
  for (const isMethod of [false, true]) {
    const members = data.readUInt16BE(off); off += 2;
    for (let i = 0; i < members; i++) {
      const attributes = data.readUInt16BE(off + 6); off += 8;
      for (let j = 0; j < attributes; j++) {
        const name = utf.get(data.readUInt16BE(off));
        const len = data.readUInt32BE(off + 2); off += 6;
        if (isMethod && name === 'Code') {
          const codeLen = data.readUInt32BE(off + 4);
          methods.push(data.subarray(off + 8, off + 8 + codeLen));
        }
        off += len;
      }
    }
  }
  return methods;
}

type Features = Record<string, Set<string>>;
type Sample = { index: number; plugin: string; profile: string; seed: string; sha256: string;
  size: number; runtimeClassCount: number; artifact: string; bytecodeVerified: boolean;
  loadTest: string; vendorMarkers: number; features: Features };

async function scan(artifact: string, mapping: string, seed: string, pkg: string, token: string): Promise<Features> {
  const descriptor = generateRuntimeDescriptor({ seed, basePackage: pkg });
  const rename = parseR8ClassRenameMap(await readFile(mapping, 'utf8'));
  const runtime = new Set([...rename].filter(([original]) =>
    original.startsWith(`${descriptor.namespace.replaceAll('/', '.')}.`)).map(([, name]) => name.replaceAll('.', '/')));
  for (const name of [descriptor.licensingClass, descriptor.stringsClass, descriptor.vmClass, descriptor.resourcesClass]) {
    runtime.add((rename.get(name.replaceAll('/', '.')) ?? name).replaceAll('.', '/'));
  }
  const identity = hash(`${descriptor.licensingClass}:${token}`).slice(0, 24);
  const helperPath = `META-INF/${identity}/${identity.split('').reverse().join('')}`;
  const zip = await Open.file(artifact);
  const features: Features = Object.fromEntries(['classBytes', 'methodCodeBytes', 'paths', 'helperPayloads',
    'strings', 'structures', 'descriptors', 'opcodeShapes', 'windows33', 'manifestMarkers', 'protocolLiterals',
    'magicIntegers'].map((key) => [key, new Set<string>()]));
  const normalize = (s: string) => s.replace(/L([^;]+);/g, (whole, owner: string) =>
    runtime.has(owner) ? 'L@runtime;' : whole);
  let count = 0;
  for (const entry of zip.files) {
    if (entry.type !== 'File') continue;
    const isRuntime = entry.path.endsWith('.class') && runtime.has(entry.path.slice(0, -6));
    if (isRuntime || [helperPath, descriptor.licenseResourcePath, descriptor.integrityResourcePath].includes(entry.path)) {
      features.paths!.add(entry.path);
    }
    if (entry.path === 'META-INF/MANIFEST.MF') {
      for (const line of (await entry.buffer()).toString('utf8').split(/\r?\n/).filter(Boolean)) {
        features.manifestMarkers!.add(line);
      }
    }
    if (entry.path === helperPath) features.helperPayloads!.add(hash(await entry.buffer()));
    if (!isRuntime) continue;
    count++;
    const bytes = await entry.buffer(), cls = parseClassFile(bytes);
    if (!cls) throw new Error('Benchmark encountered a malformed runtime class.');
    features.classBytes!.add(hash(bytes));
    for (const code of methodCode(bytes)) {
      features.methodCodeBytes!.add(hash(code));
      for (let i = 0; i + 33 <= code.length; i++) features.windows33!.add(code.subarray(i, i + 33).toString('base64'));
    }
    for (const m of cls.methods) {
      features.descriptors!.add(normalize(m.descriptor));
      for (const literal of m.referencedStrings) {
        features.strings!.add(literal);
        if (/recovery-v\d|\/v1\/|recovery\/(request|status|installed|outcome)|sha256|expectedSourceDigest|installationSignature/i.test(literal)) {
          features.protocolLiterals!.add(literal);
        }
      }
      if (m.code) features.opcodeShapes!.add(hash(JSON.stringify({ opcodes: m.code.opcodes,
        tryCatchBlocks: m.code.tryCatchBlocks, backward: m.code.hasBackwardBranch })));
    }
    features.structures!.add(hash(JSON.stringify({ access: cls.accessFlags,
      super: cls.superInternalName, interfaces: cls.interfaces,
      fields: cls.fields.map((f) => [f.accessFlags, normalize(f.descriptor)]).sort(),
      methods: cls.methods.map((m) => [m.accessFlags, normalize(m.descriptor)]).sort() })));
    // Constant pool integers, independently measured from the class bytes.
    let off = 10;
    for (let i = 1, n = bytes.readUInt16BE(8); i < n; i++) {
      const tag = bytes[off++]!;
      if (tag === 1) { const len = bytes.readUInt16BE(off); off += 2 + len; }
      else if (tag === 3) { features.magicIntegers!.add(String(bytes.readInt32BE(off))); off += 4; }
      else if (tag === 5 || tag === 6) { off += 8; i++; }
      else if ([7, 8, 16, 19, 20].includes(tag)) off += 2;
      else off += tag === 15 ? 3 : 4;
    }
  }
  if (!count || !features.helperPayloads!.size) throw new Error('Runtime/helper identification failed; no benchmark result is valid.');
  return features;
}

async function main(): Promise<void> {
  loadDotEnv();
  const count = Number(process.env.BASTION_RECOVERY_BENCHMARK_COUNT ?? 50);
  if (!Number.isInteger(count) || count < 2 || count > 100) throw new Error('Benchmark count must be 2–100.');
  const compileHome = process.env.BASTION_RECOVERY_BENCHMARK_JAVAC_HOME;
  const apiJar = process.env.BASTION_RECOVERY_BENCHMARK_API_JAR;
  if (!compileHome || !apiJar || !process.env.JAVA_HOME) throw new Error('Set compiler JDK, real API JAR and worker JAVA_HOME.');
  const root = await mkdtemp(join(tmpdir(), 'bastion-recovery-benchmark-'));
  console.log(`Benchmark artifact directory: ${root}`);
  const javaTool = (home: string, tool: string) => join(home, 'bin', tool + (process.platform === 'win32' ? '.exe' : ''));
  const inputs: string[] = [];
  for (const pkg of ['fixture.alpha', 'fixture.beta']) {
    const classes = join(root, pkg, 'classes'); await mkdir(classes, { recursive: true });
    const source = join(root, pkg, 'Entry.java');
    await writeFile(source, `package ${pkg}; public final class Entry extends org.bukkit.plugin.java.JavaPlugin {
      public void onEnable() { getLogger().info("fixture enabled:" + compute(7)); }
      private static int compute(int x) { ${pkg.endsWith('alpha') ? 'return x * 9 + 3;' : 'int r=0; for(int i=0;i<x;i++) r+=i*i; return r;'} }
    }`);
    await run(javaTool(compileHome, 'javac'), ['--release', '17', '-cp',
      [apiJar, process.env.BASTION_RECOVERY_BENCHMARK_EXTRA_CLASSPATH ?? ''].filter(Boolean).join(delimiter),
      '-d', classes, source]);
    await writeFile(join(classes, 'plugin.yml'), `name: Fixture${pkg.endsWith('alpha') ? 'Alpha' : 'Beta'}\nversion: 1.0.0\nmain: ${pkg}.Entry\napi-version: '1.21'\n`);
    const original = join(root, pkg, 'original.jar');
    await run(javaTool(compileHome, 'jar'), ['cf', original, '-C', classes, '.']);
    inputs.push(original);
  }
  const keys = generateSigningKeyPair(), privateKey = loadPrivateKey(keys.privateKeyPem);
  const samples: Sample[] = [];
  for (let i = 0; i < count; i++) {
    const plugin = i % 2, pkg = plugin === 0 ? 'fixture.alpha' : 'fixture.beta';
    const profile = Math.floor(i / 2) % 2 === 0 ? 'minecraft_safe' : 'minecraft_advanced';
    const seed = randomBytes(32).toString('hex'), home = join(root, String(i));
    const inputDir = join(home, 'input'), outputDir = join(home, 'output');
    await mkdir(inputDir, { recursive: true });
    await copyFile(inputs[plugin]!, join(inputDir, 'original.jar'));
    await writeFile(join(home, 'seed.txt'), seed);
    const now = Math.floor(Date.now() / 1000);
    const lid = randomUUID();
    const token = signLicenseToken({ v: 1, lid, kid: keys.keyId, pid: randomUUID(), bid: randomUUID(),
      prd: plugin === 0 ? 'FixtureAlpha' : 'FixtureBeta', typ: 'subscription', tier: 'pro', iat: now, exp: now + 86400,
      did: null, nonce: null, feat: {} }, privateKey);
    const base = MINECRAFT_PRESETS[profile];
    const config = ProtectionConfig.parse({ ...base,
      integrity: { ...base.integrity, autoRecovery: { enabled: true, cooldownSeconds: 3600, maxPerDay: 3 } },
      minecraft: { ...base.minecraft, minecraftVersion: '1.21.11',
        loadTest: process.env.BASTION_RECOVERY_BENCHMARK_LOAD_ALL === '1' || (i < 4 && process.env.BASTION_RECOVERY_BENCHMARK_LOAD_SAMPLES === '1') },
    });
    const ctx: EngineContext = { workspaceDir: home, inputDir, outputDir, config, seed,
      log: async () => {} };
    const tc = new AndroidToolchain({ r8Jar: resolve(process.env.R8_JAR ?? 'tools/r8/r8.jar'),
      javaHome: process.env.JAVA_HOME, stringProtectorHome: resolve(process.env.STRING_PROTECTOR_HOME ?? 'tools/string-protector'),
      licensing: { enabled: true, licenseId: lid, licenseKey: lid, keyId: keys.keyId,
        publicKeyRaw: keys.publicKeyRaw, token, validationUrl: 'http://127.0.0.1:1',
        signIntegrityPayload: async (payload) => sign(null, Buffer.from(payload, 'ascii'), privateKey).toString('base64url') } });
    const outcome = await tc.runProtection(ctx, '');
    const validation = await tc.inspectArtifact(ctx, outcome);
    if (!validation.ok) throw new Error(`Sample ${i} failed artifact inspection.`);
    const artifact = outcome.artifacts.protected_jar!, bytes = await readFile(artifact);
    const markers = await scanJarFingerprints(artifact);
    const features = await scan(artifact, outcome.artifacts.mapping!, seed, pkg, token);
    samples.push({ index: i, plugin: pkg, profile, seed, sha256: hash(bytes), size: bytes.length,
      runtimeClassCount: features.classBytes!.size, artifact, bytecodeVerified: true,
      loadTest: outcome.minecraft?.loadTest.status ?? 'unknown',
      vendorMarkers: markers.unnecessaryClasses.length + markers.unnecessaryResources.length + markers.vendorStringsFound.length,
      features });
    console.log(`Protected and inspected sample ${i + 1}/${count} (${pkg}, ${profile}).`);
  }
  const metrics = Object.fromEntries(Object.keys(samples[0]!.features).map((category) => {
    const coverage = new Map<string, number>();
    for (const sample of samples) for (const value of sample.features[category]!) coverage.set(value, (coverage.get(value) ?? 0) + 1);
    return [category, { distinctValues: coverage.size,
      presentInEveryArtifact: [...coverage.values()].filter((n) => n === count).length,
      presentInMultipleArtifacts: [...coverage.values()].filter((n) => n > 1).length,
      highestCoverage: [...coverage.values()].reduce((maximum, n) => Math.max(maximum, n), 0),
      examples: category === 'windows33' ? [] : [...coverage].sort((a, b) => b[1] - a[1]).slice(0, 10)
        .map(([value, artifacts]) => ({ value, artifacts })) }];
  }));
  const report = { version: 1, generatedAt: new Date().toISOString(), artifactCount: count,
    meetsRequestedSampleCount: count >= 50, plugins: [...new Set(samples.map((s) => s.plugin))],
    profiles: [...new Set(samples.map((s) => s.profile))], metrics,
    limits: ['Synthetic plugins; this does not establish compatibility with commercial plugin archetypes.',
      'Exact method Code hashes include constant-pool indexes; equality does not prove semantic equality.',
      'Opcode shape includes opcode order, exception count and backward-branch flag; exact CFG edges are not reconstructed.',
      '33-byte windows are measured in emitted runtime method Code arrays, not in opaque resources; magic integers include constant-pool integers only.',
      'Encrypted helper payloads are compared; decrypted helper structure is not measured.',
      'Load-test coverage is reported per sample; skipped samples do not count as Paper validation.',
      'Private signing keys remain in the benchmark process and are not written into artifacts.'],
    samples: samples.map(({ features: _features, ...sample }) => sample) };
  const output = resolve(process.env.BASTION_RECOVERY_BENCHMARK_REPORT ?? 'docs/recovery-runtime-fingerprints.json');
  await writeFile(output, `${JSON.stringify(report, null, 2)}\n`);
  console.log(`Measured report saved: ${output}`);
}

main().catch((error: unknown) => { console.error(error); process.exitCode = 1; });
