import { createWriteStream, existsSync } from 'node:fs';
import { readFile, rename } from 'node:fs/promises';
import { Open } from 'unzipper';
import archiverImport from 'archiver';
import { parseR8ClassRenameMap } from '@bastion/minecraft-analyzer';

const archiver = archiverImport as unknown as (format: string, opts?: object) => import('archiver').Archiver;

/**
 * Artifact Fingerprint Minimization
 * =================================
 * A COMPATIBILITY-FIRST, resource-level post-processor that reduces the
 * information a reverse engineer can read out of the final protected JAR —
 * build-system metadata, Maven/Gradle coordinates, vendor manifest fingerprints,
 * build-tool markers, stray Bastion markers — WITHOUT touching a single `.class`
 * byte and WITHOUT removing anything the runtime needs.
 *
 * Design invariants:
 *  - Never mutates `.class` bytecode (class-level debug/attribute stripping is
 *    owned by R8 via keep-rules, not this pass).
 *  - Conservative by default: an UNKNOWN resource is preserved, never removed.
 *  - ServiceLoader / plugin.yml / native libs / licensing+integrity resources are
 *    MUST_PRESERVE; ServiceLoader descriptors are only ever REWRITTEN through the
 *    authoritative R8 rename map, never dropped.
 *  - Transactional: build a candidate jar, validate it (valid zip, every class +
 *    descriptor + runtime resource intact, every service line resolves to a real
 *    class), and only then commit. On any doubt the ORIGINAL jar is kept.
 *  - Runs AFTER R8 + entry-class renaming and BEFORE integrity-manifest generation
 *    so the manifest hashes the minimized bytes.
 */

// ---- classification model ---------------------------------------------------

export type ResourceCategory =
  | 'runtime-required'
  | 'reflection-required'
  | 'serviceloader-required'
  | 'minecraft-required'
  | 'licensing-integrity-required'
  | 'native-loader-required'
  | 'optional-metadata'
  | 'documentation-legal'
  | 'unknown';

export type Disposition = 'MUST_PRESERVE' | 'CONDITIONALLY_REQUIRED' | 'SAFE_TO_REWRITE' | 'SAFE_TO_REMOVE';

export interface FingerprintOptions {
  removeBuildMetadata: boolean;
  removeOptionalDependencyMetadata: boolean;
  reduceVendorFingerprints: boolean;
  reduceBastionFingerprints: boolean;
  preserveLicensingMetadata: boolean;
  preserveIntegrityMetadata: boolean;
  preserveServiceLoader: boolean;
  conservativeUnknownResources: boolean;
  /** Bastion runtime resource paths (license/integrity blobs) — always preserved. */
  runtimeResourcePaths?: string[];
  /** Bastion runtime namespace prefix (e.g. "net/internal/rt_ab12cd34"). */
  runtimeNamespace?: string | null;
  /** Authoritative R8 mapping file, for ServiceLoader descriptor rewriting. */
  mappingPath?: string | null;
}

export interface EntryClassification {
  category: ResourceCategory;
  disposition: Disposition;
  reason: string;
}

// ---- pattern tables ---------------------------------------------------------

const NATIVE_EXT = /\.(so|dll|dylib|jnilib|a|lib)$/i;
const SIGNATURE_FILE = /^META-INF\/[^/]+\.(SF|RSA|DSA|EC)$/i;
const MC_DESCRIPTORS = new Set([
  'plugin.yml',
  'paper-plugin.yml',
  'bungee.yml',
  'velocity-plugin.json',
  'fabric.mod.json',
  'mods.toml',
  'META-INF/mods.toml',
  'quilt.mod.json',
]);
// Manifest attributes that are pure build/toolchain fingerprints (case-insensitive).
const BUILD_FINGERPRINT_ATTRS = new Set(
  [
    'Build-Jdk', 'Build-Jdk-Spec', 'Created-By', 'Built-By', 'Build-Tool', 'Build-Timestamp',
    'Build-Date', 'Build-Time', 'Build-Number', 'Build-Host', 'Build-User', 'Build-Os', 'Build-OS',
    'Build-Revision', 'Build-Branch', 'Bnd-LastModified', 'Tool', 'Gradle-Version', 'Ant-Version',
    'Archiver-Version', 'Originally-Created-By', 'X-Compile-Source-JDK', 'X-Compile-Target-JDK',
    'Implementation-Build', 'Module-Origin', 'Module-Source', 'SCM-Revision', 'SCM-Url', 'Scm-Url',
    'Git-Revision', 'Git-Commit', 'Hudson-Build-Number', 'Jenkins-Version', 'Build-Job',
  ].map((s) => s.toLowerCase()),
);
// Vendor-identifying manifest attributes (removed only when reduceVendorFingerprints).
const VENDOR_ATTRS = new Set(
  ['Implementation-Vendor', 'Implementation-Vendor-Id', 'Implementation-Url', 'Implementation-URL',
    'Specification-Vendor', 'Bundle-Vendor', 'Bundle-DocURL']
    .map((s) => s.toLowerCase()),
);
// Manifest keys that must always survive (runtime/plugin semantics or signatures).
const MANIFEST_PRESERVE = new Set(
  ['Manifest-Version', 'Main-Class', 'Class-Path', 'Multi-Release', 'Automatic-Module-Name',
    'Launcher-Agent-Class', 'Premain-Class', 'Agent-Class', 'Can-Redefine-Classes',
    'Can-Retransform-Classes', 'Boot-Class-Path', 'Add-Opens', 'Add-Exports', 'Enable-Native-Access',
    'Sealed', 'Implementation-Title', 'Implementation-Version', 'Specification-Title',
    'Specification-Version', 'Name']
    .map((s) => s.toLowerCase()),
);

/** Classify one jar entry. Pure; the caller supplies the full entry set for context. */
export function classifyEntry(path: string, opts: FingerprintOptions, entrySet: Set<string>): EntryClassification {
  const lower = path.toLowerCase();
  const base = path.split('/').pop() ?? path;

  if (path.endsWith('/')) return keep('unknown', 'directory');
  // Bytecode is never touched by this pass.
  if (path.endsWith('.class')) return keep('runtime-required', 'class file (owned by R8, never touched here)');

  // Bastion runtime resources (licensing / integrity blobs) + runtime namespace.
  if (opts.runtimeResourcePaths?.includes(path)) {
    return keep('licensing-integrity-required', 'Bastion licensing/integrity runtime resource');
  }
  if (opts.runtimeNamespace && path.startsWith(opts.runtimeNamespace)) {
    return keep('licensing-integrity-required', 'Bastion runtime namespace resource');
  }
  if (path === 'META-INF/bastion.lic' || path === 'META-INF/bastion.integrity') {
    return keep('licensing-integrity-required', 'default Bastion licensing/integrity resource');
  }

  // Minecraft / loader descriptors.
  if (MC_DESCRIPTORS.has(path) || MC_DESCRIPTORS.has(base)) {
    return keep('minecraft-required', 'plugin/mod descriptor');
  }

  // ServiceLoader.
  if (path.startsWith('META-INF/services/') && !path.endsWith('/')) {
    return { category: 'serviceloader-required', disposition: 'SAFE_TO_REWRITE', reason: 'ServiceLoader provider descriptor (rewritten via R8 map only)' };
  }

  // Native libraries — never renamed or removed.
  if (NATIVE_EXT.test(path)) return keep('native-loader-required', 'native library');

  // JAR signatures — removing them would invalidate a signed jar.
  if (SIGNATURE_FILE.test(path) || path === 'META-INF/SIG-INF' || /^META-INF\/SIG-/.test(path)) {
    return { category: 'runtime-required', disposition: 'CONDITIONALLY_REQUIRED', reason: 'jar signature (preserved unless proven unsigned)' };
  }

  // The manifest is rewritten in place (surgical attribute removal), never dropped.
  if (path === 'META-INF/MANIFEST.MF') {
    return { category: 'runtime-required', disposition: 'SAFE_TO_REWRITE', reason: 'manifest (build/vendor attributes stripped surgically)' };
  }

  // Maven coordinates / POM metadata — build-time only.
  if (/^META-INF\/maven\//.test(path) || base === 'pom.xml' || base === 'pom.properties') {
    return { category: 'optional-metadata', disposition: 'SAFE_TO_REMOVE', reason: 'Maven build metadata (not read at runtime)' };
  }

  // Gradle build metadata inside the jar (module descriptors, plugin build info).
  if (/\.module$/.test(path) || path === 'META-INF/gradle-plugins/build-info.properties') {
    return { category: 'optional-metadata', disposition: 'SAFE_TO_REMOVE', reason: 'Gradle build metadata' };
  }

  // Build-tool / obfuscator markers.
  if (/^META-INF\/proguard\//.test(path) || /^META-INF\/com\.android\.tools\//.test(path)
      || base === 'r8-version' || base === 'proguard.map' || /^META-INF\/r8/.test(path)
      || base === 'version.txt' && path.startsWith('META-INF/')) {
    return { category: 'optional-metadata', disposition: 'SAFE_TO_REMOVE', reason: 'build-tool / obfuscator marker' };
  }

  // Kotlin / Scala language metadata — kept (reflection can depend on it).
  if (/\.kotlin_module$/.test(path) || /\.kotlin_builtins$/.test(path) || base === 'scala' || /\.tasty$/.test(path)) {
    return { category: 'reflection-required', disposition: 'MUST_PRESERVE', reason: 'language runtime metadata (Kotlin/Scala reflection)' };
  }

  // Documentation / legal.
  if (/^(license|licence|notice|copying)/i.test(base)) {
    return opts.preserveLicensingMetadata
      ? keep('documentation-legal', 'license/NOTICE (legal obligation — preserved)')
      : { category: 'documentation-legal', disposition: 'SAFE_TO_REMOVE', reason: 'license/NOTICE (removal explicitly configured)' };
  }
  if (/^(readme|changelog|changes|authors|contributors|dependencies|about\.html|third-party|thirdparty)/i.test(base)
      || lower.endsWith('.md') && !path.includes('/')) {
    return { category: 'documentation-legal', disposition: 'SAFE_TO_REMOVE', reason: 'optional documentation' };
  }

  // Editor / OS junk.
  if (base === '.DS_Store' || base.toLowerCase() === 'thumbs.db' || base.endsWith('.bak') || base.endsWith('.tmp')) {
    return { category: 'optional-metadata', disposition: 'SAFE_TO_REMOVE', reason: 'editor/OS artifact' };
  }

  // Multi-release version dirs, module descriptors, i18n, config — runtime-required.
  if (/^META-INF\/versions\//.test(path)) return keep('runtime-required', 'multi-release version resource');

  // Anything else: preserve conservatively.
  return keep('unknown', 'unclassified resource (preserved conservatively)');

  function keep(category: ResourceCategory, reason: string): EntryClassification {
    return { category, disposition: 'MUST_PRESERVE', reason };
  }
}

// ---- audit (read-only, Section 1) ------------------------------------------

export interface EntryAudit {
  path: string;
  size: number;
  category: ResourceCategory;
  disposition: Disposition;
  reason: string;
}

export interface FingerprintSnapshot {
  entryCount: number;
  mavenMetadata: boolean;
  gradleMetadata: boolean;
  buildJdkManifest: boolean;
  manifestVendorAttrs: string[];
  buildToolMarkers: number;
  serviceDescriptors: number;
  nativeLibraries: number;
  licenseFiles: number;
  bastionDefaultMarkers: number;
  packageRoots: string[];
}

export interface ArtifactAudit {
  entries: EntryAudit[];
  snapshot: FingerprintSnapshot;
}

async function readManifestAttrs(entryBuf: Buffer | undefined): Promise<Map<string, string>> {
  const attrs = new Map<string, string>();
  if (!entryBuf) return attrs;
  // Only parse the MAIN section (up to the first blank line).
  const text = entryBuf.toString('utf8').replace(/\r\n/g, '\n');
  const main = text.split(/\n\n/)[0] ?? '';
  let key = '';
  let val = '';
  for (const line of main.split('\n')) {
    if (line.startsWith(' ') && key) {
      val += line.slice(1); // continuation
      continue;
    }
    if (key) attrs.set(key.toLowerCase(), val);
    const idx = line.indexOf(':');
    if (idx > 0) {
      key = line.slice(0, idx).trim();
      val = line.slice(idx + 1).trim();
    } else {
      key = '';
      val = '';
    }
  }
  if (key) attrs.set(key.toLowerCase(), val);
  return attrs;
}

export async function auditArtifact(jarPath: string, opts: FingerprintOptions): Promise<ArtifactAudit> {
  const buf = await readFile(jarPath);
  const zip = await Open.buffer(buf);
  const entrySet = new Set(zip.files.map((f) => f.path));
  const entries: EntryAudit[] = [];

  let mavenMetadata = false, gradleMetadata = false, buildToolMarkers = 0;
  let serviceDescriptors = 0, nativeLibraries = 0, licenseFiles = 0, bastionDefaultMarkers = 0;
  const packageRoots = new Set<string>();

  let manifestBuf: Buffer | undefined;
  for (const f of zip.files) {
    if (f.path === 'META-INF/MANIFEST.MF') manifestBuf = await f.buffer();
  }
  const manifestAttrs = await readManifestAttrs(manifestBuf);
  const manifestVendorAttrs: string[] = [];
  for (const [k] of manifestAttrs) {
    if (BUILD_FINGERPRINT_ATTRS.has(k) || VENDOR_ATTRS.has(k)) manifestVendorAttrs.push(k);
  }
  const buildJdkManifest = manifestAttrs.has('build-jdk') || manifestAttrs.has('build-jdk-spec') || manifestAttrs.has('created-by');

  for (const f of zip.files) {
    if (f.path.endsWith('/')) continue;
    const c = classifyEntry(f.path, opts, entrySet);
    entries.push({ path: f.path, size: (f as { uncompressedSize?: number }).uncompressedSize ?? 0, ...c });
    if (/^META-INF\/maven\//.test(f.path) || f.path.endsWith('pom.xml') || f.path.endsWith('pom.properties')) mavenMetadata = true;
    if (/\.module$/.test(f.path) || f.path.startsWith('META-INF/gradle')) gradleMetadata = true;
    if (c.reason.includes('build-tool')) buildToolMarkers++;
    if (f.path.startsWith('META-INF/services/')) serviceDescriptors++;
    if (NATIVE_EXT.test(f.path)) nativeLibraries++;
    if (c.category === 'documentation-legal' && /^(license|licence|notice|copying)/i.test(f.path.split('/').pop() ?? '')) licenseFiles++;
    if (f.path === 'META-INF/bastion.lic' || f.path === 'META-INF/bastion.integrity' || f.path.startsWith('bastion/')) bastionDefaultMarkers++;
    if (f.path.endsWith('.class')) {
      const root = f.path.split('/').slice(0, 2).join('/');
      if (root && !root.startsWith('META-INF')) packageRoots.add(root);
    }
  }

  return {
    entries,
    snapshot: {
      entryCount: zip.files.filter((f) => !f.path.endsWith('/')).length,
      mavenMetadata, gradleMetadata, buildJdkManifest,
      manifestVendorAttrs, buildToolMarkers, serviceDescriptors,
      nativeLibraries, licenseFiles, bastionDefaultMarkers,
      packageRoots: [...packageRoots].sort(),
    },
  };
}

// ---- minimization (transactional, Sections 3-18) ---------------------------

export interface FingerprintAction {
  path: string;
  action: 'removed' | 'rewritten' | 'preserved' | 'skipped';
  category: ResourceCategory;
  reason: string;
}

export interface FingerprintMinimizationReport {
  committed: boolean;
  rollbackReason?: string;
  before: FingerprintSnapshot;
  after: FingerprintSnapshot | null;
  removed: FingerprintAction[];
  rewritten: FingerprintAction[];
  skipped: FingerprintAction[];
  preservedRuntimeCount: number;
  manifestAttrsRemoved: string[];
  serviceDescriptorsRewritten: number;
}

/** Rewrite a MANIFEST.MF, stripping build/vendor attributes from the MAIN section only. */
function minimizeManifest(text: string, opts: FingerprintOptions): { text: string; removed: string[] } {
  const norm = text.replace(/\r\n/g, '\n');
  const sections = norm.split(/\n\n/);
  const removed: string[] = [];
  // Reassemble the main section line-by-line, honoring 72-byte continuation lines.
  const mainLines = (sections[0] ?? '').split('\n');
  const kept: string[] = [];
  let dropCurrent = false;
  for (const line of mainLines) {
    if (line.startsWith(' ')) {
      if (!dropCurrent) kept.push(line); // continuation of a kept attribute
      continue;
    }
    const idx = line.indexOf(':');
    if (idx <= 0) { kept.push(line); dropCurrent = false; continue; }
    const key = line.slice(0, idx).trim();
    const lk = key.toLowerCase();
    const isBuild = BUILD_FINGERPRINT_ATTRS.has(lk);
    const isVendor = VENDOR_ATTRS.has(lk);
    const preserve = MANIFEST_PRESERVE.has(lk);
    const strip = !preserve && ((opts.removeBuildMetadata && isBuild) || (opts.reduceVendorFingerprints && isVendor));
    if (strip) { removed.push(key); dropCurrent = true; continue; }
    kept.push(line);
    dropCurrent = false;
  }
  sections[0] = kept.join('\n');
  // JAR manifests end with a trailing newline.
  let out = sections.join('\n\n');
  if (!out.endsWith('\n')) out += '\n';
  return { text: out, removed };
}

/** Rewrite a ServiceLoader descriptor's provider lines through the R8 rename map. */
function rewriteServiceDescriptor(text: string, renameMap: Map<string, string>): { text: string; changed: boolean } {
  if (renameMap.size === 0) return { text, changed: false };
  let changed = false;
  const out = text.replace(/\r\n/g, '\n').split('\n').map((line) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) return line;
    // A provider line is a fully-qualified class name (optionally with a comment).
    const hashIdx = line.indexOf('#');
    const name = (hashIdx >= 0 ? line.slice(0, hashIdx) : line).trim();
    const comment = hashIdx >= 0 ? line.slice(hashIdx) : '';
    const renamed = renameMap.get(name);
    if (renamed && renamed !== name) {
      changed = true;
      return comment ? `${renamed} ${comment}` : renamed;
    }
    return line;
  }).join('\n');
  return { text: out, changed };
}

export async function minimizeArtifactFingerprints(
  jarPath: string,
  outPath: string,
  opts: FingerprintOptions,
): Promise<FingerprintMinimizationReport> {
  const beforeAudit = await auditArtifact(jarPath, opts);
  const before = beforeAudit.snapshot;

  const buf = await readFile(jarPath);
  const zip = await Open.buffer(buf);
  const entrySet = new Set(zip.files.map((f) => f.path));
  const classSet = new Set([...entrySet].filter((p) => p.endsWith('.class')));

  const renameMap = opts.mappingPath && existsSync(opts.mappingPath)
    ? parseR8ClassRenameMap(await readFile(opts.mappingPath, 'utf8').catch(() => ''))
    : new Map<string, string>();
  // Signed jar? If so, do NOT touch the manifest or drop signature files.
  const signed = zip.files.some((f) => SIGNATURE_FILE.test(f.path));

  const removed: FingerprintAction[] = [];
  const rewritten: FingerprintAction[] = [];
  const skipped: FingerprintAction[] = [];
  const manifestAttrsRemoved: string[] = [];
  let preservedRuntimeCount = 0;
  let serviceDescriptorsRewritten = 0;

  // Decide, per entry, keep / drop / rewrite.
  const finalEntries: Array<{ path: string; data: Buffer }> = [];
  for (const f of zip.files) {
    if (f.path.endsWith('/')) continue;
    const c = classifyEntry(f.path, opts, entrySet);
    const data = await f.buffer();

    // MANIFEST.MF — surgical rewrite (unless signed).
    if (f.path === 'META-INF/MANIFEST.MF') {
      if (signed) {
        skipped.push({ path: f.path, action: 'skipped', category: c.category, reason: 'signed jar: manifest preserved to keep signatures valid' });
        finalEntries.push({ path: f.path, data });
      } else {
        const { text, removed: attrs } = minimizeManifest(data.toString('utf8'), opts);
        if (attrs.length > 0) {
          manifestAttrsRemoved.push(...attrs);
          rewritten.push({ path: f.path, action: 'rewritten', category: c.category, reason: `stripped ${attrs.length} build/vendor attribute(s): ${attrs.join(', ')}` });
          finalEntries.push({ path: f.path, data: Buffer.from(text, 'utf8') });
        } else {
          finalEntries.push({ path: f.path, data });
        }
      }
      continue;
    }

    // ServiceLoader — rewrite stale provider names via the authoritative R8 map.
    if (c.category === 'serviceloader-required' && opts.preserveServiceLoader) {
      const { text, changed } = rewriteServiceDescriptor(data.toString('utf8'), renameMap);
      if (changed) {
        serviceDescriptorsRewritten++;
        rewritten.push({ path: f.path, action: 'rewritten', category: c.category, reason: 'provider name(s) updated to renamed classes (R8 map)' });
        finalEntries.push({ path: f.path, data: Buffer.from(text, 'utf8') });
      } else {
        finalEntries.push({ path: f.path, data });
      }
      continue;
    }

    // Signature files — preserve unless the whole jar is clearly unsigned junk.
    if (SIGNATURE_FILE.test(f.path)) {
      skipped.push({ path: f.path, action: 'skipped', category: c.category, reason: 'jar signature preserved (removal could break verification)' });
      finalEntries.push({ path: f.path, data });
      continue;
    }

    const configAllows =
      c.category === 'documentation-legal'
        ? (c.disposition === 'SAFE_TO_REMOVE' && opts.removeOptionalDependencyMetadata)
        : (c.reason.includes('Maven') || c.reason.includes('Gradle'))
          ? opts.removeBuildMetadata || opts.removeOptionalDependencyMetadata
          : c.reason.includes('build-tool')
            ? opts.reduceVendorFingerprints || opts.reduceBastionFingerprints
            : c.reason.includes('editor/OS')
              ? opts.removeOptionalDependencyMetadata
              : false;

    if (c.disposition === 'SAFE_TO_REMOVE' && configAllows) {
      removed.push({ path: f.path, action: 'removed', category: c.category, reason: c.reason });
      continue; // dropped from finalEntries
    }

    if (c.category === 'licensing-integrity-required' || c.category === 'native-loader-required'
        || c.category === 'minecraft-required' || c.category === 'reflection-required') {
      preservedRuntimeCount++;
    }
    if (c.disposition === 'MUST_PRESERVE' && c.category === 'unknown' && opts.conservativeUnknownResources) {
      skipped.push({ path: f.path, action: 'skipped', category: c.category, reason: 'unknown resource preserved (conservative)' });
    }
    finalEntries.push({ path: f.path, data });
  }

  // Write the candidate jar.
  const tempJar = outPath + '.fp.tmp.jar';
  await new Promise<void>((resolve, reject) => {
    const output = createWriteStream(tempJar);
    const archive = archiver('zip', { zlib: { level: 9 } });
    output.on('close', resolve);
    archive.on('error', reject);
    archive.pipe(output);
    for (const e of finalEntries) archive.append(e.data, { name: e.path });
    archive.finalize();
  });

  // ---- validate the candidate (Sections 15/17) ----
  const validation = await validateCandidate(tempJar, {
    classSet,
    entrySet,
    renameMap,
    preserveServiceLoader: opts.preserveServiceLoader,
    runtimeResourcePaths: opts.runtimeResourcePaths ?? [],
  });
  if (!validation.ok) {
    const { unlink } = await import('node:fs/promises');
    await unlink(tempJar).catch(() => {});
    return {
      committed: false,
      rollbackReason: validation.reason,
      before,
      after: null,
      removed: [],
      rewritten: [],
      skipped,
      preservedRuntimeCount,
      manifestAttrsRemoved: [],
      serviceDescriptorsRewritten: 0,
    };
  }

  await rename(tempJar, outPath);
  const afterAudit = await auditArtifact(outPath, opts);

  return {
    committed: true,
    before,
    after: afterAudit.snapshot,
    removed,
    rewritten,
    skipped,
    preservedRuntimeCount,
    manifestAttrsRemoved,
    serviceDescriptorsRewritten,
  };
}

interface ValidateCtx {
  classSet: Set<string>;
  entrySet: Set<string>;
  renameMap: Map<string, string>;
  preserveServiceLoader: boolean;
  runtimeResourcePaths: string[];
}

async function validateCandidate(candidateJar: string, ctx: ValidateCtx): Promise<{ ok: boolean; reason?: string }> {
  let zip;
  try {
    zip = await Open.buffer(await readFile(candidateJar));
  } catch (e) {
    return { ok: false, reason: `candidate jar is not a valid archive: ${(e as Error).message}` };
  }
  const now = new Set(zip.files.map((f) => f.path));

  // 1. Every ORIGINAL class must still be present (we never remove classes).
  for (const cls of ctx.classSet) {
    if (!now.has(cls)) return { ok: false, reason: `class dropped: ${cls}` };
  }
  // 2. Plugin descriptors preserved.
  for (const d of ['plugin.yml', 'paper-plugin.yml']) {
    if (ctx.entrySet.has(d) && !now.has(d)) return { ok: false, reason: `plugin descriptor dropped: ${d}` };
  }
  // 3. Bastion runtime resources preserved.
  for (const r of ctx.runtimeResourcePaths) {
    if (ctx.entrySet.has(r) && !now.has(r)) return { ok: false, reason: `runtime resource dropped: ${r}` };
  }
  // 4. ServiceLoader descriptors present and resolvable to real classes.
  if (ctx.preserveServiceLoader) {
    for (const f of zip.files) {
      if (!f.path.startsWith('META-INF/services/') || f.path.endsWith('/')) continue;
      if (ctx.entrySet.has(f.path) && !now.has(f.path)) return { ok: false, reason: `service descriptor dropped: ${f.path}` };
      const text = (await f.buffer()).toString('utf8');
      for (const raw of text.split(/\r?\n/)) {
        const name = raw.split('#')[0]?.trim();
        if (!name) continue;
        const clsPath = name.replace(/\./g, '/') + '.class';
        // The provider must exist in the jar (allowing the R8-renamed form).
        const renamed = ctx.renameMap.get(name);
        const renamedPath = renamed ? renamed.replace(/\./g, '/') + '.class' : null;
        if (!now.has(clsPath) && !(renamedPath && now.has(renamedPath))) {
          // Provider not in this jar — legitimate for providers supplied by a
          // dependency loaded separately; only fail if it existed here before.
          if (ctx.classSet.has(clsPath)) {
            return { ok: false, reason: `service provider no longer resolves: ${name} (${f.path})` };
          }
        }
      }
    }
  }
  return { ok: true };
}
