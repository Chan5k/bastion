import {
  classMajorVersion,
  classNameFromPath,
  detectShadedPackages,
  extractClassLiteralTargets,
  extractUtf8Constants,
  isScannableClass,
  parseClassStructure,
  scanClass,
} from './classfile.js';
import { parsePluginYml } from './parse.js';
import { analyzePluginVmCompatibility } from './vm-scanner.js';
import { scanPluginResources } from './resource-scanner.js';
import { planPluginIntegrity } from './integrity-planner.js';
import { planBuildDiversification } from './diversification.js';
import { buildProtectionPlan } from './protection-planner.js';
import { boundaryMemberRules, externalOverrideNames, parsedClassMap, reflectionMemberRules } from './member-boundaries.js';
import { parseClassFile } from './classfile-parser.js';
import {
  JAVA_MAJOR_TO_VERSION,
  javaVersionFromMajor,
  type ClassDisposition,
  type CompatibilityWarning,
  type DetectedApi,
  type JarEntry,
  type MinecraftAnalysis,
  type PluginDescriptor,
  type PluginPlatform,
  type ReflectionUse,
  type VmCandidateMode,
} from './types.js';

/** API packages that are provided by the server, never bundled/obfuscated. */
const API_KEEP_PACKAGES = [
  'org.bukkit',
  'org.spigotmc',
  'io.papermc.paper',
  'com.destroystokyo.paper',
  'net.md_5.bungee',
  'net.kyori',
  'com.mojang.brigadier',
  'net.minecraft',
];

// Library packages the server itself provides on the plugin classpath. Plugins
// often bundle these in their CANONICAL package (not relocated). R8 then renames
// the bundled copy's members (e.g. org.slf4j.ILoggerFactory.getLogger → a), but at
// runtime the server's own copy wins and the renamed call resolves to a method
// that does not exist → NoSuchMethodError at enable. Keep any such bundled package
// intact (relocated/shaded copies are handled separately by detectShadedPackages).
const RUNTIME_LIBRARY_KEEP_PACKAGES = [
  'org.slf4j',
  'org.apache.logging.log4j',
  'com.google.gson',
  'com.google.common', // guava
  'org.yaml.snakeyaml',
  'it.unimi.dsi.fastutil',
  'org.apache.commons.lang',
  'org.joml',
];

// Every package that is provided at runtime and must be kept if bundled in place.
const RUNTIME_PROVIDED_PACKAGES = [...API_KEEP_PACKAGES, ...RUNTIME_LIBRARY_KEEP_PACKAGES];

function textEntry(entries: JarEntry[], path: string): string | null {
  const e = entries.find((x) => x.path === path);
  return e ? e.data.toString('utf8') : null;
}

/**
 * Parse `META-INF/services/*` provider-configuration files (the generic
 * `java.util.ServiceLoader` SPI mechanism). Each file is named after the SPI
 * type and lists one implementation class per line (comments after `#` and
 * blank lines are ignored). This is framework-agnostic — it works for any SPI a
 * plugin ships, not any particular library — so provider classes owned by the
 * plugin can be kept resolvable after renaming.
 *
 * Returns, for every service file, the SPI type and its declared providers.
 */
export function parseServiceEntries(entries: JarEntry[]): Array<{ spi: string; providers: string[] }> {
  const out: Array<{ spi: string; providers: string[] }> = [];
  for (const e of entries) {
    const p = e.path.replace(/\\/g, '/');
    if (!p.startsWith('META-INF/services/')) continue;
    if (p.endsWith('/')) continue;
    const spi = p.slice('META-INF/services/'.length);
    // The SPI file name must itself be a fully-qualified class name.
    if (!spi || spi.includes('/')) continue;
    const providers: string[] = [];
    for (const rawLine of e.data.toString('utf8').split(/\r?\n/)) {
      const line = rawLine.replace(/#.*$/, '').trim();
      if (line) providers.push(line);
    }
    out.push({ spi, providers });
  }
  return out;
}

function pickDescriptor(entries: JarEntry[]): PluginDescriptor | null {
  // Paper prefers paper-plugin.yml when both are present.
  const paper = textEntry(entries, 'paper-plugin.yml');
  if (paper) {
    const d = parsePluginYml(paper, 'paper-plugin.yml');
    if (d) return d;
  }
  const bukkit = textEntry(entries, 'plugin.yml');
  if (bukkit) return parsePluginYml(bukkit, 'plugin.yml');
  return null;
}

function platformFor(descriptor: PluginDescriptor | null, apis: Set<DetectedApi>): PluginPlatform {
  if (descriptor?.paperPlugin) return 'paper';
  if (apis.has('paper')) return 'paper';
  if (apis.has('spigot')) return 'spigot';
  if (descriptor) return 'bukkit';
  return 'unknown';
}

/**
 * Analyze a Minecraft plugin jar: detect it, parse its descriptor, scan its
 * classes and produce a compatibility-aware protection plan (keep rules +
 * per-class dispositions) that protects internals without breaking loading.
 */
export interface AnalyzeOptions {
  vmMode?: VmCandidateMode;
  /** Exact server/dependency API classfiles. Incomplete hierarchies retain the
   * conservative public-member keep; no version is guessed from class names. */
  externalEntries?: JarEntry[];
  /**
   * When true, the plugin's entry classes (main / bootstrapper / loader) are made
   * eligible for renaming (their override/lifecycle method names are still
   * preserved) instead of having their class name kept. The caller is responsible
   * for rewriting plugin.yml / paper-plugin.yml to the mapped names afterward.
   */
  renameEntryClasses?: boolean;
}

export function analyzePluginEntries(
  entries: JarEntry[],
  vmModeOrOptions: VmCandidateMode | AnalyzeOptions = 'balanced',
): MinecraftAnalysis {
  const options: AnalyzeOptions =
    typeof vmModeOrOptions === 'string' ? { vmMode: vmModeOrOptions } : vmModeOrOptions;
  const vmMode: VmCandidateMode = options.vmMode ?? 'balanced';
  const renameEntryClasses = options.renameEntryClasses ?? false;
  const descriptor = pickDescriptor(entries);
  const warnings: CompatibilityWarning[] = [];
  const notes: string[] = [];

  const classEntries = entries.filter((e) => isScannableClass(e.path));
  const knownClasses = new Set(classEntries.map((e) => classNameFromPath(e.path)));
  const externallyNamedClasses = new Set<string>();
  const multiReleaseLinkedClasses = new Set<string>();
  // R8 does not rewrite arbitrary text resources or bytecode stored under
  // META-INF/versions. Keep the ordinary classes those entries name or call.
  for (const entry of entries) {
    if (/^META-INF\/versions\/\d+\/.*\.class$/.test(entry.path)) {
      const parsed = parseClassFile(entry.data);
      if (!parsed) continue;
      if (knownClasses.has(parsed.className)) multiReleaseLinkedClasses.add(parsed.className);
      for (const value of parsed.allUtf8Constants) {
        const direct = value.replaceAll('/', '.');
        if (knownClasses.has(direct)) multiReleaseLinkedClasses.add(direct);
        for (const match of value.matchAll(/L([A-Za-z_$][\w$]*(?:\/[A-Za-z_$][\w$]*)+)(?=[;<])/g)) {
          const name = match[1]!.replaceAll('/', '.');
          if (knownClasses.has(name)) multiReleaseLinkedClasses.add(name);
        }
      }
    } else if (
      !entry.path.endsWith('.class') && entry.path !== 'plugin.yml' && entry.path !== 'paper-plugin.yml' &&
      entry.data.length < 2_000_000 && !entry.data.includes(0)
    ) {
      const resource = entry.data.toString('utf8');
      for (const match of resource.matchAll(/[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){2,}/g)) {
        if (knownClasses.has(match[0])) externallyNamedClasses.add(match[0]);
      }
    }
  }

  const apis = new Set<DetectedApi>();
  const reflection: ReflectionUse[] = [];
  const eventHandlerClasses: string[] = [];
  const configSerializableClasses: string[] = [];
  const bundledApiPackages = new Set<string>();
  let maxMajor: number | null = null;

  // Reflection targets we can statically resolve to a class in this jar.
  const reflectionKept = new Set<string>();
  // Plugin classes handed to reflection frameworks via a class literal (Foo.class).
  // Such frameworks (ORM/DTO mappers, serializers) instantiate them with
  // getDeclaredConstructors()[0] and map getDeclaredFields(); R8 cannot follow the
  // indirect flow and shrinks the class to an empty abstract shell, so its
  // constructors + fields must be kept.
  const classLiteralKept = new Set<string>();
  // Boundary classes: those that extend/implement a type provided at runtime
  // (server API or another plugin), so R8 would rename their override methods
  // and break dispatch. className → the external supertypes it binds to.
  const boundary = new Map<string, string[]>();
  // In-jar parent→child class hierarchy for transitive boundary resolution.
  const classParents = new Map<string, string[]>();

  let detectedNmsVersion: string | null = null;

  for (const e of classEntries) {
    const scan = scanClass(e.path, e.data);
    scan.apis.forEach((a) => apis.add(a));
    if (scan.major != null) maxMajor = Math.max(maxMajor ?? 0, scan.major);
    if (scan.nmsVersion) detectedNmsVersion = scan.nmsVersion;
    if (scan.eventHandler) eventHandlerClasses.push(scan.className);
    if (scan.configSerializable) configSerializableClasses.push(scan.className);
    for (const kind of scan.reflection) reflection.push({ inClass: scan.className, kind });

    // Bundled server-API OR runtime-provided library classes physically present in
    // the jar (canonical package). These are kept intact so renaming can't diverge
    // from the server's own runtime copy.
    for (const pkg of RUNTIME_PROVIDED_PACKAGES) {
      if (scan.className.startsWith(pkg + '.')) bundledApiPackages.add(pkg);
    }

    // Resolve reflection literals to plugin classes we should not rename.
    //
    // Only DOTTED string literals count: Class.forName / ClassLoader.loadClass
    // take binary (dotted) class names, so a real reflection target appears in
    // the constant pool as e.g. "com.acme.Impl". Ordinary bytecode class
    // references (CONSTANT_Class) are SLASH-form ("com/acme/Impl") and are NOT
    // reflection — R8 rewrites them correctly. Converting slashes to dots (the
    // old behavior) mistook every inter-class reference for a reflection literal
    // and pinned nearly every internal class, defeating renaming.
    if (scan.reflection.length > 0) {
      for (const raw of extractUtf8Constants(e.data)) {
        const literal = raw.trim();
        if (literal.length === 0 || literal.includes('/')) continue;
        if (knownClasses.has(literal) && literal !== scan.className) reflectionKept.add(literal);
      }
    }

    // Class literals (Foo.class) flowing into reflection frameworks: keep the
    // target's constructors + fields so getDeclaredConstructors()[0] and
    // getDeclaredFields() still work after shrinking (see classLiteralKept above).
    for (const ref of extractClassLiteralTargets(e.data)) {
      const dotted = ref.replace(/\//g, '.');
      if (knownClasses.has(dotted) && dotted !== scan.className) classLiteralKept.add(dotted);
    }

    // Boundary detection: any supertype provided at runtime (not in the jar, not
    // the JDK) means this class overrides API methods R8 must not rename/strip.
    const { superName, interfaces } = parseClassStructure(e.data);
    const supers = [superName, ...interfaces]
      .filter((n): n is string => !!n)
      .map((n) => n.replace(/\//g, '.'));
    const external = supers.filter(
      (s) => s !== 'java.lang.Object' && !knownClasses.has(s) && !s.startsWith('java.') && !s.startsWith('javax.'),
    );
    if (external.length > 0) boundary.set(scan.className, external);

    // Track in-jar supertype relationships for transitive boundary resolution.
    const inJarSupers = supers.filter((s) => knownClasses.has(s));
    if (inJarSupers.length > 0) classParents.set(scan.className, inJarSupers);
  }

  // Transitive boundary resolution: if class A extends B (in jar) and B is a
  // boundary class, then A also overrides the external API through B, so A must
  // also preserve its public members. Walk the chain to arbitrary depth.
  let changed = true;
  while (changed) {
    changed = false;
    for (const [cls, parents] of classParents) {
      if (boundary.has(cls)) continue; // already a direct boundary
      for (const parent of parents) {
        if (boundary.has(parent)) {
          boundary.set(cls, boundary.get(parent)!);
          changed = true;
          break;
        }
      }
    }
  }

  // Detect relocated/shaded library packages via class-name fingerprinting.
  const shadedLibraryPackages = detectShadedPackages(classEntries, bundledApiPackages);

  // META-INF/services SPI providers: any SPI type or provider class that is
  // OWNED (physically present in this jar) must keep its name and survive
  // shrinking, or ServiceLoader.load() fails at runtime after renaming. The
  // service descriptor references classes by string name from a resource file
  // R8 cannot see, so this cannot be inferred from bytecode references alone.
  const serviceEntries = parseServiceEntries(entries);
  const serviceKept = new Map<string, string>(); // owned class name → SPI it serves
  for (const { spi, providers } of serviceEntries) {
    if (knownClasses.has(spi)) serviceKept.set(spi, spi);
    for (const provider of providers) {
      if (knownClasses.has(provider)) serviceKept.set(provider, spi);
    }
  }
  if (serviceKept.size > 0) {
    notes.push(
      `META-INF/services: ${serviceKept.size} owned SPI/provider class(es) across ${serviceEntries.length} service file(s) kept resolvable for ServiceLoader.`,
    );
  }

  const platform = platformFor(descriptor, apis);
  const javaVersion = maxMajor != null ? javaVersionFromMajor(maxMajor) : null;
  const isPlugin = !!descriptor && (!!descriptor.main || !!descriptor.bootstrapper);

  // Determine specific required Minecraft version for this plugin
  let detectedMinecraftVersion: string | null = descriptor?.apiVersion ?? detectedNmsVersion ?? null;
  if (!detectedMinecraftVersion) {
    if (maxMajor != null && maxMajor >= 65) {
      detectedMinecraftVersion = '1.21';
    } else if (maxMajor === 61) {
      detectedMinecraftVersion = '1.20';
    } else if (maxMajor === 60) {
      detectedMinecraftVersion = '1.17';
    } else if (maxMajor != null && maxMajor <= 55) {
      detectedMinecraftVersion = '1.16.5';
    }
  }

  if (descriptor && !descriptor.main && !descriptor.bootstrapper) {
    warnings.push({
      code: 'plugin.no_main',
      severity: 'error',
      message: 'Descriptor has no `main` (or `bootstrapper`) class — the plugin cannot be loaded.',
      suggestion: 'Ensure plugin.yml declares a valid main class.',
    });
  }
  if (isPlugin && descriptor?.main && !knownClasses.has(descriptor.main)) {
    warnings.push({
      code: 'plugin.main_missing',
      severity: 'error',
      message: `Declared main class ${descriptor.main} was not found in the jar.`,
      suggestion: 'Check that plugin.yml `main` matches a class packaged in the jar.',
    });
  }
  if (bundledApiPackages.size > 0) {
    notes.push(
      `Runtime-provided packages are bundled in the jar (${[...bundledApiPackages].join(', ')}) — they will be kept intact, not obfuscated, so calls match the server's own runtime copy.`,
    );
  }
  if (shadedLibraryPackages.size > 0) {
    notes.push(
      `Relocated/shaded libraries detected: ${[...shadedLibraryPackages.entries()].map(([p, l]) => `${p} (${l})`).join(', ')} — kept for internal consistency.`,
    );
  }

  // Scan all classes for Polymorphic VM candidate compatibility
  const vmAnalysis = analyzePluginVmCompatibility(
    classEntries,
    new Set(boundary.keys()),
    reflectionKept,
    vmMode,
  );
  if (vmAnalysis.selected > 0) {
    notes.push(
      `Polymorphic VM: ${vmAnalysis.selected}/${vmAnalysis.methodsAnalyzed} method(s) (${vmAnalysis.coveragePct}%) selected for virtualization in ${vmMode} mode.`,
    );
  }

  // 1. Resource Reachability and Encryption Analysis
  const { shrinking: resourceShrinking, encryption: resourceEncryption } = scanPluginResources(
    entries,
    descriptor,
  );
  if (resourceShrinking.safeToRemove > 0) {
    notes.push(
      `Resource Shrinking: ${resourceShrinking.safeToRemove}/${resourceShrinking.resourcesAnalyzed} resource(s) identified as safe to remove.`,
    );
  }
  if (resourceEncryption.encrypted > 0) {
    notes.push(
      `Resource Encryption: ${resourceEncryption.encrypted}/${resourceEncryption.eligible} eligible resource(s) selected for AES-256-GCM encryption.`,
    );
  }

  // 2. Runtime Integrity Protection Plan
  const integrityPlan = planPluginIntegrity(entries, descriptor);

  // 3. Build Diversification Plan
  const diversificationPlan = planBuildDiversification(entries, descriptor);

  // 4. Master Protection Plan
  const protectionPlan = buildProtectionPlan({
    entries,
    descriptor,
    vmAnalysis,
    resourceShrinking,
    resourceEncryption,
    integrityPlan,
    diversificationPlan,
  });

  const { dispositions, keepRules } = plan(
    descriptor,
    knownClasses,
    new Set(configSerializableClasses),
    new Set(eventHandlerClasses),
    reflectionKept,
    classLiteralKept,
    bundledApiPackages,
    boundary,
    shadedLibraryPackages,
    serviceKept,
    externallyNamedClasses,
    multiReleaseLinkedClasses,
    renameEntryClasses,
    parsedClassMap(entries),
    parsedClassMap(options.externalEntries ?? []),
  );

  return {
    isPlugin,
    platform,
    descriptor,
    classMajorVersion: maxMajor,
    javaVersion,
    detectedMinecraftVersion,
    classCount: classEntries.length,
    detectedApis: [...apis],
    reflection,
    eventHandlerClasses,
    configSerializableClasses,
    bundledApiPackages: [...bundledApiPackages],
    shadedLibraryPackages: [...shadedLibraryPackages.keys()],
    dispositions,
    keepRules,
    vmAnalysis,
    resourceShrinking,
    resourceEncryption,
    integrityPlan,
    diversificationPlan,
    protectionPlan,
    warnings,
    notes,
  };
}

function plan(
  descriptor: PluginDescriptor | null,
  knownClasses: Set<string>,
  configSerializable: Set<string>,
  eventHandlers: Set<string>,
  reflectionKept: Set<string>,
  classLiteralKept: Set<string>,
  bundledApiPackages: Set<string>,
  boundary: Map<string, string[]>,
  shadedLibraryPackages: Map<string, string>,
  serviceKept: Map<string, string>,
  externallyNamedClasses: Set<string>,
  multiReleaseLinkedClasses: Set<string>,
  renameEntryClasses: boolean,
  ownedClasses: ReturnType<typeof parsedClassMap>,
  externalClasses: ReturnType<typeof parsedClassMap>,
): { dispositions: ClassDisposition[]; keepRules: string[] } {
  const dispositions: ClassDisposition[] = [];
  const rules: string[] = ['# ---- generated: minecraft plugin compatibility keeps ----'];

  // 1. Main class + Paper bootstrap/loader: keep name + lifecycle + entry callbacks.
  const entryClasses = [descriptor?.main, descriptor?.bootstrapper, descriptor?.loader].filter(
    (c): c is string => !!c && knownClasses.has(c),
  );
  for (const cls of entryClasses) {
    const role =
      cls === descriptor?.main
        ? 'plugin.yml main class (entry point)'
        : cls === descriptor?.bootstrapper
          ? 'paper-plugin.yml bootstrapper'
          : 'paper-plugin.yml loader';
    if (renameEntryClasses) {
      // Renamable entry: keep the class from being shrunk away and allow R8 to
      // rename it, but preserve the NAMES of its lifecycle/override methods (they
      // override server-API methods R8 cannot see) and its constructor. The
      // descriptor's main/bootstrapper/loader field is rewritten to the mapped
      // class name after R8 (§18/§43), and the load test (§19) validates it.
      dispositions.push({ className: cls, action: 'protect', reason: `${role} — renamed; descriptor rewritten` });
      rules.push(
        `-keep,allowobfuscation class ${cls}`,
        `-keepclassmembers class ${cls} {`,
        '    <init>(...);',
        '    public void onLoad();',
        '    public void onEnable();',
        '    public void onDisable();',
        '    public boolean onCommand(...);',
        '    public java.util.List onTabComplete(...);',
        '}',
      );
    } else {
      dispositions.push({ className: cls, action: 'keep', reason: role });
      rules.push(
        `-keep class ${cls} {`,
        '    <init>(...);',
        '    public void onLoad();',
        '    public void onEnable();',
        '    public void onDisable();',
        '    public boolean onCommand(...);',
        '    public java.util.List onTabComplete(...);',
        '}',
      );
    }
  }

  // 2. ConfigurationSerializable: Bukkit calls deserialize/valueOf reflectively by
  //    name, and stores instances tagged by class name — keep both.
  for (const cls of [...configSerializable].sort()) {
    dispositions.push({
      className: cls,
      action: 'keep-name',
      reason: 'ConfigurationSerializable (deserialize/valueOf resolved by name)',
    });
    rules.push(
      `-keep class ${cls}`,
      `-keepclassmembers class ${cls} {`,
      '    public static ** deserialize(java.util.Map);',
      '    public static ** valueOf(java.util.Map);',
      '}',
    );
  }

  // 3. Reflection targets resolved to plugin classes — keep their names.
  for (const cls of [...reflectionKept].sort()) {
    dispositions.push({ className: cls, action: 'keep-name', reason: 'referenced by a reflection literal' });
    rules.push(`-keep class ${cls}`);
  }

  // 3a. Class-literal reflection templates: a plugin class handed to a reflection
  //     framework as `Foo.class` is instantiated via getDeclaredConstructors()[0]
  //     and mapped via getDeclaredFields(). R8 can't follow the indirect flow and
  //     shrinks the class to an empty abstract shell, so getDeclaredConstructors()
  //     returns length 0 → ArrayIndexOutOfBounds at enable. Keep its constructors
  //     and fields (present + count-stable); names may still be obfuscated. This is
  //     -keepclassmembers, so whole-class shrinking of genuinely-unused classes is
  //     unaffected — only classes the literal keeps alive retain their members.
  for (const cls of [...classLiteralKept].sort()) {
    if (reflectionKept.has(cls)) continue; // already fully kept above
    dispositions.push({
      className: cls,
      action: 'keep-name',
      reason: 'reflection template referenced by a class literal (constructors + fields kept)',
    });
    rules.push(
      `-keepclassmembers,allowobfuscation class ${cls} {`,
      '    <init>(...);',
      '    <fields>;',
      '}',
    );
  }

  // 3b. ServiceLoader SPI classes owned by the plugin: keep the class name and
  //     its no-arg constructor so ServiceLoader can still resolve and
  //     instantiate the provider named in META-INF/services/*. The class stays
  //     from being shrunk away (it is only reachable via the service file, which
  //     R8 does not analyze) while its private members remain obfuscatable.
  for (const [cls, spi] of [...serviceKept.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const already = dispositions.some((d) => d.className === cls);
    if (!already) {
      dispositions.push({
        className: cls,
        action: 'keep-name',
        reason: `ServiceLoader SPI/provider (META-INF/services/${spi})`,
      });
    }
    rules.push(`-keep class ${cls} {`, '    <init>();', '}');
  }

  for (const cls of [...new Set([...externallyNamedClasses, ...multiReleaseLinkedClasses])].sort()) {
    if (!dispositions.some((d) => d.className === cls)) {
      dispositions.push({
        className: cls,
        action: 'keep',
        reason: multiReleaseLinkedClasses.has(cls)
          ? 'referenced by multi-release bytecode outside R8 rewriting'
          : 'named in a runtime resource outside R8 rewriting',
      });
    }
    rules.push(`-keep class ${cls} { *; }`);
  }

  // 4. Keep only externally declared override names when an exact, complete
  //    API hierarchy was supplied. If any boundary type is missing, retain the
  //    old broad keep rather than risk a lost callback/AbstractMethodError.
  for (const cls of [...boundary.keys()].sort()) {
    const supers = boundary.get(cls)!;
    const overrides = externalOverrideNames(cls, ownedClasses, externalClasses);
    // Entry classes already keep their public API above — don't duplicate.
    const isEntry = dispositions.some((d) => d.className === cls && d.action === 'keep');
    if (!isEntry) {
      dispositions.push({
        className: cls,
        action: 'keep-name',
        reason: overrides === null
          ? `overrides runtime API (${supers.slice(0, 2).join(', ')}) — API hierarchy unavailable; public member names preserved`
          : `overrides runtime API (${supers.slice(0, 2).join(', ')}) — ${overrides.size} callback name(s) preserved`,
      });
    }
    rules.push(...boundaryMemberRules(cls, overrides));
  }

  rules.push(...reflectionMemberRules(ownedClasses));

  // 5. Shaded server-API packages present in the jar — never obfuscate.
  for (const pkg of [...bundledApiPackages].sort()) {
    dispositions.push({ className: `${pkg}.**`, action: 'keep', reason: 'bundled server API (compatibility)' });
    rules.push(`-keep class ${pkg}.** { *; }`);
  }

  // 5b. Relocated/shaded third-party library packages — R8 cannot see their
  //     full class hierarchy (the original library is not on --lib), so renaming
  //     methods inside them produces inconsistent references (declaration renamed
  //     but cross-package call sites not updated). Keep all members to preserve
  //     internal API consistency. This is the fix for GsonBuilder.mmxmad() and
  //     similar NoSuchMethodErrors in relocated Adventure/Gson packages.
  for (const [pkg, libId] of [...shadedLibraryPackages.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    dispositions.push({
      className: `${pkg}.**`,
      action: 'keep',
      reason: `relocated/shaded library (${libId}) — internal consistency requires all members preserved`,
    });
    rules.push(`-keep class ${pkg}.** { *; }`);
  }

  // Generic type token libraries inspect Class.getGenericSuperclass() at
  // runtime. R8 can erase type arguments from a surviving class unless both
  // its own class Signature and its generic base are explicit keep roots.
  // Keep only classes that actually carry a class-level Signature attribute;
  // their names remain eligible for obfuscation.
  for (const [className, parsed] of [...ownedClasses.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    if (parsed.signature) rules.push(`-keep,allowobfuscation class ${className}`);
  }

  // 6. A plugin legitimately references classes it does not bundle: the server
  //    API AND its (soft)dependencies (PlaceholderAPI, Vault, …), which are
  //    provided at runtime by other plugins. R8 hard-fails on any unresolved
  //    reference, so we must not warn on absent classes — the isolated server
  //    load test (§19) is the real correctness gate, not classpath completeness.
  rules.push('');
  rules.push('# Runtime-provided classes (server API + plugin dependencies) are not on the build classpath.');
  rules.push('-dontwarn **');
  // Keep the explicit server-API entries too, for a readable, self-documenting ruleset.
  for (const pkg of RUNTIME_PROVIDED_PACKAGES) rules.push(`-dontwarn ${pkg}.**`);

  // Event-handler classes: no keep needed — @EventHandler annotations are retained
  // globally and reachable listeners survive shrinking — but record the decision.
  for (const cls of [...eventHandlers].sort()) {
    dispositions.push({
      className: cls,
      action: 'protect',
      reason: 'event listener (annotations retained; internals obfuscated)',
    });
  }

  return { dispositions, keepRules: rules };
}
