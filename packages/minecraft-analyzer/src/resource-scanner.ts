import type {
  JarEntry,
  PluginDescriptor,
  ResourceClassification,
  ResourceDisposition,
  ResourceEncryptionAnalysis,
  ResourceEncryptionDisposition,
  ResourceShrinkingAnalysis,
} from './types.js';
import { extractUtf8Constants, isScannableClass } from './classfile.js';

/** Framework metadata files that must never be shrunk and never encrypted directly. */
const FRAMEWORK_METADATA_FILES = new Set([
  'plugin.yml',
  'paper-plugin.yml',
  'bungee.yml',
  'velocity-plugin.json',
  'waterfall.yml',
  'config.yml',
  'messages.yml',
  'META-INF/MANIFEST.MF',
]);

const FRAMEWORK_METADATA_PREFIXES = [
  'META-INF/services/',
  'META-INF/maven/',
  'META-INF/versions/',
];

/** Resource loader method signatures that indicate code-level resource access. */
const RESOURCE_APIS = [
  'getResource',
  'getResourceAsStream',
  'saveResource',
  'saveDefaultConfig',
  'getConfig',
  'getTextResource',
  'loadConfiguration',
  'load',
];

/**
 * Scan all resources in the JAR and evaluate reachability and encryption eligibility.
 */
export function scanPluginResources(
  entries: JarEntry[],
  descriptor: PluginDescriptor | null,
  options?: { encryptAssets?: boolean; shrinkResources?: boolean },
): {
  shrinking: ResourceShrinkingAnalysis;
  encryption: ResourceEncryptionAnalysis;
} {
  const classEntries = entries.filter((e) => isScannableClass(e.path));
  const resourceEntries = entries.filter((e) => !isScannableClass(e.path) && !e.path.endsWith('/'));

  // Collect all UTF-8 string constants from all classfiles in the JAR
  const codeStrings = new Set<string>();
  const codePatterns: string[] = [];
  let hasDynamicResourceAccess = false;

  for (const ce of classEntries) {
    const strings = extractUtf8Constants(ce.data);
    for (const s of strings) {
      codeStrings.add(s);
      if (s.includes('/') || s.includes('.')) {
        codePatterns.push(s);
      }
      for (const api of RESOURCE_APIS) {
        if (s.includes(api)) {
          hasDynamicResourceAccess = true;
        }
      }
    }
  }

  // Also include descriptor properties as referenced strings
  if (descriptor) {
    if (descriptor.name) codeStrings.add(descriptor.name);
    for (const cmd of descriptor.commands) codeStrings.add(cmd);
    for (const perm of descriptor.permissions) codeStrings.add(perm);
  }

  const shrinkDispositions: ResourceDisposition[] = [];
  const encryptDispositions: ResourceEncryptionDisposition[] = [];

  for (const re of resourceEntries) {
    const path = re.path;
    const size = re.data.length;
    const lower = path.toLowerCase();
    const basename = path.split('/').pop() ?? path;

    // 1. Framework Metadata Check
    const isMeta =
      FRAMEWORK_METADATA_FILES.has(path) ||
      FRAMEWORK_METADATA_PREFIXES.some((p) => path.startsWith(p)) ||
      path.startsWith('META-INF/');

    if (isMeta) {
      shrinkDispositions.push({
        path,
        size,
        classification: 'FRAMEWORK_METADATA',
        action: 'retain',
        reason: 'Server metadata required by Minecraft/Paper framework',
      });
      encryptDispositions.push({
        path,
        action: 'skip',
        reason: 'Framework metadata must remain accessible to the server',
      });
      continue;
    }

    // 2. Direct Reachability Check
    const isDirectlyReferenced =
      codeStrings.has(path) ||
      codeStrings.has('/' + path) ||
      codeStrings.has(basename) ||
      codeStrings.has('/' + basename);

    // 3. Prefix / Directory / Pattern Reachability Check
    const dir = path.includes('/') ? path.substring(0, path.lastIndexOf('/')) : '';
    const isPatternReferenced =
      dir !== '' &&
      (codeStrings.has(dir) ||
        codeStrings.has(dir + '/') ||
        codeStrings.has('/' + dir) ||
        codeStrings.has('/' + dir + '/') ||
        codePatterns.some((p) => p.includes(dir)));

    // 4. Safe To Remove Check (leftover development files, .gitkeep, build metadata)
    const isSafeToRemoveLeftover =
      basename === '.gitkeep' ||
      basename === '.DS_Store' ||
      basename === 'Thumbs.db' ||
      (path.startsWith('META-INF/maven/') && lower.endsWith('pom.properties')) ||
      (path.indexOf('/') === -1 && (lower.endsWith('.md') || lower.endsWith('.txt') || lower === 'license'));

    let classification: ResourceClassification;
    let shrinkAction: 'remove' | 'retain';
    let shrinkReason: string;

    if (isDirectlyReferenced) {
      classification = 'REQUIRED';
      shrinkAction = 'retain';
      shrinkReason = 'Referenced directly by plugin bytecode';
    } else if (isPatternReferenced) {
      classification = 'POTENTIALLY_USED';
      shrinkAction = 'retain';
      shrinkReason = 'Directory or pattern referenced by plugin bytecode';
    } else if (isSafeToRemoveLeftover) {
      classification = 'SAFE_TO_REMOVE';
      shrinkAction = options?.shrinkResources ? 'remove' : 'retain';
      shrinkReason = 'Unreferenced development or packaging leftover';
    } else {
      // Conservative default: if we cannot prove safe removal, KEEP IT
      classification = 'UNKNOWN';
      shrinkAction = 'retain';
      shrinkReason = 'Retained due to reachability uncertainty (conservative safety guarantee)';
    }

    shrinkDispositions.push({
      path,
      size,
      classification,
      action: shrinkAction,
      reason: shrinkReason,
    });

    // 5. Encryption Eligibility
    if (shrinkAction === 'remove') {
      encryptDispositions.push({
        path,
        action: 'skip',
        reason: 'Resource is marked for removal during shrinking',
      });
      continue;
    }

    // Safe: assets/**, private data files, internal schemas, binary data, media (excluding server YAMLs)
    const isYaml = lower.endsWith('.yml') || lower.endsWith('.yaml');

    const isEncryptableExtension =
      lower.endsWith('.json') ||
      lower.endsWith('.dat') ||
      lower.endsWith('.bin') ||
      lower.endsWith('.properties') ||
      lower.endsWith('.csv') ||
      lower.endsWith('.png') ||
      lower.endsWith('.ogg') ||
      lower.endsWith('.txt') ||
      lower.endsWith('.sql');

    const isInternalAsset =
      path.startsWith('assets/') ||
      path.startsWith('data/') ||
      path.startsWith('models/') ||
      path.startsWith('textures/');

    if (isYaml) {
      encryptDispositions.push({
        path,
        action: 'skip',
        reason: 'YAML configuration/language resource accessed by Bukkit server loader',
      });
    } else if (isInternalAsset || (isEncryptableExtension && isDirectlyReferenced)) {
      encryptDispositions.push({
        path,
        action: 'encrypt',
        reason: 'Plugin-owned internal asset with compatible access pattern',
      });
    } else if (isPatternReferenced && hasDynamicResourceAccess) {
      encryptDispositions.push({
        path,
        action: 'skip',
        reason: 'Dynamic resource lookup pattern detected without explicit constant reference',
      });
    } else {
      encryptDispositions.push({
        path,
        action: 'skip',
        reason: 'Resource retained in plaintext for maximum platform compatibility',
      });
    }
  }

  const safeToRemoveList = shrinkDispositions.filter((d) => d.classification === 'SAFE_TO_REMOVE');
  const removedList = shrinkDispositions.filter((d) => d.action === 'remove');
  const retainedUncertainList = shrinkDispositions.filter(
    (d) => d.classification === 'UNKNOWN' || d.classification === 'POTENTIALLY_USED',
  );

  const shrinking: ResourceShrinkingAnalysis = {
    resourcesAnalyzed: resourceEntries.length,
    safeToRemove: safeToRemoveList.length,
    removed: removedList.length,
    retained: resourceEntries.length - removedList.length,
    retainedUncertain: retainedUncertainList.length,
    dispositions: shrinkDispositions,
    safeToRemovePaths: safeToRemoveList.map((d) => d.path),
  };

  const encryptableList = encryptDispositions.filter((d) => d.action === 'encrypt');
  const skippedEncryptList = encryptDispositions.filter((d) => d.action === 'skip');

  const encryption: ResourceEncryptionAnalysis = {
    eligible: resourceEntries.length - shrinkDispositions.filter((d) => d.classification === 'FRAMEWORK_METADATA').length,
    encrypted: encryptableList.length,
    skipped: skippedEncryptList.length,
    dispositions: encryptDispositions,
    encryptablePaths: encryptableList.map((d) => d.path),
  };

  return { shrinking, encryption };
}
