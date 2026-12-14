/** Minecraft plugin analysis model. */

export type PluginPlatform = 'bukkit' | 'spigot' | 'paper' | 'purpur' | 'unknown';

/** A jar entry handed to the analyzer (already read into memory). */
export interface JarEntry {
  /** Forward-slash path inside the jar, e.g. "plugin.yml" or "com/x/Foo.class". */
  path: string;
  data: Buffer;
}

/** Parsed plugin descriptor (from plugin.yml or paper-plugin.yml). */
export interface PluginDescriptor {
  source: 'plugin.yml' | 'paper-plugin.yml';
  /** True when loaded from a Paper-style bootstrap descriptor. */
  paperPlugin: boolean;
  name: string | null;
  version: string | null;
  /** Fully-qualified main class (JavaPlugin subclass / bootstrapper). */
  main: string | null;
  /** Paper bootstrap/loader classes (paper-plugin.yml only). */
  bootstrapper: string | null;
  loader: string | null;
  /** Declared API version, e.g. "1.21". */
  apiVersion: string | null;
  authors: string[];
  description: string | null;
  /** Command names + aliases. */
  commands: string[];
  /** Permission node names. */
  permissions: string[];
  depend: string[];
  softDepend: string[];
  loadBefore: string[];
  /** Raw libraries block (Paper can download these at runtime). */
  libraries: string[];
}

export type DetectedApi =
  | 'bukkit'
  | 'spigot'
  | 'paper'
  | 'adventure'
  | 'brigadier'
  | 'bungee-chat'
  | 'netminecraft';

export type ReflectionKind =
  | 'Class.forName'
  | 'getDeclaredMethod'
  | 'getMethod'
  | 'getDeclaredField'
  | 'getField'
  | 'getDeclaredConstructor'
  | 'MethodHandles'
  | 'ServiceLoader';

export interface ReflectionUse {
  /** Class the reflective call was found in (dotted). */
  inClass: string;
  kind: ReflectionKind;
}

/** What the planner decided to do with a class, and why (§26 exclusion report). */
export interface ClassDisposition {
  /** Dotted class name. */
  className: string;
  action: 'keep' | 'keep-name' | 'protect';
  reason: string;
}

export interface CompatibilityWarning {
  code: string;
  severity: 'info' | 'warning' | 'error';
  message: string;
  suggestion?: string;
}

export type VmMethodClassification =
  | 'MINECRAFT_API_BOUNDARY'
  | 'INTERNAL_IMPLEMENTATION'
  | 'REFLECTION_SENSITIVE'
  | 'DYNAMIC'
  | 'DEPENDENCY_SENSITIVE'
  | 'SERIALIZATION_SENSITIVE'
  | 'VM_SAFE'
  | 'VM_UNSAFE'
  | 'UNKNOWN';

export type VmCandidateMode = 'conservative' | 'balanced' | 'aggressive';

export type VmMethodDecision = 'VIRTUALIZE' | 'RESTRICTED' | 'SKIP' | 'FALLBACK';

export interface VmMethodAnalysis {
  owner: string; // e.g. "com.example.plugin.util.Noise"
  name: string; // e.g. "calculate"
  descriptor: string; // e.g. "(II)I"
  accessFlags: number;
  classifications: VmMethodClassification[];
  decision: VmMethodDecision;
  score: number; // 0..100
  reason: string;
  category: string;
  isStatic: boolean;
  isIntFamily: boolean;
  hasExceptionHandlers: boolean;
  hasMethodCalls: boolean;
  hasFieldAccess: boolean;
  hasReflection: boolean;
  hasInvokedynamic: boolean;
  hasLoops: boolean;
  instructionCount: number;
  unsupportedOpcodeCount: number;
}

export interface PolymorphicVmAnalysis {
  mode: VmCandidateMode;
  methodsAnalyzed: number;
  vmCompatible: number;
  restricted: number;
  unsafe: number;
  selected: number;
  virtualized?: number;
  fallback?: number;
  coveragePct: number;
  reasons: Record<string, number>;
  categories: Record<string, number>;
  methods: VmMethodAnalysis[];
  selectedSelectors: string[]; // ["com.example.plugin.util.Noise#calculate", ...]
  hasCompatibleMethods: boolean;
  userDecisionRequired: boolean;
  summary: string;
}

export interface MinecraftAnalysis {
  isPlugin: boolean;
  platform: PluginPlatform;
  descriptor: PluginDescriptor | null;
  /** Highest classfile major version seen (52 = Java 8, 61 = Java 17, 65 = Java 21). */
  classMajorVersion: number | null;
  /** Human Java version, e.g. "21". */
  javaVersion: string | null;
  /** Inferred or declared target Minecraft version, e.g. "1.21" or "1.20". */
  detectedMinecraftVersion?: string | null;
  classCount: number;
  detectedApis: DetectedApi[];
  reflection: ReflectionUse[];
  /** Classes declaring @EventHandler methods (dotted). */
  eventHandlerClasses: string[];
  /** Classes implementing ConfigurationSerializable (dotted). */
  configSerializableClasses: string[];
  /** API/library classes bundled (shaded) into the jar (dotted prefixes). */
  bundledApiPackages: string[];
  /** Relocated/shaded third-party library packages detected by fingerprinting (dotted prefixes). */
  shadedLibraryPackages: string[];
  /** Per-class keep/protect decisions with reasons (drives the exclusion report). */
  dispositions: ClassDisposition[];
  /** Generated, compatibility-aware ProGuard/R8 keep rules. */
  keepRules: string[];
  /** Polymorphic VM compatibility scan results (when bytecode methods are analyzed). */
  vmAnalysis?: PolymorphicVmAnalysis;
  /** Resource shrinking reachability analysis. */
  resourceShrinking?: ResourceShrinkingAnalysis;
  /** Resource / asset encryption compatibility analysis. */
  resourceEncryption?: ResourceEncryptionAnalysis;
  /** Runtime integrity protection plan. */
  integrityPlan?: IntegrityPlan;
  /** Build diversification plan and seed. */
  diversificationPlan?: DiversificationPlan;
  /** Master unified protection plan for all 4 layers. */
  protectionPlan?: ProtectionPlan;
  warnings: CompatibilityWarning[];
  notes: string[];
}

export type ResourceClassification =
  | 'SAFE_TO_REMOVE'
  | 'POTENTIALLY_USED'
  | 'REQUIRED'
  | 'FRAMEWORK_METADATA'
  | 'UNKNOWN';

export interface ResourceDisposition {
  path: string;
  size: number;
  classification: ResourceClassification;
  action: 'remove' | 'retain';
  reason: string;
}

export interface ResourceShrinkingAnalysis {
  resourcesAnalyzed: number;
  safeToRemove: number;
  removed: number;
  retained: number;
  retainedUncertain: number;
  dispositions: ResourceDisposition[];
  safeToRemovePaths: string[];
}

export interface ResourceEncryptionDisposition {
  path: string;
  action: 'encrypt' | 'skip';
  reason: string;
}

export interface ResourceEncryptionAnalysis {
  eligible: number;
  encrypted: number;
  skipped: number;
  dispositions: ResourceEncryptionDisposition[];
  encryptablePaths: string[];
}

export interface IntegrityPlan {
  componentsAnalyzed: number;
  protectedComponents: string[];
  criticalClasses: string[];
  algorithm: 'SHA-256';
  signatureType: 'Ed25519';
  enabled: boolean;
}

export interface DiversificationPlan {
  seed: string;
  componentsDiversified: number;
  skippedForCompatibility: number;
  vmDiversified: boolean;
  cfgDiversified: boolean;
  stringsDiversified: boolean;
  dictionaryDiversified: boolean;
  reasons: Record<string, number>;
}

export type TransformationCompatibility = 'SAFE' | 'RESTRICTED' | 'UNSAFE';

export interface TransformationPlanEntry {
  layer: string;
  eligible: boolean;
  compatibility: TransformationCompatibility;
  selected: boolean;
  applied: boolean;
  validated: boolean;
  fallbackStrategy: string;
  exclusionReason?: string;
}

export interface ProtectionPlan {
  planId: string;
  target: string;
  seed: string;
  layers: {
    resourceShrinking: TransformationPlanEntry;
    resourceEncryption: TransformationPlanEntry;
    integrity: TransformationPlanEntry;
    diversification: TransformationPlanEntry;
    virtualization: TransformationPlanEntry;
    controlFlow: TransformationPlanEntry;
    stringEncryption: TransformationPlanEntry;
  };
  resourceShrinking: ResourceShrinkingAnalysis;
  resourceEncryption: ResourceEncryptionAnalysis;
  integrity: IntegrityPlan;
  diversification: DiversificationPlan;
  vmAnalysis?: PolymorphicVmAnalysis;
}

export const JAVA_MAJOR_TO_VERSION: Record<number, string> = {
  45: '1.1',
  46: '1.2',
  47: '1.3',
  48: '1.4',
  49: '5',
  50: '6',
  51: '7',
  52: '8',
  53: '9',
  54: '10',
  55: '11',
  56: '12',
  57: '13',
  58: '14',
  59: '15',
  60: '16',
  61: '17',
  62: '18',
  63: '19',
  64: '20',
  65: '21',
  66: '22',
  67: '23',
  68: '24',
  69: '25',
  70: '26',
};

export function javaVersionFromMajor(major: number): string {
  if (major in JAVA_MAJOR_TO_VERSION) return JAVA_MAJOR_TO_VERSION[major]!;
  if (major >= 49) return String(major - 44);
  return 'unknown';
}

