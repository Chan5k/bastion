import type { DetectedApi, ReflectionKind } from './types.js';

/** Dotted class name from a jar entry path (`a/b/C.class` → `a.b.C`). */
export function classNameFromPath(path: string): string {
  return path.replace(/\.class$/, '').replace(/\//g, '.');
}

/** Java classfile major version = bytes 6..7 (big-endian), after CAFEBABE + minor. */
export function classMajorVersion(data: Buffer): number | null {
  if (data.length < 8) return null;
  if (data.readUInt32BE(0) !== 0xcafebabe) return null;
  return data.readUInt16BE(6);
}

// Constant-pool UTF8 markers we look for. These are heuristics over the raw
// bytes (the same approach the worker uses for entry-point detection): a match
// only ever makes us MORE conservative (keep more), never less — which is the
// safe direction for "never break the plugin".
const REFLECTION_MARKERS: Array<[string, ReflectionKind]> = [
  ['forName', 'Class.forName'],
  ['getDeclaredMethod', 'getDeclaredMethod'],
  ['getMethod', 'getMethod'],
  ['getDeclaredField', 'getDeclaredField'],
  ['getField', 'getField'],
  ['getDeclaredConstructor', 'getDeclaredConstructor'],
  ['java/lang/invoke/MethodHandles', 'MethodHandles'],
  ['java/util/ServiceLoader', 'ServiceLoader'],
];

const API_MARKERS: Array<[string, DetectedApi]> = [
  ['org/bukkit/', 'bukkit'],
  ['org/spigotmc/', 'spigot'],
  ['io/papermc/paper/', 'paper'],
  ['com/destroystokyo/paper/', 'paper'],
  ['net/kyori/adventure/', 'adventure'],
  ['com/mojang/brigadier/', 'brigadier'],
  ['net/md_5/bungee/', 'bungee-chat'],
  ['net/minecraft/', 'netminecraft'],
];

export interface ClassScan {
  className: string;
  major: number | null;
  apis: DetectedApi[];
  reflection: ReflectionKind[];
  eventHandler: boolean;
  configSerializable: boolean;
  nmsVersion?: string | null;
}

export function scanClass(path: string, data: Buffer): ClassScan {
  const s = data.toString('latin1');
  const apis = new Set<DetectedApi>();
  for (const [marker, api] of API_MARKERS) if (s.includes(marker)) apis.add(api);
  const reflection = new Set<ReflectionKind>();
  for (const [marker, kind] of REFLECTION_MARKERS) if (s.includes(marker)) reflection.add(kind);
  const nmsMatch = /v1_(\d+)_R\d+/.exec(s);
  const nmsVersion = nmsMatch ? `1.${nmsMatch[1]}` : null;
  return {
    className: classNameFromPath(path),
    major: classMajorVersion(data),
    apis: [...apis],
    reflection: [...reflection],
    eventHandler: s.includes('org/bukkit/event/EventHandler'),
    configSerializable:
      s.includes('org/bukkit/configuration/serialization/ConfigurationSerializable') ||
      s.includes('org/bukkit/configuration/serialization/SerializableAs'),
    nmsVersion,
  };
}

/**
 * Extract all UTF8 constants from a classfile's constant pool. Used to resolve
 * reflection targets (e.g. `Class.forName("com.x.Impl")`) so we can keep exactly
 * the referenced class instead of over-keeping. Returns [] for malformed input.
 */
export function extractUtf8Constants(data: Buffer): string[] {
  if (data.length < 10 || data.readUInt32BE(0) !== 0xcafebabe) return [];
  const count = data.readUInt16BE(8); // constant_pool_count
  const out: string[] = [];
  let off = 10;
  try {
    for (let i = 1; i < count; i++) {
      const tag = data.readUInt8(off);
      off += 1;
      switch (tag) {
        case 1: {
          // Utf8: u2 length + bytes (modified UTF-8; ASCII-safe for our purposes).
          const len = data.readUInt16BE(off);
          off += 2;
          out.push(data.toString('utf8', off, off + len));
          off += len;
          break;
        }
        case 5: // Long
        case 6: // Double — occupy two constant-pool slots
          off += 8;
          i += 1;
          break;
        case 7: // Class
        case 8: // String
        case 16: // MethodType
        case 19: // Module
        case 20: // Package
          off += 2;
          break;
        case 15: // MethodHandle
          off += 3;
          break;
        case 3: // Integer
        case 4: // Float
        case 9: // Fieldref
        case 10: // Methodref
        case 11: // InterfaceMethodref
        case 12: // NameAndType
        case 17: // Dynamic
        case 18: // InvokeDynamic
          off += 4;
          break;
        default:
          return out; // unknown tag — stop, return what we have
      }
    }
  } catch {
    /* truncated — return what we parsed */
  }
  return out;
}

/**
 * Parse a class's declared superclass + interfaces (internal names, slash form).
 * Used to find "boundary" classes that override server/plugin-API methods, whose
 * names R8 would otherwise rename/strip (it can't see the API on its classpath).
 * Returns empty refs for malformed input.
 */
export function parseClassStructure(data: Buffer): { superName: string | null; interfaces: string[] } {
  const empty = { superName: null as string | null, interfaces: [] as string[] };
  if (data.length < 10 || data.readUInt32BE(0) !== 0xcafebabe) return empty;
  const count = data.readUInt16BE(8);
  const utf8 = new Map<number, string>();
  const classNameIdx = new Map<number, number>(); // Class const index → name (Utf8) index
  let off = 10;
  try {
    for (let i = 1; i < count; i++) {
      const tag = data.readUInt8(off);
      off += 1;
      switch (tag) {
        case 1: {
          const len = data.readUInt16BE(off);
          off += 2;
          utf8.set(i, data.toString('utf8', off, off + len));
          off += len;
          break;
        }
        case 7: // Class → name index
          classNameIdx.set(i, data.readUInt16BE(off));
          off += 2;
          break;
        case 8: // String
        case 16: // MethodType
        case 19: // Module
        case 20: // Package
          off += 2;
          break;
        case 15: // MethodHandle
          off += 3;
          break;
        case 5: // Long
        case 6: // Double
          off += 8;
          i += 1;
          break;
        case 3:
        case 4:
        case 9:
        case 10:
        case 11:
        case 12:
        case 17:
        case 18:
          off += 4;
          break;
        default:
          return empty;
      }
    }
    const resolve = (classIdx: number): string | null => {
      const ni = classNameIdx.get(classIdx);
      return ni != null ? (utf8.get(ni) ?? null) : null;
    };
    off += 2; // access_flags
    off += 2; // this_class
    const superName = resolve(data.readUInt16BE(off));
    off += 2;
    const ifaceCount = data.readUInt16BE(off);
    off += 2;
    const interfaces: string[] = [];
    for (let i = 0; i < ifaceCount; i++) {
      const n = resolve(data.readUInt16BE(off));
      off += 2;
      if (n) interfaces.push(n);
    }
    return { superName, interfaces };
  } catch {
    return empty;
  }
}

/**
 * Collect the internal names (slash form) of every class used as a **class
 * literal** (`Foo.class`) anywhere in a classfile's method bodies — i.e. `ldc` /
 * `ldc_w` whose operand is a CONSTANT_Class.
 *
 * A class literal is the standard entry point for reflection: frameworks take a
 * `Class<?>` and call `getDeclaredConstructors()[0]` / `getDeclaredFields()` on
 * it. R8 cannot follow that indirect flow, so it shrinks such a class down to an
 * empty `abstract` shell — and the reflective `getDeclaredConstructors()[0]`
 * then throws ArrayIndexOutOfBounds at runtime. We surface these targets so the
 * planner can keep their constructors + fields.
 *
 * The scan is intentionally over-approximating within each Code array (it does
 * not fully decode instruction lengths), which only ever keeps MORE members —
 * never fewer — so it is fail-safe. Returns [] for malformed input.
 */
export function extractClassLiteralTargets(data: Buffer): string[] {
  if (data.length < 10 || data.readUInt32BE(0) !== 0xcafebabe) return [];
  const count = data.readUInt16BE(8);
  const utf8 = new Map<number, string>();
  const classNameIdx = new Map<number, number>(); // Class const index → name (Utf8) index
  let off = 10;
  try {
    for (let i = 1; i < count; i++) {
      const tag = data.readUInt8(off);
      off += 1;
      switch (tag) {
        case 1: {
          const len = data.readUInt16BE(off);
          off += 2;
          utf8.set(i, data.toString('utf8', off, off + len));
          off += len;
          break;
        }
        case 7: // Class → name index
          classNameIdx.set(i, data.readUInt16BE(off));
          off += 2;
          break;
        case 8: // String
        case 16: // MethodType
        case 19: // Module
        case 20: // Package
          off += 2;
          break;
        case 15: // MethodHandle
          off += 3;
          break;
        case 5: // Long
        case 6: // Double
          off += 8;
          i += 1;
          break;
        case 3:
        case 4:
        case 9:
        case 10:
        case 11:
        case 12:
        case 17:
        case 18:
          off += 4;
          break;
        default:
          return [];
      }
    }
    const nameOf = (classIdx: number): string | null => {
      const ni = classNameIdx.get(classIdx);
      const n = ni != null ? utf8.get(ni) : undefined;
      // Ignore array-type class literals (e.g. "[Lcom/foo/Bar;"): reflection
      // templates are always plain object types.
      return n && !n.startsWith('[') ? n : null;
    };
    // Locate the "Code" attribute-name index so we scan only real bytecode.
    let codeAttrNameIdx = -1;
    for (const [idx, s] of utf8) if (s === 'Code') { codeAttrNameIdx = idx; break; }
    if (codeAttrNameIdx < 0) return [];

    off += 2; // access_flags
    off += 2; // this_class
    off += 2; // super_class
    const ifaceCount = data.readUInt16BE(off);
    off += 2 + 2 * ifaceCount;

    const targets = new Set<string>();
    const skipAttributes = (): void => {
      const attrCount = data.readUInt16BE(off);
      off += 2;
      for (let a = 0; a < attrCount; a++) {
        off += 2; // attribute_name_index
        const alen = data.readUInt32BE(off);
        off += 4 + alen;
      }
    };
    const scanCodeAttributes = (): void => {
      const attrCount = data.readUInt16BE(off);
      off += 2;
      for (let a = 0; a < attrCount; a++) {
        const nameIdx = data.readUInt16BE(off);
        off += 2;
        const alen = data.readUInt32BE(off);
        off += 4;
        const end = off + alen;
        if (nameIdx === codeAttrNameIdx && alen >= 8) {
          const codeLen = data.readUInt32BE(off + 4);
          const codeStart = off + 8;
          const codeEnd = Math.min(codeStart + codeLen, end);
          for (let k = codeStart; k < codeEnd; k++) {
            const op = data[k];
            if (op === 0x12 && k + 1 < codeEnd) {
              const t = nameOf(data.readUInt8(k + 1));
              if (t) targets.add(t);
            } else if (op === 0x13 && k + 2 < codeEnd) {
              const t = nameOf(data.readUInt16BE(k + 1));
              if (t) targets.add(t);
            }
          }
        }
        off = end;
      }
    };
    // fields[]
    const fieldCount = data.readUInt16BE(off);
    off += 2;
    for (let f = 0; f < fieldCount; f++) {
      off += 6; // access_flags, name_index, descriptor_index
      skipAttributes();
    }
    // methods[]
    const methodCount = data.readUInt16BE(off);
    off += 2;
    for (let m = 0; m < methodCount; m++) {
      off += 6; // access_flags, name_index, descriptor_index
      scanCodeAttributes();
    }
    return [...targets];
  } catch {
    return [...new Set<string>()];
  }
}

/** True for entry paths that are real, scannable plugin classes. */
export function isScannableClass(path: string): boolean {
  if (!path.endsWith('.class')) return false;
  if (path === 'module-info.class' || path.endsWith('/module-info.class')) return false;
  if (path.startsWith('META-INF/')) return false; // multi-release stubs, signatures
  return true;
}

// ---------------------------------------------------------------------------
// Shaded / relocated library detection via constant-pool fingerprinting
// ---------------------------------------------------------------------------

/**
 * Well-known library class name suffixes (after the last `/`). When multiple
 * fingerprints for the same library appear under a common package prefix, that
 * prefix is very likely a relocated/shaded copy of the library.
 *
 * Each entry: [library id, array of characteristic simple class names or
 * partial internal-name suffixes that appear in the library's constant pool].
 * We require at least `minHits` distinct fingerprint hits within a package
 * subtree to declare a match (avoids false positives from a single class name
 * collision like `Builder`).
 */
interface LibraryFingerprint {
  id: string;
  /** Class-name simple names (last segment after `/`) that are characteristic. */
  classNames: string[];
  /** Minimum distinct hits within a package subtree to count as a match. */
  minHits: number;
}

const LIBRARY_FINGERPRINTS: LibraryFingerprint[] = [
  {
    id: 'gson',
    classNames: [
      'Gson', 'GsonBuilder', 'JsonElement', 'JsonObject', 'JsonArray',
      'JsonParser', 'JsonReader', 'JsonWriter', 'TypeAdapter', 'TypeToken',
      'JsonSerializationContext', 'JsonDeserializationContext',
    ],
    minHits: 3,
  },
  {
    id: 'adventure',
    classNames: [
      'Component', 'ComponentSerializer', 'GsonComponentSerializer',
      'MiniMessage', 'TextComponent', 'Audience', 'Key', 'Style',
      'TextColor', 'NamedTextColor', 'TranslatableComponent',
    ],
    minHits: 3,
  },
  {
    id: 'caffeine',
    classNames: ['Caffeine', 'Cache', 'LoadingCache', 'AsyncCache', 'CacheLoader'],
    minHits: 2,
  },
  {
    id: 'guava',
    classNames: [
      'ImmutableList', 'ImmutableMap', 'ImmutableSet', 'Preconditions',
      'MoreExecutors', 'ListenableFuture', 'Futures', 'Suppliers',
    ],
    minHits: 3,
  },
  {
    id: 'configurate',
    classNames: ['ConfigurationNode', 'ConfigurationOptions', 'ObjectMapper', 'TypeSerializer'],
    minHits: 2,
  },
  {
    id: 'cloud',
    classNames: ['CommandManager', 'CommandContext', 'CommandArgument', 'CommandSender', 'CommandTree'],
    minHits: 2,
  },
  {
    id: 'hikari',
    classNames: ['HikariConfig', 'HikariDataSource', 'HikariPool'],
    minHits: 2,
  },
  {
    id: 'jackson',
    classNames: ['ObjectMapper', 'JsonNode', 'JsonParser', 'JsonGenerator', 'JsonFactory'],
    minHits: 3,
  },
  {
    id: 'snakeyaml',
    classNames: ['Yaml', 'DumperOptions', 'Representer', 'Constructor', 'LoaderOptions'],
    minHits: 2,
  },
];

/**
 * Detect relocated/shaded library packages by fingerprinting class names.
 *
 * For each class entry, we check whether its simple class name matches a known
 * library fingerprint. We accumulate hits per package prefix. When a package
 * prefix has enough hits for a library, we report it as a shaded package.
 *
 * The function returns a map: package prefix (dotted) → library id.
 *
 * @param classEntries All scannable class entries in the jar.
 * @param alreadyKeptPrefixes Package prefixes already handled (e.g. canonical API keeps).
 */
export function detectShadedPackages(
  classEntries: Array<{ path: string }>,
  alreadyKeptPrefixes: Set<string>,
): Map<string, string> {
  // Build a map of simple class name → which library fingerprints it belongs to.
  const nameToLibs = new Map<string, string[]>();
  for (const fp of LIBRARY_FINGERPRINTS) {
    for (const cn of fp.classNames) {
      const existing = nameToLibs.get(cn) ?? [];
      existing.push(fp.id);
      nameToLibs.set(cn, existing);
    }
  }

  // Group classes by package and track fingerprint hits.
  // packagePrefix → libId → Set<matched class name>
  const hitsByPackage = new Map<string, Map<string, Set<string>>>();

  for (const e of classEntries) {
    const dottedClass = e.path.replace(/\.class$/, '').replace(/\//g, '.');
    const lastDot = dottedClass.lastIndexOf('.');
    if (lastDot < 0) continue; // default package, skip
    const simpleName = dottedClass.slice(lastDot + 1);
    const pkg = dottedClass.slice(0, lastDot);

    // Skip classes in packages already kept by canonical API matching.
    let alreadyKept = false;
    for (const prefix of alreadyKeptPrefixes) {
      if (pkg.startsWith(prefix + '.') || pkg === prefix) {
        alreadyKept = true;
        break;
      }
    }
    if (alreadyKept) continue;

    const libs = nameToLibs.get(simpleName);
    if (!libs) continue;

    for (const libId of libs) {
      let libHits = hitsByPackage.get(pkg);
      if (!libHits) {
        libHits = new Map();
        hitsByPackage.set(pkg, libHits);
      }
      let hits = libHits.get(libId);
      if (!hits) {
        hits = new Set();
        libHits.set(libId, hits);
      }
      hits.add(simpleName);
    }
  }

  // Now, for each library, find the shortest common package prefix that has
  // enough distinct hits across its sub-packages. This handles libraries whose
  // classes span multiple sub-packages (e.g. gson/stream, gson/reflect).
  //
  // Strategy: collect all packages that have any hit for a library, then group
  // them by common ancestor prefix, and check if the aggregate hits ≥ minHits.

  // libId → Map<packagePrefix, Set<simpleName>>
  const libAggregated = new Map<string, Map<string, Set<string>>>();
  for (const [pkg, libHits] of hitsByPackage) {
    for (const [libId, names] of libHits) {
      let agg = libAggregated.get(libId);
      if (!agg) {
        agg = new Map();
        libAggregated.set(libId, agg);
      }
      let existing = agg.get(pkg);
      if (!existing) {
        existing = new Set();
        agg.set(pkg, existing);
      }
      for (const n of names) existing.add(n);
    }
  }

  const result = new Map<string, string>();

  for (const fp of LIBRARY_FINGERPRINTS) {
    const agg = libAggregated.get(fp.id);
    if (!agg) continue;

    // Collect all packages with hits for this library.
    const packages = [...agg.keys()].sort();
    if (packages.length === 0) continue;

    // Find the library root: compute the longest common prefix among all
    // packages that have direct fingerprint hits. This correctly identifies
    // e.g. "com.artyfw.aura.climate.libs.gson" from hits in sub-packages
    // like "com.artyfw.aura.climate.libs.gson" and
    // "com.artyfw.aura.climate.libs.gson.stream".
    //
    // First check if aggregated hits across all packages reach minHits.
    const allNames = new Set<string>();
    for (const names of agg.values()) {
      for (const n of names) allNames.add(n);
    }
    if (allNames.size < fp.minHits) continue;

    // Compute longest common prefix of the package names that have hits.
    const parts0 = packages[0]!.split('.');
    let commonLen = parts0.length;
    for (let i = 1; i < packages.length; i++) {
      const partsI = packages[i]!.split('.');
      commonLen = Math.min(commonLen, partsI.length);
      for (let j = 0; j < commonLen; j++) {
        if (parts0[j] !== partsI[j]) {
          commonLen = j;
          break;
        }
      }
    }
    // The common prefix must be at least 3 segments (e.g. com.foo.bar).
    const bestPrefix = commonLen >= 3 ? parts0.slice(0, commonLen).join('.') : (commonLen > 0 ? parts0.slice(0, commonLen).join('.') : null);

    if (bestPrefix && bestPrefix.split('.').length >= 3) {
      // Don't keep if it's already covered by a canonical API keep.
      let covered = false;
      for (const kept of alreadyKeptPrefixes) {
        if (bestPrefix.startsWith(kept + '.') || bestPrefix === kept) {
          covered = true;
          break;
        }
      }
      if (!covered) {
        result.set(bestPrefix, fp.id);
      }
    }
  }

  return result;
}

