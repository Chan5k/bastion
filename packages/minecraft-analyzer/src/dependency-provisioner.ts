import { existsSync, createWriteStream } from 'node:fs';
import { mkdir, readdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import archiver from 'archiver';
import { Open } from 'unzipper';
import { parsePluginYml } from './parse.js';

export interface DependencyProvisionOptions {
  /** Directory to cache downloaded and generated dependency jars. Defaults to 'tools/minecraft/dependencies'. */
  cacheDir?: string;
  /** Operator-supplied plugin JARs, matched by descriptor name, not filename. */
  localPluginDir?: string;
  /** Timeout for individual downloads in ms. Defaults to 45,000. */
  downloadTimeoutMs?: number;
  /** Optional logger. */
  log?: (msg: string) => void | Promise<void>;
  /** Test/development only: synthesize a dependency when no real artifact can be resolved. */
  allowSyntheticMocks?: boolean;
}

/** Only explicitly supplied optional dependencies are used; no optional downloads. */
export async function findLocalPluginDependency(depName: string,
  options?: DependencyProvisionOptions): Promise<string | undefined> {
  const folder = options?.localPluginDir ?? process.env.BASTION_MC_DEPENDENCY_DIR;
  if (!folder) return undefined;
  const directory = resolve(folder);
  const matches: string[] = [];
  for (const file of await readdir(directory, { withFileTypes: true })) {
    if (!file.isFile() || !file.name.toLowerCase().endsWith('.jar')) continue;
    const path = join(directory, file.name);
    const zip = await Open.file(path);
    const descriptor = zip.files.find((entry) => entry.path === 'paper-plugin.yml') ??
      zip.files.find((entry) => entry.path === 'plugin.yml');
    if (!descriptor || descriptor.uncompressedSize > 524288) {
      throw new Error(`Local dependency '${file.name}' has no valid bounded plugin descriptor.`);
    }
    const parsed = parsePluginYml((await descriptor.buffer()).toString('utf8'),
      descriptor.path as 'plugin.yml' | 'paper-plugin.yml');
    const mainEntry = parsed?.main ? `${parsed.main.replaceAll('.', '/')}.class` : '';
    if (!parsed?.name || !parsed.main || !zip.files.some((entry) => entry.path === mainEntry)) {
      throw new Error(`Local dependency '${file.name}' is not a loadable plugin JAR.`);
    }
    if (parsed.name.toLowerCase() !== depName.toLowerCase()) continue;
    if (parsed.main.startsWith('org.bastion.mock.') || zip.files.some((entry) => entry.path === 'META-INF/bastion.synthetic-dependency')) {
      throw new Error(`Local dependency '${depName}' is a synthetic mock; supply the real plugin JAR.`);
    }
    matches.push(path);
  }
  if (matches.length > 1) throw new Error(`Multiple local JARs provide '${depName}'; keep one dependency version in ${directory}.`);
  if (matches[0]) await options?.log?.(`Using supplied plugin dependency '${depName}' from ${matches[0]}.`);
  return matches[0];
}

/**
 * Curated list of direct download URLs for the most popular Minecraft server plugins.
 * Keyed by lowercase sanitized name.
 */
const CURATED_DEPENDENCIES: Record<string, string> = {
  vault: 'https://github.com/MilkBowl/Vault/releases/download/1.7.3/Vault.jar',
  protocollib: 'https://github.com/dmulloy2/ProtocolLib/releases/latest/download/ProtocolLib.jar',
  placeholderapi:
    'https://github.com/PlaceholderAPI/PlaceholderAPI/releases/latest/download/PlaceholderAPI.jar',
  luckperms: 'https://download.luckperms.net/1577/bukkit/loader/LuckPerms-Bukkit-5.5.71.jar',
  essentials: 'https://github.com/EssentialsX/Essentials/releases/latest/download/EssentialsX.jar',
  essentialsx: 'https://github.com/EssentialsX/Essentials/releases/latest/download/EssentialsX.jar',
  viaversion: 'https://github.com/ViaVersion/ViaVersion/releases/latest/download/ViaVersion.jar',
  viabackwards:
    'https://github.com/ViaVersion/ViaBackwards/releases/latest/download/ViaBackwards.jar',
  decentholograms:
    'https://github.com/DecentSoftware-eu/DecentHolograms/releases/latest/download/DecentHolograms.jar',
  multiverse:
    'https://github.com/Multiverse/Multiverse-Core/releases/latest/download/multiverse-core.jar',
  'multiverse-core':
    'https://github.com/Multiverse/Multiverse-Core/releases/latest/download/multiverse-core.jar',
};

/**
 * Build a minimal valid Java 8 .class file that extends org.bukkit.plugin.java.JavaPlugin.
 * Synthesized in pure TypeScript without requiring a Java compiler.
 */
export function buildMockPluginClassBytes(className: string): Buffer {
  // Constant Pool items:
  // 1: Utf8 className
  // 2: Class #1
  // 3: Utf8 org/bukkit/plugin/java/JavaPlugin
  // 4: Class #3
  // 5: Utf8 <init>
  // 6: Utf8 ()V
  // 7: Utf8 Code
  // 8: NameAndType #5:#6
  // 9: Methodref #4.#8
  const utf8 = (s: string) => {
    const b = Buffer.from(s, 'utf8');
    const header = Buffer.alloc(3);
    header.writeUInt8(1, 0); // tag CONSTANT_Utf8
    header.writeUInt16BE(b.length, 1);
    return Buffer.concat([header, b]);
  };
  const classRef = (nameIdx: number) => {
    const buf = Buffer.alloc(3);
    buf.writeUInt8(7, 0); // tag CONSTANT_Class
    buf.writeUInt16BE(nameIdx, 1);
    return buf;
  };
  const nameAndType = (nameIdx: number, descIdx: number) => {
    const buf = Buffer.alloc(5);
    buf.writeUInt8(12, 0); // tag CONSTANT_NameAndType
    buf.writeUInt16BE(nameIdx, 1);
    buf.writeUInt16BE(descIdx, 3);
    return buf;
  };
  const methodRef = (classIdx: number, ntIdx: number) => {
    const buf = Buffer.alloc(5);
    buf.writeUInt8(10, 0); // tag CONSTANT_Methodref
    buf.writeUInt16BE(classIdx, 1);
    buf.writeUInt16BE(ntIdx, 3);
    return buf;
  };

  const cp = [
    Buffer.alloc(0), // 0 unused
    utf8(className), // 1
    classRef(1), // 2
    utf8('org/bukkit/plugin/java/JavaPlugin'), // 3
    classRef(3), // 4
    utf8('<init>'), // 5
    utf8('()V'), // 6
    utf8('Code'), // 7
    nameAndType(5, 6), // 8
    methodRef(4, 8), // 9
  ];

  const header = Buffer.alloc(10);
  header.writeUInt32BE(0xcafebabe, 0);
  header.writeUInt16BE(0, 4); // minor
  header.writeUInt16BE(52, 6); // major Java 8 (compatible with Java 8 through 25+)
  header.writeUInt16BE(cp.length, 8); // cp count

  const cpBuf = Buffer.concat(cp.slice(1));

  const classInfo = Buffer.alloc(8);
  classInfo.writeUInt16BE(0x0021, 0); // ACC_PUBLIC | ACC_SUPER
  classInfo.writeUInt16BE(2, 2); // this_class #2
  classInfo.writeUInt16BE(4, 4); // super_class #4
  classInfo.writeUInt16BE(0, 6); // interfaces_count 0

  const fieldsCount = Buffer.alloc(2);
  fieldsCount.writeUInt16BE(0, 0);

  // Method <init>
  const methodHeader = Buffer.alloc(8);
  methodHeader.writeUInt16BE(1, 0); // methods_count 1
  methodHeader.writeUInt16BE(0x0001, 2); // ACC_PUBLIC
  methodHeader.writeUInt16BE(5, 4); // name_index #5 (<init>)
  methodHeader.writeUInt16BE(6, 6); // descriptor_index #6 (()V)

  // Code attribute
  // aload_0 (0x2A), invokespecial #9 (0xB7 0x00 0x09), return (0xB1)
  const code = Buffer.from([0x2a, 0xb7, 0x00, 0x09, 0xb1]);
  const codeAttr = Buffer.alloc(16);
  codeAttr.writeUInt16BE(1, 0); // attributes_count 1
  codeAttr.writeUInt16BE(7, 2); // attribute_name_index #7 (Code)
  codeAttr.writeUInt32BE(12 + code.length, 4); // attribute_length
  codeAttr.writeUInt16BE(1, 8); // max_stack
  codeAttr.writeUInt16BE(1, 10); // max_locals
  codeAttr.writeUInt32BE(code.length, 12); // code_length (ends at byte 16)

  const codeEnd = Buffer.alloc(4); // exception_table_length (0), attributes_count (0)
  const classAttributesCount = Buffer.alloc(2);
  classAttributesCount.writeUInt16BE(0, 0);

  return Buffer.concat([
    header,
    cpBuf,
    classInfo,
    fieldsCount,
    methodHeader,
    codeAttr,
    code,
    codeEnd,
    classAttributesCount,
  ]);
}

/**
 * Generate a synthetic mock Bukkit plugin JAR on the fly.
 * Satisfies Bukkit's plugin dependency graph so plugins targeting custom or offline dependencies
 * load and reach ENABLED without UnknownDependencyException.
 */
export async function generateMockPluginJar(depName: string, outputPath: string): Promise<string> {
  const cleanName = depName.replace(/[^a-zA-Z0-9_]/g, '');
  const className = `org/bastion/mock/${cleanName}MockPlugin`;
  const classBytes = buildMockPluginClassBytes(className);

  const pluginYmlContent =
    [
      `name: ${depName}`,
      `version: 1.0.0`,
      `main: ${className.replace(/\//g, '.')}`,
      `api-version: 1.13`,
      `description: Auto-generated mock dependency by Bastion Protection Engine`,
    ].join('\n') + '\n';

  await new Promise<void>((resolvePromise, rejectPromise) => {
    const output = createWriteStream(outputPath);
    const archive = archiver('zip', { zlib: { level: 9 } });

    output.on('close', () => resolvePromise());
    archive.on('error', (err) => rejectPromise(err));

    archive.pipe(output);
    archive.append(pluginYmlContent, { name: 'plugin.yml' });
    archive.append(classBytes, { name: `${className}.class` });
    archive.finalize();
  });

  return outputPath;
}

/**
 * Attempt to query Modrinth for a Minecraft plugin JAR matching the dependency name.
 */
async function tryDownloadFromModrinth(
  depName: string,
  outputPath: string,
  timeoutMs: number,
): Promise<boolean> {
  const slug = depName.toLowerCase().replace(/[^a-z0-9_\-]/g, '');
  const headers = { 'user-agent': 'Bastion-Dependency-Provisioner/1.0 (contact@bastion.security)' };

  try {
    // 1. Try project version endpoint by slug
    let res = await fetch(`https://api.modrinth.com/v2/project/${slug}/version`, {
      headers,
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!res.ok) {
      // 2. Search Modrinth if direct slug fails
      const searchRes = await fetch(
        `https://api.modrinth.com/v2/search?query=${encodeURIComponent(depName)}&facets=[["project_type:plugin"]]`,
        { headers, signal: AbortSignal.timeout(timeoutMs) },
      );
      if (searchRes.ok) {
        const searchData = (await searchRes.json()) as {
          hits?: Array<{ slug: string; project_id: string }>;
        };
        const hit = searchData.hits?.[0];
        if (hit?.slug) {
          res = await fetch(`https://api.modrinth.com/v2/project/${hit.slug}/version`, {
            headers,
            signal: AbortSignal.timeout(timeoutMs),
          });
        }
      }
    }

    if (!res.ok) return false;

    const versions = (await res.json()) as Array<{
      loaders?: string[];
      files?: Array<{ url: string; primary?: boolean; filename: string }>;
    }>;

    if (!Array.isArray(versions) || versions.length === 0) return false;

    // Filter for Bukkit / Paper / Spigot loaders if specified, else take latest
    const validVersion =
      versions.find((v) =>
        v.loaders?.some((l) =>
          ['paper', 'spigot', 'bukkit', 'purpur', 'folia'].includes(l.toLowerCase()),
        ),
      ) ?? versions[0];

    const file =
      validVersion?.files?.find((f) => f.primary && f.filename.endsWith('.jar')) ??
      validVersion?.files?.find((f) => f.filename.endsWith('.jar')) ??
      validVersion?.files?.[0];

    if (!file?.url) return false;

    const downloadRes = await fetch(file.url, {
      headers,
      redirect: 'follow',
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!downloadRes.ok) return false;

    const arrayBuffer = await downloadRes.arrayBuffer();
    await writeFile(outputPath, Buffer.from(arrayBuffer));
    return true;
  } catch {
    return false;
  }
}

/**
 * Resolve a single plugin dependency by downloading from known registries or generating a fallback mock.
 */
export async function resolvePluginDependency(
  depName: string,
  options?: DependencyProvisionOptions,
): Promise<string> {
  const log = options?.log ?? (() => {});
  const supplied = await findLocalPluginDependency(depName, options);
  if (supplied) return supplied;
  const cacheRoot = resolve(options?.cacheDir ?? 'tools/minecraft/dependencies');
  await mkdir(cacheRoot, { recursive: true });

  const safeName = depName.replace(/[^a-zA-Z0-9_\-]/g, '_');
  const cachedJar = join(cacheRoot, `${safeName}.jar`);

  // 1. Check local cache
  if (existsSync(cachedJar)) {
    if (options?.allowSyntheticMocks === false || process.env.NODE_ENV === 'production') {
      const zip = await Open.file(cachedJar);
      const descriptor = zip.files.find((entry) => entry.path === 'paper-plugin.yml') ??
        zip.files.find((entry) => entry.path === 'plugin.yml');
      const parsed = descriptor && descriptor.uncompressedSize <= 524288
        ? parsePluginYml((await descriptor.buffer()).toString('utf8'), descriptor.path as 'plugin.yml' | 'paper-plugin.yml') : null;
      if (!parsed?.main || parsed.main.startsWith('org.bastion.mock.') ||
          zip.files.some((entry) => entry.path === 'META-INF/bastion.synthetic-dependency')) {
        throw new Error(`Cached dependency '${depName}' is invalid or synthetic; supply the real plugin JAR in BASTION_MC_DEPENDENCY_DIR.`);
      }
    }
    return cachedJar;
  }

  const timeoutMs = options?.downloadTimeoutMs ?? 45_000;
  const lowerName = depName.toLowerCase().replace(/[^a-z0-9_\-]/g, '');

  // 2. Check Curated Direct URLs
  const curatedUrl = CURATED_DEPENDENCIES[lowerName];
  if (curatedUrl) {
    try {
      await log(`Auto-downloading required dependency '${depName}' from curated repository...`);
      const res = await fetch(curatedUrl, {
        headers: { 'user-agent': 'Bastion-Dependency-Provisioner/1.0 (contact@bastion.security)' },
        redirect: 'follow',
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.ok) {
        const buf = await res.arrayBuffer();
        await writeFile(cachedJar, Buffer.from(buf));
        await log(`Dependency '${depName}' successfully provisioned to ${cachedJar}.`);
        return cachedJar;
      }
    } catch {
      /* fallback to Modrinth */
    }
  }

  // 3. Check Modrinth API
  try {
    await log(`Searching online plugin registry for dependency '${depName}'...`);
    const modrinthOk = await tryDownloadFromModrinth(depName, cachedJar, timeoutMs);
    if (modrinthOk && existsSync(cachedJar)) {
      await log(`Dependency '${depName}' successfully fetched from Modrinth.`);
      return cachedJar;
    }
  } catch {
    /* fallback to mock */
  }

  // Synthetic dependencies can make a load test look healthier than the real
  // deployment. Production therefore always fails closed; other callers may
  // also disable the test-only fallback explicitly.
  if (options?.allowSyntheticMocks === false || process.env.NODE_ENV === 'production') {
    throw new Error(`Unable to resolve a real artifact for required dependency '${depName}'. Supply its real JAR in BASTION_MC_DEPENDENCY_DIR; the plugin.yml name must match '${depName}'.`);
  }

  // 4. Development/test fallback: auto-generate a synthetic mock plugin JAR.
  await log(
    `Generating synthetic mock plugin for dependency '${depName}' to satisfy runtime graph...`,
  );
  await generateMockPluginJar(depName, cachedJar);
  await log(`Mock dependency '${depName}' generated at ${cachedJar}.`);
  return cachedJar;
}

/**
 * Ensure all required dependencies for a plugin are provisioned and return their jar filepaths.
 */
export async function provisionPluginDependencies(
  deps: string[],
  options?: DependencyProvisionOptions,
): Promise<string[]> {
  const uniqueDeps = [...new Set(deps.map((d) => d.trim()).filter(Boolean))];
  const results: string[] = [];

  for (const dep of uniqueDeps) {
    try {
      const jarPath = await resolvePluginDependency(dep, options);
      if (jarPath && existsSync(jarPath)) {
        results.push(jarPath);
      }
    } catch (err: any) {
      if (options?.log) {
        await options.log(`Warning: Failed to provision dependency '${dep}': ${err.message}`);
      }
    }
  }

  return results;
}
