import { execSync, spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, readdir, rm, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { Open } from 'unzipper';

export interface JDKProvisionOptions {
  /** Root directory to store cached JDKs. Defaults to 'tools/jdks'. */
  jdkCacheDir?: string;
  /** Explicit java binary to check first before downloading. */
  javaBin?: string;
  /** Upper bound for old server runtimes that reject newer Java versions. */
  maximumVersion?: number;
  /** Timeout for downloading in milliseconds. Defaults to 180,000 (3 min). */
  downloadTimeoutMs?: number;
  /** Logging callback for progress updates. */
  log?: (msg: string) => void | Promise<void>;
}

/**
 * Parse a Java version string (e.g. "17.0.10", "1.8.0_382", "21-ea", "21") into its major version integer.
 */
export function parseJavaMajorVersion(versionStr: string | null | undefined): number | null {
  if (!versionStr) return null;
  const clean = versionStr.trim().replace(/^java\s*version\s*"?|^openjdk\s*version\s*"?/i, '').replace(/"/g, '');
  if (clean.startsWith('1.')) {
    const parts = clean.split('.');
    const minor = parseInt(parts[1] ?? '', 10);
    return isNaN(minor) ? null : minor;
  }
  const match = /^(\d+)/.exec(clean);
  if (!match) return null;
  const major = parseInt(match[1]!, 10);
  return isNaN(major) ? null : major;
}

/**
 * Detect the major version of the host system's Java runtime.
 */
export async function detectHostJavaVersion(javaBin?: string): Promise<number | null> {
  const bin =
    javaBin ??
    (process.env.JAVA_HOME
      ? join(process.env.JAVA_HOME, 'bin', process.platform === 'win32' ? 'java.exe' : 'java')
      : 'java');

  try {
    const out = await new Promise<string>((resolvePromise, reject) => {
      const child = spawn(bin, ['-version'], { windowsHide: true });
      let stderr = '';
      let stdout = '';
      child.stdout?.on('data', (d) => (stdout += d.toString()));
      child.stderr?.on('data', (d) => (stderr += d.toString()));
      child.on('error', reject);
      child.on('close', () => resolvePromise(stderr || stdout));
    });
    return parseJavaMajorVersion(out);
  } catch {
    return null;
  }
}

/**
 * Map Node process platform and arch to Adoptium API parameters.
 */
function getAdoptiumPlatform(): { os: string; arch: string; ext: 'zip' | 'tar.gz' } {
  let os = 'windows';
  let ext: 'zip' | 'tar.gz' = 'zip';
  if (process.platform === 'linux') {
    os = 'linux';
    ext = 'tar.gz';
  } else if (process.platform === 'darwin') {
    os = 'mac';
    ext = 'tar.gz';
  }

  let arch = 'x64';
  if (process.arch === 'arm64') {
    arch = 'aarch64';
  } else if (process.arch === 'ia32') {
    arch = 'x32';
  }

  return { os, arch, ext };
}

/**
 * Find the java executable inside an extracted JDK root folder.
 */
async function findJavaBinaryInDir(dirPath: string): Promise<string | null> {
  const binaryName = process.platform === 'win32' ? 'java.exe' : 'java';

  // Direct check: dir/bin/java(.exe)
  const directBin = join(dirPath, 'bin', binaryName);
  if (existsSync(directBin)) return directBin;

  // Search one level down (e.g. jdk-17.0.10+7/bin/java.exe)
  try {
    const entries = await readdir(dirPath, { withFileTypes: true });
    for (const e of entries) {
      if (e.isDirectory()) {
        const nestedBin = join(dirPath, e.name, 'bin', binaryName);
        if (existsSync(nestedBin)) return nestedBin;
      }
    }
  } catch {
    /* ignore */
  }

  return null;
}

/**
 * Ensure a JDK matching or exceeding targetMajor is available on the machine.
 * Downloads from Eclipse Adoptium / Temurin if the host Java runtime is missing or lower than required.
 */
export async function resolveJavaRuntime(
  targetVersion: string | number,
  options?: JDKProvisionOptions,
): Promise<string> {
  const targetMajor = typeof targetVersion === 'number' ? targetVersion : parseJavaMajorVersion(String(targetVersion)) ?? 17;
  const log = options?.log ?? (() => {});

  // 1. Check host system Java runtime first
  const hostMajor = await detectHostJavaVersion(options?.javaBin);
  if (hostMajor !== null && hostMajor >= targetMajor &&
      (options?.maximumVersion == null || hostMajor <= options.maximumVersion)) {
    const defaultJava =
      options?.javaBin ??
      (process.env.JAVA_HOME
        ? join(process.env.JAVA_HOME, 'bin', process.platform === 'win32' ? 'java.exe' : 'java')
        : 'java');
    return defaultJava;
  }

  // The protection toolchain may be pinned to an older JDK for R8 while the
  // host has a newer runtime suitable for launching a modern Paper server.
  if (options?.javaBin) {
    const systemMajor = await detectHostJavaVersion('java');
    if (systemMajor !== null && systemMajor >= targetMajor &&
        (options?.maximumVersion == null || systemMajor <= options.maximumVersion)) return 'java';
  }

  // 2. Check local JDK cache (e.g. tools/jdks/jdk-21)
  const cacheRoot = resolve(options?.jdkCacheDir ?? 'tools/jdks');
  const jdkDir = join(cacheRoot, `jdk-${targetMajor}`);

  if (existsSync(jdkDir)) {
    const cachedBinary = await findJavaBinaryInDir(jdkDir);
    if (cachedBinary && existsSync(cachedBinary)) {
      return cachedBinary;
    }
  }

  // 3. Download and provision JDK on demand from Adoptium API
  await mkdir(jdkDir, { recursive: true });
  const { os, arch, ext } = getAdoptiumPlatform();

  await log(`Auto-provisioning OpenJDK ${targetMajor} for platform compatibility from Adoptium...`);

  try {
    let finalDownloadUrl = `https://api.adoptium.net/v3/binary/latest/${targetMajor}/ga/${os}/${arch}/jdk/hotspot/normal/eclipse?project=jdk`;

    // First try direct binary endpoint
    let response = await fetch(finalDownloadUrl, {
      headers: { 'user-agent': 'Bastion-JDK-Provisioner/1.0' },
      redirect: 'follow',
      signal: AbortSignal.timeout(options?.downloadTimeoutMs ?? 180_000),
    });

    if (!response.ok) {
      // Fallback: Query assets endpoint
      const assetsRes = await fetch(`https://api.adoptium.net/v3/assets/latest/${targetMajor}/hotspot`, {
        headers: { 'user-agent': 'Bastion-JDK-Provisioner/1.0' },
        signal: AbortSignal.timeout(options?.downloadTimeoutMs ?? 180_000),
      });
      if (!assetsRes.ok) {
        throw new Error(`Adoptium API returned HTTP ${assetsRes.status}: ${assetsRes.statusText}`);
      }
      const assetsData = (await assetsRes.json()) as Array<{
        binary: {
          image_type: string;
          os: string;
          architecture: string;
          package: { link: string; name: string };
        };
      }>;
      const match = assetsData.find(
        (a) =>
          a.binary.image_type === 'jdk' &&
          a.binary.os === os &&
          (a.binary.architecture === arch || (arch === 'x64' && a.binary.architecture === 'x86_64')),
      );
      if (!match?.binary.package.link) {
        throw new Error(`No matching JDK package found for OpenJDK ${targetMajor} on ${os}/${arch}`);
      }
      finalDownloadUrl = match.binary.package.link;
      response = await fetch(finalDownloadUrl, {
        headers: { 'user-agent': 'Bastion-JDK-Provisioner/1.0' },
        redirect: 'follow',
        signal: AbortSignal.timeout(options?.downloadTimeoutMs ?? 180_000),
      });
      if (!response.ok) {
        throw new Error(`Failed to download JDK archive: HTTP ${response.status}`);
      }
    }

    const arrayBuffer = await response.arrayBuffer();
    const buffer = Buffer.from(arrayBuffer);

    if (ext === 'zip') {
      const zip = await Open.buffer(buffer);
      await zip.extract({ path: jdkDir });
    } else {
      // Linux / macOS tar.gz
      const archivePath = join(cacheRoot, `temp-jdk-${targetMajor}.tar.gz`);
      await writeFile(archivePath, buffer);
      execSync(`tar -xzf "${archivePath}" -C "${jdkDir}"`);
      await rm(archivePath, { force: true });
    }

    const binary = await findJavaBinaryInDir(jdkDir);
    if (!binary || !existsSync(binary)) {
      throw new Error(`Java binary not found in extracted JDK directory ${jdkDir}`);
    }

    // On Unix ensure executable permission
    if (process.platform !== 'win32') {
      try {
        execSync(`chmod +x "${binary}"`);
      } catch {}
    }

    await log(`OpenJDK ${targetMajor} successfully provisioned to ${jdkDir}.`);
    return binary;
  } catch (err: any) {
    await log(`Warning: Could not auto-download OpenJDK ${targetMajor} (${err.message}). Falling back to host Java runtime.`);
    return 'java';
  }
}
