import { existsSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';

/**
 * Compare two version strings by numeric segments (e.g. "1.21.4" > "1.21.3", "1.21.4" > "1.21.11" is FALSE).
 * Returns positive if a > b, negative if a < b, 0 if equal.
 */
function compareSemVer(a: string, b: string): number {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const na = pa[i] ?? 0;
    const nb = pb[i] ?? 0;
    if (na !== nb) return na - nb;
  }
  return 0;
}

export interface ServerProvisionOptions {
  /** Root directory to cache downloaded Paper server jars. Defaults to 'tools/minecraft'. */
  serverCacheDir?: string;
  /** Explicit server jar to use if already present on disk. */
  explicitServerJar?: string;
  /** Timeout for downloading in milliseconds. Defaults to 180,000 (3 min). */
  downloadTimeoutMs?: number;
  /** Logging callback for progress updates. */
  log?: (msg: string) => void | Promise<void>;
}

/**
 * Normalizes an API version (e.g. "1.21", "1.20", "1.19.4") into a major-minor string.
 */
export function normalizeMinecraftVersion(versionStr?: string | null): string {
  if (!versionStr) return '1.21.4';
  const clean = versionStr.trim().replace(/^[vV]/, '');
  return clean;
}

/**
 * Resolve or auto-download a matching Paper server jar from PaperMC API.
 */
export async function resolveServerRuntime(
  targetVersion?: string | null,
  options?: ServerProvisionOptions,
): Promise<string> {
  const log = options?.log ?? (() => {});
  const requested = normalizeMinecraftVersion(targetVersion);
  const cacheRoot = resolve(options?.serverCacheDir ?? 'tools/minecraft');
  await mkdir(cacheRoot, { recursive: true });

  // 1. Check if an explicit server jar exists
  if (options?.explicitServerJar && existsSync(options.explicitServerJar)) {
    return options.explicitServerJar;
  }

  // 2. Check local server jar cache
  const cachedPath = join(cacheRoot, `paper-${requested}.jar`);
  if (existsSync(cachedPath)) {
    return cachedPath;
  }

  // Also check generic paper.jar or server.jar if requested version matches default
  const fallbackGeneric = join(cacheRoot, 'server.jar');
  if (requested === '1.20' && existsSync(fallbackGeneric)) {
    return fallbackGeneric;
  }

  // 3. Query PaperMC API for matching version & latest build
  await log(`Auto-provisioning Paper ${requested} server runtime for plugin API compatibility...`);

  try {
    const projectRes = await fetch('https://fill.papermc.io/v3/projects/paper', {
      headers: { 'user-agent': 'Bastion-Server-Provisioner/1.0 (contact@bastion.security)' },
      signal: AbortSignal.timeout(options?.downloadTimeoutMs ?? 180_000),
    });

    if (!projectRes.ok) {
      throw new Error(`PaperMC API returned HTTP ${projectRes.status}: ${projectRes.statusText}`);
    }

    const projectData = (await projectRes.json()) as { versions?: Record<string, string[]> };
    const versionGroups = projectData.versions || {};

    // If requested is e.g. "1.21", check the "1.21" group first and pick the latest stable release (e.g. 1.21.4)
    let matchedVersion: string | null = null;
    const group = versionGroups[requested];
    if (group && group.length > 0) {
      const stableInGroup = group
        .filter((v) => !v.includes('-rc') && !v.includes('-pre'))
        .sort((a, b) => compareSemVer(b, a)); // Descending numeric sort
      matchedVersion = stableInGroup[0] ?? group[0] ?? null;
    }

    if (!matchedVersion) {
      const allVersions = Object.values(versionGroups).flat();
      const candidates = allVersions
        .filter((v) => v.startsWith(requested) && !v.includes('-rc') && !v.includes('-pre'))
        .sort((a, b) => compareSemVer(b, a)); // Descending numeric sort
      matchedVersion = candidates[0] ?? allVersions.find((v) => v === requested) ?? allVersions[0] ?? requested;
    }

    // Fetch version builds
    const buildsRes = await fetch(`https://fill.papermc.io/v3/projects/paper/versions/${matchedVersion}/builds`, {
      headers: { 'user-agent': 'Bastion-Server-Provisioner/1.0 (contact@bastion.security)' },
      signal: AbortSignal.timeout(options?.downloadTimeoutMs ?? 180_000),
    });

    if (!buildResOk(buildsRes.status)) {
      throw new Error(`PaperMC builds query for ${matchedVersion} returned HTTP ${buildsRes.status}`);
    }

    const buildsData = (await buildsRes.json()) as Array<{
      id: number;
      downloads?: {
        'server:default'?: { name: string; url: string };
      };
    }>;

    // Pick the build with the highest ID (latest/most complete build).
    // PaperMC API returns builds in ascending order, so sort descending by id.
    const sortedBuilds = buildsData.sort((a, b) => b.id - a.id);
    const latestBuild = sortedBuilds.find((b) => b.downloads?.['server:default']?.url) ?? sortedBuilds[0];
    if (!latestBuild) {
      throw new Error(`No builds found for Paper version ${matchedVersion}`);
    }

    const downloadInfo = latestBuild.downloads?.['server:default'];
    const downloadUrl = downloadInfo?.url;
    if (!downloadUrl) {
      throw new Error(`Download URL not found for Paper ${matchedVersion} build ${latestBuild.id}`);
    }

    // Download server jar
    const jarRes = await fetch(downloadUrl, {
      headers: { 'user-agent': 'Bastion-Server-Provisioner/1.0 (contact@bastion.security)' },
      signal: AbortSignal.timeout(options?.downloadTimeoutMs ?? 180_000),
    });

    if (!jarRes.ok) {
      throw new Error(`Failed to download Paper jar: HTTP ${jarRes.status}`);
    }

    const arrayBuffer = await jarRes.arrayBuffer();
    await writeFile(cachedPath, Buffer.from(arrayBuffer));

    await log(`Paper ${matchedVersion} (build #${latestBuild.id}) successfully provisioned to ${cachedPath}.`);
    return cachedPath;
  } catch (err: any) {
    await log(`Warning: Could not auto-download Paper ${requested} server (${err.message}). Using fallback server jar.`);
    if (existsSync(fallbackGeneric)) return fallbackGeneric;
    return cachedPath;
  }
}

function buildResOk(status: number): boolean {
  return status >= 200 && status < 300;
}
