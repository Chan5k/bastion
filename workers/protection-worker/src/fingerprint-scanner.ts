import { readFile } from 'node:fs/promises';
import unzipper from 'unzipper';
import type { GeneratedRuntimeDescriptor } from './fingerprint-reduction.js';

export interface VendorFingerprintReport {
  passed: boolean;
  internalClassesRenamed: number;
  /** Unavailable without a before/after method mapping; never an estimate. */
  internalMethodsRenamed: number | null;
  resourcePathsRandomized: number;
  toolchainMetadataRemoved: number | null;
  vendorStringsProtected: number | null;
  compatibilityPreservedIdentifiers: number;
  skippedTransformations: number;
  unnecessaryClasses: string[];
  unnecessaryResources: string[];
  vendorStringsFound: string[];
  summary: string;
}

/**
 * Performs a static fingerprint scan over the final deliverable JAR to ensure
 * unnecessary vendor-specific classes, resources, and toolchain markers are eliminated.
 */
export async function scanJarFingerprints(
  jarPath: string,
  descriptor?: GeneratedRuntimeDescriptor,
): Promise<VendorFingerprintReport> {
  const buf = await readFile(jarPath);
  const zip = await unzipper.Open.buffer(buf);

  const unnecessaryClasses: string[] = [];
  const unnecessaryResources: string[] = [];
  const vendorStringsFound: string[] = [];

  let internalClassesRenamed = 0;
  let resourcePathsRandomized = 0;

  const inspectEntries = async (
    entries: typeof zip.files,
    prefix = '',
    depth = 0,
  ): Promise<void> => {
    for (const entry of entries) {
      if (entry.type !== 'File') continue;
      const p = entry.path;
      const displayPath = prefix + p;

      // Catch readable vendor paths in both the final JAR and bundled JARs.
      if (p.toLowerCase().includes('bastion')) {
        unnecessaryClasses.push(displayPath);
      }

      if (p === 'META-INF/bastion.lic' || p === 'META-INF/bastion.integrity') {
        unnecessaryResources.push(displayPath);
      }

      // Only the outer JAR contains the relocated application runtime.
      if (descriptor && depth === 0) {
        if (p === `${descriptor.vmClass}.class` ||
            p === `${descriptor.stringsClass}.class` ||
            p === `${descriptor.resourcesClass}.class` ||
            p === `${descriptor.licensingClass}.class`) {
          internalClassesRenamed++;
        }
        if (p === descriptor.licenseResourcePath || p === descriptor.integrityResourcePath) {
          resourcePathsRandomized++;
        }
      }

      const data = await entry.buffer();
      if (data.toString('latin1').toLowerCase().includes('bastion')) {
        vendorStringsFound.push(`${displayPath} contains a readable vendor marker`);
      }

      const isZip = data.length >= 4 && data[0] === 0x50 && data[1] === 0x4b &&
        data[2] === 0x03 && data[3] === 0x04;
      if (depth < 2 && (p.endsWith('.jar') || isZip)) {
        let nested;
        try {
          nested = await unzipper.Open.buffer(data);
        } catch {
          // A resource named .jar may be opaque data; its raw bytes were scanned above.
          continue;
        }
        await inspectEntries(nested.files, `${displayPath}!/`, depth + 1);
      }
    }
  };
  await inspectEntries(zip.files);

  const passed = unnecessaryClasses.length === 0 && unnecessaryResources.length === 0 && vendorStringsFound.length === 0;

  const summary = passed
    ? 'Vendor fingerprint reduction completed successfully (0 unnecessary vendor markers found).'
    : `Vendor fingerprint scan detected ${unnecessaryClasses.length} named entry(s), ${unnecessaryResources.length} resource(s), and ${vendorStringsFound.length} content marker(s) requiring review.`;

  return {
    passed,
    internalClassesRenamed,
    internalMethodsRenamed: null,
    resourcePathsRandomized,
    // A final-artifact scan measures surviving markers. It cannot infer how
    // many methods, metadata entries or strings earlier passes transformed.
    toolchainMetadataRemoved: null,
    vendorStringsProtected: null,
    compatibilityPreservedIdentifiers: 0,
    skippedTransformations: 0,
    unnecessaryClasses,
    unnecessaryResources,
    vendorStringsFound,
    summary,
  };
}
