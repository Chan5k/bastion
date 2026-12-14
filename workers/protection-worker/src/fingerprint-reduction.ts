import { createHash } from 'node:crypto';

export interface RuntimeNamespaceConfig {
  seed: string;
  basePackage?: string | null;
}

export interface GeneratedRuntimeDescriptor {
  namespace: string;
  vmClass: string;
  stringsClass: string;
  resourcesClass: string;
  licensingClass: string;
  licenseResourcePath: string;
  integrityResourcePath: string;
  shortSeed: string;
}

/**
 * Deterministically generates internal runtime namespace and resource paths per build seed.
 * Ensures the generated names contain no vendor identifiers while remaining syntactically valid.
 */
export function generateRuntimeDescriptor(config: RuntimeNamespaceConfig): GeneratedRuntimeDescriptor {
  const seed = config.seed && config.seed.length > 0 ? config.seed : 'BAS-DEFAULT';
  const shortSeed = createHash('sha256').update(seed).digest('hex').slice(0, 8);

  let base = 'net/internal';
  if (config.basePackage && config.basePackage.trim().length > 0) {
    const cleaned = config.basePackage.trim().replace(/\./g, '/').replace(/^\/+|\/+$/g, '');
    if (cleaned.length > 0) {
      base = cleaned;
    }
  }

  const ns = `${base}/x${shortSeed}`;
  const className = (role: string) =>
    `x${createHash('sha256').update(`${role}:${seed}`).digest('hex').slice(0, 12)}`;
  const metaDir = `META-INF/x${createHash('sha256').update(`metadata:${seed}`).digest('hex').slice(0, 16)}`;
  const licenseEntry = createHash('sha256').update(`license:${seed}`).digest('hex').slice(0, 24);
  const integrityEntry = createHash('sha256').update(`integrity:${seed}`).digest('hex').slice(0, 24);

  return {
    namespace: ns,
    vmClass: `${ns}/${className('vm')}`,
    stringsClass: `${ns}/${className('strings')}`,
    resourcesClass: `${ns}/${className('resources')}`,
    licensingClass: `${ns}/${className('licensing')}`,
    licenseResourcePath: `${metaDir}/${licenseEntry}`,
    integrityResourcePath: `${metaDir}/${integrityEntry}`,
    shortSeed,
  };
}
