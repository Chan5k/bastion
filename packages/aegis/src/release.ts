import { z } from 'zod';
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { open, realpath, lstat } from 'node:fs/promises';
import { constants } from 'node:fs';
import { resolve, relative, isAbsolute, win32, sep } from 'node:path';
import { digest, stable, ENGINE_VERSION, MODEL_VERSION } from './ir.js';

const proof = z
  .object({ artifact: z.string().min(1), sha256: z.string().regex(/^[a-f0-9]{64}$/) })
  .strict();
export const ReleaseEvidence = z
  .object({
    supportedCwes: z.array(z.string().regex(/^CWE-\d+$/)).min(1),
    regressions: z
      .object({ source: proof.nullable(), jar: proof.nullable(), minecraft: proof.nullable() })
      .strict(),
    parserIsolation: proof.nullable(),
    tenantIsolation: proof.nullable(),
    aiFailureIsolation: proof.nullable(),
    limitationsSurfaced: proof.nullable(),
    reproducibleBenchmarks: proof.nullable(),
    representativePerformance: proof.nullable(),
    independentSecurityReview: proof.extend({ reviewer: z.string().min(1) }).nullable(),
    knownCriticalTenantIssues: z.number().int().nonnegative(),
    evaluations: z.array(
      z
        .object({
          cwe: z.string(),
          kind: z.enum(['source', 'jar', 'minecraft']),
          split: z.enum(['development', 'held-out']),
          precision: z.number().min(0).max(1),
          recall: z.number().min(0).max(1),
          evidenceValidity: z.number().min(0).max(1),
          positiveCases: z.number().int().nonnegative(),
          negativeCases: z.number().int().nonnegative(),
          proof,
        })
        .strict(),
    ),
  })
  .strict();
export function evaluateRelease(input: unknown) {
  const e = ReleaseEvidence.parse(input),
    blockers: string[] = [];
  for (const [kind, evidence] of Object.entries(e.regressions))
    if (!evidence) blockers.push(`regression:${kind}`);
  for (const key of [
    'parserIsolation',
    'tenantIsolation',
    'aiFailureIsolation',
    'limitationsSurfaced',
    'reproducibleBenchmarks',
    'representativePerformance',
    'independentSecurityReview',
  ] as const)
    if (!e[key]) blockers.push(key);
  if (e.knownCriticalTenantIssues) blockers.push('critical_tenant_isolation_issue');
  for (const cwe of e.supportedCwes)
    for (const kind of ['source', 'jar', 'minecraft'] as const) {
      const measurements = e.evaluations.filter(
        (v) => v.cwe === cwe && v.kind === kind && v.split === 'held-out',
      );
      if (
        !measurements.length ||
        measurements.some(
          (v) =>
            v.precision < 0.9 ||
            v.recall < 0.8 ||
            v.evidenceValidity < 0.99 ||
            v.positiveCases < 1 ||
            v.negativeCases < 1,
        )
      )
        blockers.push(`held_out_targets:${cwe}:${kind}`);
    }
  return {
    productionReady: false,
    evidenceTargetsMet: blockers.length === 0,
    blockers: [...blockers, 'authenticated_release_manifest_required'].sort(),
    note: 'Evidence thresholds alone do not authorize production. verifyReleaseManifest must verify artifact bytes and distinct trusted release/security-review signatures.',
  };
}

const signature = z
  .object({
    keyId: z.string().regex(/^[a-f0-9]{64}$/),
    role: z.enum(['release_manager', 'security_reviewer']),
    signature: z.string().regex(/^[A-Za-z0-9+/]{86}==$/),
  })
  .strict();
export const ReleaseManifestSchema = z
  .object({
    schemaVersion: z.literal('aegis-release/1'),
    engineVersion: z.string().max(100),
    modelVersion: z.string().max(100),
    containerImage: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9./:_-]*@sha256:[a-f0-9]{64}$/),
    createdAt: z.string().datetime(),
    evidence: ReleaseEvidence,
    signatures: z.array(signature).max(20),
  })
  .strict();
export function releaseSigningPayload(manifest: unknown): Buffer {
  const parsed = ReleaseManifestSchema.parse(manifest);
  return Buffer.from(stable({ ...parsed, signatures: undefined }));
}
/** Trust roots belong to deployment configuration, never to the submitted manifest. */
export async function verifyReleaseManifest(
  root: string,
  input: unknown,
  options: {
    trustedKeys: Record<
      string,
      { role: 'release_manager' | 'security_reviewer'; publicKey: string }
    >;
    containerImage: string;
    now?: Date;
    maxAgeDays?: number;
  },
) {
  const manifest = ReleaseManifestSchema.parse(input),
    decision = evaluateRelease(manifest.evidence),
    blockers = decision.blockers.filter((b) => b !== 'authenticated_release_manifest_required');
  const now = options.now ?? new Date(),
    age = now.getTime() - Date.parse(manifest.createdAt),
    maxAge = options.maxAgeDays ?? 30;
  if (!Number.isFinite(maxAge) || maxAge < 1 || maxAge > 365)
    throw new Error('invalid_release_trust_policy');
  if (!Number.isFinite(age) || age < 0 || age > maxAge * 86400000)
    blockers.push('release_manifest_expired_or_future');
  if (manifest.engineVersion !== ENGINE_VERSION || manifest.modelVersion !== MODEL_VERSION)
    blockers.push('release_engine_or_models_mismatch');
  if (manifest.containerImage !== options.containerImage)
    blockers.push('release_container_image_mismatch');
  const roles = new Map<string, Set<string>>(),
    payload = releaseSigningPayload(manifest);
  for (const signed of manifest.signatures) {
    const trusted = options.trustedKeys[signed.keyId];
    if (!trusted || trusted.role !== signed.role) continue;
    try {
      const key = createPublicKey(trusted.publicKey);
      if (key.asymmetricKeyType !== 'ed25519') continue;
      if (
        createHash('sha256')
          .update(key.export({ type: 'spki', format: 'der' }))
          .digest('hex') !== signed.keyId ||
        !verifySignature(null, payload, key, Buffer.from(signed.signature, 'base64'))
      )
        continue;
      if (!roles.has(signed.role)) roles.set(signed.role, new Set());
      roles.get(signed.role)!.add(signed.keyId);
    } catch {
      /* Untrusted or malformed attestations never count. */
    }
  }
  if (!roles.get('release_manager')?.size) blockers.push('trusted_release_signature_required');
  if (!roles.get('security_reviewer')?.size)
    blockers.push('trusted_independent_review_signature_required');
  if (
    ![...(roles.get('release_manager') ?? [])].some(
      (key) => ![...(roles.get('security_reviewer') ?? [])].includes(key),
    )
  )
    blockers.push('distinct_release_and_review_keys_required');
  const canonicalRoot = await realpath(resolve(root)),
    proofs: { artifact: string; sha256: string }[] = [];
  const collect = (v: unknown): void => {
    if (!v || typeof v !== 'object') return;
    if ('artifact' in v && 'sha256' in v) {
      proofs.push(v as { artifact: string; sha256: string });
      return;
    }
    for (const child of Object.values(v)) collect(child);
  };
  collect(manifest.evidence);
  for (const proof of new Map(proofs.map((p) => [p.artifact + '#' + p.sha256, p])).values()) {
    try {
      if (
        isAbsolute(proof.artifact) ||
        win32.isAbsolute(proof.artifact) ||
        proof.artifact.includes('\0')
      )
        throw new Error();
      const path = resolve(canonicalRoot, proof.artifact),
        part = relative(canonicalRoot, path);
      if (!part || part === '..' || part.startsWith('..' + sep) || isAbsolute(part))
        throw new Error();
      let component = canonicalRoot;
      for (const piece of part.split(sep)) {
        component = resolve(component, piece);
        if ((await lstat(component)).isSymbolicLink()) throw new Error();
      }
      if ((await realpath(path)) !== path) throw new Error();
      const file = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
      try {
        const stat = await file.stat();
        if (!stat.isFile() || stat.size > 64 * 1024 ** 2) throw new Error();
        const bytes = await file.readFile();
        if (createHash('sha256').update(bytes).digest('hex') !== proof.sha256) throw new Error();
      } finally {
        await file.close();
      }
    } catch {
      blockers.push('release_artifact_missing_unsafe_or_hash_mismatch:' + proof.artifact);
    }
  }
  return {
    productionReady: blockers.length === 0,
    blockers: [...new Set(blockers)].sort(),
    manifestHash: digest(manifest),
    note: 'Verified local proof bytes, version binding and configured Ed25519 attestations; accuracy and review quality are accountable to the trusted signers.',
  };
}
