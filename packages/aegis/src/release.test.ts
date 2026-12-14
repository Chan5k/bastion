import { describe, it, expect } from 'vitest';
import { generateKeyPairSync, createHash, sign } from 'node:crypto';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  verifyReleaseManifest,
  releaseSigningPayload,
  ENGINE_VERSION,
  MODEL_VERSION,
  evaluateRelease,
} from './index.js';
describe('authenticated production release gates', () => {
  it('requires two trusted distinct signatures, matching versions and real proof bytes', async () => {
    const root = await mkdtemp(join(tmpdir(), 'aegis-release-test-'));
    try {
      const bytes = Buffer.from('fixture proof only; not a real release attestation');
      await writeFile(join(root, 'proof.json'), bytes);
      const proof = {
        artifact: 'proof.json',
        sha256: createHash('sha256').update(bytes).digest('hex'),
      };
      const evidence = {
        supportedCwes: ['CWE-89'],
        regressions: { source: proof, jar: proof, minecraft: proof },
        parserIsolation: proof,
        tenantIsolation: proof,
        aiFailureIsolation: proof,
        limitationsSurfaced: proof,
        reproducibleBenchmarks: proof,
        representativePerformance: proof,
        independentSecurityReview: { ...proof, reviewer: 'unit-test reviewer' },
        knownCriticalTenantIssues: 0,
        evaluations: ['source', 'jar', 'minecraft'].map((kind) => ({
          cwe: 'CWE-89',
          kind,
          split: 'held-out',
          precision: 0.95,
          recall: 0.85,
          evidenceValidity: 1,
          positiveCases: 20,
          negativeCases: 20,
          proof,
        })),
      };
      expect(evaluateRelease(evidence).productionReady).toBe(false);
      const containerImage = 'test/image@sha256:' + 'a'.repeat(64),
        manifest = {
          schemaVersion: 'aegis-release/1',
          engineVersion: ENGINE_VERSION,
          modelVersion: MODEL_VERSION,
          containerImage,
          createdAt: new Date().toISOString(),
          evidence,
          signatures: [] as {
            keyId: string;
            role: 'release_manager' | 'security_reviewer';
            signature: string;
          }[],
        };
      const trustedKeys: Record<
        string,
        { role: 'release_manager' | 'security_reviewer'; publicKey: string }
      > = {};
      for (const role of ['release_manager', 'security_reviewer'] as const) {
        const pair = generateKeyPairSync('ed25519'),
          keyId = createHash('sha256')
            .update(pair.publicKey.export({ type: 'spki', format: 'der' }))
            .digest('hex');
        trustedKeys[keyId] = {
          role,
          publicKey: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
        };
        manifest.signatures.push({
          keyId,
          role,
          signature: sign(null, releaseSigningPayload(manifest), pair.privateKey).toString(
            'base64',
          ),
        });
      }
      expect(
        (await verifyReleaseManifest(root, manifest, { trustedKeys, containerImage }))
          .productionReady,
      ).toBe(true);
      expect(
        (await verifyReleaseManifest(root, manifest, { trustedKeys: {}, containerImage }))
          .productionReady,
      ).toBe(false);
      const tampered = structuredClone(manifest);
      tampered.evidence.evaluations[0]!.recall = 1;
      expect(
        (await verifyReleaseManifest(root, tampered, { trustedKeys, containerImage }))
          .productionReady,
      ).toBe(false);
      expect(
        (
          await verifyReleaseManifest(root, manifest, {
            trustedKeys,
            containerImage: containerImage.replaceAll('a', 'b'),
          })
        ).productionReady,
      ).toBe(false);
      await writeFile(join(root, 'proof.json'), 'changed');
      expect(
        (
          await verifyReleaseManifest(root, manifest, { trustedKeys, containerImage })
        ).blockers.some((b) => b.includes('hash_mismatch')),
      ).toBe(true);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
