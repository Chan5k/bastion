import { z } from 'zod';
import { AegisReportSchema } from '@bastion/shared';

export const InputKind = z.enum(['source', 'jar', 'minecraft']);
export const Severity = z.enum(['critical', 'high', 'medium', 'low', 'info']);
export const Evidence = z.object({
  id: z.string().max(100),
  file: z.string().max(1000),
  className: z.string().max(500).optional(),
  method: z.string().max(500).optional(),
  descriptor: z.string().max(1000).optional(),
  line: z.number().int().positive().optional(),
  instruction: z.number().int().nonnegative().optional(),
  summary: z.string().max(3000),
  sources: z.array(z.string().max(500)).max(30).default([]),
});
export const Finding = z.object({
  id: z.string().max(100),
  rule: z.string().max(120),
  cwe: z.string().regex(/^CWE-\d+$/),
  title: z.string().max(500),
  severity: Severity,
  confidence: z.enum(['high', 'medium', 'low']),
  verification: z.enum(['observed', 'dataflow_supported', 'review_required']),
  source: z.enum(['source', 'bytecode', 'dependency', 'resource', 'minecraft']),
  status: z.enum(['open', 'accepted', 'resolved', 'false_positive']).default('open'),
  description: z.string().max(4000),
  remediation: z.string().max(4000),
  evidence: z.array(Evidence).min(1).max(100),
  dependency: z.string().max(500).optional(),
});
export const Dependency = z.object({
  name: z.string().max(500),
  version: z.string().max(200),
  evidence: z.string().max(1000),
  vulnerabilities: z.array(z.string().max(200)).max(100).default([]),
  lookupStatus: z.enum(['pending', 'complete', 'unavailable', 'disabled']).default('pending'),
  checkedAt: z.string().optional(),
  reachable: z.enum(['unknown', 'potential']).default('unknown'),
});
export const Method = z.object({
  className: z.string().max(500),
  name: z.string().max(500),
  descriptor: z.string().max(1000),
  file: z.string().max(1000),
  instructions: z
    .array(
      z.object({
        index: z.number().int(),
        opcode: z.string().max(100),
        detail: z.string().max(2000),
      }),
    )
    .max(2000),
  calls: z.array(z.string().max(1500)).max(500),
  entrypoint: z.boolean(),
  reachable: z.boolean().default(false),
  controlFlow: z
    .array(
      z.object({
        from: z.number().int(),
        to: z.number().int(),
        kind: z.enum(['branch', 'fallthrough', 'exception']),
      }),
    )
    .max(10000)
    .default([]),
  handlers: z
    .array(
      z.object({
        start: z.number().int(),
        end: z.number().int(),
        handler: z.number().int(),
        type: z.string().nullable(),
      }),
    )
    .max(1000)
    .default([]),
});
export const ClassInfo = z.object({
  name: z.string().max(500),
  file: z.string().max(1000),
  superName: z.string().nullable(),
  interfaces: z.array(z.string()).max(1000),
  fields: z.array(z.object({ name: z.string(), descriptor: z.string() })).max(10000),
});
export const Stage = z.object({
  name: z.string().max(80),
  status: z.enum(['pending', 'running', 'complete', 'partial', 'failed', 'skipped']),
  detail: z.string().max(1000).optional(),
});
export const Investigation = z.object({
  findingId: z.string().max(100),
  cwe: z.string().regex(/^CWE-\d+$/),
  description: z.string().max(4000),
  file: z.string().max(1000),
  method: z.string().max(500).nullable(),
  evidenceIds: z.array(z.string().max(100)).min(1).max(20),
  impact: z.string().max(2000),
  preconditions: z.array(z.string().max(1000)).max(20),
  confidence: z.enum(['high', 'medium', 'low']),
  verificationStatus: z.literal('ai_assisted_review'),
  remediation: z.string().max(3000),
  validationTests: z.array(z.string().max(1000)).max(20),
});
export const Report = z.object({
  aegis: AegisReportSchema.optional(),
  schemaVersion: z.literal('1.0'),
  toolVersion: z.string().max(50),
  sha256: z.string().regex(/^[a-f0-9]{64}$/),
  inputKind: InputKind,
  formats: z.array(z.string().max(100)).max(30),
  coverage: z.object({
    entries: z.number().int(),
    sourceFiles: z.number().int(),
    classes: z.number().int(),
    methods: z.number().int(),
    failedFiles: z.number().int(),
  }),
  stages: z.array(Stage).max(30),
  findings: z.array(Finding).max(5000),
  dependencies: z.array(Dependency).max(500),
  methods: z.array(Method).max(10000),
  classIndex: z.array(ClassInfo).max(10000).default([]),
  plugin: z
    .object({
      name: z.string().nullable(),
      version: z.string().nullable(),
      main: z.string().nullable(),
      apiVersion: z.string().nullable(),
      commands: z.array(z.string()),
      permissions: z.array(z.string()),
    })
    .optional(),
  limitations: z.array(z.string().max(2000)).max(300),
  ai: z.object({
    status: z.enum([
      'disabled',
      'pending',
      'complete',
      'unavailable',
      'quota_exhausted',
      'not_authorized',
    ]),
    investigations: z.array(Investigation).max(100),
    detail: z.string().max(1000).optional(),
  }),
});
export type SentinelReport = z.infer<typeof Report>;
export type SentinelFinding = z.infer<typeof Finding>;
export type SentinelEvidence = z.infer<typeof Evidence>;
export type SentinelMethod = z.infer<typeof Method>;
export type SentinelDependency = z.infer<typeof Dependency>;

export const ScanPolicy = z.object({
  dependencyLookup: z.boolean().default(true),
  aiRequested: z.boolean().default(false),
  aiPublicTestConfirmed: z.boolean().default(false),
});
export const Plan = z.enum(['developer', 'professional', 'enterprise']);
export function planLimits(plan: z.infer<typeof Plan>, env: NodeJS.ProcessEnv = process.env) {
  const fallback = {
    developer: [3, 20, 32 * 1024 ** 2, 0],
    professional: [25, 200, 128 * 1024 ** 2, 50],
    enterprise: [500, 2000, 256 * 1024 ** 2, 500],
  }[plan];
  const names = ['PROJECTS', 'SCANS_PER_MONTH', 'ARTIFACT_BYTES', 'AI_PER_MONTH'];
  const values = names.map((name, i) => {
    const value = Number(env[`SENTINEL_${plan.toUpperCase()}_${name}`] ?? fallback[i]);
    if (!Number.isSafeInteger(value) || value < (i === 3 ? 0 : 1))
      throw new Error(`Invalid Sentinel ${plan} ${name} limit`);
    return value;
  });
  return {
    projects: values[0]!,
    scansPerMonth: values[1]!,
    artifactBytes: values[2]!,
    aiPerMonth: values[3]!,
  };
}
