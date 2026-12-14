import { z } from 'zod';
const ref = z.string().min(1).max(16384),
  hash = z.string().regex(/^[a-f0-9]{64}$/);
export const AegisPolicySchema = z
  .object({
    callStringDepth: z.number().int().min(1).max(8).default(3),
    maxSteps: z.number().int().min(1).max(2_000_000).default(100_000),
    maxFindings: z.number().int().min(1).max(5000).default(1000),
    deadlineMs: z.number().int().min(1).max(900000).default(30000),
    maxPathsPerQuery: z.number().int().min(1).max(50).default(8),
    maxDependencyDepth: z.number().int().min(8).max(512).default(128),
    heapSensitivity: z.enum(['field', 'allocation']).default('allocation'),
    authorization: z
      .array(
        z
          .object({
            entrypoint: ref,
            owner: ref,
            name: ref,
            descriptor: ref.optional(),
            permission: z.string().min(1).max(500),
          })
          .strict(),
      )
      .max(1000)
      .default([]),
  })
  .strict();
const guard = z
  .object({
    branch: ref,
    check: ref,
    enforced: z.boolean(),
    assumptions: z.array(z.string().max(4000)).max(30),
  })
  .strict();
const predicate = z
  .object({
    variable: ref,
    op: z.enum(['eq', 'ne', 'lt', 'ge']),
    value: z.union([z.string().max(16384), z.number().finite(), z.null()]),
  })
  .strict();
export const AegisConstraintSchema = z
  .object({
    variable: ref,
    domain: z.enum(['int32', 'reference', 'string']),
    op: z.enum([
      'eq',
      'ne',
      'lt',
      'ge',
      'contains',
      'not_contains',
      'prefix',
      'not_prefix',
      'suffix',
      'not_suffix',
      'length_lt',
      'length_ge',
    ]),
    value: z.union([
      z.string().max(4096),
      z.number().int().min(-2147483648).max(2147483647),
      z.null(),
    ]),
  })
  .strict();
export const AegisConstraintCheckSchema = z
  .object({
    finding: z.string().regex(/^ag-[a-f0-9]{32}$/),
    evidence: z.string().regex(/^ev-[a-f0-9]{32}$/),
    backend: z.literal('z3-solver/5.3.1'),
    scope: z.literal('necessary_sink_conditions'),
    constraints: z.array(AegisConstraintSchema).max(128),
    constraintHash: hash,
    state: z.enum(['sat', 'unsat', 'unknown']),
    reason: z.string().max(500),
  })
  .strict();
const summary = z
  .object({
    schemaVersion: z.literal('aegis-summary/1'),
    key: hash,
    method: ref,
    cwe: z.string().regex(/^CWE-\d+$/),
    returnParameters: z.array(z.number().int()).max(256),
    returnSources: z.array(ref).max(10000),
    heapFields: z.array(ref).max(10000),
    unknowns: z.array(z.string().max(32768)).max(20000),
  })
  .strict();
export const AegisReportSchema = z
  .object({
    schemaVersion: z.literal('aegis-report/1'),
    engineVersion: z.string().max(100),
    modelVersion: z.string().max(100),
    provenance: z
      .object({
        artifactHash: hash,
        programHash: hash,
        policyHash: hash,
        policy: AegisPolicySchema,
        dependencies: z
          .array(
            z
              .object({ name: z.string().max(2000), version: z.string().max(500), sha256: hash })
              .strict(),
          )
          .max(256),
        producer: z.string().max(200),
      })
      .strict(),
    status: z.enum(['complete', 'partial']),
    summaries: z.array(summary).max(10000),
    unknowns: z.array(z.string().max(32768)).max(50000),
    constraintChecks: z.array(AegisConstraintCheckSchema).max(16).optional(),
    findings: z
      .array(
        z
          .object({
            id: z.string().regex(/^ag-[a-f0-9]{32}$/),
            rule: z.string().max(200),
            cwe: z.string().regex(/^CWE-\d+$/),
            severity: z.enum(['high', 'medium']),
            confidence: z.enum(['low', 'medium', 'high']),
            verification: z.enum(['dataflow_candidate', 'control_review_required']),
            framework: z.enum(['java', 'jdbc', 'spring', 'bukkit']),
            evidence: z
              .object({
                id: z.string().regex(/^ev-[a-f0-9]{32}$/),
                source: ref,
                sink: ref,
                nodes: z.array(ref).min(1).max(4096),
                hops: z
                  .array(
                    z
                      .object({
                        from: ref,
                        to: ref,
                        kind: z.enum(['def_use', 'argument', 'return', 'heap', 'call']),
                        callsite: ref.optional(),
                      })
                      .strict(),
                  )
                  .max(4095),
                guards: z.array(guard).max(1000),
                assumptions: z.array(z.string().max(4000)).max(1000),
                feasibility: z
                  .object({
                    state: z.enum([
                      'feasible_under_assumptions',
                      'infeasible_under_assumptions',
                      'unknown',
                    ]),
                    reason: z.string().max(4000),
                    predicates: z.array(predicate).max(10000),
                  })
                  .strict(),
              })
              .strict(),
            location: z
              .object({
                file: ref,
                sourceFile: ref.nullable(),
                method: ref,
                line: z.number().int().positive().nullable(),
                offset: z.number().int().nonnegative().nullable(),
              })
              .strict(),
          })
          .strict(),
      )
      .max(5000),
    coverage: z
      .object({
        methods: z.number().int().nonnegative(),
        bodyMethods: z.number().int().nonnegative(),
        nodes: z.number().int().nonnegative(),
        queries: z.number().int().nonnegative(),
        steps: z.number().int().nonnegative(),
        memoHits: z.number().int().nonnegative(),
      })
      .strict(),
  })
  .strict();
export type AegisReportDto = z.infer<typeof AegisReportSchema>;
