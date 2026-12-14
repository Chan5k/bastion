import { digest, ENGINE_VERSION, MODEL_VERSION, type Program } from './ir.js';
import { analyze, PolicySchema, type Policy, type AegisReport } from './engine.js';
import { IncrementalSummaryCache } from './summaries.js';

/** Whole-program invalidation is intentional until transitive summary invalidation is proven sound. */
export class AnalysisCache {
  private entries = new Map<string, AegisReport>();
  private summaryScopes = new Map<string, IncrementalSummaryCache>();
  private resultTenants = new Map<string, string>();
  constructor(private maxEntries = 8) {
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 100)
      throw new Error('invalid_cache_budget');
  }
  key(tenant: string, program: Program, policy: Partial<Policy> = {}): string {
    if (!tenant.trim()) throw new Error('tenant_required');
    return digest([tenant, program, ENGINE_VERSION, MODEL_VERSION, PolicySchema.parse(policy)]);
  }
  run(
    tenant: string,
    program: Program,
    policy: Partial<Policy> = {},
    signal?: AbortSignal,
  ): AegisReport {
    signal?.throwIfAborted();
    const key = this.key(tenant, program, policy),
      hit = this.entries.get(key);
    if (hit) {
      this.entries.delete(key);
      this.entries.set(key, hit);
      return structuredClone(hit);
    }
    const tenantHash = digest(tenant);
    let summaries = this.summaryScopes.get(tenantHash);
    if (!summaries) {
      summaries = new IncrementalSummaryCache();
      this.summaryScopes.set(tenantHash, summaries);
      while (this.summaryScopes.size > this.maxEntries)
        this.summaryScopes.delete(this.summaryScopes.keys().next().value!);
    }
    const report = analyze(program, { policy, signal, summaryCache: summaries });
    if (
      !report.unknowns.some((u) =>
        /^(cancelled|deadline|step_budget|finding_budget|context_budget|path_budget|dependency_depth_budget)/.test(
          u,
        ),
      )
    ) {
      this.entries.set(key, structuredClone(report));
      this.resultTenants.set(key, tenantHash);
      while (this.entries.size > this.maxEntries) {
        const oldest = this.entries.keys().next().value!;
        this.entries.delete(oldest);
        this.resultTenants.delete(oldest);
      }
    }
    return report;
  }
  clearTenant(tenant: string): void {
    // Do not retain plaintext tenant identifiers; clear all in-memory research entries.
    if (!tenant.trim()) throw new Error('tenant_required');
    const tenantHash = digest(tenant);
    this.summaryScopes.delete(tenantHash);
    for (const [key, owner] of this.resultTenants)
      if (owner === tenantHash) {
        this.entries.delete(key);
        this.resultTenants.delete(key);
      }
  }
}
