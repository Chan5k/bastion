import { Graph, digest, ENGINE_VERSION, MODEL_VERSION, type Method, type Node } from './ir.js';
import { argument, source, transfer } from './models.js';

export interface MethodSummary {
  schemaVersion: 'aegis-summary/1';
  key: string;
  method: string;
  cwe: string;
  returnParameters: number[];
  returnSources: string[];
  heapFields: string[];
  unknowns: string[];
}
export class IncrementalSummaryCache {
  private entries = new Map<string, { value: MethodSummary; bytes: number }>();
  private bytes = 0;
  constructor(
    private maxBytes = 2 * 1024 ** 2,
    private maxEntries = 256,
  ) {
    if (
      !Number.isSafeInteger(maxBytes) ||
      maxBytes < 1024 ||
      maxBytes > 32 * 1024 ** 2 ||
      !Number.isSafeInteger(maxEntries) ||
      maxEntries < 1 ||
      maxEntries > 4096
    )
      throw new Error('invalid_summary_cache_budget');
  }
  get(key: string): MethodSummary | undefined {
    const hit = this.entries.get(key);
    if (!hit) return;
    this.entries.delete(key);
    this.entries.set(key, hit);
    return structuredClone(hit.value);
  }
  set(value: MethodSummary) {
    if (value.unknowns.length) return;
    const bytes = Buffer.byteLength(JSON.stringify(value));
    if (bytes > this.maxBytes) return;
    const old = this.entries.get(value.key);
    if (old) {
      this.bytes -= old.bytes;
      this.entries.delete(value.key);
    }
    this.entries.set(value.key, { value: structuredClone(value), bytes });
    this.bytes += bytes;
    while (this.bytes > this.maxBytes || this.entries.size > this.maxEntries) {
      const key = this.entries.keys().next().value!,
        entry = this.entries.get(key)!;
      this.bytes -= entry.bytes;
      this.entries.delete(key);
    }
  }
  clear() {
    this.entries.clear();
    this.bytes = 0;
  }
}
/** Lazy conservative argument-to-return summaries; unresolved effects prohibit pruning. */
export class SummaryStore {
  private cache = new Map<string, MethodSummary>();
  private active = new Set<string>();
  private environmentHash: string;
  private fingerprints = new Map<string, string>();
  hits = 0;
  constructor(
    private graph: Graph,
    private maxSteps = 10000,
    private maxDepth = 3,
    private shared?: IncrementalSummaryCache,
  ) {
    this.environmentHash = digest([
      graph.program.classes,
      graph.program.dependencies,
      graph.program.producer,
      graph.program.toolchain,
    ]);
  }
  private fingerprint(method: Method, depth: number, active = new Set<string>()): string {
    const key = method.id + ':' + depth,
      hit = this.fingerprints.get(key);
    if (hit) return hit;
    if (active.has(method.id) || depth >= this.maxDepth) return digest([method, 'boundary']);
    const next = new Set([...active, method.id]);
    const calls = (this.graph.calls.get(method.id) ?? []).map((n) => {
      const d = this.graph.dispatch(n);
      return [n.call, d.incomplete, d.targets.map((t) => this.fingerprint(t, depth + 1, next))];
    });
    const value = digest([method, calls]);
    this.fingerprints.set(key, value);
    return value;
  }
  values(): MethodSummary[] {
    return [...this.cache.values()].sort((a, b) => a.key.localeCompare(b.key));
  }
  get(method: Method, cwe: string, depth = 0): MethodSummary {
    const key = digest([
      this.environmentHash,
      this.fingerprint(method, depth),
      method.id,
      cwe,
      ENGINE_VERSION,
      MODEL_VERSION,
      this.maxSteps,
      this.maxDepth,
      depth,
    ]);
    const hit = this.cache.get(key);
    if (hit) {
      this.hits++;
      return hit;
    }
    const reused = this.shared?.get(key);
    if (reused) {
      this.hits++;
      this.cache.set(key, reused);
      return reused;
    }
    const parameters = new Set<number>(),
      sources = new Set<string>(),
      fields = new Set<string>(),
      unknowns = new Set(method.unknowns);
    const allParameters = () =>
      method.nodes.filter((n) => n.op === 'PARAM').forEach((n) => parameters.add(n.parameter!));
    const result = (): MethodSummary => ({
      schemaVersion: 'aegis-summary/1',
      key,
      method: method.id,
      cwe,
      returnParameters: [...parameters].sort((a, b) => a - b),
      returnSources: [...sources].sort(),
      heapFields: [...fields].sort(),
      unknowns: [...unknowns].sort(),
    });
    if (depth >= this.maxDepth || this.active.has(method.id + cwe)) {
      allParameters();
      unknowns.add('summary_context_or_recursion_budget');
      return result();
    }
    this.active.add(method.id + cwe);
    let steps = 0;
    const pending = method.nodes
        .filter((n) => /^(I|L|F|D|A)RETURN$/.test(n.op))
        .flatMap((n) => n.inputs.flat()),
      seen = new Set<string>();
    const enqueue = (n: Node) => pending.push(...n.inputs.flat());
    while (pending.length) {
      if (++steps > this.maxSteps) {
        unknowns.add('summary_step_budget');
        allParameters();
        break;
      }
      const id = pending.pop()!;
      if (seen.has(id)) continue;
      seen.add(id);
      const n = this.graph.nodes.get(id)!.node;
      if (n.op === 'PARAM') {
        parameters.add(n.parameter!);
        continue;
      }
      if (source(n, method)) {
        sources.add(id);
        continue;
      }
      if (n.field) fields.add(`${n.field.owner}.${n.field.name}:${n.field.descriptor}`);
      if (
        [
          'GETFIELD',
          'GETSTATIC',
          'NEW',
          'AALOAD',
          'IALOAD',
          'LALOAD',
          'DALOAD',
          'FALOAD',
          'BALOAD',
          'CALOAD',
          'SALOAD',
        ].includes(n.op)
      ) {
        unknowns.add('summary_heap_effect_unresolved');
        allParameters();
        enqueue(n);
        continue;
      }
      if (!n.call) {
        enqueue(n);
        continue;
      }
      const model = transfer(n, cwe);
      if (model === 'sanitized') continue;
      const dispatch = this.graph.dispatch(n);
      if (!dispatch.targets.length) {
        if (model === 'unknown') unknowns.add('summary_unmodeled_call:' + id);
        enqueue(n);
        continue;
      }
      if (dispatch.incomplete) unknowns.add('summary_open_dispatch:' + id);
      for (const target of dispatch.targets) {
        const summary = this.get(target, cwe, depth + 1);
        for (const ordinal of summary.returnParameters)
          pending.push(...this.graph.bindArgument(n, target, ordinal));
        summary.returnSources.forEach((s) => sources.add(s));
        summary.heapFields.forEach((f) => fields.add(f));
        summary.unknowns.forEach((u) => unknowns.add(u));
      }
    }
    this.active.delete(method.id + cwe);
    const summary = result();
    this.cache.set(key, summary);
    this.shared?.set(summary);
    return summary;
  }
}
