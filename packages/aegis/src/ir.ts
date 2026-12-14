import { createHash } from 'node:crypto';
import { z } from 'zod';
import { constantBranches } from './constants.js';

export const ENGINE_VERSION = '0.2.0-candidate.3';
export const MODEL_VERSION = '2026-10-17.4';
export const digest = (value: unknown): string => {
  if (value && typeof value === 'object' && immutablePrograms.has(value)) {
    const hit = programHashes.get(value);
    if (hit) return hit;
    const hash = createHash('sha256').update(stable(value)).digest('hex');
    programHashes.set(value, hash);
    return hash;
  }
  return createHash('sha256').update(stable(value)).digest('hex');
};
export function stable(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(stable).join(',') + ']';
  return (
    '{' +
    Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => a.localeCompare(b, 'en'))
      .map(([k, v]) => JSON.stringify(k) + ':' + stable(v))
      .join(',') +
    '}'
  );
}
const signature = z
  .object({ owner: z.string(), name: z.string(), descriptor: z.string() })
  .strict();
export type Signature = z.infer<typeof signature>;
export const methodId = (s: Signature) => `${s.owner}.${s.name}${s.descriptor}`;
const node = z
  .object({
    id: z.string(),
    index: z.number().int(),
    op: z.string(),
    type: z.string().nullable(),
    offset: z.number().int().nonnegative().nullable(),
    line: z.number().int().positive().nullable(),
    // Each slot contains reaching definitions for one JVM operand, ordered receiver then arguments.
    inputs: z.array(z.array(z.string())),
    call: signature
      .extend({ dispatch: z.enum(['static', 'special', 'virtual', 'interface', 'dynamic']) })
      .optional(),
    field: signature.optional(),
    constant: z.union([z.string(), z.number(), z.boolean()]).nullable().optional(),
    target: z.string().optional(),
    bootstrap: z.string().optional(),
    lambdaTargets: z
      .array(
        signature.extend({
          kind: z.enum(['static', 'virtual', 'special', 'interface']).optional(),
        }),
      )
      .optional(),
    parameter: z.number().int().optional(), // -1 = receiver, otherwise Java argument ordinal
    increment: z.number().int().optional(),
    switchTargets: z
      .array(z.object({ key: z.number().int(), target: z.string() }).strict())
      .optional(),
    defaultTarget: z.string().optional(),
  })
  .strict();
const method = signature
  .extend({
    id: z.string(),
    file: z.string(),
    sourceFile: z.string().nullable(),
    access: z.number().int(),
    annotations: z.array(z.string()),
    parameters: z.array(z.string()),
    nodes: z.array(node),
    edges: z.array(
      z
        .object({ from: z.string(), to: z.string(), kind: z.enum(['normal', 'exception']) })
        .strict(),
    ),
    entry: z.string().nullable(),
    unknowns: z.array(z.string()),
  })
  .strict();
export const ProgramSchema = z
  .object({
    schemaVersion: z.literal('aegis-ir/1'),
    producer: z.string(),
    artifactHash: z.string().regex(/^[a-f0-9]{64}$/),
    toolchain: z
      .object({
        javaVersion: z.string(),
        libraries: z.array(
          z.object({ name: z.string(), sha256: z.string().regex(/^[a-f0-9]{64}$/) }).strict(),
        ),
      })
      .strict(),
    dependencies: z.array(
      z.object({ name: z.string(), version: z.string(), sha256: z.string() }).strict(),
    ),
    classes: z.array(
      z
        .object({
          name: z.string(),
          superName: z.string().nullable(),
          interfaces: z.array(z.string()),
          access: z.number().int(),
        })
        .strict(),
    ),
    methods: z.array(method).max(10000),
    unknowns: z.array(z.string()).max(10000),
  })
  .strict();
export type Program = z.infer<typeof ProgramSchema>;
export type Method = z.infer<typeof method>;
export type Node = z.infer<typeof node>;
const immutablePrograms = new WeakSet<object>();
const programHashes = new WeakMap<object, string>();

export function validateProgram(input: unknown): Program {
  if (input && typeof input === 'object' && immutablePrograms.has(input)) return input as Program;
  const p = ProgramSchema.parse(input),
    ids = new Set<string>();
  if (
    p.classes.length > 20000 ||
    p.methods.reduce((s, m) => s + m.nodes.length, 0) > 300000 ||
    p.methods.reduce((s, m) => s + m.edges.length, 0) > 2000000
  )
    throw new Error('ir_graph_budget');
  for (const c of p.classes) {
    if (ids.has(c.name)) throw new Error('duplicate_class');
    ids.add(c.name);
  }
  ids.clear();
  for (const m of p.methods) {
    if (m.id !== methodId(m) || ids.has(m.id)) throw new Error('invalid_method_identity');
    ids.add(m.id);
    const local = new Set(m.nodes.map((n) => n.id));
    if (local.size !== m.nodes.length || m.nodes.some((n) => n.id !== `${m.id}@${n.index}`))
      throw new Error('invalid_node_identity');
    if (m.parameters.some((id) => !local.has(id)) || (m.entry !== null && !local.has(m.entry)))
      throw new Error('invalid_entry_or_parameter');
    for (const n of m.nodes) {
      if (n.inputs.flat().some((id) => !local.has(id)) || (n.target && !local.has(n.target)))
        throw new Error('dangling_def_use');
      if (
        (n.defaultTarget && !local.has(n.defaultTarget)) ||
        n.switchTargets?.some((t) => !local.has(t.target))
      )
        throw new Error('dangling_switch_target');
    }
    if (m.edges.some((e) => !local.has(e.from) || !local.has(e.to)))
      throw new Error('dangling_cfg_edge');
  }
  // Validated graphs are immutable, so repeated demand queries can reuse validation
  // without cloning the entire graph at every evidence boundary.
  const pending: object[] = [p];
  while (pending.length) {
    const current = pending.pop()!;
    for (const value of Object.values(current))
      if (value && typeof value === 'object' && !Object.isFrozen(value)) pending.push(value);
    Object.freeze(current);
  }
  immutablePrograms.add(p);
  return p;
}

export class Graph {
  methods: Map<string, Method>;
  nodes = new Map<string, { method: Method; node: Node }>();
  classes: Map<string, Program['classes'][number]>;
  fieldStores = new Map<string, { method: Method; node: Node }[]>();
  arrayStores = new Map<string, Node[]>();
  returns = new Map<string, Node[]>();
  calls = new Map<string, Node[]>();
  successors = new Map<string, string[]>();
  reached = new Map<string, Set<string>>();
  private ancestors = new Map<string, Set<string>>();
  private subclasses = new Map<string, Set<string>>();
  private dispatchCache = new Map<string, { targets: Method[]; incomplete: boolean }>();
  constructor(public program: Program) {
    this.methods = new Map(program.methods.map((m) => [m.id, m]));
    this.classes = new Map(program.classes.map((c) => [c.name, c]));
    for (const c of program.classes) {
      const pending = [c.name],
        seen = new Set<string>();
      while (pending.length) {
        const name = pending.pop()!;
        if (seen.has(name)) continue;
        seen.add(name);
        const parent = this.classes.get(name);
        if (parent?.superName) pending.push(parent.superName);
        if (parent) pending.push(...parent.interfaces);
      }
      this.ancestors.set(c.name, seen);
      for (const parent of seen) {
        if (!this.subclasses.has(parent)) this.subclasses.set(parent, new Set());
        this.subclasses.get(parent)!.add(c.name);
      }
    }
    for (const method of program.methods) {
      const returns: Node[] = [],
        calls: Node[] = [],
        arrays: Node[] = [];
      for (const node of method.nodes) {
        this.nodes.set(node.id, { method, node });
        if (node.call) calls.push(node);
        if (/^(I|L|F|D|A)RETURN$/.test(node.op)) returns.push(node);
        if (
          [
            'AASTORE',
            'IASTORE',
            'LASTORE',
            'DASTORE',
            'FASTORE',
            'BASTORE',
            'CASTORE',
            'SASTORE',
          ].includes(node.op)
        )
          arrays.push(node);
        if (node.field && ['PUTSTATIC', 'PUTFIELD'].includes(node.op)) {
          const key = methodId(node.field);
          if (!this.fieldStores.has(key)) this.fieldStores.set(key, []);
          this.fieldStores.get(key)!.push({ method, node });
        }
      }
      this.returns.set(method.id, returns);
      this.calls.set(method.id, calls);
      this.arrayStores.set(method.id, arrays);
      for (const e of method.edges) {
        if (!this.successors.has(e.from)) this.successors.set(e.from, []);
        this.successors.get(e.from)!.push(e.to);
      }
      const pending = method.entry ? [method.entry] : [],
        seen = new Set<string>();
      while (pending.length) {
        const id = pending.pop()!;
        if (seen.has(id)) continue;
        seen.add(id);
        pending.push(...(this.successors.get(id) ?? []));
      }
      this.reached.set(method.id, seen);
    }
    for (const method of program.methods) {
      const selected = constantBranches(this, method);
      if (!selected.size) continue;
      const exceptionEdges = new Set(
        method.edges.filter((e) => e.kind === 'exception').map((e) => e.from + '\0' + e.to),
      );
      for (const [from, to] of selected)
        this.successors.set(
          from,
          (this.successors.get(from) ?? []).filter(
            (next) => next === to || exceptionEdges.has(from + '\0' + next),
          ),
        );
      const pending = method.entry ? [method.entry] : [],
        seen = new Set<string>();
      while (pending.length) {
        const id = pending.pop()!;
        if (seen.has(id)) continue;
        seen.add(id);
        pending.push(...(this.successors.get(id) ?? []));
      }
      this.reached.set(method.id, seen);
    }
  }
  subtype(type: string, parent: string, visited = new Set<string>()): boolean {
    if (type === parent) return true;
    return this.ancestors.get(type)?.has(parent) ?? false;
  }
  dispatch(n: Node): { targets: Method[]; incomplete: boolean } {
    if (!n.call || n.call.dispatch === 'dynamic') return { targets: [], incomplete: true };
    const c = n.call;
    const lambdas = this.lambdaOrigins(n);
    if (lambdas.creators.length) {
      const methods = new Map<string, Method>();
      let incomplete = lambdas.unknown;
      for (const creator of lambdas.creators)
        for (const impl of creator.lambdaTargets ?? []) {
          if (impl.name === '<init>') {
            incomplete = true;
            continue;
          }
          const target = this.methods.get(methodId(impl));
          if (target?.entry) methods.set(target.id, target);
          else incomplete = true;
        }
      return {
        targets: [...methods.values()].sort((a, b) => a.id.localeCompare(b.id)),
        incomplete,
      };
    }
    const key = c.dispatch + ':' + methodId(c),
      cached = this.dispatchCache.get(key);
    if (cached) return cached;
    if (c.dispatch === 'static' || c.dispatch === 'special') {
      const m = this.methods.get(methodId(c));
      const result = { targets: m ? [m] : [], incomplete: !m || !m.entry };
      this.dispatchCache.set(key, result);
      return result;
    }
    const resolved = new Map<string, Method>();
    const lookup = (type: string, visited = new Set<string>()): void => {
      if (visited.has(type)) return;
      visited.add(type);
      const own = this.methods.get(methodId({ ...c, owner: type }));
      if (own && !(own.access & (0x0400 | 0x0008))) {
        resolved.set(own.id, own);
        return;
      }
      const klass = this.classes.get(type);
      for (const parent of [klass?.superName, ...(klass?.interfaces ?? [])])
        if (parent) lookup(parent, visited);
    };
    for (const type of this.subclasses.get(c.owner) ?? []) lookup(type);
    const targets = [...resolved.values()];
    // Open world: unseen implementations can exist unless the declared class/method is final.
    const declared = this.methods.get(methodId(c));
    const result = {
      targets: targets.sort((a, b) => a.id.localeCompare(b.id)),
      incomplete:
        !targets.length ||
        !(this.classes.get(c.owner)?.access! & 0x0010 || declared?.access! & 0x0010),
    };
    this.dispatchCache.set(key, result);
    return result;
  }
  allocationSites(id: string, limit = 256): { sites: Set<string>; unknown: boolean } {
    const pending = [id],
      seen = new Set<string>(),
      sites = new Set<string>();
    let unknown = false;
    while (pending.length) {
      const value = pending.pop()!;
      if (seen.has(value)) continue;
      seen.add(value);
      if (seen.size > limit) {
        unknown = true;
        break;
      }
      const n = this.nodes.get(value)?.node;
      if (!n) {
        unknown = true;
        continue;
      }
      if (['NEW', 'ANEWARRAY', 'NEWARRAY', 'MULTIANEWARRAY'].includes(n.op)) {
        sites.add(n.id);
        continue;
      }
      if (
        [
          'ALOAD',
          'ASTORE',
          'CHECKCAST',
          'DUP',
          'DUP_X1',
          'DUP_X2',
          'DUP2',
          'DUP2_X1',
          'DUP2_X2',
        ].includes(n.op)
      ) {
        pending.push(...n.inputs.flat());
        continue;
      }
      if (n.op === 'ACONST_NULL') continue;
      unknown = true;
    }
    return { sites, unknown };
  }
  mayAlias(left: string[], right: string[]): { possible: boolean; precise: boolean } {
    const a = left.map((id) => this.allocationSites(id)),
      b = right.map((id) => this.allocationSites(id));
    const precise =
      left.length > 0 &&
      right.length > 0 &&
      a.every((x) => !x.unknown) &&
      b.every((x) => !x.unknown);
    if (!precise) return { possible: true, precise: false };
    return {
      possible: a.some((x) => b.some((y) => [...x.sites].some((site) => y.sites.has(site)))),
      precise: true,
    };
  }
  lambdaOrigins(call: Node): { creators: Node[]; unknown: boolean } {
    if (!call.call || ['static', 'special', 'dynamic'].includes(call.call.dispatch))
      return { creators: [], unknown: true };
    const pending = [...(call.inputs[0] ?? [])],
      seen = new Set<string>(),
      creators: Node[] = [];
    let unknown = false;
    while (pending.length) {
      const id = pending.pop()!;
      if (seen.has(id)) continue;
      seen.add(id);
      if (seen.size > 256) {
        unknown = true;
        break;
      }
      const node = this.nodes.get(id)?.node;
      if (!node) {
        unknown = true;
        continue;
      }
      if (
        node.bootstrap?.startsWith('java/lang/invoke/LambdaMetafactory.') &&
        node.call?.name === call.call.name &&
        node.lambdaTargets?.length
      ) {
        creators.push(node);
        continue;
      }
      if (['ALOAD', 'ASTORE', 'CHECKCAST', 'DUP'].includes(node.op))
        pending.push(...node.inputs.flat());
      else unknown = true;
    }
    return { creators, unknown };
  }
  bindArgument(call: Node, target: Method, ordinal: number): string[] {
    const origins = this.lambdaOrigins(call);
    if (!origins.creators.length)
      return (
        call.inputs[ordinal + (['static', 'dynamic'].includes(call.call!.dispatch) ? 0 : 1)] ?? []
      );
    const values = new Set<string>();
    for (const creator of origins.creators)
      for (const impl of creator.lambdaTargets ?? []) {
        if (methodId(impl) !== target.id) continue;
        const slots = [...creator.inputs, ...call.inputs.slice(1)],
          index = ordinal + (impl.kind === 'static' ? 0 : 1);
        for (const id of slots[index] ?? []) values.add(id);
      }
    return [...values].sort();
  }
}
