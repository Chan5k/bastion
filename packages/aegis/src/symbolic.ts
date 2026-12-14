import { init, killThreads } from 'z3-solver';
import { z } from 'zod';
import { AegisConstraintSchema, AegisConstraintCheckSchema } from '@bastion/shared';
import { Graph, digest, type Program } from './ir.js';
import type { AegisReport } from './engine.js';
import { reachable } from './controls.js';
import { constantEvaluator } from './constants.js';

export const ConstraintSchema = AegisConstraintSchema;
export type Constraint = z.infer<typeof ConstraintSchema>;
export const ConstraintCheckSchema = AegisConstraintCheckSchema;
export type ConstraintCheck = z.infer<typeof ConstraintCheckSchema>;

/** Only required normal CFG edges are translated. SAT does not establish a complete executable path. */
export function necessaryConstraints(graph: Graph, sink: string): Constraint[] {
  const owner = graph.nodes.get(sink);
  if (!owner || !owner.method.entry || owner.method.unknowns.length) return [];
  const m = owner.method,
    constant = constantEvaluator(graph),
    out: Constraint[] = [];
  const canonical = (id: string, seen = new Set<string>()): string => {
    if (seen.has(id)) return id;
    seen.add(id);
    const n = graph.nodes.get(id)?.node;
    return n &&
      ['ALOAD', 'ASTORE', 'ILOAD', 'ISTORE', 'CHECKCAST'].includes(n.op) &&
      n.inputs.flat().length === 1
      ? canonical(n.inputs.flat()[0]!, seen)
      : id;
  };
  for (const branch of m.nodes) {
    if (
      !branch.target ||
      ![
        'IFEQ',
        'IFNE',
        'IFNULL',
        'IFNONNULL',
        'IFLT',
        'IFGE',
        'IF_ICMPEQ',
        'IF_ICMPNE',
        'IF_ICMPLT',
        'IF_ICMPGE',
      ].includes(branch.op) ||
      branch.inputs.some((v) => v.length !== 1)
    )
      continue;
    for (const edge of m.edges.filter((e) => e.from === branch.id && e.kind === 'normal')) {
      if (reachable(m, m.entry!, sink, undefined, [edge.from, edge.to])) continue;
      const taken = edge.to === branch.target,
        first = branch.inputs[0]?.[0];
      if (!first) continue;
      const id = canonical(first),
        n = graph.nodes.get(id)?.node;
      const equal = ['IFEQ', 'IFNULL', 'IF_ICMPEQ'].includes(branch.op) === taken;
      if (['IFNULL', 'IFNONNULL'].includes(branch.op)) {
        out.push({ variable: id, domain: 'reference', op: equal ? 'eq' : 'ne', value: null });
        continue;
      }
      if (
        ['IFEQ', 'IFNE'].includes(branch.op) &&
        n?.call?.owner === 'java/lang/String' &&
        n.inputs[0]?.length === 1 &&
        n.inputs[1]?.length === 1
      ) {
        const value = constant(n.inputs[1][0]!);
        const op = (
          { equals: 'eq', contains: 'contains', startsWith: 'prefix', endsWith: 'suffix' } as const
        )[n.call.name as 'equals'];
        // Normal completion of an instance method also requires a non-null receiver.
        const expected =
          n.call.name === 'equals'
            ? '(Ljava/lang/Object;)Z'
            : n.call.name === 'contains'
              ? '(Ljava/lang/CharSequence;)Z'
              : '(Ljava/lang/String;)Z';
        if (
          op &&
          n.call.descriptor === expected &&
          typeof value === 'string' &&
          value.length <= 4096
        ) {
          const variable = canonical(n.inputs[0][0]!);
          out.push({ variable, domain: 'reference', op: 'ne', value: null });
          out.push({
            variable,
            domain: 'string',
            op: equal
              ? (
                  {
                    eq: 'ne',
                    contains: 'not_contains',
                    prefix: 'not_prefix',
                    suffix: 'not_suffix',
                  } as const
                )[op]
              : op,
            value,
          });
          continue;
        }
      }
      const value = branch.op.startsWith('IF_ICMP') ? constant(branch.inputs[1]![0]!) : 0;
      if (
        typeof value !== 'number' ||
        !Number.isInteger(value) ||
        value < -2147483648 ||
        value > 2147483647
      )
        continue;
      const ordering = branch.op.endsWith('LT') || branch.op.endsWith('GE'),
        less = branch.op.endsWith('LT') === taken;
      if (
        n?.call?.owner === 'java/lang/String' &&
        n.call.name === 'length' &&
        n.inputs[0]?.length === 1 &&
        ordering
      ) {
        const variable = canonical(n.inputs[0][0]!);
        out.push({ variable, domain: 'reference', op: 'ne', value: null });
        out.push({ variable, domain: 'string', op: less ? 'length_lt' : 'length_ge', value });
      } else if (
        n?.type === 'I' ||
        n?.type === 'Z' ||
        n?.type === 'B' ||
        n?.type === 'S' ||
        n?.type === 'C'
      )
        out.push({
          variable: id,
          domain: 'int32',
          op: ordering ? (less ? 'lt' : 'ge') : equal ? 'eq' : 'ne',
          value,
        });
    }
  }
  return [...new Map(out.map((c) => [digest(c), c])).values()].sort((a, b) =>
    digest(a).localeCompare(digest(b)),
  );
}

async function solveInModule(
  input: Constraint[],
  timeoutMs = 250,
  signal?: AbortSignal,
  provided?: Awaited<ReturnType<typeof init>>,
): Promise<Pick<ConstraintCheck, 'state' | 'reason'>> {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 5000)
    throw new Error('invalid_solver_budget');
  const parsed = z.array(ConstraintSchema).max(128).safeParse(input);
  if (!parsed.success)
    return { state: 'unknown', reason: 'unsupported_or_over_budget_constraints' };
  if (signal?.aborted) return { state: 'unknown', reason: 'cancelled' };
  if (!input.length) return { state: 'unknown', reason: 'no_modeled_necessary_conditions' };
  let api: Awaited<ReturnType<typeof init>> | undefined;
  try {
    api = provided ?? (await init());
    const ctx = new api.Context('aegis'),
      solver = new ctx.Solver();
    solver.set('timeout', timeoutMs);
    solver.set('rlimit', 100000);
    const indices = new Map<string, number>();
    for (const c of parsed.data) {
      if (!indices.has(c.variable)) indices.set(c.variable, indices.size);
      const name = 'v' + indices.get(c.variable),
        nil = ctx.Bool.const(name + '_null');
      if (c.domain === 'reference' && c.value === null && ['eq', 'ne'].includes(c.op)) {
        solver.add(c.op === 'eq' ? nil : ctx.Not(nil));
        continue;
      }
      if (
        c.domain === 'int32' &&
        typeof c.value === 'number' &&
        ['eq', 'ne', 'lt', 'ge'].includes(c.op)
      ) {
        const v = ctx.Int.const(name + '_int');
        solver.add(v.ge(-2147483648), v.le(2147483647));
        solver.add(
          c.op === 'eq'
            ? v.eq(c.value)
            : c.op === 'ne'
              ? v.neq(c.value)
              : c.op === 'lt'
                ? v.lt(c.value)
                : v.ge(c.value),
        );
        continue;
      }
      if (c.domain === 'string') {
        const v = ctx.String.const(name + '_string');
        solver.add(ctx.Not(nil));
        if (['length_lt', 'length_ge'].includes(c.op))
          return { state: 'unknown', reason: 'java_utf16_length_requires_code_unit_theory' };
        // Z3 strings are Unicode code points; restrict this translation to ASCII literals.
        // Java UTF-16 length predicates are only valid with an explicit ASCII input assumption.
        if (
          typeof c.value === 'string' &&
          [...c.value].every((character) => character.charCodeAt(0) <= 127)
        ) {
          const literal = ctx.String.val(c.value),
            positive = c.op.replace('not_', '');
          const expression =
            positive === 'eq'
              ? v.eq(literal)
              : positive === 'ne'
                ? v.neq(literal)
                : positive === 'contains'
                  ? v.contains(literal)
                  : positive === 'prefix'
                    ? literal.prefixOf(v)
                    : positive === 'suffix'
                      ? literal.suffixOf(v)
                      : undefined;
          if (expression) {
            solver.add(c.op.startsWith('not_') ? ctx.Not(expression) : expression);
            continue;
          }
        }
      }
      return { state: 'unknown', reason: 'unsupported_constraint_semantics' };
    }
    const abandon = () => {
      if (api) void killThreads(api.em);
    };
    signal?.addEventListener('abort', abandon, { once: true });
    try {
      const state = await solver.check();
      return {
        state,
        reason:
          state === 'unknown'
            ? 'solver_resource_limit_or_unsupported_theory'
            : 'Necessary conditions only; SAT is not a complete path proof. Non-ASCII literal and UTF-16 length constraints are unsupported.',
      };
    } finally {
      signal?.removeEventListener('abort', abandon);
    }
  } catch {
    return { state: 'unknown', reason: signal?.aborted ? 'cancelled' : 'solver_failed' };
  } finally {
    if (api && !provided) await killThreads(api.em);
  }
}
export async function solveConstraints(input: Constraint[], timeoutMs = 250, signal?: AbortSignal) {
  return solveInModule(input, timeoutMs, signal);
}

export async function verifySelective(
  report: AegisReport,
  program: Program,
  signal?: AbortSignal,
): Promise<AegisReport> {
  const graph = new Graph(program),
    checks: ConstraintCheck[] = [];
  let api: Awaited<ReturnType<typeof init>> | undefined;
  try {
    for (const finding of report.findings.slice(0, 16)) {
      if (signal?.aborted) break;
      const constraints = necessaryConstraints(graph, finding.evidence.sink);
      if (!constraints.length || constraints.length > 128) continue;
      try {
        api ??= await init();
        checks.push({
          finding: finding.id,
          evidence: finding.evidence.id,
          backend: 'z3-solver/5.3.1',
          scope: 'necessary_sink_conditions',
          constraints,
          constraintHash: digest(constraints),
          ...(await solveInModule(constraints, 250, signal, api)),
        });
      } catch {
        checks.push({
          finding: finding.id,
          evidence: finding.evidence.id,
          backend: 'z3-solver/5.3.1',
          scope: 'necessary_sink_conditions',
          constraints,
          constraintHash: digest(constraints),
          state: 'unknown',
          reason: 'solver_initialization_failed',
        });
        break;
      }
    }
  } finally {
    if (api) await killThreads(api.em);
  }
  return { ...report, constraintChecks: checks };
}
