import type { Graph, Method, Node } from './ir.js';
import { permission } from './models.js';
import { constantEvaluator } from './constants.js';

export interface Guard {
  branch: string;
  check: string;
  enforced: boolean;
  assumptions: string[];
}
export function reachable(
  m: Method,
  from: string,
  to: string,
  removed?: string,
  removedEdge?: [string, string],
): boolean {
  const pending = [from],
    seen = new Set<string>();
  while (pending.length) {
    const id = pending.pop()!;
    if (id === removed || seen.has(id)) continue;
    if (id === to) return true;
    seen.add(id);
    for (const e of m.edges)
      if (e.from === id && !(removedEdge && e.from === removedEdge[0] && e.to === removedEdge[1]))
        pending.push(e.to);
  }
  return false;
}
// Exception edges participate: a catch handler must not bypass a permission denial.
export function guards(
  graph: Graph,
  m: Method,
  operation: Node,
  options: { sender?: (id: string) => boolean; permission?: string } = {},
): Guard[] {
  if (!m.entry) return [];
  const out: Guard[] = [];
  const isCommandSender = (id: string, seen = new Set<string>()): boolean => {
    if (seen.has(id)) return false;
    seen.add(id);
    const n = graph.nodes.get(id)?.node;
    if (!n) return false;
    if (n.op === 'PARAM')
      return (
        n.parameter === 0 &&
        ['Lorg/bukkit/command/CommandSender;', 'Lorg/bukkit/entity/Player;'].includes(n.type ?? '')
      );
    return (
      ['ALOAD', 'ASTORE', 'CHECKCAST', 'DUP'].includes(n.op) &&
      n.inputs.flat().length > 0 &&
      n.inputs.flat().every((x) => isCommandSender(x, new Set(seen)))
    );
  };
  const origins = (id: string, seen = new Set<string>()): Node[] => {
    if (seen.has(id)) return [];
    seen.add(id);
    const n = graph.nodes.get(id)?.node;
    if (!n) return [];
    if (permission(n)) return [n];
    return ['ILOAD', 'ISTORE'].includes(n.op)
      ? n.inputs.flat().flatMap((x) => origins(x, seen))
      : [];
  };
  for (const branch of m.nodes.filter((n) => ['IFEQ', 'IFNE'].includes(n.op) && n.target)) {
    const checks = branch.inputs.flat().flatMap((id) => origins(id));
    const success =
      branch.op === 'IFNE'
        ? branch.target
        : m.edges.find((e) => e.from === branch.id && e.kind === 'normal' && e.to !== branch.target)
            ?.to;
    for (const check of checks) {
      const enforced =
        !m.unknowns.length &&
        !!check.inputs[0]?.length &&
        check.inputs[0].every((id) => (options.sender ?? isCommandSender)(id)) &&
        (!options.permission ||
          (!!check.inputs[1]?.length &&
            check.inputs[1].every((id) => constantEvaluator(graph)(id) === options.permission))) &&
        !!success &&
        reachable(m, m.entry, operation.id) &&
        !reachable(m, m.entry, operation.id, check.id) &&
        !reachable(m, m.entry, operation.id, branch.id) &&
        !reachable(m, m.entry, operation.id, undefined, [branch.id, success]);
      out.push({
        branch: branch.id,
        check: check.id,
        enforced,
        assumptions: [
          'Permission model assumes Bukkit hasPermission enforces the intended permission for this sender; command policy and authentication require review.',
        ],
      });
    }
  }
  return out.sort((a, b) => a.branch.localeCompare(b.branch));
}

export interface Predicate {
  variable: string;
  op: 'eq' | 'ne' | 'lt' | 'ge';
  value: string | number | null;
}
export interface Feasibility {
  state: 'feasible_under_assumptions' | 'infeasible_under_assumptions' | 'unknown';
  reason: string;
}
/** Selective conjunction solver. No whole-program symbolic execution; unsupported domains stay unknown. */
export function solve(predicates: Predicate[], budget = 1000): Feasibility {
  if (predicates.length > budget) return { state: 'unknown', reason: 'constraint_budget' };
  const variables = new Map<string, Predicate[]>();
  for (const p of predicates) variables.set(p.variable, [...(variables.get(p.variable) ?? []), p]);
  let unsupported = false;
  for (const values of variables.values()) {
    const eq = values.filter((p) => p.op === 'eq');
    if (
      eq.some((p) => p.value !== eq[0]!.value) ||
      (eq.length && values.some((p) => p.op === 'ne' && p.value === eq[0]!.value))
    )
      return { state: 'infeasible_under_assumptions', reason: 'contradictory_equality' };
    const numeric = values.filter((p) => ['lt', 'ge'].includes(p.op));
    if (numeric.some((p) => typeof p.value !== 'number' || !Number.isFinite(p.value))) {
      unsupported = true;
      continue;
    }
    const lower = Math.max(
      -Infinity,
      ...numeric.filter((p) => p.op === 'ge').map((p) => p.value as number),
    );
    const upper = Math.min(
      Infinity,
      ...numeric.filter((p) => p.op === 'lt').map((p) => p.value as number),
    );
    if (
      lower >= upper ||
      (eq.length &&
        typeof eq[0]!.value === 'number' &&
        ((eq[0]!.value as number) < lower || (eq[0]!.value as number) >= upper))
    )
      return { state: 'infeasible_under_assumptions', reason: 'contradictory_numeric_bounds' };
    if (numeric.length && eq.length && typeof eq[0]!.value !== 'number') unsupported = true;
  }
  return {
    state: unsupported ? 'unknown' : 'feasible_under_assumptions',
    reason: unsupported
      ? 'unsupported_constraint_domain'
      : 'conjunction_satisfiable; path extraction and unmodeled semantics are outside this result',
  };
}

/** Derive necessary branch predicates from edges every entry-to-operation CFG path must cross. */
export function selectiveFeasibility(
  graph: Graph,
  m: Method,
  operation: Node,
): Feasibility & { predicates: Predicate[] } {
  const predicates: Predicate[] = [];
  if (m.unknowns.length)
    return {
      state: 'unknown',
      reason: 'Frontend limitations prevent reliable path predicates.',
      predicates,
    };
  const canonical = (id: string, seen = new Set<string>()): string => {
    if (seen.has(id)) return id;
    seen.add(id);
    const n = graph.nodes.get(id)?.node;
    if (n && /^(A|I|L|F|D)(LOAD|STORE)$/.test(n.op) && n.inputs.flat().length === 1)
      return canonical(n.inputs.flat()[0]!, seen);
    return id;
  };
  if (!m.entry) return { state: 'unknown', reason: 'no_body', predicates };
  for (const branch of m.nodes.filter(
    (n) =>
      ['IFEQ', 'IFNE', 'IFNULL', 'IFNONNULL'].includes(n.op) &&
      n.target &&
      n.inputs[0]?.length === 1,
  )) {
    const normal = m.edges.filter((e) => e.from === branch.id && e.kind === 'normal');
    for (const edge of normal) {
      if (reachable(m, m.entry, operation.id, undefined, [edge.from, edge.to])) continue;
      const taken = edge.to === branch.target;
      const equality = ['IFEQ', 'IFNULL'].includes(branch.op) === taken;
      predicates.push({
        variable: canonical(branch.inputs[0]![0]!),
        op: equality ? 'eq' : 'ne',
        value: ['IFNULL', 'IFNONNULL'].includes(branch.op) ? null : 0,
      });
    }
  }
  const solved = solve(predicates);
  if (solved.state === 'infeasible_under_assumptions') return { ...solved, predicates };
  return {
    state: 'unknown',
    reason:
      'Necessary predicates are satisfiable; a correlated interprocedural path and unsupported operations still require investigation.',
    predicates,
  };
}
