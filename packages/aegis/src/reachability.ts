import { Graph, methodId } from './ir.js';
import { source } from './models.js';

/** Context-insensitive overapproximation used only to prune queries with no modeled source. */
export function taintReachability(
  graph: Graph,
  maxEdges = 2_000_000,
): { values: Set<string> | null; sources: number } {
  const users = new Map<string, string[]>(),
    pending: string[] = [];
  let edges = 0;
  const link = (from: string, to: string) => {
    if (++edges > maxEdges) throw new Error('reachability_budget');
    if (!users.has(from)) users.set(from, []);
    users.get(from)!.push(to);
  };
  try {
    for (const { method, node: n } of graph.nodes.values()) {
      if (source(n, method)) pending.push(n.id);
      for (const id of n.inputs.flat()) link(id, n.id);
      if (n.field && ['PUTFIELD', 'PUTSTATIC'].includes(n.op))
        for (const id of n.inputs.at(-1) ?? []) link(id, '#field:' + methodId(n.field));
      if (n.field && ['GETFIELD', 'GETSTATIC'].includes(n.op))
        link('#field:' + methodId(n.field), n.id);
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
        ].includes(n.op)
      )
        for (const id of n.inputs[2] ?? []) {
          link(id, '#array:' + method.id);
          for (const receiver of n.inputs[0] ?? [])
            for (const root of graph.allocationSites(receiver).sites) link(id, root);
        }
      if (
        ['AALOAD', 'IALOAD', 'LALOAD', 'DALOAD', 'FALOAD', 'BALOAD', 'CALOAD', 'SALOAD'].includes(
          n.op,
        )
      )
        link('#array:' + method.id, n.id);
      if (n.call) {
        for (const target of graph.dispatch(n).targets) {
          for (const parameter of target.parameters) {
            const p = graph.nodes.get(parameter)!.node;
            for (const id of graph.bindArgument(n, target, p.parameter!)) link(id, parameter);
          }
          for (const ret of graph.returns.get(target.id) ?? []) link(ret.id, n.id);
        }
        if (!['static', 'dynamic'].includes(n.call.dispatch)) {
          for (const receiver of n.inputs[0] ?? [])
            for (const root of graph.allocationSites(receiver).sites)
              for (const id of n.inputs.slice(1).flat()) link(id, root);
        }
      }
    }
    const sources = pending.length,
      seen = new Set<string>();
    while (pending.length) {
      const id = pending.pop()!;
      if (seen.has(id)) continue;
      seen.add(id);
      pending.push(...(users.get(id) ?? []));
    }
    return { values: seen, sources };
  } catch {
    return { values: null, sources: pending.length };
  }
}
