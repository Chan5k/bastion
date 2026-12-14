import type { Graph, Method, Node } from './ir.js';
import { guards, type Guard } from './controls.js';
import { privileged } from './models.js';
import type { Policy } from './engine.js';
export function commandEntrypoint(m: Method) {
  return (
    m.name === 'onCommand' &&
    m.descriptor ===
      '(Lorg/bukkit/command/CommandSender;Lorg/bukkit/command/Command;Ljava/lang/String;[Ljava/lang/String;)Z'
  );
}
export function authorizationGuards(graph: Graph, nodes: string[], policy: Policy): Guard[] {
  const first = graph.nodes.get(nodes[0]!)!,
    sink = graph.nodes.get(nodes.at(-1)!)!,
    frames: { callsite: string; callee: string }[] = [],
    all: Guard[] = [];
  const rule = policy.authorization.find(
    (r) =>
      r.entrypoint === first.method.id &&
      r.owner === sink.node.call?.owner &&
      r.name === sink.node.call.name &&
      (!r.descriptor || r.descriptor === sink.node.call.descriptor),
  );
  const principal = (id: string, context: typeof frames, seen = new Set<string>()): boolean => {
    const key = id + ':' + context.map((f) => f.callsite).join('|');
    if (seen.has(key) || seen.size > 256) return false;
    seen.add(key);
    const item = graph.nodes.get(id);
    if (!item) return false;
    const n = item.node;
    if (n.op === 'PARAM') {
      if (item.method.id === first.method.id && !context.length)
        return n.parameter === 0 && n.type === 'Lorg/bukkit/command/CommandSender;';
      const frame = context.at(-1);
      if (frame?.callee !== item.method.id) return false;
      const call = graph.nodes.get(frame.callsite)!.node,
        values = graph.bindArgument(call, item.method, n.parameter!);
      return (
        values.length > 0 && values.every((v) => principal(v, context.slice(0, -1), new Set(seen)))
      );
    }
    return (
      ['ALOAD', 'ASTORE', 'DUP', 'CHECKCAST'].includes(n.op) &&
      n.inputs.flat().length > 0 &&
      n.inputs.flat().every((v) => principal(v, context, new Set(seen)))
    );
  };
  for (const [i, id] of nodes.entries()) {
    const item = graph.nodes.get(id)!;
    all.push(
      ...guards(graph, item.method, item.node, {
        sender: (value) => principal(value, frames),
        ...(rule ? { permission: rule.permission } : {}),
      }),
    );
    if (i + 1 < nodes.length)
      frames.push({ callsite: id, callee: graph.nodes.get(nodes[i + 1]!)!.method.id });
  }
  return [...new Map(all.map((g) => [JSON.stringify(g), g])).values()].sort(
    (a, b) => a.branch.localeCompare(b.branch) || a.check.localeCompare(b.check),
  );
}
export function authorizationCandidates(
  graph: Graph,
  policy: Policy,
  budget: () => boolean,
  onUnknown: (reason: string) => void,
): { operation: Node; nodes: string[] }[] {
  const candidates: { operation: Node; nodes: string[] }[] = [];
  for (const root of graph.methods.values()) {
    if (!commandEntrypoint(root)) continue;
    const pending: { method: Method; path: string[]; seen: Set<string> }[] = [
      { method: root, path: [], seen: new Set([root.id]) },
    ];
    while (pending.length) {
      const current = pending.pop()!;
      for (const call of graph.calls.get(current.method.id) ?? []) {
        if (!budget()) return candidates;
        if (!graph.reached.get(current.method.id)?.has(call.id)) continue;
        const nodes = [...current.path, call.id];
        if (privileged(call)) {
          onUnknown('authorization_scope_and_authentication_unresolved:' + call.id);
          if (!authorizationGuards(graph, nodes, policy).some((g) => g.enforced))
            candidates.push({ operation: call, nodes });
          if (candidates.length >= policy.maxFindings) {
            onUnknown('finding_budget');
            return candidates;
          }
        }
        if (current.path.length >= policy.callStringDepth) {
          if (graph.dispatch(call).targets.length)
            onUnknown('authorization_context_budget:' + call.id);
          continue;
        }
        for (const target of graph.dispatch(call).targets) {
          if (current.seen.has(target.id)) continue;
          pending.push({
            method: target,
            path: nodes,
            seen: new Set([...current.seen, target.id]),
          });
        }
      }
    }
  }
  return candidates;
}
