import type { Graph, Node } from './ir.js';
import { argument } from './models.js';
import { constantEvaluator } from './constants.js';
import { reachable } from './controls.js';

/** Models only fresh local JDK collections with known keys/indices and completed mutations. */
export function collectionValues(
  graph: Graph,
  read: Node,
): { values: string[]; precise: boolean } | null {
  if (!read.call || !['get', 'getOrDefault'].includes(read.call.name)) return null;
  const receivers = argument(read, -1).map((id) => graph.allocationSites(id));
  if (!receivers.length || receivers.some((r) => r.unknown)) return null;
  const roots = new Set(receivers.flatMap((r) => [...r.sites]));
  if (roots.size !== 1) return null;
  const root = graph.nodes.get([...roots][0]!)!,
    method = graph.nodes.get(read.id)!.method;
  if (root.method.id !== method.id) return null;
  const type = root.node.type ?? '',
    isMap = ['Ljava/util/HashMap;', 'Ljava/util/LinkedHashMap;', 'Ljava/util/TreeMap;'].includes(
      type,
    ),
    isList = ['Ljava/util/ArrayList;', 'Ljava/util/LinkedList;', 'Ljava/util/Vector;'].includes(
      type,
    );
  if (!isMap && !isList) return null;
  const constant = constantEvaluator(graph),
    one = (ids: string[]) => {
      const values = ids.map((id) => constant(id));
      return values.length && values.every((v) => v !== undefined && Object.is(v, values[0]))
        ? values[0]
        : undefined;
    };
  const key = one(argument(read, 0));
  if (
    (isMap && typeof key !== 'string') ||
    (isList && (!Number.isSafeInteger(key) || typeof key !== 'number'))
  )
    return null;
  const values = new Map<string, string[]>(),
    list: string[][] = [];
  const holdsRoot = (id: string) => graph.allocationSites(id).sites.has(root.node.id);
  if (
    method.nodes.some(
      (n) =>
        n.index > root.node.index &&
        n.index < read.index &&
        ['PUTFIELD', 'PUTSTATIC', 'AASTORE'].includes(n.op) &&
        (n.inputs.at(-1) ?? []).some(holdsRoot),
    )
  )
    return null;
  if (
    method.edges.some((e) => {
      const from = graph.nodes.get(e.from)!.node.index,
        to = graph.nodes.get(e.to)!.node.index;
      return e.kind === 'normal' && from >= root.node.index && from < read.index && to <= from;
    })
  )
    return null;
  const completed = (n: Node) => {
    if (!method.entry) return false;
    const next = method.edges.filter((e) => e.from === n.id && e.kind === 'normal');
    return (
      next.length === 1 && !reachable(method, method.entry, read.id, undefined, [n.id, next[0]!.to])
    );
  };
  for (const call of graph.calls.get(method.id) ?? []) {
    if (call.index >= read.index) break;
    if (call.index <= root.node.index) continue;
    if (!graph.reached.get(method.id)?.has(call.id)) continue;
    const receiver = argument(call, -1),
      alias = graph.mayAlias(receiver, [root.node.id]);
    if (!alias.possible) continue;
    if (!alias.precise) {
      if (call.inputs.flat().some(holdsRoot)) return null;
      continue;
    }
    if (!call.call || !completed(call)) return null;
    const name = call.call.name,
      first = argument(call, 0),
      second = argument(call, 1),
      k = one(first);
    if (name === '<init>') {
      if (!['()V', '(I)V'].includes(call.call.descriptor)) return null;
      continue;
    }
    if (name === 'clear') {
      values.clear();
      list.length = 0;
      continue;
    }
    if (isMap) {
      if (['put', 'remove'].includes(name)) {
        if (typeof k !== 'string') return null;
        if (name === 'put') values.set(k, second);
        else values.delete(k);
      } else if (!['get', 'getOrDefault', 'containsKey', 'size', 'isEmpty'].includes(name))
        return null;
    } else {
      if (name === 'add' && call.call.descriptor.startsWith('(Ljava/lang/Object;)'))
        list.push(first);
      else if (
        ['add', 'set', 'remove'].includes(name) &&
        typeof k === 'number' &&
        Number.isSafeInteger(k) &&
        k >= 0
      ) {
        if (name === 'add' && k <= list.length) list.splice(k, 0, second);
        else if (name === 'set' && k < list.length) list[k] = second;
        else if (name === 'remove' && call.call.descriptor.startsWith('(I)') && k < list.length)
          list.splice(k, 1);
        else return null;
      } else if (!['get', 'size', 'isEmpty'].includes(name)) return null;
    }
  }
  return {
    values: isMap
      ? (values.get(String(key)) ?? (read.call.name === 'getOrDefault' ? argument(read, 1) : []))
      : (list[key as number] ?? []),
    precise: true,
  };
}
