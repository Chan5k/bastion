import type { Graph, Method, Node } from './ir.js';
type Constant = string | number | boolean | null;
export function constantEvaluator(graph: Graph) {
  const memo = new Map<string, Constant | undefined>(),
    active = new Set<string>();
  const value = (id: string, depth = 0): Constant | undefined => {
    if (memo.has(id)) return memo.get(id);
    if (depth > 128 || active.has(id)) return undefined;
    const n = graph.nodes.get(id)?.node;
    if (!n) return undefined;
    active.add(id);
    const slot = (index: number): Constant | undefined => {
      const values = (n.inputs[index] ?? []).map((x) => value(x, depth + 1));
      return values.length && values.every((v) => v !== undefined && Object.is(v, values[0]))
        ? values[0]
        : undefined;
    };
    let result: Constant | undefined;
    if (Object.hasOwn(n, 'constant')) result = n.constant;
    else if (n.op === 'ACONST_NULL') result = null;
    else if (/^(I|A|L|D|F)(LOAD|STORE)$/.test(n.op) || ['DUP', 'CHECKCAST'].includes(n.op))
      result = slot(0);
    else if (n.op === 'IINC' && typeof slot(0) === 'number')
      result = ((slot(0) as number) + (n.increment ?? 0)) | 0;
    else if (n.op === 'INEG' && typeof slot(0) === 'number') result = -(slot(0) as number) | 0;
    else if (n.op === 'I2B' && typeof slot(0) === 'number')
      result = ((slot(0) as number) << 24) >> 24;
    else if (n.op === 'I2S' && typeof slot(0) === 'number')
      result = ((slot(0) as number) << 16) >> 16;
    else if (n.op === 'I2C' && typeof slot(0) === 'number') result = (slot(0) as number) & 65535;
    else if (n.op === 'IADD' && typeof slot(0) === 'number' && typeof slot(1) === 'number')
      result = ((slot(0) as number) + (slot(1) as number)) | 0;
    else if (n.op === 'ISUB' && typeof slot(0) === 'number' && typeof slot(1) === 'number')
      result = ((slot(0) as number) - (slot(1) as number)) | 0;
    else if (n.op === 'IMUL' && typeof slot(0) === 'number' && typeof slot(1) === 'number')
      result = Math.imul(slot(0) as number, slot(1) as number);
    else if (
      ['IDIV', 'IREM'].includes(n.op) &&
      typeof slot(0) === 'number' &&
      typeof slot(1) === 'number' &&
      slot(1) !== 0
    )
      result =
        n.op === 'IDIV'
          ? Math.trunc((slot(0) as number) / (slot(1) as number)) | 0
          : ((slot(0) as number) % (slot(1) as number)) | 0;
    else if (n.call && n.call.owner === 'java/lang/String') {
      const receiver = slot(0),
        arg = slot(1);
      if (n.call.name === 'length' && typeof receiver === 'string') result = receiver.length;
      if (n.call.name === 'isEmpty' && typeof receiver === 'string')
        result = receiver.length === 0 ? 1 : 0;
      if (n.call.name === 'equals' && typeof receiver === 'string' && typeof arg === 'string')
        result = receiver === arg ? 1 : 0;
      if (
        n.call.name === 'charAt' &&
        typeof receiver === 'string' &&
        typeof arg === 'number' &&
        arg >= 0 &&
        arg < receiver.length
      )
        result = receiver.charCodeAt(arg);
    }
    active.delete(id);
    memo.set(id, result);
    return result;
  };
  return value;
}
export function constantBranches(graph: Graph, method: Method): Map<string, string> {
  const value = constantEvaluator(graph),
    selected = new Map<string, string>();
  for (const n of method.nodes) {
    if (n.switchTargets && n.defaultTarget && n.inputs[0]?.length) {
      const values = n.inputs[0].map((id) => value(id));
      if (typeof values[0] === 'number' && values.every((v) => v === values[0]))
        selected.set(
          n.id,
          n.switchTargets.find((t) => t.key === values[0])?.target ?? n.defaultTarget,
        );
      continue;
    }
    if (!n.target || !n.op.startsWith('IF')) continue;
    const operand = (i: number) => {
      const values = (n.inputs[i] ?? []).map((x) => value(x));
      return values.length && values.every((v) => v !== undefined && Object.is(v, values[0]))
        ? values[0]
        : undefined;
    };
    const a = operand(0),
      b = operand(1);
    let taken: boolean | undefined;
    if (['IFNULL', 'IFNONNULL'].includes(n.op) && a !== undefined)
      taken = n.op === 'IFNULL' ? a === null : a !== null;
    if (typeof a === 'number') {
      const r = n.op.startsWith('IF_ICMP') ? b : 0;
      if (typeof r === 'number')
        switch (n.op.replace('IF_ICMP', 'IF')) {
          case 'IFEQ':
            taken = a === r;
            break;
          case 'IFNE':
            taken = a !== r;
            break;
          case 'IFLT':
            taken = a < r;
            break;
          case 'IFGE':
            taken = a >= r;
            break;
          case 'IFGT':
            taken = a > r;
            break;
          case 'IFLE':
            taken = a <= r;
            break;
        }
    }
    const fallthrough = method.edges.find(
      (e) => e.from === n.id && e.kind === 'normal' && e.to !== n.target,
    )?.to;
    if (taken !== undefined && (taken ? n.target : fallthrough))
      selected.set(n.id, (taken ? n.target : fallthrough)!);
  }
  return selected;
}
