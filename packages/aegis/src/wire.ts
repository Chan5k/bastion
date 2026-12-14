import type { Program } from './ir.js';

/** Expand method-local integer references once. The canonical IR is subsequently fully validated. */
export function decodeWire(input: unknown): Program {
  if (!input || typeof input !== 'object') throw new Error('invalid_wire_program');
  const p = input as Record<string, any>;
  if (p.schemaVersion === 'aegis-ir/1') return p as Program;
  if (p.schemaVersion !== 'aegis-wire/1' || !Array.isArray(p.methods) || p.methods.length > 10000)
    throw new Error('invalid_wire_version_or_methods');
  for (const m of p.methods) {
    if (
      !m ||
      typeof m.id !== 'string' ||
      !Array.isArray(m.nodes) ||
      !Array.isArray(m.edges) ||
      !Array.isArray(m.parameters)
    )
      throw new Error('invalid_wire_method');
    const ids = new Map<number, string>();
    for (const n of m.nodes) {
      if (!n || !Number.isSafeInteger(n.index) || ids.has(n.index) || 'id' in n)
        throw new Error('invalid_wire_node');
      ids.set(n.index, `${m.id}@${n.index}`);
    }
    const ref = (index: unknown): string => {
      if (typeof index !== 'number' || !Number.isSafeInteger(index) || !ids.has(index))
        throw new Error('invalid_wire_reference');
      return ids.get(index)!;
    };
    for (const n of m.nodes) {
      n.id = ref(n.index);
      if (!Array.isArray(n.inputs) || n.inputs.some((s: unknown) => !Array.isArray(s)))
        throw new Error('invalid_wire_inputs');
      n.inputs = n.inputs.map((s: unknown[]) => s.map(ref));
      if ('target' in n) n.target = ref(n.target);
      if ('defaultTarget' in n) n.defaultTarget = ref(n.defaultTarget);
      if ('switchTargets' in n) {
        if (!Array.isArray(n.switchTargets)) throw new Error('invalid_wire_switch');
        for (const target of n.switchTargets) target.target = ref(target.target);
      }
    }
    m.parameters = m.parameters.map(ref);
    m.entry = m.entry === null ? null : ref(m.entry);
    for (const e of m.edges) {
      if (!e || typeof e !== 'object') throw new Error('invalid_wire_edge');
      e.from = ref(e.from);
      e.to = ref(e.to);
    }
  }
  p.schemaVersion = 'aegis-ir/1';
  return p as Program;
}
