import type { SentinelFinding, SentinelMethod } from './model.js';
/** Bastion Graph: exact recorded bytecode identities, without guessing reflection edges. */
export function bastionGraph(methods: SentinelMethod[]) {
  const nodes = new Map(methods.map((m) => [`${m.className}.${m.name}${m.descriptor}`, m]));
  const edges = methods.flatMap((m) =>
    m.calls.map((target) => ({
      from: `${m.className}.${m.name}${m.descriptor}`,
      to: target,
      resolved: nodes.has(target),
    })),
  );
  return { nodes, edges };
}
/** Bastion Reach: conservative traversal from explicit entrypoints; unknown edges remain unknown. */
export function bastionReach(methods: SentinelMethod[]) {
  const graph = bastionGraph(methods),
    pending = methods.filter((m) => m.entrypoint);
  const reached = new Set<string>();
  while (pending.length && reached.size < 20000) {
    const method = pending.pop()!;
    const key = `${method.className}.${method.name}${method.descriptor}`;
    if (reached.has(key)) continue;
    reached.add(key);
    method.reachable = true;
    for (const call of method.calls) {
      const target = graph.nodes.get(call);
      if (target && !target.reachable) pending.push(target);
    }
  }
  return {
    reachableMethods: reached.size,
    recordedEdges: graph.edges.length,
    unresolvedEdges: graph.edges.filter((e) => !e.resolved).length,
  };
}
/** Bastion Verify correlates scanner locations against independently parsed archive/method indexes. */
export function bastionVerify(
  findings: SentinelFinding[],
  files: Set<string>,
  methods: SentinelMethod[],
) {
  let evidenceCount = 0;
  for (const finding of findings)
    for (const evidence of finding.evidence) {
      if (!files.has(evidence.file)) throw new Error('scanner_evidence_file_mismatch');
      if (
        evidence.method &&
        evidence.className &&
        !methods.some(
          (m) =>
            m.file === evidence.file &&
            m.className === evidence.className &&
            m.name === evidence.method &&
            (!evidence.descriptor || m.descriptor === evidence.descriptor),
        )
      )
        throw new Error('scanner_evidence_method_mismatch');
      evidenceCount++;
    }
  return {
    verifiedEvidence: evidenceCount,
    flowCandidates: findings.filter((f) => f.verification === 'dataflow_supported').length,
  };
}
