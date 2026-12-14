import { z } from 'zod';
import { AegisPolicySchema, AegisReportSchema } from '@bastion/shared';
import {
  ENGINE_VERSION,
  MODEL_VERSION,
  Graph,
  digest,
  validateProgram,
  methodId,
  type Program,
  type Node,
} from './ir.js';
import { argument, source, sink, transfer, privileged, type Sink } from './models.js';
import { SummaryStore, type MethodSummary, type IncrementalSummaryCache } from './summaries.js';
import { taintReachability } from './reachability.js';
import { collectionValues } from './collections.js';
import { necessaryConstraints, type ConstraintCheck } from './symbolic.js';
import {
  authorizationCandidates,
  authorizationGuards,
  commandEntrypoint,
} from './authorization.js';
import {
  guards,
  selectiveFeasibility,
  type Guard,
  type Feasibility,
  type Predicate,
} from './controls.js';

export const PolicySchema = AegisPolicySchema;
export type Policy = z.infer<typeof PolicySchema>;
export type Hop = {
  from: string;
  to: string;
  kind: 'def_use' | 'argument' | 'return' | 'heap' | 'call';
  callsite?: string;
};
export interface Evidence {
  id: string;
  source: string;
  sink: string;
  nodes: string[];
  hops: Hop[];
  guards: Guard[];
  assumptions: string[];
  feasibility: Feasibility & { predicates: Predicate[] };
}
export interface AegisFinding {
  id: string;
  rule: string;
  cwe: string;
  severity: 'high' | 'medium';
  confidence: 'medium' | 'low';
  verification: 'dataflow_candidate' | 'control_review_required';
  framework: 'java' | 'jdbc' | 'spring' | 'bukkit';
  evidence: Evidence;
  location: {
    file: string;
    sourceFile: string | null;
    method: string;
    line: number | null;
    offset: number | null;
  };
}
export interface AegisReport {
  schemaVersion: 'aegis-report/1';
  engineVersion: string;
  modelVersion: string;
  provenance: {
    artifactHash: string;
    programHash: string;
    policyHash: string;
    policy: Policy;
    dependencies: Program['dependencies'];
    producer: string;
  };
  status: 'complete' | 'partial';
  summaries: MethodSummary[];
  unknowns: string[];
  findings: AegisFinding[];
  constraintChecks?: ConstraintCheck[];
  coverage: {
    methods: number;
    bodyMethods: number;
    nodes: number;
    queries: number;
    steps: number;
    memoHits: number;
  };
}
interface Path {
  nodes: string[];
  hops: Hop[];
  assumptions: string[];
}
interface Frame {
  callsite: string;
  callee: string;
}
export function partialReport(
  program: Program,
  reason: string,
  settings: Partial<Policy> = {},
): AegisReport {
  const policy = PolicySchema.parse(settings);
  return {
    schemaVersion: 'aegis-report/1',
    engineVersion: ENGINE_VERSION,
    modelVersion: MODEL_VERSION,
    provenance: {
      artifactHash: program.artifactHash,
      programHash: digest(program),
      policyHash: digest(policy),
      policy,
      dependencies: program.dependencies,
      producer: program.producer,
    },
    status: 'partial',
    summaries: [],
    unknowns: [...new Set([...program.unknowns, reason])].sort(),
    findings: [],
    coverage: {
      methods: program.methods.length,
      bodyMethods: program.methods.filter((m) => m.entry).length,
      nodes: program.methods.reduce((n, m) => n + m.nodes.length, 0),
      queries: 0,
      steps: 0,
      memoHits: 0,
    },
  };
}

export function analyze(
  input: unknown,
  options: {
    policy?: Partial<Policy>;
    signal?: AbortSignal;
    summaryCache?: IncrementalSummaryCache;
  } = {},
): AegisReport {
  const program = validateProgram(input),
    policy = PolicySchema.parse(options.policy ?? {}),
    graph = new Graph(program);
  const start = Date.now(),
    unknowns = new Set(program.unknowns),
    findings = new Map<string, AegisFinding>();
  for (const m of program.methods) for (const u of m.unknowns) unknowns.add(`${m.id}:${u}`);
  const memo = new Map<string, Path[]>(),
    active = new Set<string>();
  const summaries = new SummaryStore(
    graph,
    Math.min(policy.maxSteps, 10000),
    policy.callStringDepth,
    options.summaryCache,
  );
  const potential = taintReachability(graph);
  if (!potential.values) unknowns.add('reachability_budget');
  let steps = 0,
    queries = 0,
    memoHits = 0,
    halted = false,
    dependencyDepth = 0;
  const budget = () => {
    if (halted) return false;
    const reason = options.signal?.aborted
      ? 'cancelled'
      : Date.now() - start >= policy.deadlineMs
        ? 'deadline'
        : ++steps > policy.maxSteps
          ? 'step_budget'
          : null;
    if (reason) {
      unknowns.add(reason);
      halted = true;
      return false;
    }
    return true;
  };
  const extend = (paths: Path[], to: string, hop: Omit<Hop, 'from' | 'to'>) =>
    paths.map((p) => ({
      ...p,
      nodes: [...p.nodes, to],
      hops: [...p.hops, { from: p.nodes.at(-1)!, to, ...hop }],
    }));
  const incoming = new Map<string, Node[]>();
  for (const m of program.methods)
    for (const n of m.nodes)
      if (n.call) {
        for (const target of graph.dispatch(n).targets)
          incoming.set(target.id, [...(incoming.get(target.id) ?? []), n]);
      }
  const query = (id: string, frames: Frame[], cwe: string): Path[] => {
    if (!budget()) return [];
    if (potential.values && !potential.values.has(id)) return [];
    const key = digest([id, frames, cwe]);
    const hit = memo.get(key);
    if (hit) {
      memoHits++;
      return hit;
    }
    if (active.has(key)) {
      unknowns.add(`recursive_dataflow:${id}`);
      return [];
    }
    if (dependencyDepth >= policy.maxDependencyDepth) {
      unknowns.add(`dependency_depth_budget:${id}`);
      return [];
    }
    active.add(key);
    queries++;
    dependencyDepth++;
    const item = graph.nodes.get(id);
    if (!item) throw new Error('invalid_query');
    const { node: n, method: m } = item;
    if (n.op !== 'PARAM' && !graph.reached.get(m.id)?.has(id)) {
      active.delete(key);
      dependencyDepth--;
      memo.set(key, []);
      return [];
    }
    const label = source(n, m);
    let result: Path[] = [];
    const append = (paths: Path[]) => {
      result.push(...paths);
      if (result.length > policy.maxPathsPerQuery) {
        unknowns.add('path_budget');
        result = result.slice(0, policy.maxPathsPerQuery);
      }
    };
    if (label)
      result = [
        {
          nodes: [id],
          hops: [],
          assumptions: [`Source model: ${label}; trust boundary must be checked in deployment.`],
        },
      ];
    else if (n.op === 'PARAM') {
      const frame = frames.at(-1);
      const callers =
        frame?.callee === m.id
          ? [graph.nodes.get(frame.callsite)!.node]
          : (incoming.get(m.id) ?? []);
      if (!callers.length) unknowns.add(`unbound_parameter:${id}`);
      for (const call of callers) {
        if (!budget()) break;
        const callerFrames = frame?.callee === m.id ? frames.slice(0, -1) : frames;
        for (const value of graph.bindArgument(call, m, n.parameter!))
          append(
            extend(query(value, callerFrames, cwe), id, { kind: 'argument', callsite: call.id }),
          );
      }
    } else if (n.call) {
      const collection = collectionValues(graph, n);
      const model = transfer(n, cwe),
        dispatch = graph.dispatch(n);
      if (collection) {
        for (const dep of collection.values)
          append(extend(query(dep, frames, cwe), id, { kind: 'heap' }));
      } else if (model !== 'sanitized') {
        if (dispatch.targets.length) {
          if (dispatch.incomplete) unknowns.add(`open_dispatch:${id}`);
          if (frames.length >= policy.callStringDepth) unknowns.add(`context_budget:${id}`);
          else
            for (const target of dispatch.targets) {
              if (!budget()) break;
              const summary = summaries.get(target, cwe);
              if (
                !summary.unknowns.length &&
                !summary.returnParameters.length &&
                !summary.returnSources.length
              )
                continue;
              const next = [...frames, { callsite: id, callee: target.id }];
              for (const ret of graph.returns.get(target.id) ?? []) {
                append(extend(query(ret.id, next, cwe), id, { kind: 'return', callsite: id }));
              }
            }
        } else {
          if (model === 'unknown') unknowns.add(`unmodeled_call:${id}:${methodId(n.call)}`);
          for (const dep of n.inputs.flat())
            append(extend(query(dep, frames, cwe), id, { kind: 'def_use' }));
        }
      }
    } else if (['GETFIELD', 'GETSTATIC'].includes(n.op)) {
      unknowns.add(`heap_may_alias:${id}`);
      if (n.op === 'GETFIELD')
        for (const receiver of n.inputs[0] ?? []) {
          if (graph.allocationSites(receiver).unknown) {
            unknowns.add(`external_object_field_boundary:${id}`);
            append(extend(query(receiver, frames, cwe), id, { kind: 'def_use' }));
          }
        }
      for (const { method: owner, node: store } of graph.fieldStores.get(methodId(n.field!)) ??
        []) {
        if (!budget()) break;
        if (
          n.op === 'GETFIELD' &&
          store.op === 'PUTFIELD' &&
          policy.heapSensitivity === 'allocation'
        ) {
          const alias = graph.mayAlias(n.inputs[0] ?? [], store.inputs[0] ?? []);
          if (!alias.possible) continue;
        }
        if (
          ['PUTFIELD', 'PUTSTATIC'].includes(store.op) &&
          store.field &&
          n.field &&
          methodId(store.field) === methodId(n.field)
        ) {
          // Field sensitive, object insensitive weak update. Every potential store is retained.
          for (const dep of store.inputs.at(-1) ?? [])
            append(extend(query(dep, [], cwe), id, { kind: 'heap' }));
        }
      }
    } else {
      for (const dep of n.inputs.flat())
        append(extend(query(dep, frames, cwe), id, { kind: 'def_use' }));
      // Constructors/mutators have no result value. Connect allocation aliases to their arguments.
      if (n.op === 'NEW') {
        const alias = (candidate: string, seen = new Set<string>()): boolean => {
          if (candidate === id) return true;
          if (seen.has(candidate)) return false;
          seen.add(candidate);
          const other = graph.nodes.get(candidate)?.node;
          return (
            !!other &&
            ['DUP', 'ALOAD', 'ASTORE', 'CHECKCAST'].includes(other.op) &&
            other.inputs.flat().some((x) => alias(x, seen))
          );
        };
        for (const mutation of (graph.calls.get(m.id) ?? []).filter(
          (x) => x.call && argument(x, -1).some((x) => alias(x)),
        )) {
          unknowns.add(`mutable_object_order_approximation:${id}`);
          for (const dep of mutation.inputs.slice(1).flat())
            append(extend(query(dep, frames, cwe), id, { kind: 'heap' }));
        }
      }
      if (n.op.endsWith('ALOAD') && n.op !== 'ALOAD') {
        unknowns.add(`array_may_alias:${id}`);
        for (const store of graph.arrayStores.get(m.id) ?? []) {
          if (!budget()) break;
          if (
            policy.heapSensitivity === 'allocation' &&
            !graph.mayAlias(n.inputs[0] ?? [], store.inputs[0] ?? []).possible
          )
            continue;
          for (const dep of store.inputs[2] ?? [])
            append(extend(query(dep, frames, cwe), id, { kind: 'heap' }));
        }
      }
      if (['ANEWARRAY', 'NEWARRAY', 'MULTIANEWARRAY'].includes(n.op)) {
        for (const store of graph.arrayStores.get(m.id) ?? []) {
          if (!budget()) break;
          if (
            policy.heapSensitivity === 'allocation' &&
            !graph.mayAlias([n.id], store.inputs[0] ?? []).possible
          )
            continue;
          for (const dep of store.inputs[2] ?? [])
            append(extend(query(dep, frames, cwe), id, { kind: 'heap' }));
        }
      }
    }
    active.delete(key);
    dependencyDepth--;
    const unique = [...new Map(result.map((p) => [digest(p), p])).values()].sort((a, b) =>
      digest(a).localeCompare(digest(b)),
    );
    memo.set(key, unique);
    return unique;
  };

  const emit = (n: Node, model: Sink, path: Path, verification: AegisFinding['verification']) => {
    if (findings.size >= policy.maxFindings) {
      unknowns.add('finding_budget');
      halted = true;
      return;
    }
    const context: string[] = [];
    for (const hop of path.hops) {
      if (hop.kind === 'heap') context.length = 0;
      if (hop.kind === 'argument') context.push(hop.callsite!);
      if (hop.kind === 'return' && context.length && context.pop() !== hop.callsite) {
        unknowns.add(`unresolved_witness_context:${n.id}`);
        return;
      }
    }
    const m = graph.nodes.get(n.id)!.method,
      conditions =
        verification === 'control_review_required'
          ? authorizationGuards(graph, path.nodes, policy)
          : guards(graph, m, n);
    const evidence: Evidence = {
      id: '',
      source: path.nodes[0]!,
      sink: n.id,
      nodes: path.nodes,
      hops: path.hops,
      guards: conditions,
      assumptions: [
        ...new Set([
          ...path.assumptions,
          'CFG and def-use witnesses overapproximate paths; path correlation, external code and heap effects may be unresolved.',
          ...conditions.flatMap((g) => g.assumptions),
        ]),
      ],
      feasibility: selectiveFeasibility(graph, m, n),
    };
    evidence.id = 'ev-' + digest(evidence).slice(0, 32);
    const id = 'ag-' + digest([model.rule, evidence.source, evidence.sink]).slice(0, 32);
    if (!findings.has(id))
      findings.set(id, {
        id,
        rule: model.rule,
        cwe: model.cwe,
        severity: model.severity,
        confidence: verification === 'dataflow_candidate' ? 'medium' : 'low',
        verification,
        framework: n.call?.owner.startsWith('org/bukkit/')
          ? 'bukkit'
          : n.call?.owner.startsWith('org/springframework/')
            ? 'spring'
            : n.call?.owner.startsWith('java/sql/')
              ? 'jdbc'
              : 'java',
        evidence,
        location: {
          file: m.file,
          sourceFile: m.sourceFile,
          method: m.id,
          line: n.line,
          offset: n.offset,
        },
      });
  };
  for (const m of [...program.methods].sort((a, b) => a.id.localeCompare(b.id))) {
    const reached = graph.reached.get(m.id)!;
    for (const n of graph.calls.get(m.id) ?? []) {
      if (!budget()) break;
      if (!reached.has(n.id)) continue;
      const model = sink(n);
      if (model)
        for (const ordinal of model.arguments)
          for (const value of argument(n, ordinal)) {
            for (const path of extend(query(value, [], model.cwe), n.id, { kind: 'def_use' }))
              emit(n, model, path, 'dataflow_candidate');
          }
      if (privileged(n)) unknowns.add(`authorization_scope_and_authentication_unresolved:${n.id}`);
      if (findings.size >= policy.maxFindings) {
        unknowns.add('finding_budget');
        halted = true;
        break;
      }
    }
    if (halted) break;
  }
  for (const candidate of authorizationCandidates(graph, policy, budget, (reason) =>
    unknowns.add(reason),
  )) {
    const nodes = candidate.nodes,
      hops: Hop[] = nodes
        .slice(1)
        .map((to, i) => ({ from: nodes[i]!, to, kind: 'call', callsite: nodes[i]! }));
    emit(
      candidate.operation,
      { rule: 'command-permission', cwe: 'CWE-862', severity: 'medium', arguments: [] },
      {
        nodes,
        hops,
        assumptions: [
          'Authorization is evaluated along modeled command call paths; deployment policy, registration and authentication remain assumptions.',
        ],
      },
      'control_review_required',
    );
  }
  const report: AegisReport = {
    schemaVersion: 'aegis-report/1',
    engineVersion: ENGINE_VERSION,
    modelVersion: MODEL_VERSION,
    provenance: {
      artifactHash: program.artifactHash,
      programHash: digest(program),
      policyHash: digest(policy),
      policy,
      dependencies: program.dependencies,
      producer: program.producer,
    },
    status: unknowns.size ? 'partial' : 'complete',
    summaries: summaries.values(),
    unknowns: [...unknowns].sort(),
    findings: [...findings.values()].sort((a, b) => a.id.localeCompare(b.id)),
    coverage: {
      methods: program.methods.length,
      bodyMethods: program.methods.filter((m) => m.entry).length,
      nodes: graph.nodes.size,
      queries,
      steps,
      memoHits,
    },
  };
  validateEvidence(report, program);
  return report;
}

function reachableNodes(m: Program['methods'][number]): Set<string> {
  const pending = m.entry ? [m.entry] : [],
    seen = new Set<string>();
  const successors = new Map<string, string[]>();
  for (const e of m.edges) successors.set(e.from, [...(successors.get(e.from) ?? []), e.to]);
  while (pending.length) {
    const id = pending.pop()!;
    if (seen.has(id)) continue;
    seen.add(id);
    pending.push(...(successors.get(id) ?? []));
  }
  return seen;
}

/** Rejects invented references and fabricated hops, including cross-method argument and return edges. */
export function validateEvidence(report: AegisReport, program: Program): void {
  AegisReportSchema.parse(report);
  const graph = new Graph(validateProgram(program));
  if (
    digest(PolicySchema.parse(report.provenance.policy)) !== report.provenance.policyHash ||
    report.engineVersion !== ENGINE_VERSION ||
    report.modelVersion !== MODEL_VERSION
  )
    throw new Error('evidence_analysis_version_or_policy_mismatch');
  if (
    report.provenance.programHash !== digest(program) ||
    report.provenance.artifactHash !== program.artifactHash
  )
    throw new Error('evidence_provenance_mismatch');
  const checked = new Set<string>();
  for (const check of report.constraintChecks ?? []) {
    const finding = report.findings.find((f) => f.id === check.finding);
    if (
      !finding ||
      finding.evidence.id !== check.evidence ||
      checked.has(check.finding) ||
      digest(check.constraints) !== check.constraintHash ||
      digest(necessaryConstraints(graph, finding.evidence.sink)) !== check.constraintHash
    )
      throw new Error('symbolic_evidence_mismatch');
    checked.add(check.finding);
  }
  for (const f of report.findings) {
    const e = f.evidence,
      target = graph.nodes.get(e.sink);
    if (
      !target ||
      e.nodes[0] !== e.source ||
      e.nodes.at(-1) !== e.sink ||
      e.hops.length !== e.nodes.length - 1 ||
      e.nodes.some((id) => !graph.nodes.has(id))
    )
      throw new Error('evidence_reference_invalid');
    if (
      digest(f.location) !==
      digest({
        file: target.method.file,
        sourceFile: target.method.sourceFile,
        method: target.method.id,
        line: target.node.line,
        offset: target.node.offset,
      })
    )
      throw new Error('evidence_location_invalid');
    if (f.verification === 'dataflow_candidate') {
      const start = graph.nodes.get(e.source)!;
      const model = sink(target.node);
      if (
        !source(start.node, start.method) ||
        model?.cwe !== f.cwe ||
        model.rule !== f.rule ||
        model.severity !== f.severity
      )
        throw new Error('evidence_model_invalid');
      const finalHop = e.hops.at(-1);
      if (
        !finalHop ||
        !model.arguments.flatMap((o) => argument(target.node, o)).includes(finalHop.from)
      )
        throw new Error('evidence_sink_operand_invalid');
    } else if (
      f.verification !== 'control_review_required' ||
      f.rule !== 'command-permission' ||
      f.cwe !== 'CWE-862' ||
      !commandEntrypoint(graph.nodes.get(e.source)!.method) ||
      !privileged(target.node) ||
      authorizationGuards(graph, e.nodes, report.provenance.policy).some((g) => g.enforced)
    ) {
      throw new Error('evidence_control_model_invalid');
    }
    const contexts: string[] = [];
    for (const [i, hop] of e.hops.entries()) {
      if (hop.from !== e.nodes[i] || hop.to !== e.nodes[i + 1])
        throw new Error('evidence_sequence_invalid');
      const from = graph.nodes.get(hop.from)!,
        to = graph.nodes.get(hop.to)!;
      const call = hop.callsite ? graph.nodes.get(hop.callsite)?.node : undefined;
      let valid = false;
      if (hop.kind === 'def_use')
        valid = from.method.id === to.method.id && to.node.inputs.flat().includes(hop.from);
      if (hop.kind === 'argument' && call)
        valid =
          to.node.op === 'PARAM' &&
          graph.bindArgument(call, to.method, to.node.parameter!).includes(hop.from) &&
          graph.dispatch(call).targets.some((t) => t.id === to.method.id);
      if (hop.kind === 'return' && call)
        valid =
          call.id === to.node.id &&
          /^(I|L|F|D|A)RETURN$/.test(from.node.op) &&
          graph.dispatch(call).targets.some((t) => t.id === from.method.id);
      if (hop.kind === 'call')
        valid =
          hop.callsite === from.node.id &&
          !!from.node.call &&
          graph.dispatch(from.node).targets.some((t) => t.id === to.method.id) &&
          !!graph.reached.get(to.method.id)?.has(to.node.id);
      if (hop.kind === 'heap') {
        valid =
          ['GETFIELD', 'GETSTATIC'].includes(to.node.op) &&
          !!to.node.field &&
          program.methods.some((m) =>
            m.nodes.some(
              (n) =>
                ['PUTFIELD', 'PUTSTATIC'].includes(n.op) &&
                n.field &&
                methodId(n.field) === methodId(to.node.field!) &&
                n.inputs.at(-1)?.includes(from.node.id),
            ),
          );
        if (['ANEWARRAY', 'NEWARRAY', 'MULTIANEWARRAY'].includes(to.node.op))
          valid = (graph.arrayStores.get(to.method.id) ?? []).some(
            (store) =>
              store.inputs[2]?.includes(from.node.id) &&
              graph.mayAlias([to.node.id], store.inputs[0] ?? []).possible,
          );
        if (to.node.op === 'NEW')
          valid = to.method.nodes.some(
            (n) => n.call && n.inputs.slice(1).flat().includes(from.node.id),
          );
        if (to.node.call && collectionValues(graph, to.node)?.values.includes(from.node.id))
          valid = true;
        if (
          ['AALOAD', 'IALOAD', 'LALOAD', 'DALOAD', 'FALOAD', 'BALOAD', 'CALOAD', 'SALOAD'].includes(
            to.node.op,
          )
        )
          valid =
            from.method.id === to.method.id &&
            to.method.nodes.some(
              (n) =>
                [
                  'AASTORE',
                  'IASTORE',
                  'LASTORE',
                  'DASTORE',
                  'FASTORE',
                  'BASTORE',
                  'CASTORE',
                  'SASTORE',
                ].includes(n.op) && n.inputs[2]?.includes(from.node.id),
            );
      }
      if (!valid) throw new Error('evidence_hop_invalid');
      if (hop.kind === 'heap') contexts.length = 0;
      if (hop.kind === 'argument') contexts.push(hop.callsite!);
      if (hop.kind === 'return' && contexts.length && contexts.pop() !== hop.callsite)
        throw new Error('evidence_call_context_invalid');
    }
    if (
      digest(e.guards) !==
      digest(
        f.verification === 'control_review_required'
          ? authorizationGuards(graph, e.nodes, report.provenance.policy)
          : guards(graph, target.method, target.node),
      )
    )
      throw new Error('evidence_guard_invalid');
    if (digest(e.feasibility) !== digest(selectiveFeasibility(graph, target.method, target.node)))
      throw new Error('evidence_constraints_invalid');
    if (f.id !== 'ag-' + digest([f.rule, e.source, e.sink]).slice(0, 32))
      throw new Error('finding_identity_invalid');
    const { id: _id, ...rest } = e;
    if (e.id !== 'ev-' + digest({ id: '', ...rest }).slice(0, 32))
      throw new Error('evidence_digest_invalid');
  }
}
