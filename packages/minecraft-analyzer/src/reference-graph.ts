/**
 * Unified reference / reflection graph (§ Part 1).
 *
 * Builds a single directed multigraph over a plugin jar that captures how
 * classes, methods, fields, resources and metadata reference one another. It is
 * purely additive analysis: it reads the jar, it never mutates it, and nothing
 * downstream is forced to consume it. Its job is to give the existing rename /
 * protection planner *better evidence* about which identifiers are risky to
 * touch, without inventing certainty.
 *
 * Every edge carries a confidence level (HIGH / MEDIUM / LOW / UNKNOWN). We are
 * deliberately honest about confidence:
 *   - a real bytecode ref (invokevirtual owner, checkcast, annotation type) is HIGH,
 *   - a reflection API called with a constant string that resolves to a known
 *     class is HIGH,
 *   - a bare dotted string literal that happens to match a class name is MEDIUM
 *     (it *might* be a Class.forName target built elsewhere),
 *   - reflection present but with no resolvable constant is LOW / UNKNOWN.
 *
 * The builder reuses the production classfile parser (parseClassFile) rather
 * than re-deriving bytecode facts.
 */

import { parseClassFile, type ParsedClass } from './classfile-parser.js';
import { isScannableClass } from './classfile.js';
import type { JarEntry, PluginDescriptor } from './types.js';

export type NodeKind =
  | 'class'
  | 'method'
  | 'field'
  | 'resource'
  | 'metadata'
  | 'string';

export type EdgeKind =
  | 'DIRECT_REFERENCE'
  | 'INHERITANCE'
  | 'REFLECTION'
  | 'RESOURCE_REFERENCE'
  | 'SERVICE_LOADER'
  | 'ANNOTATION'
  | 'INVOKEDYNAMIC'
  | 'METHOD_HANDLE'
  | 'STRING_DERIVED_REFERENCE'
  | 'MINECRAFT_METADATA'
  | 'DEPENDENCY';

export type Confidence = 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export interface GraphNode {
  /** Stable id. Class: dotted name. Method: `owner#name descriptor`. Field: `owner#name`. */
  id: string;
  kind: NodeKind;
  /** Dotted class this node belongs to (for method/field), else undefined. */
  owner?: string;
  /** True when this node is defined inside the analyzed jar (vs. external API). */
  internal: boolean;
  label: string;
}

export interface GraphEdge {
  from: string;
  to: string;
  kind: EdgeKind;
  confidence: Confidence;
  /** Short human explanation of why this edge exists. */
  reason: string;
}

export interface ReferenceGraphStats {
  nodes: number;
  classNodes: number;
  internalClassNodes: number;
  edges: number;
  edgesByKind: Record<EdgeKind, number>;
  edgesByConfidence: Record<Confidence, number>;
  reflectionSites: number;
  invokedynamicSites: number;
  methodHandleSites: number;
  serviceLoaderProviders: number;
}

export interface ReferenceGraph {
  nodes: Map<string, GraphNode>;
  edges: GraphEdge[];
  /** class id -> set of internal class ids that reference it (any edge kind). */
  incoming: Map<string, GraphEdge[]>;
  outgoing: Map<string, GraphEdge[]>;
  stats: ReferenceGraphStats;
  /** All internal (in-jar) dotted class names. */
  internalClasses: Set<string>;
}

const EDGE_KINDS: EdgeKind[] = [
  'DIRECT_REFERENCE',
  'INHERITANCE',
  'REFLECTION',
  'RESOURCE_REFERENCE',
  'SERVICE_LOADER',
  'ANNOTATION',
  'INVOKEDYNAMIC',
  'METHOD_HANDLE',
  'STRING_DERIVED_REFERENCE',
  'MINECRAFT_METADATA',
  'DEPENDENCY',
];

const REFLECTION_METHODS = new Set([
  'forName',
  'getDeclaredMethod',
  'getMethod',
  'getDeclaredField',
  'getField',
  'getDeclaredConstructor',
  'getConstructor',
  'loadClass',
]);

/** True if a string literal looks like a fully-qualified dotted class name. */
function looksLikeClassName(s: string): boolean {
  return /^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)+$/.test(s) && !s.endsWith('.');
}

function normalizeDotted(internalOrDotted: string): string {
  return internalOrDotted.replace(/\//g, '.');
}

/**
 * Parse META-INF/services/* provider files into { serviceInterface, providers[] }.
 * Provider entries are the SPI implementations that ServiceLoader instantiates
 * reflectively by name — renaming them silently breaks ServiceLoader.
 */
export function parseServiceProviderFiles(
  entries: JarEntry[],
): Array<{ service: string; providers: string[] }> {
  const out: Array<{ service: string; providers: string[] }> = [];
  for (const e of entries) {
    if (!e.path.startsWith('META-INF/services/')) continue;
    if (e.path.endsWith('/')) continue;
    const service = e.path.slice('META-INF/services/'.length);
    if (!service) continue;
    const providers = e.data
      .toString('utf8')
      .split(/\r?\n/)
      .map((l) => l.replace(/#.*$/, '').trim())
      .filter((l) => l.length > 0);
    out.push({ service, providers });
  }
  return out;
}

export interface BuildGraphOptions {
  descriptor?: PluginDescriptor | null;
  /** Resource paths present in the jar (non-class entries), for RESOURCE_REFERENCE edges. */
  resourcePaths?: string[];
}

/**
 * Build the reference graph for a jar. Pure: does not mutate entries.
 */
export function buildReferenceGraph(entries: JarEntry[], options?: BuildGraphOptions): ReferenceGraph {
  const descriptor = options?.descriptor ?? null;
  const nodes = new Map<string, GraphNode>();
  const edges: GraphEdge[] = [];

  const parsed: ParsedClass[] = [];
  for (const e of entries) {
    if (!isScannableClass(e.path)) continue;
    const pc = parseClassFile(e.data);
    if (pc) parsed.push(pc);
  }

  const internalClasses = new Set<string>(parsed.map((p) => p.className));
  const definedMethods = new Set(parsed.flatMap((p) => p.methods.map((m) => `${p.className}#${m.name}${m.descriptor}`)));
  const definedFields = new Set(parsed.flatMap((p) => p.fields.map((f) => `${p.className}#${f.name}`)));
  const resourcePaths = new Set(
    options?.resourcePaths ??
      entries.filter((e) => !isScannableClass(e.path) && !e.path.endsWith('/')).map((e) => e.path),
  );

  const ensureClassNode = (dotted: string): GraphNode => {
    const id = dotted;
    let n = nodes.get(id);
    if (!n) {
      n = {
        id,
        kind: 'class',
        internal: internalClasses.has(dotted),
        label: dotted,
      };
      nodes.set(id, n);
    }
    return n;
  };

  const ensureNode = (node: GraphNode) => {
    if (!nodes.has(node.id)) nodes.set(node.id, node);
  };

  const addEdge = (e: GraphEdge) => {
    edges.push(e);
  };

  let reflectionSites = 0;
  let invokedynamicSites = 0;
  let methodHandleSites = 0;

  for (const pc of parsed) {
    const owner = pc.className;
    ensureClassNode(owner);

    for (const parent of [pc.superName, ...pc.interfaces]) {
      if (!parent) continue;
      ensureClassNode(parent);
      addEdge({ from: owner, to: parent, kind: 'INHERITANCE', confidence: 'HIGH',
        reason: 'Declared superclass or interface in classfile' });
    }

    for (const f of pc.fields) {
      ensureNode({
        id: `${owner}#${f.name}`,
        kind: 'field',
        owner,
        internal: true,
        label: `${owner}#${f.name}`,
      });
    }

    // Class-level annotations → ANNOTATION edges (HIGH: real bytecode attribute).
    for (const ann of pc.annotations) {
      const dotted = normalizeDotted(ann.replace(/^L/, '').replace(/;$/, ''));
      const target = ensureClassNode(dotted);
      addEdge({
        from: owner,
        to: target.id,
        kind: 'ANNOTATION',
        confidence: 'HIGH',
        reason: 'Class carries this annotation type in its bytecode',
      });
    }

    const classHasReflectionApi = pc.methods.some((m) =>
      m.referencedMethods.some((r) => REFLECTION_METHODS.has(r.name)),
    );
    const classHasMethodHandle = pc.methods.some((m) =>
      m.referencedClasses.some((c) => c.includes('java.lang.invoke.MethodHandle')) ||
      m.referencedMethods.some((r) => r.owner.includes('java/lang/invoke/MethodHandles')),
    );

    for (const m of pc.methods) {
      const methodId = `${owner}#${m.name}${m.descriptor}`;
      ensureNode({ id: methodId, kind: 'method', owner, internal: true, label: methodId });

      // Direct bytecode references to other classes: HIGH.
      for (const r of m.referencedMethods) {
        const dottedOwner = normalizeDotted(r.owner);
        ensureClassNode(dottedOwner);
        const target = `${dottedOwner}#${r.name}${r.descriptor}`;
        ensureNode({ id: target, kind: 'method', owner: dottedOwner,
          internal: definedMethods.has(target), label: target });
        addEdge({ from: methodId, to: target, kind: 'DIRECT_REFERENCE', confidence: 'HIGH',
          reason: `Invokes ${dottedOwner}.${r.name}${r.descriptor}` });
        if (dottedOwner === owner) continue;
        addEdge({
          from: owner,
          to: dottedOwner,
          kind: 'DIRECT_REFERENCE',
          confidence: 'HIGH',
          reason: `Invokes ${dottedOwner}.${r.name}`,
        });
      }
      for (const r of m.referencedFields) {
        const dottedOwner = normalizeDotted(r.owner);
        ensureClassNode(dottedOwner);
        const target = `${dottedOwner}#${r.name}`;
        ensureNode({ id: target, kind: 'field', owner: dottedOwner,
          internal: definedFields.has(target), label: target });
        addEdge({ from: methodId, to: target, kind: 'DIRECT_REFERENCE', confidence: 'HIGH',
          reason: `Accesses ${dottedOwner}.${r.name}` });
        if (dottedOwner === owner) continue;
        addEdge({
          from: owner,
          to: dottedOwner,
          kind: 'DIRECT_REFERENCE',
          confidence: 'HIGH',
          reason: `Accesses field ${dottedOwner}.${r.name}`,
        });
      }
      for (const c of m.referencedClasses) {
        const dotted = normalizeDotted(c);
        if (dotted === owner) continue;
        ensureClassNode(dotted);
        addEdge({
          from: owner,
          to: dotted,
          kind: 'DIRECT_REFERENCE',
          confidence: 'HIGH',
          reason: 'Class literal / cast / new in bytecode',
        });
      }

      if (m.hasInvokeDynamic) {
        invokedynamicSites++;
        // invokedynamic is real, but the concrete callee/name is bootstrap-resolved.
        addEdge({
          from: owner,
          to: methodId,
          kind: 'INVOKEDYNAMIC',
          confidence: 'MEDIUM',
          reason: 'Method contains invokedynamic (lambda / string-concat / dynamic call site)',
        });
      }

      // Reflection: pair reflection API usage with resolvable string constants.
      const usesReflection = m.referencedMethods.some((r) => REFLECTION_METHODS.has(r.name));
      if (usesReflection) reflectionSites++;

      for (const s of m.referencedStrings) {
        const literal = s.trim();
        if (looksLikeClassName(literal) && internalClasses.has(literal)) {
          if (usesReflection) {
            addEdge({
              from: owner,
              to: literal,
              kind: 'REFLECTION',
              confidence: 'HIGH',
              reason: 'Reflection API called with a constant that resolves to this class',
            });
          } else {
            // A dotted literal matching a class, but no reflection API in this
            // method: it might be reflected elsewhere, or just a log line.
            addEdge({
              from: owner,
              to: literal,
              kind: 'STRING_DERIVED_REFERENCE',
              confidence: 'MEDIUM',
              reason: 'Constant string equals a known class name (possible dynamic reference)',
            });
          }
        }
        // Resource references from string literals.
        if (resourcePaths.has(literal) || resourcePaths.has(literal.replace(/^\//, ''))) {
          const resId = `res:${literal.replace(/^\//, '')}`;
          ensureNode({ id: resId, kind: 'resource', internal: true, label: literal });
          addEdge({
            from: owner,
            to: resId,
            kind: 'RESOURCE_REFERENCE',
            confidence: 'HIGH',
            reason: 'String literal matches a bundled resource path',
          });
        }
      }

      if (usesReflection) {
        // Record an UNKNOWN self-edge marking that this class does reflection
        // whose targets we could not fully resolve. Rename-risk uses this.
        const resolvedAny = m.referencedStrings.some(
          (s) => looksLikeClassName(s.trim()) && internalClasses.has(s.trim()),
        );
        if (!resolvedAny) {
          addEdge({
            from: owner,
            to: methodId,
            kind: 'REFLECTION',
            confidence: 'UNKNOWN',
            reason: 'Reflection API used with no resolvable constant target',
          });
        }
      }
    }

    if (classHasMethodHandle) {
      methodHandleSites++;
      addEdge({
        from: owner,
        to: owner,
        kind: 'METHOD_HANDLE',
        confidence: 'LOW',
        reason: 'Class uses java.lang.invoke.MethodHandle machinery',
      });
    }
    void classHasReflectionApi;
  }

  // ServiceLoader providers: HIGH (SPI instantiates by exact name).
  const serviceFiles = parseServiceProviderFiles(entries);
  let serviceLoaderProviders = 0;
  for (const svc of serviceFiles) {
    const svcId = `svc:${svc.service}`;
    ensureNode({ id: svcId, kind: 'metadata', internal: false, label: svc.service });
    for (const p of svc.providers) {
      serviceLoaderProviders++;
      const cls = ensureClassNode(p);
      addEdge({
        from: svcId,
        to: cls.id,
        kind: 'SERVICE_LOADER',
        confidence: 'HIGH',
        reason: `Declared ServiceLoader provider for ${svc.service}`,
      });
    }
  }

  // Minecraft metadata: descriptor entry points + commands.
  if (descriptor) {
    const meta = (name: string, cls: string | null, reason: string) => {
      if (!cls) return;
      const dotted = normalizeDotted(cls);
      const metaId = `meta:${name}`;
      ensureNode({ id: metaId, kind: 'metadata', internal: false, label: name });
      ensureClassNode(dotted);
      addEdge({ from: metaId, to: dotted, kind: 'MINECRAFT_METADATA', confidence: 'HIGH', reason });
    };
    meta('main', descriptor.main, 'plugin.yml main class (server instantiates by name)');
    meta('bootstrapper', descriptor.bootstrapper, 'paper-plugin.yml bootstrapper (instantiated by name)');
    meta('loader', descriptor.loader, 'paper-plugin.yml loader (instantiated by name)');

    for (const dep of [...descriptor.depend, ...descriptor.softDepend]) {
      const depId = `dep:${dep}`;
      ensureNode({ id: depId, kind: 'metadata', internal: false, label: dep });
      addEdge({
        from: `meta:main`,
        to: depId,
        kind: 'DEPENDENCY',
        confidence: 'HIGH',
        reason: `Declared plugin dependency: ${dep}`,
      });
    }
  }

  // Build adjacency.
  const incoming = new Map<string, GraphEdge[]>();
  const outgoing = new Map<string, GraphEdge[]>();
  for (const e of edges) {
    (outgoing.get(e.from) ?? outgoing.set(e.from, []).get(e.from)!).push(e);
    (incoming.get(e.to) ?? incoming.set(e.to, []).get(e.to)!).push(e);
  }

  const edgesByKind = Object.fromEntries(EDGE_KINDS.map((k) => [k, 0])) as Record<EdgeKind, number>;
  const edgesByConfidence: Record<Confidence, number> = { HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
  for (const e of edges) {
    edgesByKind[e.kind]++;
    edgesByConfidence[e.confidence]++;
  }

  let classNodes = 0;
  let internalClassNodes = 0;
  for (const n of nodes.values()) {
    if (n.kind === 'class') {
      classNodes++;
      if (n.internal) internalClassNodes++;
    }
  }

  const stats: ReferenceGraphStats = {
    nodes: nodes.size,
    classNodes,
    internalClassNodes,
    edges: edges.length,
    edgesByKind,
    edgesByConfidence,
    reflectionSites,
    invokedynamicSites,
    methodHandleSites,
    serviceLoaderProviders,
  };

  return { nodes, edges, incoming, outgoing, stats, internalClasses };
}

/** All edges that point at a given class id. */
export function edgesTargeting(graph: ReferenceGraph, classId: string): GraphEdge[] {
  return graph.incoming.get(classId) ?? [];
}
