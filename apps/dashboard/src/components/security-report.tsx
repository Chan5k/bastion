'use client';

import { Card } from './ui';

interface Layer {
  id: string;
  label: string;
  applied: boolean;
  evaluated: boolean;
  coverage: number | null;
  metrics: Record<string, number>;
  notes?: string[];
}
interface Dimension {
  id: string;
  label: string;
  score: number | null;
  evaluated: boolean;
  detail: string;
}
export interface SecurityReport {
  buildSeed: string;
  profile: string;
  score: { value: number; band: string; dimensions: Dimension[]; notEvaluated: string[] };
  reverseEngineering: Record<string, string>;
  layers: Layer[];
  coverage: { eligibleMethods: number; protectedMethods: number; excludedMethods: number; pct: number };
  strings: { analyzed: number; protected: number; sensitiveRemaining: number; sensitiveSamples: string[]; mechanismSignatures?: string[] };
  identifiers: { classesTransformed: number; methodsTransformed: number; semanticRemaining: number };
  beforeAfter: { originalSemanticNames: string[]; remainingSemanticNames: string[]; originalSemanticCount: number; remainingSemanticCount: number };
  artifact: { originalBytes: number; protectedBytes: number; sizeOverheadPct: number | null };
  minecraft?: MinecraftCompat;
  advancedAnalysis?: AdvancedAnalysis;
  findings: Array<{ severity: string; title: string; detail: string; recommendation?: string }>;
}

interface AdvancedAnalysis {
  referenceGraph?: {
    nodes: number; classNodes: number; internalClassNodes: number; edges: number;
    edgesByKind: Record<string, number>; edgesByConfidence: Record<string, number>;
    reflectionSites: number; invokedynamicSites: number; methodHandleSites: number; serviceLoaderProviders: number;
  };
  renameRisk?: {
    total: number; byRisk: Record<string, number>; byPolicy: Record<string, number>;
    renamable: number; kept: number;
    samples: Array<{ className: string; risk: string; policy: string; reasons: string[] }>;
  };
  beforeAfter?: {
    observedChanges: Array<{ metric: string; before: number; after: number; change: number; reductionPct: number | null }>;
    coverage: Array<{ label: string; covered: number; total: number; pct: number | null }>;
    interpretation: string[];
  };
  resistance?: {
    engines: Array<{ engine: string; availability: string; detail: string }>;
    protectedRecovery: Array<{ engine: string; decompiled: boolean; identifierRecoveryPct: number | null; stringRecoveryPct: number | null; controlFlowRecovery: string; note: string }>;
    compileBack: string;
    sensitivePlaintext: { before: number; after: number };
    notes: string[];
  };
  controlFlowStrategy?: {
    engine: string; total: number; byStrategy: Record<string, number>;
    irEmitted: boolean; emissionStatus: string; note: string;
  };
  stringClassification?: {
    totalStrings: number;
    byCategory: Record<string, number>;
    bySensitivity: { HIGH: number; MEDIUM: number; LOW: number };
    compatibilitySensitive: number;
    samples: Array<{ value: string; category: string; sensitivity: string }>;
  };
}

interface MinecraftCompat {
  isPlugin: boolean;
  platform: string;
  pluginName: string | null;
  pluginVersion: string | null;
  mainClass: string | null;
  apiVersion: string | null;
  javaVersion: string | null;
  classCount: number;
  commands: number;
  permissions: number;
  eventHandlerClasses: number;
  configSerializableClasses: number;
  reflectionSites: number;
  keptClasses: number;
  protectedClasses: number;
  dispositions: Array<{ className: string; action: string; reason: string }>;
  checks: Record<string, boolean>;
  loadTest: {
    status: string;
    protectedEnabled?: boolean;
    startupErrors: number;
    runtimeErrors: number;
    crashes: string[];
    detail: string;
    serverVersion?: string;
    logExcerpt?: string;
  };
  renameRollback?: {
    triggered: boolean;
    status: string;
    reason?: string;
    initialRenamedClasses: number;
    initialLoadTest: string;
    attempts: Array<{ attempt: number; rolledBack: number; renamed: number; status: string }>;
    suspectedRenames: Array<{ originalName: string; renamedName: string; category: string }>;
    rolledBackClasses: string[];
    finalLoadTest: string;
    budget: number;
  };
  vmAnalysis?: {
    mode: string;
    methodsAnalyzed: number;
    vmCompatible: number;
    restricted: number;
    unsafe: number;
    selected: number;
    virtualized?: number;
    fallback?: number;
    coveragePct: number;
    reasons: Record<string, number>;
    categories: Record<string, number>;
    summary: string;
  };
  resourceShrinking?: {
    resourcesAnalyzed: number;
    safeToRemove: number;
    removed: number;
    retained: number;
    retainedUncertain: number;
    dispositions: Array<{ path: string; size: number; classification: string; action: string; reason: string }>;
  };
  resourceEncryption?: {
    eligible: number;
    encrypted: number;
    skipped: number;
    dispositions: Array<{ path: string; action: string; reason: string }>;
  };
  integrity?: {
    componentsAnalyzed: number;
    protectedComponents: string[];
    algorithm: string;
    signatureType: string;
    enabled: boolean;
  };
  diversification?: {
    seed: string;
    componentsDiversified: number;
    skippedForCompatibility: number;
    vmDiversified: boolean;
    cfgDiversified: boolean;
    stringsDiversified: boolean;
    dictionaryDiversified: boolean;
    reasons: Record<string, number>;
  };
  warnings: Array<{ code: string; severity: string; message: string; suggestion?: string }>;
}

const RE_LABEL: Record<string, string> = {
  identifierRecovery: 'Identifier recovery',
  plaintextStringExposure: 'Plaintext string exposure',
  cfgRecoverability: 'CFG recoverability',
  semanticRecoverability: 'Semantic recoverability',
  virtualizedCodeRecoverability: 'Virtualized-code recoverability',
};
const RATING_COLOR: Record<string, string> = {
  low: 'var(--ok)',
  medium: 'var(--warn)',
  high: 'var(--danger)',
  not_evaluated: 'var(--muted)',
};
const SEV_COLOR: Record<string, string> = { high: 'var(--danger)', medium: 'var(--warn)', low: 'var(--muted)', info: 'var(--muted)' };
const kb = (b: number) => (b >= 1024 * 1024 ? `${(b / 1024 / 1024).toFixed(1)} MB` : `${(b / 1024).toFixed(1)} KB`);

// Which plan capability each report section corresponds to. Sections whose
// capability is not in the viewer's plan are hidden entirely, so a plan only ever
// advertises protection methods it actually includes. Capability keys are plain
// strings (this is a client bundle — importing @bastion/shared breaks webpack).
const LAYER_CAP: Record<string, string[]> = {
  identifiers: ['identifierRenaming'],
  'control-flow': ['controlFlow'],
  virtualization: ['virtualization'],
  integrity: ['integrity'],
  resources: ['encryptAssets', 'shrinkResources', 'obfuscateResourceNames'],
};
const RE_CAP: Record<string, string[]> = {
  cfgRecoverability: ['controlFlow'],
  virtualizedCodeRecoverability: ['virtualization'],
  identifierRecovery: ['identifierRenaming'],
  semanticRecoverability: ['identifierRenaming'],
};
/** Build a plan-gate: returns true when a section's capability is in plan (or when
 *  the plan is unknown, so nothing is hidden by a still-loading fetch). */
function makeGate(planCapabilities: string[] | null) {
  return (caps: string[] | undefined): boolean => {
    if (!caps || !planCapabilities) return true;
    return caps.some((c) => planCapabilities.includes(c));
  };
}

/** Reconcile legacy reports with the measured Minecraft details attached after
 * base analysis. Older reports could mark a layer as absent before these
 * measurements were added to the payload. */
function reconcileLayer(layer: Layer, report: SecurityReport, licensingApplied: boolean): Layer {
  const mc = report.minecraft;
  if (layer.applied) return layer;

  let applied = false;
  let coverage: number | null = layer.coverage;
  let metrics = layer.metrics;
  if (layer.id === 'licensing' && licensingApplied) {
    applied = true;
    coverage = 1;
  } else if (layer.id === 'integrity' && mc?.integrity?.enabled) {
    applied = true;
    coverage = 1;
    metrics = { ...metrics, checks: mc.integrity.protectedComponents.length };
  } else if (layer.id === 'virtualization' && (mc?.vmAnalysis?.virtualized ?? 0) > 0) {
    applied = true;
    coverage = mc!.vmAnalysis!.coveragePct / 100;
    metrics = { ...metrics, methodsVirtualized: mc!.vmAnalysis!.virtualized! };
  } else if (layer.id === 'resources' && mc) {
    const encrypted = mc.resourceEncryption?.encrypted ?? 0;
    const removed = mc.resourceShrinking?.removed ?? 0;
    if (encrypted + removed > 0) {
      applied = true;
      coverage = 1;
      metrics = { ...metrics, encryptedResources: encrypted, removedResources: removed };
    }
  }

  return applied ? { ...layer, applied: true, evaluated: true, coverage, metrics, notes: [] } : layer;
}

export function SecurityReportView({
  report,
  planCapabilities = null,
  licensingApplied = false,
}: {
  report: SecurityReport;
  planCapabilities?: string[] | null;
  licensingApplied?: boolean;
}) {
  const band = report.score.band;
  const bandColor = band === 'high' ? 'var(--ok)' : band === 'strong' ? 'var(--accent)' : band === 'moderate' ? 'var(--warn)' : 'var(--danger)';
  const inPlan = makeGate(planCapabilities);
  const visibleLayers = report.layers.map((l) => reconcileLayer(l, report, licensingApplied)).filter((l) => inPlan(LAYER_CAP[l.id]));
  const visibleRe = Object.entries(report.reverseEngineering).filter(([k]) => inPlan(RE_CAP[k]));
  const dimensionForLayer: Record<string, string> = {
    identifiers: 'Identifier exposure',
    strings: 'Sensitive string exposure',
    'control-flow': 'Control-flow protection',
    virtualization: 'Virtualization coverage',
    integrity: 'Integrity coverage',
  };
  const appliedDimensionLabels = new Set(
    visibleLayers.filter((layer) => layer.applied).map((layer) => dimensionForLayer[layer.id]).filter(Boolean),
  );
  const notEvaluated = report.score.notEvaluated.filter((label) => !appliedDimensionLabels.has(label));

  return (
    <div className="space-y-4">
      {/* Score header */}
      <Card className="flex items-center justify-between p-5">
        <div>
          <div className="text-xs uppercase tracking-wide text-muted">Bastion Protection Score</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-4xl font-semibold tabular-nums" style={{ color: bandColor }}>
              {report.score.value}
            </span>
            <span className="text-lg text-muted">/ 100</span>
          </div>
          <div className="mt-1 text-sm font-medium capitalize" style={{ color: bandColor }}>
            {band} resistance to static analysis
          </div>
        </div>
        <div className="text-right text-xs text-muted">
          <div>Profile: <span className="capitalize text-fg">{report.profile}</span></div>
          <div className="mono mt-1">seed {report.buildSeed}</div>
        </div>
      </Card>

      {report.minecraft && <MinecraftPanel mc={report.minecraft} inPlan={inPlan} />}

      {report.advancedAnalysis && <AdvancedAnalysisPanel a={report.advancedAnalysis} inPlan={inPlan} />}

      {/* Protection layers */}
      <Card className="p-4">
        <div className="mb-3 text-sm font-semibold">Protection layers</div>
        <div className="space-y-2">
          {visibleLayers.map((l) => (
            <div key={l.id} className="flex items-center gap-3 text-sm">
              <div className="w-40 shrink-0">{l.label}</div>
              <div className="h-2 flex-1 overflow-hidden bg-[var(--surface-2)]">
                <div
                  className="h-full"
                  style={{
                    width: `${l.applied && l.coverage !== null ? Math.round(l.coverage * 100) : l.applied ? 100 : 0}%`,
                    background: l.applied ? 'var(--accent)' : 'var(--border)',
                  }}
                />
              </div>
              <div className="w-28 shrink-0 text-right text-xs text-muted">
                {l.applied ? (l.coverage !== null ? `${Math.round(l.coverage * 100)}%` : 'applied') : 'not applied'}
              </div>
            </div>
          ))}
        </div>
        {notEvaluated.length > 0 && (
          <p className="mt-3 text-xs text-muted">
            Not evaluated in the score (not yet applied): {notEvaluated.join(', ')}.
          </p>
        )}
      </Card>

      <div className="grid gap-4 md:grid-cols-2">
        {/* Reverse-engineering */}
        <Card className="p-4">
          <div className="mb-3 text-sm font-semibold">Reverse-engineering analysis</div>
          <div className="space-y-1.5 text-sm">
            {visibleRe.map(([k, v]) => (
              <div key={k} className="flex items-center justify-between border-b border-border py-1">
                <span className="text-muted">{RE_LABEL[k] ?? k}</span>
                <span className="font-medium uppercase" style={{ color: RATING_COLOR[v] }}>
                  {v.replace('_', ' ')}
                </span>
              </div>
            ))}
          </div>
        </Card>

        {/* Coverage + artifact */}
        <Card className="p-4">
          <div className="mb-3 text-sm font-semibold">Coverage & artifact</div>
          <dl className="space-y-1.5 text-sm">
            <Row k="Method coverage" v={`${report.coverage.pct}% (${report.coverage.protectedMethods}/${report.coverage.eligibleMethods})`} />
            <Row k="Classes transformed" v={String(report.identifiers.classesTransformed)} />
            <Row k="Methods transformed" v={String(report.identifiers.methodsTransformed)} />
            <Row k="Strings protected" v={`${report.strings.protected}/${report.strings.analyzed}`} />
            <Row k="Sensitive plaintext remaining" v={String(report.strings.sensitiveRemaining)} />
            <Row
              k="Crypto-mechanism leak"
              v={report.strings.mechanismSignatures && report.strings.mechanismSignatures.length > 0 ? report.strings.mechanismSignatures.join(', ') : 'none'}
            />
            <Row k="Original → Protected size" v={`${kb(report.artifact.originalBytes)} → ${kb(report.artifact.protectedBytes)}`} />
            <Row k="Size overhead" v={report.artifact.sizeOverheadPct === null ? '—' : `+${report.artifact.sizeOverheadPct}%`} />
          </dl>
        </Card>
      </div>

      {/* Before / After */}
      <Card className="p-4">
        <div className="mb-3 text-sm font-semibold">Before / after (semantic names)</div>
        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <div className="mb-1 text-xs uppercase tracking-wide text-muted">Before ({report.beforeAfter.originalSemanticCount})</div>
            <div className="flex flex-wrap gap-1">
              {report.beforeAfter.originalSemanticNames.map((n) => (
                <span key={n} className="mono rounded border border-border bg-[var(--surface-2)] px-1.5 py-0.5 text-xs">{n}</span>
              ))}
            </div>
          </div>
          <div>
            <div className="mb-1 text-xs uppercase tracking-wide text-muted">After ({report.beforeAfter.remainingSemanticCount} remain)</div>
            <div className="flex flex-wrap gap-1">
              {report.beforeAfter.remainingSemanticNames.length === 0 ? (
                <span className="state-message text-xs text-[var(--ok)]">No customer semantic names remain</span>
              ) : (
                report.beforeAfter.remainingSemanticNames.map((n) => (
                  <span key={n} className="mono rounded border border-border bg-[var(--surface-2)] px-1.5 py-0.5 text-xs">{n}</span>
                ))
              )}
            </div>
          </div>
        </div>
      </Card>

      {/* Findings */}
      {report.findings.length > 0 && (
        <Card className="p-4">
          <div className="mb-3 text-sm font-semibold">Security findings</div>
          <div className="space-y-2">
            {report.findings.map((f, i) => (
              <div key={i} className="severity-finding rounded-md border border-border p-3" style={{ borderLeftColor: SEV_COLOR[f.severity] }}>
                <div className="flex items-center gap-2 text-sm">
                  <span className="rounded px-1.5 py-0.5 text-xs font-semibold uppercase" style={{ color: SEV_COLOR[f.severity], background: `color-mix(in srgb, ${SEV_COLOR[f.severity]} 12%, transparent)` }}>
                    {f.severity}
                  </span>
                  <span className="font-medium">{f.title}</span>
                </div>
                <p className="mt-1 text-sm text-muted">{f.detail}</p>
                {f.recommendation && <p className="mt-1 text-xs text-[var(--accent)]">→ {f.recommendation}</p>}
              </div>
            ))}
          </div>
        </Card>
      )}
      <p className="text-xs text-muted">
        All numbers are measured from the actual artifacts (original vs protected). Bastion measures resistance to
        automated static analysis; no client-side protection is absolute.
      </p>
    </div>
  );
}

function Row({ k, v }: { k: string; v: string }) {
  return (
    <div className="flex justify-between border-b border-border py-1">
      <dt className="text-muted">{k}</dt>
      <dd className="mono">{v}</dd>
    </div>
  );
}

const CHECK_LABEL: Record<string, string> = {
  pluginYml: 'plugin.yml',
  mainClass: 'Main class',
  commands: 'Commands',
  permissions: 'Permissions',
  events: 'Events',
  resources: 'Resources',
  dependencies: 'Dependencies',
};

function MinecraftPanel({ mc, inPlan }: { mc: MinecraftCompat; inPlan: (caps: string[] | undefined) => boolean }) {
  const lt = mc.loadTest;
  const ltColor =
    lt.status === 'passed' ? 'var(--ok)' : lt.status === 'failed' ? 'var(--danger)' : 'var(--warn)';
  const actionColor: Record<string, string> = {
    keep: 'var(--warn)',
    'keep-name': 'var(--warn)',
    protect: 'var(--ok)',
  };
  return (
    <Card className="p-4">
      <div className="mb-3 flex items-center justify-between">
        <div className="text-sm font-semibold">Minecraft compatibility</div>
        <span
          className="rounded-sm px-2.5 py-0.5 text-xs font-medium capitalize"
          style={{ background: `color-mix(in srgb, ${ltColor} 16%, transparent)`, color: ltColor }}
        >
          Load test: {lt.status}
        </span>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <dl className="text-sm">
          <Row k="Plugin" v={`${mc.pluginName ?? '—'} ${mc.pluginVersion ?? ''}`.trim()} />
          <Row k="Platform" v={mc.platform} />
          <Row k="Main class" v={mc.mainClass ?? '—'} />
          <Row k="API version" v={mc.apiVersion ?? '—'} />
          <Row k="Java version" v={mc.javaVersion ?? '—'} />
          <Row k="Classes" v={`${mc.protectedClasses} protected · ${mc.keptClasses} kept`} />
          <Row k="Reflection sites" v={String(mc.reflectionSites)} />
        </dl>

        <div>
          <div className="mb-2 text-xs uppercase tracking-wide text-muted">Compatibility checks</div>
          <div className="grid grid-cols-2 gap-1.5 text-sm">
            {Object.entries(mc.checks).map(([k, ok]) => (
              <div key={k} className="flex items-center gap-2">
                <span style={{ color: ok ? 'var(--ok)' : 'var(--danger)' }}>{ok ? '✓' : '✗'}</span>
                <span className="text-muted">{CHECK_LABEL[k] ?? k}</span>
              </div>
            ))}
          </div>
          <div className="mt-3 rounded-md border border-border bg-[var(--surface-2)] p-2.5 text-xs">
            <div className="mb-1 font-medium" style={{ color: ltColor }}>
              {lt.status === 'passed'
                ? 'Protected plugin loaded & enabled'
                : lt.status === 'failed'
                  ? 'Protected plugin failed to load'
                  : 'Runtime load test not run'}
            </div>
            <div className="text-muted">{lt.detail}</div>
            {(lt.startupErrors > 0 || lt.crashes.length > 0) && (
              <div className="mt-1 text-[var(--danger)]">
                {lt.startupErrors} startup error(s){lt.crashes.length ? ` · ${lt.crashes.join(', ')}` : ''}
              </div>
            )}
            {lt.serverVersion && <div className="mt-1 text-muted">Server {lt.serverVersion}</div>}
          </div>
        </div>
      </div>

      {/* Rename rollback / bisection (§28) — only when actually triggered. */}
      {mc.renameRollback && mc.renameRollback.triggered && (
        <div className="mt-4 rounded-md border border-border bg-[var(--surface-2)] p-3 text-xs">
          <div className="flex items-center justify-between font-semibold">
            <span>Rename rollback (bisection)</span>
            <span
              style={{
                color:
                  mc.renameRollback.status === 'recovered'
                    ? 'var(--ok)'
                    : mc.renameRollback.status === 'not-applicable'
                      ? 'var(--warn)'
                      : 'var(--danger)',
              }}
            >
              {mc.renameRollback.status}
            </span>
          </div>
          <p className="mt-1 text-muted">
            Initial: {mc.renameRollback.initialRenamedClasses} renamed, load test {mc.renameRollback.initialLoadTest}.{' '}
            {mc.renameRollback.attempts.length > 0 &&
              `${mc.renameRollback.attempts.length} rebuild attempt(s) (budget ${mc.renameRollback.budget}). `}
            {mc.renameRollback.status === 'recovered'
              ? `${mc.renameRollback.rolledBackClasses.length} original class name(s) preserved; final load test ${mc.renameRollback.finalLoadTest}.`
              : mc.renameRollback.reason
                ? `Not shipped via rollback — ${mc.renameRollback.reason}.`
                : ''}
          </p>
          {mc.renameRollback.attempts.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {mc.renameRollback.attempts.map((a) => (
                <span
                  key={a.attempt}
                  className="rounded bg-[var(--bg)] px-1.5 py-0.5 mono"
                  style={{ color: a.status === 'pass' ? 'var(--ok)' : 'var(--danger)' }}
                >
                  #{a.attempt}: {a.renamed} renamed → {a.status}
                </span>
              ))}
            </div>
          )}
          {mc.renameRollback.suspectedRenames.length > 0 && (
            <div className="mt-2">
              <div className="text-muted">Suspected load-test-correlated rename(s):</div>
              {mc.renameRollback.suspectedRenames.slice(0, 8).map((s) => (
                <div key={s.originalName} className="mono text-xs">
                  {s.originalName} → {s.renamedName} <span className="text-muted">({s.category})</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Extended Minecraft Protection Layers Breakdown */}
      <div className="mt-4 grid gap-3 md:grid-cols-2">
        {/* Polymorphic VM */}
        {inPlan(['virtualization']) && mc.vmAnalysis && (
          <div className="rounded-md border border-border bg-[var(--surface-2)] p-3 text-xs">
            <div className="flex items-center justify-between font-semibold">
              <span>Polymorphic VM</span>
              <span className="text-[var(--ok)]">{mc.vmAnalysis.virtualized ?? mc.vmAnalysis.selected} / {mc.vmAnalysis.methodsAnalyzed} methods</span>
            </div>
            <p className="mt-1 text-muted">{mc.vmAnalysis.summary}</p>
            <div className="mt-2 flex gap-2">
              <span className="rounded bg-[var(--bg)] px-1.5 py-0.5 mono">Mode: {mc.vmAnalysis.mode}</span>
              <span className="rounded bg-[var(--bg)] px-1.5 py-0.5 mono">{mc.vmAnalysis.coveragePct}% coverage</span>
            </div>
          </div>
        )}

        {/* Resource Shrinking & Encryption */}
        {inPlan(['encryptAssets', 'shrinkResources', 'obfuscateResourceNames']) && (mc.resourceShrinking || mc.resourceEncryption) && (
          <div className="rounded-md border border-border bg-[var(--surface-2)] p-3 text-xs">
            <div className="flex items-center justify-between font-semibold">
              <span>Resources & Assets</span>
              <span className="text-[var(--ok)]">
                {mc.resourceEncryption ? `${mc.resourceEncryption.encrypted} encrypted` : 'Protected'}
                {mc.resourceShrinking ? ` · ${mc.resourceShrinking.removed} shrunk` : ''}
              </span>
            </div>
            <p className="mt-1 text-muted">
              {mc.resourceShrinking ? `${mc.resourceShrinking.retained} retained (${mc.resourceShrinking.retainedUncertain} conservative), ${mc.resourceShrinking.safeToRemove} unused removed.` : ''}
              {mc.resourceEncryption ? ` ${mc.resourceEncryption.encrypted} sensitive assets AES-256-GCM encrypted.` : ''}
            </p>
          </div>
        )}

        {/* Runtime Integrity Protection */}
        {inPlan(['integrity']) && mc.integrity && (
          <div className="rounded-md border border-border bg-[var(--surface-2)] p-3 text-xs">
            <div className="flex items-center justify-between font-semibold">
              <span>Integrity Protection</span>
              <span className="text-[var(--ok)]">{mc.integrity.protectedComponents.length} components signed</span>
            </div>
            <p className="mt-1 text-muted">
              Signed manifest (META-INF/bastion.integrity) with {mc.integrity.algorithm} digests & {mc.integrity.signatureType} digital signature.
            </p>
          </div>
        )}

        {/* Build Diversification */}
        {inPlan(['buildDiversification']) && mc.diversification && (
          <div className="rounded-md border border-border bg-[var(--surface-2)] p-3 text-xs">
            <div className="flex items-center justify-between font-semibold">
              <span>Build Diversification</span>
              <span className="mono text-[var(--accent)]">{mc.diversification.seed}</span>
            </div>
            <p className="mt-1 text-muted">
              {mc.diversification.componentsDiversified} components diversified across VM opcodes, CFG dispatch, and constant encryption keys.
            </p>
          </div>
        )}
      </div>

      {mc.dispositions.length > 0 && (
        <details className="mt-4">
          <summary className="cursor-pointer text-xs uppercase tracking-wide text-muted">
            Exclusion report ({mc.dispositions.length})
          </summary>
          <div className="mt-2 max-h-64 space-y-1 overflow-y-auto thin-scroll">
            {mc.dispositions.map((d, i) => (
              <div key={i} className="flex items-start gap-2 text-xs">
                <span
                  className="mt-0.5 shrink-0 rounded px-1.5 py-0.5 font-medium uppercase"
                  style={{
                    background: `color-mix(in srgb, ${actionColor[d.action] ?? 'var(--muted)'} 16%, transparent)`,
                    color: actionColor[d.action] ?? 'var(--muted)',
                  }}
                >
                  {d.action}
                </span>
                <span className="mono min-w-0 break-all">{d.className}</span>
                <span className="text-muted">— {d.reason}</span>
              </div>
            ))}
          </div>
        </details>
      )}

      {lt.logExcerpt && (
        <details className="mt-3">
          <summary className="cursor-pointer text-xs uppercase tracking-wide text-muted">Server log (tail)</summary>
          <pre className="thin-scroll mono mt-2 max-h-64 overflow-auto rounded-md bg-[var(--bg)] p-3 text-xs">{lt.logExcerpt}</pre>
        </details>
      )}

      {mc.warnings.length > 0 && (
        <div className="mt-3 space-y-1.5">
          {mc.warnings.map((w, i) => (
            <div key={i} className="rounded-md border border-border bg-[var(--surface-2)] p-2 text-xs">
              <span style={{ color: w.severity === 'error' ? 'var(--danger)' : 'var(--warn)' }}>{w.severity}</span>{' '}
              {w.message}
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}

function pct(x: number | null): string {
  return x === null ? '—' : `${(x * 100).toFixed(1)}%`;
}

function AdvancedAnalysisPanel({ a, inPlan }: { a: AdvancedAnalysis; inPlan: (caps: string[] | undefined) => boolean }) {
  return (
    <Card className="p-4">
      <div className="mb-1 text-sm font-semibold">Advanced analysis</div>
      <div className="mb-3 text-xs text-muted">
        Opt-in measurements. Reductions are OBSERVED CHANGES in static readability, not security scores.
      </div>

      {a.beforeAfter && (
        <div className="mb-4">
          <div className="mb-2 text-xs uppercase tracking-wide text-muted">Before → After (measured)</div>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs text-muted">
                  <th className="py-1 pr-4">Metric</th><th className="py-1 pr-4">Before</th>
                  <th className="py-1 pr-4">After</th><th className="py-1">Reduction</th>
                </tr>
              </thead>
              <tbody>
                {a.beforeAfter.observedChanges.map((d) => (
                  <tr key={d.metric} className="border-t border-border">
                    <td className="py-1 pr-4">{d.metric}</td>
                    <td className="py-1 pr-4 tabular-nums">{d.before}</td>
                    <td className="py-1 pr-4 tabular-nums">{d.after}</td>
                    <td className="py-1 tabular-nums">{pct(d.reductionPct)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {a.beforeAfter.coverage.length > 0 && (
            <div className="mt-2 space-y-1">
              {a.beforeAfter.coverage.map((c) => (
                <Row key={c.label} k={c.label} v={`${c.covered}/${c.total} (${pct(c.pct)})`} />
              ))}
            </div>
          )}
          {a.beforeAfter.interpretation.map((line, i) => (
            <div key={i} className="mt-2 rounded-md border border-border bg-[var(--surface-2)] p-2 text-xs text-muted">{line}</div>
          ))}
        </div>
      )}

      {a.referenceGraph && (
        <div className="mb-4">
          <div className="mb-2 text-xs uppercase tracking-wide text-muted">Reference graph</div>
          <Row k="Nodes / edges" v={`${a.referenceGraph.nodes} / ${a.referenceGraph.edges}`} />
          <Row k="Internal classes" v={String(a.referenceGraph.internalClassNodes)} />
          <Row k="Reflection sites" v={String(a.referenceGraph.reflectionSites)} />
          <Row k="invokedynamic sites" v={String(a.referenceGraph.invokedynamicSites)} />
          <Row k="ServiceLoader providers" v={String(a.referenceGraph.serviceLoaderProviders)} />
          <div className="mt-1 text-xs text-muted">
            Edge confidence — {Object.entries(a.referenceGraph.edgesByConfidence).map(([k, v]) => `${k}: ${v}`).join('  ·  ')}
          </div>
        </div>
      )}

      {a.renameRisk && (
        <div className="mb-4">
          <div className="mb-2 text-xs uppercase tracking-wide text-muted">Reflection-aware rename risk</div>
          <Row k="Renamable (provably safe)" v={String(a.renameRisk.renamable)} />
          <Row k="Kept (weak/unsafe evidence)" v={String(a.renameRisk.kept)} />
          <div className="mt-1 text-xs text-muted">
            {Object.entries(a.renameRisk.byRisk).map(([k, v]) => `${k}: ${v}`).join('  ·  ')}
          </div>
          {a.renameRisk.samples.length > 0 && (
            <details className="mt-2">
              <summary className="cursor-pointer text-xs uppercase tracking-wide text-muted">Kept classes ({a.renameRisk.samples.length})</summary>
              <div className="mt-2 space-y-1">
                {a.renameRisk.samples.map((s) => (
                  <div key={s.className} className="rounded-md border border-border bg-[var(--surface-2)] p-2 text-xs">
                    <span className="mono">{s.className}</span> — <span className="uppercase">{s.risk}</span>
                    <div className="text-muted">{s.reasons.join('; ')}</div>
                  </div>
                ))}
              </div>
            </details>
          )}
        </div>
      )}

      {inPlan(['controlFlow']) && a.controlFlowStrategy && (
        <div className="mb-4">
          <div className="mb-2 text-xs uppercase tracking-wide text-muted">Control-flow / IR strategy ({a.controlFlowStrategy.engine})</div>
          <div className="text-xs text-muted">
            {Object.entries(a.controlFlowStrategy.byStrategy).map(([k, v]) => `${k}: ${v}`).join('  ·  ')}
          </div>
          <div className="mt-2 rounded-md border border-border bg-[var(--surface-2)] p-2 text-xs text-muted">
            IR emission: <span className="uppercase">{a.controlFlowStrategy.emissionStatus}</span>. {a.controlFlowStrategy.note}
          </div>
        </div>
      )}

      {a.stringClassification && (
        <div className="mb-4">
          <div className="mb-2 text-xs uppercase tracking-wide text-muted">
            String classification ({a.stringClassification.totalStrings} strings)
          </div>
          <div className="text-xs text-muted">
            Benefit: HIGH {a.stringClassification.bySensitivity.HIGH} · MEDIUM {a.stringClassification.bySensitivity.MEDIUM} · LOW{' '}
            {a.stringClassification.bySensitivity.LOW} · compatibility-sensitive {a.stringClassification.compatibilitySensitive}
          </div>
          <div className="mt-1 text-xs text-muted">
            {Object.entries(a.stringClassification.byCategory)
              .filter(([, v]) => v > 0)
              .map(([k, v]) => `${k}: ${v}`)
              .join('  ·  ')}
          </div>
          {a.stringClassification.samples.length > 0 && (
            <div className="mt-2 rounded-md border border-border bg-[var(--surface-2)] p-2 text-xs text-muted">
              {a.stringClassification.samples.map((s, i) => (
                <div key={i} className="truncate">
                  <span className="uppercase">{s.sensitivity}</span> · {s.category} · <code>{s.value}</code>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

    </Card>
  );
}
