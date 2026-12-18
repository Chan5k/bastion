'use client';

import { use, useEffect, useRef, useState, type RefObject } from 'react';
import { useRouter } from 'next/navigation';
import { api } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Card, ConfirmDialog, PageHeader, StatusBadge } from '@/components/ui';
import { BuildPipeline, type PipelineStage } from '@/components/build-pipeline';
import { SecurityReportView, type SecurityReport } from '@/components/security-report';

const ARTIFACT_LABEL: Record<string, string> = {
  protected_jar: 'Obfuscated JAR',
  protected_aab: 'Protected AAB (DEX)',
  protected_apk: 'Protected APK',
  mapping: 'Mapping file',
  report: 'Protection report',
  security_report: 'Security report',
};

const STAGES = [
  'preparing',
  'uploading',
  'analyzing',
  'optimizing',
  'protecting',
  'validating',
  'packaging',
  'complete',
];

interface Build {
  id: string;
  project_id: string;
  build_number: number;
  status: string;
  stage: string;
  env: string;
  version: string | null;
  error_code: string | null;
  error_message: string | null;
  report: Report | null;
  config_snapshot?: { minecraft?: { loadTest?: boolean } };
}
interface Artifact {
  id: string;
  kind: string;
  filename: string;
  size_bytes: number;
  sensitive: boolean;
}
interface LogLine {
  id: number;
  ts: string;
  stage: string;
  level: string;
  message: string;
}
interface RecoveryEvent {
  id: string;
  status: string;
  replacement_build_id: string | null;
  replacement_build_number: number | null;
  replacement_status: string | null;
  created_at: string;
  duration_ms: number | null;
  installation_fingerprint: string;
  error_code: string | null;
}
interface RecoverySummary {
  enabled: boolean;
  recoveryOf: string | null;
  events: RecoveryEvent[];
}
interface Report {
  buildNumber: number;
  version: string | null;
  enabledTransformations: string[];
  configuredNotApplied?: string[];
  metrics: Record<string, number | null>;
  warnings: Array<{
    code: string;
    severity: string;
    message: string;
    suggestion?: string;
    location?: string;
  }>;
  toolVersions: Record<string, string>;
  licensing?: { enabled: boolean };
}

function mergeLogLines(previous: LogLine[], incoming: LogLine[]): LogLine[] {
  if (incoming.length === 0) return previous;
  const seen = new Set(previous.map((line) => line.id));
  const unique = incoming.filter((line) => {
    if (seen.has(line.id)) return false;
    seen.add(line.id);
    return true;
  });
  return unique.length === 0 ? previous : [...previous, ...unique];
}

export default function BuildDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const router = useRouter();
  const [build, setBuild] = useState<Build | null>(null);
  const [artifacts, setArtifacts] = useState<Artifact[]>([]);
  const [logs, setLogs] = useState<LogLine[]>([]);
  const [security, setSecurity] = useState<SecurityReport | null>(null);
  const [tab, setTab] = useState<'build' | 'security'>('build');
  const [consoleView, setConsoleView] = useState<'dual' | 'pipeline' | 'server'>('dual');
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [confirmCancel, setConfirmCancel] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  // The security report only surfaces sections for protection methods the org's
  // plan actually includes (e.g. Polymorphic VM is hidden on plans without it).
  const { data: planCaps } = useApi<{ capabilities: string[] }>('/me/plan-capabilities');
  const { data: recovery, refetch: refetchRecovery } = useApi<RecoverySummary>(
    `/builds/${id}/recovery`,
  );
  const planCapabilities = planCaps?.capabilities ?? null;
  const cursor = useRef(0);
  const securityLoaded = useRef(false);
  const pipelineConsoleRef = useRef<HTMLDivElement>(null);
  const serverConsoleRef = useRef<HTMLDivElement>(null);
  const [pipelineFollowing, setPipelineFollowing] = useState(true);
  const [serverFollowing, setServerFollowing] = useState(true);

  const pipelineLogs = logs.filter((l) => l.stage !== 'minecraft-server');
  const serverLogs = logs.filter((l) => l.stage === 'minecraft-server');
  const serverValidationSkipped =
    build?.config_snapshot?.minecraft?.loadTest === false ||
    security?.minecraft?.loadTest.status === 'skipped';

  const active = build && ['queued', 'running'].includes(build.status);

  const handleCancelBuild = async () => {
    setCancelling(true);
    try {
      await api(`/builds/${id}/cancel`, { method: 'POST' });
      setBuild((prev) => (prev ? { ...prev, status: 'cancelled' } : null));
    } catch {
      /* ignore */
    } finally {
      setCancelling(false);
      setConfirmCancel(false);
    }
  };

  useEffect(() => {
    let stopped = false;
    const poll = async () => {
      if (stopped) return;
      try {
        const b = await api<{ build: Build; artifacts: Artifact[] }>(`/builds/${id}`);
        if (stopped) return;
        setBuild(b.build);
        setArtifacts(b.artifacts);
        const l = await api<{ logs: LogLine[]; cursor: number }>(
          `/builds/${id}/logs?after=${cursor.current}`,
        );
        if (stopped) return;
        if (l.logs.length) {
          cursor.current = Math.max(cursor.current, l.cursor);
          setLogs((prev) => mergeLogLines(prev, l.logs));
        }
        const done = ['succeeded', 'failed', 'cancelled'].includes(b.build.status);
        if (done && b.build.status === 'succeeded' && !securityLoaded.current) {
          securityLoaded.current = true;
          await api<{ securityReport: SecurityReport | null }>(`/builds/${id}/security-report`)
            .then((r) => r.securityReport && setSecurity(r.securityReport))
            .catch(() => {
              securityLoaded.current = false;
            });
        }
        if (!done && !stopped) setTimeout(poll, 1500);
      } catch {
        if (!stopped) setTimeout(poll, 3000);
      }
    };
    void poll();
    return () => {
      stopped = true;
    };
  }, [id]);

  useEffect(() => {
    if (!recovery?.enabled) return;
    const timer = setInterval(() => {
      void refetchRecovery();
    }, 15000);
    return () => clearInterval(timer);
  }, [recovery?.enabled, refetchRecovery]);

  useEffect(() => {
    if (pipelineFollowing && pipelineConsoleRef.current) {
      pipelineConsoleRef.current.scrollTop = pipelineConsoleRef.current.scrollHeight;
    }
    if (serverFollowing && serverConsoleRef.current) {
      serverConsoleRef.current.scrollTop = serverConsoleRef.current.scrollHeight;
    }
  }, [logs, pipelineFollowing, serverFollowing]);

  const updateFollowState = (
    element: HTMLDivElement,
    setFollowing: (following: boolean) => void,
  ) => {
    const distanceFromBottom = element.scrollHeight - element.scrollTop - element.clientHeight;
    // Scrolling away pauses live-follow. Do not automatically turn it back on:
    // while output is arriving, only an explicit Resume live action may reclaim
    // the user's scroll position.
    if (distanceFromBottom > 2) setFollowing(false);
  };

  const isConsoleScrollKey = (key: string) =>
    ['ArrowUp', 'ArrowDown', 'PageUp', 'PageDown', 'Home', 'End', ' '].includes(key);

  const resumeFollowing = (
    ref: RefObject<HTMLDivElement | null>,
    setFollowing: (following: boolean) => void,
  ) => {
    setFollowing(true);
    if (ref.current) ref.current.scrollTop = ref.current.scrollHeight;
  };

  const download = async (a: Artifact) => {
    const { url } = await api<{ url: string }>(`/builds/${id}/artifacts/${a.id}/download`);
    window.open(url, '_blank');
  };

  const currentStageIdx = build
    ? STAGES.indexOf(build.status === 'succeeded' ? 'complete' : build.stage)
    : 0;

  return (
    <div>
      <PageHeader
        title={`Build #${build?.build_number ?? '…'}`}
        description={build?.version ? `Version ${build.version}` : undefined}
        actions={
          build && (
            <>
              <StatusBadge status={build.status} />
              {active && (
                <button
                  className="btn btn-danger text-sm"
                  disabled={cancelling}
                  onClick={() => setConfirmCancel(true)}
                >
                  {cancelling ? 'Stopping…' : 'Stop build'}
                </button>
              )}
              <button
                className="btn text-sm"
                disabled={!!active}
                title={active ? 'Stop the build before deleting it.' : 'Delete this build'}
                onClick={() => setConfirmDelete(true)}
              >
                Delete
              </button>
            </>
          )
        }
      />

      <ConfirmDialog
        open={confirmCancel}
        title={`Stop build #${build?.build_number}?`}
        danger
        confirmLabel="Stop build"
        body={
          <>
            Are you sure you want to stop and cancel this build? In-progress protection tasks will
            terminate immediately.
          </>
        }
        onCancel={() => setConfirmCancel(false)}
        onConfirm={handleCancelBuild}
      />

      <ConfirmDialog
        open={confirmDelete}
        title={`Delete build #${build?.build_number}?`}
        danger
        confirmLabel="Delete build"
        body={
          <>
            This permanently deletes the build, its logs, artifacts and stored files. This cannot be
            undone.
          </>
        }
        onCancel={() => setConfirmDelete(false)}
        onConfirm={async () => {
          await api(`/builds/${id}`, { method: 'DELETE' });
          router.push(build ? `/projects/${build.project_id}` : '/builds');
        }}
      />

      {/* Tabs */}
      <div className="mb-6 flex flex-wrap items-center gap-1 border-b border-border">
        {build?.status === 'succeeded' && (
          <a
            href={`/api/builds/${id}/report/html`}
            target="_blank"
            rel="noopener noreferrer"
            className="order-last ml-auto rounded-md border border-border px-2.5 py-1 text-xs text-muted transition-colors hover:border-accent hover:text-fg"
          >
            Open full report ↗
          </a>
        )}
        {(['build', 'security'] as const).map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            aria-pressed={tab === t}
            className={`-mb-px flex items-center gap-2 border-b-2 px-3 py-2 text-sm capitalize transition-colors ${
              tab === t ? 'border-accent text-fg' : 'border-transparent text-muted hover:text-fg'
            }`}
          >
            {t === 'security' ? 'Security report' : 'Build'}
            {t === 'security' && security && (
              <span className="rounded-sm bg-[var(--surface-2)] px-1.5 text-xs tabular-nums">
                {security.score.value}
              </span>
            )}
          </button>
        ))}
      </div>

      {tab === 'security' ? (
        security ? (
          <SecurityReportView
            report={security}
            planCapabilities={planCapabilities}
            licensingApplied={build?.report?.licensing?.enabled === true}
          />
        ) : (
          <Card className="px-4 py-10 text-center text-sm text-muted">
            {build?.status === 'succeeded'
              ? 'No security report for this build (analysis runs for jar/aar library builds).'
              : 'The security report is generated when the build completes.'}
          </Card>
        )
      ) : (
        BuildTab()
      )}
    </div>
  );

  function BuildTab() {
    return (
      <div>
        <Card className="mb-4 p-4">
          <BuildPipeline
            stages={STAGES.map((label, i): PipelineStage => ({
              label: (
                {
                  preparing: 'Prepare',
                  uploading: 'Upload',
                  analyzing: 'Analyze',
                  optimizing: 'Optimize',
                  protecting: 'Protect',
                  validating: 'Validate',
                  packaging: 'Package',
                  complete: 'Build',
                } as Record<string, string>
              )[label],
              state:
                build?.status === 'succeeded' || i < currentStageIdx
                  ? 'complete'
                  : i === currentStageIdx && build?.status === 'failed'
                    ? 'failed'
                    : i === currentStageIdx && build?.status === 'running'
                      ? 'active'
                      : build?.status === 'cancelled'
                        ? 'skipped'
                        : 'pending',
              detail:
                label === 'validating' && serverValidationSkipped
                  ? 'Server test skipped'
                  : undefined,
            }))}
          />
        </Card>

        {build?.status === 'failed' && build.error_message && (
          <Card className="mb-4 border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] p-4">
            <div className="mb-1 text-sm font-semibold text-[var(--danger)]">
              {build.error_code ?? 'Build failed'}
            </div>
            <p className="whitespace-pre-wrap text-sm text-muted">{build.error_message}</p>
          </Card>
        )}

        {(recovery?.enabled || recovery?.recoveryOf) && (
          <Card className="mb-4 p-4">
            <div className="mb-2 flex items-center justify-between gap-3">
              <div className="text-sm font-semibold">Automatic Recovery</div>
              <span className="text-xs text-muted">
                {recovery.enabled ? 'Enabled' : 'Replacement build'}
              </span>
            </div>
            {recovery.recoveryOf && (
              <p className="text-sm text-muted">
                Generated to recover{' '}
                <a className="text-accent hover:underline" href={`/builds/${recovery.recoveryOf}`}>
                  the previous build
                </a>
                .
              </p>
            )}
            {recovery.enabled && recovery.events.length === 0 && (
              <p className="text-sm text-muted">
                No integrity recovery events have been reported for this build.
              </p>
            )}
            {recovery.events.length > 0 && (
              <div className="space-y-2">
                <p className="text-xs text-muted">
                  {recovery.events.length} recent event{recovery.events.length === 1 ? '' : 's'}
                </p>
                {recovery.events.map((event) => (
                  <div
                    key={event.id}
                    className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-border pt-2 text-sm"
                  >
                    <span className="text-xs font-medium">
                      {event.error_code === 'superseded'
                        ? 'Superseded by owner update'
                        : event.status === 'installed'
                          ? 'Recovered'
                          : event.status === 'ready'
                            ? 'Awaiting installation'
                            : event.status === 'building'
                              ? 'Generating replacement'
                              : event.status === 'queued'
                                ? 'Tamper detected'
                                : event.status === 'failed'
                                  ? 'Recovery failed'
                                  : event.status}
                    </span>
                    <span className="text-muted">
                      {new Date(event.created_at).toLocaleString()}
                    </span>
                    <span className="mono text-xs text-muted">
                      Installation {event.installation_fingerprint}…
                    </span>
                    {event.replacement_build_id && (
                      <a
                        className="text-accent hover:underline"
                        href={`/builds/${event.replacement_build_id}`}
                      >
                        Build #{event.replacement_build_number ?? '…'}
                      </a>
                    )}
                    <span className="text-xs text-muted">
                      {event.replacement_status === 'succeeded'
                        ? 'Validation passed'
                        : (event.replacement_status ?? 'Pending')}
                      {event.duration_ms != null
                        ? ` · ${Math.round(event.duration_ms / 1000)}s`
                        : ''}
                      {event.error_code === 'install_failed' ? ' · Installation failed' : ''}
                      {event.error_code === 'build_failed' ? ' · Build failed' : ''}
                      {event.error_code === 'stale' ? ' · Timed out' : ''}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </Card>
        )}

        <div className="console-switcher mb-4 flex items-center justify-between">
          <div className="flex items-center gap-1 rounded-lg border border-border bg-[var(--surface)] p-1 text-xs">
            <button
              onClick={() => setConsoleView('dual')}
              className={`flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium transition-colors ${
                consoleView === 'dual'
                  ? 'bg-accent text-accent-fg shadow-sm'
                  : 'text-muted hover:text-fg'
              }`}
            >
              <span>◫</span> Both consoles
            </button>
            <button
              onClick={() => setConsoleView('pipeline')}
              className={`flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium transition-colors ${
                consoleView === 'pipeline'
                  ? 'bg-accent text-accent-fg shadow-sm'
                  : 'text-muted hover:text-fg'
              }`}
            >
              <svg
                aria-hidden="true"
                viewBox="0 0 24 24"
                width="14"
                height="14"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.6"
              >
                <path d="M12 2 4 5v6c0 5 3.4 8.5 8 11 4.6-2.5 8-6 8-11V5l-8-3Z" />
              </svg>{' '}
              Protection Engine ({pipelineLogs.length})
            </button>
            <button
              onClick={() => setConsoleView('server')}
              className={`flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium transition-colors ${
                consoleView === 'server'
                  ? 'bg-accent text-accent-fg shadow-sm'
                  : 'text-muted hover:text-fg'
              }`}
            >
              <svg
                aria-hidden="true"
                viewBox="0 0 24 24"
                width="14"
                height="14"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.6"
              >
                <rect x="3" y="4" width="18" height="14" rx="2" />
                <path d="m7 9 3 2-3 2" strokeLinecap="round" strokeLinejoin="round" />
                <path d="M13 14h4" strokeLinecap="round" />
              </svg>{' '}
              Minecraft Server {serverValidationSkipped ? '(skipped)' : `(${serverLogs.length})`}
            </button>
          </div>
        </div>

        {/* Dual Console Layout */}
        <div className="grid gap-4 lg:grid-cols-2">
          {/* Protection Pipeline Console */}
          {(consoleView === 'dual' || consoleView === 'pipeline') && (
            <Card
              className={`border-border/80 overflow-hidden ${consoleView === 'pipeline' ? 'lg:col-span-2' : ''}`}
            >
              <div className="build-console-heading flex items-center justify-between border-b border-border bg-[var(--surface)] px-4 py-2.5">
                <div className="flex items-center gap-2 text-sm font-semibold text-fg">
                  <span className="flex h-2 w-2 animate-pulse rounded-full bg-accent" />
                  Protection Pipeline Console
                </div>
                <div className="flex items-center gap-2">
                  {!pipelineFollowing && (
                    <button
                      type="button"
                      className="rounded border border-border px-2 py-0.5 text-xs text-[var(--accent)] hover:border-accent"
                      onClick={() => resumeFollowing(pipelineConsoleRef, setPipelineFollowing)}
                    >
                      Resume live
                    </button>
                  )}
                  <span className="mono text-xs text-muted">{pipelineLogs.length} events</span>
                </div>
              </div>
              <div
                ref={pipelineConsoleRef}
                tabIndex={0}
                style={{ overflowAnchor: 'none' }}
                onWheelCapture={() => setPipelineFollowing(false)}
                onPointerDown={() => setPipelineFollowing(false)}
                onTouchStart={() => setPipelineFollowing(false)}
                onKeyDown={(event) => {
                  if (isConsoleScrollKey(event.key)) setPipelineFollowing(false);
                }}
                onScroll={(event) => updateFollowState(event.currentTarget, setPipelineFollowing)}
                className="thin-scroll mono h-[var(--console-height)] overflow-y-auto bg-[var(--bg)] p-3 text-xs leading-relaxed"
              >
                {pipelineLogs.length === 0 && (
                  <div className="flex h-full items-center justify-center text-muted">
                    Waiting for protection pipeline output…
                  </div>
                )}
                {pipelineLogs.map((l) => (
                  <div key={`${l.stage}:${l.id}`} className="flex gap-2 py-0.5">
                    <span className="shrink-0 text-muted">
                      [{new Date(l.ts).toLocaleTimeString()}]
                    </span>
                    <span
                      className={
                        l.level === 'error'
                          ? 'font-medium text-[var(--danger)]'
                          : l.level === 'warn'
                            ? 'text-[var(--warn)]'
                            : 'text-fg'
                      }
                    >
                      {l.message}
                    </span>
                  </div>
                ))}
              </div>
            </Card>
          )}

          {/* Minecraft Runtime Test Server Console */}
          {(consoleView === 'dual' || consoleView === 'server') && (
            <Card
              className={`border-border/80 overflow-hidden ${consoleView === 'server' ? 'lg:col-span-2' : ''}`}
            >
              <div className="build-console-heading flex items-center justify-between border-b border-border bg-[var(--surface)] px-4 py-2.5">
                <div className="flex items-center gap-2 text-sm font-semibold text-fg">
                  <span
                    className={`flex h-2 w-2 rounded-full ${
                      serverValidationSkipped ? 'bg-[var(--muted)]' : 'animate-pulse bg-[var(--ok)]'
                    }`}
                  />
                  Minecraft Runtime Test Server Console
                </div>
                <div className="flex items-center gap-2">
                  {!serverValidationSkipped && !serverFollowing && (
                    <button
                      type="button"
                      className="rounded border border-border px-2 py-0.5 text-xs text-[var(--accent)] hover:border-accent"
                      onClick={() => resumeFollowing(serverConsoleRef, setServerFollowing)}
                    >
                      Resume live
                    </button>
                  )}
                  <span className="rounded-sm bg-[var(--surface-2)] px-2 py-0.5 text-xs text-muted">
                    {serverValidationSkipped ? 'Validation skipped' : 'Paper / Spigot Sandbox'}
                  </span>
                  {!serverValidationSkipped && (
                    <span className="mono text-xs text-muted">{serverLogs.length} lines</span>
                  )}
                </div>
              </div>
              <div
                ref={serverConsoleRef}
                tabIndex={0}
                style={{ overflowAnchor: 'none' }}
                onWheelCapture={() => setServerFollowing(false)}
                onPointerDown={() => setServerFollowing(false)}
                onTouchStart={() => setServerFollowing(false)}
                onKeyDown={(event) => {
                  if (isConsoleScrollKey(event.key)) setServerFollowing(false);
                }}
                onScroll={(event) => updateFollowState(event.currentTarget, setServerFollowing)}
                className="thin-scroll mono h-[var(--console-height)] overflow-y-auto bg-[var(--bg)] p-3 text-xs leading-relaxed"
              >
                {serverValidationSkipped ? (
                  <div className="flex h-full flex-col items-center justify-center gap-1 text-center text-muted">
                    <div className="font-medium">Server validation skipped</div>
                    <div className="text-xs text-muted">
                      The runtime test server is disabled for this build.
                    </div>
                  </div>
                ) : serverLogs.length === 0 ? (
                  <div className="flex h-full flex-col items-center justify-center gap-1 text-center text-muted">
                    <div className="font-medium">Minecraft Server Sandbox Standby</div>
                    <div className="text-xs text-muted">
                      Live server output will stream here during runtime validation…
                    </div>
                  </div>
                ) : (
                  serverLogs.map((l) => (
                    <div
                      key={`${l.stage}:${l.id}`}
                      className={`py-0.5 ${formatMinecraftLog(l.message)}`}
                    >
                      {l.message}
                    </div>
                  ))
                )}
              </div>
            </Card>
          )}
        </div>

        {/* Artifacts + Protection Report Section */}
        <div className="mt-4 grid gap-4 lg:grid-cols-[1fr,1fr]">
          {/* Outputs */}
          <Card className="p-4">
            <div className="mb-3 text-sm font-semibold">Outputs</div>
            {artifacts.length === 0 ? (
              <p className="text-sm text-muted">Artifacts appear here once the build completes.</p>
            ) : (
              <div className="space-y-2">
                {artifacts.map((a) => (
                  <div key={a.id} className="flex items-center justify-between gap-2 text-sm">
                    <div className="min-w-0">
                      <div className="truncate">{ARTIFACT_LABEL[a.kind] ?? a.kind}</div>
                      <div className="mono text-xs text-muted">
                        {a.filename}
                        {a.sensitive && (
                          <span className="ml-1 text-[var(--warn)]">· sensitive</span>
                        )}
                      </div>
                    </div>
                    <button className="btn px-2 py-1 text-xs" onClick={() => download(a)}>
                      Download
                    </button>
                  </div>
                ))}
                <p className="pt-1 text-xs text-muted">
                  Mapping files reveal original symbols and are access-controlled — never published.
                </p>
              </div>
            )}
          </Card>

          {/* Protection Report */}
          {build?.report && <ReportView report={build.report} />}
        </div>
      </div>
    );
  }
}

function formatMinecraftLog(message: string): string {
  if (
    message.includes('ERROR') ||
    message.includes('Exception') ||
    message.includes('Error occurred') ||
    message.includes('Could not load')
  ) {
    return 'text-[var(--danger)] font-semibold';
  }
  if (message.includes('WARN')) {
    return 'text-[var(--warn)]';
  }
  if (
    message.includes('Enabling') ||
    message.includes('Done (') ||
    message.includes('Loading') ||
    message.includes('SUCCESS')
  ) {
    return 'text-[var(--ok)] font-medium';
  }
  if (message.includes('[Bastion]') || message.includes('=====')) {
    return 'text-accent font-semibold';
  }
  return 'text-fg/90';
}

function ReportView({ report }: { report: Report }) {
  const m = report.metrics;
  return (
    <Card className="p-4">
      <div className="mb-3 text-sm font-semibold">Protection report</div>
      <div className="mb-1 text-xs uppercase tracking-wide text-muted">Applied</div>
      <div className="mb-3 flex flex-wrap gap-1.5">
        {report.enabledTransformations.map((t) => (
          <span
            key={t}
            className="rounded-md border border-[color-mix(in_srgb,var(--ok)_40%,var(--border))] bg-[color-mix(in_srgb,var(--ok)_10%,transparent)] px-2 py-0.5 text-xs"
          >
            {t}
          </span>
        ))}
      </div>
      {report.configuredNotApplied && report.configuredNotApplied.length > 0 && (
        <>
          <div className="mb-1 text-xs uppercase tracking-wide text-muted">
            Configured — not yet applied
          </div>
          <div className="mb-3 flex flex-wrap gap-1.5">
            {report.configuredNotApplied.map((t) => (
              <span
                key={t}
                className="rounded-md border border-dashed border-border px-2 py-0.5 text-xs text-muted"
                title="Enabled in the profile but not performed by the current engine."
              >
                {t}
              </span>
            ))}
          </div>
        </>
      )}
      <dl className="space-y-1 text-sm">
        {[
          ['Classes processed', m.classesProcessed],
          ['Methods processed', m.methodsProcessed],
          ['Identifiers renamed', m.identifiersRenamed],
          ['Strings protected', m.stringsProtected],
          ['Build overhead', m.sizeOverheadPct == null ? '—' : `+${m.sizeOverheadPct}%`],
          ['Warnings', m.warnings],
        ].map(([k, v]) => (
          <div key={String(k)} className="flex justify-between border-b border-border py-1">
            <dt className="text-muted">{k}</dt>
            <dd className="mono tabular-nums">{v ?? 0}</dd>
          </div>
        ))}
      </dl>
      {report.warnings.length > 0 && (
        <div className="mt-3 space-y-1.5">
          {report.warnings.map((w, i) => (
            <div
              key={i}
              className="rounded-md border border-border bg-[var(--surface-2)] p-2 text-xs"
            >
              <span
                className={w.severity === 'error' ? 'text-[var(--danger)]' : 'text-[var(--warn)]'}
              >
                {w.severity}
              </span>{' '}
              {w.message}
              {w.location && <span className="mono ml-1 text-muted">({w.location})</span>}
            </div>
          ))}
        </div>
      )}
      <div className="mt-3 text-xs text-muted">
        Tool versions:{' '}
        {Object.entries(report.toolVersions)
          .map(([k, v]) => `${k} ${v}`)
          .join(', ')}
      </div>
    </Card>
  );
}
