'use client';
import { use, useEffect, useMemo, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { PageHeader, StatusBadge } from '@/components/ui';
import { SentinelError } from '@/components/sentinel-workspace';

export default function ScanPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const router = useRouter();
  const result = useApi<any>(`/sentinel/scans/${id}`);
  const [error, setError] = useState(''),
    [busy, setBusy] = useState(false),
    [filters, setFilters] = useState<Record<string, string>>({}),
    [methodKey, setMethodKey] = useState(''),
    [search, setSearch] = useState('');
  const scan = result.data?.scan,
    report = scan?.report;
  const refreshScan = result.refetch,
    investigationStatus = result.data?.investigation?.status;
  useEffect(() => {
    if (!scan) return;
    if (
      !['queued', 'running', 'uploading'].includes(scan.status) &&
      !['pending', 'running'].includes(investigationStatus)
    )
      return;
    const timer = setInterval(() => void refreshScan(), 3000);
    return () => clearInterval(timer);
  }, [scan, refreshScan, investigationStatus]);
  const mutate = async (path: string, method = 'POST', json?: unknown) => {
    setBusy(true);
    setError('');
    try {
      await api(path, { method, ...(json ? { json } : {}) });
      await result.refetch();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Operation failed.');
    } finally {
      setBusy(false);
    }
  };
  const download = async (format: string) => {
    setBusy(true);
    setError('');
    try {
      const data = await api(`/sentinel/scans/${id}/export?format=${format}`);
      const url = URL.createObjectURL(
        new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }),
      );
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `sentinel-${id}.${format}`;
      anchor.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Export failed.');
    } finally {
      setBusy(false);
    }
  };
  const findings: any[] = result.data?.findings ?? [];
  const filtered = findings.filter((f) =>
    Object.entries(filters).every(
      ([key, value]) =>
        !value ||
        (key === 'class'
          ? f.evidence.some((e: any) => e.className?.toLowerCase().includes(value.toLowerCase()))
          : key === 'method'
            ? f.evidence.some((e: any) => e.method?.toLowerCase().includes(value.toLowerCase()))
            : key === 'dependency'
              ? String(f.dependency ?? '')
                  .toLowerCase()
                  .includes(value.toLowerCase())
              : f[key] === value),
    ),
  );
  const methods: any[] = useMemo(
    () =>
      report?.methods
        ?.filter((m: any) =>
          `${m.className}.${m.name}${m.descriptor}`.toLowerCase().includes(search.toLowerCase()),
        )
        .slice(0, 500) ?? [],
    [report, search],
  );
  const selected =
    methods.find((m) => `${m.file}|${m.className}|${m.name}|${m.descriptor}` === methodKey) ??
    methods[0];
  const deleteScan = async () => {
    setBusy(true);
    try {
      await api(`/sentinel/scans/${id}`, { method: 'DELETE' });
      router.push('/sentinel/projects');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Deletion failed.');
      setBusy(false);
    }
  };
  return (
    <>
      <PageHeader
        title={scan?.filename ?? 'Security scan'}
        description="Static findings, original bytecode locations and explicit coverage limitations."
        actions={
          <>
            {scan && ['queued', 'running', 'uploading'].includes(scan.status) && (
              <button
                className="btn"
                disabled={busy}
                onClick={() => void mutate(`/sentinel/scans/${id}/cancel`)}
              >
                Cancel scan
              </button>
            )}
            {report && (
              <>
                <button className="btn" disabled={busy} onClick={() => void download('json')}>
                  Export JSON
                </button>
                <button className="btn" disabled={busy} onClick={() => void download('sarif')}>
                  Export SARIF
                </button>
              </>
            )}
          </>
        }
      />
      <SentinelError error={error || result.error} />
      {result.loading && !scan && <p className="state-message">Loading scan…</p>}
      {scan && (
        <>
          <div className="sentinel-tags">
            <StatusBadge status={scan.status} />
            <span>{scan.input_kind}</span>
            <span>Stage: {scan.stage}</span>
            <span>{Number(scan.size_bytes).toLocaleString()} bytes</span>
            <span>Retained until {new Date(scan.expires_at).toLocaleDateString()}</span>
          </div>
          <p className="sentinel-note">
            SHA-256: <code className="break-all">{scan.sha256}</code>
          </p>
          {scan.error_code && (
            <div role="alert" className="error-state">
              Analysis could not complete: {scan.error_code.replaceAll('_', ' ')}. Review the
              artifact format and limits before retrying. No clean-scan conclusion is available.
            </div>
          )}
          <div className="sentinel-stages">
            {(report?.stages ?? scan.stages ?? []).map((s: any) => (
              <span key={s.name}>
                <strong>{s.name}</strong>
                {s.status}
              </span>
            ))}
          </div>
          {!report && ['queued', 'running'].includes(scan.status) && (
            <p className="sentinel-note">
              Processing in the background. This page checks the persisted scan state automatically.
            </p>
          )}
          {report && (
            <>
              <div className="sentinel-grid">
                <section className="sentinel-panel">
                  <h2>Analysis coverage</h2>
                  {Object.entries(report.coverage).map(([name, value]) => (
                    <div className="sentinel-row" key={name}>
                      <span>
                        {(
                          {
                            classes: 'Classes',
                            entries: 'Archive entries',
                            methods: 'Methods',
                            failedFiles: 'Files with parsing errors',
                            sourceFiles: 'Java source files',
                          } as Record<string, string>
                        )[name] ?? name}
                      </span>
                      <strong>{String(value)}</strong>
                    </div>
                  ))}
                  <p className="sentinel-note">Formats: {report.formats.join(', ')}</p>
                </section>
                <section className="sentinel-panel">
                  <h2>AI investigation</h2>
                  <StatusBadge
                    status={
                      ['pending', 'running'].includes(investigationStatus)
                        ? 'pending'
                        : report.ai.status
                    }
                  />
                  <p className="mt-3">
                    {investigationStatus === 'pending' && result.data.investigation?.error_code
                      ? 'Gemini could not complete the last attempt. An automatic retry is scheduled.'
                      : (report.ai.detail ??
                        'AI is a separate investigation layer. Static findings remain available independently of provider availability.')}
                  </p>
                  {result.data.investigation && (
                    <p className="sentinel-note">
                      Queue: {result.data.investigation.status}
                      {result.data.investigation.error_code
                        ? ` · ${result.data.investigation.error_code}`
                        : ''}
                    </p>
                  )}
                  {investigationStatus === 'pending' &&
                    result.data.investigation?.next_attempt_at && (
                      <p className="sentinel-note">
                        Next automatic attempt:{' '}
                        <time dateTime={result.data.investigation.next_attempt_at}>
                          {new Date(result.data.investigation.next_attempt_at).toLocaleString()}
                        </time>
                      </p>
                    )}
                  {report.plugin && (
                    <>
                      <h2 className="mt-5">Minecraft plugin</h2>
                      <p>
                        {report.plugin.name ?? 'Name unavailable'} ·{' '}
                        {report.plugin.version ?? 'Version unavailable'}
                      </p>
                      <p>
                        Main: {report.plugin.main ?? 'unavailable'} · API:{' '}
                        {report.plugin.apiVersion ?? 'unavailable'}
                      </p>
                      <p>Commands: {report.plugin.commands.join(', ') || 'None declared'}</p>
                      <p>
                        Permissions:{' '}
                        {report.plugin.permissions.join(', ') ||
                          'None declared; programmatic checks may exist'}
                      </p>
                    </>
                  )}
                </section>
              </div>
              <section aria-labelledby="findings-heading">
                <h2 id="findings-heading" className="text-xl">
                  Vulnerability explorer
                </h2>
                <div className="sentinel-filters">
                  {[
                    ['severity', ['critical', 'high', 'medium', 'low', 'info']],
                    ['cwe', [...new Set(findings.map((f) => f.cwe))]],
                    ['status', ['open', 'accepted', 'resolved', 'false_positive']],
                    ['confidence', ['high', 'medium', 'low']],
                    ['source', ['source', 'bytecode', 'resource', 'minecraft', 'dependency']],
                  ].map(([key, values]) => (
                    <label key={String(key)}>
                      {
                        (
                          {
                            severity: 'Severity',
                            cwe: 'CWE',
                            status: 'Status',
                            confidence: 'Confidence',
                            source: 'Detection source',
                          } as Record<string, string>
                        )[String(key)]
                      }
                      <select
                        className="input"
                        value={filters[String(key)] ?? ''}
                        onChange={(e) => setFilters({ ...filters, [String(key)]: e.target.value })}
                      >
                        <option value="">All</option>
                        {(values as string[]).map((value) => (
                          <option key={value}>{value}</option>
                        ))}
                      </select>
                    </label>
                  ))}
                  {['class', 'method', 'dependency'].map((key) => (
                    <label key={key}>
                      Affected {key}
                      <input
                        className="input"
                        value={filters[key] ?? ''}
                        onChange={(e) => setFilters({ ...filters, [key]: e.target.value })}
                      />
                    </label>
                  ))}
                </div>
                <p className="sentinel-note">
                  {filtered.length} of {findings.length} findings. Severity, confidence and
                  verification describe different aspects of a finding.
                </p>
                {!filtered.length && (
                  <p className="sentinel-note">
                    No findings match this view. Consult coverage and limitations before drawing a
                    security conclusion.
                  </p>
                )}
                {filtered.slice(0, 200).map((f) => (
                  <article className="sentinel-finding" key={f.id}>
                    <header>
                      <div className="sentinel-tags">
                        <span className={`sentinel-severity-${f.severity}`}>{f.severity}</span>
                        <span>{f.cwe}</span>
                        <span>{f.source}</span>
                        <span>Confidence: {f.confidence}</span>
                        <span>{f.verification.replaceAll('_', ' ')}</span>
                      </div>
                      <label className="text-xs text-muted">
                        Finding status
                        <select
                          aria-label={`Status: ${f.title}`}
                          className="input mt-2"
                          value={f.status}
                          disabled={busy}
                          onChange={(e) =>
                            void mutate(`/sentinel/findings/${f.id}`, 'PATCH', {
                              status: e.target.value,
                            })
                          }
                        >
                          {['open', 'accepted', 'resolved', 'false_positive'].map((s) => (
                            <option key={s} value={s}>
                              {s.replaceAll('_', ' ')}
                            </option>
                          ))}
                        </select>
                      </label>
                    </header>
                    <h3>{f.title}</h3>
                    <p>{f.description}</p>
                    {f.evidence.map((e: any) => (
                      <div className="sentinel-evidence" key={e.id}>
                        <strong>
                          {e.file}
                          {e.className ? ` · ${e.className}` : ''}
                          {e.method ? `.${e.method}${e.descriptor ?? ''}` : ''}
                        </strong>
                        <p>
                          {e.line ? `Line ${e.line} · ` : ''}
                          {e.instruction !== undefined ? `Instruction ${e.instruction} · ` : ''}
                          {e.summary}
                        </p>
                        {e.sources.length > 0 && <p>Input sources: {e.sources.join(', ')}</p>}
                      </div>
                    ))}
                    <h4 className="text-sm">Remediation</h4>
                    <p>{f.remediation}</p>
                    {report.ai.investigations
                      .filter((ai: any) => ai.findingId === f.findingKey)
                      .map((ai: any) => (
                        <details key={ai.findingId}>
                          <summary>AI-assisted interpretation · {ai.confidence} confidence</summary>
                          <p>{ai.description}</p>
                          <p>Preconditions: {ai.preconditions.join('; ')}</p>
                          <p>{ai.remediation}</p>
                          <p>Suggested validation: {ai.validationTests.join('; ')}</p>
                        </details>
                      ))}
                  </article>
                ))}
              </section>
              <section className="sentinel-panel my-6">
                <h2>Read-only source &amp; bytecode index</h2>
                <p>
                  Bytecode instructions are original parsed instructions. String constant contents
                  are withheld. Source methods show syntax-tree call summaries; no decompiled
                  pseudocode is generated.
                </p>
                <label className="my-4 block text-xs text-muted">
                  Find a class or method
                  <input
                    className="input mt-2"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                  />
                </label>
                <div className="sentinel-columns">
                  <div>
                    <select
                      size={12}
                      aria-label="Analyzed methods"
                      className="input"
                      value={
                        selected
                          ? `${selected.file}|${selected.className}|${selected.name}|${selected.descriptor}`
                          : ''
                      }
                      onChange={(e) => setMethodKey(e.target.value)}
                    >
                      {methods.map((m) => {
                        const key = `${m.file}|${m.className}|${m.name}|${m.descriptor}`;
                        return (
                          <option key={key} value={key}>
                            {m.className}.{m.name}
                            {m.descriptor}
                          </option>
                        );
                      })}
                    </select>
                    <p className="sentinel-note">
                      Showing up to 500 matching methods; filter to narrow the view.
                    </p>
                  </div>
                  {selected ? (
                    <div>
                      <p className="break-all">
                        {selected.className}.{selected.name}
                        {selected.descriptor}
                      </p>
                      <p className="sentinel-note">
                        Entrypoint: {selected.entrypoint ? 'yes' : 'not identified'} · Recorded
                        call-graph reachability:{' '}
                        {selected.reachable ? 'potential' : 'not established'}
                      </p>
                      <pre className="sentinel-bytecode">
                        {selected.instructions.length
                          ? selected.instructions
                              .map(
                                (i: any) =>
                                  `${String(i.index).padStart(4)}  ${i.opcode} ${i.detail}`,
                              )
                              .join('\n')
                          : 'Source syntax tree: no bytecode instructions.'}
                      </pre>
                      <details className="mt-4">
                        <summary>Recorded invocations ({selected.calls.length})</summary>
                        <pre className="sentinel-bytecode">
                          {selected.calls.join('\n') || 'None recorded'}
                        </pre>
                      </details>
                      <details className="mt-4">
                        <summary>Class structure, control flow and exception handlers</summary>
                        <pre className="sentinel-bytecode">
                          {JSON.stringify(
                            {
                              class:
                                report.classIndex?.find(
                                  (c: any) =>
                                    c.name === selected.className && c.file === selected.file,
                                ) ?? null,
                              controlFlow: selected.controlFlow ?? [],
                              exceptionHandlers: selected.handlers ?? [],
                            },
                            null,
                            2,
                          )}
                        </pre>
                      </details>
                      <p className="sentinel-note">
                        Linked findings:{' '}
                        {findings
                          .filter((f) =>
                            f.evidence.some(
                              (e: any) =>
                                e.className === selected.className && e.method === selected.name,
                            ),
                          )
                          .map((f) => f.title)
                          .join('; ') || 'None recorded'}
                      </p>
                    </div>
                  ) : (
                    <p>No parsed methods are available. Check parse coverage and limitations.</p>
                  )}
                </div>
              </section>
              <section className="sentinel-panel my-6">
                <h2>Identified dependencies</h2>
                {report.dependencies.length ? (
                  report.dependencies.map((d: any) => (
                    <div className="sentinel-row" key={`${d.name}@${d.version}`}>
                      <div>
                        <strong>
                          {d.name}@{d.version}
                        </strong>
                        <small>{d.evidence}</small>
                        <small>
                          Lookup: {d.lookupStatus} · Reachability: {d.reachable}
                        </small>
                      </div>
                      <span className="text-xs">
                        {d.vulnerabilities.join(', ') || 'No advisory recorded'}
                      </span>
                    </div>
                  ))
                ) : (
                  <p>
                    No exact versioned dependency coordinates were identified. This does not
                    establish that bundled libraries are safe.
                  </p>
                )}
              </section>
              <section className="sentinel-panel">
                <h2>Analysis limitations</h2>
                <ul>
                  {report.limitations.map((text: string, i: number) => (
                    <li key={i}>{text}</li>
                  ))}
                </ul>
              </section>
            </>
          )}
          <details className="sentinel-panel mt-6">
            <summary>Delete this scan and its retained artifacts</summary>
            <p className="my-4">
              Deletion cancels pending processing and removes the uploaded artifact, findings,
              evidence and report. Usage accounting and audit history remain.
            </p>
            <button className="btn btn-danger" disabled={busy} onClick={() => void deleteScan()}>
              Delete scan
            </button>
          </details>
        </>
      )}
    </>
  );
}
