'use client';
import { useEffect, useState } from 'react';
import Link from 'next/link';
import { ScanLine, Plus } from 'lucide-react';
import { useApi } from '@/lib/use-api';
import { api } from '@/lib/api';
import { PageHeader, StatusBadge, EmptyState } from '@/components/ui';

type Project = { id: string; name: string; created_at: string };
type Scan = {
  id: string;
  project_id: string;
  filename: string;
  status: string;
  stage: string;
  created_at: string;
  error_code?: string;
  report?: any;
  stages?: { name: string; status: string }[];
};
export function SentinelError({
  error,
  retry,
}: {
  error: unknown;
  retry?: () => void;
}) {
  return error ? (
    <div className="error-state mb-5" role="alert">
      {error instanceof Error ? error.message : String(error)}
      {retry && <button className="btn ml-3" onClick={retry}>Try again</button>}
    </div>
  ) : null;
}
export function ScanList({ scans }: { scans: Scan[] }) {
  return scans.length ? (
    <div>
      {scans.map((scan) => (
        <Link className="sentinel-row" href={`/sentinel/scans/${scan.id}`} key={scan.id}>
          <div>
            <strong>{scan.filename}</strong>
            <small>
              {new Date(scan.created_at).toLocaleString()} · {scan.stage}
            </small>
          </div>
          <StatusBadge status={scan.status} />
        </Link>
      ))}
    </div>
  ) : (
    <p className="sentinel-note">
      No scans yet. Upload a Java source archive or compiled JAR to begin.
    </p>
  );
}

export function SentinelOverview() {
  const overview = useApi<{
    counts: { projects: string; scans: string; open_findings: string };
    severity: { severity: string; count: string }[];
    trends: { day: string; scans: string }[];
  }>('/sentinel/overview');
  const scans = useApi<{ scans: Scan[] }>('/sentinel/scans?limit=10');
  const billing = useApi<any>('/sentinel/billing');
  const refreshScans = scans.refetch,
    refreshOverview = overview.refetch;
  useEffect(() => {
    const timer = setInterval(() => {
      void refreshScans();
      void refreshOverview();
    }, 10000);
    return () => clearInterval(timer);
  }, [refreshScans, refreshOverview]);
  return (
    <>
      <div className="sentinel-intro">
        <ScanLine size={19} />
        Bastion Sentinel · Java security analysis · Beta
      </div>
      <PageHeader
        title="Security overview"
        description="Your organization's Java projects, static findings and scan coverage."
        actions={
          <Link href="/sentinel/new" className="btn btn-primary">
            <Plus size={15} />
            New scan
          </Link>
        }
      />
      <SentinelError
        error={overview.error?.status === 500 ? 'Overview metrics are unavailable. Recent scans are still accessible below.' : overview.error}
        retry={() => void overview.refetch()}
      />
      <SentinelError error={scans.error || billing.error} />
      {overview.loading && !overview.data ? (
        <p className="loading-state state-message" role="status">Loading scan activity…</p>
      ) : (
        overview.data && (
          <>
            <div className="sentinel-metrics">
              {[
                ['Projects', overview.data.counts.projects],
                ['Scans', overview.data.counts.scans],
                ['Open findings', overview.data.counts.open_findings],
              ].map(([title, value]) => (
                <article key={title}>
                  <span>{title}</span>
                  <strong>{Number(value).toLocaleString()}</strong>
                </article>
              ))}
            </div>
            <div className="sentinel-grid">
              <section className="sentinel-panel">
                <h2>Open findings by severity</h2>
                {overview.data.severity.length ? (
                  overview.data.severity.map((row) => (
                    <div className="sentinel-row" key={row.severity}>
                      <strong className={`sentinel-severity-${row.severity}`}>
                        {row.severity}
                      </strong>
                      <span>{row.count}</span>
                    </div>
                  ))
                ) : (
                  <p>
                    No open findings are recorded. This does not establish that your software is
                    secure.
                  </p>
                )}
              </section>
              <section className="sentinel-panel">
                <h2>Scan activity · last 30 days</h2>
                {overview.data.trends.length ? (
                  overview.data.trends.map((row) => (
                    <div className="sentinel-trend" key={row.day}>
                      <span>{new Date(row.day).toLocaleDateString()}</span>
                      <meter
                        aria-label={`Scans on ${row.day}`}
                        min={0}
                        max={Math.max(...overview.data!.trends.map((t) => Number(t.scans)))}
                        value={Number(row.scans)}
                      />
                      <span>{row.scans}</span>
                    </div>
                  ))
                ) : (
                  <p>Scan activity will appear here after your first upload.</p>
                )}
              </section>
            </div>
          </>
        )
      )}
      <section className="sentinel-panel">
        <h2>Recent scans</h2>
        {scans.data && <ScanList scans={scans.data.scans} />}
      </section>
      {billing.data && (
        <p className="sentinel-note">
          AI investigations this month:{' '}
          {billing.data.usage.find((r: any) => r.metric === 'ai')?.quantity ?? 0} /{' '}
          {billing.data.limits.aiPerMonth}. Hosted AI is{' '}
          {billing.data.aiEnabled ? 'enabled with organization consent required' : 'disabled'};
          static analysis remains available.
        </p>
      )}
    </>
  );
}

export function SentinelProjects() {
  const { data, error, refetch, loading } = useApi<{ projects: Project[] }>('/sentinel/projects');
  const [name, setName] = useState(''),
    [problem, setProblem] = useState(''),
    [busy, setBusy] = useState(false);
  const scans = useApi<{ scans: Scan[] }>('/sentinel/scans');
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setProblem('');
    try {
      await api('/sentinel/projects', { method: 'POST', json: { name } });
      setName('');
      await refetch();
    } catch (e) {
      setProblem(e instanceof Error ? e.message : 'Project creation failed.');
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <PageHeader
        title="Sentinel projects"
        description="Independent from your Protect projects and licenses."
      />
      <SentinelError error={error || problem} />
      <form className="sentinel-panel sentinel-form" onSubmit={submit}>
        <h2>Create a project</h2>
        <label>
          Project name
          <input
            className="input"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
            maxLength={120}
          />
        </label>
        <button className="btn btn-primary" disabled={busy}>
          {busy ? 'Creating…' : 'Create project'}
        </button>
      </form>
      {loading ? (
        <p className="state-message">Loading projects…</p>
      ) : !data?.projects.length ? (
        <EmptyState
          title="Create your first Sentinel project"
          description="Keep each Java application or plugin and its security scans together."
        />
      ) : (
        <div className="sentinel-grid">
          {data.projects.map((project) => (
            <section className="sentinel-panel" key={project.id}>
              <h2>{project.name}</h2>
              <Link href={`/sentinel/new?project=${project.id}`} className="btn">
                New scan
              </Link>
              <ScanList
                scans={scans.data?.scans.filter((s) => s.project_id === project.id) ?? []}
              />
            </section>
          ))}
        </div>
      )}
    </>
  );
}
