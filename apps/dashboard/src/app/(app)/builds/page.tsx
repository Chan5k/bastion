'use client';

import Link from 'next/link';
import { useApi } from '@/lib/use-api';
import { Card, PageHeader, StatusBadge } from '@/components/ui';

interface Build {
  id: string;
  project_id: string;
  build_number: number;
  status: string;
  stage: string;
  env: string;
  output_format: string;
  artifact_kind: string | null;
  version: string | null;
  duration_ms: number | null;
  created_at: string;
  score: number | null;
  score_band: string | null;
}

// Prefer the format of the artifact actually produced (ground truth) over the
// requested output_format, which can differ from the built artifact.
const ARTIFACT_FORMAT: Record<string, string> = {
  protected_jar: 'jar',
  protected_aab: 'aab',
  protected_apk: 'apk',
};
function displayFormat(b: Build): string {
  return (b.artifact_kind && ARTIFACT_FORMAT[b.artifact_kind]) || b.output_format;
}

export default function BuildsPage() {
  const { data, error, loading, refetch } = useApi<{ builds: Build[] }>('/builds');

  return (
    <div>
      <PageHeader title="Builds" description="Every protection build across your projects." />
      <Card>
        {error && !loading ? (
          <div className="state-message" role="alert">
            <p>{error.message}</p>
            <button type="button" className="btn mt-3" onClick={() => void refetch()}>
              Retry loading builds
            </button>
          </div>
        ) : loading ? (
          <div className="loading-state state-message px-4 py-10  text-sm text-muted">Loading…</div>
        ) : data?.builds.length ? (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border text-left text-xs text-muted">
                <th className="px-4 py-2.5 font-medium">Build</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium">Score</th>
                <th className="px-4 py-2.5 font-medium">Env</th>
                <th className="px-4 py-2.5 font-medium">Format</th>
                <th className="px-4 py-2.5 font-medium">Duration</th>
                <th className="px-4 py-2.5 font-medium">Created</th>
                <th className="px-4 py-2.5 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {data.builds.map((b) => (
                <tr key={b.id} className="border-b border-border last:border-0 hover:bg-[var(--surface-2)]">
                  <td className="px-4 py-2.5">
                    <Link href={`/builds/${b.id}`} className="text-accent hover:underline">
                      #{b.build_number}
                    </Link>
                  </td>
                  <td className="px-4 py-2.5">
                    <StatusBadge status={b.status} />
                  </td>
                  <td className="px-4 py-2.5 tabular-nums">
                    {b.score !== null ? (
                      <span title={b.score_band ?? ''}>{b.score}</span>
                    ) : (
                      <span className="text-muted">—</span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 text-muted">{b.env}</td>
                  <td className="px-4 py-2.5 uppercase text-muted">{displayFormat(b)}</td>
                  <td className="px-4 py-2.5 text-muted">{b.duration_ms ? `${(b.duration_ms / 1000).toFixed(1)}s` : '—'}</td>
                  <td className="px-4 py-2.5 text-muted">{new Date(b.created_at).toLocaleString()}</td>
                  <td className="px-4 py-2.5 text-right">
                    {['queued', 'running'].includes(b.status) && (
                      <button
                        className="btn btn-danger text-xs py-1 px-2"
                        onClick={async (e) => {
                          e.preventDefault();
                          await import('@/lib/api').then((m) => m.api(`/builds/${b.id}/cancel`, { method: 'POST' }));
                          window.location.reload();
                        }}
                      >
                        Stop
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="state-message px-4 py-10 text-sm text-muted">
            No protection builds yet. <Link className="text-accent hover:underline" href="/projects">Open a project</Link> to upload an artifact and start a build.
          </div>
        )}
      </Card>
    </div>
  );
}
