'use client';

import { useState } from 'react';
import { api } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Badge, Card, EmptyState, Menu, PageHeader } from '@/components/ui';
import { AdminNav } from '@/components/admin-nav';

interface AdminBuild {
  id: string;
  build_number: number;
  status: string;
  stage: string;
  version: string | null;
  duration_ms: number | null;
  error_code: string | null;
  created_at: string;
  finished_at: string | null;
  project_id: string;
  project_name: string | null;
}

function usePerms() {
  const me = useApi<{ platformPermissions?: string[] }>('/auth/me');
  return (p: string) => me.data?.platformPermissions?.includes(p) ?? false;
}

export default function AdminBuildsPage() {
  const can = usePerms();
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(1);
  const pageSize = 25;
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const params = new URLSearchParams({ page: String(page), pageSize: String(pageSize) });
  if (search.trim()) params.set('search', search.trim());
  if (status) params.set('status', status);

  const { data, error: loadError, loading, refetch } = useApi<{ builds: AdminBuild[]; page: number }>(
    `/admin/builds?${params.toString()}`,
    [page, search, status],
  );

  if (loadError?.status === 403) {
    return (
      <div>
        <AdminNav />
        <PageHeader title="Builds" />
        <EmptyState title="Platform staff only" description="Your account does not have platform build access." />
      </div>
    );
  }

  const act = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      await refetch();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Action failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <AdminNav />
      <PageHeader title="Builds" description="Every protection build across the platform." />
      {error && <div className="error-state text-sm text-[var(--danger)]">{error}</div>}

      <Card className="p-3">
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input flex-1 text-sm"
            placeholder="Search by build ID or project name…"
            value={search}
            onChange={(e) => { setPage(1); setSearch(e.target.value); }}
          />
          <select className="input w-36 text-sm" value={status} onChange={(e) => { setPage(1); setStatus(e.target.value); }}>
            <option value="">All status</option>
            <option value="queued">Queued</option>
            <option value="running">Running</option>
            <option value="succeeded">Succeeded</option>
            <option value="failed">Failed</option>
            <option value="cancelled">Cancelled</option>
          </select>
        </div>
      </Card>

      <Card className="overflow-hidden">
        {loading && !data ? (
          <div className="loading-state state-message p-8  text-sm text-muted">Loading…</div>
        ) : (data?.builds.length ?? 0) === 0 ? (
          <EmptyState title="No builds found" description="Try a different search or status." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs uppercase tracking-wide text-muted">
                  <th className="px-4 py-2">Build</th>
                  <th className="px-4 py-2">Project</th>
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2 text-right">Duration</th>
                  <th className="px-4 py-2">Created</th>
                  <th className="px-4 py-2"></th>
                </tr>
              </thead>
              <tbody>
                {data?.builds.map((b) => (
                  <tr key={b.id} className="border-b border-border/60">
                    <td className="px-4 py-2">
                      <div className="font-medium text-fg">#{b.build_number}{b.version ? ` · ${b.version}` : ''}</div>
                      <div className="mono text-xs text-muted">{b.id.slice(0, 8)}</div>
                    </td>
                    <td className="px-4 py-2 text-muted">{b.project_name ?? '—'}</td>
                    <td className="px-4 py-2">
                      <Badge>{b.status}</Badge>
                      {b.error_code && <span className="ml-1 text-xs text-[var(--danger)]">{b.error_code}</span>}
                    </td>
                    <td className="px-4 py-2 text-right tabular-nums">{b.duration_ms != null ? `${(b.duration_ms / 1000).toFixed(1)}s` : '—'}</td>
                    <td className="px-4 py-2 text-muted">{new Date(b.created_at).toLocaleString()}</td>
                    <td className="px-4 py-2 text-right">
                      <Menu
                        items={[
                          ...(can('platform.builds.cancel') && (b.status === 'queued' || b.status === 'running')
                            ? [{ label: 'Cancel build', danger: true, onSelect: () => act(() => api(`/admin/builds/${b.id}/cancel`, { method: 'POST' })) }]
                            : [{ label: 'No actions', disabled: true, onSelect: () => {} }]),
                        ]}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <div className="flex items-center justify-end gap-2 text-xs text-muted">
        <button className="btn text-xs" disabled={busy || page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</button>
        <span>page {data?.page ?? page}</span>
        <button className="btn text-xs" disabled={busy || (data?.builds.length ?? 0) < pageSize} onClick={() => setPage((p) => p + 1)}>Next</button>
      </div>
    </div>
  );
}
