'use client';

import { useState } from 'react';
import { useApi } from '@/lib/use-api';
import { Card, EmptyState, PageHeader } from '@/components/ui';
import { AdminNav } from '@/components/admin-nav';

interface AuditEvent {
  id: string;
  action: string;
  summary: string;
  actor_label: string;
  target_type: string | null;
  target_id: string | null;
  metadata: Record<string, unknown> | null;
  created_at: string;
}

export default function AdminAuditPage() {
  const [search, setSearch] = useState('');
  const [action, setAction] = useState('');
  const [page, setPage] = useState(1);
  const pageSize = 30;

  const params = new URLSearchParams({ page: String(page), pageSize: String(pageSize) });
  if (search.trim()) params.set('search', search.trim());
  if (action.trim()) params.set('action', action.trim());

  const { data, error, loading } = useApi<{ events: AuditEvent[]; page: number }>(
    `/admin/audit?${params.toString()}`,
    [page, search, action],
  );

  if (error?.status === 403) {
    return (
      <div>
        <AdminNav />
        <PageHeader title="Audit Log" />
        <EmptyState title="Platform staff only" description="Your account does not have audit access." />
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <AdminNav />
      <PageHeader title="Audit Log" description="Append-only record of high-impact actions. Cannot be edited or erased through the UI." />

      <Card className="p-3">
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input flex-1 text-sm"
            placeholder="Search summaries…"
            value={search}
            onChange={(e) => { setPage(1); setSearch(e.target.value); }}
          />
          <input
            className="input w-64 text-sm"
            placeholder="Filter by action (e.g. admin.user_suspended)"
            value={action}
            onChange={(e) => { setPage(1); setAction(e.target.value); }}
          />
        </div>
      </Card>

      <Card className="overflow-hidden">
        {loading && !data ? (
          <div className="loading-state state-message p-8  text-sm text-muted">Loading…</div>
        ) : (data?.events.length ?? 0) === 0 ? (
          <EmptyState title="No events" description="No audit events match this filter." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs uppercase tracking-wide text-muted">
                  <th className="px-4 py-2">When</th>
                  <th className="px-4 py-2">Action</th>
                  <th className="px-4 py-2">Actor</th>
                  <th className="px-4 py-2">Summary</th>
                </tr>
              </thead>
              <tbody>
                {data?.events.map((e) => (
                  <tr key={e.id} className="border-b border-border/60 align-top">
                    <td className="px-4 py-2 whitespace-nowrap text-muted">{new Date(e.created_at).toLocaleString()}</td>
                    <td className="px-4 py-2"><span className="mono text-xs">{e.action}</span></td>
                    <td className="px-4 py-2 text-muted">{e.actor_label}</td>
                    <td className="px-4 py-2">
                      <div className="text-fg">{e.summary}</div>
                      {e.metadata && typeof e.metadata === 'object' && 'reason' in e.metadata && (
                        <div className="text-xs text-muted">reason: {String((e.metadata as Record<string, unknown>).reason)}</div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <div className="flex items-center justify-end gap-2 text-xs text-muted">
        <button className="btn text-xs" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</button>
        <span>page {data?.page ?? page}</span>
        <button className="btn text-xs" disabled={(data?.events.length ?? 0) < pageSize} onClick={() => setPage((p) => p + 1)}>Next</button>
      </div>
    </div>
  );
}
