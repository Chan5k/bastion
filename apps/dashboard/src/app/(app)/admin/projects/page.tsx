'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { setActiveOrg } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Badge, Card, EmptyState, PageHeader } from '@/components/ui';
import { AdminNav } from '@/components/admin-nav';

interface AdminProject {
  id: string;
  name: string;
  organization_id: string;
  organization_name: string;
  plan: string;
  owners: string | null;
  build_count: number;
  active_licenses: number;
  last_build_at: string | null;
  deleted_at: string | null;
  updated_at: string;
}

/**
 * Platform Administration → Projects.
 *
 * A DEDICATED, server-paginated, searchable browser over EVERY project on the
 * platform — deliberately separate from the normal workspace project selector,
 * which stays scoped to the current owner's own organizations. This page never
 * loads the whole platform: it fetches one bounded page at a time via
 * GET /admin/projects?search=&page=&pageSize=.
 */
export default function AdminProjectsPage() {
  const router = useRouter();
  const [search, setSearch] = useState('');
  const [owner, setOwner] = useState('');
  const [status, setStatus] = useState<'active' | 'archived'>('active');
  const [page, setPage] = useState(1);
  const pageSize = 25;

  const params = new URLSearchParams({ page: String(page), pageSize: String(pageSize), status });
  if (search.trim()) params.set('search', search.trim());
  if (owner.trim()) params.set('owner', owner.trim());

  const { data, error, loading } = useApi<{
    projects: AdminProject[];
    total: number;
    page: number;
    pageSize: number;
  }>(`/admin/projects?${params.toString()}`, [page, search, owner, status]);

  if (error?.status === 403) {
    return (
      <div>
        <AdminNav />
        <PageHeader title="Platform Administration — Projects" />
        <EmptyState title="Platform staff only" description="Your account does not have platform project access." />
      </div>
    );
  }

  const total = data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));

  // Open a platform project by switching the active org into the project's org.
  // This does NOT pin it or add it to the normal selector permanently.
  const openProject = (p: AdminProject) => {
    setActiveOrg(p.organization_id);
    router.push(`/projects/${p.id}`);
  };

  return (
    <div className="space-y-4">
      <AdminNav />
      <PageHeader
        title="Platform Administration — Projects"
        description="Search and administer every project on the platform. Kept separate from your workspace selector."
      />

      <Card className="p-3">
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input flex-1 text-sm"
            placeholder="Search by project name or ID…"
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
          />
          <input
            className="input w-56 text-sm"
            placeholder="Owner email or ID…"
            value={owner}
            onChange={(e) => {
              setPage(1);
              setOwner(e.target.value);
            }}
          />
          <select
            className="input w-32 text-sm"
            value={status}
            onChange={(e) => {
              setPage(1);
              setStatus(e.target.value as 'active' | 'archived');
            }}
          >
            <option value="active">Active</option>
            <option value="archived">Archived</option>
          </select>
        </div>
      </Card>

      <Card className="overflow-hidden">
        {loading && !data ? (
          <div className="loading-state state-message p-8  text-sm text-muted">Loading…</div>
        ) : (data?.projects.length ?? 0) === 0 ? (
          <EmptyState title="No projects found" description="Try a different search or owner filter." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs uppercase tracking-wide text-muted">
                  <th className="px-4 py-2">Project</th>
                  <th className="px-4 py-2">Owner</th>
                  <th className="px-4 py-2">Org</th>
                  <th className="px-4 py-2 text-right">Builds</th>
                  <th className="px-4 py-2 text-right">Active licenses</th>
                  <th className="px-4 py-2"></th>
                </tr>
              </thead>
              <tbody>
                {data?.projects.map((p) => (
                  <tr key={p.id} className="border-b border-border/60">
                    <td className="px-4 py-2">
                      <div className="font-medium text-fg">{p.name}</div>
                      <div className="mono text-xs text-muted">{p.id}</div>
                    </td>
                    <td className="px-4 py-2 text-muted">{p.owners ?? '—'}</td>
                    <td className="px-4 py-2">
                      <span className="text-fg">{p.organization_name}</span>{' '}
                      <Badge>{p.plan}</Badge>
                    </td>
                    <td className="px-4 py-2 text-right tabular-nums">{p.build_count}</td>
                    <td className="px-4 py-2 text-right tabular-nums">{p.active_licenses}</td>
                    <td className="px-4 py-2 text-right">
                      <button className="btn text-xs" onClick={() => openProject(p)}>
                        View project
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <div className="flex items-center justify-between text-xs text-muted">
        <span>
          {total} project{total === 1 ? '' : 's'} · page {data?.page ?? page} of {pageCount}
        </span>
        <div className="flex gap-2">
          <button className="btn text-xs" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>
            Previous
          </button>
          <button className="btn text-xs" disabled={page >= pageCount} onClick={() => setPage((p) => p + 1)}>
            Next
          </button>
        </div>
      </div>
    </div>
  );
}
