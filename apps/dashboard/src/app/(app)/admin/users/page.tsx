'use client';

import { useState } from 'react';
import { api } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Dialog, Badge, Card, EmptyState, Menu, PageHeader } from '@/components/ui';
import { AdminNav } from '@/components/admin-nav';

interface AdminUser {
  id: string;
  email: string;
  name: string;
  platform_role: string;
  is_platform_admin: boolean;
  status: string;
  created_at: string;
  last_login_at: string | null;
  suspended_at: string | null;
  org_count: number;
  project_count: number;
  plan: string | null;
}

const PLANS: Array<{ value: string; label: string }> = [
  { value: 'free', label: 'Free' },
  { value: 'developer', label: 'Developer' },
  { value: 'pro', label: 'Pro' },
  { value: 'team', label: 'Team' },
  { value: 'enterprise', label: 'Enterprise' },
  { value: 'bastion_max', label: 'Bastion MAX' },
];

function usePerms() {
  const me = useApi<{ platformPermissions?: string[] }>('/auth/me');
  return (p: string) => me.data?.platformPermissions?.includes(p) ?? false;
}

export default function AdminUsersPage() {
  const can = usePerms();
  const [search, setSearch] = useState('');
  const [role, setRole] = useState('');
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(1);
  const pageSize = 25;
  const [reasonModal, setReasonModal] = useState<{ user: AdminUser; action: 'suspend' } | null>(null);
  const [reason, setReason] = useState('');
  const [planModal, setPlanModal] = useState<AdminUser | null>(null);
  const [planChoice, setPlanChoice] = useState('free');
  const [deleteModal, setDeleteModal] = useState<AdminUser | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const params = new URLSearchParams({ page: String(page), pageSize: String(pageSize) });
  if (search.trim()) params.set('search', search.trim());
  if (role) params.set('role', role);
  if (status) params.set('status', status);

  const { data, error: loadError, loading, refetch } = useApi<{
    users: AdminUser[];
    total: number;
    page: number;
  }>(`/admin/users?${params.toString()}`, [page, search, role, status]);

  if (loadError?.status === 403) {
    return (
      <div>
        <AdminNav />
        <PageHeader title="Users" />
        <EmptyState title="Platform staff only" description="Your account does not have platform user access." />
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

  const total = data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="space-y-4">
      <AdminNav />
      <PageHeader title="Users" description="Every account on the platform. Search is server-side and paginated." />
      {error && <div className="error-state text-sm text-[var(--danger)]">{error}</div>}

      <Card className="p-3">
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input flex-1 text-sm"
            placeholder="Search by email, name, or user ID…"
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
          />
          <select className="input w-36 text-sm" value={role} onChange={(e) => { setPage(1); setRole(e.target.value); }}>
            <option value="">All roles</option>
            <option value="owner">Owner</option>
            <option value="admin">Admin</option>
            <option value="support">Support</option>
            <option value="analyst">Analyst</option>
            <option value="user">User</option>
          </select>
          <select className="input w-32 text-sm" value={status} onChange={(e) => { setPage(1); setStatus(e.target.value); }}>
            <option value="">All status</option>
            <option value="active">Active</option>
            <option value="suspended">Suspended</option>
          </select>
        </div>
      </Card>

      <Card className="overflow-hidden">
        {loading && !data ? (
          <div className="loading-state state-message p-8  text-sm text-muted">Loading…</div>
        ) : (data?.users.length ?? 0) === 0 ? (
          <EmptyState title="No users found" description="Try a different search or filter." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs uppercase tracking-wide text-muted">
                  <th className="px-4 py-2">User</th>
                  <th className="px-4 py-2">Platform role</th>
                  <th className="px-4 py-2">Plan</th>
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2 text-right">Projects</th>
                  <th className="px-4 py-2">Last login</th>
                  <th className="px-4 py-2"></th>
                </tr>
              </thead>
              <tbody>
                {data?.users.map((u) => (
                  <tr key={u.id} className="border-b border-border/60">
                    <td className="px-4 py-2">
                      <div className="font-medium text-fg">{u.name}</div>
                      <div className="text-xs text-muted">{u.email}</div>
                    </td>
                    <td className="px-4 py-2">
                      <Badge>{u.platform_role}</Badge>
                    </td>
                    <td className="px-4 py-2">
                      <span className="capitalize">{u.plan ?? '—'}</span>
                    </td>
                    <td className="px-4 py-2">
                      <span style={{ color: u.status === 'suspended' ? 'var(--danger)' : 'var(--ok)' }}>{u.status}</span>
                    </td>
                    <td className="px-4 py-2 text-right tabular-nums">{u.project_count}</td>
                    <td className="px-4 py-2 text-muted">
                      {u.last_login_at ? new Date(u.last_login_at).toLocaleDateString() : '—'}
                    </td>
                    <td className="px-4 py-2 text-right">
                      <Menu
                        items={[
                          ...(can('platform.settings.manage')
                            ? [{ label: 'Change plan…', onSelect: () => { setPlanChoice(u.plan ?? 'free'); setPlanModal(u); } }]
                            : []),
                          ...(can('platform.users.suspend') && u.status === 'active'
                            ? [{ label: 'Suspend…', danger: true, onSelect: () => { setReason(''); setReasonModal({ user: u, action: 'suspend' }); } }]
                            : []),
                          ...(can('platform.users.restore') && u.status === 'suspended'
                            ? [{ label: 'Restore', onSelect: () => act(() => api(`/admin/users/${u.id}/restore`, { method: 'POST' })) }]
                            : []),
                          ...(can('platform.users.sessions.revoke')
                            ? [{ label: 'Revoke sessions', onSelect: () => act(() => api(`/admin/users/${u.id}/sessions/revoke`, { method: 'POST' })) }]
                            : []),
                          ...(can('platform.users.delete')
                            ? [{ label: 'Delete user…', danger: true, onSelect: () => { setReason(''); setDeleteModal(u); } }]
                            : []),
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

      <div className="flex items-center justify-between text-xs text-muted">
        <span>{total} user{total === 1 ? '' : 's'} · page {data?.page ?? page} of {pageCount}</span>
        <div className="flex gap-2">
          <button className="btn text-xs" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</button>
          <button className="btn text-xs" disabled={page >= pageCount} onClick={() => setPage((p) => p + 1)}>Next</button>
        </div>
      </div>

      {reasonModal && (
        <Dialog open title="Suspend account" onClose={() => setReasonModal(null)} className="dialog-wide" showHeader={false}>
            <div className="text-base font-semibold">Suspend {reasonModal.user.name}</div>
            <div className="mt-1 text-sm text-muted">
              This immediately ends the user’s sessions and blocks sign-in. A reason is required and is recorded in the audit log.
            </div>
            <textarea
              className="input mt-3 h-24 w-full text-sm"
              placeholder="Reason (e.g. repeated abuse of build infrastructure)…"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
            <div className="mt-4 flex justify-end gap-2">
              <button className="btn" onClick={() => setReasonModal(null)} disabled={busy}>Cancel</button>
              <button
                className="btn btn-danger"
                disabled={busy || reason.trim().length < 3}
                onClick={async () => {
                  const u = reasonModal.user;
                  await act(() => api(`/admin/users/${u.id}/suspend`, { method: 'POST', json: { reason: reason.trim() } }));
                  setReasonModal(null);
                }}
              >
                {busy ? 'Working…' : 'Suspend'}
              </button>
            </div>
          </Dialog>
      )}

      {planModal && (
        <Dialog open title="Change plan" onClose={() => setPlanModal(null)} className="dialog-wide" showHeader={false}>
            <div className="text-base font-semibold">Change plan — {planModal.name}</div>
            <div className="mt-1 text-sm text-muted">
              Applies to {planModal.name}’s primary organization. Their build protection is governed by this plan.
            </div>
            <select className="input mt-3 w-full text-sm" value={planChoice} onChange={(e) => setPlanChoice(e.target.value)}>
              {PLANS.map((p) => (
                <option key={p.value} value={p.value}>{p.label}</option>
              ))}
            </select>
            <div className="mt-4 flex justify-end gap-2">
              <button className="btn" onClick={() => setPlanModal(null)} disabled={busy}>Cancel</button>
              <button
                className="btn btn-primary"
                disabled={busy}
                onClick={async () => {
                  const u = planModal;
                  await act(() => api(`/admin/users/${u.id}/plan`, { method: 'PATCH', json: { plan: planChoice } }));
                  setPlanModal(null);
                }}
              >
                {busy ? 'Working…' : 'Change plan'}
              </button>
            </div>
          </Dialog>
      )}

      {deleteModal && (
        <Dialog open title="Delete account" onClose={() => setDeleteModal(null)} className="dialog-wide" showHeader={false}>
            <div className="text-base font-semibold text-[var(--danger)]">Delete {deleteModal.name}?</div>
            <div className="mt-1 text-sm text-muted">
              This permanently deletes the account and cascades their memberships and sessions. This cannot be undone. A reason is recorded.
            </div>
            <textarea
              className="input mt-3 h-20 w-full text-sm"
              placeholder="Reason…"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
            <div className="mt-4 flex justify-end gap-2">
              <button className="btn" onClick={() => setDeleteModal(null)} disabled={busy}>Cancel</button>
              <button
                className="btn btn-danger"
                disabled={busy}
                onClick={async () => {
                  const u = deleteModal;
                  await act(() => api(`/admin/users/${u.id}`, { method: 'DELETE', json: reason.trim() ? { reason: reason.trim() } : {} }));
                  setDeleteModal(null);
                }}
              >
                {busy ? 'Working…' : 'Delete user'}
              </button>
            </div>
          </Dialog>
      )}
    </div>
  );
}
