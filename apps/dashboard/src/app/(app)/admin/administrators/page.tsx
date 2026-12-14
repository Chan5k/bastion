'use client';

import { useState } from 'react';
import { api } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Badge, Card, EmptyState, PageHeader } from '@/components/ui';
import { AdminNav } from '@/components/admin-nav';

interface Administrator {
  id: string;
  email: string;
  name: string;
  platform_role: string;
  status: string;
  created_at: string;
  last_login_at: string | null;
}

const ROLES = ['owner', 'admin', 'support', 'analyst', 'user'];

export default function AdminAdministratorsPage() {
  const me = useApi<{ platformPermissions?: string[]; user?: { id: string } }>('/auth/me');
  const canManage = me.data?.platformPermissions?.includes('platform.admins.manage') ?? false;
  const { data, error: loadError, refetch } = useApi<{ administrators: Administrator[] }>('/admin/administrators');
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  if (loadError?.status === 403) {
    return (
      <div>
        <AdminNav />
        <PageHeader title="Administrators" />
        <EmptyState title="Platform staff only" description="Your account cannot view administrators." />
      </div>
    );
  }

  const changeRole = async (id: string, platformRole: string) => {
    setBusyId(id);
    setError(null);
    try {
      await api(`/admin/users/${id}/role`, { method: 'PATCH', json: { platformRole } });
      await refetch();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Role change failed');
      await refetch();
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-4">
      <AdminNav />
      <PageHeader title="Administrators" description="Platform staff and their roles. Only an owner can grant or change the owner role; the last owner is protected." />
      {error && <div className="error-state text-sm text-[var(--danger)]">{error}</div>}

      <Card className="overflow-hidden">
        {(data?.administrators.length ?? 0) === 0 ? (
          <EmptyState title="No administrators" description="No platform staff accounts yet." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs uppercase tracking-wide text-muted">
                  <th className="px-4 py-2">Administrator</th>
                  <th className="px-4 py-2">Platform role</th>
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2">Last login</th>
                </tr>
              </thead>
              <tbody>
                {data?.administrators.map((a) => (
                  <tr key={a.id} className="border-b border-border/60">
                    <td className="px-4 py-2">
                      <div className="font-medium text-fg">{a.name}</div>
                      <div className="text-xs text-muted">{a.email}</div>
                    </td>
                    <td className="px-4 py-2">
                      {canManage ? (
                        <select
                          className="input text-xs"
                          value={a.platform_role}
                          disabled={busyId === a.id}
                          onChange={(e) => changeRole(a.id, e.target.value)}
                        >
                          {ROLES.map((r) => (
                            <option key={r} value={r}>{r}</option>
                          ))}
                        </select>
                      ) : (
                        <Badge>{a.platform_role}</Badge>
                      )}
                    </td>
                    <td className="px-4 py-2">
                      <span style={{ color: a.status === 'suspended' ? 'var(--danger)' : 'var(--ok)' }}>{a.status}</span>
                    </td>
                    <td className="px-4 py-2 text-muted">{a.last_login_at ? new Date(a.last_login_at).toLocaleDateString() : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {!canManage && (
        <div className="text-xs text-muted">You can view administrators but not change roles (owner-only).</div>
      )}
    </div>
  );
}
