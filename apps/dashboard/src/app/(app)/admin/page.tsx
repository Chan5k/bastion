'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, ApiRequestError, setActiveOrg } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Badge, Card, ConfirmDialog, EmptyState, Menu, PageHeader, Stat } from '@/components/ui';
import { AdminNav } from '@/components/admin-nav';

interface Overview {
  users: string;
  platform_admins: string;
  organizations: string;
  projects: string;
  licenses: string;
  builds: string;
}
interface AdminOrg {
  id: string;
  name: string;
  slug: string;
  plan: string;
  created_at: string;
  subscription_status: string | null;
  member_count: string;
  project_count: string;
  license_count: string;
  owners: string | null;
}
interface AdminUser {
  id: string;
  email: string;
  name: string;
  is_platform_admin: boolean;
  mfa_enabled: boolean;
  created_at: string;
  org_count: string;
}

type Confirm =
  | { kind: 'delete-org'; org: AdminOrg }
  | { kind: 'delete-user'; user: AdminUser }
  | null;

export default function AdminPage() {
  const router = useRouter();
  const overview = useApi<{ overview: Overview }>('/admin/overview');
  const orgs = useApi<{ organizations: AdminOrg[] }>('/admin/organizations');
  const users = useApi<{ users: AdminUser[] }>('/admin/users');
  const [confirm, setConfirm] = useState<Confirm>(null);
  const [error, setError] = useState<string | null>(null);

  // A 403 here means the signed-in account is not a platform owner.
  const forbidden = [overview.error, orgs.error, users.error].some((e) => e?.status === 403);
  if (forbidden) {
    return (
      <div>
        <PageHeader title="Platform Administration" />
        <EmptyState
          title="Platform owners only"
          description="This area is restricted to platform owners. Your account does not have platform-wide access."
        />
      </div>
    );
  }

  const openOrg = (id: string) => {
    setActiveOrg(id);
    router.push('/overview');
  };

  const setPlatformAdmin = async (u: AdminUser, value: boolean) => {
    setError(null);
    try {
      await api(`/admin/users/${u.id}/platform-admin`, {
        method: 'PATCH',
        json: { isPlatformAdmin: value },
      });
      await users.refetch();
      await overview.refetch();
    } catch (err) {
      setError(err instanceof ApiRequestError ? err.body.message : 'Action failed');
    }
  };

  const runConfirm = async () => {
    if (!confirm) return;
    if (confirm.kind === 'delete-org') {
      await api(`/admin/organizations/${confirm.org.id}`, { method: 'DELETE' });
      await Promise.all([orgs.refetch(), overview.refetch()]);
    } else {
      await api(`/admin/users/${confirm.user.id}`, { method: 'DELETE' });
      await Promise.all([users.refetch(), overview.refetch()]);
    }
    setConfirm(null);
  };

  const o = overview.data?.overview;

  return (
    <div>
      <AdminNav />
      <PageHeader
        title="Platform Administration"
        description="Platform-owner control over every account, organization, project and license."
      />

      {error && <div className="error-state mb-4 text-sm text-[var(--danger)]">{error}</div>}

      <div className="mb-4">
        <a href="/admin/projects" className="btn text-xs">
          Browse all platform projects →
        </a>
        <span className="ml-2 text-xs text-muted">
          Dedicated, searchable, paginated — separate from your workspace project selector.
        </span>
      </div>

      <div className="mb-6 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        <Stat label="Users" value={o?.users ?? '—'} />
        <Stat label="Platform owners" value={o?.platform_admins ?? '—'} />
        <Stat label="Organizations" value={o?.organizations ?? '—'} />
        <Stat label="Projects" value={o?.projects ?? '—'} />
        <Stat label="Licenses" value={o?.licenses ?? '—'} />
        <Stat label="Builds" value={o?.builds ?? '—'} />
      </div>

      <Card className="mb-6">
        <div className="border-b border-border px-4 py-2.5 text-sm font-semibold">Organizations</div>
        <table className="w-full text-sm">
          <thead className="text-xs text-muted">
            <tr className="border-b border-border">
              <th className="px-4 py-2 text-left font-medium">Organization</th>
              <th className="px-4 py-2 text-left font-medium">Owners</th>
              <th className="px-4 py-2 text-right font-medium">Members</th>
              <th className="px-4 py-2 text-right font-medium">Projects</th>
              <th className="px-4 py-2 text-right font-medium">Licenses</th>
              <th className="px-4 py-2 text-left font-medium">Plan</th>
              <th className="px-4 py-2" />
            </tr>
          </thead>
          <tbody>
            {orgs.data?.organizations.map((org) => (
              <tr key={org.id} className="border-b border-border last:border-0">
                <td className="px-4 py-2.5">
                  <div>{org.name}</div>
                  <div className="text-xs text-muted">{org.slug}</div>
                </td>
                <td className="px-4 py-2.5 text-xs text-muted">{org.owners ?? '—'}</td>
                <td className="px-4 py-2.5 text-right tabular-nums">{org.member_count}</td>
                <td className="px-4 py-2.5 text-right tabular-nums">{org.project_count}</td>
                <td className="px-4 py-2.5 text-right tabular-nums">{org.license_count}</td>
                <td className="px-4 py-2.5">
                  <Badge>{org.plan}</Badge>
                </td>
                <td className="px-4 py-2.5 text-right">
                  <Menu
                    items={[
                      { label: 'Open (manage as owner)', onSelect: () => openOrg(org.id) },
                      {
                        label: 'Delete organization',
                        danger: true,
                        onSelect: () => setConfirm({ kind: 'delete-org', org }),
                      },
                    ]}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>

      <Card>
        <div className="border-b border-border px-4 py-2.5 text-sm font-semibold">Users</div>
        <table className="w-full text-sm">
          <thead className="text-xs text-muted">
            <tr className="border-b border-border">
              <th className="px-4 py-2 text-left font-medium">User</th>
              <th className="px-4 py-2 text-right font-medium">Orgs</th>
              <th className="px-4 py-2 text-left font-medium">Access</th>
              <th className="px-4 py-2" />
            </tr>
          </thead>
          <tbody>
            {users.data?.users.map((u) => (
              <tr key={u.id} className="border-b border-border last:border-0">
                <td className="px-4 py-2.5">
                  <div>{u.name}</div>
                  <div className="text-xs text-muted">{u.email}</div>
                </td>
                <td className="px-4 py-2.5 text-right tabular-nums">{u.org_count}</td>
                <td className="px-4 py-2.5">
                  {u.is_platform_admin ? <Badge>platform owner</Badge> : <Badge>standard</Badge>}
                </td>
                <td className="px-4 py-2.5 text-right">
                  <Menu
                    items={[
                      u.is_platform_admin
                        ? {
                            label: 'Revoke platform owner',
                            danger: true,
                            onSelect: () => setPlatformAdmin(u, false),
                          }
                        : {
                            label: 'Grant platform owner',
                            onSelect: () => setPlatformAdmin(u, true),
                          },
                      {
                        label: 'Delete user',
                        danger: true,
                        onSelect: () => setConfirm({ kind: 'delete-user', user: u }),
                      },
                    ]}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>

      <ConfirmDialog
        open={confirm !== null}
        danger
        title={confirm?.kind === 'delete-org' ? 'Delete organization?' : 'Delete user?'}
        body={
          confirm?.kind === 'delete-org'
            ? `Permanently delete "${confirm.org.name}" and all of its projects, builds, licenses and members. This cannot be undone.`
            : confirm?.kind === 'delete-user'
              ? `Permanently delete ${confirm.user.email}. This cannot be undone.`
              : undefined
        }
        confirmLabel="Delete"
        onConfirm={runConfirm}
        onCancel={() => setConfirm(null)}
      />
    </div>
  );
}
