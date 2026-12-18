'use client';

import { useEffect, useState } from 'react';
import { useRouter, usePathname } from 'next/navigation';
import { api, ApiRequestError, setActiveOrg } from '@/lib/api';
import { Bell, LogOut } from 'lucide-react';
import { WorkspaceSearch } from './workspace-search';
import { Dialog } from '@/components/ui';
import { workspacePath } from '@/lib/products';

interface Org {
  id: string;
  name: string;
  role: string;
  plan: string;
}
interface Me {
  user: { name: string; email: string };
  organizations: Org[];
  isPlatformAdmin?: boolean;
  platformRole?: string;
}

export function Topbar() {
  const router = useRouter();
  const path = usePathname();
  const product = path.startsWith('/sentinel') ? 'sentinel' : 'protect';
  const [me, setMe] = useState<Me | null>(null);
  const [orgs, setOrgs] = useState<Org[]>([]);
  const [active, setActive] = useState<string>('');
  const [notifications, setNotifications] = useState(false);
  const [sessionError, setSessionError] = useState(false);
  const [sessionAttempt, setSessionAttempt] = useState(0);

  useEffect(() => {
    let current = true;
    api<Me>('/auth/me')
      .then((data) => {
        if (!current) return;
        setSessionError(false);
        setMe(data);
        // The switcher shows only the organizations THIS account belongs to — even
        // for platform owners/admins, so it isn't bloated by every org on the
        // platform. Owners still manage any org from the Admin section.
        const list = data.organizations;
        setOrgs(list);
        const stored = typeof window !== 'undefined' ? localStorage.getItem('bastion.orgId') : null;
        // Only restore a stored org that is actually one of this account's orgs;
        // otherwise fall back to the first membership.
        const chosen = (stored && list.some((o) => o.id === stored) ? stored : list[0]?.id) ?? '';
        setActive(chosen);
        if (chosen) setActiveOrg(chosen);
      })
      .catch((error: unknown) => {
        if (!current) return;
        if (error instanceof ApiRequestError && (error.status === 401 || error.status === 403)) {
          router.push(`/login?product=${product}`);
        } else {
          setSessionError(true);
        }
      });
    return () => { current = false; };
  }, [router, product, sessionAttempt]);

  const onOrgChange = (id: string) => {
    setActive(id);
    setActiveOrg(id);
    window.location.reload();
  };

  const logout = async () => {
    await api('/auth/logout', { method: 'POST' }).catch(() => {});
    router.push(`/login?product=${product}`);
  };

  const currentOrg = orgs.find((o) => o.id === active);

  return (
    <header className="app-topbar">
      <div className="workspace-context">
        <label className="workspace-label">
          <span>Product</span>
          <select
            aria-label="Bastion product"
            className="input py-1.5 text-sm"
            value={product}
            onChange={(e) => router.push(workspacePath(e.target.value))}
          >
            <option value="protect">Protect</option>
            <option value="sentinel">Sentinel</option>
          </select>
        </label>
        <label className="workspace-label">
          <span>Organization</span>
          <select
            disabled={!orgs.length}
            value={active}
            onChange={(e) => onOrgChange(e.target.value)}
            className="input max-w-56 py-1.5 text-sm"
          >
            {!orgs.length && <option value="">Select organization</option>}
            {orgs.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </select>
        </label>
        {currentOrg && (
          <span className="workspace-role badge capitalize">
            {product === 'protect' ? currentOrg.plan : 'Sentinel'} · {currentOrg.role}
          </span>
        )}
        {me?.isPlatformAdmin && (
          <span className="workspace-role badge text-accent">
            Platform Owner
          </span>
        )}
      </div>
      <div className="workspace-tools">
        <WorkspaceSearch
          sentinel={product === 'sentinel'}
          staff={(me?.platformRole ?? 'user') !== 'user' || !!me?.isPlatformAdmin}
        />
        <button
          className="btn workspace-icon"
          title="Notifications"
          aria-label="Notifications"
          onClick={() => setNotifications(true)}
        >
          <Bell size={17} aria-hidden="true" />
        </button>
        <div className="flex items-center gap-2">
          <div className="user-avatar flex h-7 w-7 items-center justify-center text-xs font-medium" title={me?.user.name} aria-hidden="true">
            {me?.user.name?.[0]?.toUpperCase() ?? '?'}
          </div>
          <button onClick={logout} className="btn workspace-icon" title="Sign out" aria-label="Sign out">
            <LogOut size={15} aria-hidden="true" />
          </button>
        </div>
      </div>
      {sessionError && (
        <div className="workspace-session-error error-state" role="alert">
          Workspace details couldn’t load.
          <button type="button" className="btn" onClick={() => setSessionAttempt((attempt) => attempt + 1)}>
            Retry
          </button>
        </div>
      )}
      <Dialog open={notifications} title="Notifications" onClose={() => setNotifications(false)}>
        <p className="text-sm text-muted">
          Build results and security events are available in your workspace activity.
        </p>
        <button
          className="btn btn-primary mt-4"
          onClick={() => {
            setNotifications(false);
            router.push(product === 'sentinel' ? '/sentinel' : '/security');
          }}
        >
          View activity
        </button>
      </Dialog>
    </header>
  );
}
