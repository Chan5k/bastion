'use client';

import { useEffect, useState } from 'react';
import { useRouter, usePathname } from 'next/navigation';
import { api, setActiveOrg } from '@/lib/api';
import { Bell } from 'lucide-react';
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
}

export function Topbar() {
  const router = useRouter();
  const path = usePathname();
  const product = path.startsWith('/sentinel') ? 'sentinel' : 'protect';
  const [me, setMe] = useState<Me | null>(null);
  const [orgs, setOrgs] = useState<Org[]>([]);
  const [active, setActive] = useState<string>('');
  const [notifications, setNotifications] = useState(false);

  useEffect(() => {
    api<Me>('/auth/me')
      .then((data) => {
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
      .catch(() => router.push(`/login?product=${product}`));
  }, [router, product]);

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
    <header className="app-topbar flex items-center justify-between border-b border-border bg-[var(--surface)] px-4">
      <div className="flex items-center gap-3">
        <label className="workspace-label">
          <span>Product</span>
          <select
            aria-label="Bastion product"
            className="input py-1.5 text-sm"
            value={product}
            onChange={(e) => router.push(workspacePath(e.target.value))}
          >
            <option value="protect">Bastion Protect</option>
            <option value="sentinel">Bastion Sentinel</option>
          </select>
        </label>
        <label className="workspace-label">
          <span>Organization</span>
          <select
            value={active}
            onChange={(e) => onOrgChange(e.target.value)}
            className="input max-w-56 py-1.5 text-sm"
          >
            {orgs.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </select>
        </label>
        {currentOrg && (
          <span className="rounded-md border border-border bg-[var(--surface-2)] px-2 py-0.5 text-xs capitalize text-muted">
            {product === 'protect' ? currentOrg.plan : 'Sentinel'} · {currentOrg.role}
          </span>
        )}
        {me?.isPlatformAdmin && (
          <span className="rounded-md border border-[var(--accent)] px-2 py-0.5 text-xs font-medium text-[var(--accent)]">
            Platform Owner
          </span>
        )}
      </div>
      <div className="flex items-center gap-3">
        <span className="workspace-online">
          <i /> Online
        </span>
        <button
          className="btn px-2 py-1.5"
          title="Notifications"
          aria-label="Notifications"
          onClick={() => setNotifications(true)}
        >
          <Bell size={17} aria-hidden="true" />
        </button>
        <div className="flex items-center gap-2">
          <div className="user-avatar flex h-7 w-7 items-center justify-center text-xs font-medium">
            {me?.user.name?.[0]?.toUpperCase() ?? '?'}
          </div>
          <button onClick={logout} className="text-sm text-muted hover:text-fg">
            Sign out
          </button>
        </div>
      </div>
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
