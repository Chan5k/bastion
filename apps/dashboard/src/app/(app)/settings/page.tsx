'use client';

import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { Card, PageHeader } from '@/components/ui';

export default function SettingsPage() {
  const [me, setMe] = useState<{ user: { name: string; email: string } } | null>(null);
  const [theme, setTheme] = useState('dark');

  useEffect(() => {
    api<{ user: { name: string; email: string } }>('/auth/me').then(setMe).catch(() => {});
    try {
      const t = localStorage.getItem('bastion.theme') ?? 'dark';
      setTheme(t);
      document.documentElement.setAttribute('data-theme', t);
    } catch {
      /* ignore */
    }
  }, []);

  const changeTheme = (t: string) => {
    setTheme(t);
    document.documentElement.setAttribute('data-theme', t);
    try {
      localStorage.setItem('bastion.theme', t);
    } catch {
      /* ignore */
    }
  };

  return (
    <div>
      <PageHeader title="Settings" description="Account and appearance." />
      <div className="grid gap-4 md:grid-cols-2">
        <Card className="p-4">
          <div className="mb-3 text-sm font-semibold">Account</div>
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between border-b border-border py-1">
              <dt className="text-muted">Name</dt>
              <dd>{me?.user.name ?? '—'}</dd>
            </div>
            <div className="flex justify-between border-b border-border py-1">
              <dt className="text-muted">Email</dt>
              <dd className="mono text-xs">{me?.user.email ?? '—'}</dd>
            </div>
          </dl>
          <p className="mt-3 text-xs text-muted">
            Multi-factor authentication is supported by the platform architecture and can be enrolled per account.
          </p>
        </Card>
        <Card className="p-4">
          <div className="mb-3 text-sm font-semibold">Appearance</div>
          <div className="flex gap-2">
            {['dark', 'light'].map((t) => (
              <button
                key={t}
                onClick={() => changeTheme(t)}
                className={`flex-1 rounded-md border p-3 text-sm capitalize ${
                  theme === t ? 'border-accent bg-[var(--surface-2)]' : 'border-border'
                }`}
              >
                {t}
              </button>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}
