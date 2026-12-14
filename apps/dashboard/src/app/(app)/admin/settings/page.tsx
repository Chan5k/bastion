'use client';

import { useState } from 'react';
import { api } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Card, EmptyState, PageHeader } from '@/components/ui';
import { AdminNav } from '@/components/admin-nav';

interface Setting {
  key: string;
  value: unknown;
  updated_at: string;
}

/** Well-known platform settings surfaced with friendly toggles. */
const KNOWN: Array<{ key: string; label: string; hint: string }> = [
  { key: 'registration.enabled', label: 'Registration enabled', hint: 'Allow new accounts to sign up.' },
  { key: 'builds.enabled', label: 'Builds enabled', hint: 'Global kill-switch for the build pipeline.' },
  { key: 'maintenance.mode', label: 'Maintenance mode', hint: 'Display a maintenance banner / pause non-essential work.' },
];

export default function AdminSettingsPage() {
  const me = useApi<{ platformPermissions?: string[] }>('/auth/me');
  const canManage = me.data?.platformPermissions?.includes('platform.settings.manage') ?? false;
  const { data, error: loadError, refetch } = useApi<{ settings: Setting[] }>('/admin/settings');
  const [error, setError] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);

  if (loadError?.status === 403) {
    return (
      <div>
        <AdminNav />
        <PageHeader title="Settings" />
        <EmptyState title="Platform staff only" description="Your account does not have settings access." />
      </div>
    );
  }

  const byKey = new Map((data?.settings ?? []).map((s) => [s.key, s.value]));
  const boolValue = (key: string): boolean => byKey.get(key) === true;

  const setBool = async (key: string, value: boolean) => {
    setBusyKey(key);
    setError(null);
    try {
      await api(`/admin/settings/${encodeURIComponent(key)}`, { method: 'PUT', json: { value } });
      await refetch();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Update failed');
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="space-y-4">
      <AdminNav />
      <PageHeader title="Platform Settings" description="Owner-managed platform configuration. Cryptographic secrets are never exposed here." />
      {error && <div className="error-state text-sm text-[var(--danger)]">{error}</div>}
      {!canManage && <div className="text-xs text-muted">Read-only: changing settings is owner-only.</div>}

      <Card className="divide-y divide-border">
        {KNOWN.map((s) => (
          <div key={s.key} className="flex items-center justify-between px-4 py-3">
            <div>
              <div className="text-sm font-medium text-fg">{s.label}</div>
              <div className="text-xs text-muted">{s.hint} <span className="mono">({s.key})</span></div>
            </div>
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                disabled={!canManage || busyKey === s.key}
                checked={boolValue(s.key)}
                onChange={(e) => setBool(s.key, e.target.checked)}
              />
              <span className="text-xs text-muted">{boolValue(s.key) ? 'On' : 'Off'}</span>
            </label>
          </div>
        ))}
      </Card>

      {(data?.settings.length ?? 0) > 0 && (
        <Card className="p-4">
          <div className="mb-2 text-xs uppercase tracking-wide text-muted">All stored settings</div>
          <pre className="thin-scroll mono max-h-64 overflow-auto rounded-md bg-[var(--bg)] p-3 text-xs">
            {JSON.stringify(data?.settings, null, 2)}
          </pre>
        </Card>
      )}
    </div>
  );
}
