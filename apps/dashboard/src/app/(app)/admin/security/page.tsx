'use client';

import { useApi } from '@/lib/use-api';
import { Card, EmptyState, PageHeader, Stat } from '@/components/ui';
import { AdminNav } from '@/components/admin-nav';

interface SecurityEvent {
  action: string;
  count: number;
  last_seen: string;
}

const LABELS: Record<string, string> = {
  'auth.login_failed': 'Failed logins',
  'admin.user_suspended': 'Account suspensions',
  'license.revoked': 'License revocations',
  'admin.user_deleted': 'Account deletions',
};

export default function AdminSecurityPage() {
  const { data, error } = useApi<{ events: SecurityEvent[] }>('/admin/security');

  if (error?.status === 403) {
    return (
      <div>
        <AdminNav />
        <PageHeader title="Security" />
        <EmptyState title="Platform staff only" description="Your account does not have security access." />
      </div>
    );
  }

  const events = data?.events ?? [];

  return (
    <div className="space-y-4">
      <AdminNav />
      <PageHeader title="Security Center" description="Notable security-relevant activity across the platform (last 30 days)." />

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {events.map((e) => (
          <Stat key={e.action} label={LABELS[e.action] ?? e.action} value={e.count} hint={`last ${new Date(e.last_seen).toLocaleDateString()}`} />
        ))}
      </div>

      <Card className="overflow-hidden">
        {events.length === 0 ? (
          <EmptyState title="Nothing notable" description="No elevated security events in the last 30 days." />
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border text-left text-xs uppercase tracking-wide text-muted">
                <th className="px-4 py-2">Event</th>
                <th className="px-4 py-2 text-right">Count (30d)</th>
                <th className="px-4 py-2">Last seen</th>
              </tr>
            </thead>
            <tbody>
              {events.map((e) => (
                <tr key={e.action} className="border-b border-border/60">
                  <td className="px-4 py-2 text-fg">{LABELS[e.action] ?? e.action}</td>
                  <td className="px-4 py-2 text-right tabular-nums">{e.count}</td>
                  <td className="px-4 py-2 text-muted">{new Date(e.last_seen).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}
