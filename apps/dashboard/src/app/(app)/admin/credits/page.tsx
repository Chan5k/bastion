'use client';

import { useState } from 'react';
import { api } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Card, EmptyState, PageHeader } from '@/components/ui';
import { AdminNav } from '@/components/admin-nav';

interface AdminOrg {
  id: string;
  name: string;
  plan: string;
  credit_balance: string;
}

function usePerms() {
  const me = useApi<{ platformPermissions?: string[] }>('/auth/me');
  return (p: string) => me.data?.platformPermissions?.includes(p) ?? false;
}

export default function AdminCreditsPage() {
  const can = usePerms();
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const pageSize = 25;
  const [adjust, setAdjust] = useState<AdminOrg | null>(null);
  const [amount, setAmount] = useState('');
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const params = new URLSearchParams({ page: String(page), pageSize: String(pageSize) });
  if (search.trim()) params.set('search', search.trim());

  const { data, error: loadError, loading, refetch } = useApi<{ organizations: AdminOrg[]; page: number }>(
    `/admin/credits?${params.toString()}`,
    [page, search],
  );

  if (loadError?.status === 403) {
    return (
      <div>
        <AdminNav />
        <PageHeader title="Credits / Usage" />
        <EmptyState title="Platform staff only" description="Your account does not have credit access." />
      </div>
    );
  }

  const submitAdjust = async () => {
    if (!adjust) return;
    const amt = Number(amount);
    if (!Number.isFinite(amt) || amt === 0 || reason.trim().length < 3) return;
    setBusy(true);
    setError(null);
    try {
      await api(`/admin/credits/${adjust.id}/adjust`, { method: 'POST', json: { amount: amt, reason: reason.trim() } });
      setAdjust(null);
      setAmount('');
      setReason('');
      await refetch();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Adjustment failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <AdminNav />
      <PageHeader title="Credits / Usage" description="Organization credit balances. Every adjustment is recorded with actor, previous/new balance, and reason." />
      {error && <div className="error-state text-sm text-[var(--danger)]">{error}</div>}

      <Card className="p-3">
        <input
          className="input w-full text-sm"
          placeholder="Search organizations by name or ID…"
          value={search}
          onChange={(e) => { setPage(1); setSearch(e.target.value); }}
        />
      </Card>

      <Card className="overflow-hidden">
        {loading && !data ? (
          <div className="loading-state state-message p-8  text-sm text-muted">Loading…</div>
        ) : (data?.organizations.length ?? 0) === 0 ? (
          <EmptyState title="No organizations found" description="Try a different search." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs uppercase tracking-wide text-muted">
                  <th className="px-4 py-2">Organization</th>
                  <th className="px-4 py-2">Plan</th>
                  <th className="px-4 py-2 text-right">Credit balance</th>
                  <th className="px-4 py-2"></th>
                </tr>
              </thead>
              <tbody>
                {data?.organizations.map((o) => (
                  <tr key={o.id} className="border-b border-border/60">
                    <td className="px-4 py-2">
                      <div className="font-medium text-fg">{o.name}</div>
                      <div className="mono text-xs text-muted">{o.id}</div>
                    </td>
                    <td className="px-4 py-2 capitalize text-muted">{o.plan}</td>
                    <td className="px-4 py-2 text-right tabular-nums">{Number(o.credit_balance).toLocaleString()}</td>
                    <td className="px-4 py-2 text-right">
                      {can('platform.credits.adjust') && (
                        <button className="btn text-xs" onClick={() => { setAmount(''); setReason(''); setAdjust(o); }}>Adjust…</button>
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
        <button className="btn text-xs" disabled={busy || page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</button>
        <span>page {data?.page ?? page}</span>
        <button className="btn text-xs" disabled={busy || (data?.organizations.length ?? 0) < pageSize} onClick={() => setPage((p) => p + 1)}>Next</button>
      </div>

      {adjust && (
        <div className="fixed inset-0 z-50 flex items-center justify-center modal-overlay p-4" onClick={() => setAdjust(null)}>
          <div className="card w-full max-w-md p-5" onClick={(e) => e.stopPropagation()}>
            <div className="text-base font-semibold">Adjust credits — {adjust.name}</div>
            <div className="mt-1 text-sm text-muted">Current balance: {Number(adjust.credit_balance).toLocaleString()}. Use a negative amount to deduct.</div>
            <input
              type="number"
              className="input mt-3 w-full text-sm"
              placeholder="Amount (e.g. 500 or -100)"
              value={amount}
              onChange={(e) => setAmount(e.target.value)}
            />
            <textarea
              className="input mt-2 h-20 w-full text-sm"
              placeholder="Reason (required, recorded in the ledger + audit log)…"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
            <div className="mt-4 flex justify-end gap-2">
              <button className="btn" onClick={() => setAdjust(null)} disabled={busy}>Cancel</button>
              <button
                className="btn btn-primary"
                disabled={busy || !Number.isFinite(Number(amount)) || Number(amount) === 0 || reason.trim().length < 3}
                onClick={submitAdjust}
              >
                {busy ? 'Working…' : 'Apply adjustment'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
