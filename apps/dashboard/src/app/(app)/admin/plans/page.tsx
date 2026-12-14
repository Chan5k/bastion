'use client';

import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Badge, Card, EmptyState, PageHeader } from '@/components/ui';
import { AdminNav } from '@/components/admin-nav';

interface PlanSummary {
  plan: string;
  capabilities: string[];
  defaults: string[];
  overridden: boolean;
  summary: string;
  signature: string;
  reason: string;
}

/** "bastion_max" → "Bastion MAX"; other ids title-cased. */
function planLabel(plan: string): string {
  if (plan === 'bastion_max') return 'Bastion MAX';
  return plan.charAt(0).toUpperCase() + plan.slice(1);
}
interface PlansResponse {
  plans: PlanSummary[];
  allCapabilities: string[];
}

export default function AdminPlansPage() {
  const me = useApi<{ platformPermissions?: string[] }>('/auth/me');
  const canManage = me.data?.platformPermissions?.includes('platform.settings.manage') ?? false;
  const { data, error: loadError, refetch } = useApi<PlansResponse>('/admin/plans');
  const [draft, setDraft] = useState<Record<string, Set<string>>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (data) {
      const next: Record<string, Set<string>> = {};
      for (const p of data.plans) next[p.plan] = new Set(p.capabilities);
      setDraft(next);
    }
  }, [data]);

  if (loadError?.status === 403) {
    return (
      <div>
        <AdminNav />
        <PageHeader title="Plans" />
        <EmptyState title="Platform staff only" description="Your account cannot view plans." />
      </div>
    );
  }

  const toggle = (plan: string, cap: string) => {
    setDraft((d) => {
      const s = new Set(d[plan] ?? []);
      if (s.has(cap)) s.delete(cap);
      else s.add(cap);
      return { ...d, [plan]: s };
    });
  };

  const savePlan = async (plan: string) => {
    setBusy(plan);
    setError(null);
    try {
      await api(`/admin/plans/${plan}`, { method: 'PUT', json: { capabilities: [...(draft[plan] ?? [])] } });
      await refetch();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Save failed');
    } finally {
      setBusy(null);
    }
  };

  const resetPlan = async (plan: string) => {
    setBusy(plan);
    setError(null);
    try {
      await api(`/admin/plans/${plan}`, { method: 'DELETE' });
      await refetch();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Reset failed');
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-4">
      <AdminNav />
      <PageHeader
        title="Plans"
        description="Protection capabilities each billing plan grants. Customers cannot change these — only platform owners can. Changes take effect on new builds."
      />
      {error && <div className="error-state text-sm text-[var(--danger)]">{error}</div>}
      {!canManage && <div className="text-xs text-muted">Read-only: editing the plan ladder is owner-only.</div>}

      <div className="space-y-3">
        {data?.plans.map((p) => (
          <Card key={p.plan} className="p-4">
            <div className="mb-2 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span className="text-sm font-semibold">{planLabel(p.plan)}</span>
                {p.plan === 'bastion_max' && <Badge>supreme</Badge>}
                {p.overridden && <Badge>customized</Badge>}
              </div>
              {canManage && (
                <div className="flex gap-2">
                  <button className="btn btn-primary text-xs" disabled={busy === p.plan} onClick={() => savePlan(p.plan)}>
                    {busy === p.plan ? 'Saving…' : 'Save'}
                  </button>
                  {p.overridden && (
                    <button className="btn text-xs" disabled={busy === p.plan} onClick={() => resetPlan(p.plan)}>
                      Reset to default
                    </button>
                  )}
                </div>
              )}
            </div>
            {/* Signature headline — the feature that first unlocks at this tier. */}
            <div className="text-xs font-medium text-fg">✦ {p.signature}</div>
            <div className="mt-1 text-xs text-muted">{p.summary}</div>
            {/* Why this tier — its value proposition on the pricing page. */}
            <div className="mb-2 mt-1 text-xs italic leading-snug text-muted">{p.reason}</div>
            <div className="flex flex-wrap gap-2">
              {data.allCapabilities.map((cap) => {
                const on = draft[p.plan]?.has(cap) ?? false;
                return (
                  <label
                    key={cap}
                    className={`flex cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 text-xs ${
                      on ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-fg' : 'border-border text-muted'
                    } ${canManage ? '' : 'cursor-default opacity-80'}`}
                  >
                    <input
                      type="checkbox"
                      className="hidden"
                      checked={on}
                      disabled={!canManage || busy === p.plan}
                      onChange={() => toggle(p.plan, cap)}
                    />
                    {cap}
                  </label>
                );
              })}
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
}
