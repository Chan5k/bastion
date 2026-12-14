'use client';

import { useApi } from '@/lib/use-api';
import { Card, PageHeader, Stat } from '@/components/ui';

interface Billing {
  plan: string;
  status: string;
  limits: {
    maxProjects: number;
    buildMinutesPerMonth: number;
    maxTeamMembers: number;
    maxLicenseActivations: number;
    apiRequestsPerMinute: number;
  };
  usage: Record<string, number>;
  counts: { projects: number; members: number };
}

// Tier id must match the server `plan` key so the current plan highlights.
// `reason` mirrors PLAN_TIER_INFO in @bastion/shared (kept inline so this client
// page does not pull the server-side shared barrel into the browser bundle).
// `signature` = the ONE headline feature that first unlocks at this tier, so each
// tier reads as distinct. `signature`/`reason` mirror PLAN_TIER_INFO in
// @bastion/shared (kept inline so this client page does not pull the server-side
// shared barrel into the browser bundle).
const TIERS: Array<{ id: string; label: string; blurb: string; signature: string; reason: string; supreme?: boolean }> = [
  {
    id: 'free',
    label: 'Free',
    blurb: '1 project · 60 build min/mo',
    signature: 'String encryption + anti-attribution',
    reason: 'Free forever. Ship with your strings encrypted, and with fingerprint minimization on by default (included on every plan) so nobody can even tell a protector was used.',
  },
  {
    id: 'developer',
    label: 'Developer',
    blurb: '3 projects · 300 min/mo',
    signature: 'Identifier renaming',
    reason: 'Renames your classes, methods and fields and strips debug metadata — your decompiled source stops being self-documenting.',
  },
  {
    id: 'pro',
    label: 'Pro',
    blurb: '15 projects · 1,500 min/mo',
    signature: 'Control-flow + signed security telemetry',
    reason: 'Adds control-flow, resource protection and integrity, plus opt-in signed activation/tamper telemetry without arbitrary PII.',
  },
  {
    id: 'team',
    label: 'Team',
    blurb: '30 seats · 6,000 min/mo',
    signature: 'Virtualization + reference-graph insight',
    reason: 'Adds code virtualization, advanced Minecraft IR, activation limits, and signed remote revocation with offline grace.',
  },
  {
    id: 'enterprise',
    label: 'Enterprise',
    blurb: '500 seats · 60,000 min/mo',
    signature: 'Obfuscate-everything + control-flow flattening',
    reason: 'Application-mode protection at studio scale, plus verified control-flow flattening for eligible methods.',
  },
  {
    id: 'bastion_max',
    label: 'Bastion MAX',
    blurb: 'Unlimited · highest limits',
    signature: 'Adaptive per-method engine + string intelligence',
    reason: 'Adds experimental native/AOT critical paths with a mandatory Java fallback, on top of adaptive per-method protection and unlimited limits.',
    supreme: true,
  },
];

export default function BillingPage() {
  const { data } = useApi<Billing>('/billing');
  const fmt = (n: number) => (n >= Number.MAX_SAFE_INTEGER ? '∞' : n.toLocaleString());

  return (
    <div>
      <PageHeader
        title="Billing"
        description="Plan limits are enforced server-side. Usage resets monthly."
        actions={<span className="rounded-md border border-border bg-[var(--surface-2)] px-2.5 py-1 text-sm capitalize">{data?.plan ?? '—'} plan</span>}
      />

      <div className="mb-6 grid grid-cols-2 gap-4 md:grid-cols-4">
        <Stat label="Projects" value={data ? `${data.counts.projects} / ${fmt(data.limits.maxProjects)}` : '—'} />
        <Stat label="Members" value={data ? `${data.counts.members} / ${fmt(data.limits.maxTeamMembers)}` : '—'} />
        <Stat
          label="Build minutes (mo)"
          value={data ? `${Math.round(data.usage.build_minutes ?? 0)} / ${fmt(data.limits.buildMinutesPerMonth)}` : '—'}
        />
        <Stat label="API req/min" value={data ? fmt(data.limits.apiRequestsPerMinute) : '—'} />
      </div>

      <div className="grid gap-3">
        {TIERS.map(({ id, label, blurb, signature, reason, supreme }) => (
          <Card
            key={id}
            className={`tier-row ${data?.plan === id ? 'border-accent' : supreme ? 'border-accent/60' : ''}`}
          >
            <div>
            <div className="flex items-center gap-2">
              <div className="font-heading text-lg font-semibold">{label}</div>
              {supreme && (
                <span className="rounded-sm bg-accent px-2 py-0.5 text-xs font-semibold uppercase tracking-wide text-accent-fg">
                  Supreme
                </span>
              )}
              {data?.plan === id && <span className="text-xs text-muted">current</span>}
            </div>
            <div className="mt-1 mono text-xs text-muted">{blurb}</div>
            </div>
            <div>
            {/* Signature headline — the one feature that first unlocks at this tier. */}
            <div className="mt-2 text-xs font-medium text-fg">{signature}</div>
            {/* Why choose this tier — what it adds over the one below it. */}
            <div className="mt-1.5 text-xs leading-snug text-muted">{reason}</div>
            </div>
          </Card>
        ))}
      </div>
      <p className="mt-4 text-sm text-muted">
        Billing provider integration (Stripe) is wired server-side and disabled in development. Plan changes are
        recorded in the audit log.
      </p>
    </div>
  );
}
