'use client';
import { useState } from 'react';
import { useApi } from '@/lib/use-api';
import { api } from '@/lib/api';
import { PageHeader } from '@/components/ui';
import { SentinelError } from '@/components/sentinel-workspace';
export default function SentinelBilling() {
  const { data, error, refetch } = useApi<any>('/sentinel/billing');
  const [problem, setProblem] = useState(''),
    [busy, setBusy] = useState(false);
  const consent = async (value: boolean) => {
    setBusy(true);
    setProblem('');
    try {
      await api('/sentinel/ai-consent', { method: 'PUT', json: { consent: value } });
      await refetch();
    } catch (e) {
      setProblem(e instanceof Error ? e.message : 'Consent update failed.');
    } finally {
      setBusy(false);
    }
  };
  const checkout = async (plan: string) => {
    setBusy(true);
    setProblem('');
    try {
      const result = await api<{ url: string }>('/sentinel/billing/checkout', {
        method: 'POST',
        json: { plan },
      });
      const url = new URL(result.url);
      if (url.protocol !== 'https:' || url.hostname !== 'checkout.stripe.com')
        throw new Error('Unexpected billing destination.');
      window.location.assign(result.url);
    } catch (e) {
      setProblem(e instanceof Error ? e.message : 'Checkout failed.');
      setBusy(false);
    }
  };
  return (
    <>
      <PageHeader
        title="Sentinel billing & AI processing"
        description="Product entitlements and scan usage are separate from Protect subscriptions and credits."
      />
      <SentinelError error={error || problem} />
      {data && (
        <>
          <div className="sentinel-panel">
            <h2>Sentinel {data.entitlement.plan}</h2>
            <p>
              Status: {data.entitlement.status}. Usage periods follow calendar months in the
              database timezone.
            </p>
            <div className="sentinel-grid">
              {[
                ['Projects', data.limits.projects],
                ['Scans / month', data.limits.scansPerMonth],
                ['Artifact limit', `${Math.floor(data.limits.artifactBytes / 1024 ** 2)} MiB`],
                ['AI requests / month', data.limits.aiPerMonth],
              ].map(([label, value]) => (
                <div className="sentinel-row" key={String(label)}>
                  <span>{label}</span>
                  <strong>{value}</strong>
                </div>
              ))}
            </div>
            <h2>Current month</h2>
            {data.usage.length ? (
              data.usage.map((row: any) => (
                <div className="sentinel-row" key={row.metric}>
                  <span>{row.metric}</span>
                  <strong>{Number(row.quantity).toLocaleString()}</strong>
                </div>
              ))
            ) : (
              <p>No Sentinel usage recorded this month.</p>
            )}
          </div>
          <div className="sentinel-grid">
            {[
              ['developer', 'Limited scans and basic evidence reports.'],
              ['professional', 'Higher limits and optional hosted AI investigations.'],
              [
                'enterprise',
                'Organization-scale configurable limits and optional hosted AI. Contractual support requires a separate agreement.',
              ],
            ].map(([plan, description]) => (
              <section className="sentinel-panel" key={plan}>
                <h2>Sentinel {plan}</h2>
                <p>{description}</p>
                {plan !== 'developer' && data.checkoutPlans?.includes(plan) ? (
                  <button className="btn mt-4" disabled={busy} onClick={() => void checkout(plan)}>
                    Open {plan} checkout
                  </button>
                ) : (
                  <p className="sentinel-note">
                    {plan === 'developer'
                      ? 'Included on Sentinel enrollment.'
                      : 'Contact your account administrator for plan access. Pricing is not configured for public checkout.'}
                  </p>
                )}
              </section>
            ))}
          </div>
          <section className="sentinel-panel">
            <h2>External AI processing consent</h2>
            <p>{data.processingDisclosure}</p>
            <p className="mt-3">
              Only organization owners/admins can change this setting. Revocation cancels pending
              investigations; a provider request already dispatched cannot be recalled.
              Deterministic scans do not require AI.
            </p>
            <label className="my-5 flex items-start gap-3">
              <input
                type="checkbox"
                checked={!!data.entitlement.ai_consent_at}
                disabled={busy}
                onChange={(e) => void consent(e.target.checked)}
              />
              <span className="text-sm">
                {data.aiPublicTestOnly
                  ? 'Authorize minimized public/test security context to be processed by Google for local development. Each scan requires a separate confirmation; confidential, personal and customer data are excluded.'
                  : "Authorize minimized security context to be processed by Google under the deployment's approved paid API processing arrangement."}
              </span>
            </label>
            <p className="sentinel-note">
              Provider: {data.aiEnabled ? 'enabled' : 'disabled'}. Consent does not bypass plan
              limits or deployment policy. API keys remain server-side.
            </p>
          </section>
        </>
      )}
    </>
  );
}
