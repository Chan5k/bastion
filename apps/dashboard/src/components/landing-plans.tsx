'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { ArrowRight, Check, ChevronDown, Crown, Layers3 } from 'lucide-react';
import type { Plan, PublicPlan } from '@bastion/shared';
import { PLAN_BENEFITS } from './plan-benefits';

const PLAN_COPY: Record<Plan, { name: string; audience: string; tagline: string }> = {
  free: {
    name: 'Free',
    audience: 'Your first protected release',
    tagline: 'Start with the essentials.',
  },
  developer: {
    name: 'Developer',
    audience: 'Independent developers',
    tagline: 'Make your code less revealing.',
  },
  pro: {
    name: 'Pro',
    audience: 'Production software releases',
    tagline: 'Protect, inspect and monitor.',
  },
  team: {
    name: 'Team',
    audience: 'Teams shipping together',
    tagline: 'Deeper protection. More collaboration.',
  },
  enterprise: {
    name: 'Enterprise',
    audience: 'Studios with a large release portfolio',
    tagline: 'Advanced protection at studio scale.',
  },
  bastion_max: {
    name: 'Bastion MAX',
    audience: 'The highest protection tier',
    tagline: 'The full Bastion capability set.',
  },
};
const number = (value: number) =>
  value >= Number.MAX_SAFE_INTEGER ? 'Unlimited' : value.toLocaleString('en-US');

export function LandingPlans({ initialPlans }: { initialPlans: PublicPlan[] }) {
  const [plans, setPlans] = useState(initialPlans);
  const [unavailable, setUnavailable] = useState(false);
  const [retry, setRetry] = useState(0);
  const [expanded, setExpanded] = useState<Set<Plan>>(new Set());
  const allExpanded = plans.every((plan) => expanded.has(plan.id));
  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const response = await fetch('/api/public/plans', {
          cache: 'no-store',
          credentials: 'omit',
          signal: controller.signal,
        });
        if (!response.ok) throw new Error('Plan catalog unavailable');
        const catalog: { plans: PublicPlan[] } = await response.json();
        const valid =
          Array.isArray(catalog.plans) &&
          catalog.plans.length === initialPlans.length &&
          catalog.plans.every(
            (plan, index) =>
              plan.id === initialPlans[index]?.id &&
              Array.isArray(plan.capabilities) &&
              plan.capabilities.every(
                (capability) => capability in PLAN_BENEFITS && capability !== 'resistanceBenchmark',
              ) &&
              Object.keys(initialPlans[index]!.limits).every((key) => {
                const limit = plan.limits[key as keyof PublicPlan['limits']];
                return typeof limit === 'number' && Number.isFinite(limit) && limit >= 0;
              }),
          );
        if (!valid) throw new Error('Invalid plan catalog');
        setPlans(catalog.plans);
        setUnavailable(false);
      } catch {
        if (!controller.signal.aborted) setUnavailable(true);
      }
    }
    void load();
    return () => controller.abort();
  }, [retry, initialPlans]);

  return (
    <section
      className="landing-section landing-section-band"
      id="pricing"
      aria-labelledby="plans-heading"
    >
      <div className="landing-container">
        <div className="landing-section-head">
          <div className="landing-kicker">The Bastion plan ladder</div>
          <h2 id="plans-heading">From your first release to Bastion MAX.</h2>
          <p>
            Six plans, with every protection benefit and capacity limit spelled out. Find the tier
            that fits what you ship.
          </p>
        </div>
        {unavailable && (
          <p role="status" className="plans-catalog-notice">
            Current plan details are temporarily unavailable. Standard benefits are shown below.{' '}
            <button type="button" onClick={() => setRetry((value) => value + 1)}>
              Refresh plans
            </button>
          </p>
        )}
        <div className="plans-baseline">
          <Layers3 size={20} aria-hidden="true" />
          <div>
            <h3>Every plan starts with a complete build workflow.</h3>
            <p>
              Protected artifacts, build validation and reports, private mapping files when
              generated, and CLI / API access. Signed licensing uses the project&apos;s configured
              access rules.
            </p>
          </div>
        </div>
        <div className="plans-controls">
          <p>Each tier shows what it adds. Expand the benefits to see everything included.</p>
          <button
            className="btn"
            type="button"
            onClick={() =>
              setExpanded(allExpanded ? new Set() : new Set(plans.map((plan) => plan.id)))
            }
          >
            {allExpanded ? 'Collapse all benefits' : 'Expand all benefits'}
            <ChevronDown size={14} aria-hidden="true" />
          </button>
        </div>
        <div className="pricing-grid plans-grid">
          {plans.map((plan, index) => {
            const copy = PLAN_COPY[plan.id];
            const previous = plans[index - 1];
            const inherits =
              previous &&
              previous.capabilities.every((capability) => plan.capabilities.includes(capability));
            const added = inherits
              ? plan.capabilities.filter(
                  (capability) => !previous.capabilities.includes(capability),
                )
              : plan.capabilities;
            const limits = plan.limits;
            const standard = initialPlans.find((item) => item.id === plan.id)?.capabilities;
            const unchanged =
              standard?.length === plan.capabilities.length &&
              standard.every((capability) => plan.capabilities.includes(capability));
            return (
              <article
                className={`card pricing-card plan-card ${plan.id === 'bastion_max' ? 'plan-card-max' : ''}`}
                key={plan.id}
                data-plan={plan.id}
                aria-labelledby={`plan-${plan.id}`}
              >
                <div className="plan-card-heading">
                  <h3 id={`plan-${plan.id}`}>{copy.name}</h3>
                  {plan.id === 'free' ? (
                    <span className="plan-badge">Free forever</span>
                  ) : plan.id === 'bastion_max' ? (
                    <span className="plan-badge">
                      <Crown size={12} aria-hidden="true" />
                      Highest tier
                    </span>
                  ) : null}
                </div>
                <p className="plan-audience">{copy.audience}</p>
                <p className="plan-tagline">
                  {unchanged ? copy.tagline : 'See your included protection below.'}
                </p>
                <dl className="plan-quotas">
                  {(
                    [
                      ['Projects', number(limits.maxProjects)],
                      ['Build minutes / month', number(limits.buildMinutesPerMonth)],
                      ['Team members', number(limits.maxTeamMembers)],
                      ['License activations', number(limits.maxLicenseActivations)],
                      ['Artifact storage', `${limits.maxArtifactBytes / 1024 ** 3} GiB`],
                      ['API requests / minute', number(limits.apiRequestsPerMinute)],
                      ['Audit history', `${number(limits.auditLogRetentionDays)} days`],
                    ] as const
                  ).map(([label, value]) => (
                    <div key={label}>
                      <dt>{label}</dt>
                      <dd>{value}</dd>
                    </div>
                  ))}
                </dl>
                <div className="plan-highlights">
                  <h4>
                    {inherits
                      ? `Everything in ${PLAN_COPY[previous.id].name}, plus`
                      : 'Included protection'}
                  </h4>
                  {added.length ? (
                    <ul>
                      {added.map((capability) => (
                        <li key={capability}>
                          <Check size={14} aria-hidden="true" />
                          <span>{PLAN_BENEFITS[capability].label}</span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p>
                      {plan.capabilities.length
                        ? 'All protection benefits from the previous tier, with the capacity above.'
                        : 'No protection capabilities are currently included in this plan.'}
                    </p>
                  )}
                </div>
                <details
                  className="plan-all-benefits"
                  open={expanded.has(plan.id)}
                  onToggle={(event) => {
                    const open = event.currentTarget.open;
                    setExpanded((old) => {
                      if (old.has(plan.id) === open) return old;
                      const next = new Set(old);
                      if (open) next.add(plan.id);
                      else next.delete(plan.id);
                      return next;
                    });
                  }}
                >
                  <summary>
                    All {plan.capabilities.length} protection benefits
                    <ChevronDown size={15} aria-hidden="true" />
                  </summary>
                  <ul>
                    {plan.capabilities.map((capability) => (
                      <li key={capability} data-capability={capability}>
                        <Check size={14} aria-hidden="true" />
                        <div>
                          <strong>{PLAN_BENEFITS[capability].label}</strong>
                          <p>{PLAN_BENEFITS[capability].detail}</p>
                        </div>
                      </li>
                    ))}
                  </ul>
                  {!plan.capabilities.length && (
                    <p>No protection capabilities are currently included in this plan.</p>
                  )}
                </details>
                <Link
                  href="/register"
                  className={`btn ${plan.id === 'bastion_max' ? 'btn-primary' : ''}`}
                  aria-label={
                    plan.id === 'free'
                      ? 'Get started with Free'
                      : `Create a workspace to explore ${copy.name}`
                  }
                >
                  {plan.id === 'free' ? 'Get started for free' : 'Create a workspace'}
                  <ArrowRight size={14} aria-hidden="true" />
                </Link>
              </article>
            );
          })}
        </div>
        <noscript>
          <p className="section-note">
            Standard plan benefits are shown. Sign in to confirm your workspace&apos;s current
            protection.
          </p>
        </noscript>
        <p className="section-note plans-footnote">
          Build minutes reset each calendar month. License activations are shared across the
          organization. Storage allowances are separate from individual upload limits. Protection
          depends on the artifact type, eligible code and compatibility rules; an included
          capability is not applied to every build.
        </p>
      </div>
    </section>
  );
}
