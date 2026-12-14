import type { Metadata } from 'next';
import { ShieldCheck } from 'lucide-react';
import { CorporateShell, MarketingLink, SalesContact } from '@/components/corporate-shell';
import { protectFeatures } from '@/components/corporate-content';
import { LandingPlans } from '@/components/landing-plans';
import { publicPlanCatalog } from '@bastion/shared/plan-catalog';
import styles from '@/components/corporate.module.css';

export const metadata: Metadata = {
  title: 'Bastion Protect — Java Application Protection',
  description:
    'Protect and license commercial Java software with compatibility-aware obfuscation, eligible method virtualization, integrity checks and signed licensing.',
  alternates: { canonical: '/products/protect' },
  openGraph: {
    title: 'Bastion Protect',
    description: 'Java Application Protection',
    url: '/products/protect',
  },
};

export default function ProtectPage() {
  return (
    <CorporateShell>
      <section className={styles.container}>
        <div className={styles.productHero}>
          <span className={styles.eyebrow}>
            Bastion Protect <span className={styles.status}>Available</span>
          </span>
          <h1>
            Your Java software.
            <br />A stronger release.
          </h1>
          <p>
            Advanced application hardening, virtualization, and licensing for commercial Java
            software.
          </p>
          <div className={styles.actions}>
            <MarketingLink href="/register" primary>
              Get started with Protect
            </MarketingLink>
            <MarketingLink href="/login">Open Protect workspace</MarketingLink>
          </div>
          <p className={styles.heroNote}>
            Uses your existing Bastion account. Your projects, licenses and plan remain in the
            Protect workspace.
          </p>
        </div>
      </section>
      <section className={styles.band}>
        <div className={`${styles.container} ${styles.section}`}>
          <div className={styles.sectionHead}>
            <div>
              <span className={styles.eyebrow}>Application protection</span>
              <h2>
                Make the release harder
                <br />
                to reverse engineer or misuse.
              </h2>
            </div>
            <p>
              Apply reusable profiles, retain your original artifact and review what the protection
              pipeline actually applied. No client-side protection is absolute.
            </p>
          </div>
          <div className={styles.featureGrid}>
            {protectFeatures.map(([name, copy]) => (
              <article key={name}>
                <h3>{name}</h3>
                <p>{copy}</p>
              </article>
            ))}
          </div>
          <p className={styles.notice}>
            Available techniques depend on the artifact, selected profile and plan. Eligibility
            checks and validation can exclude transformations that would break compatibility.
          </p>
        </div>
      </section>
      <section className={`${styles.container} ${styles.section}`}>
        <div className={styles.sectionHead}>
          <div>
            <span className={styles.eyebrow}>Use cases</span>
            <h2>
              Built for the software
              <br />
              you distribute.
            </h2>
          </div>
          <ShieldCheck size={34} aria-hidden="true" />
        </div>
        <div className={styles.pillars}>
          <article>
            <h3>Commercial Java software</h3>
            <p>
              Protect proprietary JVM artifacts and keep mappings, validation and distribution
              decisions attached to a build.
            </p>
          </article>
          <article>
            <h3>Minecraft plugins</h3>
            <p>
              Use descriptor-aware compatibility analysis for Bukkit, Spigot and Paper plugins, with
              optional server startup validation.
            </p>
          </article>
          <article>
            <h3>Android release workflows</h3>
            <p>
              Use supported Gradle source builds or direct JAR/AAR processing. Precompiled APK/AAB
              rewriting is not a supported production pipeline.
            </p>
          </article>
        </div>
      </section>
      <section id="architecture" className={styles.band}>
        <div className={`${styles.container} ${styles.section}`}>
          <span className={styles.eyebrow}>Protection architecture</span>
          <h2>
            A build record from upload
            <br />
            to protected delivery.
          </h2>
          <div className={styles.architecture}>
            {[
              ['Upload', 'Submit an artifact to your organization’s project.'],
              ['Configure', 'Select a reusable protection profile.'],
              ['Protect', 'A dedicated worker applies eligible transformations.'],
              ['Validate', 'Review bytecode checks and compatibility warnings.'],
              ['Deliver', 'Download separate outputs, reports and private maps.'],
            ].map(([name, copy]) => (
              <div key={name}>
                <strong>{name}</strong>
                <p>{copy}</p>
              </div>
            ))}
          </div>
          <div className={styles.actions}>
            <MarketingLink href="/docs/protection-profiles">Protection profiles</MarketingLink>
            <MarketingLink href="/docs/security-report">Report documentation</MarketingLink>
          </div>
        </div>
      </section>
      <div className={styles.plans}>
        <LandingPlans initialPlans={publicPlanCatalog()} />
      </div>
      <section className={`${styles.container} ${styles.section} ${styles.faq}`}>
        <div>
          <span className={styles.eyebrow}>Protect FAQ</span>
          <h2>
            Before your
            <br />
            first build.
          </h2>
        </div>
        <div>
          {[
            [
              'Will my original artifact change?',
              'Protect creates separate outputs. Keep your original release and review the report and private mappings before distribution.',
            ],
            [
              'Is every method virtualized?',
              'No. Virtualization depends on method eligibility, runtime compatibility, plan capabilities and profile settings. The build report records applied coverage and limitations.',
            ],
            [
              'Does a successful load test prove all behavior works?',
              'No. Optional Paper load testing checks plugin startup in the configured server runtime. You still need application tests for the behavior your customers use.',
            ],
            [
              'How does licensing work?',
              'Signed licenses support configured activation limits, server binding, revocation and offline grace periods. Review the licensing documentation for integration and policy requirements.',
            ],
            [
              'What happens to my existing Bastion projects?',
              'Your existing workspace, APIs, projects, licenses and plan continue to serve Protect. Sentinel will use separate projects and entitlements.',
            ],
          ].map(([question, answer]) => (
            <details key={question}>
              <summary>{question}</summary>
              <p>{answer}</p>
            </details>
          ))}
        </div>
      </section>
      <section className={`${styles.container} ${styles.resources}`}>
        <div>
          <span className={styles.eyebrow}>Protect documentation</span>
          <h2>
            Ship with a repeatable
            <br />
            protection workflow.
          </h2>
        </div>
        <div className={styles.actions}>
          <MarketingLink href="/docs/quickstart" primary>
            Read the quickstart
          </MarketingLink>
          <MarketingLink href="/docs/licensing">Integrate licensing</MarketingLink>
        </div>
      </section>
      <SalesContact />
    </CorporateShell>
  );
}
