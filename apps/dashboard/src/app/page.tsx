import type { Metadata } from 'next';
import Link from 'next/link';
import {
  ArrowRight,
  ShieldCheck,
  ScanLine,
  Check,
  FileCode2,
  Package,
  GitBranch,
  Terminal,
  LockKeyhole,
  Fingerprint,
  BookOpen,
  Network,
} from 'lucide-react';
import { CorporateShell, MarketingLink, SalesContact } from '@/components/corporate-shell';
import { mission, protectFeatures, sentinelFeatures } from '@/components/corporate-content';
import styles from '@/components/corporate.module.css';

export const metadata: Metadata = {
  title: 'Bastion — Secure the Code. Protect the Application.',
  description:
    'Java application protection and evidence-backed security analysis. Meet Bastion Protect and Bastion Sentinel beta.',
  alternates: { canonical: '/' },
};

export default function Landing() {
  return (
    <CorporateShell>
      <section className={`${styles.container} ${styles.hero}`}>
        <div className={styles.heroCopy}>
          <span className={styles.eyebrow}>Bastion / Application security</span>
          <h1>
            Security Intelligence
            <br />
            for Modern
            <br />
            <span>Software.</span>
          </h1>
          <p>
            Discover vulnerabilities, protect proprietary code, and secure the applications your
            business depends on.
          </p>
          <div className={styles.actions}>
            <MarketingLink href="#products" primary>
              Explore products
            </MarketingLink>
            <MarketingLink href="#contact">Contact sales</MarketingLink>
          </div>
          <p className={styles.heroNote}>Secure the Code. Protect the Application.</p>
        </div>
        <div
          className={styles.blueprint}
          aria-label="Product architecture: Java source and compiled artifacts, with Sentinel analysis in beta and Protect hardening available"
        >
          <div className={styles.blueprintHeader}>
            <GitBranch size={15} aria-hidden="true" />
            <span>Two products. One security lifecycle.</span>
          </div>
          <div className={styles.artifactRow}>
            <div>
              <FileCode2 size={24} aria-hidden="true" />
              <strong>Java source</strong>
              <span>Project archives</span>
            </div>
            <div>
              <Package size={24} aria-hidden="true" />
              <strong>Compiled code</strong>
              <span>JARs &amp; plugins</span>
            </div>
          </div>
          <div className={styles.connector} aria-hidden="true">
            <span />↓<span />
          </div>
          <div className={styles.diagramProduct}>
            <ScanLine size={22} aria-hidden="true" />
            <div>
              <strong>Bastion Sentinel</strong>
              <span>Find &amp; understand vulnerabilities</span>
            </div>
            <small>Beta</small>
          </div>
          <div className={styles.connector} aria-hidden="true">
            ↓
          </div>
          <div className={`${styles.diagramProduct} ${styles.diagramProtect}`}>
            <ShieldCheck size={22} aria-hidden="true" />
            <div>
              <strong>Bastion Protect</strong>
              <span>Harden &amp; license Java releases</span>
            </div>
            <small>Available</small>
          </div>
          <div className={styles.blueprintFooter}>
            Architecture illustration · Products work independently
          </div>
        </div>
      </section>

      <section id="products" className={`${styles.container} ${styles.section}`}>
        <div className={styles.sectionHead}>
          <div>
            <span className={styles.eyebrow}>The Bastion portfolio</span>
            <h2>
              Know your risk.
              <br />
              Protect your work.
            </h2>
          </div>
          <p>
            Two focused products for the software you build, ship and maintain. Choose the
            capability your team needs.
          </p>
        </div>
        <div className={styles.productGrid}>
          <article className={`${styles.productCard} ${styles.protectCard}`}>
            <div className={styles.productTop}>
              <ShieldCheck size={29} strokeWidth={1.5} aria-hidden="true" />
              <span className={styles.status}>Available</span>
            </div>
            <span className={styles.eyebrow}>Java Application Protection</span>
            <h3>Bastion Protect</h3>
            <p>
              Advanced application hardening, virtualization, and licensing for commercial Java
              software.
            </p>
            <ul>
              {protectFeatures.map(([feature]) => (
                <li key={feature}>
                  <Check size={14} aria-hidden="true" />
                  {feature}
                </li>
              ))}
            </ul>
            <p className={styles.finePrint}>
              Capabilities depend on your plan, profile and artifact compatibility.
            </p>
            <MarketingLink href="/products/protect" primary>
              Explore Bastion Protect
            </MarketingLink>
          </article>
          <article className={`${styles.productCard} ${styles.sentinelCard}`}>
            <div className={styles.productTop}>
              <ScanLine size={29} strokeWidth={1.5} aria-hidden="true" />
              <span className={`${styles.status} ${styles.planned}`}>Beta</span>
            </div>
            <span className={styles.eyebrow}>AI-Powered Vulnerability Intelligence</span>
            <h3>Bastion Sentinel</h3>
            <p>
              AI-assisted vulnerability discovery and security intelligence for Java applications
              and compiled JAR files.
            </p>
            <span className={styles.listCaption}>Beta capabilities</span>
            <ul>
              {sentinelFeatures.map(([feature]) => (
                <li key={feature}>
                  <span className={styles.plannedMark} aria-hidden="true" />
                  {feature}
                </li>
              ))}
            </ul>
            <p className={styles.finePrint}>
              Java source and JAR scanning are in beta. Hosted AI requires configuration and
              consent.
            </p>
            <MarketingLink href="/products/sentinel">Explore Bastion Sentinel</MarketingLink>
          </article>
        </div>
      </section>

      <section id="solutions" className={styles.band}>
        <div className={`${styles.container} ${styles.section}`}>
          <div className={styles.sectionHead}>
            <div>
              <span className={styles.eyebrow}>Application security lifecycle</span>
              <h2>
                From the code you inherit
                <br />
                to the release you own.
              </h2>
            </div>
            <p>
              Assess software, make informed fixes, then apply protection and distribution controls.
              Each step has a different job.
            </p>
          </div>
          <ol className={styles.lifecycle}>
            {[
              [
                'Understand',
                'Identify potential weaknesses in source, bytecode and dependencies.',
                'Sentinel · Beta',
              ],
              [
                'Remediate',
                'Review evidence, fix the cause and validate the change.',
                'Sentinel guidance · Beta',
              ],
              ['Protect', 'Apply compatibility-aware protection to eligible Java code.', 'Protect'],
              [
                'Distribute',
                'Enforce licensing and inspect your protected build record.',
                'Protect',
              ],
            ].map(([name, copy, product], index) => (
              <li key={name}>
                <span className={styles.stepNumber}>0{index + 1}</span>
                <h3>{name}</h3>
                <p>{copy}</p>
                <small>{product}</small>
              </li>
            ))}
          </ol>
          <div className={styles.comparison} aria-label="Product comparison">
            <div>
              <span className={styles.eyebrow}>Choose your starting point</span>
              <h3>
                Different tasks.
                <br />
                Connected purpose.
              </h3>
            </div>
            <div>
              <strong>Bastion Protect</strong>
              <p>
                For developers distributing proprietary Java applications and Minecraft plugins.
              </p>
              <span>Produces protected artifacts, validation reports and licensing controls.</span>
              <Link href="/products/protect" className={styles.textLink}>
                Explore protection <ArrowRight size={14} aria-hidden="true" />
              </Link>
            </div>
            <div>
              <strong>
                Bastion Sentinel <small>Beta</small>
              </strong>
              <p>For teams assessing Java source, third-party libraries and compiled plugins.</p>
              <span>
                Reports include: findings, code evidence, dependency intelligence and remediation
                guidance.
              </span>
              <Link href="/products/sentinel" className={styles.textLink}>
                Explore Sentinel <ArrowRight size={14} aria-hidden="true" />
              </Link>
            </div>
          </div>
        </div>
      </section>

      <section id="technology" className={`${styles.container} ${styles.section}`}>
        <div className={styles.sectionHead}>
          <div>
            <span className={styles.eyebrow}>Technical differentiation</span>
            <h2>
              Respect the runtime.
              <br />
              Show the evidence.
            </h2>
          </div>
          <p>
            Protection has to preserve behavior. Security analysis has to explain its conclusions.
            Our products are built around those obligations.
          </p>
        </div>
        <div className={styles.pillars}>
          <article>
            <Network size={25} aria-hidden="true" />
            <h3>Built around Java</h3>
            <p>
              Protect understands JVM artifacts and Minecraft plugin boundaries. Sentinel is being
              developed for Java source and bytecode analysis.
            </p>
          </article>
          <article>
            <Fingerprint size={25} aria-hidden="true" />
            <h3>Inspectable protection</h3>
            <p>
              Protect reports applied transformations, coverage, compatibility warnings and
              validation outcomes for the artifact that shipped.
            </p>
          </article>
          <article>
            <ScanLine size={25} aria-hidden="true" />
            <h3>Evidence before conclusions</h3>
            <p>
              Sentinel connects conservative deterministic findings to code locations. Optional
              hosted AI assists investigations, with uncertainty made explicit.
            </p>
            <small>Sentinel · Beta</small>
          </article>
        </div>
        <div className={styles.developer}>
          <div>
            <span className={styles.eyebrow}>Developer integrations</span>
            <h3>Part of your release process.</h3>
            <p>
              Use Protect from your terminal, REST client or GitHub Actions workflow. Reuse project
              profiles and inspect the resulting build record.
            </p>
            <div className={styles.actions}>
              <MarketingLink href="/docs/cli">CLI documentation</MarketingLink>
              <Link href="/docs/api" className={styles.textLink}>
                API reference <ArrowRight size={14} aria-hidden="true" />
              </Link>
            </div>
          </div>
          <div className={styles.terminal}>
            <div>
              <Terminal size={15} aria-hidden="true" />
              <span>Protect / CLI usage</span>
            </div>
            <pre>
              <code>{`bastion protect plugin.jar \\\n  --project <project-id> \\\n  --output jar \\\n  --out protected`}</code>
            </pre>
            <p>
              Requires a configured API key and project.
              <br />
              Sentinel API access uses explicit product scopes.
            </p>
            <Link href="/docs/cicd" className={styles.textLink}>
              Connect your CI pipeline <ArrowRight size={14} aria-hidden="true" />
            </Link>
          </div>
        </div>
      </section>

      <section id="security" className={styles.band}>
        <div className={`${styles.container} ${styles.section} ${styles.security}`}>
          <div>
            <LockKeyhole size={30} strokeWidth={1.5} aria-hidden="true" />
            <span className={styles.eyebrow}>Enterprise security approach</span>
            <h2>
              Confidential code.
              <br />
              Clear boundaries.
            </h2>
            <p>
              Security controls should be specific and inspectable. Review how access, storage and
              processing are handled before you upload your software.
            </p>
            <MarketingLink href="/docs/security">Read our security documentation</MarketingLink>
          </div>
          <div className={styles.securityList}>
            {[
              [
                'Organization-scoped access',
                'Server-side membership checks, roles and scoped API keys govern access to Protect projects and artifacts.',
              ],
              [
                'Private artifact delivery',
                'Private object storage and short-lived signed download URLs restrict access to release artifacts.',
              ],
              [
                'Controlled processing',
                'Protect uses separate build workspaces. Optional runtime testing requires explicit configuration.',
              ],
              [
                'Transparent limitations',
                'Protection is not absolute. Sentinel is a conservative beta; no general detection rates or certifications are claimed.',
              ],
            ].map(([title, copy]) => (
              <article key={title}>
                <h3>{title}</h3>
                <p>{copy}</p>
              </article>
            ))}
          </div>
        </div>
      </section>

      <section id="company" className={`${styles.container} ${styles.section} ${styles.company}`}>
        <div>
          <span className={styles.eyebrow}>One company. A focused mission.</span>
          <h2>
            Software deserves
            <br />a stronger foundation.
          </h2>
        </div>
        <div>
          <p className={styles.mission}>{mission}</p>
          <p>
            Bastion brings application protection and vulnerability intelligence under one company,
            with a focused product for each responsibility.
          </p>
          <span className={styles.eyebrow}>Secure the Code. Protect the Application.</span>
        </div>
      </section>
      <section
        className={`${styles.container} ${styles.resources}`}
        aria-labelledby="resources-title"
      >
        <div>
          <BookOpen size={24} aria-hidden="true" />
          <h2 id="resources-title">
            Built for developers.
            <br />
            Documented for decisions.
          </h2>
        </div>
        <nav aria-label="Documentation and resources">
          <Link href="/docs/quickstart">
            Protect quickstart
            <ArrowRight size={16} aria-hidden="true" />
          </Link>
          <Link href="/docs/security-report">
            Understand a protection report
            <ArrowRight size={16} aria-hidden="true" />
          </Link>
          <Link href="/products/sentinel#roadmap">
            Sentinel scope &amp; limitations
            <ArrowRight size={16} aria-hidden="true" />
          </Link>
        </nav>
      </section>
      <SalesContact />
      <nav className={styles.legacyLinks} aria-label="Protect resources">
        <Link id="pricing" href="/products/protect#pricing">
          Protect plans
        </Link>
        <Link id="platform" href="/products/protect">
          Protection platform
        </Link>
        <Link id="workflow" href="/products/protect#architecture">
          Build workflow
        </Link>
        <Link id="licensing" href="/docs/licensing">
          Licensing
        </Link>
        <Link id="changelog" href="/docs">
          Release documentation
        </Link>
      </nav>
    </CorporateShell>
  );
}
