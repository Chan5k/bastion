import type { Metadata } from 'next';
import { CorporateShell, MarketingLink, SalesContact } from '@/components/corporate-shell';
import { sentinelFeatures } from '@/components/corporate-content';
import styles from '@/components/corporate.module.css';
export const metadata: Metadata = {
  title: 'Bastion Sentinel — Java Vulnerability Intelligence · Beta',
  description:
    'Evidence-backed static analysis for Java source ZIPs, compiled JARs and Minecraft plugins, with optional hosted Gemini investigations.',
  alternates: { canonical: '/products/sentinel' },
  openGraph: {
    title: 'Bastion Sentinel · Beta',
    description: 'Java source and JAR security intelligence',
    url: '/products/sentinel',
  },
};
export default function SentinelProduct() {
  return (
    <CorporateShell>
      <div className={styles.sentinelIdentity}>
        <section className={styles.container}>
          <div className={styles.productHero}>
            <span className={styles.eyebrow}>
              Bastion Sentinel <span className={styles.status}>Beta</span>
            </span>
            <h1>
              Understand the risk
              <br />
              inside your Java software.
            </h1>
            <p>
              Evidence-backed security analysis for Java source projects, compiled JAR files and
              Minecraft plugins.
            </p>
            <div className={styles.actions}>
              <MarketingLink href="/register?product=sentinel" primary>
                Get started with Sentinel
              </MarketingLink>
              <MarketingLink href="/login?product=sentinel">Open Sentinel workspace</MarketingLink>
            </div>
            <p className={styles.heroNote}>
              One Bastion account. Independent projects, scan limits and billing. Availability
              depends on deployment configuration; hosted AI requires a supporting plan and
              processing consent.
            </p>
          </div>
        </section>
        <section id="roadmap" className={styles.band}>
          <div className={`${styles.container} ${styles.section}`}>
            <div className={styles.sectionHead}>
              <div>
                <span className={styles.eyebrow}>Security analysis with context</span>
                <h2>
                  Source, bytecode
                  <br />
                  and dependencies.
                </h2>
              </div>
              <p>
                A conservative Java scanner with explicit evidence and coverage limits. Review
                candidates in context; a completed scan is not a guarantee of security.
              </p>
            </div>
            <div className={styles.featureGrid}>
              {sentinelFeatures.map(([name, description]) => (
                <article key={name}>
                  <h3>
                    {name}{' '}
                    <span className={styles.status}>
                      {name === 'AI-assisted investigations' ? 'Optional' : 'Beta'}
                    </span>
                  </h3>
                  <p>{description}</p>
                </article>
              ))}
            </div>
          </div>
        </section>
        <section className={`${styles.container} ${styles.section}`}>
          <div className={styles.sectionHead}>
            <div>
              <span className={styles.eyebrow}>Use the artifact you have</span>
              <h2>
                Original source
                <br />
                is not always available.
              </h2>
            </div>
          </div>
          <div className={styles.pillars}>
            <article>
              <h3>Java source ZIPs</h3>
              <p>
                Parse Java syntax trees, follow local input provenance and inspect candidate
                injection, cryptographic and configuration weaknesses.
              </p>
            </article>
            <article>
              <h3>Compiled JARs</h3>
              <p>
                Inspect original bytecode, method descriptors, invocations, control-flow edges and
                handlers. Standard, executable, Spring Boot and bounded nested JARs are recognized.
              </p>
            </article>
            <article>
              <h3>Minecraft plugins</h3>
              <p>
                Read Bukkit, Spigot and Paper metadata alongside command-handler evidence. Missing
                YAML permissions alone are not vulnerabilities.
              </p>
            </article>
          </div>
        </section>
        <section className={styles.band}>
          <div className={`${styles.container} ${styles.section}`}>
            <span className={styles.eyebrow}>Read-only analysis architecture</span>
            <h2>
              Evidence first.
              <br />
              AI assistance in context.
            </h2>
            <div className={styles.architecture}>
              {[
                ['Validate', 'Bound archives, inflation, paths, entry counts and nested depth.'],
                [
                  'Inspect',
                  'Parse Java syntax and ASM bytecode without running customer applications.',
                ],
                [
                  'Correlate',
                  'Retain source/sink evidence, recorded call edges and exact dependency metadata.',
                ],
                ['Investigate', 'Optionally send minimized, authorized context to hosted Gemini.'],
                [
                  'Report',
                  'Explore findings and original instruction locations; export JSON or SARIF.',
                ],
              ].map(([name, copy]) => (
                <div key={name}>
                  <strong>{name}</strong>
                  <p>{copy}</p>
                </div>
              ))}
            </div>
            <p className={styles.notice}>
              <strong>Coverage is explicit.</strong>Intraprocedural analysis can miss flows across
              methods and frameworks. Reflection, dynamic loading, missing metadata and obfuscation
              reduce coverage. Findings separate severity, confidence and verification; AI never
              independently confirms a vulnerability.
            </p>
          </div>
        </section>
        <section className={`${styles.container} ${styles.section}`}>
          <span className={styles.eyebrow}>Product-specific plans</span>
          <h2>
            Scan limits that stay
            <br />
            separate from protection.
          </h2>
          <div className={styles.pillars}>
            {[
              ['Developer', 'Limited projects and scans with deterministic reports.'],
              ['Professional', 'Higher configurable limits and optional hosted AI.'],
              [
                'Enterprise',
                'Organization-scale configurable usage; contractual support is arranged separately.',
              ],
            ].map(([name, copy]) => (
              <article key={name}>
                <h3>Sentinel {name}</h3>
                <p>{copy}</p>
              </article>
            ))}
          </div>
          <div className={styles.actions}>
            <MarketingLink href="/sentinel/billing">Review your Sentinel entitlement</MarketingLink>
            <MarketingLink href="/#contact">Discuss requirements</MarketingLink>
          </div>
          <p className={styles.finePrint}>
            Final prices are not hardcoded. Checkout is available only when the deployment's payment
            provider and price IDs are configured. Protect credits do not fund Sentinel scans.
          </p>
        </section>
        <section className={`${styles.container} ${styles.section} ${styles.faq}`}>
          <div>
            <span className={styles.eyebrow}>Sentinel FAQ</span>
            <h2>
              Clear scope.
              <br />
              Honest expectations.
            </h2>
          </div>
          <div>
            {[
              [
                'Does Sentinel need original source?',
                'No. Direct JAR scanning inspects original bytecode. Source ZIPs use syntax-tree analysis. Decompiled pseudocode is not generated or presented as original source.',
              ],
              [
                'Does a scan run my plugin or build scripts?',
                'No. Static scanning does not execute uploaded classes, plugin entrypoints, static initializers, Gradle or annotation processors. Production parser isolation is separate from the application worker.',
              ],
              [
                'Can it analyze every JAR completely?',
                'No. Corrupt, encrypted, unsupported or heavily obfuscated artifacts may fail or produce partial reports. Viewer and analysis resource limits are explicit.',
              ],
              [
                'Will missing command permissions always be reported?',
                'No. Programmatic authorization may exist. Command findings require code context; a missing plugin.yml permission alone is insufficient evidence.',
              ],
              [
                'Is customer code sent to AI automatically?',
                'No. Hosted AI is off by default. A configured paid processing arrangement, a supporting plan and organization consent are required. Only bounded, redacted finding context is selected.',
              ],
              [
                'Are there published detection-rate guarantees?',
                'No. Reproducible benchmark samples expose current misses and false positives; they are not general product-wide detection rates. Findings require review.',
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
            <span className={styles.eyebrow}>Sentinel documentation</span>
            <h2>
              Understand coverage
              <br />
              before drawing conclusions.
            </h2>
          </div>
          <div className={styles.actions}>
            <MarketingLink href="/docs/sentinel" primary>
              Read the scanning guide
            </MarketingLink>
            <MarketingLink href="/sentinel/new">Start a scan</MarketingLink>
          </div>
        </section>
        <SalesContact />
      </div>
    </CorporateShell>
  );
}
