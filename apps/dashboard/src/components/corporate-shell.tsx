import Link from 'next/link';
import { ArrowRight } from 'lucide-react';
import { BrandLockup } from './brand';
import { MarketingNav } from './marketing-nav';
import styles from './corporate.module.css';

export function CorporateShell({ children }: { children: React.ReactNode }) {
  return (
    <div className={styles.shell} data-theme="dark">
      <a href="#main" className={styles.skip}>
        Skip to content
      </a>
      <MarketingNav />
      <main id="main" tabIndex={-1}>
        {children}
      </main>
      <footer className={styles.footer}>
        <div className={styles.container}>
          <div className={styles.footerTop}>
            <div>
              <Link href="/" aria-label="Bastion home">
                <BrandLockup />
              </Link>
              <p>
                Secure the Code.
                <br />
                Protect the Application.
              </p>
            </div>
            <nav aria-label="Products">
              <strong>Products</strong>
              <Link href="/products/protect">Bastion Protect</Link>
              <Link href="/products/sentinel">Bastion Sentinel · Beta</Link>
              <Link href="/products/protect#pricing">Protect plans</Link>
            </nav>
            <nav aria-label="Resources">
              <strong>Resources</strong>
              <Link href="/docs">Documentation</Link>
              <Link href="/docs/cli">CLI &amp; integrations</Link>
              <Link href="/docs/security">Security approach</Link>
            </nav>
            <nav aria-label="Company">
              <strong>Company</strong>
              <Link href="/#company">Our mission</Link>
              <Link href="/#contact">Contact sales</Link>
              <Link href="/login">Sign in</Link>
            </nav>
          </div>
          <div className={styles.footerBottom}>
            <span>© {new Date().getFullYear()} Bastion</span>
            <span>Application Security and Cybersecurity</span>
          </div>
        </div>
      </footer>
    </div>
  );
}

export function MarketingLink({
  href,
  children,
  primary = false,
}: {
  href: string;
  children: React.ReactNode;
  primary?: boolean;
}) {
  return (
    <Link href={href} className={`${styles.button} ${primary ? styles.primary : ''}`}>
      {children}
      <ArrowRight size={16} aria-hidden="true" />
    </Link>
  );
}

export function SalesContact() {
  // Never invent an inbox or pretend a request was submitted. Server-side configuration only.
  const candidate = process.env.BASTION_SALES_EMAIL?.trim();
  const email =
    candidate &&
    /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/.test(candidate)
      ? candidate
      : null;
  return (
    <section id="contact" className={`${styles.container} ${styles.contact}`}>
      <div>
        <span className={styles.eyebrow}>Talk through your requirements</span>
        <h2>
          Security starts with
          <br />
          understanding your software.
        </h2>
        <p>
          Discuss Java application protection, commercial licensing, or the Sentinel analysis
          platform.
        </p>
      </div>
      <div className={styles.contactAction}>
        {email ? (
          <>
            <a
              className={`${styles.button} ${styles.primary}`}
              href={`mailto:${encodeURIComponent(email)}?subject=Bastion%20sales%20enquiry`}
            >
              Contact sales
              <ArrowRight size={16} aria-hidden="true" />
            </a>
            <p>Opens your email application.</p>
          </>
        ) : (
          <>
            <MarketingLink href="/products/protect#pricing">Review Protect plans</MarketingLink>
            <p>
              Sales enquiries are not open yet. Protect plans and documentation are available below.
            </p>
            <Link className={styles.textLink} href="/docs">
              Read the documentation <ArrowRight size={14} aria-hidden="true" />
            </Link>
          </>
        )}
      </div>
    </section>
  );
}
