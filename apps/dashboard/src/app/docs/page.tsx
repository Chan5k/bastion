import Link from 'next/link';
import { BrandMark } from '@/components/brand';

const SECTIONS: Array<[string, string, string]> = [
  ['Bastion Sentinel', 'Product status, planned scope and analysis limitations.', '/docs/sentinel'],
  ['Quickstart', 'Protect your first plugin or jar in five steps.', '/docs/quickstart'],
  ['Creating a project', 'Projects, profiles and release settings.', '/docs/quickstart'],
  ['Protection profiles', 'Choose the right protection level.', '/docs/protection-profiles'],
  ['Building', 'Create, follow and download a release.', '/docs/quickstart'],
  ['Licensing', 'License types, activations and revocation.', '/docs/licensing'],
  ['SDK', 'Add licensing to a plugin, JVM app or Android app.', '/docs/sdk'],
  ['API', 'REST endpoints and auth.', '/docs/api'],
  ['CLI', 'Command line and CI usage.', '/docs/cli'],
  ['CI/CD', 'GitHub Action integration.', '/docs/cicd'],
  ['Security report', 'Read build coverage and findings.', '/docs/security-report'],
  ['Security', 'Platform security commitments.', '/docs/security'],
  ['Troubleshooting', 'Common build & license issues.', '/docs/troubleshooting'],
];

export default function DocsIndex() {
  return (
    <div className="public-docs-shell">
      <a className="skip-link" href="#documentation">Skip to documentation</a>
      <header className="public-docs-header">
        <Link href="/" className="landing-brand" aria-label="Bastion home">
          <BrandMark className="landing-brand-mark" priority />
          <span>Bastion</span>
        </Link>
        <Link href="/" className="btn">
          Back to platform
        </Link>
      </header>
      <main id="documentation" tabIndex={-1} className="mx-auto max-w-5xl px-6 py-16">
        <div className="docs-hero mb-10 max-w-2xl pl-5">
          <div className="docs-kicker">Release operations manual</div>
          <h1 className="mt-3 text-3xl font-semibold">Documentation</h1>
          <p className="mt-3 text-base text-muted">
            Protect, validate, license and ship a Minecraft plugin, JVM application or Android
            package.
          </p>
        </div>
        <div className="grid gap-px border border-border bg-border sm:grid-cols-2">
          {SECTIONS.map(([title, desc, href]) => (
            <Link
              key={title + desc}
              href={href}
              className="docs-index-card bg-[var(--surface)] p-5 transition-colors"
            >
              <div className="pr-8 font-heading text-lg font-semibold">{title}</div>
              <div className="mt-2 max-w-sm text-sm text-muted">{desc}</div>
            </Link>
          ))}
        </div>
      </main>
    </div>
  );
}
