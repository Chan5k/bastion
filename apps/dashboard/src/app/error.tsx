'use client';

import Link from 'next/link';
import { BrandLockup } from '@/components/brand';

export default function ErrorPage({ reset }: { reset: () => void }) {
  return (
    <main className="exception-page">
      <div className="card exception-panel">
        <Link href="/" aria-label="Bastion home">
          <BrandLockup />
        </Link>
        <h1>This page couldn’t load</h1>
        <p className="text-muted">Try opening this page again.</p>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn btn-primary" onClick={reset}>
            Try again
          </button>
          <Link className="btn" href="/">
            Bastion home
          </Link>
        </div>
      </div>
    </main>
  );
}
