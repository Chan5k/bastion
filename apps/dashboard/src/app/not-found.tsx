import Link from 'next/link';
import { BrandLockup } from '@/components/brand';

export default function NotFound() {
  return (
    <main className="exception-page">
      <div className="card exception-panel">
        <Link href="/" aria-label="Bastion home">
          <BrandLockup />
        </Link>
        <p className="exception-code">404</p>
        <h1>Page not found</h1>
        <p className="text-muted">Check the address or choose where to go next.</p>
        <div className="flex flex-wrap gap-2">
          <Link className="btn btn-primary" href="/">
            Bastion home
          </Link>
          <Link className="btn" href="/docs">
            Documentation
          </Link>
        </div>
      </div>
    </main>
  );
}
