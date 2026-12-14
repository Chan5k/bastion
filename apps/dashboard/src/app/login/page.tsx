'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { api, ApiRequestError, setActiveOrg } from '@/lib/api';
import { BrandMark } from '@/components/brand';
import { ProductChoice, useProductChoice } from '@/components/product-choice';
import { workspacePath } from '@/lib/products';

export default function LoginPage() {
  const router = useRouter();
  const [product, setProduct] = useProductChoice();
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [email, setEmail] = useState('owner@bastion.dev');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const response = await api<{ mfaRequired?: boolean }>('/auth/login', {
        method: 'POST',
        json: { email, password, ...(mfaCode ? { mfaCode } : {}) },
      });
      if (response.mfaRequired) {
        setMfaRequired(true);
        return;
      }
      const me = await api<{ organizations: { id: string }[] }>('/auth/me');
      if (me.organizations[0]) setActiveOrg(me.organizations[0].id);
      router.push(workspacePath(product));
    } catch (err) {
      setError(err instanceof ApiRequestError ? err.body.message : 'Sign in failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-shell relative flex items-center justify-center">
      <div className="grid-backdrop pointer-events-none absolute inset-0" />
      <div className="auth-layout">
        <section className="auth-intro">
          <Link href="/" className="landing-brand" aria-label="Bastion home">
            <BrandMark className="landing-brand-mark" priority />
            <span>Bastion</span>
          </Link>
          <div>
            <div className="auth-kicker">Secure workspace access</div>
            <h1>
              {product === 'sentinel'
                ? 'Return to security intelligence.'
                : 'Return to release control.'}
            </h1>
            <p>
              {product === 'sentinel'
                ? 'Review Java security findings, bytecode evidence and dependency intelligence.'
                : 'Review protected artifacts, validation evidence, licenses and every decision attached to the build.'}
            </p>
          </div>
          <div className="auth-readout">
            <i /> Encrypted session boundary
          </div>
        </section>
        <section className="auth-panel">
          <div>
            <div className="auth-kicker">Operator sign in</div>
            <h2 className="mt-3">Welcome back.</h2>
            <p className="mt-2 text-sm text-muted">Use your Bastion account to continue.</p>
            <form onSubmit={submit} className="mt-7 space-y-4">
              <ProductChoice value={product} onChange={setProduct} />
              <div>
                <label className="mb-1 block text-xs text-muted" htmlFor="login-email">
                  Email
                </label>
                <input
                  className="input"
                  id="login-email"
                  autoComplete="email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-muted" htmlFor="login-password">
                  Password
                </label>
                <input
                  className="input"
                  id="login-password"
                  autoComplete="current-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </div>
              {mfaRequired && (
                <div>
                  <label htmlFor="login-mfa" className="mb-1 block text-xs text-muted">
                    Authenticator or recovery code
                  </label>
                  <input
                    id="login-mfa"
                    className="input"
                    autoComplete="one-time-code"
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    required
                    minLength={6}
                    maxLength={64}
                  />
                </div>
              )}
              {error && (
                <div role="alert" className="error-state text-sm text-[var(--danger)]">
                  {error}
                </div>
              )}
              <button className="btn btn-primary w-full justify-center" disabled={loading}>
                {loading ? 'Signing in…' : 'Sign in'}
              </button>
            </form>
            <p className="mt-5 text-sm text-muted">
              No account?{' '}
              <Link href={`/register?product=${product}`} className="text-accent hover:underline">
                Create one
              </Link>
            </p>
          </div>
        </section>
      </div>
    </div>
  );
}
