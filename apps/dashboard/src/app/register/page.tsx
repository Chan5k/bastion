'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { api, ApiRequestError, setActiveOrg } from '@/lib/api';
import { BrandMark } from '@/components/brand';
import { ProductChoice, useProductChoice } from '@/components/product-choice';
import { workspacePath } from '@/lib/products';

export default function RegisterPage() {
  const router = useRouter();
  const [product, setProduct] = useProductChoice();
  const [form, setForm] = useState({ name: '', email: '', password: '', organizationName: '' });
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm({ ...form, [k]: e.target.value });

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await api<{ organizationId: string }>('/auth/register', {
        method: 'POST',
        json: form,
      });
      setActiveOrg(res.organizationId);
      router.push(workspacePath(product));
    } catch (err) {
      setError(err instanceof ApiRequestError ? err.body.message : 'Registration failed');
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
            <div className="auth-kicker">New release workspace</div>
            <h1>
              {product === 'sentinel'
                ? 'Understand the code you depend on.'
                : 'Build the release trail from day one.'}
            </h1>
            <p>
              Keep protection profiles, validation results, private maps and distribution controls
              in one inspectable system.
            </p>
          </div>
          <div className="auth-readout">
            <i /> Original artifacts stay intact
          </div>
        </section>
        <section className="auth-panel">
          <div>
            <div className="auth-kicker">Workspace registration</div>
            <h2 className="mt-3">Create your account.</h2>
            <p className="mt-2 text-sm text-muted">
              {product === 'sentinel'
                ? 'Start assessing Java source projects and compiled JARs.'
                : 'Start protecting JVM and Android releases.'}
            </p>
            <form onSubmit={submit} className="mt-7 space-y-4">
              <ProductChoice value={product} onChange={setProduct} />
              {(
                [
                  ['name', 'Your name', 'text'],
                  ['organizationName', 'Organization name', 'text'],
                  ['email', 'Work email', 'email'],
                  ['password', 'Password (min 10 chars)', 'password'],
                ] as const
              ).map(([key, label, type]) => (
                <div key={key}>
                  <label className="mb-1 block text-xs text-muted" htmlFor={`register-${key}`}>
                    {label}
                  </label>
                  <input
                    className="input"
                    id={`register-${key}`}
                    autoComplete={
                      key === 'password'
                        ? 'new-password'
                        : key === 'email'
                          ? 'email'
                          : key === 'name'
                            ? 'name'
                            : 'organization'
                    }
                    type={type}
                    value={form[key]}
                    onChange={set(key)}
                    required
                  />
                </div>
              ))}
              {error && (
                <div role="alert" className="error-state text-sm text-[var(--danger)]">
                  {error}
                </div>
              )}
              <button className="btn btn-primary w-full justify-center" disabled={loading}>
                {loading ? 'Creating…' : 'Create account'}
              </button>
            </form>
            <p className="mt-5 text-sm text-muted">
              Already have an account?{' '}
              <Link href={`/login?product=${product}`} className="text-accent hover:underline">
                Sign in
              </Link>
            </p>
          </div>
        </section>
      </div>
    </div>
  );
}
