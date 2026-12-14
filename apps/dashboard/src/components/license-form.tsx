'use client';

import { cloneElement, useId, useState, type ReactElement } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { api } from '@/lib/api';
import { Dialog } from './ui';
import type { License } from './license-types';

function Field({
  label,
  children,
  hint,
}: {
  label: string;
  children: ReactElement<{ id?: string }>;
  hint?: string;
}) {
  const id = useId();
  return (
    <div className="license-field">
      <label htmlFor={id}>{label}</label>
      {cloneElement(children, { id })}
      {hint && <p>{hint}</p>}
    </div>
  );
}

export function LicenseForm({
  license,
  projectId,
  defaultProduct = '',
  onClose,
  onSaved,
}: {
  license?: License;
  projectId?: string;
  defaultProduct?: string;
  onClose: () => void;
  onSaved: () => void | Promise<void>;
}) {
  const [name, setName] = useState(license?.name ?? '');
  const [customer, setCustomer] = useState(license?.customer_name ?? '');
  const [type, setType] = useState(license?.type ?? 'subscription');
  const [product, setProduct] = useState(license?.product ?? defaultProduct);
  const [tier, setTier] = useState(license?.tier ?? 'pro');
  const [expiry, setExpiry] = useState(license?.expires_at?.slice(0, 10) ?? '');
  const [neverExpires, setNeverExpires] = useState(license ? !license.expires_at : false);
  const [servers, setServers] = useState(String(license?.max_activations ?? 1));
  const [unlimitedServers, setUnlimitedServers] = useState(
    license ? license.max_activations == null : false,
  );
  const [devices, setDevices] = useState(String(license?.max_devices ?? 1));
  const [unlimitedDevices, setUnlimitedDevices] = useState(license?.max_devices == null);
  const [versions, setVersions] = useState(license?.allowed_versions ?? '');
  const [grace, setGrace] = useState(String((license?.grace_period_seconds ?? 259200) / 3600));
  const [bindings, setBindings] = useState(license?.server_binding ?? []);
  const [notes, setNotes] = useState(license?.notes ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const tiers = [
    ...new Set([
      ...(license ? [license.tier] : []),
      'free',
      'developer',
      'pro',
      'team',
      'enterprise',
    ]),
  ];
  const updateBinding = (
    index: number,
    key: 'domain' | 'fingerprint' | 'ipPrefix',
    value: string,
  ) =>
    setBindings((old) =>
      old.map((binding, i) => (i === index ? { ...binding, [key]: value } : binding)),
    );

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const json = {
        name: name.trim(),
        customerName: customer.trim(),
        tier,
        expiresAt: neverExpires
          ? null
          : license?.expires_at && expiry === license.expires_at.slice(0, 10)
            ? license.expires_at
            : new Date(expiry + 'T00:00:00Z').toISOString(),
        maxActivations: unlimitedServers ? null : Number(servers),
        maxDevices: unlimitedDevices ? null : Number(devices),
        allowedVersions: versions.trim() || null,
        gracePeriodSeconds: Math.round(Number(grace) * 3600),
        notes: notes.trim(),
        serverBinding: bindings
          .map((binding) =>
            Object.fromEntries(
              Object.entries(binding)
                .map(([key, value]) => [key, value?.trim()])
                .filter(([, value]) => value),
            ),
          )
          .filter((binding) => Object.keys(binding).length),
        ...(!license ? { type, product: product.trim() } : {}),
      };
      await api(license ? `/licenses/${license.id}` : `/projects/${projectId}/licenses`, {
        method: license ? 'PATCH' : 'POST',
        json,
      });
      await onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The license could not be saved.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open
      title={license ? 'Edit license' : 'Issue license'}
      onClose={() => {
        if (!busy) onClose();
      }}
      className="license-form-dialog"
    >
      <p className="license-form-intro">
        {license
          ? 'Update access limits, expiry and customer details.'
          : 'Issue a signed license for this project.'}
      </p>
      <form onSubmit={submit} className="license-form">
        <fieldset disabled={busy}>
          <div className="license-form-grid">
            <Field label="License label">
              <input
                className="input"
                value={name}
                maxLength={120}
                onChange={(e) => setName(e.target.value)}
                placeholder="Production license"
              />
            </Field>
            <Field label="Customer">
              <input
                className="input"
                value={customer}
                maxLength={120}
                onChange={(e) => setCustomer(e.target.value)}
                placeholder="Customer or studio"
              />
            </Field>
            {!license && (
              <>
                <Field label="License type">
                  <select
                    className="input"
                    value={type}
                    onChange={(e) => {
                      setType(e.target.value);
                      if (e.target.value === 'lifetime') setNeverExpires(true);
                    }}
                  >
                    {[
                      'per_server',
                      'subscription',
                      'lifetime',
                      'trial',
                      'per_device',
                      'per_user',
                      'time_limited',
                      'activation_limited',
                    ].map((item) => (
                      <option key={item} value={item}>
                        {item.replaceAll('_', ' ')}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="Product">
                  <input
                    required
                    className="input"
                    value={product}
                    onChange={(e) => setProduct(e.target.value)}
                  />
                </Field>
              </>
            )}
            <Field label="Tier">
              <select className="input" value={tier} onChange={(e) => setTier(e.target.value)}>
                {tiers.map((item) => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
              </select>
            </Field>
            <Field
              label="Allowed versions"
              hint="Exact version or trailing wildcard. Leave blank to allow every version."
            >
              <input
                className="input"
                value={versions}
                maxLength={120}
                onChange={(e) => setVersions(e.target.value)}
                placeholder="2.* or 2.0.0"
              />
            </Field>
          </div>
          <div className="license-form-section">
            <h3>Access limits</h3>
            <div className="license-form-grid">
              <div>
                <Field label="Expiration date">
                  <input
                    type="date"
                    className="input"
                    value={expiry}
                    disabled={neverExpires}
                    required={!neverExpires}
                    onChange={(e) => setExpiry(e.target.value)}
                  />
                </Field>
                <label className="license-checkbox">
                  <input
                    type="checkbox"
                    checked={neverExpires}
                    onChange={(e) => setNeverExpires(e.target.checked)}
                  />
                  Never expires
                </label>
              </div>
              <Field
                label="Offline grace period (hours)"
                hint="Allowed time offline after a successful validation."
              >
                <input
                  type="number"
                  min="0"
                  step="any"
                  required
                  className="input"
                  value={grace}
                  onChange={(e) => setGrace(e.target.value)}
                />
              </Field>
              <div>
                <Field label="Maximum servers">
                  <input
                    type="number"
                    min="1"
                    step="1"
                    className="input"
                    disabled={unlimitedServers}
                    required={!unlimitedServers}
                    value={servers}
                    onChange={(e) => setServers(e.target.value)}
                  />
                </Field>
                <label className="license-checkbox">
                  <input
                    type="checkbox"
                    checked={unlimitedServers}
                    onChange={(e) => setUnlimitedServers(e.target.checked)}
                  />
                  Unlimited servers
                </label>
              </div>
              <div>
                <Field label="Maximum devices">
                  <input
                    type="number"
                    min="1"
                    step="1"
                    className="input"
                    disabled={unlimitedDevices}
                    required={!unlimitedDevices}
                    value={devices}
                    onChange={(e) => setDevices(e.target.value)}
                  />
                </Field>
                <label className="license-checkbox">
                  <input
                    type="checkbox"
                    checked={unlimitedDevices}
                    onChange={(e) => setUnlimitedDevices(e.target.checked)}
                  />
                  Unlimited devices
                </label>
              </div>
            </div>
          </div>
          <div className="license-form-section">
            <div className="license-section-title">
              <h3>Server bindings</h3>
              <button
                type="button"
                className="btn"
                onClick={() => setBindings((old) => [...old, { domain: '' }])}
              >
                <Plus size={14} />
                Add binding
              </button>
            </div>
            <p className="text-xs text-muted">
              Without a binding, any server within the activation limit can use this license.
            </p>
            {bindings.map((binding, index) => (
              <div className="license-binding" key={index}>
                <Field label={`Domain ${index + 1}`}>
                  <input
                    className="input"
                    value={binding.domain ?? ''}
                    onChange={(e) => updateBinding(index, 'domain', e.target.value)}
                    placeholder="play.example.com"
                  />
                </Field>
                <Field label={`Fingerprint ${index + 1}`}>
                  <input
                    className="input mono"
                    value={binding.fingerprint ?? ''}
                    onChange={(e) => updateBinding(index, 'fingerprint', e.target.value)}
                  />
                </Field>
                <Field label={`IP prefix ${index + 1}`}>
                  <input
                    className="input mono"
                    value={binding.ipPrefix ?? ''}
                    onChange={(e) => updateBinding(index, 'ipPrefix', e.target.value)}
                  />
                </Field>
                <button
                  type="button"
                  className="btn"
                  aria-label={`Remove binding ${index + 1}`}
                  onClick={() => setBindings((old) => old.filter((_, i) => i !== index))}
                >
                  <Trash2 size={15} />
                </button>
              </div>
            ))}
          </div>
          <Field label="Internal notes">
            <textarea
              className="input"
              rows={3}
              maxLength={2000}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
          </Field>
        </fieldset>
        {error && (
          <div role="alert" className="error-state">
            {error}
          </div>
        )}
        <div className="license-form-footer">
          <button type="button" className="btn" disabled={busy} onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={busy}>
            {busy ? 'Saving…' : license ? 'Save changes' : 'Issue license'}
          </button>
        </div>
      </form>
    </Dialog>
  );
}
