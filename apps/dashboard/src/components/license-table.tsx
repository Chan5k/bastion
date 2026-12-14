'use client';

import { useState } from 'react';
import { Check, Copy, ChevronRight } from 'lucide-react';
import { StatusBadge } from './ui';
import type { License } from './license-types';

export function LicenseKey({
  value,
  full = false,
  copyLabel = 'Copy license key',
}: {
  value: string;
  full?: boolean;
  copyLabel?: string;
}) {
  const [message, setMessage] = useState('');
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setMessage('Copied');
    } catch {
      setMessage('Copy failed. Select the key to copy it.');
    }
    setTimeout(() => setMessage(''), 2500);
  };
  return (
    <div className={`license-key ${full ? 'license-key-full' : ''}`}>
      <code title={value}>
        {full || value.length < 26 ? value : `${value.slice(0, 12)}…${value.slice(-8)}`}
      </code>
      <button
        type="button"
        className="btn license-copy"
        aria-label={copyLabel}
        title={copyLabel}
        onClick={copy}
      >
        {message === 'Copied' ? <Check size={14} /> : <Copy size={14} />}
      </button>
      <span className="sr-only" role="status">
        {message}
      </span>
    </div>
  );
}

export function LicenseTable({
  licenses,
  onOpen,
  selectedIds,
  onSelect,
  onSelectAll,
  showProject = false,
  canManage = false,
}: {
  licenses: License[];
  onOpen: (license: License) => void;
  selectedIds?: Set<string>;
  onSelect?: (id: string) => void;
  onSelectAll?: () => void;
  showProject?: boolean;
  canManage?: boolean;
}) {
  const allSelected =
    licenses.length > 0 && licenses.every((license) => selectedIds?.has(license.id));
  return (
    <div className="license-table-scroll" tabIndex={0} role="region" aria-label="Licenses table">
      <table className={`license-table ${showProject ? 'license-table-platform' : ''}`}>
        <thead>
          <tr>
            {onSelect && (
              <th className="license-select">
                <input
                  type="checkbox"
                  aria-label="Select all visible licenses"
                  checked={allSelected}
                  onChange={onSelectAll}
                />
              </th>
            )}
            <th>License</th>
            <th>Customer</th>
            {showProject && <th>Project / Organization</th>}
            <th>Type / Tier</th>
            <th>Status</th>
            <th>Servers</th>
            <th>Expires</th>
            <th className="license-action-column">{canManage ? 'Manage' : 'Details'}</th>
          </tr>
        </thead>
        <tbody>
          {licenses.map((license) => (
            <tr key={license.id}>
              {onSelect && (
                <td className="license-select">
                  <input
                    type="checkbox"
                    aria-label={`Select license ${license.license_key}`}
                    checked={selectedIds?.has(license.id) ?? false}
                    onChange={() => onSelect(license.id)}
                  />
                </td>
              )}
              <td>
                <LicenseKey value={license.license_key} />
                <div className="license-row-note">
                  {license.allowed_versions
                    ? `Versions ${license.allowed_versions}`
                    : 'All versions'}
                </div>
              </td>
              <td>
                <div
                  className="license-cell-title"
                  title={license.name || license.customer_name || ''}
                >
                  {license.name || license.customer_name || 'Unlabeled license'}
                </div>
                <div className="license-row-note" title={license.customer_name ?? ''}>
                  {license.name ? license.customer_name || 'No customer assigned' : license.product}
                </div>
              </td>
              {showProject && (
                <td>
                  <div
                    className="license-cell-title"
                    title={license.project_name ?? license.product}
                  >
                    {license.project_name ?? license.product}
                  </div>
                  <div className="license-row-note">{license.organization_name ?? '—'}</div>
                </td>
              )}
              <td>
                <div className="capitalize">{license.type.replaceAll('_', ' ')}</div>
                <div className="license-row-note capitalize">{license.tier}</div>
              </td>
              <td>
                <StatusBadge status={license.status} />
              </td>
              <td className="whitespace-nowrap tabular-nums">
                {license.active_activations} / {license.max_activations ?? '∞'}
              </td>
              <td className="whitespace-nowrap text-muted">
                {license.expires_at ? new Date(license.expires_at).toLocaleDateString() : 'Never'}
              </td>
              <td className="license-action-column">
                <button
                  type="button"
                  className="btn license-open"
                  onClick={() => onOpen(license)}
                  aria-label={`${canManage ? 'Manage' : 'View'} license ${license.name || license.license_key}`}
                >
                  {canManage ? 'Manage' : 'View details'}
                  <ChevronRight size={14} />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
