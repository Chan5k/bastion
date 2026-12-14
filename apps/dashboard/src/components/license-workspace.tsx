'use client';

import { useState } from 'react';
import Link from 'next/link';
import {
  ShieldCheck,
  FileClock,
  Server,
  SlidersHorizontal,
  Pause,
  RotateCcw,
  Ban,
  Trash2,
} from 'lucide-react';
import { useApi } from '@/lib/use-api';
import { api } from '@/lib/api';
import { Dialog, ConfirmDialog, Tabs, StatusBadge } from './ui';
import { LicenseForm } from './license-form';
import { LicenseKey } from './license-table';
import type { License, LicenseCapabilities, LicenseWorkspaceData } from './license-types';

const date = (value: string | null) => (value ? new Date(value).toLocaleString() : 'Never');
type Action = {
  label: string;
  description: string;
  path: string;
  method?: 'DELETE' | 'POST';
  danger?: boolean;
};

export function LicenseWorkspace({
  license: initial,
  platform = false,
  capabilities,
  onClose,
  onChanged,
}: {
  license: License;
  platform?: boolean;
  capabilities: LicenseCapabilities;
  onClose: () => void;
  onChanged: () => Promise<unknown> | void;
}) {
  const workspace = useApi<LicenseWorkspaceData>(
    `${platform ? '/admin' : ''}/licenses/${initial.id}/workspace`,
  );
  const license = workspace.data?.license ?? initial;
  const [tab, setTab] = useState('overview');
  const [editing, setEditing] = useState(false);
  const [action, setAction] = useState<Action | null>(null);
  const [notice, setNotice] = useState('');
  const change = async () => {
    await workspace.refetch();
    await onChanged();
  };
  const statusPath = (name: string) => `${platform ? '/admin' : ''}/licenses/${license.id}/${name}`;
  const perform = async () => {
    if (!action) return;
    await api(action.path, { method: action.method ?? 'POST' });
    setNotice(`${action.label} completed.`);
    if (action.method === 'DELETE') {
      setAction(null);
      await onChanged();
      onClose();
      return;
    }
    await change();
    setAction(null);
  };
  const activations = workspace.data?.activations ?? [];
  const validations = workspace.data?.validations ?? [];
  const events = workspace.data?.events ?? [];
  const installations = workspace.data?.installations ?? [];

  return (
    <>
      <Dialog
        open
        title={capabilities.edit ? 'Manage license' : 'License details'}
        onClose={onClose}
        className="license-workspace-dialog"
      >
        <div className="license-workspace-identity">
          <div>
            <h3>{license.name || license.product}</h3>
            <p>
              {license.customer_name || 'No customer assigned'}
              {license.organization_name ? ` · ${license.organization_name}` : ''}
            </p>
          </div>
          <StatusBadge status={license.status} />
        </div>
        <LicenseKey value={license.license_key} full />
        <div className="license-workspace-tabs">
          <Tabs
            value={tab}
            onChange={setTab}
            label="License sections"
            items={[
              { value: 'overview', label: 'Overview' },
              { value: 'servers', label: `Servers (${license.active_activations ?? 0})` },
              { value: 'validations', label: `Validations (${license.total_validations ?? 0})` },
              { value: 'security', label: `Security (${license.total_security_events ?? 0})` },
            ]}
          />
        </div>
        {notice && (
          <p role="status" className="license-notice">
            {notice}
          </p>
        )}
        {workspace.error ? (
          <div role="alert" className="error-state">
            {workspace.error.message}
            <button className="btn" onClick={() => void workspace.refetch()}>
              Try again
            </button>
          </div>
        ) : workspace.loading && !workspace.data ? (
          <div className="loading-state state-message">Loading license details…</div>
        ) : (
          <div role="tabpanel" aria-label={`License ${tab}`} className="license-tab-content">
            {tab === 'overview' && (
              <>
                <dl className="license-detail-grid">
                  {(
                    [
                      ['Product', license.product],
                      ['Type / Tier', `${license.type.replaceAll('_', ' ')} · ${license.tier}`],
                      ['Expires', date(license.expires_at)],
                      [
                        'Server limit',
                        `${license.active_activations} active / ${license.max_activations ?? 'unlimited'}`,
                      ],
                      ['Device limit', license.max_devices ?? 'Unlimited'],
                      ['Allowed versions', license.allowed_versions || 'All versions'],
                      ['Offline grace', `${license.grace_period_seconds / 3600} hours`],
                      ['Created', date(license.created_at)],
                    ] as const
                  ).map(([label, value]) => (
                    <div key={label}>
                      <dt>{label}</dt>
                      <dd>{value}</dd>
                    </div>
                  ))}
                </dl>
                {!!license.server_binding?.length && (
                  <section className="license-detail-section">
                    <h3>Server bindings</h3>
                    {license.server_binding.map((binding, i) => (
                      <p className="mono text-xs text-muted" key={i}>
                        {[binding.domain, binding.fingerprint, binding.ipPrefix]
                          .filter(Boolean)
                          .join(' · ')}
                      </p>
                    ))}
                  </section>
                )}
                {capabilities.edit && license.notes && (
                  <section className="license-detail-section">
                    <h3>Internal notes</h3>
                    <p className="whitespace-pre-wrap text-sm text-muted">{license.notes}</p>
                  </section>
                )}
                {license.project_id && (
                  <Link className="panel-link" href={`/projects/${license.project_id}`}>
                    Open project →
                  </Link>
                )}
              </>
            )}
            {tab === 'servers' && (
              <>
                <div className="license-section-title">
                  <h3>
                    <Server size={16} />
                    Server activations
                  </h3>
                  {capabilities.reset && activations.length > 0 && (
                    <button
                      className="btn"
                      onClick={() =>
                        setAction({
                          label: 'Reset activations',
                          description:
                            'Clear all server activations, including deactivated entries. Servers can activate again within the access limits. Recovery identities are preserved.',
                          path: `/admin/licenses/${license.id}/reset_activation`,
                          danger: true,
                        })
                      }
                    >
                      <RotateCcw size={14} />
                      Reset activations
                    </button>
                  )}
                </div>
                {activations.length ? (
                  <div className="license-detail-table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>Server</th>
                          <th>Version</th>
                          <th>Last seen</th>
                          <th>Status</th>
                          {capabilities.edit && <th>Action</th>}
                        </tr>
                      </thead>
                      <tbody>
                        {activations.map((item) => (
                          <tr key={item.id}>
                            <td>
                              <strong>{item.device_name || 'Unnamed server'}</strong>
                              <code title={item.device_id}>{item.device_id.slice(0, 16)}…</code>
                            </td>
                            <td>{item.app_version || '—'}</td>
                            <td>{date(item.last_seen_at)}</td>
                            <td>
                              <StatusBadge status={item.status} />
                            </td>
                            {capabilities.edit && (
                              <td>
                                {item.status === 'active' && (
                                  <button
                                    className="btn"
                                    onClick={() =>
                                      setAction({
                                        label: 'Deactivate server',
                                        description: `Block ${item.device_name || 'this server'} from activating again and free its slot. Reset activations to allow it back.`,
                                        path: `/licenses/${license.id}/activations/${item.id}/deactivate`,
                                        danger: true,
                                      })
                                    }
                                  >
                                    Deactivate
                                  </button>
                                )}
                              </td>
                            )}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="state-message">No server activations yet.</p>
                )}
                <section className="license-detail-section">
                  <h3>Recovery installations</h3>
                  <p className="text-xs text-muted">
                    Each installation has its own recovery identity.
                  </p>
                  {installations.length ? (
                    <div className="license-installations">
                      {installations.map((item) => (
                        <div key={item.installation_id}>
                          <div>
                            <code title={item.installation_id}>
                              {item.installation_id.slice(0, 20)}…
                            </code>
                            <p className="text-xs text-muted">{date(item.created_at)}</p>
                          </div>
                          <StatusBadge status={item.status} />
                          {capabilities.edit && item.status === 'active' && (
                            <button
                              className="btn"
                              onClick={() =>
                                setAction({
                                  label: 'Revoke recovery access',
                                  description:
                                    'Block new repairs for this installation and free its enrollment slot. A repair already staged may still finish.',
                                  path: `/licenses/${license.id}/recovery-installations/${item.installation_id}/revoke`,
                                  danger: true,
                                })
                              }
                            >
                              Revoke access
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="state-message">No recovery installations enrolled.</p>
                  )}
                </section>
              </>
            )}
            {tab === 'validations' && (
              <>
                <h3 className="license-panel-heading">
                  <FileClock size={16} />
                  Recent validation requests
                </h3>
                <p className="license-panel-note">Latest 100 requests, newest first.</p>
                {validations.length ? (
                  <div className="license-detail-table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>Time</th>
                          <th>Server / Domain</th>
                          <th>Verdict</th>
                          <th>Detail</th>
                        </tr>
                      </thead>
                      <tbody>
                        {validations.map((item) => (
                          <tr key={item.id}>
                            <td>{date(item.created_at)}</td>
                            <td>
                              {item.domain ||
                                item.ip_prefix ||
                                item.server_fingerprint?.slice(0, 16) ||
                                '—'}
                            </td>
                            <td>
                              <span
                                className={`status-chip ${item.verdict === 'valid' ? 'status-good' : 'status-critical'}`}
                              >
                                {item.verdict}
                              </span>
                            </td>
                            <td>{item.reason || 'Verified'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="state-message">No validation requests recorded yet.</p>
                )}
              </>
            )}
            {tab === 'security' && (
              <>
                <h3 className="license-panel-heading">
                  <ShieldCheck size={16} />
                  Signed security events
                </h3>
                <p className="license-panel-note">
                  Latest 250 activation, tamper and integrity events.
                </p>
                {events.length ? (
                  <div className="license-detail-table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>Time</th>
                          <th>Event</th>
                          <th>Server</th>
                          <th>Version</th>
                          <th>Detail</th>
                        </tr>
                      </thead>
                      <tbody>
                        {events.map((item) => (
                          <tr key={item.id}>
                            <td>{date(item.created_at)}</td>
                            <td>{item.event_type.replaceAll('_', ' ')}</td>
                            <td>
                              <code title={item.server_fingerprint}>
                                {item.server_fingerprint.slice(0, 16)}…
                              </code>
                            </td>
                            <td>{item.app_version || '—'}</td>
                            <td>{item.detail || '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="state-message">No security events recorded.</p>
                )}
              </>
            )}
          </div>
        )}
        {!workspace.error && workspace.data && (
          <div className="license-management-actions">
            {capabilities.edit && (
              <button className="btn btn-primary" onClick={() => setEditing(true)}>
                <SlidersHorizontal size={15} />
                Edit license
              </button>
            )}
            {capabilities.suspend && license.status === 'active' && (
              <button
                className="btn"
                onClick={() =>
                  setAction({
                    label: 'Suspend license',
                    description:
                      'Temporarily block future license validation. The license can be reactivated later.',
                    path: `/licenses/${license.id}/suspend`,
                  })
                }
              >
                <Pause size={15} />
                Suspend
              </button>
            )}
            {capabilities.reactivate && license.status !== 'active' && (
              <button
                className="btn"
                onClick={() =>
                  setAction({
                    label: 'Reactivate license',
                    description:
                      'Restore this license to active. Its expiration date and access limits remain unchanged.',
                    path: statusPath('reactivate'),
                  })
                }
              >
                <RotateCcw size={15} />
                Reactivate
              </button>
            )}
            {capabilities.revoke && license.status !== 'revoked' && (
              <button
                className="btn text-[var(--danger)]"
                onClick={() =>
                  setAction({
                    label: 'Revoke license',
                    description:
                      'Block future validation for this license. Existing offline sessions may continue within their grace period.',
                    path: statusPath('revoke'),
                    danger: true,
                  })
                }
              >
                <Ban size={15} />
                Revoke
              </button>
            )}
            {capabilities.remove && ['revoked', 'expired'].includes(license.status) && (
              <button
                className="btn text-[var(--danger)]"
                onClick={() =>
                  setAction({
                    label: 'Delete license',
                    description:
                      'Permanently delete this license and its associated records. This cannot be undone.',
                    path: `/licenses/${license.id}`,
                    method: 'DELETE',
                    danger: true,
                  })
                }
              >
                <Trash2 size={15} />
                Delete
              </button>
            )}
            {!Object.values(capabilities).some(Boolean) && (
              <p className="text-xs text-muted">You have read-only access to this license.</p>
            )}
          </div>
        )}
      </Dialog>
      {editing && (
        <LicenseForm
          license={license}
          onClose={() => setEditing(false)}
          onSaved={async () => {
            await change();
            setEditing(false);
            setNotice('License updated.');
          }}
        />
      )}
      <ConfirmDialog
        open={!!action}
        title={action?.label ?? ''}
        body={action?.description}
        confirmLabel={action?.label}
        danger={action?.danger}
        onCancel={() => setAction(null)}
        onConfirm={perform}
      />
    </>
  );
}
