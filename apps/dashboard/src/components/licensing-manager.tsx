'use client';

import { useEffect, useId, useState } from 'react';
import { Clock3, KeyRound, Pause, Plus, ShieldCheck, Users, Ban } from 'lucide-react';
import { api } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Card, Stat, ConfirmDialog, EmptyState } from './ui';
import { LicenseForm } from './license-form';
import { LicenseTable, LicenseKey } from './license-table';
import { LicenseWorkspace } from './license-workspace';
import type { License, LicenseCapabilities } from './license-types';
export type { License } from './license-types';

interface Summary {
  active: number;
  expired: number;
  revoked: number;
  suspended: number;
  activations: number;
}
interface LicensingSettings {
  licensingEnabled: boolean;
  defaultGracePeriodSeconds: number;
  signingKey: { key_id: string; public_key_raw: string; public_key_pem: string } | null;
}
type BulkAction = 'suspend' | 'revoke' | 'reactivate' | 'extend';
const bulkLabels: Record<BulkAction, string> = {
  suspend: 'Suspend licenses',
  revoke: 'Revoke licenses',
  reactivate: 'Reactivate licenses',
  extend: 'Extend expiry',
};

export function LicensingManager({
  projectId,
  projectName,
  packageOrProduct,
}: {
  projectId: string;
  projectName?: string;
  packageOrProduct?: string;
}) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [create, setCreate] = useState(false);
  const [selectedLicense, setSelectedLicense] = useState<License | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [bulk, setBulk] = useState<{ action: BulkAction; ids: string[] } | null>(null);
  const [extendDays, setExtendDays] = useState('30');
  const [notice, setNotice] = useState('');
  const [settingsBusy, setSettingsBusy] = useState(false);
  const [settingsError, setSettingsError] = useState('');
  const [enforcementChange, setEnforcementChange] = useState(false);
  const daysId = useId();
  const summary = useApi<{ summary: Summary }>(`/licenses/summary?projectId=${projectId}`, [
    projectId,
  ]);
  const params = new URLSearchParams({ projectId });
  if (statusFilter !== 'all') params.set('status', statusFilter);
  if (search.trim()) params.set('search', search.trim());
  const list = useApi<{ licenses: License[] }>(`/licenses?${params}`, [
    projectId,
    statusFilter,
    search,
  ]);
  const settings = useApi<LicensingSettings>(
    projectId ? `/projects/${projectId}/licensing-settings` : null,
    [projectId],
  );
  const me = useApi<{ isPlatformAdmin?: boolean; platformPermissions?: string[] }>('/auth/me');
  const canManage = me.data?.isPlatformAdmin === true;
  const canCreate = me.data?.platformPermissions?.includes('platform.licenses.create') ?? canManage;
  const capabilities: LicenseCapabilities = {
    edit: canManage,
    suspend: canManage,
    revoke: canManage,
    reactivate: canManage,
    reset: canManage,
    remove: canManage,
  };
  useEffect(() => {
    setSelectedIds(new Set());
    setSelectedLicense(null);
    setNotice('');
  }, [projectId, statusFilter, search]);
  const licenses = list.data?.licenses ?? [];
  const refresh = async () => {
    await Promise.all([list.refetch(), summary.refetch()]);
  };
  const select = (id: string) =>
    setSelectedIds((old) => {
      const next = new Set(old);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const selectAll = () =>
    setSelectedIds(
      licenses.every((license) => selectedIds.has(license.id))
        ? new Set()
        : new Set(licenses.map((license) => license.id)),
    );
  const runBulk = async () => {
    if (!bulk) return;
    const days = Number(extendDays);
    if (bulk.action === 'extend' && (!Number.isInteger(days) || days < 1 || days > 3650))
      throw new Error('Enter a whole number of days between 1 and 3,650.');
    const result = await api<{ affected: number }>('/licenses/bulk', {
      method: 'POST',
      json: {
        ids: bulk.ids,
        projectId,
        action: bulk.action,
        ...(bulk.action === 'extend' ? { extendDays: days } : {}),
      },
    });
    setNotice(`${result.affected} of ${bulk.ids.length} selected licenses updated.`);
    setSelectedIds(new Set());
    setBulk(null);
    await refresh();
  };
  const toggleEnforcement = async () => {
    if (!settings.data || !canManage) return;
    setSettingsBusy(true);
    setSettingsError('');
    try {
      await api(`/projects/${projectId}/licensing-settings`, {
        method: 'PATCH',
        json: { licensingEnabled: !settings.data.licensingEnabled },
      });
      await settings.refetch();
      setEnforcementChange(false);
    } catch (error) {
      setSettingsError(error instanceof Error ? error.message : 'Licensing could not be updated.');
      throw error;
    } finally {
      setSettingsBusy(false);
    }
  };

  return (
    <div className="license-manager">
      {settings.data && (
        <Card className="license-enforcement">
          <div className="license-enforcement-copy">
            <span className="license-enforcement-icon">
              <ShieldCheck size={22} />
            </span>
            <div>
              <h2>
                License enforcement{' '}
                <span
                  className={`status-chip ${settings.data.licensingEnabled ? 'status-good' : 'status-neutral'}`}
                >
                  {settings.data.licensingEnabled ? 'Enabled' : 'Disabled'}
                </span>
              </h2>
              <p>Protected builds use signed licenses and the project's access rules.</p>
            </div>
          </div>
          {canManage ? (
            <button
              className="btn"
              disabled={settingsBusy}
              onClick={() => setEnforcementChange(true)}
            >
              {settings.data.licensingEnabled ? 'Disable enforcement' : 'Enable enforcement'}
            </button>
          ) : (
            <span className="text-xs text-muted">Managed by platform staff</span>
          )}
        </Card>
      )}
      {(settings.error || settingsError) && (
        <div role="alert" className="error-state">
          {settingsError || settings.error?.message}
        </div>
      )}
      {settings.data?.signingKey && (
        <details className="license-signing-key">
          <summary>Public signing key · {settings.data.signingKey.key_id}</summary>
          <LicenseKey
            value={settings.data.signingKey.public_key_raw}
            full
            copyLabel="Copy public signing key"
          />
        </details>
      )}
      <div className="license-metrics">
        <Stat
          label="Active licenses"
          value={summary.data?.summary.active ?? '—'}
          icon={KeyRound}
          tone="good"
        />
        <Stat
          label="Active servers"
          value={summary.data?.summary.activations ?? '—'}
          icon={Users}
        />
        <Stat label="Expired" value={summary.data?.summary.expired ?? '—'} icon={Clock3} />
        <Stat
          label="Suspended"
          value={summary.data?.summary.suspended ?? '—'}
          icon={Pause}
          tone="critical"
        />
        <Stat
          label="Revoked"
          value={summary.data?.summary.revoked ?? '—'}
          icon={Ban}
          tone="critical"
        />
      </div>
      {summary.error && (
        <p role="alert" className="text-xs text-[var(--danger)]">
          License totals are unavailable.
        </p>
      )}
      <Card className="license-list-card">
        <div className="license-list-heading">
          <div>
            <h2>Project licenses</h2>
            <p>
              {projectName || 'Current project'} ·{' '}
              {canManage ? 'Issue licenses and manage access' : 'View access, servers and activity'}
            </p>
          </div>
          {canCreate && (
            <button className="btn btn-primary" onClick={() => setCreate(true)}>
              <Plus size={15} />
              Issue license
            </button>
          )}
        </div>
        <div className="license-list-toolbar">
          <input
            aria-label="Search licenses"
            className="input"
            placeholder="Search key, customer or label…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <div
            className="license-status-filters"
            role="group"
            aria-label="Filter by license status"
          >
            {['all', 'active', 'suspended', 'expired', 'revoked'].map((status) => (
              <button
                key={status}
                type="button"
                aria-pressed={statusFilter === status}
                onClick={() => setStatusFilter(status)}
              >
                {status === 'all' ? 'All licenses' : status}
              </button>
            ))}
          </div>
        </div>
        {notice && (
          <div role="status" className="license-notice">
            {notice}
          </div>
        )}
        {canManage && selectedIds.size > 0 && (
          <div className="license-bulk-bar">
            <strong>{selectedIds.size} selected</strong>
            <div>
              {(['extend', 'reactivate', 'suspend', 'revoke'] as BulkAction[]).map((action) => (
                <button
                  key={action}
                  className={`btn ${action === 'revoke' ? 'text-[var(--danger)]' : ''}`}
                  onClick={() => {
                    setExtendDays('30');
                    setBulk({ action, ids: [...selectedIds] });
                  }}
                >
                  {bulkLabels[action]}
                </button>
              ))}
              <button className="btn" onClick={() => setSelectedIds(new Set())}>
                Clear
              </button>
            </div>
          </div>
        )}
        {list.error ? (
          <div className="error-state m-4" role="alert">
            {list.error.message}
            <button className="btn" onClick={() => void list.refetch()}>
              Try again
            </button>
          </div>
        ) : list.loading && !list.data ? (
          <div className="loading-state state-message">Loading licenses…</div>
        ) : licenses.length ? (
          <LicenseTable
            licenses={licenses}
            canManage={canManage}
            onOpen={setSelectedLicense}
            selectedIds={selectedIds}
            onSelect={canManage ? select : undefined}
            onSelectAll={canManage ? selectAll : undefined}
          />
        ) : (
          <EmptyState
            title="No licenses found"
            description={
              search || statusFilter !== 'all'
                ? 'Try another search or status filter.'
                : canCreate
                  ? 'Issue the first license for this project.'
                  : 'Licenses issued by platform staff will appear here.'
            }
          />
        )}
        <div className="license-list-footer">
          {licenses.length} licenses
          {licenses.length >= 500 ? ' · Showing the latest 500. Search to narrow the list.' : ''}
        </div>
      </Card>
      {create && (
        <LicenseForm
          projectId={projectId}
          defaultProduct={packageOrProduct || projectName || '*'}
          onClose={() => setCreate(false)}
          onSaved={async () => {
            setCreate(false);
            setNotice('License issued.');
            await refresh();
          }}
        />
      )}
      {selectedLicense && (
        <LicenseWorkspace
          license={selectedLicense}
          capabilities={capabilities}
          onClose={() => setSelectedLicense(null)}
          onChanged={refresh}
        />
      )}
      <ConfirmDialog
        open={!!bulk}
        title={bulk ? bulkLabels[bulk.action] : ''}
        confirmLabel={bulk ? bulkLabels[bulk.action] : undefined}
        danger={bulk?.action === 'revoke'}
        onCancel={() => setBulk(null)}
        onConfirm={runBulk}
        body={
          <>
            <p>
              Apply this action to {bulk?.ids.length} selected licenses in{' '}
              {projectName || 'this project'}.
            </p>
            {bulk?.action === 'extend' ? (
              <div className="license-field mt-4">
                <label htmlFor={daysId}>Days to add</label>
                <input
                  id={daysId}
                  className="input"
                  type="number"
                  min="1"
                  max="3650"
                  step="1"
                  value={extendDays}
                  onChange={(e) => setExtendDays(e.target.value)}
                />
                <p>
                  Extending an expired license also reactivates it. Lifetime licenses receive an
                  expiration date.
                </p>
              </div>
            ) : bulk?.action === 'reactivate' ? (
              <p className="mt-2">Expiration dates remain unchanged.</p>
            ) : (
              <p className="mt-2">
                Future validation will be blocked. Offline sessions may continue within their grace
                period.
              </p>
            )}
          </>
        }
      />
      <ConfirmDialog
        open={enforcementChange}
        title={
          settings.data?.licensingEnabled
            ? 'Disable license enforcement'
            : 'Enable license enforcement'
        }
        body="This changes license enforcement for future protected builds in this project."
        confirmLabel={
          settings.data?.licensingEnabled ? 'Disable enforcement' : 'Enable enforcement'
        }
        danger={settings.data?.licensingEnabled}
        onCancel={() => setEnforcementChange(false)}
        onConfirm={toggleEnforcement}
      />
    </div>
  );
}
