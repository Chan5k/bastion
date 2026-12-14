'use client';

import { useId, useState } from 'react';
import { Plus } from 'lucide-react';
import { useApi } from '@/lib/use-api';
import { Card, Dialog, EmptyState, PageHeader } from '@/components/ui';
import { AdminNav } from '@/components/admin-nav';
import { LicenseTable } from '@/components/license-table';
import { LicenseWorkspace } from '@/components/license-workspace';
import { LicenseForm } from '@/components/license-form';
import type { License, LicenseCapabilities } from '@/components/license-types';

export default function AdminLicensesPage() {
  const me = useApi<{ isPlatformAdmin?: boolean; platformPermissions?: string[] }>('/auth/me');
  const can = (permission: string) => me.data?.platformPermissions?.includes(permission) ?? false;
  const admin = me.data?.isPlatformAdmin === true;
  const capabilities: LicenseCapabilities = {
    edit: admin,
    suspend: admin,
    remove: admin,
    revoke: can('platform.licenses.revoke'),
    reactivate: can('platform.licenses.reactivate'),
    reset: can('platform.licenses.reset_activation'),
  };
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<License | null>(null);
  const [chooseProject, setChooseProject] = useState(false);
  const [projectSearch, setProjectSearch] = useState('');
  const [projectId, setProjectId] = useState('');
  const [issuingProject, setIssuingProject] = useState<{ id: string; name: string } | null>(null);
  const projectFieldId = useId();
  const params = new URLSearchParams({ page: String(page), pageSize: '25' });
  if (search.trim()) params.set('search', search.trim());
  if (status) params.set('status', status);
  const list = useApi<{ licenses: License[]; page: number }>(`/admin/licenses?${params}`, [
    page,
    search,
    status,
  ]);
  const projects = useApi<{ projects: Array<{ id: string; name: string; owner_email?: string }> }>(
    chooseProject
      ? `/admin/projects?pageSize=100&search=${encodeURIComponent(projectSearch)}`
      : null,
    [chooseProject, projectSearch],
  );
  const project = projects.data?.projects.find((item) => item.id === projectId);

  return (
    <div className="space-y-4">
      <AdminNav />
      <PageHeader
        title="License administration"
        description="Manage customer access across every project and organization."
        actions={
          can('platform.licenses.create') && (
            <button
              className="btn btn-primary"
              onClick={() => {
                setProjectId('');
                setProjectSearch('');
                setChooseProject(true);
              }}
            >
              <Plus size={15} />
              Issue license
            </button>
          )
        }
      />
      {list.error?.status === 403 ? (
        <EmptyState
          title="Platform license access required"
          description="Your account does not have permission to view platform licenses."
        />
      ) : (
        <Card className="license-list-card">
          <div className="license-list-toolbar">
            <input
              aria-label="Search platform licenses"
              className="input"
              placeholder="Search key, customer, label, product or project…"
              value={search}
              onChange={(e) => {
                setPage(1);
                setSearch(e.target.value);
              }}
            />
            <select
              aria-label="License status"
              className="input license-status-select"
              value={status}
              onChange={(e) => {
                setPage(1);
                setStatus(e.target.value);
              }}
            >
              <option value="">All statuses</option>
              {['active', 'suspended', 'expired', 'revoked'].map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </div>
          {list.error ? (
            <div role="alert" className="error-state m-4">
              {list.error.message}
              <button className="btn" onClick={() => void list.refetch()}>
                Try again
              </button>
            </div>
          ) : list.loading && !list.data ? (
            <div className="loading-state state-message">Loading platform licenses…</div>
          ) : list.data?.licenses.length ? (
            <LicenseTable
              licenses={list.data.licenses}
              showProject
              canManage={Object.values(capabilities).some(Boolean)}
              onOpen={setSelected}
            />
          ) : (
            <EmptyState
              title="No licenses found"
              description="Try a different search or status filter."
            />
          )}
          <div className="license-pagination">
            <span>
              Page {list.data?.page ?? page} · {list.data?.licenses.length ?? 0} licenses
            </span>
            <div>
              <button
                className="btn"
                disabled={list.loading || page <= 1}
                onClick={() => setPage((old) => Math.max(1, old - 1))}
              >
                Previous
              </button>
              <button
                className="btn"
                disabled={list.loading || (list.data?.licenses.length ?? 0) < 25}
                onClick={() => setPage((old) => old + 1)}
              >
                Next
              </button>
            </div>
          </div>
        </Card>
      )}
      {selected && (
        <LicenseWorkspace
          platform
          license={selected}
          capabilities={capabilities}
          onClose={() => setSelected(null)}
          onChanged={list.refetch}
        />
      )}
      <Dialog
        open={chooseProject}
        title="Choose a project"
        onClose={() => setChooseProject(false)}
        className="license-project-picker"
      >
        <p className="license-form-intro">
          The license will belong to this project's organization.
        </p>
        <input
          className="input mb-4"
          aria-label="Search projects to issue a license"
          placeholder="Search project name or ID…"
          value={projectSearch}
          onChange={(e) => {
            setProjectSearch(e.target.value);
            setProjectId('');
          }}
        />
        {projects.error ? (
          <div role="alert" className="error-state">
            {projects.error.message}
          </div>
        ) : projects.loading ? (
          <p className="state-message">Loading projects…</p>
        ) : (
          <div className="license-field">
            <label htmlFor={projectFieldId}>Project</label>
            <select
              id={projectFieldId}
              className="input"
              value={projectId}
              onChange={(e) => setProjectId(e.target.value)}
            >
              <option value="">Select a project</option>
              {projects.data?.projects.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                  {item.owner_email ? ` · ${item.owner_email}` : ''}
                </option>
              ))}
            </select>
            <p>Showing up to 100 projects. Search to narrow the list.</p>
          </div>
        )}
        <div className="license-form-footer">
          <button className="btn" onClick={() => setChooseProject(false)}>
            Cancel
          </button>
          <button
            className="btn btn-primary"
            disabled={!project || projects.loading}
            onClick={() => {
              if (project) {
                setIssuingProject(project);
                setChooseProject(false);
              }
            }}
          >
            Continue
          </button>
        </div>
      </Dialog>
      {issuingProject && (
        <LicenseForm
          projectId={issuingProject.id}
          defaultProduct={issuingProject.name}
          onClose={() => setIssuingProject(null)}
          onSaved={async () => {
            setIssuingProject(null);
            await list.refetch();
          }}
        />
      )}
    </div>
  );
}
