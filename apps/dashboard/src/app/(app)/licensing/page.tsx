'use client';

import { Suspense, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { useApi } from '@/lib/use-api';
import { PageHeader } from '@/components/ui';
import { LicensingManager } from '@/components/licensing-manager';

function LicensingInner() {
  const search = useSearchParams();
  const projectId = search.get('projectId');
  const { data: projects } = useApi<{ projects: Array<{ id: string; name: string }> }>('/projects');
  const [selected, setSelected] = useState(projectId ?? '');
  const pid = selected || projects?.projects[0]?.id || '';
  const currentProject = projects?.projects.find((p) => p.id === pid);

  return (
    <div>
      <PageHeader
        title="Commercial Licensing"
        description="Manage signed licenses, server access and validation activity for your projects."
      />

      <div className="mb-6 flex items-center gap-3">
        <label
          className="text-sm font-medium text-fg"
          htmlFor="field-app--app--licensing-page-tsx-1"
        >
          Active Project:
        </label>
        <select
          className="input max-w-xs text-xs"
          value={pid}
          onChange={(e) => setSelected(e.target.value)}
          id="field-app--app--licensing-page-tsx-1"
        >
          {projects?.projects.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
      </div>

      {pid && (
        <LicensingManager
          projectId={pid}
          projectName={currentProject?.name}
          packageOrProduct={currentProject?.name}
        />
      )}
    </div>
  );
}

export default function LicensingPage() {
  return (
    <Suspense
      fallback={
        <div className="loading-state state-message text-sm text-muted">
          Loading licensing platform…
        </div>
      }
    >
      <LicensingInner />
    </Suspense>
  );
}
