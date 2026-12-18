'use client';

import { NewProjectButton } from '@/components/new-project-button';
import { useApi } from '@/lib/use-api';
import { PageHeader } from '@/components/ui';
import {
  DashboardMetrics,
  DashboardPanels,
  type DashboardBuild,
  type DashboardActivity,
} from '@/components/dashboard-panels';

interface Overview {
  stats: {
    projects: string;
    builds_30d: string;
    active_licenses: string;
    failed_builds_7d: string;
  };
  recentBuilds: DashboardBuild[];
}

export default function OverviewPage() {
  const { data, loading, error, refetch } = useApi<Overview>('/overview');
  const activity = useApi<{ entries: DashboardActivity[] }>('/audit');
  return (
    <div>
      <PageHeader
        title="Dashboard"
        description="Track protection builds, licenses, and recent activity."
        actions={<NewProjectButton />}
      />
      {error && (
        <div className="error-state mb-4" role="alert">
          {error.message}
          <button className="btn ml-3" onClick={() => void refetch()}>
            Try again
          </button>
        </div>
      )}
      <DashboardMetrics stats={data?.stats} loading={loading} unavailable={!!error} />
      <DashboardPanels
        builds={data?.recentBuilds ?? []}
        activities={activity.data?.entries ?? []}
        loading={loading}
        activityLoading={activity.loading}
        activityError={activity.error?.message}
        buildError={error?.message}
      />
    </div>
  );
}
