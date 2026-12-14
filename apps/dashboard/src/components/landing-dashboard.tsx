'use client';

import { BrandLockup } from './brand';
import { PreviewSidebar } from './product-preview';
import { DashboardMetrics, DashboardPanels } from './dashboard-panels';

// Demonstration data is intentionally local to this marketing component.
const base = new Date();
base.setHours(12, 0, 0, 0);
const builds = [0, 0, 1, 2, 3, 4].map((days, i) => ({
  id: `example-${i}`,
  build_number: 186 - i,
  status: i === 2 ? 'failed' : 'succeeded',
  stage: i === 2 ? 'validating' : 'complete',
  project_name: [
    'MyPlugin',
    'Essentials Addon',
    'SkyBlockCore',
    'LobbySystem',
    'VaultBridge',
    'MyPlugin',
  ][i],
  created_at: new Date(base.getTime() - days * 86400000).toISOString(),
}));
const activities = [
  { action: 'Build completed', summary: 'MyPlugin · build #186' },
  { action: 'License revoked', summary: 'Access revoked by the workspace owner' },
  { action: 'Project created', summary: 'Essentials Addon' },
  { action: 'Build completed', summary: 'LobbySystem · build #183' },
].map((entry, i) => ({
  ...entry,
  actor_label: 'Example workspace',
  created_at: new Date(base.getTime() - i * 3600000).toISOString(),
}));

export function LandingDashboard() {
  return (
    <section className="landing-dashboard" aria-label="Example Bastion dashboard">
      <PreviewSidebar active="/overview" />
      <div className="landing-dashboard-content">
        <div className="dashboard-preview-header">
          <div>
            <h2>Dashboard</h2>
            <p>An overview of your projects, builds, and security activity.</p>
          </div>
          <span>Example workspace</span>
        </div>
        <div className="mobile-preview-brand">
          <BrandLockup />
        </div>
        <DashboardMetrics
          stats={{
            projects: '12',
            builds_30d: '186',
            active_licenses: '2847',
            failed_builds_7d: '3',
          }}
        />
        <DashboardPanels builds={builds} activities={activities} demo />
      </div>
    </section>
  );
}
