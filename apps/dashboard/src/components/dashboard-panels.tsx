'use client';

import Link from 'next/link';
import { Box, FileCheck2, KeyRound, ShieldAlert, ArrowRight } from 'lucide-react';
import { ActivityRow, DataPanel, Stat, StatusBadge } from './ui';

export interface DashboardBuild {
  id: string;
  build_number: number;
  status: string;
  stage: string;
  project_name: string;
  created_at: string;
}
export interface DashboardActivity {
  action: string;
  summary: string;
  actor_label: string;
  created_at: string;
}

export function DashboardMetrics({
  stats,
  loading = false,
  unavailable = false,
}: {
  stats?: {
    projects: string;
    builds_30d: string;
    active_licenses: string;
    failed_builds_7d: string;
  };
  loading?: boolean;
  unavailable?: boolean;
}) {
  const value = (key: keyof NonNullable<typeof stats>) =>
    loading ? <span className="stat-placeholder" aria-hidden="true" /> :
      unavailable ? '—' : Number(stats?.[key] ?? 0).toLocaleString();
  return (
    <div className="dashboard-metrics" aria-busy={loading}>
      {loading && <span className="sr-only" role="status">Loading dashboard metrics</span>}
      <Stat label="Total projects" value={value('projects')} icon={Box} />
      <Stat label="Builds · last 30 days" value={value('builds_30d')} icon={FileCheck2} />
      <Stat label="Active licenses" value={value('active_licenses')} icon={KeyRound} tone="good" />
      <Stat
        label="Failed builds · 7 days"
        value={value('failed_builds_7d')}
        icon={ShieldAlert}
        tone="critical"
      />
    </div>
  );
}

function shortTime(date: string) {
  const hours = Math.max(0, Math.floor((Date.now() - new Date(date).getTime()) / 3600000));
  return hours < 1 ? 'Recently' : hours < 24 ? `${hours}h ago` : `${Math.floor(hours / 24)}d ago`;
}

export function DashboardPanels({
  builds,
  activities = [],
  loading = false,
  activityLoading = false,
  activityError,
  buildError,
  demo = false,
}: {
  builds: DashboardBuild[];
  activities?: DashboardActivity[];
  loading?: boolean;
  activityLoading?: boolean;
  activityError?: string;
  buildError?: string;
  demo?: boolean;
}) {
  // The API exposes recent builds, not complete monthly telemetry. Label this scope precisely.
  const days = Array.from({ length: 7 }, (_, i) => {
    const date = new Date();
    date.setHours(0, 0, 0, 0);
    date.setDate(date.getDate() - 6 + i);
    const next = new Date(date);
    next.setDate(date.getDate() + 1);
    return {
      label: date.toLocaleDateString('en', { weekday: 'short' }),
      count: builds.filter((build) => {
        const ts = new Date(build.created_at).getTime();
        return ts >= date.getTime() && ts < next.getTime();
      }).length,
    };
  });
  const max = Math.max(1, ...days.map((day) => day.count));
  const allBuilds = (
    <Link href={demo ? '/docs/quickstart' : '/builds'} className="panel-link">
      {demo ? 'Explore builds' : 'View all'}
      <ArrowRight size={12} aria-hidden="true" />
    </Link>
  );
  return (
    <div className="dashboard-panels">
      <DataPanel title="Recent builds" actions={allBuilds} className="recent-builds">
        <div className="table-scroll" tabIndex={0} role="region" aria-label="Recent builds">
          {buildError ? (
            <p className="state-message">
              Recent builds are unavailable. Try loading the dashboard again.
            </p>
          ) : loading ? (
            <div className="loading-state state-message">Loading builds…</div>
          ) : builds.length ? (
            <table className="w-full text-xs">
              <thead>
                <tr>
                  <th>Project</th>
                  <th>Build</th>
                  <th>Status</th>
                  <th>Started</th>
                </tr>
              </thead>
              <tbody>
                {builds.slice(0, 6).map((build) => (
                  <tr key={build.id}>
                    <td>
                      <span className="table-project">
                        <Box size={14} aria-hidden="true" />
                        <span title={build.project_name}>{build.project_name}</span>
                      </span>
                    </td>
                    <td>
                      <Link
                        href={demo ? '/docs/quickstart' : `/builds/${build.id}`}
                        className="text-accent"
                      >
                        #{build.build_number}
                      </Link>
                    </td>
                    <td>
                      <StatusBadge status={build.status} />
                    </td>
                    <td className="text-muted">{shortTime(build.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="state-message">
              No builds yet.{' '}
              <Link href="/projects" className="text-accent">
                Create a project
              </Link>{' '}
              to protect your first release.
            </p>
          )}
        </div>
      </DataPanel>
      <DataPanel
        title="Workspace activity"
        actions={
          <Link href={demo ? '/docs/security' : '/security'} className="panel-link">
            View all
            <ArrowRight size={12} aria-hidden="true" />
          </Link>
        }
      >
        {activityError ? (
          <p role="alert" className="state-message text-danger">
            {activityError}
          </p>
        ) : activityLoading ? (
          <p className="loading-state state-message">Loading activity…</p>
        ) : activities.length ? (
          <ul className="activity-list">
            {activities.slice(0, 5).map((entry, i) => (
              <ActivityRow
                key={`${entry.created_at}-${i}`}
                title={entry.action.replace(/[._]/g, ' ')}
                detail={entry.summary || entry.actor_label}
                time={shortTime(entry.created_at)}
                tone={
                  /failed|revok|tamper/i.test(entry.action)
                    ? 'critical'
                    : /creat|build|success/i.test(entry.action)
                      ? 'good'
                      : 'accent'
                }
              />
            ))}
          </ul>
        ) : (
          <p className="state-message">Security and build events will appear here.</p>
        )}
      </DataPanel>
      <DataPanel
        title="Recent build volume"
        actions={<span className="text-xs text-muted">7 days</span>}
      >
        {buildError ? (
          <p className="state-message">Build volume is unavailable.</p>
        ) : loading ? (
          <p className="state-message loading-state">Loading build volume…</p>
        ) : (
          <>
            <div
              className="volume-chart"
              role="img"
              aria-label={`Recent builds by day: ${days.map((day) => `${day.label} ${day.count}`).join(', ')}`}
            >
              <div className="chart-grid">
                <span>{max}</span>
                {max > 1 && <span>{max / 2}</span>}
                <span>0</span>
              </div>
              <div className="chart-bars">
                {days.map((day, i) => (
                  <div key={i} className="chart-day">
                    <div className="chart-bar-track">
                      <span
                        className="chart-bar"
                        style={{ height: `${(day.count * 100) / max}%` }}
                        title={`${day.label}: ${day.count} builds`}
                      />
                    </div>
                    <small>{day.label}</small>
                  </div>
                ))}
              </div>
            </div>
            <p className="chart-note">Based on the recent builds shown here.</p>
          </>
        )}
      </DataPanel>
    </div>
  );
}
