'use client';

import { useMemo, useState } from 'react';
import Link from 'next/link';
import { api, ApiRequestError } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Card, ConfirmDialog, EmptyState, Menu, PageHeader, StatusBadge } from '@/components/ui';

interface Project {
  id: string;
  name: string;
  package_name: string | null;
  current_version: string | null;
  archived_at: string | null;
  deleted_at: string | null;
  updated_at: string;
  last_build_number: number | null;
  last_build_status: string | null;
  last_build_at: string | null;
  build_count: number | string;
  last_score: number | null;
}

type StatusFilter = 'active' | 'archived' | 'trashed';
type Sort = 'updated' | 'name' | 'score' | 'builds';

const TABS: Array<[StatusFilter, string]> = [
  ['active', 'Active'],
  ['archived', 'Archived'],
  ['trashed', 'Trash'],
];

function relativeTime(iso: string | null): string {
  if (!iso) return '—';
  const secs = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  const units: Array<[number, string]> = [
    [60, 'second'],
    [60, 'minute'],
    [24, 'hour'],
    [30, 'day'],
    [12, 'month'],
    [Number.POSITIVE_INFINITY, 'year'],
  ];
  let v = secs;
  for (const [step, name] of units) {
    if (v < step) return v <= 1 ? `just now` : `${v} ${name}s ago`;
    v = Math.floor(v / step);
  }
  return `${v} years ago`;
}

function scoreColor(score: number | null): string {
  if (score == null) return 'text-muted';
  if (score >= 70) return 'text-[var(--ok)]';
  if (score >= 40) return 'text-[var(--warn)]';
  return 'text-[var(--danger)]';
}

export default function ProjectsPage() {
  const [status, setStatus] = useState<StatusFilter>('active');
  const { data, loading, refetch } = useApi<{ projects: Project[] }>(`/projects?status=${status}`);
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState('');
  const [pkg, setPkg] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [sort, setSort] = useState<Sort>('updated');
  const [confirm, setConfirm] = useState<
    | { kind: 'trash' | 'purge'; project: Project }
    | null
  >(null);

  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await api('/projects', { method: 'POST', json: { name, packageName: pkg || undefined } });
      setName('');
      setPkg('');
      setCreating(false);
      setStatus('active');
      await refetch();
    } catch (err) {
      setError(err instanceof ApiRequestError ? err.body.message : 'Failed to create project');
    }
  };

  const act = async (path: string, method: 'POST' | 'DELETE') => {
    await api(path, { method });
    await refetch();
  };

  const projects = useMemo(() => {
    let list = data?.projects ?? [];
    const q = search.trim().toLowerCase();
    if (q) list = list.filter((p) => p.name.toLowerCase().includes(q) || (p.package_name ?? '').toLowerCase().includes(q));
    const sorted = [...list];
    sorted.sort((a, b) => {
      switch (sort) {
        case 'name':
          return a.name.localeCompare(b.name);
        case 'score':
          return (b.last_score ?? -1) - (a.last_score ?? -1);
        case 'builds':
          return Number(b.build_count) - Number(a.build_count);
        default:
          return new Date(b.updated_at).getTime() - new Date(a.updated_at).getTime();
      }
    });
    return sorted;
  }, [data, search, sort]);

  return (
    <div>
      <PageHeader
        title="Projects"
        description="Each project holds its own protection profiles, builds, licenses and signing key."
        actions={
          <button className="btn btn-primary" onClick={() => setCreating((v) => !v)}>
            New project
          </button>
        }
      />

      {creating && (
        <Card className="mb-4 p-4">
          <form onSubmit={create} className="flex flex-wrap items-end gap-3">
            <div className="flex-1">
              <label className="mb-1 block text-xs text-muted" htmlFor="field-app--app--projects-page-tsx-1">Project name</label>
              <input className="input" value={name} onChange={(e) => setName(e.target.value)} required placeholder="Acme Wallet" id="field-app--app--projects-page-tsx-1" />
            </div>
            <div className="flex-1">
              <label className="mb-1 block text-xs text-muted" htmlFor="field-app--app--projects-page-tsx-2">Package name (optional)</label>
              <input className="input mono" value={pkg} onChange={(e) => setPkg(e.target.value)} placeholder="com.acme.wallet" id="field-app--app--projects-page-tsx-2" />
            </div>
            <button className="btn btn-primary">Create</button>
            {error && <div className="error-state w-full text-sm text-[var(--danger)]">{error}</div>}
          </form>
        </Card>
      )}

      {/* Tabs + controls */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex gap-1 border-b border-border">
          {TABS.map(([key, label]) => (
            <button
              key={key}
              onClick={() => setStatus(key)}
              className={`-mb-px border-b-2 px-3 py-2 text-sm transition-colors ${
                status === key ? 'border-accent text-fg' : 'border-transparent text-muted hover:text-fg'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2">
          <input
            className="input h-9 w-48 px-3 text-sm"
            placeholder="Search…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <select
            className="input h-9 w-auto px-3 text-sm"
            value={sort}
            onChange={(e) => setSort(e.target.value as Sort)}
          >
            <option value="updated">Last modified</option>
            <option value="name">Name</option>
            <option value="score">Security score</option>
            <option value="builds">Builds</option>
          </select>
        </div>
      </div>

      {loading ? (
        <Card className="loading-state state-message px-4 py-10  text-sm text-muted">Loading…</Card>
      ) : projects.length ? (
        <div className="grid gap-3 md:grid-cols-2">
          {projects.map((p) => (
            <ProjectCard
              key={p.id}
              p={p}
              status={status}
              onArchive={() => act(`/projects/${p.id}/archive`, 'POST')}
              onRestore={() => act(`/projects/${p.id}/restore`, 'POST')}
              onTrash={() => setConfirm({ kind: 'trash', project: p })}
              onPurge={() => setConfirm({ kind: 'purge', project: p })}
            />
          ))}
        </div>
      ) : status !== 'active' ? (
        <Card className="px-4 py-10 text-center text-sm text-muted">
          {status === 'trashed' ? 'Trash is empty.' : 'No archived projects.'}
        </Card>
      ) : (
        <EmptyState
          title={search ? 'No matching projects' : 'No projects yet'}
          description="Create a project, then upload your plugin jar, JVM artifact, APK or AAB to configure protection."
          action={
            <button className="btn btn-primary" onClick={() => setCreating(true)}>
              Create your first project
            </button>
          }
        />
      )}

      <ConfirmDialog
        open={confirm?.kind === 'trash'}
        title={`Delete "${confirm?.project.name}"?`}
        danger
        confirmLabel="Move to Trash"
        body={
          <>
            This moves the project and its {Number(confirm?.project.build_count ?? 0)} build(s) to the Trash. You can
            restore it later, or permanently delete it from the Trash tab.
          </>
        }
        onCancel={() => setConfirm(null)}
        onConfirm={async () => {
          await act(`/projects/${confirm!.project.id}`, 'DELETE');
          setConfirm(null);
        }}
      />
      <ConfirmDialog
        open={confirm?.kind === 'purge'}
        title={`Permanently delete "${confirm?.project.name}"?`}
        danger
        confirmLabel="Delete permanently"
        body={
          <>
            This permanently deletes the project, its {Number(confirm?.project.build_count ?? 0)} build(s), all
            artifacts and reports, and the stored files. <strong>This cannot be undone.</strong>
          </>
        }
        onCancel={() => setConfirm(null)}
        onConfirm={async () => {
          await act(`/projects/${confirm!.project.id}/purge`, 'POST');
          setConfirm(null);
        }}
      />
    </div>
  );
}

function ProjectCard({
  p,
  status,
  onArchive,
  onRestore,
  onTrash,
  onPurge,
}: {
  p: Project;
  status: StatusFilter;
  onArchive: () => void;
  onRestore: () => void;
  onTrash: () => void;
  onPurge: () => void;
}) {
  const menuItems =
    status === 'trashed'
      ? [
          { label: 'Restore', onSelect: onRestore },
          { label: 'Delete permanently', onSelect: onPurge, danger: true },
        ]
      : status === 'archived'
        ? [
            { label: 'Open', onSelect: () => (window.location.href = `/projects/${p.id}`) },
            { label: 'Restore', onSelect: onRestore },
            { label: 'Delete', onSelect: onTrash, danger: true },
          ]
        : [
            { label: 'Open', onSelect: () => (window.location.href = `/projects/${p.id}`) },
            { label: 'Archive', onSelect: onArchive },
            { label: 'Delete', onSelect: onTrash, danger: true },
          ];

  const inner = (
    <Card className={`p-4 ${status === 'active' ? 'transition-colors hover:border-[var(--accent)]' : ''}`}>
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="truncate font-medium">{p.name}</div>
          <div className="mono mt-0.5 truncate text-xs text-muted">{p.package_name ?? 'no package set'}</div>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {p.last_build_status && <StatusBadge status={p.last_build_status} />}
          <Menu items={menuItems} />
        </div>
      </div>
      <div className="mt-4 flex items-center gap-4 text-xs text-muted">
        <span>
          Security{' '}
          <span className={`font-semibold ${scoreColor(p.last_score)}`}>
            {p.last_score == null ? '—' : `${p.last_score}/100`}
          </span>
        </span>
        <span>·</span>
        <span>{Number(p.build_count)} build{Number(p.build_count) === 1 ? '' : 's'}</span>
        <span>·</span>
        <span>{p.last_build_at ? relativeTime(p.last_build_at) : 'No builds yet'}</span>
      </div>
    </Card>
  );

  // Only active/archived cards navigate on click; trashed cards are inert (menu only).
  return status === 'trashed' ? inner : <Link href={`/projects/${p.id}`}>{inner}</Link>;
}
