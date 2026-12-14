'use client';

import { useState } from 'react';
import { api } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Badge, Card, PageHeader } from '@/components/ui';

interface ApiKey {
  id: string;
  name: string;
  description: string | null;
  prefix: string;
  scopes: string[];
  last_used_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

const KEY_PATH = '/api/v1/api-keys';

export default function ApiKeysPage() {
  const { data, refetch } = useApi<{ apiKeys: ApiKey[]; availableScopes: string[] }>(KEY_PATH);
  const { data: projectData } = useApi<{ projects: { id: string; name: string }[] }>('/projects');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [expiresAt, setExpiresAt] = useState('');
  const [projectId, setProjectId] = useState('');
  const [scopes, setScopes] = useState<string[]>(['build:start', 'build:read']);
  const [created, setCreated] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  const scopesForProject = (scope: string) =>
    !projectId || !/^(sentinel|security|billing):/.test(scope);
  const available = (data?.availableScopes ?? []).filter(scopesForProject);
  const selected = scopes.filter((scope) => available.includes(scope));

  const manage = async (action: () => Promise<void>) => {
    setPending(true);
    setError('');
    setCreated(null);
    try {
      await action();
      await refetch();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update the key.');
    } finally {
      setPending(false);
    }
  };

  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    await manage(async () => {
      const res = await api<{ secret: string }>(KEY_PATH, {
        method: 'POST',
        json: {
          name,
          description: description || null,
          projectId: projectId || null,
          scopes: selected,
          expiresAt: expiresAt ? new Date(expiresAt).toISOString() : null,
        },
      });
      setCreated(res.secret);
      setName('');
      setDescription('');
      setExpiresAt('');
    });
  };

  const revoke = (id: string) =>
    manage(async () => {
      await api(`${KEY_PATH}/${id}/revoke`, { method: 'POST' });
    });
  const rotate = (id: string) =>
    manage(async () => {
      const result = await api<{ secret: string }>(`${KEY_PATH}/${id}/rotate`, { method: 'POST' });
      setCreated(result.secret);
    });

  return (
    <div>
      <PageHeader
        title="API"
        description="Explicit scopes for CLI, CI/CD and API access. Sentinel uses organization-wide keys with Sentinel scopes; legacy Protect scopes grant no Sentinel access. Secrets are shown once."
      />

      <Card className="mb-4 p-4">
        <div className="mb-3 text-sm font-semibold">Create API key</div>
        <form onSubmit={create} className="space-y-3">
          <label className="label" htmlFor="api-key-name">
            Key name
          </label>
          <input
            id="api-key-name"
            className="input"
            placeholder="CI deploy key"
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={120}
            required
          />
          <label className="label" htmlFor="api-key-description">
            Description
          </label>
          <input
            id="api-key-description"
            className="input"
            value={description}
            maxLength={500}
            onChange={(e) => setDescription(e.target.value)}
          />
          <label className="label" htmlFor="api-key-project">
            Project
          </label>
          <select
            id="api-key-project"
            className="input"
            value={projectId}
            onChange={(e) => setProjectId(e.target.value)}
          >
            <option value="">Entire organization</option>
            {projectData?.projects.map((project) => (
              <option key={project.id} value={project.id}>
                {project.name}
              </option>
            ))}
          </select>
          <label className="label" htmlFor="api-key-expiry">
            Expires at (optional, local time)
          </label>
          <input
            id="api-key-expiry"
            className="input"
            type="datetime-local"
            value={expiresAt}
            onChange={(e) => setExpiresAt(e.target.value)}
          />
          <div className="flex flex-wrap gap-2">
            {available.map((s) => (
              <label
                key={s}
                className="flex cursor-pointer items-center gap-1.5 rounded-md border border-border px-2 py-1 text-xs"
              >
                <input
                  type="checkbox"
                  checked={scopes.includes(s)}
                  onChange={(e) =>
                    setScopes((prev) =>
                      e.target.checked ? [...prev, s] : prev.filter((x) => x !== s),
                    )
                  }
                />
                <span className="mono">{s}</span>
              </label>
            ))}
          </div>
          <button className="btn btn-primary" disabled={pending || !selected.length}>
            Create key
          </button>
        </form>
        {error && (
          <p role="alert" className="mt-3 text-sm text-[var(--danger)]">
            {error}
          </p>
        )}
        {created && (
          <div className="mt-3 rounded-md border border-[color-mix(in_srgb,var(--warn)_40%,var(--border))] bg-[color-mix(in_srgb,var(--warn)_8%,transparent)] p-3">
            <div className="text-xs text-muted">
              Copy this secret now — it will not be shown again.
            </div>
            <div className="mono mt-1 break-all text-sm">{created}</div>
          </div>
        )}
      </Card>

      <Card>
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-left text-xs text-muted">
              <th className="px-4 py-2.5 font-medium">Name</th>
              <th className="px-4 py-2.5 font-medium">Prefix</th>
              <th className="px-4 py-2.5 font-medium">Scopes</th>
              <th className="px-4 py-2.5 font-medium">Last used</th>
              <th className="px-4 py-2.5 font-medium">Expires</th>
              <th className="px-4 py-2.5"></th>
            </tr>
          </thead>
          <tbody>
            {data?.apiKeys.map((k) => (
              <tr key={k.id} className="border-b border-border last:border-0">
                <td className="px-4 py-2.5">
                  {k.name}
                  {k.description && <div className="text-xs text-muted">{k.description}</div>}
                </td>
                <td className="mono px-4 py-2.5 text-xs">{k.prefix}…</td>
                <td className="px-4 py-2.5">
                  <div className="flex flex-wrap gap-1">
                    {k.scopes.map((s) => (
                      <Badge key={s}>{s}</Badge>
                    ))}
                  </div>
                </td>
                <td className="px-4 py-2.5 text-xs text-muted">
                  {k.last_used_at ? new Date(k.last_used_at).toLocaleString() : 'never'}
                </td>
                <td className="px-4 py-2.5 text-xs text-muted">
                  {k.expires_at ? new Date(k.expires_at).toLocaleString() : '—'}
                </td>
                <td className="px-4 py-2.5 text-right">
                  {k.revoked_at ? (
                    <span className="text-xs text-muted">revoked</span>
                  ) : (
                    <div className="flex justify-end gap-3">
                      {(!k.expires_at || Date.parse(k.expires_at) > Date.now()) && (
                        <button className="text-xs" disabled={pending} onClick={() => rotate(k.id)}>
                          Rotate
                        </button>
                      )}
                      <button
                        className="text-xs text-[var(--danger)]"
                        disabled={pending}
                        onClick={() => revoke(k.id)}
                      >
                        Revoke
                      </button>
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
