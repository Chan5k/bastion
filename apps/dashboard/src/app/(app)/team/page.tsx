'use client';

import { useState } from 'react';
import { api, ApiRequestError } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Badge, Card, PageHeader } from '@/components/ui';

interface Member {
  id: string;
  name: string;
  email: string;
  role: string;
}
interface Invitation {
  id: string;
  email: string;
  role: string;
  expires_at: string;
}

export default function TeamPage() {
  const { data, refetch } = useApi<{ members: Member[]; invitations: Invitation[] }>('/team');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState('developer');
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const invite = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setMsg(null);
    try {
      const res = await api<{ devToken?: string }>('/team/invitations', {
        method: 'POST',
        json: { email, role },
      });
      setEmail('');
      setMsg(res.devToken ? `Invitation created. Dev token: ${res.devToken}` : 'Invitation sent.');
      await refetch();
    } catch (err) {
      setError(err instanceof ApiRequestError ? err.body.message : 'Failed to invite');
    }
  };

  return (
    <div>
      <PageHeader title="Team" description="Members and their roles across this organization." />

      <Card className="mb-4 p-4">
        <div className="mb-3 text-sm font-semibold">Invite a member</div>
        <form onSubmit={invite} className="flex flex-wrap items-end gap-3">
          <div className="flex-1">
            <label className="mb-1 block text-xs text-muted" htmlFor="field-app--app--team-page-tsx-1">Email</label>
            <input className="input" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required id="field-app--app--team-page-tsx-1" />
          </div>
          <div>
            <label className="mb-1 block text-xs text-muted" htmlFor="field-app--app--team-page-tsx-2">Role</label>
            <select className="input" value={role} onChange={(e) => setRole(e.target.value)} id="field-app--app--team-page-tsx-2">
              <option value="admin">Admin</option>
              <option value="developer">Developer</option>
              <option value="viewer">Viewer</option>
            </select>
          </div>
          <button className="btn btn-primary">Send invite</button>
        </form>
        {msg && <div className="mono mt-2 break-all text-xs text-[var(--ok)]">{msg}</div>}
        {error && <div className="error-state mt-2 text-sm text-[var(--danger)]">{error}</div>}
      </Card>

      <Card className="mb-4">
        <div className="border-b border-border px-4 py-2.5 text-sm font-semibold">Members</div>
        <table className="w-full text-sm">
          <tbody>
            {data?.members.map((m) => (
              <tr key={m.id} className="border-b border-border last:border-0">
                <td className="px-4 py-2.5">
                  <div>{m.name}</div>
                  <div className="text-xs text-muted">{m.email}</div>
                </td>
                <td className="px-4 py-2.5 text-right">
                  <Badge>{m.role}</Badge>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>

      {data?.invitations.length ? (
        <Card>
          <div className="border-b border-border px-4 py-2.5 text-sm font-semibold">Pending invitations</div>
          <table className="w-full text-sm">
            <tbody>
              {data.invitations.map((i) => (
                <tr key={i.id} className="border-b border-border last:border-0">
                  <td className="px-4 py-2.5">{i.email}</td>
                  <td className="px-4 py-2.5">
                    <Badge>{i.role}</Badge>
                  </td>
                  <td className="px-4 py-2.5 text-right text-xs text-muted">
                    expires {new Date(i.expires_at).toLocaleDateString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      ) : null}
    </div>
  );
}
