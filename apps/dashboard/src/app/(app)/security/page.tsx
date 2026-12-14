'use client';

import { useApi } from '@/lib/use-api';
import { Card, PageHeader } from '@/components/ui';

interface Entry {
  action: string;
  summary: string;
  actor_label: string;
  created_at: string;
}

export default function SecurityPage() {
  const { data } = useApi<{ entries: Entry[] }>('/audit');
  return (
    <div>
      <PageHeader
        title="Security"
        description="Immutable audit log. Entries cannot be edited or deleted from the application."
      />
      <Card>
        <table className="w-full text-sm">
          <tbody>
            {data?.entries.map((e, i) => (
              <tr key={i} className="border-b border-border last:border-0">
                <td className="px-4 py-2.5">
                  <span className="mono text-xs text-muted">{e.action}</span>
                </td>
                <td className="px-4 py-2.5">
                  <span className="font-medium">{e.actor_label}</span>{' '}
                  <span className="text-muted">{e.summary}</span>
                </td>
                <td className="px-4 py-2.5 text-right text-xs text-muted">
                  {new Date(e.created_at).toLocaleString()}
                </td>
              </tr>
            ))}
            {!data?.entries.length && (
              <tr>
                <td className="px-4 py-10 text-center text-sm text-muted" colSpan={3}>
                  No audit entries yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
