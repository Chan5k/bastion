'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';

/**
 * Sub-navigation for the Platform Administration area. Kept entirely separate
 * from the normal workspace nav. Which tabs a given admin can actually use is
 * enforced server-side per permission; this just renders the section links.
 */
const TABS: Array<{ href: string; label: string }> = [
  { href: '/admin', label: 'Overview' },
  { href: '/admin/users', label: 'Users' },
  { href: '/admin/projects', label: 'Projects' },
  { href: '/admin/licenses', label: 'Licenses' },
  { href: '/admin/builds', label: 'Builds' },
  { href: '/admin/credits', label: 'Credits' },
  { href: '/admin/plans', label: 'Plans' },
  { href: '/admin/security', label: 'Security' },
  { href: '/admin/audit', label: 'Audit Log' },
  { href: '/admin/administrators', label: 'Administrators' },
  { href: '/admin/settings', label: 'Settings' },
];

export function AdminNav() {
  const path = usePathname();
  return (
    <div className="admin-nav mb-5 flex flex-wrap gap-1 border-b border-border pb-2">
      {TABS.map((t) => {
        const active = t.href === '/admin' ? path === '/admin' : path === t.href || path.startsWith(t.href + '/');
        return (
          <Link
            key={t.href}
            href={t.href}
            className={`rounded-md px-3 py-1.5 text-sm transition-colors ${
              active ? 'bg-[var(--accent-soft)] text-accent' : 'text-muted hover:bg-[var(--surface-2)] hover:text-fg'
            }`}
          >
            {t.label}
          </Link>
        );
      })}
    </div>
  );
}
