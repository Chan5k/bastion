'use client';

import { useEffect, useRef } from 'react';
import { usePathname } from 'next/navigation';
import { Sidebar } from './sidebar';
import { Topbar } from './topbar';

export function WorkspaceShell({
  children,
  className = '',
}: {
  children: React.ReactNode;
  className?: string;
}) {
  const path = usePathname();
  const content = useRef<HTMLElement>(null);

  useEffect(() => {
    if (content.current) content.current.scrollTop = 0;
  }, [path]);

  return (
    <div className={`app-shell flex overflow-hidden ${className}`}>
      <a href="#workspace" className="skip-link">
        Skip to content
      </a>
      <Sidebar />
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        <Topbar />
        <main
          ref={content}
          id="workspace"
          tabIndex={-1}
          className="app-workspace thin-scroll flex-1 overflow-y-auto"
        >
          <div className="app-content">{children}</div>
        </main>
      </div>
    </div>
  );
}
