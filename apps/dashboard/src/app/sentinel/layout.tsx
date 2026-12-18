import type { Metadata } from 'next';
import { WorkspaceShell } from '@/components/workspace-shell';
import './sentinel.css';

export const metadata: Metadata = {
  title: 'Bastion Sentinel — Java Security Workspace',
  robots: { index: false, follow: false },
};

export default function SentinelLayout({ children }: { children: React.ReactNode }) {
  return <WorkspaceShell className="sentinel-shell">{children}</WorkspaceShell>;
}
