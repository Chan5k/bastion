import { Sidebar } from '@/components/sidebar';
import { Topbar } from '@/components/topbar';

export default function AppLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="app-shell flex overflow-hidden">
      <a href="#workspace" className="skip-link">Skip to content</a>
      <Sidebar />
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        <Topbar />
        <main id="workspace" tabIndex={-1} className="app-workspace thin-scroll flex-1 overflow-y-auto">
          <div className="app-content">{children}</div>
        </main>
      </div>
    </div>
  );
}
