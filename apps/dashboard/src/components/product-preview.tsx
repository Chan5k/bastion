'use client';

import { useState } from 'react';
import Link from 'next/link';
import { BookOpen, CheckCircle2, FileArchive, Download, RotateCcw } from 'lucide-react';
import { BrandLockup } from './brand';
import { APP_NAV } from './navigation';
import { BuildPipeline } from './build-pipeline';
import { Card, Dialog, StatusBadge, Tabs, SidebarItem } from './ui';

const LOGS = [
  ['14:22:11', 'Plugin uploaded successfully'],
  ['14:22:12', 'Analyzing bytecode and plugin entry points'],
  ['14:22:18', 'Applying the selected protection profile'],
  ['14:22:41', 'Validating bytecode and license verification'],
  ['14:22:45', 'Build completed successfully'],
];
const TABS = ['Build Log', 'Validation', 'Protection', 'License', 'Summary'].map((label) => ({
  value: label,
  label,
}));

export function PreviewSidebar({ active = '/builds' }: { active?: string }) {
  return (
    <aside className="preview-sidebar">
      <BrandLockup />
      <nav aria-label="Example workspace">
        {APP_NAV.filter((item) => !['/billing', '/team'].includes(item.href)).map((item) => (
          <SidebarItem key={item.href} {...item} active={item.href === active} />
        ))}
      </nav>
    </aside>
  );
}

export function ProductPreview() {
  const [tab, setTab] = useState('Build Log');
  const [outputs, setOutputs] = useState(false);
  const [replay, setReplay] = useState(0);
  const stages = ['Upload', 'Analyze', 'Protect', 'Validate', 'Build'].map((label, i) => ({
    label,
    state: 'complete' as const,
    detail: ['MyPlugin.jar', 'Bytecode checked', 'Profile applied', 'Checks passed', 'Complete'][i],
  }));
  return (
    <div
      className="product-preview"
      id="live-demo"
      aria-label="Interactive example of a Bastion build"
    >
      <PreviewSidebar />
      <div className="preview-content">
        <div className="preview-heading">
          <div>
            <h2>Build &amp; Protect</h2>
            <p>Transform your plugin into a secure, production-ready build.</p>
          </div>
          <Link href="/docs/quickstart" className="btn preview-docs">
            <BookOpen size={12} />
            Documentation
          </Link>
        </div>
        <Card className="preview-pipeline">
          <BuildPipeline stages={stages} compact />
        </Card>
        <Card className="preview-build">
          <div className="preview-artifact">
            <span className="artifact-icon">
              <FileArchive size={21} aria-hidden="true" />
            </span>
            <div>
              <strong>MyPlugin.jar</strong>
              <small>1.4 MB · Paper / Spigot · Java 17</small>
            </div>
            <StatusBadge status="complete" />
            <button className="btn btn-primary" onClick={() => setOutputs(true)}>
              <Download size={13} />
              Build outputs
            </button>
          </div>
          <Tabs items={TABS} value={tab} onChange={setTab} label="Example build details" />
          <div className="preview-tab-content" role="tabpanel" aria-label={tab} key={replay}>
            {tab === 'Build Log' ? (
              <ol className="preview-logs">
                {LOGS.map(([time, message]) => (
                  <li key={time}>
                    <CheckCircle2 size={12} aria-hidden="true" />
                    <time>{time}</time>
                    <span>{message}</span>
                  </li>
                ))}
              </ol>
            ) : tab === 'Validation' ? (
              <div className="preview-checks">
                <CheckCircle2 size={20} />
                <strong>Validation passed</strong>
                <p>
                  Bytecode verified. The example plugin enabled successfully in a Paper load test.
                </p>
                <span className="text-muted">Load testing is optional in real builds.</span>
              </div>
            ) : tab === 'Protection' ? (
              <dl className="preview-details">
                <div>
                  <dt>Profile</dt>
                  <dd>Production protection</dd>
                </div>
                <div>
                  <dt>String protection</dt>
                  <dd>Applied</dd>
                </div>
                <div>
                  <dt>Identifier renaming</dt>
                  <dd>Applied</dd>
                </div>
                <div>
                  <dt>Integrity checks</dt>
                  <dd>Included</dd>
                </div>
              </dl>
            ) : tab === 'License' ? (
              <div className="preview-checks">
                <CheckCircle2 size={20} />
                <strong>License verification included</strong>
                <p>
                  Project-bound signed licenses with server binding and an offline grace period.
                </p>
              </div>
            ) : (
              <dl className="preview-details">
                <div>
                  <dt>Protected artifact</dt>
                  <dd>MyPlugin-protected.jar</dd>
                </div>
                <div>
                  <dt>Duration</dt>
                  <dd>34 seconds</dd>
                </div>
                <div>
                  <dt>Outputs</dt>
                  <dd>JAR, report, private mapping</dd>
                </div>
                <div>
                  <dt>Build</dt>
                  <dd>Completed</dd>
                </div>
              </dl>
            )}
          </div>
        </Card>
        <div className="preview-caption">
          <span>Example build · illustrative data</span>
          <button
            onClick={() => {
              setTab('Build Log');
              setReplay((value) => value + 1);
            }}
            aria-label="Reset example build"
          >
            <RotateCcw size={11} />
            Reset demo
          </button>
        </div>
      </div>
      <Dialog open={outputs} title="Example build outputs" onClose={() => setOutputs(false)}>
        <p className="text-sm text-muted">
          A successful Bastion build provides your protected artifact, a protection report and a
          private debugging map. This preview uses an example plugin.
        </p>
        <ul className="output-list">
          <li>
            <FileArchive size={16} />
            MyPlugin-protected.jar
            <StatusBadge status="complete" />
          </li>
          <li>
            <BookOpen size={16} />
            security-report.json
          </li>
          <li>
            <BookOpen size={16} />
            mapping.txt<span className="badge">Private</span>
          </li>
        </ul>
        <Link href="/register" className="btn btn-primary">
          Build your own plugin →
        </Link>
      </Dialog>
    </div>
  );
}
