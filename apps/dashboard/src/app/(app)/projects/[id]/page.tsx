'use client';

import { use, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { api, ApiRequestError } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Dialog, Badge, Card, ConfirmDialog, PageHeader, StatusBadge } from '@/components/ui';
import { UploadPanel } from '@/components/upload';
import { LicensingManager, type License } from '@/components/licensing-manager';

type Tab = 'overview' | 'licensing' | 'files' | 'builds' | 'settings';

interface Project {
  id: string;
  name: string;
  package_name: string | null;
  application_id: string | null;
  current_version: string | null;
  default_profile_id: string | null;
  licensing_enabled?: boolean;
  archived_at: string | null;
  deleted_at: string | null;
}
interface Profile {
  id: string;
  name: string;
  env: string;
  config?: { wholeJarEncryption?: { enabled?: boolean } };
}
interface Build {
  id: string;
  build_number: number;
  status: string;
  stage: string;
  created_at: string;
}

export default function ProjectPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const router = useRouter();
  const [tab, setTab] = useState<Tab>('overview');
  const { data: proj } = useApi<{ project: Project }>(`/projects/${id}`);
  const { data: profiles } = useApi<{ profiles: Profile[] }>(`/projects/${id}/profiles`);
  const { data: builds, refetch: refetchBuilds } = useApi<{ builds: Build[] }>(
    `/builds?projectId=${id}`,
  );
  const { data: licenses } = useApi<{ licenses: License[] }>(`/licenses?projectId=${id}`);
  // Advanced techniques (e.g. Polymorphic VM) are only offered when the ACTIVE
  // ORG's plan includes them. This is deliberately NOT bypassed for platform
  // admins: builds are always clamped to the org's plan, so offering VM on a free
  // org would be misleading even to an owner. (Server clamps regardless.)
  const { data: planCaps } = useApi<{ capabilities: string[] }>('/me/plan-capabilities');
  const vmAllowed = planCaps?.capabilities?.includes('virtualization') ?? false;

  const [uploadId, setUploadId] = useState<string | null>(null);
  const [uploadKind, setUploadKind] = useState<string | null>(null);
  const [uploadAnalysis, setUploadAnalysis] = useState<any>(null);
  const [showVmPrompt, setShowVmPrompt] = useState(false);
  const [profileId, setProfileId] = useState<string>('');
  const [licenseId, setLicenseId] = useState<string>('');
  const [format, setFormat] = useState<'aab' | 'apk' | 'both'>('aab');
  // A jar/aar library always yields an obfuscated JAR — the apk/aab choice
  const isLibrary = uploadKind === 'jar' || uploadKind === 'aar';
  const [env, setEnv] = useState<'production' | 'staging' | 'development'>('production');
  const [skipLoadTest, setSkipLoadTest] = useState(false);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const p = proj?.project;
  const activeProfile = profileId || p?.default_profile_id || profiles?.profiles[0]?.id || '';
  const wholeJarRequiresLicense =
    profiles?.profiles.find((pr) => pr.id === activeProfile)?.config?.wholeJarEncryption?.enabled ??
    false;

  const triggerBuild = async (overrideProfileId?: string) => {
    const targetProfile = overrideProfileId || activeProfile;
    if (!uploadId || !targetProfile) return;
    if (
      profiles?.profiles.find((pr) => pr.id === targetProfile)?.config?.wholeJarEncryption
        ?.enabled &&
      !licenseId
    ) {
      setError('Whole-jar protection requires an active linked license for online key release.');
      return;
    }
    setStarting(true);
    setError(null);
    try {
      const res = await api<{ build: { id: string } }>(`/projects/${id}/builds`, {
        method: 'POST',
        json: {
          uploadId,
          protectionProfileId: targetProfile,
          outputFormat: format,
          profileEnv: env,
          licenseId: licenseId || undefined,
          skipLoadTest: skipLoadTest ? true : undefined,
        },
      });
      await refetchBuilds();
      router.push(`/builds/${res.build.id}`);
    } catch (err) {
      setError(
        err instanceof ApiRequestError
          ? `${err.body.message}${err.body.suggestion ? ` — ${err.body.suggestion}` : ''}`
          : 'Failed to start build',
      );
    } finally {
      setStarting(false);
    }
  };

  const handleStartBuildClick = () => {
    // Only surface the Polymorphic VM prompt when the plan actually includes it.
    if (vmAllowed && uploadAnalysis?.minecraftPlugin?.vmAnalysis?.hasCompatibleMethods) {
      setShowVmPrompt(true);
    } else {
      void triggerBuild();
    }
  };

  const handleVmChoice = (proceedWithVm: boolean) => {
    setShowVmPrompt(false);
    let chosenProfile = activeProfile;
    if (proceedWithVm) {
      const vmProf = profiles?.profiles.find(
        (pr) =>
          pr.name.toLowerCase().includes('maximum') ||
          pr.name.toLowerCase().includes('advanced') ||
          (pr as any).config?.code?.virtualization,
      );
      if (vmProf) chosenProfile = vmProf.id;
    } else {
      const safeProf = profiles?.profiles.find(
        (pr) =>
          pr.name.toLowerCase().includes('safe') ||
          (pr as any).config?.code?.virtualization === false,
      );
      if (safeProf) chosenProfile = safeProf.id;
    }
    void triggerBuild(chosenProfile);
  };

  const tabs: Tab[] = ['overview', 'licensing', 'files', 'builds', 'settings'];

  return (
    <div>
      <div className="project-breadcrumb mb-2 text-sm text-muted" title={p?.name}>
        <Link href="/projects" className="hover:text-fg">
          Projects
        </Link>{' '}
        / {p?.name ?? '…'}
      </div>
      <PageHeader
        title={p?.name ?? 'Project'}
        description={p?.package_name ?? undefined}
        actions={
          <>
            <Link href={`/profiles?projectId=${id}`} className="btn project-action-button">
              Configure protection
            </Link>
            <button onClick={() => setTab('files')} className="btn btn-primary project-action-button">
              Add artifact
            </button>
          </>
        }
      />

      <div className="project-tabs mb-6 flex gap-1 border-b border-border">
        {tabs.map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            aria-pressed={tab === t}
            className={`-mb-px border-b-2 px-3 py-2 text-sm capitalize transition-colors ${
              tab === t
                ? 'border-accent font-medium text-fg'
                : 'border-transparent text-muted hover:text-fg'
            }`}
          >
            {t === 'files' ? 'Artifacts' : t}
          </button>
        ))}
      </div>

      {tab === 'licensing' && (
        <LicensingManager
          projectId={id}
          projectName={p?.name}
          packageOrProduct={p?.application_id || p?.package_name || p?.name}
        />
      )}

      {tab === 'overview' && p && (
        <div className="project-start card">
          <div>
            <h2>Protect a release</h2>
            <p>Upload an artifact, select a protection profile, then review the build and its outputs.</p>
          </div>
          <button className="btn" onClick={() => setTab('files')}>Open artifacts</button>
        </div>
      )}
      {tab === 'overview' && (
        <div className="grid gap-4 md:grid-cols-2">
          <Card className="p-4">
            <div className="mb-3 text-sm font-semibold">Details</div>
            <dl className="space-y-2 text-sm">
              {[
                ['Package', p?.package_name],
                ['Application ID', p?.application_id],
                ['Version', p?.current_version],
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between border-b border-border py-1">
                  <dt className="text-muted">{k}</dt>
                  <dd className="mono">{v ?? '—'}</dd>
                </div>
              ))}
            </dl>
          </Card>
          <Card className="p-4">
            <div className="mb-3 text-sm font-semibold">Protection profiles</div>
            <div className="space-y-2">
              {profiles?.profiles.map((pr) => (
                <div key={pr.id} className="flex items-center justify-between text-sm">
                  <span>{pr.name}</span>
                  <Badge>{pr.env}</Badge>
                </div>
              ))}
            </div>
          </Card>
        </div>
      )}

      {tab === 'files' && (
        <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr),var(--detail-width)]">
          <div>
            <h2 className="mb-3 text-sm font-semibold">1. Upload an artifact</h2>
            <UploadPanel
              projectId={id}
              onUploadStart={() => {
                setUploadId(null);
                setUploadKind(null);
                setUploadAnalysis(null);
                setError(null);
              }}
              onUploaded={(uid, analysis) => {
                setUploadId(uid);
                setUploadKind(analysis?.kind ?? null);
                setUploadAnalysis(analysis);
              }}
            />
          </div>
          <Card className="h-fit p-4">
            <div className="mb-3 text-sm font-semibold">2. Configure and run</div>
            <div className="space-y-3 text-sm">
              <div>
                <label className="mb-1 block text-xs text-muted">Upload</label>
                <div
                  className={`mono rounded-md border border-border px-2 py-1.5 text-xs ${uploadId ? '' : 'text-muted'}`}
                >
                  {uploadId ? `${uploadId.slice(0, 8)}… ready` : 'Waiting for an artifact'}
                </div>
              </div>
              <div>
                <label
                  className="mb-1 block text-xs text-muted"
                  htmlFor="field-app--app--projects--id--page-tsx-1"
                >
                  Protection profile
                </label>
                <select
                  className="input"
                  value={activeProfile}
                  onChange={(e) => setProfileId(e.target.value)}
                  id="field-app--app--projects--id--page-tsx-1"
                >
                  {profiles?.profiles.map((pr) => (
                    <option key={pr.id} value={pr.id}>
                      {pr.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label
                  className="mb-1 block text-xs text-muted"
                  htmlFor="field-app--app--projects--id--page-tsx-2"
                >
                  Environment
                </label>
                <select
                  className="input"
                  value={env}
                  onChange={(e) => setEnv(e.target.value as typeof env)}
                  id="field-app--app--projects--id--page-tsx-2"
                >
                  <option value="production">Production</option>
                  <option value="staging">Staging</option>
                  <option value="development">Development</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs text-muted">Output format</label>
                {isLibrary ? (
                  <div className="rounded-md border border-border bg-[var(--surface-2)] px-2 py-1.5 text-xs text-muted">
                    Obfuscated JAR — library input yields a protected .jar (APK/AAB apply to app
                    builds).
                  </div>
                ) : (
                  <select
                    className="input"
                    value={format}
                    onChange={(e) => setFormat(e.target.value as typeof format)}
                  >
                    <option value="aab">AAB</option>
                    <option value="apk">APK</option>
                    <option value="both">Both</option>
                  </select>
                )}
              </div>
              {licenses?.licenses && licenses.licenses.length > 0 && (
                <div>
                  <label
                    className="mb-1 block text-xs text-muted"
                    htmlFor="field-app--app--projects--id--page-tsx-3"
                  >
                    Bind Commercial License{' '}
                    {wholeJarRequiresLicense ? '(Required for whole-jar)' : '(Optional)'}
                  </label>
                  <select
                    className="input mono text-xs"
                    value={licenseId}
                    onChange={(e) => setLicenseId(e.target.value)}
                    id="field-app--app--projects--id--page-tsx-3"
                  >
                    <option value="" disabled={wholeJarRequiresLicense}>
                      None (Protect without embedded license)
                    </option>
                    {licenses.licenses
                      .filter((l) => l.status === 'active')
                      .map((l) => (
                        <option key={l.id} value={l.id}>
                          {l.license_key} ({l.customer_name || l.name || l.tier})
                        </option>
                      ))}
                  </select>
                </div>
              )}
              {wholeJarRequiresLicense &&
                !licenses?.licenses?.some((l) => l.status === 'active') && (
                  <p className="text-xs text-muted">
                    Create an active license before starting this build.
                  </p>
                )}
              {(uploadAnalysis?.minecraftPlugin?.isPlugin || isLibrary) && (
                <label className="flex cursor-pointer select-none items-center gap-2 py-1 text-xs text-muted">
                  <input
                    type="checkbox"
                    className="rounded border-border"
                    checked={skipLoadTest}
                    onChange={(e) => setSkipLoadTest(e.target.checked)}
                  />
                  <span>
                    Skip server load test (runtime compatibility unverified; rename rollback
                    unavailable)
                  </span>
                </label>
              )}
              <button
                className="btn btn-primary w-full justify-center"
                disabled={!uploadId || starting}
                onClick={handleStartBuildClick}
              >
                {starting ? 'Queuing…' : `Protect ${isLibrary ? 'JAR' : 'app'}`}
              </button>
              {error && <div className="error-state text-xs text-[var(--danger)]">{error}</div>}
            </div>
          </Card>
        </div>
      )}

      {showVmPrompt && uploadAnalysis?.minecraftPlugin?.vmAnalysis && (
        <Dialog
          open
          title="Polymorphic VM protection"
          onClose={() => setShowVmPrompt(false)}
          className="dialog-wide"
          showHeader={false}
        >
          <div className="flex items-center gap-2 text-base font-semibold text-[var(--ok)]">
            <svg
              viewBox="0 0 24 24"
              className="h-5 w-5"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
            >
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
            Polymorphic VM Obfuscation Available
          </div>
          <p className="mt-2 text-sm text-muted">
            Bastion scanned{' '}
            <strong className="text-fg">
              {uploadAnalysis.minecraftPlugin.name ?? 'this plugin'}
            </strong>{' '}
            and detected that{' '}
            <strong className="text-[var(--ok)]">
              {uploadAnalysis.minecraftPlugin.vmAnalysis.selected} /{' '}
              {uploadAnalysis.minecraftPlugin.vmAnalysis.methodsAnalyzed} method(s) (
              {uploadAnalysis.minecraftPlugin.vmAnalysis.coveragePct}%)
            </strong>{' '}
            are 100% compatible with Polymorphic VM Obfuscation without breaking Minecraft
            lifecycle, commands, or runtime events.
          </p>

          <div className="mt-3 max-h-36 overflow-y-auto rounded-md border border-border bg-[var(--surface-2)] p-2.5 text-xs">
            <div className="mb-1 font-medium text-muted">Compatible candidate methods:</div>
            <ul className="mono space-y-1 text-muted">
              {uploadAnalysis.minecraftPlugin.vmAnalysis.selectedSelectors
                ?.slice(0, 8)
                .map((s: string) => (
                  <li key={s} className="truncate text-fg">
                    ✓ {s}
                  </li>
                ))}
              {(uploadAnalysis.minecraftPlugin.vmAnalysis.selectedSelectors?.length ?? 0) > 8 && (
                <li className="text-muted">
                  …and {uploadAnalysis.minecraftPlugin.vmAnalysis.selectedSelectors.length - 8} more
                </li>
              )}
            </ul>
          </div>

          <p className="mt-3 text-xs text-muted">
            Do you want to proceed with Polymorphic VM obfuscation for these methods?
          </p>

          <div className="mt-5 flex justify-end gap-2">
            <button className="btn" onClick={() => handleVmChoice(false)}>
              Protect without VM
            </button>
            <button className="btn btn-primary" onClick={() => handleVmChoice(true)}>
              Proceed with Polymorphic VM
            </button>
          </div>
        </Dialog>
      )}

      {tab === 'builds' && (
        <Card>
          {builds?.builds.length ? (
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs text-muted">
                  <th className="px-4 py-2.5 font-medium">Build</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 font-medium">Stage</th>
                  <th className="px-4 py-2.5 font-medium">Created</th>
                </tr>
              </thead>
              <tbody>
                {builds.builds.map((b) => (
                  <tr
                    key={b.id}
                    className="border-b border-border last:border-0 hover:bg-[var(--surface-2)]"
                  >
                    <td className="px-4 py-2.5">
                      <Link href={`/builds/${b.id}`} className="text-accent hover:underline">
                        #{b.build_number}
                      </Link>
                    </td>
                    <td className="px-4 py-2.5">
                      <StatusBadge status={b.status} />
                    </td>
                    <td className="px-4 py-2.5 text-muted">{b.stage}</td>
                    <td className="px-4 py-2.5 text-muted">
                      {new Date(b.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <div className="px-4 py-10 text-center text-sm text-muted">
              No builds yet. Upload a project in the Artifacts tab and start one.
            </div>
          )}
        </Card>
      )}

      {tab === 'settings' && <ProjectSettings id={id} project={p} />}
    </div>
  );
}

function ProjectSettings({ id, project }: { id: string; project?: Project }) {
  const router = useRouter();
  const [name, setName] = useState(project?.name ?? '');
  const [saved, setSaved] = useState(false);
  const [confirmTrash, setConfirmTrash] = useState(false);
  const archived = !!project?.archived_at;

  const save = async () => {
    await api(`/projects/${id}`, { method: 'PATCH', json: { name } });
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  };

  return (
    <div className="grid gap-4 md:grid-cols-2">
      <Card className="p-4">
        <div className="mb-3 text-sm font-semibold">Project name</div>
        <input className="input" value={name} onChange={(e) => setName(e.target.value)} />
        <button className="btn btn-primary mt-3" onClick={save}>
          {saved ? 'Saved' : 'Save'}
        </button>
        <p className="mt-3 text-xs text-muted">
          Renaming the project doesn&apos;t touch your package, application ID or plugin name — only
          how the project is labelled in Bastion.
        </p>
      </Card>
      <Card className="border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] p-4">
        <div className="mb-1 text-sm font-semibold text-[var(--danger)]">Danger zone</div>
        <p className="mb-3 text-sm text-muted">
          {archived
            ? 'This project is archived — restore it to build again, or move it to the trash.'
            : 'Archiving hides the project and stops new builds; you can restore it anytime. Deleting moves it to the Trash, where it can be restored or permanently removed.'}
        </p>
        <div className="flex flex-wrap gap-2">
          <button
            className="btn"
            onClick={async () => {
              await api(`/projects/${id}/${archived ? 'restore' : 'archive'}`, { method: 'POST' });
              router.push('/projects');
            }}
          >
            {archived ? 'Restore project' : 'Archive project'}
          </button>
          <button className="btn btn-danger" onClick={() => setConfirmTrash(true)}>
            Delete project
          </button>
        </div>
      </Card>

      <ConfirmDialog
        open={confirmTrash}
        title={`Delete "${project?.name}"?`}
        danger
        confirmLabel="Move to Trash"
        body={
          <>
            This moves the project and all its builds, licenses and artifacts to the Trash. You can
            restore it later, or permanently delete it from the Projects → Trash tab.
          </>
        }
        onCancel={() => setConfirmTrash(false)}
        onConfirm={async () => {
          await api(`/projects/${id}`, { method: 'DELETE' });
          router.push('/projects');
        }}
      />
    </div>
  );
}
