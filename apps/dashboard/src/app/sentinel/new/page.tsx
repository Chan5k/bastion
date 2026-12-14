'use client';
import { useEffect, useState, useRef } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useApi } from '@/lib/use-api';
import { PageHeader } from '@/components/ui';
import { SentinelError } from '@/components/sentinel-workspace';
export default function NewScan() {
  const router = useRouter();
  const projects = useApi<{ projects: { id: string; name: string }[] }>('/sentinel/projects');
  const billing = useApi<any>('/sentinel/billing');
  const [project, setProject] = useState(''),
    [kind, setKind] = useState('jar'),
    [file, setFile] = useState<File | null>(null),
    [ai, setAi] = useState(false),
    [publicTestConfirmed, setPublicTestConfirmed] = useState(false),
    [dependencies, setDependencies] = useState(true),
    [progress, setProgress] = useState<number | null>(null),
    [error, setError] = useState('');
  const request = useRef<XMLHttpRequest | null>(null);
  useEffect(() => {
    const chosen = new URLSearchParams(window.location.search).get('project');
    setProject(
      projects.data?.projects.some((p) => p.id === chosen)
        ? chosen!
        : (projects.data?.projects[0]?.id ?? ''),
    );
  }, [projects.data]);
  useEffect(() => () => request.current?.abort(), []);
  const idempotency = useRef('');
  useEffect(() => {
    idempotency.current = crypto.randomUUID();
  }, [file, project, kind, ai, dependencies, publicTestConfirmed]);
  useEffect(() => setPublicTestConfirmed(false), [file]);
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!file || !project) return;
    if (ai && billing.data?.aiPublicTestOnly && !publicTestConfirmed) {
      setError(
        'Confirm that this artifact is public/test code without confidential, personal or customer data.',
      );
      return;
    }
    setError('');
    const max = Math.min(billing.data?.limits.artifactBytes ?? 32 * 1024 ** 2, 256 * 1024 ** 2);
    if (file.size > max) {
      setError(`Artifact exceeds the ${Math.floor(max / 1024 ** 2)} MiB plan limit.`);
      return;
    }
    if (!/^[\w. ()-]+\.(jar|zip)$/i.test(file.name)) {
      setError(
        'Use a .jar or .zip filename with letters, numbers, spaces, dots, parentheses or hyphens.',
      );
      return;
    }
    const xhr = new XMLHttpRequest();
    request.current = xhr;
    xhr.open('POST', `/api/sentinel/projects/${project}/scans`);
    xhr.withCredentials = true;
    xhr.setRequestHeader('content-type', 'application/octet-stream');
    xhr.setRequestHeader('x-idempotency-key', idempotency.current || crypto.randomUUID());
    const org = localStorage.getItem('bastion.orgId');
    if (org) xhr.setRequestHeader('x-org-id', org);
    xhr.setRequestHeader('x-sentinel-kind', kind);
    xhr.setRequestHeader('x-sentinel-filename', file.name);
    xhr.setRequestHeader('x-sentinel-ai', String(ai));
    xhr.setRequestHeader('x-sentinel-ai-public-test', String(ai && publicTestConfirmed));
    xhr.setRequestHeader('x-sentinel-dependencies', String(dependencies));
    xhr.timeout = 120000;
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable) setProgress(Math.round((event.loaded / event.total) * 100));
    };
    xhr.onload = () => {
      setProgress(null);
      try {
        const data = JSON.parse(xhr.responseText);
        if (xhr.status >= 200 && xhr.status < 300) router.push(`/sentinel/scans/${data.scanId}`);
        else setError(data.error?.message ?? 'Upload failed.');
      } catch {
        setError('Upload response was invalid. Try again.');
      }
    };
    xhr.onerror = () => {
      setProgress(null);
      setError('Upload connection failed. Check your connection and retry.');
    };
    xhr.ontimeout = () => {
      setProgress(null);
      setError('Upload timed out. Check your scan list before retrying.');
    };
    xhr.onabort = () => setProgress(null);
    setProgress(0);
    xhr.send(file);
  };
  return (
    <>
      <PageHeader
        title="New security scan"
        description="Java source ZIPs, compiled JARs and Bukkit, Spigot or Paper plugins. Uploaded code is not executed."
      />
      <SentinelError error={error || projects.error || billing.error} />
      {projects.data && !projects.data.projects.length ? (
        <div className="sentinel-panel">
          <p>Create a Sentinel project before uploading an artifact.</p>
          <Link href="/sentinel/projects" className="btn btn-primary mt-4">
            Create a project
          </Link>
        </div>
      ) : (
        <form onSubmit={submit} className="sentinel-panel sentinel-form">
          <label>
            Project
            <select
              className="input"
              value={project}
              onChange={(e) => setProject(e.target.value)}
              required
            >
              {projects.data?.projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Input type
            <select className="input" value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="source">Java source project ZIP</option>
              <option value="jar">Compiled JAR</option>
              <option value="minecraft">Minecraft plugin JAR</option>
            </select>
          </label>
          <p>
            Minecraft descriptors and Spring Boot/nested structures are identified during scanning.
            Choose the input type you intend to assess.
          </p>
          <label>
            Artifact
            <input
              type="file"
              accept={kind === 'source' ? '.zip' : '.jar'}
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              required
            />
          </label>
          <fieldset>
            <legend>Scan configuration</legend>
            <label className="flex items-center gap-3">
              <input
                type="checkbox"
                checked={dependencies}
                onChange={(e) => setDependencies(e.target.checked)}
              />
              Check metadata-identified dependencies with OSV
            </label>
            <label className="flex items-center gap-3">
              <input
                type="checkbox"
                checked={ai}
                onChange={(e) => setAi(e.target.checked)}
                disabled={
                  !billing.data?.aiEnabled ||
                  !billing.data?.entitlement.ai_consent_at ||
                  !billing.data?.limits.aiPerMonth
                }
              />
              Request hosted Gemini investigation
            </label>
            {ai && billing.data?.aiPublicTestOnly && (
              <label className="flex items-start gap-3">
                <input
                  type="checkbox"
                  checked={publicTestConfirmed}
                  onChange={(e) => setPublicTestConfirmed(e.target.checked)}
                  required
                />
                <span>
                  This artifact is public/test code without confidential, personal or customer data.
                  I authorize minimized context to be sent to Google's free-tier Gemini service for
                  this development scan.
                </span>
              </label>
            )}
            <p>
              Dependency lookups transmit package coordinates and versions. Optional AI transmits
              minimized finding context to Google and requires a supporting plan and organization
              consent in Sentinel billing.
            </p>
            {billing.data?.aiPublicTestOnly && (
              <p className="sentinel-note">
                Gemini is enabled for local public/test code only. Confidential commercial code
                requires an approved paid processing arrangement.
              </p>
            )}
          </fieldset>
          {progress !== null && (
            <div role="status">
              <p>
                Uploading: {progress}%{progress === 100 ? ' · Saving and queueing…' : ''}
              </p>
              <progress value={progress} max={100} aria-label="Upload progress" />
            </div>
          )}
          <div className="page-actions">
            <button className="btn btn-primary" disabled={progress !== null || !file || !project}>
              {progress !== null ? 'Uploading…' : 'Upload and scan'}
            </button>
            {progress !== null && (
              <button type="button" className="btn" onClick={() => request.current?.abort()}>
                Cancel upload
              </button>
            )}
          </div>
          <p className="sentinel-note">
            Analysis is conservative. A completed scan does not establish that an application is
            secure. Original artifacts and derived reports expire under the deployment retention
            policy.
          </p>
        </form>
      )}
    </>
  );
}
