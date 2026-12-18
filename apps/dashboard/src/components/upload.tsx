'use client';

import { useRef, useState } from 'react';
import { api, ApiRequestError } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Card } from './ui';

interface AnalysisResult {
  kind: string;
  gradleVersion: string | null;
  androidGradlePlugin: string | null;
  compileSdk: number | null;
  minSdk: number | null;
  applicationIds: string[];
  modules: string[];
  buildVariants: string[];
  languages: string[];
  usesCompose: boolean;
  hasNativeLibraries: boolean;
  reflectionHeavy: boolean;
  libraries: Array<{ id: string; displayName: string; category: string }>;
  recommendations: Array<{ library: string; severity: string; message: string }>;
  minecraftPlugin?: {
    isPlugin: boolean;
    platform: string;
    name: string | null;
    version: string | null;
    main: string | null;
    classCount: number;
    vmAnalysis?: {
      mode: string;
      methodsAnalyzed: number;
      vmCompatible: number;
      selected: number;
      coveragePct: number;
      hasCompatibleMethods: boolean;
      selectedSelectors: string[];
    };
  } | null;
  notes: string[];
}

async function sha256Hex(file: File): Promise<string> {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest('SHA-256', buf);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function UploadPanel({
  projectId,
  onUploaded,
  onUploadStart,
}: {
  projectId: string;
  onUploaded: (uploadId: string, analysis: AnalysisResult | null) => void;
  onUploadStart?: () => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  const inFlight = useRef(false);
  const [uploading, setUploading] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [progress, setProgress] = useState<number | null>(null);
  const [status, setStatus] = useState<string>('');
  const [error, setError] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<AnalysisResult | null>(null);

  const handle = async (file: File) => {
    if (inFlight.current) return;
    setError(null);
    const ext = file.name.split('.').pop()?.toLowerCase();
    if (!['zip', 'apk', 'aab', 'jar', 'aar'].includes(ext ?? '')) {
      setError('Unsupported file type. Upload a .zip project, .apk, .aab, or a .jar/.aar library.');
      return;
    }
    inFlight.current = true;
    setUploading(true);
    setAnalysis(null);
    onUploadStart?.();
    try {
      setStatus('Requesting secure upload URL…');
      const { uploadId, upload } = await api<{ uploadId: string; upload: { url: string } }>(
        '/uploads',
        {
          method: 'POST',
          json: { projectId, filename: file.name, sizeBytes: file.size },
        },
      );

      setStatus('Uploading to private storage…');
      await new Promise<void>((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open('PUT', upload.url);
        xhr.upload.onprogress = (e) =>
          e.lengthComputable && setProgress(Math.round((e.loaded / e.total) * 100));
        xhr.onload = () =>
          xhr.status < 300 ? resolve() : reject(new Error(`upload failed (${xhr.status})`));
        xhr.onerror = () => reject(new Error('network error during upload'));
        xhr.send(file);
      });

      setStatus('Verifying & analyzing project…');
      const sha = await sha256Hex(file).catch(() => undefined);
      const res = await api<{ analysis: AnalysisResult | null }>(`/uploads/${uploadId}/complete`, {
        method: 'POST',
        json: { sha256: sha },
      });
      setAnalysis(res.analysis);
      setStatus('Upload complete.');
      setProgress(null);
      onUploaded(uploadId, res.analysis);
    } catch (err) {
      setProgress(null);
      setStatus('');
      setError(err instanceof ApiRequestError ? err.body.message : (err as Error).message);
    } finally {
      inFlight.current = false;
      setUploading(false);
    }
  };

  return (
    <div>
      <div
        role="button"
        tabIndex={0}
        aria-label="Choose an artifact to upload"
        aria-disabled={uploading}
        onKeyDown={(event) => {
          if (!uploading && (event.key === 'Enter' || event.key === ' ')) {
            event.preventDefault();
            inputRef.current?.click();
          }
        }}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          if (e.dataTransfer.files[0]) void handle(e.dataTransfer.files[0]);
        }}
        onClick={() => { if (!uploading) inputRef.current?.click(); }}
        className={`card flex cursor-pointer flex-col items-center justify-center gap-2 border-dashed px-6 py-12 text-center transition-colors ${
          dragging ? 'border-[var(--accent)] bg-[var(--surface-2)]' : ''
        }`}
      >
        <svg
          viewBox="0 0 24 24"
          className="h-8 w-8 text-muted"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.5"
        >
          <path d="M12 16V4M6 10l6-6 6 6M4 20h16" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        <div className="text-sm font-medium">{uploading ? 'Uploading artifact…' : 'Choose a file or drop it here'}</div>
        <div className="text-xs text-muted">Project ZIP, APK, AAB, JAR, or AAR</div>
        <input
          ref={inputRef}
          type="file"
          aria-label="Project or library file"
          accept=".zip,.apk,.aab,.jar,.aar"
          className="hidden"
          disabled={uploading}
          onChange={(event) => {
            const file = event.target.files?.[0];
            event.target.value = '';
            if (file) void handle(file);
          }}
        />
      </div>

      {progress !== null && (
        <div className="mt-3">
          <div
            role="progressbar"
            aria-label="Upload progress"
            aria-valuenow={progress}
            aria-valuemin={0}
            aria-valuemax={100}
            className="h-1.5 overflow-hidden bg-[var(--surface-2)]"
          >
            <div className="h-full bg-accent transition-all" style={{ width: `${progress}%` }} />
          </div>
        </div>
      )}
      <div role="status" className="mt-2 text-sm text-muted">
        {status}
      </div>
      {error && (
        <div role="alert" className="error-state mt-2 text-sm text-[var(--danger)]">
          {error}
        </div>
      )}

      {analysis && <AnalysisView analysis={analysis} />}
    </div>
  );
}

function AnalysisView({ analysis }: { analysis: AnalysisResult }) {
  // Only surface Polymorphic-VM analysis when the org's plan actually includes
  // virtualization — a free/lower plan should see no trace of features it can't use.
  const { data: planCaps } = useApi<{ capabilities: string[] }>('/me/plan-capabilities');
  const vmAllowed = planCaps?.capabilities?.includes('virtualization') ?? false;
  const rows: Array<[string, string]> = [
    ['Detected', analysis.kind.replace('_', ' ')],
    ['Gradle', analysis.gradleVersion ?? '—'],
    ['Android Gradle Plugin', analysis.androidGradlePlugin ?? '—'],
    ['Compile SDK', String(analysis.compileSdk ?? '—')],
    ['Min SDK', String(analysis.minSdk ?? '—')],
    ['Application IDs', analysis.applicationIds.join(', ') || '—'],
    ['Modules', analysis.modules.join(', ') || '—'],
    ['Languages', analysis.languages.join(', ') || '—'],
  ];
  return (
    <Card className="mt-4 p-4">
      <div className="mb-3 text-sm font-semibold">Project analysis</div>
      <div className="grid grid-cols-2 gap-x-6 gap-y-1.5 text-sm">
        {rows.map(([k, v]) => (
          <div key={k} className="flex justify-between border-b border-border py-1">
            <span className="text-muted">{k}</span>
            <span className="mono text-right">{v}</span>
          </div>
        ))}
      </div>

      {analysis.minecraftPlugin && (
        <div className="mt-4 rounded-md border border-[var(--border)] bg-[var(--surface-2)] p-3">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-accent">
            <svg
              viewBox="0 0 24 24"
              className="h-4 w-4"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
            >
              <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z" />
            </svg>
            Minecraft Plugin: {analysis.minecraftPlugin.name ?? 'Plugin'} (
            {analysis.minecraftPlugin.platform})
          </div>
          <div className="mt-2 text-xs text-muted">
            Main class: <span className="mono text-fg">{analysis.minecraftPlugin.main ?? '—'}</span>{' '}
            · {analysis.minecraftPlugin.classCount} classes
          </div>
          {vmAllowed && analysis.minecraftPlugin.vmAnalysis && (
            <div className="mt-2 text-xs">
              <span className="font-medium text-[var(--ok)]">
                ✓ Polymorphic VM Scanner: {analysis.minecraftPlugin.vmAnalysis.selected} /{' '}
                {analysis.minecraftPlugin.vmAnalysis.methodsAnalyzed} method(s) (
                {analysis.minecraftPlugin.vmAnalysis.coveragePct}%)
              </span>{' '}
              <span className="text-muted">eligible for safe virtualization.</span>
            </div>
          )}
        </div>
      )}

      {analysis.libraries.length > 0 && (
        <div className="mt-4">
          <div className="mb-2 text-xs uppercase tracking-wide text-muted">Detected libraries</div>
          <div className="flex flex-wrap gap-1.5">
            {analysis.libraries.map((l) => (
              <span
                key={l.id}
                className="rounded-md border border-border bg-[var(--surface-2)] px-2 py-0.5 text-xs"
              >
                {l.displayName}
              </span>
            ))}
          </div>
        </div>
      )}

      {analysis.recommendations.length > 0 && (
        <div className="mt-4 space-y-2">
          <div className="text-xs uppercase tracking-wide text-muted">
            Compatibility recommendations
          </div>
          {analysis.recommendations.map((r, i) => (
            <div
              key={i}
              className={`rounded-md border p-2.5 text-sm ${
                r.severity === 'warning'
                  ? 'border-[color-mix(in_srgb,var(--warn)_40%,var(--border))] bg-[color-mix(in_srgb,var(--warn)_8%,transparent)]'
                  : 'border-border bg-[var(--surface-2)]'
              }`}
            >
              <span className="font-medium">{r.library}:</span>{' '}
              <span className="text-muted">{r.message}</span>
            </div>
          ))}
          <p className="text-xs text-muted">
            Recommendations are suggestions — review and accept them in Protection Profiles. Nothing
            is applied automatically.
          </p>
        </div>
      )}
    </Card>
  );
}
