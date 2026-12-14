import { createHash } from 'node:crypto';
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { basename, join } from 'node:path';
import type { ArtifactKind, BuildStatus } from '@bastion/shared';
import { ApiClient, CliError } from './api-client.js';

export interface Project {
  id: string;
  name: string;
  package_name?: string | null;
  default_profile_id?: string | null;
}

export interface Profile {
  id: string;
  name: string;
  env?: string;
}

export interface Build {
  id: string;
  build_number?: number;
  status: BuildStatus;
  stage?: string;
  error_code?: string | null;
  error_message?: string | null;
  security_report?: { score?: { value?: number } } | null;
  score?: number | null;
}

export interface Artifact {
  id: string;
  kind: ArtifactKind;
  filename: string;
  size_bytes?: number;
}

export interface BuildResponse {
  build: Build;
  artifacts: Artifact[];
}

export interface ProtectOptions {
  projectId?: string;
  profileId?: string;
  output: 'aab' | 'apk' | 'jar';
  wait: boolean;
  outDir?: string;
  failOnScore?: number;
  pollIntervalMs?: number;
  log?: (message: string) => void;
}

export interface ProtectResult {
  build: Build;
  artifacts: Artifact[];
  downloaded: string[];
}

export async function listProjects(client: ApiClient): Promise<Project[]> {
  return (await client.request<{ projects: Project[] }>('/projects')).projects;
}

export async function listProfiles(client: ApiClient, projectId: string): Promise<Profile[]> {
  return (await client.request<{ profiles: Profile[] }>(`/projects/${projectId}/profiles`))
    .profiles;
}

export async function resolveProject(client: ApiClient, requestedId?: string): Promise<Project> {
  const projects = await listProjects(client);
  if (requestedId) {
    const project = projects.find((candidate) => candidate.id === requestedId);
    // Call the project endpoint even when the listing is unexpectedly sparse so
    // the API remains authoritative about scope mismatches (and returns its 404).
    if (!project) {
      await client.request(`/projects/${requestedId}/profiles`);
      return { id: requestedId, name: requestedId };
    }
    return project;
  }
  if (projects.length === 1) return projects[0]!;
  if (projects.length === 0) {
    throw new CliError(
      'No accessible projects were found.',
      1,
      'Check the API key scope or create a project.',
    );
  }
  throw new CliError(
    'More than one project is accessible; --project is required.',
    1,
    'Pass `--project <id>`, or use a project-scoped API key.',
  );
}

export async function protectFile(
  client: ApiClient,
  filePath: string,
  options: ProtectOptions,
): Promise<ProtectResult> {
  const log = options.log ?? console.log;
  const inputExtension = filePath.slice(filePath.lastIndexOf('.')).toLowerCase();
  if (inputExtension === '.apk' || inputExtension === '.aab') {
    throw new CliError(
      'Precompiled APK/AAB rewriting is not supported safely.',
      1,
      'Upload a Gradle source project ZIP, JVM JAR, or AAR instead.',
      'unsupported_artifact',
    );
  }
  const project = await resolveProject(client, options.projectId);
  const bytes = await readFile(filePath);
  const sizeBytes = (await stat(filePath)).size;
  const filename = basename(filePath);

  log(`Requesting upload for ${filename} (${sizeBytes} bytes)…`);
  const upload = await client.request<{
    uploadId: string;
    upload: { url: string };
  }>('/uploads', {
    method: 'POST',
    body: JSON.stringify({ projectId: project.id, filename, sizeBytes }),
  });
  await client.putSigned(
    upload.upload.url,
    bytes,
    filename.toLowerCase().endsWith('.zip') ? 'application/zip' : 'application/octet-stream',
  );
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  await client.request(`/uploads/${upload.uploadId}/complete`, {
    method: 'POST',
    body: JSON.stringify({ sha256 }),
  });
  log('Upload complete.');

  let profileId = options.profileId ?? project.default_profile_id ?? undefined;
  if (!profileId) {
    const profiles = await listProfiles(client, project.id);
    profileId = profiles[0]?.id;
  }
  if (!profileId) {
    throw new CliError(
      'No protection profile found for this project.',
      1,
      'Create a protection profile and retry.',
    );
  }

  // The existing API selects the JVM/JAR pipeline from the uploaded artifact;
  // its outputFormat schema remains apk|aab|both. Do not send a new contract value.
  const outputFormat = options.output === 'jar' ? 'aab' : options.output;
  const created = await client.request<{ build: Build }>(`/projects/${project.id}/builds`, {
    method: 'POST',
    body: JSON.stringify({
      uploadId: upload.uploadId,
      protectionProfileId: profileId,
      outputFormat,
    }),
  });
  log(
    `Queued build${created.build.build_number ? ` #${created.build.build_number}` : ''} (${created.build.id}).`,
  );

  if (!options.wait) return { build: created.build, artifacts: [], downloaded: [] };

  const result = await waitForBuild(client, created.build.id, {
    intervalMs: options.pollIntervalMs,
    log,
  });
  if (result.build.status !== 'succeeded') {
    throw new CliError(
      `Build ${result.build.status}${result.build.error_message ? `: ${result.build.error_message}` : '.'}`,
      2,
      result.build.error_code ? `Build error code: ${result.build.error_code}` : undefined,
      result.build.error_code ?? undefined,
    );
  }

  const downloaded = options.outDir
    ? await downloadArtifacts(client, created.build.id, result.artifacts, options.outDir, log)
    : [];
  const score = readScore(result.build);
  if (options.failOnScore !== undefined) {
    if (score === undefined) {
      throw new CliError(
        'The completed build has no security score.',
        3,
        'Inspect the build security report.',
      );
    }
    if (score < options.failOnScore) {
      throw new CliError(
        `Security score ${score} is below the required ${options.failOnScore}.`,
        3,
        'Review the security report and strengthen the protection profile.',
      );
    }
    log(`Security score ${score} meets the required ${options.failOnScore}.`);
  }

  return { ...result, downloaded };
}

export async function waitForBuild(
  client: ApiClient,
  buildId: string,
  options: { intervalMs?: number; log?: (message: string) => void } = {},
): Promise<BuildResponse> {
  const log = options.log ?? console.log;
  const intervalMs = options.intervalMs ?? 2_000;
  let cursor = 0;
  for (;;) {
    const lines = await client.request<{
      logs: Array<{
        id: number;
        stage?: string;
        level?: string;
        message: string;
      }>;
      cursor: number;
    }>(`/builds/${buildId}/logs?after=${cursor}`);
    for (const line of lines.logs) log(`[${line.stage ?? line.level ?? 'build'}] ${line.message}`);
    cursor = lines.cursor;

    const result = await getBuild(client, buildId);
    if (['succeeded', 'failed', 'cancelled'].includes(result.build.status)) {
      log(`Build ${result.build.status}.`);
      return result;
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
}

export async function getBuild(client: ApiClient, buildId: string): Promise<BuildResponse> {
  return client.request<BuildResponse>(`/builds/${buildId}`);
}

export async function getLogs(
  client: ApiClient,
  buildId: string,
): Promise<Array<{ message: string; stage?: string }>> {
  return (
    await client.request<{ logs: Array<{ message: string; stage?: string }> }>(
      `/builds/${buildId}/logs`,
    )
  ).logs;
}

export async function downloadArtifacts(
  client: ApiClient,
  buildId: string,
  artifacts: Artifact[],
  outDir: string,
  log: (message: string) => void = console.log,
): Promise<string[]> {
  await mkdir(outDir, { recursive: true });
  const paths: string[] = [];
  for (const artifact of artifacts) {
    const signed = await client.request<{ url: string; filename: string }>(
      `/builds/${buildId}/artifacts/${artifact.id}/download`,
    );
    const outputPath = join(outDir, basename(signed.filename || artifact.filename));
    await writeFile(outputPath, await client.getSigned(signed.url));
    paths.push(outputPath);
    log(`Downloaded ${artifact.kind}: ${outputPath}`);
  }
  return paths;
}

export function readScore(build: Build): number | undefined {
  const value = build.security_report?.score?.value ?? build.score;
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}
