import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClient, type CliError, type FetchLike } from './api-client.js';
import { protectFile } from './protect.js';

const project = {
  id: 'project-1',
  name: 'Mobile',
  default_profile_id: 'profile-default',
};

describe('protect flow', () => {
  let directory: string;
  let input: string;

  beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), 'bastion-cli-test-'));
    input = join(directory, 'android-project.zip');
    await writeFile(input, 'input bytes');
  });

  afterEach(async () => rm(directory, { recursive: true, force: true }));

  it('uploads, builds, tails logs, and downloads artifacts on success', async () => {
    const fetchMock = sequenceFetch([
      json({ projects: [project] }),
      json(
        {
          uploadId: 'upload-1',
          upload: { url: 'https://storage.test/upload' },
        },
        201,
      ),
      empty(),
      json({ uploadId: 'upload-1' }),
      json({ build: { id: 'build-1', build_number: 7, status: 'queued' } }, 201),
      json({
        logs: [{ id: 1, stage: 'protecting', message: 'Protecting classes.' }],
        cursor: 1,
      }),
      json({
        build: {
          id: 'build-1',
          status: 'succeeded',
          security_report: { score: { value: 91 } },
        },
        artifacts: [
          {
            id: 'artifact-1',
            kind: 'protected_aab',
            filename: 'app-protected.aab',
          },
        ],
      }),
      json({
        url: 'https://storage.test/download',
        filename: 'app-protected.aab',
      }),
      bytes('protected bytes'),
    ]);
    const output = join(directory, 'artifacts');
    const logs: string[] = [];

    const result = await protectFile(
      new ApiClient('https://api.test', 'secret-key', fetchMock),
      input,
      {
        output: 'aab',
        wait: true,
        outDir: output,
        failOnScore: 80,
        pollIntervalMs: 0,
        log: (line) => logs.push(line),
      },
    );

    expect(result.build.status).toBe('succeeded');
    expect(await readFile(join(output, 'app-protected.aab'), 'utf8')).toBe('protected bytes');
    expect(logs).toContain('[protecting] Protecting classes.');
    expect(logs).toContain('Security score 91 meets the required 80.');
    expect(fetchMock).toHaveBeenCalledTimes(9);
    const uploadCall = fetchMock.mock.calls[2]!;
    expect(uploadCall[0]).toBe('https://storage.test/upload');
    expect(new Headers(uploadCall[1]?.headers).has('authorization')).toBe(false);
    expect(new Headers(uploadCall[1]?.headers).get('content-type')).toBe('application/zip');
    expect(JSON.parse(String(fetchMock.mock.calls[4]![1]?.body))).toEqual({
      uploadId: 'upload-1',
      protectionProfileId: 'profile-default',
      outputFormat: 'aab',
    });
  });

  it('returns a non-zero build error when the remote build fails', async () => {
    const fetchMock = sequenceFetch([
      json({ projects: [project] }),
      json(
        {
          uploadId: 'upload-1',
          upload: { url: 'https://storage.test/upload' },
        },
        201,
      ),
      empty(),
      json({ uploadId: 'upload-1' }),
      json({ build: { id: 'build-1', status: 'queued' } }, 201),
      json({ logs: [{ id: 1, message: 'R8 failed.' }], cursor: 1 }),
      json({
        build: {
          id: 'build-1',
          status: 'failed',
          error_code: 'build_failed',
          error_message: 'R8 failed.',
        },
        artifacts: [],
      }),
    ]);

    await expect(
      protectFile(new ApiClient('https://api.test', 'secret-key', fetchMock), input, {
        output: 'aab',
        wait: true,
        pollIntervalMs: 0,
        log: () => undefined,
      }),
    ).rejects.toMatchObject({
      exitCode: 2,
      code: 'build_failed',
    } satisfies Partial<CliError>);
  });

  it('rejects precompiled Android binaries before uploading them', async () => {
    const binary = join(directory, 'app-release.aab');
    await writeFile(binary, 'precompiled bytes');
    const fetchMock = vi.fn<FetchLike>();

    await expect(
      protectFile(new ApiClient('https://api.test', 'secret-key', fetchMock), binary, {
        output: 'aab',
        wait: true,
      }),
    ).rejects.toMatchObject({
      exitCode: 1,
      code: 'unsupported_artifact',
    } satisfies Partial<CliError>);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('downloads the output and fails the security score gate', async () => {
    const fetchMock = sequenceFetch([
      json({ projects: [project] }),
      json(
        {
          uploadId: 'upload-1',
          upload: { url: 'https://storage.test/upload' },
        },
        201,
      ),
      empty(),
      json({ uploadId: 'upload-1' }),
      json({ build: { id: 'build-1', status: 'queued' } }, 201),
      json({ logs: [], cursor: 0 }),
      json({
        build: {
          id: 'build-1',
          status: 'succeeded',
          security_report: { score: { value: 64 } },
        },
        artifacts: [
          {
            id: 'artifact-1',
            kind: 'protected_aab',
            filename: 'app-protected.aab',
          },
        ],
      }),
      json({
        url: 'https://storage.test/download',
        filename: 'app-protected.aab',
      }),
      bytes('protected bytes'),
    ]);
    const output = join(directory, 'artifacts');

    await expect(
      protectFile(new ApiClient('https://api.test', 'secret-key', fetchMock), input, {
        output: 'aab',
        wait: true,
        outDir: output,
        failOnScore: 75,
        pollIntervalMs: 0,
        log: () => undefined,
      }),
    ).rejects.toMatchObject({ exitCode: 3 } satisfies Partial<CliError>);
    expect(await readFile(join(output, 'app-protected.aab'), 'utf8')).toBe('protected bytes');
  });
});

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}
function empty(status = 200): Response {
  return new Response(null, { status });
}
function bytes(body: string): Response {
  return new Response(body, { status: 200 });
}
function sequenceFetch(responses: Response[]) {
  return vi.fn<FetchLike>(async () => {
    const response = responses.shift();
    if (!response) throw new Error('Unexpected fetch call');
    return response;
  });
}
