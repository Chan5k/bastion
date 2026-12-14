import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import {
  mkdir,
  mkdtemp,
  writeFile,
  rename,
  rm,
  open,
  lstat,
  chmod,
  readdir,
  readFile,
  realpath,
} from 'node:fs/promises';
import { constants } from 'node:fs';
import { resolve, join, sep, parse } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { Report, type SentinelReport } from '@bastion/sentinel';
const exec = promisify(execFile),
  uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
export interface JobIdentity {
  tenantId: string;
  scanId: string;
  requestId: string;
}
export interface DockerRunnerOptions {
  root: string;
  image: string;
  deadlineMs?: number;
  maxReportBytes?: number;
  production?: boolean;
}
export class DockerRunner {
  readonly root: string;
  readonly namespace: string;
  readonly deadlineMs: number;
  private maxReportBytes: number;
  constructor(private options: DockerRunnerOptions) {
    this.root = resolve(options.root);
    this.namespace = createHash('sha256').update(this.root).digest('hex').slice(0, 24);
    this.deadlineMs = options.deadlineMs ?? 90000;
    this.maxReportBytes = options.maxReportBytes ?? 24 * 1024 ** 2;
    if (this.root === parse(this.root).root) throw new Error('runner_workspace_root_forbidden');
    if (/[\r\n,]/.test(this.root)) throw new Error('runner_workspace_invalid_mount_path');
    if (
      !Number.isSafeInteger(this.deadlineMs) ||
      this.deadlineMs < 1000 ||
      this.deadlineMs > 900000 ||
      !Number.isSafeInteger(this.maxReportBytes) ||
      this.maxReportBytes < 1024 ||
      this.maxReportBytes > 48 * 1024 ** 2
    )
      throw new Error('invalid_runner_limits');
    if (!/^[a-zA-Z0-9][a-zA-Z0-9./:_-]*(?:@sha256:[a-f0-9]{64})?$/.test(options.image))
      throw new Error('invalid_runner_image');
    if (
      options.production &&
      (!/@sha256:[a-f0-9]{64}$/.test(options.image) ||
        process.platform !== 'linux' ||
        ![0, 1000].includes(process.getuid?.() ?? -1))
    )
      throw new Error('production_runner_requires_linux_pinned_image_and_service_uid');
  }
  private async prepareRoot() {
    await mkdir(this.root, { recursive: true, mode: 0o700 });
    const stat = await lstat(this.root);
    if (!stat.isDirectory() || stat.isSymbolicLink())
      throw new Error('runner_workspace_directory_required');
    if (
      this.options.production &&
      ((await realpath(this.root)) !== this.root ||
        stat.uid !== process.getuid?.() ||
        (stat.mode & 0o077) !== 0)
    )
      throw new Error('runner_workspace_must_be_private_and_canonical');
  }
  private async docker(args: string[], signal?: AbortSignal, timeout = 15000) {
    return exec('docker', args, {
      signal,
      timeout,
      maxBuffer: 1024 ** 2,
      windowsHide: true,
      env: {
        PATH: process.env.PATH,
        ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
        ...(process.env.DOCKER_HOST ? { DOCKER_HOST: process.env.DOCKER_HOST } : {}),
      },
    });
  }
  private async removeContainer(id: string, request?: string) {
    if (!/^[a-f0-9]{12,64}$/.test(id)) throw new Error('invalid_container_identity');
    const result = await this.docker(['inspect', id]);
    const info = JSON.parse(result.stdout)[0];
    if (
      info?.Config?.Labels?.['bastion.aegis.executor'] !== this.namespace ||
      (request && info.Config.Labels['bastion.aegis.request'] !== request)
    )
      throw new Error('container_ownership_mismatch');
    await this.docker(['rm', '--force', '--volumes', id]);
  }
  private async removeWorkspace(path: string) {
    const target = resolve(path);
    if (!target.startsWith(this.root + sep) || target === this.root)
      throw new Error('workspace_cleanup_escape');
    const stat = await lstat(target).catch(() => null);
    if (!stat) return;
    if (stat.isSymbolicLink()) throw new Error('workspace_cleanup_link');
    await rm(target, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
  }
  private async readReport(path: string): Promise<SentinelReport> {
    const file = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    try {
      const stat = await file.stat();
      if (!stat.isFile() || stat.size > this.maxReportBytes)
        throw new Error('runner_report_limit_or_type');
      const chunks: Buffer[] = [];
      let bytes = 0;
      const stream = file.createReadStream({
        autoClose: false,
        start: 0,
        end: this.maxReportBytes,
      });
      for await (const chunk of stream) {
        const b = Buffer.from(chunk);
        bytes += b.length;
        if (bytes > this.maxReportBytes) throw new Error('runner_report_limit');
        chunks.push(b);
      }
      return Report.parse(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    } finally {
      await file.close();
    }
  }
  async run(
    input: Buffer,
    kind: 'source' | 'jar' | 'minecraft',
    identity: JobIdentity,
    signal?: AbortSignal,
  ): Promise<SentinelReport> {
    if (![identity.tenantId, identity.scanId, identity.requestId].every((id) => uuid.test(id)))
      throw new Error('invalid_job_identity');
    if (input.length > 32 * 1024 ** 2) throw new Error('runner_input_limit');
    signal?.throwIfAborted();
    await this.prepareRoot();
    const workspace = await mkdtemp(join(this.root, 'job-')),
      inputPath = join(workspace, 'artifact.zip'),
      results = join(workspace, 'results'),
      journal = join(workspace, 'job.json');
    let container: string | undefined,
      cleanupFailure = false,
      creationPending = false;
    const combined = signal
      ? AbortSignal.any([signal, AbortSignal.timeout(this.deadlineMs)])
      : AbortSignal.timeout(this.deadlineMs);
    try {
      await writeFile(inputPath, input, { mode: 0o444, flag: 'wx' });
      await mkdir(results, { mode: 0o777 });
      await chmod(results, 0o777);
      const metadata = {
        ...identity,
        createdAt: Date.now(),
        expiresAt: Date.now() + this.deadlineMs,
        namespace: this.namespace,
      };
      await writeFile(journal, JSON.stringify(metadata), { mode: 0o600 });
      combined.throwIfAborted();
      // Creation is an ownership handoff: cancellation must not discard the daemon's new ID.
      // If the daemon/client fails before acknowledgement, keep the journal for fenced recovery.
      creationPending = true;
      const created = await this.docker([
        'create',
        '--init',
        '--network',
        'none',
        '--read-only',
        '--user',
        '1000:1000',
        '--cap-drop',
        'ALL',
        '--security-opt',
        'no-new-privileges:true',
        '--pids-limit',
        '96',
        '--cpus',
        '2',
        '--memory',
        '2g',
        '--memory-swap',
        '2g',
        '--tmpfs',
        '/tmp:size=512m,mode=1777',
        '--log-driver',
        'none',
        '--label',
        'bastion.aegis.executor=' + this.namespace,
        '--label',
        'bastion.aegis.request=' + identity.requestId,
        '--mount',
        `type=bind,src=${inputPath},dst=/input/artifact.zip,readonly`,
        '--mount',
        `type=bind,src=${results},dst=/results`,
        '--entrypoint',
        'node',
        this.options.image,
        '--import',
        'tsx',
        'tools/aegis-hosted-scan.ts',
        kind,
        '/input/artifact.zip',
        '/results/report.json',
      ]);
      container = created.stdout.trim();
      if (!/^[a-f0-9]{64}$/.test(container)) throw new Error('invalid_created_container');
      creationPending = false;
      combined.throwIfAborted();
      const inspected = JSON.parse((await this.docker(['inspect', container], combined)).stdout)[0],
        host = inspected?.HostConfig;
      if (
        inspected?.Config?.User !== '1000:1000' ||
        host?.NetworkMode !== 'none' ||
        !host.ReadonlyRootfs ||
        host.Privileged ||
        host.Memory !== 2 * 1024 ** 3 ||
        host.MemorySwap !== host.Memory ||
        host.NanoCpus !== 2_000_000_000 ||
        host.PidsLimit !== 96 ||
        !host.CapDrop?.includes('ALL') ||
        !host.SecurityOpt?.some((s: string) => s.startsWith('no-new-privileges')) ||
        inspected.Mounts?.filter((m: { Type: string }) => m.Type === 'bind').length !== 2
      )
        throw new Error('runner_isolation_configuration_mismatch');
      await writeFile(journal + '.pending', JSON.stringify({ ...metadata, container }), {
        mode: 0o600,
      });
      await rename(journal + '.pending', journal);
      await this.docker(['start', container], combined);
      const status = await this.docker(['wait', container], combined, this.deadlineMs);
      if (status.stdout.trim() !== '0') throw new Error('isolated_job_exit');
      const report = await this.readReport(join(results, 'report.json'));
      if (report.sha256 !== createHash('sha256').update(input).digest('hex'))
        throw new Error('runner_artifact_mismatch');
      return report;
    } catch (error) {
      const reason = signal?.aborted
        ? 'scan_cancelled'
        : combined.aborted
          ? 'scan_deadline'
          : 'isolated_job_failed';
      const checkpoint = await this.readReport(join(results, 'checkpoint.json')).catch(() => null);
      if (checkpoint && checkpoint.sha256 === createHash('sha256').update(input).digest('hex')) {
        checkpoint.stages.push({ name: 'aegis-runtime', status: 'partial', detail: reason });
        checkpoint.limitations.push(
          'Isolated scan terminated after a checkpoint: ' + reason + '. Results are incomplete.',
        );
        return checkpoint;
      }
      throw new Error(reason);
    } finally {
      if (creationPending) cleanupFailure = true;
      if (container)
        await this.removeContainer(container, identity.requestId).catch(() => {
          cleanupFailure = true;
        });
      if (!cleanupFailure) await this.removeWorkspace(workspace);
      // Preserve a private journal for recovery if daemon cleanup failed; never delete unrelated jobs.
      // eslint-disable-next-line no-unsafe-finally -- Tenant cleanup failure must prevent releasing the scan result.
      if (cleanupFailure) throw new Error('runner_cleanup_pending');
    }
  }
  async recover(now = Date.now()): Promise<{ containers: number; workspaces: number }> {
    await this.prepareRoot();
    let containers = 0,
      workspaces = 0;
    const listed = await this.docker([
      'ps',
      '-a',
      '--filter',
      'label=bastion.aegis.executor=' + this.namespace,
      '--format',
      '{{.ID}}',
    ]);
    for (const id of listed.stdout.trim().split(/\r?\n/).filter(Boolean)) {
      const inspected = JSON.parse((await this.docker(['inspect', id])).stdout)[0];
      if (now - Date.parse(inspected.Created) > this.deadlineMs + 30000) {
        await this.removeContainer(id);
        containers++;
      }
    }
    for (const entry of await readdir(this.root, { withFileTypes: true })) {
      if (!entry.isDirectory() || !/^job-[A-Za-z0-9]+$/.test(entry.name)) continue;
      const path = join(this.root, entry.name);
      let metadata: any = null;
      try {
        metadata = JSON.parse(await readFile(join(path, 'job.json'), 'utf8'));
        if (!Number.isFinite(metadata?.expiresAt)) metadata = null;
      } catch {}
      const stat = await lstat(path);
      if (
        (metadata?.namespace === this.namespace && metadata.expiresAt + 30000 < now) ||
        (!metadata && stat.mtimeMs + this.deadlineMs + 30000 < now)
      ) {
        await this.removeWorkspace(path);
        workspaces++;
      }
    }
    return { containers, workspaces };
  }
}
