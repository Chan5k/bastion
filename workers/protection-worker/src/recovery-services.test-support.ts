import { spawn, execFile, type ChildProcess } from 'node:child_process';
import { createWriteStream } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, delimiter, dirname } from 'node:path';
import { promisify } from 'node:util';
import { expect } from 'vitest';

const run = promisify(execFile);

/** Opt-in, destructive-to-owned-processes fixture; never adopts existing services. */
export class RecoveryServices {
  private api?: ChildProcess;
  private worker?: ChildProcess;
  private constructor(private readonly home: string, private readonly env: NodeJS.ProcessEnv) {}

  static async start(): Promise<RecoveryServices> {
    const url = process.env.PUBLIC_API_URL ?? 'http://localhost:4000';
    const endpoint = new URL(url);
    if (endpoint.protocol !== 'http:' || endpoint.hostname !== 'localhost') {
      throw new Error('Restart fixture requires a local HTTP API; it cannot restart a remote service.');
    }
    const occupied = await fetch(`${url}/health`, { signal: AbortSignal.timeout(2000) })
      .then(() => true, () => false);
    if (occupied) throw new Error('Stop the local API before running the owned-service restart fixture.');
    const javaHome = process.env.BASTION_RECOVERY_RESTART_WORKER_JAVA_HOME;
    if (!javaHome) throw new Error('Set BASTION_RECOVERY_RESTART_WORKER_JAVA_HOME for the worker/R8 JDK.');
    const home = await mkdtemp(join(tmpdir(), 'bastion-restart-services-'));
    const fixture = new RecoveryServices(home, {
      ...process.env, BASTION_AUTO_RECOVERY_EXPERIMENTAL: '1',
      BASTION_RECOVERY_ALLOW_LOCAL_HTTP: '1', LOG_LEVEL: 'warn',
      JAVA_HOME: javaHome, PATH: `${join(javaHome, 'bin')}${delimiter}${process.env.PATH ?? ''}`,
      WORKER_ID: `restart-fixture-${process.pid}`, WORKER_WORKSPACE_ROOT: join(home, 'workspaces'),
    });
    console.log(`Owned service restart logs: ${home}`);
    try { await fixture.startApi(); } catch (error) { await fixture.close(); throw error; }
    return fixture;
  }

  private startProcess(entry: string, name: string): ChildProcess {
    const child = spawn(process.execPath, ['--import', 'tsx', entry], {
      cwd: resolve('.'), env: this.env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
    });
    const log = createWriteStream(join(this.home, `${name}.log`), { flags: 'a' });
    child.stdout!.pipe(log, { end: false });
    child.stderr!.pipe(log, { end: false });
    child.on('close', () => log.end());
    return child;
  }

  private async startApi(): Promise<void> {
    this.api = this.startProcess('apps/api/src/server.ts', 'api');
    await this.wait('owned API startup', 30_000, async () => {
      if (this.api?.exitCode != null) throw new Error('Owned API exited; inspect its fixture log.');
      return fetch(`${this.env.PUBLIC_API_URL}/health`, { signal: AbortSignal.timeout(1500) })
        .then((res) => res.ok ? true : null, () => null);
    });
  }

  private async crash(child?: ChildProcess): Promise<void> {
    if (!child || child.exitCode != null || child.signalCode != null) return;
    const exited = new Promise<void>((ok) => child.once('exit', () => ok()));
    // Kill only the child created by this fixture and its tool subprocesses.
    if (process.platform === 'win32') await run('taskkill', ['/PID', String(child.pid), '/T', '/F']);
    else child.kill('SIGKILL');
    await exited;
  }

  private async restartApi(phase: string): Promise<void> {
    await this.crash(this.api);
    await this.startApi();
    console.log(`API process restarted during ${phase}.`);
  }

  startWorker(): void {
    this.worker = this.startProcess('workers/protection-worker/src/main.ts', 'worker');
  }

  private async wait<T>(label: string, ms: number, read: () => Promise<T | null>): Promise<T> {
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) {
      const value = await read();
      if (value != null) return value;
      await new Promise((ok) => setTimeout(ok, 250));
    }
    throw new Error(`Timed out waiting for ${label}; inspect owned service logs.`);
  }

  async exercise(sourceId: string,
    query: <T extends Record<string, unknown>>(sql: string, params: unknown[]) => Promise<{ rows: T[] }>,
  ): Promise<void> {
    type Row = { id: string; replacement_build_id: string; status: string;
      build_status: string; stage: string; attempt_count: number; build_seed: string; lease_token: string };
    const read = async () => {
      const row = (await query<Row>(`SELECT j.id,j.replacement_build_id,j.status,
        b.status AS build_status,b.stage,b.attempt_count,b.build_seed,b.lease_token
        FROM tamper_recovery_jobs j JOIN builds b ON b.id=j.replacement_build_id
        WHERE j.source_build_id=$1 ORDER BY j.created_at DESC LIMIT 1`, [sourceId])).rows[0];
      if (row?.status === 'failed' || row?.build_status === 'failed') {
        throw new Error('Recovery failed during service restart test; inspect fixture logs.');
      }
      return row;
    };
    const queued = await this.wait('persisted queued recovery', 30_000, async () => {
      const row = await read();
      return row?.status === 'queued' && row.build_status === 'queued' ? row : null;
    });
    await this.restartApi('queued recovery');
    expect((await read())?.id).toBe(queued.id);
    this.startWorker();
    const first = await this.wait('first protection attempt', 60_000, async () => {
      const row = await read();
      return row?.stage === 'protecting' && row.status === 'building' ? row : null;
    });
    await this.crash(this.worker);
    console.log('Worker process killed during regeneration; awaiting real lease expiry.');
    await this.restartApi('building recovery');
    this.startWorker();
    const second = await this.wait('reclaimed protection attempt', 240_000, async () => {
      const row = await read();
      return row && row.attempt_count > first.attempt_count ? row : null;
    });
    expect(second.id).toBe(first.id);
    expect(second.replacement_build_id).toBe(first.replacement_build_id);
    expect(second.build_seed).toBe(first.build_seed);
    expect(second.lease_token).not.toBe(first.lease_token);
    const ready = await this.wait('validated recovery ready', 180_000, async () => {
      const row = await read();
      return row?.status === 'ready' ? row : null;
    });
    await this.restartApi('ready recovery');
    expect((await read())?.id).toBe(ready.id);
    console.log('Persisted job, build and seed survived; new attempt published after lease reassignment.');
  }

  async close(): Promise<void> {
    await this.crash(this.worker);
    await this.crash(this.api);
    const workspace = resolve(this.home, 'workspaces');
    if (dirname(workspace) !== resolve(this.home)) throw new Error('Fixture cleanup escaped its private directory.');
    await rm(workspace, { recursive: true, force: true });
  }
}
