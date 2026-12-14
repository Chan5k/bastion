import { fork, execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { partialReport, validateEvidence, type AegisReport } from './engine.js';
import { validateProgram, type Program } from './ir.js';

export interface WorkerResult {
  report: AegisReport | null;
  program: Program | null;
  failure?: string;
  nodePeakRssBytes?: number;
}
/** Hard wall-clock bound around both frontends and synchronous queries. OS isolation is supplied by the container. */
export async function scanInWorker(
  bytes: Buffer,
  kind: 'source' | 'jar' | 'minecraft',
  options: { signal?: AbortSignal; timeoutMs?: number; maxNodeHeapMb?: number } = {},
): Promise<WorkerResult> {
  const timeout = options.timeoutMs ?? 30_000,
    memory = options.maxNodeHeapMb ?? 512;
  if (
    !Number.isSafeInteger(timeout) ||
    timeout < 1 ||
    timeout > 900_000 ||
    !Number.isSafeInteger(memory) ||
    memory < 64 ||
    memory > 1024
  )
    throw new Error('invalid_worker_budget');
  if (bytes.length > 32 * 1024 ** 2) throw new Error('worker_input_limit');
  if (options.signal?.aborted)
    return { report: null, program: null, failure: 'cancelled_before_import' };
  const workspace = await mkdtemp(join(tmpdir(), 'bastion-aegis-worker-'));
  const env: NodeJS.ProcessEnv = {};
  for (const key of ['PATH', 'SystemRoot', 'JAVA_HOME', 'TEMP', 'TMP', 'NODE_ENV', 'AEGIS_SANDBOX'])
    if (process.env[key]) env[key] = process.env[key];
  env.TEMP = workspace;
  env.TMP = workspace;
  env.TMPDIR = workspace;
  const child = fork(fileURLToPath(new URL('./worker-entry.ts', import.meta.url)), [], {
    env,
    execArgv: [`--max-old-space-size=${memory}`, '--import', 'tsx'],
    serialization: 'advanced',
    detached: process.platform !== 'win32',
    stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
  });
  return new Promise((resolve) => {
    let program: Program | null = null,
      done = false;
    const stopTree = async () => {
      if (!child.pid || child.exitCode !== null || child.signalCode !== null) return;
      if (process.platform === 'win32')
        await new Promise<void>((done) =>
          execFile('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true }, () =>
            done(),
          ),
        );
      else {
        try {
          process.kill(-child.pid, 'SIGKILL');
        } catch {}
      }
    };
    const finish = (result: WorkerResult) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      options.signal?.removeEventListener('abort', cancel);
      void stopTree()
        .then(() => rm(workspace, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }))
        .then(
          () => resolve(result),
          () => resolve({ ...result, failure: 'artifact_cleanup_failed' }),
        );
    };
    const incomplete = (reason: string) => {
      if (!program) return finish({ report: null, program: null, failure: reason });
      const report = partialReport(program, reason);
      finish({ report, program, failure: reason });
    };
    const cancel = () => incomplete('cancelled');
    const timer = setTimeout(() => incomplete('worker_deadline'), timeout);
    options.signal?.addEventListener('abort', cancel, { once: true });
    child.on(
      'message',
      (message: {
        kind: string;
        program?: unknown;
        report?: AegisReport;
        code?: string;
        nodePeakRssBytes?: number;
      }) => {
        if (done) return;
        try {
          if (message.kind === 'checkpoint') program = validateProgram(message.program);
          else if (message.kind === 'result' && program && message.report) {
            validateEvidence(message.report, program);
            finish({ report: message.report, program, nodePeakRssBytes: message.nodePeakRssBytes });
          } else if (message.kind === 'failure') incomplete(message.code ?? 'worker_failed');
        } catch {
          incomplete('worker_protocol_invalid');
        }
      },
    );
    child.once('error', () => incomplete('worker_start_failed'));
    child.once('exit', () => {
      if (!done) incomplete('worker_crashed');
    });
    child.send({ kind: 'scan', bytes, inputKind: kind, timeoutMs: timeout });
  });
}
