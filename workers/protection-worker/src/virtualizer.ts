import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readdir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import type { EngineContext } from '@bastion/protection-engine';
import { auxEnv } from './aux-classpath.js';

/**
 * Selective code virtualization pass. Invokes the ASM-based virtualizer (Java)
 * which translates eligible integer methods into a per-build polymorphic VM
 * program executed by an injected interpreter. Fail-safe: methods that cannot be
 * safely virtualized are left untouched by the tool.
 *
 * Shares STRING_PROTECTOR_HOME (same tool jar + ASM libs).
 */
export interface VirtualizerEnv {
  home?: string;
  javaHome?: string;
}

export function virtualizerAvailable(env: VirtualizerEnv): boolean {
  const home = resolve(env.home ?? 'tools/string-protector');
  return existsSync(join(home, 'string-protector.jar'));
}

const javaBin = (env: VirtualizerEnv) => (env.javaHome ? join(env.javaHome, 'bin', 'java') : 'java');

async function classpath(home: string): Promise<string> {
  const libs = existsSync(join(home, 'lib'))
    ? (await readdir(join(home, 'lib'))).filter((f) => f.endsWith('.jar')).map((f) => join(home, 'lib', f))
    : [];
  const sep = process.platform === 'win32' ? ';' : ':';
  return [join(home, 'string-protector.jar'), ...libs].join(sep);
}

export interface VirtualizeOptions {
  mode?: 'conservative' | 'balanced' | 'aggressive';
  seed?: string;
  selectorsPath?: string;
  reportPath?: string;
  vmClass?: string;
}

export interface VirtualizeReport {
  mode: string;
  analyzed: number;
  eligible: number;
  selected: number;
  virtualized: number;
  /** Methods with >=1 pure-primitive region virtualized (rest left as JVM bytecode). */
  partialMethods?: number;
  /** Total regions virtualized across all partially-virtualized methods. */
  partialRegions?: number;
  fallback: number;
  coveragePct: number;
  reasons: Record<string, number>;
  categories: Record<string, number>;
  methods: Array<{
    owner: string;
    name: string;
    desc: string;
    decision: string;
    reason: string;
    category: string;
    score: number;
  }>;
}

/** Virtualize a jar; returns the number of methods virtualized. */
export async function virtualizeJar(
  ctx: EngineContext,
  env: VirtualizerEnv,
  inputJar: string,
  outputJar: string,
  options?: VirtualizeOptions,
): Promise<number> {
  const res = await virtualizeJarDetailed(ctx, env, inputJar, outputJar, options);
  return res.count;
}

/** Virtualize a jar and return both count and detailed report. */
export async function virtualizeJarDetailed(
  ctx: EngineContext,
  env: VirtualizerEnv,
  inputJar: string,
  outputJar: string,
  options: VirtualizeOptions = {},
): Promise<{ count: number; report: VirtualizeReport | null }> {
  const home = resolve(env.home ?? 'tools/string-protector');
  const seed = options.seed ?? randomBytes(8).toString('hex');
  const cp = await classpath(home);
  const mode = options.mode ?? 'balanced';
  const reportFile = options.reportPath ?? join(ctx.workspaceDir, 'bastion-vm-report.json');

  const args: string[] = [
    `-Dbastion.vm.mode=${mode}`,
    `-Dbastion.vm.report=${reportFile}`,
  ];
  if (options.vmClass) {
    args.push(`-Dbastion.vm.class=${options.vmClass}`);
  }
  args.push('-cp', cp, 'dev.bastion.vm.Virtualize', inputJar, outputJar, seed);

  if (options.selectorsPath && existsSync(options.selectorsPath)) {
    args.push(options.selectorsPath);
  }

  const output = await runCapture(javaBin(env), args, ctx.workspaceDir, auxEnv(inputJar));
  const m = /virtualized (\d+) method/.exec(output);
  const count = m ? Number(m[1]) : 0;

  let report: VirtualizeReport | null = null;
  if (existsSync(reportFile)) {
    try {
      const text = await import('node:fs/promises').then((fs) => fs.readFile(reportFile, 'utf8'));
      report = JSON.parse(text);
    } catch {
      /* ignore unreadable report */
    }
  }

  const partialMethods = report?.partialMethods ?? 0;
  const partialRegions = report?.partialRegions ?? 0;
  const partialNote =
    partialMethods > 0
      ? ` Additionally ${partialMethods} method(s) had ${partialRegions} pure-computation region(s) partially virtualized (external API code left as JVM bytecode).`
      : '';
  await ctx.log(
    'protecting',
    'info',
    `Virtualization (${mode}): ${count} method(s) fully translated to the polymorphic VM.${partialNote}`,
  );

  return { count, report };
}

function runCapture(cmd: string, args: string[], cwd: string, env?: NodeJS.ProcessEnv): Promise<string> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(cmd, args, env ? { cwd, env } : { cwd });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => (out += d.toString()));
    child.stderr.on('data', (d) => (err += d.toString()));
    child.on('error', reject);
    child.on('close', (code) =>
      code === 0
        ? resolvePromise(out)
        : reject(Object.assign(new Error(`virtualizer failed: ${err.trim() || `exit ${code}`}`), { code: 'build_failed' })),
    );
  });
}
