import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readdir, unlink } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import type { EngineContext } from '@bastion/protection-engine';
import { auxEnv } from './aux-classpath.js';

/**
 * Control-flow / data-flow obfuscation pass. It composes constant/data-flow
 * substitution with the verifier-gated Flow Range, Flow Condition, Flow
 * Exception, optional Flow Exception Return, and Flow Switch families.
 */
export interface ControlFlowEnv {
  home?: string;
  javaHome?: string;
}

export function controlFlowAvailable(env: ControlFlowEnv): boolean {
  const home = resolve(env.home ?? 'tools/string-protector');
  return existsSync(join(home, 'string-protector.jar'));
}

const javaBin = (env: ControlFlowEnv) =>
  env.javaHome ? join(env.javaHome, 'bin', 'java') : 'java';

async function classpath(home: string): Promise<string> {
  const libs = existsSync(join(home, 'lib'))
    ? (await readdir(join(home, 'lib')))
        .filter((f) => f.endsWith('.jar'))
        .map((f) => join(home, 'lib', f))
    : [];
  const sep = process.platform === 'win32' ? ';' : ':';
  return [join(home, 'string-protector.jar'), ...libs].join(sep);
}

export interface ControlFlowResult {
  /** Approximate unique methods changed by either composed stage. */
  methods: number;
  /** Total data-flow substitutions applied across all methods. */
  dataflow: number;
  flowRange: number;
  flowCondition: number;
  flowException: number;
  flowExceptionReturn: number;
  flowSwitch: number;
  rolledBack: number;
}

/**
 * Transform a jar. The seed makes the pass DETERMINISTIC (§Part 32) and drives
 * per-build strategy-family / constant selection (§Part 10 polymorphism): pass
 * the build's diversification seed so the same input+seed is reproducible and
 * different seeds diverge structurally. When no seed is given a fresh random one
 * is used (preserving prior behavior for callers that do not thread a seed).
 */
export async function controlFlowJar(
  ctx: EngineContext,
  env: ControlFlowEnv,
  inputJar: string,
  outputJar: string,
  seed?: string,
  exceptionReturn = false,
): Promise<ControlFlowResult> {
  const home = resolve(env.home ?? 'tools/string-protector');
  const effectiveSeed = seed && seed.length > 0 ? seed : randomBytes(8).toString('hex');
  const cp = await classpath(home);
  const intermediate = join(ctx.workspaceDir, `cf-data-${randomBytes(6).toString('hex')}.jar`);
  let dataOutput = '';
  let flowOutput = '';
  try {
    dataOutput = await runCapture(
      javaBin(env),
      ['-cp', cp, 'dev.bastion.cf.ControlFlow', inputJar, intermediate, effectiveSeed],
      ctx.workspaceDir,
      auxEnv(inputJar),
    );
    flowOutput = await runCapture(
      javaBin(env),
      [
        '-cp',
        cp,
        'dev.bastion.flow.FlowObfuscation',
        intermediate,
        outputJar,
        effectiveSeed,
        String(exceptionReturn),
      ],
      ctx.workspaceDir,
      auxEnv(intermediate),
    );
  } finally {
    await unlink(intermediate).catch(() => undefined);
  }
  const dataMatch = /transformed (\d+) method\(s\)(?: dataflow=(\d+))?/.exec(dataOutput);
  const flowMatch =
    /methods=(\d+) range=(\d+) condition=(\d+) exception=(\d+) exceptionReturn=(\d+) switch=(\d+) rolledBack=(\d+)/.exec(
      flowOutput,
    );
  const dataMethods = dataMatch ? Number(dataMatch[1]) : 0;
  const flowMethods = flowMatch ? Number(flowMatch[1]) : 0;
  const methods = Math.max(dataMethods, flowMethods);
  const dataflow = dataMatch?.[2] ? Number(dataMatch[2]) : 0;
  const flowRange = flowMatch ? Number(flowMatch[2]) : 0;
  const flowCondition = flowMatch ? Number(flowMatch[3]) : 0;
  const flowException = flowMatch ? Number(flowMatch[4]) : 0;
  const flowExceptionReturn = flowMatch ? Number(flowMatch[5]) : 0;
  const flowSwitch = flowMatch ? Number(flowMatch[6]) : 0;
  const rolledBack = flowMatch ? Number(flowMatch[7]) : 0;
  await ctx.log(
    'protecting',
    'info',
    `Control-flow: obfuscated ${methods} method(s); data-flow=${dataflow}, range=${flowRange}, ` +
      `condition=${flowCondition}, exception=${flowException}, exception-return=${flowExceptionReturn}, ` +
      `switch=${flowSwitch}, rolled-back=${rolledBack}.`,
  );
  return {
    methods,
    dataflow,
    flowRange,
    flowCondition,
    flowException,
    flowExceptionReturn,
    flowSwitch,
    rolledBack,
  };
}

function runCapture(cmd: string, args: string[], cwd: string, env: NodeJS.ProcessEnv): Promise<string> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(cmd, args, { cwd, env });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => (out += d.toString()));
    child.stderr.on('data', (d) => (err += d.toString()));
    child.on('error', reject);
    child.on('close', (code) =>
      code === 0
        ? resolvePromise(out)
        : reject(
            Object.assign(new Error(`control-flow failed: ${err.trim() || `exit ${code}`}`), {
              code: 'build_failed',
            }),
          ),
    );
  });
}
