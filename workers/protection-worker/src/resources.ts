import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import type { EngineContext } from '@bastion/protection-engine';
import { auxEnv } from './aux-classpath.js';

/** Resource/asset encryption and shrinking pass. Shares STRING_PROTECTOR_HOME. */
export interface ResourceEnv {
  home?: string;
  javaHome?: string;
}

export function resourceProtectorAvailable(env: ResourceEnv): boolean {
  const home = resolve(env.home ?? 'tools/string-protector');
  return existsSync(join(home, 'string-protector.jar'));
}

const javaBin = (env: ResourceEnv) => (env.javaHome ? join(env.javaHome, 'bin', 'java') : 'java');

async function classpath(home: string): Promise<string> {
  const libs = existsSync(join(home, 'lib'))
    ? (await readdir(join(home, 'lib'))).filter((f) => f.endsWith('.jar')).map((f) => join(home, 'lib', f))
    : [];
  const sep = process.platform === 'win32' ? ';' : ':';
  return [join(home, 'string-protector.jar'), ...libs].join(sep);
}

/**
 * Shrink unused resources from a jar based on static reachability analysis.
 */
export async function shrinkPluginResources(
  ctx: EngineContext,
  env: ResourceEnv,
  inputJar: string,
  outputJar: string,
  safeToRemovePaths: string[],
): Promise<number> {
  if (safeToRemovePaths.length === 0) {
    return 0;
  }
  const home = resolve(env.home ?? 'tools/string-protector');
  const cp = await classpath(home);
  const listFile = join(ctx.workspaceDir, 'bastion-shrink-resources.txt');
  await writeFile(listFile, safeToRemovePaths.join('\n'), 'utf8');

  const output = await runCapture(
    javaBin(env),
    ['-cp', cp, 'dev.bastion.res.ResourceShrinker', inputJar, outputJar, listFile],
    ctx.workspaceDir,
    inputJar,
  );
  const m = /shrunk (\d+) unused/.exec(output);
  const count = m ? Number(m[1]) : 0;
  await ctx.log('protecting', 'info', `Resource shrinking: removed ${count} unused resource file(s).`);
  return count;
}

/**
 * Encrypt approved resources in a jar; returns the number protected.
 */
export async function protectPluginResources(
  ctx: EngineContext,
  env: ResourceEnv,
  inputJar: string,
  outputJar: string,
  options?: {
    seed?: string;
    approvedPaths?: string[];
    resourcesClass?: string;
  },
): Promise<number> {
  const home = resolve(env.home ?? 'tools/string-protector');
  const seed = options?.seed ?? randomBytes(8).toString('hex');
  const cp = await classpath(home);

  let listFile = 'auto';
  if (options?.approvedPaths && options.approvedPaths.length > 0) {
    listFile = join(ctx.workspaceDir, 'bastion-encrypt-resources.txt');
    await writeFile(listFile, options.approvedPaths.join('\n'), 'utf8');
  }

  const args: string[] = [];
  if (options?.resourcesClass) {
    args.push(`-Dbastion.resources.class=${options.resourcesClass}`);
  }
  args.push('-cp', cp, 'dev.bastion.res.Resources', inputJar, outputJar, seed, listFile);

  const output = await runCapture(
    javaBin(env),
    args,
    ctx.workspaceDir,
    inputJar,
  );
  const m = /protected (\d+) resource/.exec(output);
  const count = m ? Number(m[1]) : 0;
  await ctx.log('protecting', 'info', `Resource protection: encrypted ${count} asset/resource file(s).`);
  return count;
}

function runCapture(cmd: string, args: string[], cwd: string, inputJar: string): Promise<string> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(cmd, args, { cwd, env: auxEnv(inputJar) });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => (out += d.toString()));
    child.stderr.on('data', (d) => (err += d.toString()));
    child.on('error', reject);
    child.on('close', (code) =>
      code === 0
        ? resolvePromise(out)
        : reject(
            Object.assign(
              new Error(`resource protection failed: ${err.trim() || `exit ${code}`}`),
              { code: 'build_failed' },
            ),
          ),
    );
  });
}
