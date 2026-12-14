import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { readdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import type { EngineContext } from '@bastion/protection-engine';
import { auxEnv } from './aux-classpath.js';

export interface NativeDriverResult {
  selected: number;
  lifted: number;
  rolledBack: number;
  target: string;
  binaryBytes: number;
  liftedSelectors: string[];
}

export async function nativeDriverJar(
  ctx: EngineContext,
  env: { home?: string; javaHome?: string },
  inputJar: string,
  outputJar: string,
  seed: string,
  selectors: string[],
  nativeOnly: boolean,
): Promise<NativeDriverResult> {
  const home = resolve(env.home ?? 'tools/string-protector');
  const sep = process.platform === 'win32' ? ';' : ':';
  const libs = (await readdir(join(home, 'lib')))
    .filter((name) => name.endsWith('.jar'))
    .map((name) => join(home, 'lib', name));
  const cp = [join(home, 'string-protector.jar'), ...libs].join(sep);
  const selectorFile = join(ctx.workspaceDir, 'bastion-native-driver-selectors.txt');
  if (selectors.length > 0) await writeFile(selectorFile, selectors.join('\n') + '\n', 'utf8');
  const stdout = await runCapture(
    env.javaHome ? join(env.javaHome, 'bin', 'java') : 'java',
    [
      '-cp',
      cp,
      'dev.bastion.nativegen.DriverGenerator',
      inputJar,
      outputJar,
      seed,
      selectors.length > 0 ? selectorFile : '-',
      nativeOnly ? 'native-only' : 'portable',
    ],
    ctx.workspaceDir,
    auxEnv(inputJar),
  );
  const match =
    /native-driver: selected=(\d+) lifted=(\d+) rolledBack=(\d+) target=([\w-]+) bytes=(\d+)/.exec(
      stdout,
    );
  if (!match || !existsSync(outputJar))
    throw new Error(`native driver did not produce an artifact: ${stdout.trim()}`);
  const result: NativeDriverResult = {
    selected: Number(match[1]),
    lifted: Number(match[2]),
    rolledBack: Number(match[3]),
    target: match[4]!,
    binaryBytes: Number(match[5]),
    liftedSelectors: [...stdout.matchAll(/^native-driver-method: (.+)$/gm)].map((item) => item[1]!),
  };
  await ctx.log(
    'protecting',
    'info',
    `Native driver: lifted ${result.lifted}/${result.selected} method(s) for ${result.target}; ` +
      `${result.binaryBytes} native bytes, ${result.rolledBack} verifier rollback(s).`,
  );
  return result;
}

function runCapture(
  cmd: string,
  args: string[],
  cwd: string,
  env: NodeJS.ProcessEnv,
): Promise<string> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(cmd, args, { cwd, env });
    let out = '';
    let err = '';
    child.stdout.on('data', (chunk) => (out += chunk.toString()));
    child.stderr.on('data', (chunk) => (err += chunk.toString()));
    child.on('error', reject);
    child.on('close', (code) =>
      code === 0
        ? resolvePromise(out)
        : reject(
            Object.assign(
              new Error(`native driver failed: ${err.trim() || out.trim() || `exit ${code}`}`),
              { code: 'build_failed' },
            ),
          ),
    );
  });
}
