import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Open } from 'unzipper';
import type { EngineContext } from '@bastion/protection-engine';

export interface WholeJarLoaderEnv {
  home?: string;
  stringProtectorHome?: string;
  javaHome?: string;
}

export function wholeJarLoaderPath(env: WholeJarLoaderEnv): string {
  const bundledHome = resolve(dirname(fileURLToPath(import.meta.url)), '../../../tools/wholejar-loader');
  return resolve(process.env.BASTION_WHOLEJAR_LOADER_JAR ??
    join(resolve(env.home ?? bundledHome), 'wholejar-loader.jar'));
}

export type WholeJarMode = 'self_contained' | 'startup_agent';
export interface RemoteLoaderKey {
  keyBase64: string;
  url: string;
  token: string;
}

/** Encrypt class payloads and bundle the selected in-memory loader. */
export async function packWholeJar(
  ctx: EngineContext,
  env: WholeJarLoaderEnv,
  input: string,
  output: string,
  mode: WholeJarMode = 'startup_agent',
  agentOutput?: string,
  encryptRuntimeClass?: string,
  remoteKey?: RemoteLoaderKey,
): Promise<number> {
  const agent = wholeJarLoaderPath(env);
  const asm = join(resolve(env.stringProtectorHome ?? 'tools/string-protector'), 'lib', 'asm.jar');
  const asmCommons = join(resolve(env.stringProtectorHome ?? 'tools/string-protector'), 'lib', 'asm-commons.jar');
  if (!existsSync(agent) || !existsSync(asm) || !existsSync(asmCommons)) {
    throw Object.assign(new Error('Whole-jar loader tool or ASM dependency is unavailable.'), {
      code: 'wholejar_loader_unavailable',
    });
  }
  if (remoteKey) {
    let endpoint: URL;
    try { endpoint = new URL(remoteKey.url); } catch {
      throw Object.assign(new Error('Online loader URL is invalid.'), {
        code: 'wholejar_loader_failed',
      });
    }
    if (process.env.NODE_ENV === 'production' && endpoint.protocol !== 'https:') {
      throw Object.assign(new Error('Production whole-jar builds require a public HTTPS API URL.'), {
        code: 'wholejar_online_key_unavailable',
      });
    }
  }
  const java = env.javaHome ? join(env.javaHome, 'bin', 'java') : 'java';
  const sep = process.platform === 'win32' ? ';' : ':';
  const outputText = await new Promise<string>((resolvePromise, reject) => {
    const args = ['-cp', `${agent}${sep}${asm}${sep}${asmCommons}`, 'dev.bastion.loader.Pack', input, output, agent];
    if (mode === 'self_contained') args.push('--self');
    if (mode === 'self_contained' && encryptRuntimeClass) args.push('--encrypt', encryptRuntimeClass);
    if (remoteKey) args.push('--remote');
    if (agentOutput) args.push('--agent-output', agentOutput);
    const child = spawn(java, args,
      { cwd: ctx.workspaceDir });
    if (remoteKey) {
      const key = Buffer.from(remoteKey.keyBase64, 'base64');
      if (key.length !== 32 || /[\r\n]/.test(remoteKey.url + remoteKey.token)) {
        child.kill();
        reject(Object.assign(new Error('Invalid online loader inputs.'), {
          code: 'wholejar_loader_failed',
        }));
        return;
      }
      child.stdin.end(`${remoteKey.url}\n${remoteKey.token}\n${remoteKey.keyBase64}\n`);
    }
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d.toString(); });
    child.stderr.on('data', (d) => { stderr += d.toString(); });
    child.on('error', reject);
    child.on('close', (code) => code === 0
      ? resolvePromise(stdout)
      : reject(Object.assign(new Error(stderr.trim() || `Whole-jar packer exited ${code}`), {
          code: 'wholejar_loader_failed',
        })));
  });
  const count = Number(/packed=(\d+)/.exec(outputText)?.[1] ?? '0');
  const remapSensitive = Number(/remapSensitive=(\d+)/.exec(outputText)?.[1] ?? '0');
  const plainKept = Number(/plainKept=(\d+)/.exec(outputText)?.[1] ?? '0');
  if (!Number.isSafeInteger(count) || count < 1 || !existsSync(output)) {
    throw Object.assign(new Error('Whole-jar packer produced no encrypted classes.'), {
      code: 'wholejar_loader_failed',
    });
  }
  if (agentOutput && !existsSync(agentOutput)) {
    const agentEntry = /^agentEntry=(.+)$/m.exec(outputText)?.[1]?.trim();
    const zip = await Open.file(output);
    const nested = zip.files.find((entry) => entry.path === agentEntry);
    if (!nested || !agentEntry) {
      throw Object.assign(new Error('Whole-jar packer did not include the runtime agent.'), {
        code: 'wholejar_loader_failed',
      });
    }
    await writeFile(agentOutput, await nested.buffer());
  }
  if (remapSensitive > 0) {
    await ctx.log('protecting', 'info',
      `Whole-jar loader: kept ${remapSensitive} server-internal class(es) on the normal Paper/Bukkit remapping path.`);
  }
  if (mode === 'self_contained') {
    await ctx.log('protecting', 'info',
      `Whole-jar loader: kept ${plainKept} entry/early-load class(es) readable to activate the bundled loader.`);
  }
  return count;
}
