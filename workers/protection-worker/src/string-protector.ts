import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readdir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import type { EngineContext } from '@bastion/protection-engine';

/**
 * String-encryption pass. Invokes the ASM-based protector (a small Java tool)
 * on each JVM input jar BEFORE R8, so no plaintext string constant survives in
 * the bytecode R8 then compiles to DEX. A fresh AES key is generated per build.
 *
 * Layout expected under STRING_PROTECTOR_HOME (default: tools/string-protector):
 *   string-protector.jar        the protector + injected decryptor template
 *   lib/asm*.jar                ASM runtime
 */
export interface StringProtectorEnv {
  home?: string;
  javaHome?: string;
}

export function stringProtectorAvailable(env: StringProtectorEnv): boolean {
  const home = resolve(env.home ?? 'tools/string-protector');
  return existsSync(join(home, 'string-protector.jar'));
}

const javaBin = (env: StringProtectorEnv) => (env.javaHome ? join(env.javaHome, 'bin', 'java') : 'java');

async function classpath(home: string): Promise<string> {
  const libs = existsSync(join(home, 'lib'))
    ? (await readdir(join(home, 'lib'))).filter((f) => f.endsWith('.jar')).map((f) => join(home, 'lib', f))
    : [];
  // Windows uses ';' as the classpath separator; POSIX uses ':'.
  const sep = process.platform === 'win32' ? ';' : ':';
  return [join(home, 'string-protector.jar'), ...libs].join(sep);
}

/**
 * Protect one jar's strings, writing a new jar. Returns the number of encrypted
 * strings (parsed from the tool's output).
 */
export async function protectJarStrings(
  ctx: EngineContext,
  env: StringProtectorEnv,
  inputJar: string,
  outputJar: string,
  options?: { stringsClass?: string; seed?: string },
): Promise<number> {
  const home = resolve(env.home ?? 'tools/string-protector');
  const key = options?.seed ?? randomBytes(16).toString('hex');
  const cp = await classpath(home);

  const args: string[] = [];
  if (options?.stringsClass) {
    args.push(`-Dbastion.strings.class=${options.stringsClass}`);
  }
  args.push('-cp', cp, 'dev.bastion.strings.Main', inputJar, outputJar, key);

  const output = await runCapture(
    javaBin(env),
    args,
    ctx.workspaceDir,
  );
  const m = /encrypted (\d+) string/.exec(output);
  const count = m ? Number(m[1]) : 0;
  await ctx.log('protecting', 'info', `String protection: encrypted ${count} string(s) in ${inputJar.split(/[\\/]/).pop()}.`);
  return count;
}

/**
 * Post-R8 sanitizer: strips toolchain fingerprints (the R8 build marker) by
 * round-tripping classes through ASM. Returns true on success.
 */
export async function sanitizeJar(
  ctx: EngineContext,
  env: StringProtectorEnv,
  inputJar: string,
  outputJar: string,
  debugMode: 'preserve' | 'minimal' | 'strip' = 'preserve',
): Promise<boolean> {
  const home = resolve(env.home ?? 'tools/string-protector');
  if (!existsSync(join(home, 'string-protector.jar'))) return false;
  const cp = await classpath(home);
  try {
    await runCapture(javaBin(env), ['-cp', cp, 'dev.bastion.strings.Sanitize', inputJar, outputJar, debugMode], ctx.workspaceDir);
    await ctx.log('protecting', 'info', 'Sanitized artifact (stripped toolchain fingerprints).');
    return true;
  } catch (err) {
    await ctx.log('protecting', 'warn', `Sanitize skipped: ${(err as Error).message}`);
    return false;
  }
}

function runCapture(cmd: string, args: string[], cwd: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { cwd });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => (out += d.toString()));
    child.stderr.on('data', (d) => (err += d.toString()));
    child.on('error', reject);
    child.on('close', (code) =>
      code === 0
        ? resolve(out)
        : reject(Object.assign(new Error(`string-protector failed: ${err.trim() || `exit ${code}`}`), { code: 'build_failed' })),
    );
  });
}
