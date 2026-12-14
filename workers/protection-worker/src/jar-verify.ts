import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { readdir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { auxEnv } from './aux-classpath.js';

/**
 * Final whole-JAR verification pass (Bastion pipeline step 12).
 *
 * Runs the Java tool `dev.bastion.verify.JarVerifier` over the fully-assembled
 * protected jar. It fails the build loudly (naming the exact class → method) when
 * a class is structurally invalid — a corrupt/dangling branch target, a stale
 * exception-table label, an inconsistent stack shape, or bytecode that no longer
 * reparses. Reference-type findings that depend on absent third-party types are
 * reported as advisory (the authoritative deep check is the isolated-JVM load
 * test the pipeline runs next), so a valid jar is never failed on missing deps.
 */
export interface JarVerifyEnv {
  home?: string;
  javaHome?: string;
}

export interface JarVerifyResult {
  ok: boolean;
  hardFailures: string[];
  advisory: string[];
  raw: string;
}

export function jarVerifierAvailable(env: JarVerifyEnv): boolean {
  const home = resolve(env.home ?? 'tools/string-protector');
  return existsSync(join(home, 'string-protector.jar'));
}

const javaBin = (env: JarVerifyEnv) => (env.javaHome ? join(env.javaHome, 'bin', 'java') : 'java');

async function classpath(home: string): Promise<string> {
  const sep = process.platform === 'win32' ? ';' : ':';
  const libs = existsSync(join(home, 'lib'))
    ? (await readdir(join(home, 'lib'))).filter((f) => f.endsWith('.jar')).map((f) => join(home, 'lib', f))
    : [];
  return [join(home, 'string-protector.jar'), ...libs].join(sep);
}

/**
 * Verify every class in {@code jarPath}. Resolves the jar's own classes plus any
 * operator-supplied API classpath so type findings are as precise as possible.
 * A non-zero exit from the tool means a structural (build-failing) problem.
 */
export async function verifyProtectedJar(env: JarVerifyEnv, jarPath: string): Promise<JarVerifyResult> {
  const home = resolve(env.home ?? 'tools/string-protector');
  const cp = await classpath(home);
  const { code, out } = await runCapture(
    javaBin(env),
    ['-cp', cp, 'dev.bastion.verify.JarVerifier', jarPath],
    auxEnv(jarPath),
  );
  const hardFailures: string[] = [];
  const advisory: string[] = [];
  let bucket: string[] | null = null;
  for (const line of out.split(/\r?\n/)) {
    if (/jar-verify: FAILED/.test(line)) bucket = hardFailures;
    else if (/advisory type finding/.test(line)) bucket = advisory;
    else if (/^\s{2}\S/.test(line) && bucket) bucket.push(line.trim());
  }
  return { ok: code === 0, hardFailures, advisory, raw: out };
}

function runCapture(cmd: string, args: string[], env: NodeJS.ProcessEnv): Promise<{ code: number; out: string }> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(cmd, args, { env });
    let out = '';
    child.stdout.on('data', (d) => (out += d.toString()));
    child.stderr.on('data', (d) => (out += d.toString()));
    child.on('error', reject);
    child.on('close', (code) => resolvePromise({ code: code ?? 1, out }));
  });
}
