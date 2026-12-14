import { randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { basename, join } from 'node:path';
import { Open } from 'unzipper';
import type { EngineContext } from '@bastion/protection-engine';

/**
 * Real R8 invocation.
 *
 * Verified CLI contract (R8 8.5.x):
 *
 *   java -cp r8.jar com.android.tools.r8.R8 \
 *     --release --min-api <N> \
 *     --lib <JAVA_HOME> --lib <android.jar> \
 *     --pg-conf <rules.pro> --pg-map-output <mapping.txt> \
 *     --output <existing-dir> <program.jar ...>
 *
 * Notes learned from running it:
 *  - The output directory must already exist.
 *  - R8 needs java.* on the library path; the stub android.jar alone is not
 *    enough, so we always add JAVA_HOME as a lib.
 *  - Relative paths in the pg-conf (e.g. an obfuscation dictionary) resolve
 *    against the process CWD, so we run R8 with cwd = workspaceDir and write the
 *    dictionary there.
 */
export interface R8Env {
  r8Jar: string;
  androidJar?: string;
  /** External API hierarchies required to compute valid JVM stack-map frames. */
  libraryJars?: string[];
  javaHome?: string;
  minApi: number;
}

export interface R8Result {
  /** For 'dex' mode: directory containing classes.dex. For 'classfile': the .jar. */
  outputPath: string;
  mode: 'dex' | 'classfile';
  mappingPath: string;
  /** Real metrics parsed from the produced mapping file. */
  renamedClasses: number;
  renamedMembers: number;
}

const javaBin = (env: R8Env) => (env.javaHome ? join(env.javaHome, 'bin', 'java') : 'java');

/**
 * Collect R8 program inputs from the extracted workspace.
 *
 * Strategy (in priority order):
 *  1. `.jar` / `.aar` artifacts — the reliable, self-describing case. If any are
 *     present we use only those.
 *  2. Otherwise, compiled class roots: a directory that literally contains a
 *     `classes` path segment (javac/Gradle output). We add the `classes`
 *     directory itself as the classpath root — never a mid-package directory,
 *     which R8 rejects.
 *
 * We deliberately do NOT guess a classpath root from an arbitrary `.class`
 * file's location, because the package prefix isn't knowable from the path.
 */
export async function collectProgramInputs(inputDir: string): Promise<string[]> {
  const jars: string[] = [];
  const aars: string[] = [];
  const classRoots = new Set<string>();

  async function walk(dir: string) {
    let entries: import('node:fs').Dirent[];
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const p = join(dir, e.name);
      if (e.isDirectory()) {
        await walk(p);
      } else if (e.name.endsWith('.jar')) {
        jars.push(p);
      } else if (e.name.endsWith('.aar')) {
        aars.push(p);
      } else if (e.name.endsWith('.class')) {
        const root = classpathRoot(p);
        if (root) classRoots.add(root);
      }
    }
  }
  await walk(inputDir);

  // An .aar is a zip; R8 needs the JVM code jars inside it (classes.jar and any
  // bundled libs/*.jar). Extract those and use them in place of the .aar.
  for (const aar of aars) jars.push(...(await extractAarJars(aar)));

  if (jars.length > 0) return jars;
  return [...classRoots];
}

/** Extract classes.jar (and libs/*.jar) from an .aar; returns the jar paths. */
async function extractAarJars(aarPath: string): Promise<string[]> {
  const outDir = `${aarPath}.extracted`;
  await mkdir(outDir, { recursive: true });
  const directory = await Open.file(aarPath);
  const out: string[] = [];
  for (const file of directory.files) {
    if (file.type !== 'File') continue;
    const name = file.path.replace(/\\/g, '/');
    if (name === 'classes.jar' || (name.startsWith('libs/') && name.endsWith('.jar'))) {
      const dest = join(outDir, basename(name));
      await writeFile(dest, await file.buffer());
      out.push(dest);
    }
  }
  return out;
}

/** Return the nearest ancestor `classes` directory, or null if none. */
function classpathRoot(classFile: string): string | null {
  const parts = classFile.replace(/\\/g, '/').split('/');
  const idx = parts.lastIndexOf('classes');
  if (idx < 0) return null;
  return parts.slice(0, idx + 1).join('/');
}

/**
 * Generate the obfuscation dictionary referenced by the generated keep rules.
 * When `randomize` (build diversification) is on, the dictionary is a fresh
 * random permutation of unique tokens per build, so R8 produces DIFFERENT
 * renamed identifiers on each build — genuine polymorphism of the protected
 * representation, not random padding bytes. Returns the build seed used.
 */
export async function writeObfuscationDictionary(
  workspaceDir: string,
  randomize: boolean,
  explicitSeed?: string,
): Promise<string> {
  const seed = explicitSeed ?? randomBytes(8).toString('hex');
  const words = new Set<string>();
  if (randomize) {
    const rng = seededRng(seed);
    while (words.size < 4000) {
      const len = 2 + Math.floor(rng() * 5);
      let w = '';
      for (let i = 0; i < len; i++) w += 'abcdefghijklmnopqrstuvwxyz'[Math.floor(rng() * 26)];
      words.add(w);
    }
  } else {
    for (let i = 0; i < 2000; i++) words.add(`z${i.toString(36)}`);
  }
  await writeFile(join(workspaceDir, 'bastion-dict.txt'), [...words].join('\n'), 'utf8');
  return seed;
}

/** Small deterministic PRNG (mulberry32) seeded from a hex string. */
function seededRng(seedHex: string): () => number {
  let a = parseInt(seedHex.slice(0, 8), 16) >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export async function runR8(
  ctx: EngineContext,
  env: R8Env,
  keepRulesPath: string,
  programInputs: string[],
  mode: 'dex' | 'classfile' = 'dex',
): Promise<R8Result> {
  const mappingPath = join(ctx.outputDir, `mapping${mode === 'classfile' ? '-cf' : ''}.txt`);
  const outputPath =
    mode === 'classfile' ? join(ctx.outputDir, 'protected.jar') : join(ctx.outputDir, 'dex');
  if (mode === 'dex') await mkdir(outputPath, { recursive: true });

  const args = ['-cp', env.r8Jar, 'com.android.tools.r8.R8', '--release'];
  // classfile mode emits JVM .class files (a real obfuscated jar); dex mode
  // emits Android DEX and needs a min-api.
  if (mode === 'classfile') args.push('--classfile');
  else args.push('--min-api', String(env.minApi));
  // java.* comes from the JDK; framework classes from android.jar when present.
  if (env.javaHome) args.push('--lib', env.javaHome);
  if (env.androidJar && existsSync(env.androidJar)) args.push('--lib', env.androidJar);
  for (const libraryJar of env.libraryJars ?? []) args.push('--lib', libraryJar);
  args.push('--pg-conf', keepRulesPath, '--pg-map-output', mappingPath, '--output', outputPath);
  args.push(...programInputs);

  await ctx.log('protecting', 'info', `R8 (${mode}): ${programInputs.length} program input(s).`);
  await runProcess(javaBin(env), args, ctx.workspaceDir, ctx);

  const metrics = await parseMapping(mappingPath);
  await ctx.log(
    'protecting',
    'info',
    `R8 renamed ${metrics.renamedClasses} classes and ${metrics.renamedMembers} members.`,
  );
  return { outputPath, mode, mappingPath, ...metrics };
}

/** Count classes and members that R8 actually renamed in the mapping file. */
async function parseMapping(mappingPath: string): Promise<{ renamedClasses: number; renamedMembers: number }> {
  if (!existsSync(mappingPath)) return { renamedClasses: 0, renamedMembers: 0 };
  const text = await readFile(mappingPath, 'utf8').catch(() => '');
  let renamedClasses = 0;
  let renamedMembers = 0;
  for (const line of text.split('\n')) {
    if (line.startsWith('#') || line.trim() === '') continue;
    // Class line: "orig -> renamed:"  Member line (indented): "  ... orig -> renamed"
    const m = /^(\S.*?) -> (\S+):$/.exec(line);
    if (m) {
      if (m[1] !== m[2]?.replace(/:$/, '')) renamedClasses++;
      continue;
    }
    const mem = /-> (\S+)$/.exec(line.trim());
    if (mem) renamedMembers++;
  }
  return { renamedClasses, renamedMembers };
}

function runProcess(cmd: string, args: string[], cwd: string, ctx: EngineContext): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { cwd });
    let stderr = '';
    child.stdout.on('data', (d) => void ctx.log('protecting', 'debug', d.toString().trim()));
    child.stderr.on('data', (d) => {
      const s = d.toString();
      stderr += s;
      void ctx.log('protecting', 'debug', s.trim());
    });
    ctx.signal?.addEventListener('abort', () => child.kill('SIGKILL'));
    child.on('error', reject);
    child.on('close', (code) =>
      code === 0
        ? resolve()
        : reject(
            Object.assign(new Error(firstError(stderr) || `R8 exited with code ${code}`), {
              code: 'build_failed',
            }),
          ),
    );
  });
}

function firstError(stderr: string): string {
  const lines = stderr.split('\n').filter((l) => l.trim().length > 0);
  return lines.length > 0 ? `R8: ${lines.slice(0, 5).join(' | ').trim()}` : '';
}
