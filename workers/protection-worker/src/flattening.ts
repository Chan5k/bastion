import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { copyFile, readdir, writeFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { join, resolve } from 'node:path';
import { Open } from 'unzipper';
import { parseClassFile, parsePluginYml, type PluginDescriptor } from '@bastion/minecraft-analyzer';
import type { EngineContext } from '@bastion/protection-engine';
import { auxEnv } from './aux-classpath.js';

/**
 * True control-flow flattening pass (state-machine dispatch).
 *
 * Eligibility is pre-filtered HERE (internal, non-lifecycle, non-reflection,
 * non-entry-class methods of a meaningful size); the actual verifier-gated,
 * fail-closed transform runs in the Java tool `dev.bastion.flatten.Flattening`,
 * which re-checks every hard safety property and restores the original method on
 * any doubt. Shares STRING_PROTECTOR_HOME with the other Java passes.
 */
export interface FlatteningEnv {
  home?: string;
  javaHome?: string;
}

export function flatteningAvailable(env: FlatteningEnv): boolean {
  const home = resolve(env.home ?? 'tools/string-protector');
  return existsSync(join(home, 'string-protector.jar'));
}

const javaBin = (env: FlatteningEnv) => (env.javaHome ? join(env.javaHome, 'bin', 'java') : 'java');

async function classpath(home: string): Promise<string> {
  const libs = existsSync(join(home, 'lib'))
    ? (await readdir(join(home, 'lib')))
        .filter((f) => f.endsWith('.jar'))
        .map((f) => join(home, 'lib', f))
    : [];
  const sep = process.platform === 'win32' ? ';' : ':';
  return [join(home, 'string-protector.jar'), ...libs].join(sep);
}

const REFLECTION_METHOD_NAMES = new Set([
  'forName',
  'getDeclaredMethod',
  'getMethod',
  'getDeclaredField',
  'getField',
  'getDeclaredConstructor',
  'getConstructor',
  'loadClass',
]);

/** Smallest method (in instructions) worth flattening — below this it is pure bloat. */
const MIN_INSTRUCTIONS = 12;

async function readEntries(jarPath: string): Promise<Array<{ path: string; data: Buffer }>> {
  const dir = await Open.file(jarPath);
  const out: Array<{ path: string; data: Buffer }> = [];
  for (const file of dir.files) {
    if (file.type !== 'File') continue;
    out.push({ path: file.path.replace(/\\/g, '/'), data: await file.buffer() });
  }
  return out;
}

function descriptorFor(entries: Array<{ path: string; data: Buffer }>): PluginDescriptor | null {
  const paper = entries.find((e) => e.path === 'paper-plugin.yml');
  if (paper) {
    const d = parsePluginYml(paper.data.toString('utf8'), 'paper-plugin.yml');
    if (d) return d;
  }
  const bukkit = entries.find((e) => e.path === 'plugin.yml');
  return bukkit ? parsePluginYml(bukkit.data.toString('utf8'), 'plugin.yml') : null;
}

/**
 * Compute selector lines (`internalOwner methodName methodDescriptor`) for
 * INTERNAL, non-lifecycle, non-reflection methods of a meaningful size. The Java
 * tool enforces every hard safety property on top of this (empty-stack block
 * boundaries, no try/catch, monitors, invokedynamic, etc.) and fails closed.
 */
export async function computeFlatteningSelectors(jarPath: string): Promise<string[]> {
  const entries = await readEntries(jarPath);
  const descriptor = descriptorFor(entries);
  const mainInternal = descriptor?.main ? descriptor.main.replace(/\./g, '/') : null;

  const selectors: string[] = [];
  for (const e of entries) {
    if (!e.path.endsWith('.class')) continue;
    const pc = parseClassFile(e.data);
    if (!pc) continue;
    const internalOwner = e.path.replace(/\.class$/, '');
    const isEntryClass = mainInternal ? internalOwner === mainInternal : false;
    if (isEntryClass) continue; // never flatten the plugin entry class

    for (const m of pc.methods) {
      if (m.isNative || m.isAbstract) continue;
      if (m.name === '<init>' || m.name === '<clinit>') continue;
      if (m.hasInvokeDynamic) continue;
      if ((m.code?.tryCatchBlocks ?? 0) > 0) continue;
      const hasReflection = m.referencedMethods.some((r) => REFLECTION_METHOD_NAMES.has(r.name));
      if (hasReflection) continue;
      const isLifecycle =
        m.hasEventHandler ||
        m.name === 'onEnable' ||
        m.name === 'onDisable' ||
        m.name === 'onLoad' ||
        m.name === 'onCommand' ||
        m.name === 'onTabComplete';
      if (isLifecycle) continue;
      if ((m.code?.instructionCount ?? 0) < MIN_INSTRUCTIONS) continue;
      selectors.push(`${internalOwner} ${m.name} ${m.descriptor}`);
    }
  }
  return selectors;
}

export interface FlatteningResult {
  considered: number;
  eligible: number;
  flattened: number;
  skipped: number;
  rolledBack: number;
  regions: number;
  edges: number;
  skipReasons: Record<string, number>;
}

const ZERO: FlatteningResult = {
  considered: 0,
  eligible: 0,
  flattened: 0,
  skipped: 0,
  rolledBack: 0,
  regions: 0,
  edges: 0,
  skipReasons: {},
};

/**
 * Run the flattening pass over a jar. `seed` makes flattening deterministic
 * (§determinism) and drives the polymorphic state keys / block layout. Returns
 * truthful counts parsed from the tool. A no-op (returns zeros) when nothing is
 * selected.
 */
export async function flattenJar(
  ctx: EngineContext,
  env: FlatteningEnv,
  inputJar: string,
  outputJar: string,
  seed: string,
): Promise<FlatteningResult> {
  const home = resolve(env.home ?? 'tools/string-protector');
  const selectors = await computeFlatteningSelectors(inputJar);
  if (selectors.length === 0) {
    // Every pipeline pass must produce the path passed to the next pass, even
    // when this jar contains no methods eligible for flattening.
    if (inputJar !== outputJar) await copyFile(inputJar, outputJar);
    return { ...ZERO, skipReasons: {} };
  }

  const selectorFile = join(
    ctx.workspaceDir,
    `flatten-selectors-${randomBytes(4).toString('hex')}.txt`,
  );
  await writeFile(selectorFile, selectors.join('\n') + '\n', 'utf8');

  const effectiveSeed = seed && seed.length > 0 ? seed : randomBytes(8).toString('hex');
  const cp = await classpath(home);
  const output = await runCapture(
    javaBin(env),
    ['-cp', cp, 'dev.bastion.flatten.Flattening', inputJar, outputJar, effectiveSeed, selectorFile],
    ctx.workspaceDir,
    auxEnv(inputJar),
  );
  if (!existsSync(outputJar)) {
    throw Object.assign(new Error('flattening did not produce an output JAR.'), {
      code: 'build_failed',
    });
  }
  const res = parseFlatteningOutput(output);
  await ctx.log(
    'protecting',
    'info',
    `Control-flow flattening: flattened ${res.flattened} method(s) into dispatcher/state-machines ` +
      `(${res.regions} regions, ${res.edges} transitions); ${res.skipped} skipped, ${res.rolledBack} rolled back (kept original).`,
  );
  return res;
}

/** Parse the tool's single-line metrics into a truthful result object. */
export function parseFlatteningOutput(output: string): FlatteningResult {
  const num = (re: RegExp): number => {
    const m = re.exec(output);
    return m ? Number(m[1]) : 0;
  };
  const skipReasons: Record<string, number> = {};
  const reasonBlock = /skipReasons\{([^}]*)\}/.exec(output);
  if (reasonBlock && reasonBlock[1]) {
    for (const pair of reasonBlock[1].split(',')) {
      const kv = /([A-Za-z]+)=(\d+)/.exec(pair.trim());
      if (kv && kv[1] && kv[2]) skipReasons[kv[1]] = Number(kv[2]);
    }
  }
  return {
    considered: num(/considered=(\d+)/),
    eligible: num(/eligible=(\d+)/),
    flattened: num(/flattened=(\d+)/),
    skipped: num(/skipped=(\d+)/),
    rolledBack: num(/rolledBack=(\d+)/),
    regions: num(/regions=(\d+)/),
    edges: num(/edges=(\d+)/),
    skipReasons,
  };
}

function runCapture(
  cmd: string,
  args: string[],
  cwd: string,
  env?: NodeJS.ProcessEnv,
): Promise<string> {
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
        : reject(
            Object.assign(new Error(`flattening failed: ${err.trim() || `exit ${code}`}`), {
              code: 'build_failed',
            }),
          ),
    );
  });
}
