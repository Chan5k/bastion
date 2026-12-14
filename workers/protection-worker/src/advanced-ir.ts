import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { copyFile, readdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { Open } from 'unzipper';
import {
  parseClassFile,
  parsePluginYml,
  selectStrategies,
  type ControlFlowEngine,
  type MethodFact,
  type PluginDescriptor,
} from '@bastion/minecraft-analyzer';
import type { EngineContext } from '@bastion/protection-engine';
import { auxEnv } from './aux-classpath.js';

/**
 * Advanced-IR control-flow restructuring pass (Part 2 emission).
 *
 * The adaptive strategy is computed HERE (TypeScript) from bytecode facts, and
 * the actual verifier-gated transform runs in the Java tool `dev.bastion.ir.
 * AdvancedIR`, which fails closed per method. Shares STRING_PROTECTOR_HOME with
 * the other Java passes.
 */
export interface AdvancedIrEnv {
  home?: string;
  javaHome?: string;
}

export function advancedIrAvailable(env: AdvancedIrEnv): boolean {
  const home = resolve(env.home ?? 'tools/string-protector');
  return existsSync(join(home, 'string-protector.jar'));
}

const javaBin = (env: AdvancedIrEnv) => (env.javaHome ? join(env.javaHome, 'bin', 'java') : 'java');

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

/** Read all entries of a jar into memory. */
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
 * Compute the set of methods to route through advanced IR, as selector lines
 * (`internalOwner methodName methodDescriptor`) the Java tool consumes.
 */
export async function computeIrSelectors(
  jarPath: string,
  engine: ControlFlowEngine,
): Promise<string[]> {
  const entries = await readEntries(jarPath);
  const descriptor = descriptorFor(entries);
  const mainInternal = descriptor?.main ? descriptor.main.replace(/\./g, '/') : null;

  const facts: Array<MethodFact & { internalOwner: string }> = [];
  for (const e of entries) {
    if (!e.path.endsWith('.class')) continue;
    const pc = parseClassFile(e.data);
    if (!pc) continue;
    const internalOwner = e.path.replace(/\.class$/, '');
    const isEntryClass = mainInternal ? internalOwner === mainInternal : false;
    for (const m of pc.methods) {
      const hasReflection = m.referencedMethods.some((r) => REFLECTION_METHOD_NAMES.has(r.name));
      const isLifecycle =
        m.hasEventHandler ||
        m.name === 'onEnable' ||
        m.name === 'onDisable' ||
        m.name === 'onLoad' ||
        m.name === 'onCommand';
      facts.push({
        internalOwner,
        owner: pc.className,
        name: m.name,
        descriptor: m.descriptor,
        isStatic: m.isStatic,
        isNative: m.isNative,
        isAbstract: m.isAbstract,
        hasReflection,
        hasInvokedynamic: m.hasInvokeDynamic,
        hasExceptionHandlers: (m.code?.tryCatchBlocks ?? 0) > 0,
        hasLoops: m.code?.hasBackwardBranch ?? false,
        instructionCount: m.code?.instructionCount ?? 0,
        unsupportedOpcodeCount: m.code?.unsupportedOpcodes.length ?? 0,
        isLifecycle,
        isApiBoundary: isEntryClass,
      });
    }
  }

  const summary = selectStrategies(facts, engine);
  const selectors: string[] = [];
  summary.decisions.forEach((d, i) => {
    if (d.strategy === 'ADVANCED_IR' || d.strategy === 'IR_PLUS_CFG') {
      const f = facts[i]!;
      selectors.push(`${f.internalOwner} ${d.name} ${d.descriptor}`);
    }
  });
  return selectors;
}

export interface AdvancedIrResult {
  applied: number;
  skipped: number;
}

/**
 * Run the advanced-IR emitter over a jar. Returns applied/skipped method counts.
 * If no methods are selected, the tool is a no-op and returns zeros.
 */
export async function advancedIrJar(
  ctx: EngineContext,
  env: AdvancedIrEnv,
  inputJar: string,
  outputJar: string,
  engine: ControlFlowEngine,
): Promise<AdvancedIrResult> {
  const home = resolve(env.home ?? 'tools/string-protector');
  const selectors = await computeIrSelectors(inputJar, engine);
  if (selectors.length === 0) {
    // A no-op pass still has to provide its declared output to downstream passes.
    if (inputJar !== outputJar) await copyFile(inputJar, outputJar);
    return { applied: 0, skipped: 0 };
  }
  const selectorFile = join(ctx.workspaceDir, `ir-selectors-${randomBytes(4).toString('hex')}.txt`);
  await writeFile(selectorFile, selectors.join('\n') + '\n', 'utf8');

  const seed = randomBytes(8).toString('hex');
  const cp = await classpath(home);
  const output = await runCapture(
    javaBin(env),
    ['-cp', cp, 'dev.bastion.ir.AdvancedIR', inputJar, outputJar, seed, selectorFile],
    ctx.workspaceDir,
    auxEnv(inputJar),
  );
  if (!existsSync(outputJar)) {
    throw Object.assign(new Error('advanced-ir did not produce an output JAR.'), {
      code: 'build_failed',
    });
  }
  const m = /advanced-ir: applied=(\d+) skipped=(\d+)/.exec(output);
  const applied = m ? Number(m[1]) : 0;
  const skipped = m ? Number(m[2]) : 0;
  await ctx.log(
    'protecting',
    'info',
    `Advanced IR (${engine}): restructured ${applied} method(s), ${skipped} skipped (unsafe/unverifiable, kept original).`,
  );
  return { applied, skipped };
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
            Object.assign(new Error(`advanced-ir failed: ${err.trim() || `exit ${code}`}`), {
              code: 'build_failed',
            }),
          ),
    );
  });
}
