import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type {
  DecompiledSource,
  DecompileRun,
  DecompilerEngine,
  DecompilerLocations,
  DecompilerRunner,
} from '@bastion/minecraft-analyzer';

/**
 * Real decompiler runner for the resistance benchmark (Part 4).
 *
 * Shells out to whichever engines are actually installed (paths from env). This
 * is the ONLY place fabrication is possible, so it is strict: if a tool is
 * missing, errors, times out, or produces no source, the run is reported as a
 * failure (ok:false) and the measurement layer records it as "not recovered" —
 * never as a fake success. Nothing here invents recovery numbers.
 */

const DECOMPILE_TIMEOUT_MS = 180_000;

function javaBin(javaHome?: string): string {
  return javaHome ? join(javaHome, 'bin', 'java') : 'java';
}

/** Build the argv for one engine writing .java files into `outDir`. */
function argsFor(
  engine: DecompilerEngine,
  toolPath: string,
  jarPath: string,
  outDir: string,
  javaHome?: string,
): { cmd: string; args: string[] } | null {
  const java = javaBin(javaHome);
  switch (engine) {
    case 'cfr':
      return { cmd: java, args: ['-jar', toolPath, jarPath, '--outputdir', outDir] };
    case 'vineflower':
    case 'fernflower':
      // Both use the Fernflower CLI contract: <options> <input> <outputdir>
      return { cmd: java, args: ['-jar', toolPath, jarPath, outDir] };
    case 'procyon':
      return { cmd: java, args: ['-jar', toolPath, jarPath, '-o', outDir] };
    case 'jadx':
      // jadx is a native launcher (bin script/exe), not a runnable jar.
      if (process.platform === 'win32' && /\.(?:bat|cmd)$/i.test(toolPath)) {
        return { cmd: process.env.ComSpec ?? 'cmd.exe', args: ['/d', '/s', '/c', toolPath, '-d', outDir, jarPath] };
      }
      return { cmd: toolPath, args: ['-d', outDir, jarPath] };
    default:
      return null;
  }
}

async function collectJavaSources(dir: string): Promise<DecompiledSource[]> {
  const out: DecompiledSource[] = [];
  async function walk(d: string): Promise<void> {
    let entries: import('node:fs').Dirent[];
    try {
      entries = await readdir(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = join(d, e.name);
      if (e.isDirectory()) {
        await walk(full);
      } else if (e.isFile() && e.name.endsWith('.java')) {
        try {
          out.push({ path: full, content: await readFile(full, 'utf8') });
        } catch {
          /* skip unreadable file */
        }
      }
    }
  }
  await walk(dir);
  return out;
}

function run(cmd: string, args: string[]): Promise<{ code: number | null; err: string }> {
  return new Promise((resolvePromise) => {
    let err = '';
    let settled = false;
    const child = spawn(cmd, args, { windowsHide: true });
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill('SIGKILL');
        resolvePromise({ code: null, err: 'timeout' });
      }
    }, DECOMPILE_TIMEOUT_MS);
    child.stderr?.on('data', (d) => (err += d.toString()));
    child.on('error', (e) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolvePromise({ code: null, err: e.message });
      }
    });
    child.on('close', (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolvePromise({ code, err });
      }
    });
  });
}

/**
 * Create a DecompilerRunner bound to the given tool locations. Engines without a
 * configured, existing path simply return null (the benchmark treats them as
 * unavailable). Never fabricates output.
 */
export function makeDecompilerRunner(locations: DecompilerLocations, javaHome?: string): DecompilerRunner {
  return async (engine: DecompilerEngine, jarPath: string): Promise<DecompileRun | null> => {
    const toolPath = locations[engine];
    if (!toolPath || !existsSync(toolPath)) return null;

    const outDir = await mkdtemp(join(tmpdir(), `bastion-decomp-${engine}-`));
    try {
      const spec = argsFor(engine, toolPath, jarPath, outDir, javaHome);
      if (!spec) return null;
      const { code, err } = await run(spec.cmd, spec.args);
      const sources = await collectJavaSources(outDir);
      // Success only if the process exited cleanly AND produced .java output.
      const ok = code === 0 && sources.length > 0;
      return { ok, sources, log: err.slice(0, 4000) };
    } catch (e) {
      return { ok: false, sources: [], log: e instanceof Error ? e.message : String(e) };
    } finally {
      await rm(outDir, { recursive: true, force: true }).catch(() => {});
    }
  };
}
