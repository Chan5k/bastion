import { AsyncLocalStorage } from 'node:async_hooks';
import { existsSync, statSync, readdirSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';

const buildDependencies = new AsyncLocalStorage<{ jars: string[]; criticalRuntimes: string[] }>();

/** Keep per-build dependency jars available to every Java pass without sharing mutable process state. */
export function withAuxClasspath<T>(jars: string[], run: () => Promise<T>): Promise<T> {
  return buildDependencies.run({ jars, criticalRuntimes: [] }, run);
}

/** Critical injected code keeps conservative semantics through structural passes. */
export function registerCriticalRuntimes(classes: string[]): void {
  const state = buildDependencies.getStore();
  if (!state && classes.length) throw new Error('Runtime policy needs an isolated build context.');
  if (classes.some((name) => !/^[A-Za-z0-9_/$]+$/.test(name))) throw new Error('Invalid critical runtime class.');
  if (state) state.criticalRuntimes = [...classes];
}

/**
 * Build the auxiliary classpath handed to the Java bytecode passes via the
 * `BASTION_AUX_CLASSPATH` environment variable.
 *
 * The Java side ({@code dev.bastion.frames.Frames}) loads this classpath so that
 * frame (StackMapTable) recomputation and the verifier gate can resolve the REAL
 * class hierarchy of the plugin and its APIs. When a common-supertype merge
 * resolves to a concrete type (e.g. a plugin's own base class, or a Bukkit/Paper
 * type) instead of falling back to {@code java/lang/Object}, the emitted frame is
 * both correct AND provable — so the transform ships instead of being rolled back
 * for safety. Types that remain unresolvable still fail closed on the Java side.
 *
 * Sources, in order:
 *   1. the input jar itself — always included; resolves the plugin's OWN type
 *      hierarchy, which is the common source of cross-scope reference merges;
 *   2. any roots listed in `BASTION_API_CLASSPATH` (path-separator joined), which
 *      the operator/pipeline can point at a Paper/Spigot server jar and the
 *      plugin's shaded library jars without this module hardcoding versions.
 *      A directory entry contributes every `*.jar` directly inside it plus the
 *      directory itself (for exploded class trees).
 *   3. the current build's required plugin dependency jars.
 */
export function buildAuxClasspath(inputJar: string): string {
  const sep = process.platform === 'win32' ? ';' : ':';
  const parts: string[] = [];
  const add = (p: string) => {
    const abs = isAbsolute(p) ? p : resolve(p);
    if (!parts.includes(abs)) parts.push(abs);
  };

  if (inputJar && existsSync(inputJar)) add(inputJar);

  const extra = process.env.BASTION_API_CLASSPATH;
  if (extra) {
    for (const raw of extra.split(sep)) {
      const entry = raw.trim();
      if (!entry || !existsSync(entry)) continue;
      let isDir = false;
      try {
        isDir = statSync(entry).isDirectory();
      } catch {
        isDir = false;
      }
      if (isDir) {
        add(entry);
        try {
          for (const f of readdirSync(entry)) {
            if (f.endsWith('.jar')) add(join(entry, f));
          }
        } catch {
          /* unreadable dir — skip its jars */
        }
      } else {
        add(entry);
      }
    }
  }

  for (const jar of buildDependencies.getStore()?.jars ?? []) {
    if (existsSync(jar)) add(jar);
  }

  return parts.join(sep);
}

/**
 * Merge the auxiliary classpath into a child-process environment. Returns a fresh
 * env object suitable for `spawn`'s `env` option.
 */
export function auxEnv(inputJar: string): NodeJS.ProcessEnv {
  const cp = buildAuxClasspath(inputJar);
  return { ...process.env, ...(cp ? { BASTION_AUX_CLASSPATH: cp } : {}),
    BASTION_CRITICAL_RUNTIME_CLASSES: (buildDependencies.getStore()?.criticalRuntimes ?? []).join(',') };
}
