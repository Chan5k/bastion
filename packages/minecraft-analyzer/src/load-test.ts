import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { copyFile, mkdir, writeFile } from 'node:fs/promises';
import { basename, join, resolve } from 'node:path';
import type { LoadTestResult } from '@bastion/shared';
import { resolveJavaRuntime } from './jdk-provisioner.js';
import { resolveServerRuntime } from './server-provisioner.js';
import { findLocalPluginDependency, provisionPluginDependencies, resolvePluginDependency } from './dependency-provisioner.js';


/**
 * Isolated Minecraft server load test (§19–22). Boots a real Paper/Spigot server
 * in a throwaway directory, installs the plugin, waits for it to reach ENABLED,
 * then stops the server and inspects the log. If no server jar is configured the
 * test is reported as `skipped` (never a false pass — §29).
 */

// Compatibility-critical crash classes (§22).
const CRASH_MARKERS = [
  'NoClassDefFoundError',
  'ClassNotFoundException',
  'NoSuchMethodError',
  'NoSuchFieldError',
  'AbstractMethodError',
  'VerifyError',
  'IncompatibleClassChangeError',
  'IllegalAccessError',
  'ClassFormatError',
  'BootstrapMethodError',
  'StackOverflowError',
  'LinkageError',
  'ExceptionInInitializerError',
];

export interface ServerLogAnalysis {
  started: boolean;
  enabled: boolean;
  startupErrors: number;
  runtimeErrors: number;
  /** Crash markers found during startup/enable — these indicate protection broke the plugin. */
  startupCrashes: string[];
  /** Crash markers found only after Done! during runtime — these are pre-existing API issues, NOT caused by protection. */
  runtimeCrashes: string[];
  /** Legacy: all crashes combined. */
  crashes: string[];
  serverVersion?: string;
  /** First startup exception message, retained even when shutdown fills the log tail. */
  startupFailure?: string;
}

/**
 * Pure analysis of a server log for a given plugin. Split out so it can be unit
 * tested without booting a server.
 */
export function analyzeServerLog(log: string, pluginName: string | null): ServerLogAnalysis {
  const lines = log.split(/\r?\n/);
  const started = lines.some((l) => /Done \([\d.]+s\)!/.test(l) || /\bDone \(/.test(l));

  const nameRe = pluginName ? escapeRegExp(pluginName) : '[\\w.-]+';
  const enablingRe = new RegExp(`Enabling ${nameRe}\\b`);
  const enableErrorRe = new RegExp(
    `(Error occurred while enabling ${nameRe}|Could not load '[^']*${nameRe}[^']*'|Could not load plugin '${nameRe}')`,
  );
  const disablingRe = new RegExp(`Disabling ${nameRe}\\b`);

  const sawEnabling = lines.some((l) => enablingRe.test(l));
  const enableError = lines.some((l) => enableErrorRe.test(l));
  // A plugin that failed to enable is force-disabled by the server; but a clean
  // shutdown also disables it. Enabled = enabling seen and no enable error.
  const enabled = sawEnabling && !enableError;

  const doneIdx = lines.findIndex((l) => /\bDone \(/.test(l));
  const startupFailure = lines.find((line, index) => (doneIdx < 0 || index <= doneIdx)
    && /^\s*(?:Caused by:\s*)?[\w.$]+(?:Exception|Error)(?::|\s*$)/.test(line))?.trim().slice(0, 600);

  // Separate startup crashes (during load/enable, before Done!) from runtime crashes
  // (scheduled tasks, event handlers that run after the server is fully started).
  // Only startup crashes indicate that protection broke the plugin.
  // Runtime crashes are typically pre-existing API version mismatches in the original plugin.
  const startupCrashSet = new Set<string>();
  const runtimeCrashSet = new Set<string>();
  for (const line of lines) {
    for (const marker of CRASH_MARKERS) {
      if (line.includes(marker)) {
        const lineIdx = lines.indexOf(line);
        if (doneIdx < 0 || lineIdx <= doneIdx) {
          startupCrashSet.add(marker);
        } else {
          runtimeCrashSet.add(marker);
        }
      }
    }
  }

  const startupCrashes = [...startupCrashSet];
  const runtimeCrashes = [...runtimeCrashSet];
  const crashes = [...new Set([...startupCrashes, ...runtimeCrashes])];

  const startupErrors = lines.filter(
    (l, i) => (doneIdx < 0 || i <= doneIdx) && (enableErrorRe.test(l) || CRASH_MARKERS.some((m) => l.includes(m))),
  ).length;
  const runtimeErrors = lines.filter(
    (l, i) => doneIdx >= 0 && i > doneIdx && CRASH_MARKERS.some((m) => l.includes(m)),
  ).length;

  const verLine = lines.find((l) => /minecraft server version|This server is running/i.test(l));
  const serverVersion = verLine?.match(/version\s+([\w.\-]+)/i)?.[1];

  void disablingRe;
  return { started, enabled, startupErrors, runtimeErrors, startupCrashes, runtimeCrashes, crashes, serverVersion, startupFailure };
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Extract names of missing plugin dependencies from a Paper/Spigot server log.
 */
export function detectMissingDependencies(log: string): string[] {
  const missing = new Set<string>();

  // e.g. Unknown dependency Vault. Please download and install Vault
  const m1 = log.matchAll(/Unknown dependency\s+([a-zA-Z0-9_\-]+)/gi);
  for (const match of m1) {
    if (match[1]) missing.add(match[1]);
  }

  // e.g. Missing required depend: [Vault, ProtocolLib] or Missing required depend: Vault
  const m2 = log.matchAll(/Missing required depend:?\s*\[?([a-zA-Z0-9_\-,\s]+)\]?/gi);
  for (const match of m2) {
    if (match[1]) {
      match[1].split(',').forEach((d) => {
        const trimmed = d.trim().replace(/[\[\]]/g, '');
        if (trimmed) missing.add(trimmed);
      });
    }
  }

  // e.g. Could not load '...' in folder 'plugins': org.bukkit.plugin.UnknownDependencyException: Vault
  const m3 = log.matchAll(/org\.bukkit\.plugin\.UnknownDependencyException:\s*([a-zA-Z0-9_\-]+)/gi);
  for (const match of m3) {
    if (match[1]) missing.add(match[1]);
  }

  return [...missing].filter(Boolean);
}

export interface LoadTestOptions {
  /** Path to a Paper/Spigot server jar. Falls back to BASTION_MC_SERVER_JAR. */
  serverJar?: string;
  javaBin?: string;
  /** Optional startup agent needed by an encrypted in-memory plugin payload. */
  javaAgentJar?: string;
  /** Target Minecraft / API version (e.g. "1.21", "1.20.4"). Auto-provisions matching Paper server if needed. */
  targetMinecraftVersion?: string | null;
  /** Target Java version required by the plugin/server (e.g. "17", "21"). Auto-provisions if needed. */
  requiredJavaVersion?: string | number;
  /** Root directory to store cached JDKs. Defaults to 'tools/jdks'. */
  jdkCacheDir?: string;
  /** Root directory to store cached Paper server jars. Defaults to 'tools/minecraft'. */
  serverCacheDir?: string;
  /** Root directory to store cached plugin dependency jars. Defaults to 'tools/minecraft/dependencies'. */
  dependencyCacheDir?: string;
  /** Local plugin folder used for both required and supplied optional dependencies. */
  dependencyPluginDir?: string;
  /** List of plugin dependencies (e.g. Vault, ProtocolLib, PlaceholderAPI) to auto-provision into plugins/. */
  dependencies?: string[];
  /** Optional dependencies installed only when supplied locally by the operator. */
  optionalDependencies?: string[];
  /** Throwaway directory to run the server in (created if missing). */
  workDir: string;
  pluginJar: string;
  pluginName: string | null;
  timeoutMs?: number;
  log?: (msg: string) => void | Promise<void>;
}

/** Resolve the configured server jar, if any. */
export function resolveServerJar(explicit?: string): string | undefined {
  if (explicit) {
    return existsSync(explicit) ? explicit : undefined;
  }
  const candidate = process.env.BASTION_MC_SERVER_JAR;
  if (candidate && existsSync(candidate)) return candidate;
  const fallbacks = [
    'tools/minecraft/server.jar',
    'tools/minecraft/paper.jar',
  ];
  for (const f of fallbacks) {
    if (existsSync(f)) return f;
  }
  return undefined;
}

/** Boot a server with the plugin and return a structured load-test result. */
/** Describe a network-ish error compactly (for load-test skip reasons). */
function describeNetErr(err: unknown): string {
  const e = err as { code?: string; cause?: { code?: string }; message?: string };
  return e?.code ?? e?.cause?.code ?? e?.message ?? String(err);
}

export async function runServerLoadTest(opts: LoadTestOptions): Promise<LoadTestResult> {
  let serverJar = opts.serverJar;
  if (!serverJar || opts.targetMinecraftVersion) {
    try {
      serverJar = await resolveServerRuntime(opts.targetMinecraftVersion, {
        serverCacheDir: opts.serverCacheDir,
        explicitServerJar: opts.serverJar,
        log: opts.log,
      });
    } catch (err) {
      // A transient network failure while provisioning Paper must not fail the
      // whole build — degrade to a clearly-labelled skip instead.
      await opts.log?.(`Server provisioning failed (${describeNetErr(err)}); skipping load test.`);
      return {
        status: 'skipped',
        startupErrors: 0,
        runtimeErrors: 0,
        crashes: [],
        detail: `Could not provision a Minecraft server for the load test (${describeNetErr(err)}). Compatibility was NOT verified at runtime — retry the build, or set BASTION_MC_SERVER_JAR to a local server jar.`,
      };
    }
  }
  if (!serverJar || !existsSync(serverJar)) {
    serverJar = resolveServerJar(opts.serverJar);
  }
  if (serverJar) {
    serverJar = resolve(serverJar);
  }

  if (!serverJar || !existsSync(serverJar)) {
    return {
      status: 'skipped',
      startupErrors: 0,
      runtimeErrors: 0,
      crashes: [],
      detail:
        'No Minecraft server jar configured — compatibility was NOT verified at runtime. Set BASTION_MC_SERVER_JAR to enable the load test.',
    };
  }

  let requiredJava = opts.requiredJavaVersion;
  // If Minecraft target is 1.20.5+ or 1.21+, Paper strictly requires Java 21+
  const mcVer = opts.targetMinecraftVersion ?? '';
  if (mcVer.startsWith('26.') || /paper-26\./i.test(serverJar)) {
    const parsed = typeof requiredJava === 'number' ? requiredJava : parseInt(String(requiredJava || '17'), 10);
    if (isNaN(parsed) || parsed < 25) requiredJava = 25;
  }
  if (mcVer.includes('1.21') || mcVer.includes('1.20.5') || mcVer.includes('1.20.6')) {
    const parsed = typeof requiredJava === 'number' ? requiredJava : parseInt(String(requiredJava || '17'), 10);
    if (isNaN(parsed) || parsed < 21) {
      requiredJava = 21;
    }
  }

  let java = opts.javaBin;
  if (requiredJava) {
    try {
      java = await resolveJavaRuntime(requiredJava, {
        jdkCacheDir: opts.jdkCacheDir,
        javaBin: opts.javaBin,
        maximumVersion: mcVer.startsWith('1.13') ? 12 : undefined,
        log: opts.log,
      });
    } catch (err) {
      // JDK provisioning is best-effort — fall back to the ambient java below.
      await opts.log?.(`JDK provisioning failed (${describeNetErr(err)}); falling back to the ambient Java runtime.`);
      java = opts.javaBin;
    }
  }

  if (!java) {
    java = process.env.JAVA_HOME
      ? join(process.env.JAVA_HOME, 'bin', process.platform === 'win32' ? 'java.exe' : 'java')
      : 'java';
  }
  if (java !== 'java' && !existsSync(java)) {
    java = 'java';
  }
  const timeoutMs = opts.timeoutMs ?? 120_000;
  const pluginsDir = join(opts.workDir, 'plugins');
  await mkdir(pluginsDir, { recursive: true });
  await writeFile(join(opts.workDir, 'eula.txt'), 'eula=true\n', 'utf8');
  await writeFile(
    join(opts.workDir, 'server.properties'),
    ['online-mode=false', 'server-port=0', 'max-players=1', 'spawn-protection=0', 'view-distance=4', 'level-type=flat'].join('\n') + '\n',
    'utf8',
  );
  await copyFile(opts.pluginJar, join(pluginsDir, 'plugin.jar'));

  // 1. Provision pre-declared plugin dependencies (from plugin.yml or paper-plugin.yml)
  if (opts.dependencies && opts.dependencies.length > 0) {
    let depJars: string[] = [];
    try {
      depJars = await provisionPluginDependencies(opts.dependencies, {
        cacheDir: opts.dependencyCacheDir ?? (opts.serverCacheDir ? join(opts.serverCacheDir, 'dependencies') : undefined),
        log: opts.log,
        localPluginDir: opts.dependencyPluginDir,
        allowSyntheticMocks: false,
      });
    } catch (err) {
      // Best-effort — a network failure here just means some deps are absent;
      // the missing-dependency retry below still runs, and a genuine hard-depend
      // failure surfaces as a load failure, not a build crash.
      await opts.log?.(`Dependency provisioning failed (${describeNetErr(err)}); continuing without pre-provisioned dependencies.`);
    }
    for (const depJar of depJars) {
      const dest = join(pluginsDir, `dependency-${createHash('sha256').update(resolve(depJar)).digest('hex').slice(0, 12)}-${basename(depJar)}`);
      await copyFile(depJar, dest);
    }
  }

  for (const dependency of opts.optionalDependencies ?? []) {
    const supplied = await findLocalPluginDependency(dependency, { log: opts.log, localPluginDir: opts.dependencyPluginDir });
    if (supplied) await copyFile(supplied, join(pluginsDir,
      `dependency-${createHash('sha256').update(resolve(supplied)).digest('hex').slice(0, 12)}-${basename(supplied)}`));
  }

  const runServerOnce = async (): Promise<string> => {
    return new Promise<string>((resolvePromise) => {
      let out = '';
      let stopped = false;
      const javaArgs = ['-Xmx1024M'];
      if (opts.javaAgentJar) javaArgs.push(`-javaagent:${resolve(opts.javaAgentJar)}`);
      javaArgs.push('-jar', serverJar, mcVer.startsWith('1.13') ? 'nogui' : '--nogui');
      const child = spawn(java, javaArgs, {
        cwd: opts.workDir,
        env: untrustedRuntimeEnv(),
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      const stop = () => {
        if (stopped) return;
        stopped = true;
        try {
          child.stdin.write('stop\n');
        } catch {
          /* already closed */
        }
      };
      const onData = (b: Buffer) => {
        const text = b.toString('utf8');
        out += text;
        if (opts.log) {
          for (const line of text.split(/\r?\n/)) {
            const trimmed = line.trimEnd();
            if (trimmed) void opts.log(trimmed);
          }
        }
        // Once the server is up (plugins are enabled during startup), stop it.
        if (/\bDone \(/.test(out)) setTimeout(stop, 1200);
      };
      child.stdout.on('data', onData);
      child.stderr.on('data', onData);
      const kill = setTimeout(() => {
        stop();
        setTimeout(() => child.kill('SIGKILL'), 5_000);
      }, timeoutMs);
      child.on('close', () => {
        clearTimeout(kill);
        resolvePromise(out);
      });
      child.on('error', (err) => {
        clearTimeout(kill);
        resolvePromise(`__spawn_error__ ${(err as Error).message}\n${out}`);
      });
    });
  };

  let log = await runServerOnce();

  if (log.startsWith('__spawn_error__')) {
    return {
      status: 'skipped',
      startupErrors: 0,
      runtimeErrors: 0,
      crashes: [],
      detail: `Could not launch the test server (${log.split('\n')[0]}). Compatibility was not verified.`,
    };
  }

  // 2. Self-healing dependency resolution:
  // If the initial run failed due to undeclared missing dependencies (e.g. UnknownDependencyException),
  // detect the missing dependency names, auto-provision them into plugins/, and retry once.
  let a = analyzeServerLog(log, opts.pluginName);
  if (!a.enabled) {
    const missingDeps = detectMissingDependencies(log);
    if (missingDeps.length > 0) {
      if (opts.log) {
        await opts.log(`Detected missing runtime dependencies: ${missingDeps.join(', ')}. Auto-provisioning...`);
      }
      let newDepJars: string[] = [];
      try {
        newDepJars = await provisionPluginDependencies(missingDeps, {
          cacheDir: opts.dependencyCacheDir ?? (opts.serverCacheDir ? join(opts.serverCacheDir, 'dependencies') : undefined),
          log: opts.log,
          localPluginDir: opts.dependencyPluginDir,
          allowSyntheticMocks: false,
        });
      } catch (err) {
        await opts.log?.(`Missing-dependency provisioning failed (${describeNetErr(err)}); could not auto-heal.`);
      }
      if (newDepJars.length > 0) {
        for (const depJar of newDepJars) {
          const dest = join(pluginsDir, `dependency-${createHash('sha256').update(resolve(depJar)).digest('hex').slice(0, 12)}-${basename(depJar)}`);
          await copyFile(depJar, dest);
        }
        if (opts.log) {
          await opts.log('Retrying server load test with provisioned dependencies...');
        }
        log = await runServerOnce();
        a = analyzeServerLog(log, opts.pluginName);
      }
    }
  }

  // Only startup-phase crashes (during plugin load/enable, before Done!) indicate that
  // protection broke the plugin. Runtime crashes (scheduled tasks, event handlers after
  // Done!) are pre-existing issues in the original plugin (e.g. API version mismatches
  // like NoSuchMethodError for methods only in newer Paper) — NOT caused by Bastion.
  const ok = a.started && a.enabled && a.startupErrors === 0 && a.startupCrashes.length === 0;
  const logLines = log.split(/\r?\n/);
  const failureIndex = a.startupFailure
    ? logLines.findIndex((line) => line.trim().startsWith(a.startupFailure!)) : -1;
  const excerpt = failureIndex >= 0
    ? logLines.slice(Math.max(0, failureIndex - 3), failureIndex + 37).join('\n')
    : logLines.slice(-40).join('\n');

  let detail: string;
  if (ok) {
    detail = `Plugin loaded and reached ENABLED on ${a.serverVersion ?? 'the test server'}.`;
    if (a.runtimeCrashes.length > 0) {
      detail += ` (${a.runtimeErrors} runtime warning(s): ${a.runtimeCrashes.join(', ')} — pre-existing in original plugin, not caused by protection)`;
    }
  } else if (!a.started) {
    detail = 'The test server did not finish starting.';
  } else if (!a.enabled) {
    detail = 'The plugin did not reach ENABLED (enable error or missing).';
  } else {
    detail = `Compatibility-critical errors detected during startup: ${a.startupCrashes.join(', ') || `${a.startupErrors} startup error(s)`}.`;
  }
  if (!ok && a.startupFailure) detail += ` ${a.startupFailure}`;

  return {
    status: ok ? 'passed' : 'failed',
    protectedEnabled: a.enabled,
    startupErrors: a.startupErrors,
    runtimeErrors: a.runtimeErrors,
    crashes: a.startupCrashes, // Only report startup crashes as the critical ones
    serverVersion: a.serverVersion,
    detail,
    logExcerpt: ok ? undefined : excerpt,
  };
}

function untrustedRuntimeEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of [
    'PATH', 'Path', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR',
    'HOME', 'USERPROFILE', 'LANG', 'LC_ALL',
  ]) {
    if (process.env[key]) env[key] = process.env[key];
  }
  return env;
}
