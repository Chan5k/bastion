import { basename } from 'node:path';
import { Open } from 'unzipper';
import {
  analyzePluginEntries,
  runServerLoadTest,
  type JarEntry,
  type MinecraftAnalysis,
} from '@bastion/minecraft-analyzer';

async function readJarEntries(jarPath: string): Promise<JarEntry[]> {
  const dir = await Open.file(jarPath);
  const out: JarEntry[] = [];
  for (const f of dir.files) {
    if (f.type !== 'File') continue;
    out.push({ path: f.path, data: await f.buffer() });
  }
  return out;
}

export async function analyzePluginJar(jarPath: string): Promise<MinecraftAnalysis> {
  return analyzePluginEntries(await readJarEntries(jarPath));
}

/** `bastion analyze <jar> --target minecraft` — offline plugin analysis + plan. */
export async function printPluginAnalysis(jarPath: string): Promise<void> {
  const a = await analyzePluginJar(jarPath);
  const d = a.descriptor;
  console.log(`BASTION MINECRAFT PLUGIN ANALYSIS — ${basename(jarPath)}`);
  console.log('────────────────────────────────────────');
  if (!a.isPlugin) {
    console.log('Not a Minecraft plugin (no plugin.yml / paper-plugin.yml with a main class).');
    process.exitCode = 1;
    return;
  }
  console.log(`Plugin:        ${d?.name ?? '—'} ${d?.version ?? ''}`);
  console.log(`Platform:      ${a.platform}`);
  console.log(`Main class:    ${d?.main ?? '—'}`);
  if (d?.bootstrapper) console.log(`Bootstrapper:  ${d.bootstrapper}`);
  console.log(`API version:   ${d?.apiVersion ?? '—'}`);
  console.log(`Java version:  ${a.javaVersion ?? '—'}`);
  console.log(`Classes:       ${a.classCount}`);
  console.log(`Commands:      ${d?.commands.join(', ') || '—'}`);
  console.log(`Permissions:   ${d?.permissions.length ?? 0}`);
  console.log(`Depends:       ${[...(d?.depend ?? []), ...(d?.softDepend ?? [])].join(', ') || '—'}`);
  console.log(`APIs detected: ${a.detectedApis.join(', ') || '—'}`);
  console.log(`Event handlers:${' '}${a.eventHandlerClasses.length}`);
  console.log(`Serializable:  ${a.configSerializableClasses.length}`);
  console.log(`Reflection:    ${a.reflection.length} site(s)`);

  const kept = a.dispositions.filter((x) => x.action !== 'protect');
  console.log('\nEXCLUSIONS (kept for compatibility)');
  if (kept.length === 0) console.log('  (none)');
  for (const k of kept.slice(0, 40)) console.log(`  ${k.className}\n    ${k.action.toUpperCase()} — ${k.reason}`);

  if (a.warnings.length) {
    console.log('\nWARNINGS');
    for (const w of a.warnings) console.log(`  [${w.severity}] ${w.code}: ${w.message}`);
  }
  const errors = a.warnings.filter((w) => w.severity === 'error');
  if (errors.length) process.exitCode = 1;
}

/** `bastion test <jar> --target minecraft [--server <paperjar>]` — local load test. */
export async function runLocalLoadTest(jarPath: string, serverJar: string | undefined, workDir: string): Promise<void> {
  const a = await analyzePluginJar(jarPath);
  if (!a.isPlugin) {
    console.log('Not a Minecraft plugin — nothing to load-test.');
    process.exitCode = 1;
    return;
  }
  console.log(`Load-testing ${a.descriptor?.name ?? basename(jarPath)}…`);
  const res = await runServerLoadTest({
    serverJar,
    workDir,
    pluginJar: jarPath,
    pluginName: a.descriptor?.name ?? null,
    log: (m) => console.log(`  ${m}`),
  });
  console.log('────────────────────────────────────────');
  console.log(`Result:         ${res.status.toUpperCase()}`);
  if (res.serverVersion) console.log(`Server:         ${res.serverVersion}`);
  console.log(`Enabled:        ${res.protectedEnabled ? 'yes' : 'no'}`);
  console.log(`Startup errors: ${res.startupErrors}`);
  console.log(`Runtime errors: ${res.runtimeErrors}`);
  if (res.crashes.length) console.log(`Crashes:        ${res.crashes.join(', ')}`);
  console.log(res.detail);
  if (res.status === 'failed') {
    if (res.logExcerpt) console.log(`\n--- server log (tail) ---\n${res.logExcerpt}`);
    process.exitCode = 1;
  }
}
