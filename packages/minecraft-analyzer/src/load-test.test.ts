import { describe, expect, it } from 'vitest';
import { analyzeServerLog, resolveServerJar } from './load-test.js';

const ENABLED = `[00:00:01 INFO]: Starting minecraft server version 1.21.1
[00:00:05 INFO]: [ExamplePlugin] Loading server plugin ExamplePlugin v1.0
[00:00:06 INFO]: [ExamplePlugin] Enabling ExamplePlugin v1.0
[00:00:07 INFO]: Done (6.123s)! For help, type "help"
[00:00:08 INFO]: Stopping the server
[00:00:08 INFO]: [ExamplePlugin] Disabling ExamplePlugin v1.0`;

const NOCLASSDEF = `[INFO]: Starting minecraft server version 1.21.1
[INFO]: [ExamplePlugin] Loading server plugin ExamplePlugin v1.0
[INFO]: [ExamplePlugin] Enabling ExamplePlugin v1.0
[ERROR]: Error occurred while enabling ExamplePlugin v1.0 (Is it up to date?)
java.lang.NoClassDefFoundError: com/example/internal/Engine
[INFO]: Done (6.5s)! For help, type "help"`;

const NOTLOADED = `[INFO]: Starting minecraft server version 1.20.4
[ERROR]: Could not load 'plugins/ExamplePlugin.jar' in folder 'plugins'
org.bukkit.plugin.InvalidDescriptionException: Invalid plugin.yml
[INFO]: Done (3.0s)! For help, type "help"`;

describe('server log analysis', () => {
  it('detects a clean enable', () => {
    const a = analyzeServerLog(ENABLED, 'ExamplePlugin');
    expect(a.started).toBe(true);
    expect(a.enabled).toBe(true);
    expect(a.startupErrors).toBe(0);
    expect(a.startupCrashes).toEqual([]);
    expect(a.runtimeCrashes).toEqual([]);
    expect(a.crashes).toEqual([]);
    expect(a.serverVersion).toBe('1.21.1');
  });

  it('detects a NoClassDefFoundError enable failure', () => {
    const a = analyzeServerLog(NOCLASSDEF, 'ExamplePlugin');
    expect(a.enabled).toBe(false);
    expect(a.startupCrashes).toContain('NoClassDefFoundError');
    expect(a.crashes).toContain('NoClassDefFoundError');
    expect(a.startupErrors).toBeGreaterThan(0);
  });

  it('detects a plugin that could not be loaded at all', () => {
    const a = analyzeServerLog(NOTLOADED, 'ExamplePlugin');
    expect(a.enabled).toBe(false);
    expect(a.startupErrors).toBeGreaterThan(0);
  });

  it('retains the startup exception when a long shutdown hides it from the log tail', () => {
    const failure = "java.lang.NoSuchFieldError: Class org.bukkit.Material does not have member field 'org.bukkit.Material CHAIN'";
    const log = NOCLASSDEF.replace('java.lang.NoClassDefFoundError: com/example/internal/Engine', failure)
      + '\n' + '[INFO]: Saving world\n'.repeat(80)
      + 'java.lang.IllegalArgumentException: later runtime error';
    expect(analyzeServerLog(log, 'ExamplePlugin').startupFailure).toBe(failure);
    expect(analyzeServerLog(ENABLED, 'ExamplePlugin').startupFailure).toBeUndefined();
  });

  it('treats runtime-only crashes as warnings, not failures', () => {
    // Plugin loaded and enabled fine, but a scheduled task hits NoSuchMethodError
    // because the plugin uses a newer API. This is a pre-existing issue, not caused
    // by Bastion's obfuscation.
    const LOG_RUNTIME_CRASH = `[INFO]: Starting minecraft server version 1.21.11
[INFO]: [DeathSwap] Loading server plugin DeathSwap v1.0.1
[INFO]: [DeathSwap] Enabling DeathSwap v1.0.1
[INFO]: Done (10.229s)! For help, type "help"
[WARN]: [DeathSwap] Global task for DeathSwap v1.0.1 generated an exception
java.lang.NoSuchMethodError: 'org.bukkit.WorldCreator org.bukkit.WorldCreator.forcedSpawnPosition(io.papermc.paper.math.Position, float, float)'
\tat plugin.jar//dev.lokspel.deathswap.world.WorldLoader.ms(SourceFile:3)
[INFO]: Stopping the server
[INFO]: [DeathSwap] Disabling DeathSwap v1.0.1`;

    const a = analyzeServerLog(LOG_RUNTIME_CRASH, 'DeathSwap');
    expect(a.started).toBe(true);
    expect(a.enabled).toBe(true);
    expect(a.startupErrors).toBe(0);
    expect(a.startupCrashes).toEqual([]);
    expect(a.runtimeCrashes).toContain('NoSuchMethodError');
    expect(a.runtimeErrors).toBeGreaterThan(0);
  });

  it('resolveServerJar returns undefined for a missing path', () => {
    expect(resolveServerJar('/no/such/server.jar')).toBeUndefined();
  });
});
