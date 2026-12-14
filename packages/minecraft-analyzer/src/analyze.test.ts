import { describe, expect, it } from 'vitest';
import {
  analyzePluginEntries,
  detectShadedPackages,
  extractUtf8Constants,
  parsePluginYml,
  parseR8ClassRenameMap,
  rewriteDescriptorEntryClasses,
} from './index.js';
import type { JarEntry } from './types.js';

/** Build a minimal-but-valid classfile: header + a UTF8-only constant pool. */
function buildClass(major: number, utf8: string[]): Buffer {
  const parts: Buffer[] = [];
  const head = Buffer.alloc(10);
  head.writeUInt32BE(0xcafebabe, 0);
  head.writeUInt16BE(0, 4); // minor
  head.writeUInt16BE(major, 6); // major
  head.writeUInt16BE(utf8.length + 1, 8); // constant_pool_count
  parts.push(head);
  for (const s of utf8) {
    const b = Buffer.from(s, 'utf8');
    const entry = Buffer.alloc(3 + b.length);
    entry.writeUInt8(1, 0); // Utf8 tag
    entry.writeUInt16BE(b.length, 1);
    b.copy(entry, 3);
    parts.push(entry);
  }
  return Buffer.concat(parts);
}

const cls = (path: string, major: number, utf8: string[]): JarEntry => ({ path, data: buildClass(major, utf8) });
const yml = (path: string, text: string): JarEntry => ({ path, data: Buffer.from(text, 'utf8') });

/** Build a classfile with a real this/super/interfaces structure (internal names). */
function buildClassFull(major: number, thisName: string, superName: string, interfaces: string[]): Buffer {
  const u2 = (n: number) => {
    const b = Buffer.alloc(2);
    b.writeUInt16BE(n, 0);
    return b;
  };
  const consts: Buffer[] = [];
  let idx = 0;
  const utf8 = (s: string) => {
    const b = Buffer.from(s, 'utf8');
    consts.push(Buffer.concat([Buffer.from([1]), u2(b.length), b]));
    return ++idx;
  };
  const klass = (nameIdx: number) => {
    consts.push(Buffer.concat([Buffer.from([7]), u2(nameIdx)]));
    return ++idx;
  };
  const thisCls = klass(utf8(thisName));
  const superCls = klass(utf8(superName));
  const ifaceCls = interfaces.map((i) => klass(utf8(i)));

  const head = Buffer.alloc(10);
  head.writeUInt32BE(0xcafebabe, 0);
  head.writeUInt16BE(major, 6);
  head.writeUInt16BE(idx + 1, 8); // constant_pool_count
  return Buffer.concat([
    head,
    ...consts,
    u2(0x0021), // access_flags
    u2(thisCls),
    u2(superCls),
    u2(ifaceCls.length),
    ...ifaceCls.map(u2),
    u2(0), // fields_count
    u2(0), // methods_count
    u2(0), // attributes_count
  ]);
}

describe('plugin.yml parsing', () => {
  it('parses a Bukkit plugin.yml with commands, permissions and dependencies', () => {
    const d = parsePluginYml(
      `name: ExamplePlugin
version: 1.2.3
main: com.example.MyPlugin
api-version: '1.21'
author: Alice
depend: [Vault]
softdepend:
  - PlaceholderAPI
loadbefore: [SomeOther]
commands:
  myplugin:
    aliases: [mp, mpl]
permissions:
  myplugin.use:
    default: true`,
      'plugin.yml',
    )!;
    expect(d.name).toBe('ExamplePlugin');
    expect(d.main).toBe('com.example.MyPlugin');
    expect(d.apiVersion).toBe('1.21');
    expect(d.commands.sort()).toEqual(['mp', 'mpl', 'myplugin']);
    expect(d.permissions).toEqual(['myplugin.use']);
    expect(d.depend).toEqual(['Vault']);
    expect(d.softDepend).toEqual(['PlaceholderAPI']);
    expect(d.loadBefore).toEqual(['SomeOther']);
  });

  it('parses a paper-plugin.yml with a bootstrapper and server dependencies', () => {
    const d = parsePluginYml(
      `name: PaperPlug
version: 2.0.0
main: com.example.PaperMain
bootstrapper: com.example.Boot
api-version: '1.21'
dependencies:
  server:
    Vault:
      required: true`,
      'paper-plugin.yml',
    )!;
    expect(d.paperPlugin).toBe(true);
    expect(d.main).toBe('com.example.PaperMain');
    expect(d.bootstrapper).toBe('com.example.Boot');
    expect(d.depend).toEqual(['Vault']);
  });

  it('returns null for non-mapping documents', () => {
    expect(parsePluginYml('- just\n- a\n- list', 'plugin.yml')).toBeNull();
  });
});

describe('constant-pool UTF8 extraction', () => {
  it('recovers all UTF8 constants', () => {
    const b = buildClass(65, ['com/example/Impl', 'onEnable', 'forName']);
    expect(extractUtf8Constants(b)).toEqual(['com/example/Impl', 'onEnable', 'forName']);
  });
});

describe('plugin analysis and keep-rule planning', () => {
  const entries: JarEntry[] = [
    yml(
      'plugin.yml',
      `name: ExamplePlugin
version: 1.0
main: com.example.MyPlugin
api-version: '1.21'`,
    ),
    // Main class targets Java 21 and reflects into a plugin-internal impl.
    cls('com/example/MyPlugin.class', 65, ['org/bukkit/plugin/java/JavaPlugin', 'forName', 'com.example.internal.Engine']),
    cls('com/example/internal/Engine.class', 65, ['some/internal/logic']),
    // A listener with @EventHandler.
    cls('com/example/Listeners.class', 65, ['org/bukkit/event/EventHandler', 'org/bukkit/event/Listener']),
    // A ConfigurationSerializable type.
    cls('com/example/Region.class', 65, ['org/bukkit/configuration/serialization/ConfigurationSerializable']),
  ];

  const a = analyzePluginEntries(entries);

  it('detects the plugin, platform, java version and APIs', () => {
    expect(a.isPlugin).toBe(true);
    expect(a.platform).toBe('bukkit');
    expect(a.javaVersion).toBe('21');
    expect(a.classCount).toBe(4);
    expect(a.detectedApis).toContain('bukkit');
  });

  it('keeps the main class as an entry point', () => {
    const main = a.dispositions.find((d) => d.className === 'com.example.MyPlugin');
    expect(main?.action).toBe('keep');
    expect(a.keepRules.join('\n')).toContain('-keep class com.example.MyPlugin {');
  });

  it('statically resolves a reflection literal to a kept internal class', () => {
    const engine = a.dispositions.find((d) => d.className === 'com.example.internal.Engine');
    expect(engine?.action).toBe('keep-name');
    expect(engine?.reason).toMatch(/reflection literal/);
    expect(a.keepRules).toContain('-keep class com.example.internal.Engine');
  });

  it('keeps only DOTTED reflection literals, not slash-form bytecode class references', () => {
    // A reflection-using class whose constant pool contains BOTH a dotted
    // Class.forName literal (a real target) and an ordinary slash-form class
    // reference (normal bytecode, which R8 rewrites). Only the dotted one is kept.
    const r = analyzePluginEntries([
      yml('plugin.yml', 'name: X\nversion: 1\nmain: com.x.Main'),
      cls('com/x/Main.class', 65, [
        'org/bukkit/plugin/java/JavaPlugin',
        'forName',
        'com.x.internal.Reflected', // dotted literal → genuine reflection target
        'com/x/internal/Referenced', // slash-form bytecode ref → NOT a reflection target
      ]),
      cls('com/x/internal/Reflected.class', 65, []),
      cls('com/x/internal/Referenced.class', 65, []),
    ]);
    const reflected = r.dispositions.find((d) => d.className === 'com.x.internal.Reflected');
    expect(reflected?.action).toBe('keep-name');
    expect(reflected?.reason).toMatch(/reflection literal/);
    // The slash-referenced class must stay fully obfuscatable (no keep).
    expect(r.dispositions.find((d) => d.className === 'com.x.internal.Referenced')).toBeUndefined();
    expect(r.keepRules.join('\n')).not.toContain('-keep class com.x.internal.Referenced');
  });

  it('keeps ConfigurationSerializable deserialize/valueOf by name', () => {
    expect(a.configSerializableClasses).toContain('com.example.Region');
    expect(a.keepRules.join('\n')).toContain('public static ** deserialize(java.util.Map);');
  });

  it('records event listeners as protected (annotations retained)', () => {
    expect(a.eventHandlerClasses).toContain('com.example.Listeners');
    const l = a.dispositions.find((d) => d.className === 'com.example.Listeners');
    expect(l?.action).toBe('protect');
  });

  it('emits -dontwarn for provided server APIs and runtime plugin deps', () => {
    expect(a.keepRules).toContain('-dontwarn org.bukkit.**');
    // A blanket rule so R8 does not hard-fail on soft-deps (PlaceholderAPI, Vault…).
    expect(a.keepRules).toContain('-dontwarn **');
  });

  it('flags a missing main class as a build-blocking error', () => {
    const bad = analyzePluginEntries([
      yml('plugin.yml', 'name: X\nversion: 1\nmain: com.x.Missing'),
      cls('com/x/Other.class', 65, []),
    ]);
    expect(bad.warnings.some((w) => w.code === 'plugin.main_missing' && w.severity === 'error')).toBe(true);
  });

  it('keeps public members of boundary classes that override a runtime API', () => {
    // A command executor implementing an interface NOT present in the jar — R8
    // would otherwise rename/strip onCommand and break dispatch (AbstractMethodError).
    const b = analyzePluginEntries([
      yml('plugin.yml', 'name: X\nversion: 1\nmain: com.x.Main'),
      { path: 'com/x/Main.class', data: buildClassFull(65, 'com/x/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      {
        path: 'com/x/Cmd.class',
        data: buildClassFull(65, 'com/x/Cmd', 'java/lang/Object', ['org/bukkit/command/CommandExecutor']),
      },
      // A plain internal class (Object superclass, no external interface) is NOT a boundary.
      { path: 'com/x/Util.class', data: buildClassFull(65, 'com/x/Util', 'java/lang/Object', []) },
    ]);
    const cmd = b.dispositions.find((d) => d.className === 'com.x.Cmd');
    expect(cmd?.action).toBe('keep-name');
    expect(cmd?.reason).toMatch(/overrides runtime API/);
    expect(b.keepRules.join('\n')).toContain('-keepclassmembers class com.x.Cmd {');
    // The plain internal class must NOT be kept — it stays fully obfuscatable.
    expect(b.dispositions.find((d) => d.className === 'com.x.Util')).toBeUndefined();
  });

  it('keeps owned ServiceLoader SPI + provider classes resolvable, but not external ones', () => {
    const s = analyzePluginEntries([
      yml('plugin.yml', 'name: X\nversion: 1\nmain: com.x.Main'),
      { path: 'com/x/Main.class', data: buildClassFull(65, 'com/x/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      // An owned SPI interface and two owned providers, plus one external provider.
      cls('com/x/spi/Engine.class', 65, []),
      cls('com/x/spi/FastEngine.class', 65, []),
      cls('com/x/spi/SlowEngine.class', 65, []),
      cls('com/x/Plain.class', 65, []),
      // The SPI file names the interface; contents list providers (with a comment + blank line).
      yml(
        'META-INF/services/com.x.spi.Engine',
        '# providers\ncom.x.spi.FastEngine\n\ncom.x.spi.SlowEngine\nexternal.lib.OtherEngine\n',
      ),
    ]);
    // Owned SPI + providers are kept resolvable (name + no-arg ctor).
    for (const owned of ['com.x.spi.Engine', 'com.x.spi.FastEngine', 'com.x.spi.SlowEngine']) {
      const d = s.dispositions.find((x) => x.className === owned);
      expect(d?.action).toBe('keep-name');
      expect(d?.reason).toMatch(/ServiceLoader/);
      expect(s.keepRules.join('\n')).toContain(`-keep class ${owned} {`);
    }
    // The external provider is NOT owned → not kept (R8 never renames it anyway).
    expect(s.keepRules.join('\n')).not.toContain('external.lib.OtherEngine');
    // A plain internal class with no service role stays fully obfuscatable.
    expect(s.dispositions.find((x) => x.className === 'com.x.Plain')).toBeUndefined();
  });

  it('is not a plugin when no descriptor is present', () => {
    const none = analyzePluginEntries([cls('com/x/Plain.class', 52, [])]);
    expect(none.isPlugin).toBe(false);
    expect(none.platform).toBe('unknown');
  });
});

// ---------------------------------------------------------------------------
// Regression tests for shaded/relocated library detection
// ---------------------------------------------------------------------------

describe('shaded/relocated library detection', () => {
  it('REGRESSION #2: detects relocated Gson and keeps it from renaming', () => {
    // Simulates AuraClimate's relocated Gson under com.artyfw.aura.climate.libs.gson
    // The original bug: GsonBuilder.create() was renamed to GsonBuilder.mmxmad()
    // because the relocated Gson was treated as ordinary plugin code.
    const entries: JarEntry[] = [
      yml('plugin.yml', 'name: AuraClimate\nversion: 1.6.0\nmain: com.artyfw.aura.climate.AuraClimate'),
      { path: 'com/artyfw/aura/climate/AuraClimate.class', data: buildClassFull(65, 'com/artyfw/aura/climate/AuraClimate', 'org/bukkit/plugin/java/JavaPlugin', []) },
      // Relocated Gson classes — enough fingerprint hits (Gson, GsonBuilder, JsonElement)
      cls('com/artyfw/aura/climate/libs/gson/Gson.class', 65, []),
      cls('com/artyfw/aura/climate/libs/gson/GsonBuilder.class', 65, []),
      cls('com/artyfw/aura/climate/libs/gson/JsonElement.class', 65, []),
      cls('com/artyfw/aura/climate/libs/gson/JsonObject.class', 65, []),
      cls('com/artyfw/aura/climate/libs/gson/TypeAdapter.class', 65, []),
      cls('com/artyfw/aura/climate/libs/gson/stream/JsonReader.class', 65, []),
      cls('com/artyfw/aura/climate/libs/gson/stream/JsonWriter.class', 65, []),
    ];
    const a = analyzePluginEntries(entries);
    // The relocated Gson package must be detected and kept.
    expect(a.shadedLibraryPackages.length).toBeGreaterThan(0);
    const gsonKept = a.dispositions.find((d) =>
      d.className.includes('artyfw') && d.className.includes('gson') && d.action === 'keep',
    );
    expect(gsonKept).toBeDefined();
    expect(gsonKept!.reason).toMatch(/relocated.*shaded.*library.*gson/i);
    // The keep rule must be present.
    expect(a.keepRules.join('\n')).toContain('com.artyfw.aura.climate.libs.gson');
  });

  it('detects relocated Adventure+Gson cross-reference and keeps both', () => {
    const entries: JarEntry[] = [
      yml('plugin.yml', 'name: TestPlugin\nversion: 1.0\nmain: com.test.Main'),
      { path: 'com/test/Main.class', data: buildClassFull(65, 'com/test/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      // Relocated Adventure classes
      cls('com/test/libs/adventure/text/Component.class', 65, []),
      cls('com/test/libs/adventure/text/TextComponent.class', 65, []),
      cls('com/test/libs/adventure/text/serializer/ComponentSerializer.class', 65, []),
      cls('com/test/libs/adventure/text/serializer/gson/GsonComponentSerializer.class', 65, []),
      cls('com/test/libs/adventure/audience/Audience.class', 65, []),
      cls('com/test/libs/adventure/text/format/Style.class', 65, []),
      // Relocated Gson classes
      cls('com/test/libs/gson/Gson.class', 65, []),
      cls('com/test/libs/gson/GsonBuilder.class', 65, []),
      cls('com/test/libs/gson/JsonElement.class', 65, []),
      cls('com/test/libs/gson/TypeAdapter.class', 65, []),
    ];
    const a = analyzePluginEntries(entries);
    expect(a.shadedLibraryPackages.length).toBeGreaterThanOrEqual(2);
    const rules = a.keepRules.join('\n');
    // Both relocated libraries must be kept.
    expect(rules).toContain('com.test.libs.gson');
    expect(rules).toContain('com.test.libs.adventure');
  });

  it('REGRESSION #1: transitive boundary detection through in-jar intermediate class', () => {
    // A class implementing CommandExecutor through an in-jar intermediate class
    // must still have onCommand kept — otherwise AbstractMethodError at runtime.
    const entries: JarEntry[] = [
      yml('plugin.yml', 'name: X\nversion: 1\nmain: com.x.Main'),
      { path: 'com/x/Main.class', data: buildClassFull(65, 'com/x/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      // BaseCommand implements CommandExecutor (external) — this IS a direct boundary.
      { path: 'com/x/shaded/BaseCommand.class', data: buildClassFull(65, 'com/x/shaded/BaseCommand', 'java/lang/Object', ['org/bukkit/command/CommandExecutor']) },
      // ClimateCommand extends BaseCommand (in jar). It transitively implements
      // CommandExecutor, so its public methods (including onCommand) must be kept.
      { path: 'com/x/commands/ClimateCommand.class', data: buildClassFull(65, 'com/x/commands/ClimateCommand', 'com/x/shaded/BaseCommand', []) },
    ];
    const a = analyzePluginEntries(entries);
    const baseCmd = a.dispositions.find((d) => d.className === 'com.x.shaded.BaseCommand');
    expect(baseCmd?.action).toBe('keep-name');
    expect(baseCmd?.reason).toMatch(/overrides runtime API/);

    // The transitive child MUST also be a boundary class.
    const climateCmd = a.dispositions.find((d) => d.className === 'com.x.commands.ClimateCommand');
    expect(climateCmd?.action).toBe('keep-name');
    expect(climateCmd?.reason).toMatch(/overrides runtime API/);
    expect(a.keepRules.join('\n')).toContain('-keepclassmembers class com.x.commands.ClimateCommand');
  });

  it('does NOT falsely detect internal plugin packages as shaded libraries', () => {
    // Plugin-internal code should never be mistaken for a shaded library even if
    // a class name happens to collide (e.g. a plugin might have a "Style" or "Key" class).
    const entries: JarEntry[] = [
      yml('plugin.yml', 'name: X\nversion: 1\nmain: com.myplugin.Main'),
      { path: 'com/myplugin/Main.class', data: buildClassFull(65, 'com/myplugin/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      cls('com/myplugin/commands/Style.class', 65, []),
      cls('com/myplugin/commands/Key.class', 65, []),
      cls('com/myplugin/util/Cache.class', 65, []),
    ];
    const a = analyzePluginEntries(entries);
    // Two random name collisions should not trigger the fingerprint threshold (minHits ≥ 3).
    expect(a.shadedLibraryPackages.length).toBe(0);
  });

  it('detectShadedPackages skips packages already in canonical API keep list', () => {
    // If net.kyori.adventure is present (matches API_KEEP_PACKAGES), it must
    // not also be reported as a shaded package.
    const classEntries = [
      { path: 'net/kyori/adventure/text/Component.class' },
      { path: 'net/kyori/adventure/text/TextComponent.class' },
      { path: 'net/kyori/adventure/audience/Audience.class' },
      { path: 'net/kyori/adventure/text/format/Style.class' },
    ];
    const result = detectShadedPackages(classEntries, new Set(['net.kyori']));
    // Already kept as a canonical API, should not be duplicated.
    expect(result.size).toBe(0);
  });

  it('REGRESSION #2 exact scenario: relocated GsonBuilder.create() call site kept', () => {
    // The exact AuraClimate failure: relocated Adventure calls relocated Gson's
    // GsonBuilder.create(). Both must be kept so the call site resolves at runtime.
    const entries: JarEntry[] = [
      yml('plugin.yml', 'name: AuraClimate\nversion: 1.6.0\nmain: com.artyfw.aura.climate.AuraClimate'),
      { path: 'com/artyfw/aura/climate/AuraClimate.class', data: buildClassFull(65, 'com/artyfw/aura/climate/AuraClimate', 'org/bukkit/plugin/java/JavaPlugin', []) },
      // Relocated Adventure calling into relocated Gson
      cls('com/artyfw/aura/climate/libs/adventure/text/Component.class', 65, []),
      cls('com/artyfw/aura/climate/libs/adventure/text/TextComponent.class', 65, []),
      cls('com/artyfw/aura/climate/libs/adventure/audience/Audience.class', 65, []),
      cls('com/artyfw/aura/climate/libs/adventure/text/format/Style.class', 65, []),
      cls('com/artyfw/aura/climate/libs/adventure/text/serializer/ComponentSerializer.class', 65, []),
      cls('com/artyfw/aura/climate/libs/adventure/text/serializer/gson/GsonComponentSerializer.class', 65, []),
      // Relocated Gson
      cls('com/artyfw/aura/climate/libs/gson/Gson.class', 65, []),
      cls('com/artyfw/aura/climate/libs/gson/GsonBuilder.class', 65, []),
      cls('com/artyfw/aura/climate/libs/gson/JsonElement.class', 65, []),
      cls('com/artyfw/aura/climate/libs/gson/JsonObject.class', 65, []),
      cls('com/artyfw/aura/climate/libs/gson/TypeAdapter.class', 65, []),
      cls('com/artyfw/aura/climate/libs/gson/TypeToken.class', 65, []),
      cls('com/artyfw/aura/climate/libs/gson/stream/JsonReader.class', 65, []),
    ];
    const a = analyzePluginEntries(entries);
    const rules = a.keepRules.join('\n');
    // GsonBuilder must NOT be eligible for renaming — its methods stay intact.
    expect(rules).toMatch(/-keep class com\.artyfw\.aura\.climate\.libs\.gson\.\*\*/);
    // Adventure must also be kept.
    expect(rules).toMatch(/-keep class com\.artyfw\.aura\.climate\.libs\.adventure\.\*\*/);
    // The GsonBuilder class itself must be in a kept disposition.
    const gsonDisp = a.dispositions.find((d) =>
      d.className.includes('libs.gson') && d.action === 'keep',
    );
    expect(gsonDisp).toBeDefined();
  });
});


describe('entry-class renaming (§18/§43)', () => {
  const entries: JarEntry[] = [
    yml('plugin.yml', 'name: X\nversion: 1\nmain: com.x.Main'),
    { path: 'com/x/Main.class', data: buildClassFull(65, 'com/x/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
  ];

  it('keeps the entry class name by default (opt-in feature off)', () => {
    const a = analyzePluginEntries(entries);
    const main = a.dispositions.find((d) => d.className === 'com.x.Main');
    expect(main?.action).toBe('keep');
    const rules = a.keepRules.join('\n');
    expect(rules).toContain('-keep class com.x.Main {');
    expect(rules).not.toContain('-keep,allowobfuscation class com.x.Main');
  });

  it('makes the entry class renamable while preserving lifecycle method names when enabled', () => {
    const a = analyzePluginEntries(entries, { renameEntryClasses: true });
    const main = a.dispositions.find((d) => d.className === 'com.x.Main');
    expect(main?.action).toBe('protect');
    expect(main?.reason).toMatch(/renamed; descriptor rewritten/);
    const rules = a.keepRules.join('\n');
    expect(rules).toContain('-keep,allowobfuscation class com.x.Main');
    expect(rules).toContain('-keepclassmembers class com.x.Main {');
    expect(rules).toContain('public void onEnable();');
    // The hard name-pinning keep must NOT be present in renamable mode.
    expect(rules).not.toContain('-keep class com.x.Main {');
  });

  it('still accepts a bare vmMode string for backward compatibility', () => {
    const a = analyzePluginEntries(entries, 'balanced');
    expect(a.dispositions.find((d) => d.className === 'com.x.Main')?.action).toBe('keep');
  });
});

describe('R8 mapping + descriptor rewriting', () => {
  it('parseR8ClassRenameMap keeps renamed class lines, drops members and identities', () => {
    const mapping = [
      '# comment',
      'com.x.Main -> a.b:',
      '    void onEnable() -> onEnable',
      '    int field -> a',
      'com.x.util.Helper -> a.c:',
      'com.x.Kept -> com.x.Kept:',
    ].join('\n');
    const map = parseR8ClassRenameMap(mapping);
    expect(map.get('com.x.Main')).toBe('a.b');
    expect(map.get('com.x.util.Helper')).toBe('a.c');
    // Identity mapping (kept class) is omitted.
    expect(map.has('com.x.Kept')).toBe(false);
    // Member lines never become entries.
    expect(map.has('onEnable')).toBe(false);
    expect(map.size).toBe(2);
  });

  it('rewrites main/bootstrapper/loader only when mapped, preserving quotes and comments', () => {
    const text = [
      'name: X',
      'version: 1',
      "main: 'com.x.Main'   # entry",
      'bootstrapper: com.x.Boot',
      'loader: com.x.ExternalLoader',
      'api-version: 1.20',
    ].join('\n');
    const map = new Map([
      ['com.x.Main', 'a.b'],
      ['com.x.Boot', 'a.c'],
      // com.x.ExternalLoader intentionally NOT mapped (kept/external).
    ]);
    const { text: out, rewrites } = rewriteDescriptorEntryClasses(text, map);
    expect(out).toContain("main: 'a.b'   # entry"); // quote + comment preserved
    expect(out).toContain('bootstrapper: a.c');
    expect(out).toContain('loader: com.x.ExternalLoader'); // untouched
    expect(out).toContain('api-version: 1.20'); // unrelated field untouched
    expect(rewrites).toEqual([
      { field: 'main', from: 'com.x.Main', to: 'a.b' },
      { field: 'bootstrapper', from: 'com.x.Boot', to: 'a.c' },
    ]);
  });

  it('is a no-op with an empty rename map', () => {
    const text = 'main: com.x.Main';
    expect(rewriteDescriptorEntryClasses(text, new Map()).text).toBe(text);
  });
});
