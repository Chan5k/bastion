import { describe, expect, it } from 'vitest';
import {
  analyzePluginEntries,
  analyzePluginVmCompatibility,
  generateVmSelectors,
  isIntegerMethodSignature,
  isIntegerType,
  parseClassFile,
  scanMethodForVm,
  type JarEntry,
} from './index.js';

// --- Test Classfile Builder ---

function u2(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n, 0);
  return b;
}

function u4(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n, 0);
  return b;
}

export interface TestMethodSpec {
  name: string;
  descriptor: string;
  accessFlags: number;
  opcodes?: number[];
  annotations?: string[];
  tryCatch?: boolean;
}

export function buildClassAdvanced(
  thisName: string,
  superName: string,
  interfaces: string[],
  methods: TestMethodSpec[] = [],
  classAnnotations: string[] = [],
  classSignature?: string,
): Buffer {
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

  const codeAttrUtf8 = utf8('Code');
  const rvaAttrUtf8 = utf8('RuntimeVisibleAnnotations');

  // Build method buffers
  const methodBufs: Buffer[] = [];

  for (const m of methods) {
    const nameIdx = utf8(m.name);
    const descIdx = utf8(m.descriptor);
    const attrs: Buffer[] = [];

    // Code attribute
    if ((m.accessFlags & (0x0400 | 0x0100)) === 0) {
      // not abstract/native
      const codeBytes = Buffer.from(m.opcodes ?? [0x1a, 0x1b, 0x60, 0xac]); // iload_0, iload_1, iadd, ireturn
      const exCount = m.tryCatch ? 1 : 0;
      const exTable = m.tryCatch
        ? Buffer.concat([u2(0), u2(codeBytes.length), u2(0), u2(0)])
        : Buffer.alloc(0);

      const codeAttrBody = Buffer.concat([
        u2(4), // max_stack
        u2(4), // max_locals
        u4(codeBytes.length),
        codeBytes,
        u2(exCount),
        exTable,
        u2(0), // code sub-attributes count
      ]);

      attrs.push(Buffer.concat([u2(codeAttrUtf8), u4(codeAttrBody.length), codeAttrBody]));
    }

    // Annotation attributes
    if (m.annotations && m.annotations.length > 0) {
      const annotBufs: Buffer[] = [];
      for (const a of m.annotations) {
        const typeIdx = utf8(a);
        annotBufs.push(Buffer.concat([u2(typeIdx), u2(0)])); // 0 element-value pairs
      }
      const rvaBody = Buffer.concat([u2(m.annotations.length), ...annotBufs]);
      attrs.push(Buffer.concat([u2(rvaAttrUtf8), u4(rvaBody.length), rvaBody]));
    }

    methodBufs.push(
      Buffer.concat([
        u2(m.accessFlags),
        u2(nameIdx),
        u2(descIdx),
        u2(attrs.length),
        ...attrs,
      ]),
    );
  }

  // Class attributes
  const classAttrs: Buffer[] = [];
  if (classAnnotations.length > 0) {
    const annotBufs: Buffer[] = [];
    for (const a of classAnnotations) {
      const typeIdx = utf8(a);
      annotBufs.push(Buffer.concat([u2(typeIdx), u2(0)]));
    }
    const rvaBody = Buffer.concat([u2(classAnnotations.length), ...annotBufs]);
    classAttrs.push(Buffer.concat([u2(rvaAttrUtf8), u4(rvaBody.length), rvaBody]));
  }
  if (classSignature) {
    const signatureAttrUtf8 = utf8('Signature');
    const signatureUtf8 = utf8(classSignature);
    classAttrs.push(Buffer.concat([u2(signatureAttrUtf8), u4(2), u2(signatureUtf8)]));
  }

  const head = Buffer.alloc(10);
  head.writeUInt32BE(0xcafebabe, 0);
  head.writeUInt16BE(0, 4); // minor
  head.writeUInt16BE(65, 6); // Java 21
  head.writeUInt16BE(idx + 1, 8); // constant pool count

  return Buffer.concat([
    head,
    ...consts,
    u2(0x0021), // ACC_PUBLIC | ACC_SUPER
    u2(thisCls),
    u2(superCls),
    u2(ifaceCls.length),
    ...ifaceCls.map(u2),
    u2(0), // fields_count
    u2(methodBufs.length),
    ...methodBufs,
    u2(classAttrs.length),
    ...classAttrs,
  ]);
}

const yml = (path: string, text: string): JarEntry => ({ path, data: Buffer.from(text, 'utf8') });

describe('Polymorphic VM Compatibility Scanner for Minecraft Plugins', () => {
  it('keeps generic class signatures available for runtime type tokens', () => {
    const signature = 'Lcom/example/TypeToken<Ljava/lang/String;>;';
    const bytes = buildClassAdvanced('com/example/StringToken', 'com/example/TypeToken', [], [], [], signature);
    expect(parseClassFile(bytes)?.signature).toBe(signature);
    const result = analyzePluginEntries([
      yml('plugin.yml', 'name: Example\nmain: com.example.StringToken\nversion: 1.0'),
      { path: 'com/example/StringToken.class', data: bytes },
    ]);
    expect(result.keepRules).toContain('-keep,allowobfuscation class com.example.StringToken');
  });

  it('preserves classes named by resources and multi-release bytecode', () => {
    const base = buildClassAdvanced('com/example/Shared', 'java/lang/Object', []);
    const command = buildClassAdvanced('com/example/GiveCommand', 'java/lang/Object', []);
    const versioned = buildClassAdvanced('com/example/Versioned', 'com/example/Shared', []);
    const result = analyzePluginEntries([
      yml('plugin.yml', 'name: Example\nmain: com.example.Shared\nversion: 1.0'),
      { path: 'com/example/Shared.class', data: base },
      { path: 'com/example/GiveCommand.class', data: command },
      { path: 'META-INF/versions/16/com/example/Versioned.class', data: versioned },
      yml('META-INF/commands/example', 'com.example.GiveCommand\n'),
    ]);
    expect(result.keepRules).toContain('-keep class com.example.Shared { *; }');
    expect(result.keepRules).toContain('-keep class com.example.GiveCommand { *; }');
  });

  it('still permits entry-class renaming when only plugin.yml names the entry', () => {
    const result = analyzePluginEntries([
      yml('plugin.yml', 'name: Example\nmain: com.example.Entry\nversion: 1.0'),
      { path: 'com/example/Entry.class', data: buildClassAdvanced('com/example/Entry', 'java/lang/Object', []) },
    ], { renameEntryClasses: true });
    expect(result.keepRules).toContain('-keep,allowobfuscation class com.example.Entry');
    expect(result.keepRules).not.toContain('-keep class com.example.Entry { *; }');
  });

  it('selects typed primitive algorithms in maximum mode and skips event callbacks', () => {
    const bytes = buildClassAdvanced('com/example/LongMath', 'java/lang/Object', [], [
      { name: 'mix', descriptor: '(J)J', accessFlags: 0x0009,
        opcodes: [0x1e, 0x0a, 0x61, 0x0a, 0x69, 0x0a, 0x65, 0x0a, 0x61, 0xad] },
      { name: 'onEvent', descriptor: '()V', accessFlags: 0x0001,
        annotations: ['Lorg/bukkit/event/EventHandler;'],
        opcodes: [0x03, 0x04, 0x60, 0x57, 0xb1] },
    ]);
    const cls = parseClassFile(bytes)!;
    const longMath = cls.methods.find((m) => m.name === 'mix')!;
    const callback = cls.methods.find((m) => m.name === 'onEvent')!;
    expect(scanMethodForVm(cls, longMath, new Set(), new Set(), 'balanced').decision).toBe('SKIP');
    expect(scanMethodForVm(cls, longMath, new Set(), new Set(), 'aggressive').reason).toBe('primitive_engine_candidate');
    expect(scanMethodForVm(cls, callback, new Set(), new Set(), 'aggressive').reason).toBe('minecraft_callback_boundary');
  });

  describe('Signature & Opcode Verification', () => {
    it('validates primitive integer family signatures correctly', () => {
      expect(isIntegerType('I')).toBe(true);
      expect(isIntegerType('Z')).toBe(true);
      expect(isIntegerType('B')).toBe(true);
      expect(isIntegerType('S')).toBe(true);
      expect(isIntegerType('C')).toBe(true);
      expect(isIntegerType('V')).toBe(false);
      expect(isIntegerType('J')).toBe(false);
      expect(isIntegerType('Ljava/lang/String;')).toBe(false);

      expect(isIntegerMethodSignature('(II)I')).toBe(true);
      expect(isIntegerMethodSignature('(ZBCSI)Z')).toBe(true);
      expect(isIntegerMethodSignature('()I')).toBe(true);
      expect(isIntegerMethodSignature('(Ljava/lang/String;)I')).toBe(false);
      expect(isIntegerMethodSignature('(II)V')).toBe(false);
      expect(isIntegerMethodSignature('(I)J')).toBe(false);
      expect(isIntegerMethodSignature('([I)I')).toBe(false);
    });
  });

  // -------------------------------------------------------------------------
  // 15 Standard Minecraft Plugin Fixtures (§28)
  // -------------------------------------------------------------------------

  it('FIXTURE 1: Simple plugin (lifecycle kept, internal algorithm virtualized)', () => {
    const pluginClass = buildClassAdvanced(
      'com/example/simple/SimplePlugin',
      'org/bukkit/plugin/java/JavaPlugin',
      [],
      [
        { name: 'onEnable', descriptor: '()V', accessFlags: 0x0001 },
        { name: 'onDisable', descriptor: '()V', accessFlags: 0x0001 },
      ],
    );

    const mathClass = buildClassAdvanced(
      'com/example/simple/MathHelper',
      'java/lang/Object',
      [],
      [
        {
          name: 'computeScore',
          descriptor: '(II)I',
          accessFlags: 0x0009, // public static
          opcodes: [0x1a, 0x1b, 0x60, 0xac], // iload_0, iload_1, iadd, ireturn
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: SimplePlugin\nmain: com.example.simple.SimplePlugin\nversion: 1.0'),
      { path: 'com/example/simple/SimplePlugin.class', data: pluginClass },
      { path: 'com/example/simple/MathHelper.class', data: mathClass },
    ]);

    expect(res.vmAnalysis).toBeDefined();
    expect(res.vmAnalysis!.selected).toBe(1);
    expect(res.vmAnalysis!.selectedSelectors).toContain('com.example.simple.MathHelper#computeScore');
  });

  it('FIXTURE 2: Command plugin (CommandExecutor onCommand kept, internal helper virtualized)', () => {
    const cmdClass = buildClassAdvanced(
      'com/example/cmd/PayCommand',
      'java/lang/Object',
      ['org/bukkit/command/CommandExecutor'],
      [
        {
          name: 'onCommand',
          descriptor: '(Lorg/bukkit/command/CommandSender;Lorg/bukkit/command/Command;Ljava/lang/String;[Ljava/lang/String;)Z',
          accessFlags: 0x0001,
        },
        {
          name: 'calculateTax',
          descriptor: '(II)I',
          accessFlags: 0x000a, // private static
          opcodes: [0x1a, 0x1b, 0x68, 0x10, 0x64, 0x6c, 0xac], // (amount * tax) / 100
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: PayPlugin\nmain: com.example.cmd.Main\nversion: 1.0'),
      { path: 'com/example/cmd/Main.class', data: buildClassAdvanced('com/example/cmd/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/example/cmd/PayCommand.class', data: cmdClass },
    ]);

    const vm = res.vmAnalysis!;
    expect(vm.selected).toBe(1);
    expect(vm.selectedSelectors).toContain('com.example.cmd.PayCommand#calculateTax');
    const onCmd = vm.methods.find((m) => m.name === 'onCommand');
    expect(onCmd?.decision).toBe('SKIP');
    expect(onCmd?.classifications).toContain('MINECRAFT_API_BOUNDARY');
  });

  it('FIXTURE 3: Event-heavy plugin (@EventHandler methods kept, internal processing virtualized)', () => {
    const listenerClass = buildClassAdvanced(
      'com/example/events/PlayerListener',
      'java/lang/Object',
      ['org/bukkit/event/Listener'],
      [
        {
          name: 'onJoin',
          descriptor: '(Lorg/bukkit/event/player/PlayerJoinEvent;)V',
          accessFlags: 0x0001,
          annotations: ['Lorg/bukkit/event/EventHandler;'],
        },
        {
          name: 'calculateMultiplier',
          descriptor: '(III)I',
          accessFlags: 0x0009, // public static
          opcodes: [0x1a, 0x1b, 0x60, 0x1c, 0x68, 0xac],
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: EventsPlugin\nmain: com.example.events.Main\nversion: 1.0'),
      { path: 'com/example/events/Main.class', data: buildClassAdvanced('com/example/events/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/example/events/PlayerListener.class', data: listenerClass },
    ]);

    const vm = res.vmAnalysis!;
    expect(vm.selected).toBe(1);
    expect(vm.selectedSelectors).toContain('com.example.events.PlayerListener#calculateMultiplier');
    const onJoin = vm.methods.find((m) => m.name === 'onJoin');
    expect(onJoin?.decision).toBe('SKIP');
    expect(onJoin?.classifications).toContain('MINECRAFT_API_BOUNDARY');
  });

  it('FIXTURE 4: Scheduler-heavy plugin (BukkitRunnable run() kept, tick algorithm virtualized)', () => {
    const taskClass = buildClassAdvanced(
      'com/example/sched/AutoSaveTask',
      'org/bukkit/scheduler/BukkitRunnable',
      [],
      [
        {
          name: 'run',
          descriptor: '()V',
          accessFlags: 0x0001,
        },
        {
          name: 'nextInterval',
          descriptor: '(II)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0x1b, 0x7e, 0xac], // iand
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: SchedPlugin\nmain: com.example.sched.Main\nversion: 1.0'),
      { path: 'com/example/sched/Main.class', data: buildClassAdvanced('com/example/sched/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/example/sched/AutoSaveTask.class', data: taskClass },
    ]);

    const vm = res.vmAnalysis!;
    expect(vm.selected).toBe(1);
    expect(vm.selectedSelectors).toContain('com.example.sched.AutoSaveTask#nextInterval');
    const runMethod = vm.methods.find((m) => m.name === 'run');
    expect(runMethod?.decision).toBe('SKIP');
  });

  it('FIXTURE 5: Reflection-heavy plugin (reflection targets classified, safe methods virtualized)', () => {
    const refClass = buildClassAdvanced(
      'com/example/refl/NmsHandler',
      'java/lang/Object',
      [],
      [
        {
          name: 'initNms',
          descriptor: '()V',
          accessFlags: 0x0009,
          opcodes: [0x12, 0x01, 0xb8, 0x00, 0x02, 0xb1], // ldc 1, invokestatic 2, return
        },
        {
          name: 'encodePacketHeader',
          descriptor: '(II)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0x10, 0x18, 0x78, 0x1b, 0x80, 0xac], // (id << 24) | len
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: ReflPlugin\nmain: com.example.refl.Main\nversion: 1.0'),
      { path: 'com/example/refl/Main.class', data: buildClassAdvanced('com/example/refl/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/example/refl/NmsHandler.class', data: refClass },
    ]);

    const vm = res.vmAnalysis!;
    expect(vm.selected).toBe(1);
    expect(vm.selectedSelectors).toContain('com.example.refl.NmsHandler#encodePacketHeader');
    const initNms = vm.methods.find((m) => m.name === 'initNms');
    expect(initNms?.decision).toBe('SKIP');
  });

  it('FIXTURE 6: Dependency-heavy plugin (external calls classified, internal code virtualized)', () => {
    const depClass = buildClassAdvanced(
      'com/example/deps/VaultHook',
      'java/lang/Object',
      [],
      [
        {
          name: 'checkBalance',
          descriptor: '(Ljava/lang/String;)I',
          accessFlags: 0x0001,
          opcodes: [0x19, 0x00, 0xb6, 0x00, 0x01, 0xac], // aload 0, invokevirtual 1, ireturn
        },
        {
          name: 'hashAccountId',
          descriptor: '(II)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0x82, 0x1b, 0x68, 0xac], // (id ^ 0) * salt
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: DepPlugin\nmain: com.example.deps.Main\ndepend: [Vault]\nversion: 1.0'),
      { path: 'com/example/deps/Main.class', data: buildClassAdvanced('com/example/deps/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/example/deps/VaultHook.class', data: depClass },
    ]);

    expect(res.vmAnalysis!.selected).toBe(1);
    expect(res.vmAnalysis!.selectedSelectors).toContain('com.example.deps.VaultHook#hashAccountId');
  });

  it('FIXTURE 7: Shaded dependency plugin (relocated library kept, plugin algorithms virtualized)', () => {
    const pluginClass = buildClassAdvanced(
      'com/example/shaded/algo/FastMath',
      'java/lang/Object',
      [],
      [
        {
          name: 'fastFloor',
          descriptor: '(I)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0x10, 0x0a, 0x6c, 0xac],
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: ShadedPlugin\nmain: com.example.shaded.Main\nversion: 1.0'),
      { path: 'com/example/shaded/Main.class', data: buildClassAdvanced('com/example/shaded/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/example/shaded/algo/FastMath.class', data: pluginClass },
      // Shaded Gson classes (detected by fingerprint)
      { path: 'com/example/shaded/libs/gson/Gson.class', data: buildClassAdvanced('com/example/shaded/libs/gson/Gson', 'java/lang/Object', []) },
      { path: 'com/example/shaded/libs/gson/GsonBuilder.class', data: buildClassAdvanced('com/example/shaded/libs/gson/GsonBuilder', 'java/lang/Object', []) },
      { path: 'com/example/shaded/libs/gson/JsonElement.class', data: buildClassAdvanced('com/example/shaded/libs/gson/JsonElement', 'java/lang/Object', []) },
    ]);

    expect(res.shadedLibraryPackages).toContain('com.example.shaded.libs.gson');
    expect(res.vmAnalysis!.selected).toBe(1);
    expect(res.vmAnalysis!.selectedSelectors).toContain('com.example.shaded.algo.FastMath#fastFloor');
  });

  it('FIXTURE 8: Adventure-based plugin (Kyori components kept, internal logic virtualized)', () => {
    const compClass = buildClassAdvanced(
      'com/example/adv/ColorUtil',
      'java/lang/Object',
      [],
      [
        {
          name: 'rgbToInt',
          descriptor: '(III)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0x10, 0x10, 0x78, 0x1b, 0x10, 0x08, 0x78, 0x80, 0x1c, 0x80, 0xac], // (r<<16)|(g<<8)|b
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: AdvPlugin\nmain: com.example.adv.Main\nversion: 1.0'),
      { path: 'com/example/adv/Main.class', data: buildClassAdvanced('com/example/adv/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/example/adv/ColorUtil.class', data: compClass },
    ]);

    expect(res.vmAnalysis!.selected).toBe(1);
    expect(res.vmAnalysis!.selectedSelectors).toContain('com.example.adv.ColorUtil#rgbToInt');
  });

  it('FIXTURE 9: Serialization-heavy plugin (ConfigurationSerializable deserialize/valueOf kept)', () => {
    const serClass = buildClassAdvanced(
      'com/example/ser/CustomRegion',
      'java/lang/Object',
      ['org/bukkit/configuration/serialization/ConfigurationSerializable'],
      [
        {
          name: 'serialize',
          descriptor: '()Ljava/util/Map;',
          accessFlags: 0x0001,
        },
        {
          name: 'deserialize',
          descriptor: '(Ljava/util/Map;)Lcom/example/ser/CustomRegion;',
          accessFlags: 0x0009,
        },
        {
          name: 'calculateVolume',
          descriptor: '(III)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0x1b, 0x68, 0x1c, 0x68, 0xac], // w * h * d
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: SerPlugin\nmain: com.example.ser.Main\nversion: 1.0'),
      { path: 'com/example/ser/Main.class', data: buildClassAdvanced('com/example/ser/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/example/ser/CustomRegion.class', data: serClass },
    ]);

    const vm = res.vmAnalysis!;
    expect(vm.selected).toBe(1);
    expect(vm.selectedSelectors).toContain('com.example.ser.CustomRegion#calculateVolume');
    const deser = vm.methods.find((m) => m.name === 'deserialize');
    expect(deser?.classifications).toContain('SERIALIZATION_SENSITIVE');
    expect(deser?.decision).toBe('SKIP');
  });

  it('FIXTURE 10: Async plugin (thread logic kept, pure calculation virtualized)', () => {
    const asyncClass = buildClassAdvanced(
      'com/example/as/AsyncCompute',
      'java/lang/Object',
      [],
      [
        {
          name: 'hashChunk',
          descriptor: '(II)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0x10, 0x1f, 0x68, 0x1b, 0x60, 0xac], // x * 31 + z
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: AsyncPlugin\nmain: com.example.as.Main\nversion: 1.0'),
      { path: 'com/example/as/Main.class', data: buildClassAdvanced('com/example/as/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/example/as/AsyncCompute.class', data: asyncClass },
    ]);

    expect(res.vmAnalysis!.selected).toBe(1);
    expect(res.vmAnalysis!.selectedSelectors).toContain('com.example.as.AsyncCompute#hashChunk');
  });

  it('FIXTURE 11: Folia-compatible plugin (Folia region schedulers, safe methods virtualized)', () => {
    const foliaClass = buildClassAdvanced(
      'com/example/folia/RegionUtil',
      'java/lang/Object',
      [],
      [
        {
          name: 'getRegionKey',
          descriptor: '(II)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0x10, 0x04, 0x7a, 0x1b, 0x10, 0x04, 0x7a, 0x80, 0xac],
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('paper-plugin.yml', 'name: FoliaPlugin\nmain: com.example.folia.Main\nfolia-supported: true\nversion: 1.0'),
      { path: 'com/example/folia/Main.class', data: buildClassAdvanced('com/example/folia/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/example/folia/RegionUtil.class', data: foliaClass },
    ]);

    expect(res.vmAnalysis!.selected).toBe(1);
    expect(res.vmAnalysis!.selectedSelectors).toContain('com.example.folia.RegionUtil#getRegionKey');
  });

  it('FIXTURE 12: Plugin with invokedynamic (lambda method skipped by VM, static math virtualized)', () => {
    const indyClass = buildClassAdvanced(
      'com/example/indy/LambdaUser',
      'java/lang/Object',
      [],
      [
        {
          name: 'dynamicOperation',
          descriptor: '(I)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0xba, 0xac], // iload_0, invokedynamic, ireturn
        },
        {
          name: 'pureArithmetic',
          descriptor: '(II)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0x1b, 0x64, 0xac], // isub
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: IndyPlugin\nmain: com.example.indy.Main\nversion: 1.0'),
      { path: 'com/example/indy/Main.class', data: buildClassAdvanced('com/example/indy/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/example/indy/LambdaUser.class', data: indyClass },
    ]);

    const vm = res.vmAnalysis!;
    expect(vm.selected).toBe(1);
    expect(vm.selectedSelectors).toContain('com.example.indy.LambdaUser#pureArithmetic');
    const indyMethod = vm.methods.find((m) => m.name === 'dynamicOperation');
    expect(indyMethod?.decision).toBe('SKIP');
    expect(indyMethod?.classifications).toContain('DYNAMIC');
  });

  it('FIXTURE 13: Plugin with complex exception flow (try-catch method skipped by VM, safe method virtualized)', () => {
    const exClass = buildClassAdvanced(
      'com/example/ex/FlowHandler',
      'java/lang/Object',
      [],
      [
        {
          name: 'riskyParsing',
          descriptor: '(II)I',
          accessFlags: 0x0009,
          tryCatch: true,
        },
        {
          name: 'safeBitshift',
          descriptor: '(II)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0x1b, 0x78, 0xac], // ishl
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: ExPlugin\nmain: com.example.ex.Main\nversion: 1.0'),
      { path: 'com/example/ex/Main.class', data: buildClassAdvanced('com/example/ex/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/example/ex/FlowHandler.class', data: exClass },
    ]);

    const vm = res.vmAnalysis!;
    expect(vm.selected).toBe(1);
    expect(vm.selectedSelectors).toContain('com.example.ex.FlowHandler#safeBitshift');
    const risky = vm.methods.find((m) => m.name === 'riskyParsing');
    expect(risky?.decision).toBe('SKIP');
    expect(risky?.reason).toBe('exception_handlers');
  });

  it('FIXTURE 14: Plugin with many internal algorithms (high VM coverage)', () => {
    const mathClass = buildClassAdvanced(
      'com/example/algorithms/NoiseGenerator',
      'java/lang/Object',
      [],
      [
        { name: 'noise2D', descriptor: '(II)I', accessFlags: 0x0009, opcodes: [0x1a, 0x1b, 0x60, 0xac] },
        { name: 'noise3D', descriptor: '(III)I', accessFlags: 0x0009, opcodes: [0x1a, 0x1b, 0x68, 0x1c, 0x60, 0xac] },
        { name: 'interpolate', descriptor: '(III)I', accessFlags: 0x0009, opcodes: [0x1a, 0x1b, 0x64, 0x1c, 0x68, 0xac] },
        { name: 'hashCoord', descriptor: '(II)I', accessFlags: 0x0009, opcodes: [0x1a, 0x82, 0x1b, 0x68, 0xac] },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: AlgoPlugin\nmain: com.example.algo.Main\nversion: 1.0'),
      { path: 'com/example/algo/Main.class', data: buildClassAdvanced('com/example/algo/Main', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/example/algorithms/NoiseGenerator.class', data: mathClass },
    ]);

    expect(res.vmAnalysis!.selected).toBe(4);
    expect(res.vmAnalysis!.coveragePct).toBeGreaterThanOrEqual(60);
  });

  it('FIXTURE 15: Plugin with ZERO safe VM candidates (graceful handling, 0 selected, no crash)', () => {
    // Only contains lifecycle methods and string operations
    const onlyLifecycle = buildClassAdvanced(
      'com/example/empty/PlainPlugin',
      'org/bukkit/plugin/java/JavaPlugin',
      [],
      [
        { name: 'onLoad', descriptor: '()V', accessFlags: 0x0001 },
        { name: 'onEnable', descriptor: '()V', accessFlags: 0x0001 },
        { name: 'onDisable', descriptor: '()V', accessFlags: 0x0001 },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: EmptyVMPlugin\nmain: com.example.empty.PlainPlugin\nversion: 1.0'),
      { path: 'com/example/empty/PlainPlugin.class', data: onlyLifecycle },
    ]);

    const vm = res.vmAnalysis!;
    expect(vm.selected).toBe(0);
    expect(vm.hasCompatibleMethods).toBe(false);
    expect(vm.userDecisionRequired).toBe(true);
    expect(vm.summary).toContain('0/3');
  });

  // -------------------------------------------------------------------------
  // Real Plugin Archetypes: AuraClimate & Map-Revealer
  // -------------------------------------------------------------------------

  it('AuraClimate Archetype: keeps command & shaded dependencies, virtualizes climate formulas', () => {
    const climateCommand = buildClassAdvanced(
      'com/artyfw/aura/climate/commands/ClimateCommand',
      'java/lang/Object',
      ['org/bukkit/command/CommandExecutor'],
      [
        {
          name: 'onCommand',
          descriptor: '(Lorg/bukkit/command/CommandSender;Lorg/bukkit/command/Command;Ljava/lang/String;[Ljava/lang/String;)Z',
          accessFlags: 0x0001,
        },
      ],
    );

    const climateEngine = buildClassAdvanced(
      'com/artyfw/aura/climate/engine/TemperatureEngine',
      'java/lang/Object',
      [],
      [
        {
          name: 'calculateTemperature',
          descriptor: '(III)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0x1b, 0x60, 0x1c, 0x6c, 0xac], // (base + altitude) / humidity
        },
        {
          name: 'calculateHumidityFactor',
          descriptor: '(II)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0x1b, 0x7e, 0xac], // base & mask
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: AuraClimate\nmain: com.artyfw.aura.climate.AuraClimate\nversion: 1.6.0'),
      { path: 'com/artyfw/aura/climate/AuraClimate.class', data: buildClassAdvanced('com/artyfw/aura/climate/AuraClimate', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/artyfw/aura/climate/commands/ClimateCommand.class', data: climateCommand },
      { path: 'com/artyfw/aura/climate/engine/TemperatureEngine.class', data: climateEngine },
    ]);

    expect(res.vmAnalysis!.selected).toBe(2);
    expect(res.vmAnalysis!.selectedSelectors).toContain('com.artyfw.aura.climate.engine.TemperatureEngine#calculateTemperature');
    expect(res.vmAnalysis!.selectedSelectors).toContain('com.artyfw.aura.climate.engine.TemperatureEngine#calculateHumidityFactor');
  });

  it('Map-Revealer Archetype: virtualizes map rendering & noise generation algorithms', () => {
    const mapGenerator = buildClassAdvanced(
      'com/example/maprevealer/MapGenerator',
      'java/lang/Object',
      [],
      [
        {
          name: 'generateTile',
          descriptor: '(II)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0x10, 0x1f, 0x68, 0x1b, 0x82, 0xac], // (x * 31) ^ y
        },
        {
          name: 'blendPixels',
          descriptor: '(III)I',
          accessFlags: 0x0009,
          opcodes: [0x1a, 0x1b, 0x60, 0x1c, 0x64, 0xac],
        },
      ],
    );

    const res = analyzePluginEntries([
      yml('plugin.yml', 'name: MapRevealer\nmain: com.example.maprevealer.MapRevealer\nversion: 1.0'),
      { path: 'com/example/maprevealer/MapRevealer.class', data: buildClassAdvanced('com/example/maprevealer/MapRevealer', 'org/bukkit/plugin/java/JavaPlugin', []) },
      { path: 'com/example/maprevealer/MapGenerator.class', data: mapGenerator },
    ]);

    expect(res.vmAnalysis!.selected).toBe(2);
    expect(res.vmAnalysis!.selectedSelectors).toContain('com.example.maprevealer.MapGenerator#generateTile');
    expect(res.vmAnalysis!.selectedSelectors).toContain('com.example.maprevealer.MapGenerator#blendPixels');
  });
});
