import {
  parseClassFile,
  type ParsedClass,
  type ParsedMethod,
  ACC_ABSTRACT,
  ACC_NATIVE,
  ACC_STATIC,
  ACC_SYNTHETIC,
} from './classfile-parser.js';
import type {
  JarEntry,
  PolymorphicVmAnalysis,
  VmCandidateMode,
  VmMethodAnalysis,
  VmMethodClassification,
  VmMethodDecision,
} from './types.js';
import { isScannableClass } from './classfile.js';

// Universal VM-supported JVM opcode set (matches bastion.BastionVM & Virtualize.java).
const VM_SUPPORTED_OPCODES = new Set<number>([
  0x01, // aconst_null
  0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // iconst_m1 .. iconst_5
  0x10, // bipush
  0x11, // sipush
  0x12, 0x13, // ldc, ldc_w (constants: int, string, class, numbers)
  0x15, 0x19, // iload, aload
  0x1a, 0x1b, 0x1c, 0x1d, // iload_0 .. iload_3
  0x2a, 0x2b, 0x2c, 0x2d, // aload_0 .. aload_3
  0x36, 0x3a, // istore, astore
  0x3b, 0x3c, 0x3d, 0x3e, // istore_0 .. istore_3
  0x4b, 0x4c, 0x4d, 0x4e, // astore_0 .. astore_3
  0x60, // iadd
  0x64, // isub
  0x68, // imul
  0x6c, // idiv
  0x70, // irem
  0x74, // ineg
  0x78, // ishl
  0x7a, // ishr
  0x7c, // iushr
  0x7e, // iand
  0x80, // ior
  0x82, // ixor
  0x84, // iinc
  0x57, 0x58, // pop, pop2
  0x59, // dup
  0xac, 0xb0, 0xb1, // ireturn, areturn, return (void)
  0xa7, // goto
  0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, // ifeq .. ifle
  0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, // if_icmpeq .. if_icmple
  0xa5, 0xa6, // if_acmpeq, if_acmpne
  0xc6, 0xc7, // ifnull, ifnonnull
  0xc0, 0xc1, // checkcast, instanceof
]);

// Opcodes accepted by the Java tool's separate primitive engine. The Java
// translator remains the final authority and equivalence-verifies each method.
const TYPED_PRIMITIVE_OPCODES = new Set<number>([
  0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
  0x14, 0x16, 0x17, 0x18, 0x37, 0x38, 0x39,
  ...Array.from({ length: 16 }, (_, i) => 0x1e + i),
  ...Array.from({ length: 16 }, (_, i) => 0x3f + i),
  ...Array.from({ length: 4 }, (_, i) => 0x61 + i),
  ...Array.from({ length: 4 }, (_, i) => 0x65 + i),
  ...Array.from({ length: 4 }, (_, i) => 0x69 + i),
  ...Array.from({ length: 4 }, (_, i) => 0x6d + i),
  ...Array.from({ length: 4 }, (_, i) => 0x71 + i),
  0x75, 0x76, 0x77, 0x79, 0x7b, 0x7d, 0x7f, 0x81, 0x83,
  ...Array.from({ length: 19 }, (_, i) => 0x85 + i),
  0xad, 0xae, 0xaf,
]);

function primitiveSignature(desc: string): boolean {
  return /^\([ZBCSIJFD]*\)[ZBCSIJFD]$/.test(desc);
}

/** Returns true if a Java type descriptor is in the primitive integer family (Z, B, C, S, I). */
export function isIntegerType(desc: string): boolean {
  return desc === 'Z' || desc === 'B' || desc === 'C' || desc === 'S' || desc === 'I';
}

/** Parses method descriptor argument and return types to verify integer family compatibility. */
export function isIntegerMethodSignature(desc: string): boolean {
  const match = /^\((.*)\)(.*)$/.exec(desc);
  if (!match) return false;
  const rawArgs = match[1]!;
  const returnType = match[2]!;

  if (!isIntegerType(returnType)) return false;

  let i = 0;
  while (i < rawArgs.length) {
    const c = rawArgs[i]!;
    if (isIntegerType(c)) {
      i++;
    } else if (c === 'L') {
      return false; // object type
    } else if (c === '[') {
      return false; // array type
    } else if (c === 'J' || c === 'F' || c === 'D' || c === 'V') {
      return false; // long, float, double, void
    } else {
      return false;
    }
  }

  return true;
}

/** Identifies why a specific opcode is unsupported in the Polymorphic VM. */
function classifyUnsupportedOpcode(op: number): string {
  if (op === 0xb6 || op === 0xb7 || op === 0xb8 || op === 0xb9) return 'unsupported_method_call';
  if (op === 0xba) return 'unsupported_invokedynamic';
  if (op === 0xb2 || op === 0xb3 || op === 0xb4 || op === 0xb5) return 'unsupported_field_access';
  if (op === 0xaa || op === 0xab) return 'unsupported_switch';
  if (op === 0xc2 || op === 0xc3) return 'unsupported_monitor';
  if (op === 0xbf) return 'unsupported_throw';
  return 'unsupported_typed_or_other_op';
}

/**
 * Scans a single method for Polymorphic VM compatibility and classifies its
 * role within a Minecraft plugin.
 */
export function scanMethodForVm(
  cls: ParsedClass,
  m: ParsedMethod,
  boundaryClasses: Set<string>,
  reflectionTargets: Set<string>,
  mode: VmCandidateMode = 'balanced',
): VmMethodAnalysis {
  const classifications: VmMethodClassification[] = [];
  let isBoundary = false;
  let isCallback = false;

  // 1. Check Minecraft API Boundaries & Callbacks
  const n = m.name;
  if (
    n === 'onEnable' ||
    n === 'onDisable' ||
    n === 'onLoad' ||
    n === 'onCommand' ||
    n === 'onTabComplete' ||
    n === 'run'
  ) {
    isCallback = true;
  }
  if (m.hasEventHandler) {
    isCallback = true;
  }
  if (
    n === 'serialize' ||
    n === 'deserialize' ||
    n === 'valueOf' ||
    n === 'readObject' ||
    n === 'writeObject'
  ) {
    classifications.push('SERIALIZATION_SENSITIVE');
  }
  if (boundaryClasses.has(cls.className) && (m.accessFlags & 0x0001) !== 0) {
    isBoundary = true;
  }
  if (isCallback || isBoundary) {
    classifications.push('MINECRAFT_API_BOUNDARY');
  } else {
    classifications.push('INTERNAL_IMPLEMENTATION');
  }

  // 2. Check Reflection Sensitivity
  let hasReflection = false;
  for (const ref of m.referencedMethods) {
    if (
      ref.owner === 'java/lang/Class' ||
      ref.owner === 'java/lang/reflect/Method' ||
      ref.owner === 'java/lang/reflect/Field' ||
      ref.owner === 'java/lang/reflect/Constructor' ||
      ref.owner.startsWith('java/lang/invoke/MethodHandles') ||
      ref.owner === 'java/util/ServiceLoader'
    ) {
      hasReflection = true;
      break;
    }
  }
  if (
    reflectionTargets.has(`${cls.className}.${m.name}`) ||
    reflectionTargets.has(`${cls.className}#${m.name}`)
  ) {
    hasReflection = true;
  }
  if (hasReflection) {
    classifications.push('REFLECTION_SENSITIVE');
  }

  // 3. Check Dynamic Invocations
  const hasInvokedynamic = m.hasInvokeDynamic;
  if (hasInvokedynamic) {
    classifications.push('DYNAMIC');
  }

  // 4. Check Dependency Invocations
  const hasExternalDependency = m.referencedMethods.some((ref) => {
    const owner = ref.owner.replace(/\//g, '.');
    return (
      !owner.startsWith('java.') &&
      !owner.startsWith('javax.') &&
      (owner.startsWith('org.bukkit') ||
        owner.startsWith('io.papermc') ||
        owner.startsWith('net.kyori') ||
        owner.startsWith('net.minecraft'))
    );
  });
  if (hasExternalDependency) {
    classifications.push('DEPENDENCY_SENSITIVE');
  }

  // 5. Bytecode & Signature Analysis for Universal VM Compatibility
  const isStatic = m.isStatic;
  const isIntFamily = isIntegerMethodSignature(m.descriptor);
  const code = m.code;
  const hasExceptionHandlers = (code?.tryCatchBlocks ?? 0) > 0;
  const hasMethodCalls = m.referencedMethods.length > 0;
  const hasFieldAccess = m.referencedFields.length > 0;
  const hasLoops = code?.hasBackwardBranch ?? false;
  const instructionCount = code?.instructionCount ?? 0;
  const arithmeticCount = code?.opcodes.filter((op) =>
    (op >= 0x60 && op <= 0x83) || (op >= 0x85 && op <= 0x98)).length ?? 0;

  // Evaluate unsupported opcodes
  let unsupportedOpcodeReason: string | null = null;
  let unsupportedOpcodeCount = 0;
  if (code) {
    for (const op of code.opcodes) {
      if (!VM_SUPPORTED_OPCODES.has(op)) {
        unsupportedOpcodeCount++;
        if (!unsupportedOpcodeReason) {
          unsupportedOpcodeReason = classifyUnsupportedOpcode(op);
        }
      }
    }
  }

  // Determine overall VM Safety & Score
  let score = 100;
  let reason = 'vm_safe_universal_algorithm';
  let decision: VmMethodDecision = 'VIRTUALIZE';
  let category = isCallback || isBoundary ? 'minecraft_callback' : 'internal_implementation';

  if (n === '<clinit>') {
    score = 20;
    reason = 'static_initializer';
    decision = 'SKIP';
  } else if (n === '<init>') {
    score = 20;
    reason = 'constructor';
    decision = 'SKIP';
  } else if (m.isAbstract || m.isNative) {
    score = 0;
    reason = 'abstract_or_native';
    decision = 'SKIP';
  } else if (!code || instructionCount === 0) {
    score = 0;
    reason = 'empty_body';
    decision = 'SKIP';
  } else if (hasExceptionHandlers) {
    score = 35;
    reason = 'exception_handlers';
    decision = 'SKIP';
  } else if (hasReflection) {
    score = 25;
    reason = 'reflection_sensitive';
    decision = 'SKIP';
  } else if (classifications.includes('SERIALIZATION_SENSITIVE')) {
    score = 15;
    reason = 'serialization_sensitive';
    decision = 'SKIP';
  } else if (isCallback) {
    score = 10;
    reason = 'minecraft_callback_boundary';
    decision = 'SKIP';
  } else if (unsupportedOpcodeReason) {
    const typedPrimitive = mode === 'aggressive' && isStatic && primitiveSignature(m.descriptor)
      && !hasMethodCalls && !hasFieldAccess && !hasInvokedynamic
      && instructionCount >= 8 && arithmeticCount >= 2
      && code!.opcodes.every((op) => VM_SUPPORTED_OPCODES.has(op) || TYPED_PRIMITIVE_OPCODES.has(op));
    // An invokedynamic elsewhere in the method does not preclude an isolated
    // primitive region. The Java translator proves its region and verifies the
    // resulting class, falling back atomically when it cannot do so.
    const partialRegion = mode === 'aggressive'
      && (hasMethodCalls || hasFieldAccess || hasInvokedynamic) && instructionCount >= 20
      && arithmeticCount >= 3 && !code!.opcodes.some((op) => op === 0xc2 || op === 0xc3);
    if (typedPrimitive || partialRegion) {
      score = typedPrimitive ? 85 : 65;
      reason = typedPrimitive ? 'primitive_engine_candidate' : 'partial_region_candidate';
      category = typedPrimitive ? 'vm_primitive' : 'vm_partial';
    } else {
      score = 30;
      reason = unsupportedOpcodeReason;
      decision = 'SKIP';
      category = 'unsupported_bytecode';
    }
  } else if (instructionCount <= 5 && arithmeticCount === 0) {
    score = 10;
    reason = 'trivial_accessor';
    decision = 'SKIP';
  }

  if (decision === 'VIRTUALIZE' && mode === 'aggressive'
      && /(licen[cs]e|entitl|integrity|tamper|verif|validat|purchase|jail|payment|premium|token|secret|calculate|hash|compute)/i.test(`${cls.className}#${m.name}`)) {
    score = Math.min(100, score + 10);
  }

  // Mode tuning (e.g. conservative loop rejection)
  if (decision === 'VIRTUALIZE') {
    classifications.push('VM_SAFE');
    if (mode === 'conservative' && hasLoops) {
      score = 70;
      decision = 'RESTRICTED';
      reason = 'conservative_skip_loop';
    }
  } else {
    classifications.push('VM_UNSAFE');
  }

  return {
    owner: cls.className,
    name: m.name,
    descriptor: m.descriptor,
    accessFlags: m.accessFlags,
    classifications,
    decision,
    score,
    reason,
    category,
    isStatic,
    isIntFamily,
    hasExceptionHandlers,
    hasMethodCalls,
    hasFieldAccess,
    hasReflection,
    hasInvokedynamic,
    hasLoops,
    instructionCount,
    unsupportedOpcodeCount,
  };
}

/**
 * Analyzes all scannable classes in a Minecraft plugin jar and produces a
 * comprehensive Polymorphic VM Compatibility Report.
 */
export function analyzePluginVmCompatibility(
  classEntries: JarEntry[],
  boundaryClasses: Set<string> = new Set(),
  reflectionTargets: Set<string> = new Set(),
  mode: VmCandidateMode = 'balanced',
): PolymorphicVmAnalysis {
  const methodRecords: VmMethodAnalysis[] = [];
  const reasons: Record<string, number> = Object.create(null);
  const categories: Record<string, number> = Object.create(null);
  const selectedSelectors: string[] = [];

  let methodsAnalyzed = 0;
  let vmCompatible = 0;
  let restricted = 0;
  let unsafe = 0;
  let selected = 0;

  for (const entry of classEntries) {
    if (!isScannableClass(entry.path)) continue;
    const parsed = parseClassFile(entry.data);
    if (!parsed) continue;

    for (const m of parsed.methods) {
      // Skip abstract and native method declarations with no byte body
      if ((m.accessFlags & (ACC_ABSTRACT | ACC_NATIVE)) !== 0) continue;

      methodsAnalyzed++;
      const analysis = scanMethodForVm(parsed, m, boundaryClasses, reflectionTargets, mode);
      methodRecords.push(analysis);

      // Histograms
      reasons[analysis.reason] = (reasons[analysis.reason] ?? 0) + 1;
      categories[analysis.category] = (categories[analysis.category] ?? 0) + 1;

      if (analysis.decision === 'VIRTUALIZE') {
        vmCompatible++;
        selected++;
        selectedSelectors.push(`${parsed.className}#${m.name}`);
      } else if (analysis.decision === 'RESTRICTED') {
        vmCompatible++;
        restricted++;
      } else {
        unsafe++;
      }
    }
  }

  const coveragePct = methodsAnalyzed === 0 ? 0 : Math.round((selected / methodsAnalyzed) * 100);
  const hasCompatibleMethods = selected > 0;
  const userDecisionRequired = selected === 0 && methodsAnalyzed > 0;

  const summary = hasCompatibleMethods
    ? `Polymorphic VM Scanner: ${selected}/${methodsAnalyzed} method(s) (${coveragePct}%) selected for virtualization in ${mode} mode.`
    : `Polymorphic VM Scanner: 0/${methodsAnalyzed} methods eligible for virtualization (all methods protected via CFG/string/identifier layers).`;

  return {
    mode,
    methodsAnalyzed,
    vmCompatible,
    restricted,
    unsafe,
    selected,
    coveragePct,
    reasons,
    categories,
    methods: methodRecords,
    selectedSelectors,
    hasCompatibleMethods,
    userDecisionRequired,
    summary,
  };
}

/** Formats selector lines for Virtualize.java names.txt argument. */
export function generateVmSelectors(analysis: PolymorphicVmAnalysis): string {
  return analysis.selectedSelectors.join('\n');
}
