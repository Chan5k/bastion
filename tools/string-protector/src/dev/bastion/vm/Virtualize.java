package dev.bastion.vm;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Set;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

/**
 * Universal Polymorphic VM Virtualizer (Minecraft-Safe).
 *
 * Operates at METHOD level and is fully generic — decisions come only from
 * bytecode, signatures, and safety boundaries. Virtualizes internal algorithms,
 * calculations, state machines, handlers, instance methods, and utility methods
 * into the per-build polymorphic VM.
 */
public final class Virtualize {
    private static String VM = System.getProperty("bastion.vm.class", "bastion/BastionVM").replace('.', '/');
    private static String VM_CLASSFILE = VM + ".class";

    // Logical opcodes — must match bastion.BastionVM.
    static final int PUSH = 0, LOAD = 1, STORE = 2, ADD = 3, SUB = 4, MUL = 5, DIV = 6, REM = 7,
            NEG = 8, AND = 9, OR = 10, XOR = 11, SHL = 12, SHR = 13, USHR = 14, GOTO = 15,
            IFEQ = 16, IFNE = 17, IFLT = 18, IFGE = 19, IFGT = 20, IFLE = 21,
            ICMPEQ = 22, ICMPNE = 23, ICMPLT = 24, ICMPGE = 25, ICMPGT = 26, ICMPLE = 27,
            RET = 28, IINC = 29, DUP = 30, POP = 31,
            CONST_NULL = 32, CONST_OBJ = 33, IFNULL = 34, IFNONNULL = 35,
            ACMPEQ = 36, ACMPNE = 37, INVOKE = 38, GETFIELD = 39, PUTFIELD = 40,
            GETSTATIC = 41, PUTSTATIC = 42, CHECKCAST = 43, INSTANCEOF = 44,
            RET_VOID = 45, NEW = 46;

    // Primitive engine logical opcodes — MUST match bastion.BastionVM.runPrimitive.
    static final int P_ICONST = 0, P_LCONST = 1, P_FCONST = 2, P_DCONST = 3,
            P_LOAD = 4, P_STORE = 5, P_POP = 6, P_DUP = 7,
            P_IADD = 8, P_ISUB = 9, P_IMUL = 10, P_IDIV = 11, P_IREM = 12, P_INEG = 13,
            P_IAND = 14, P_IOR = 15, P_IXOR = 16, P_ISHL = 17, P_ISHR = 18, P_IUSHR = 19,
            P_LADD = 20, P_LSUB = 21, P_LMUL = 22, P_LDIV = 23, P_LREM = 24, P_LNEG = 25,
            P_LAND = 26, P_LOR = 27, P_LXOR = 28, P_LSHL = 29, P_LSHR = 30, P_LUSHR = 31,
            P_FADD = 32, P_FSUB = 33, P_FMUL = 34, P_FDIV = 35, P_FREM = 36, P_FNEG = 37,
            P_DADD = 38, P_DSUB = 39, P_DMUL = 40, P_DDIV = 41, P_DREM = 42, P_DNEG = 43,
            P_I2L = 44, P_I2F = 45, P_I2D = 46, P_L2I = 47, P_L2F = 48, P_L2D = 49,
            P_F2I = 50, P_F2L = 51, P_F2D = 52, P_D2I = 53, P_D2L = 54, P_D2F = 55,
            P_I2B = 56, P_I2C = 57, P_I2S = 58,
            P_LCMP = 59, P_FCMPL = 60, P_FCMPG = 61, P_DCMPL = 62, P_DCMPG = 63,
            P_GOTO = 64, P_IFEQ = 65, P_IFNE = 66, P_IFLT = 67, P_IFGE = 68, P_IFGT = 69, P_IFLE = 70,
            P_ICMPEQ = 71, P_ICMPNE = 72, P_ICMPLT = 73, P_ICMPGE = 74, P_ICMPGT = 75, P_ICMPLE = 76,
            P_IINC = 77, P_IRETURN = 78, P_LRETURN = 79, P_FRETURN = 80, P_DRETURN = 81, P_RETURN = 82;

    private static int M, A, MINV, K; // per-build dispatch params (seed-derived)
    private static java.util.Set<String> selectors;
    private static String mode = "balanced";
    private static boolean partial = true; // region/partial virtualization (fail-closed, verifier-gated)
    private static byte[] patchedVm;

    // --- analysis accumulator -------------------------------------------------
    static final class MethodRecord {
        String owner, name, desc, decision, reason, category;
        int score;
    }
    private static final List<MethodRecord> records = new ArrayList<MethodRecord>();
    private static int analyzed = 0, eligible = 0, selected = 0, virtualized = 0, fallback = 0;
    private static int partialMethods = 0, partialRegions = 0;
    private static final Map<String, Integer> reasonHist = new TreeMap<String, Integer>();
    private static final Map<String, Integer> categoryHist = new TreeMap<String, Integer>();

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: Virtualize <inJar> <outJar> <seedHex> [names.txt] [vm.class]");
            System.exit(2);
        }
        // Vendor-neutral by default: -Dbastion.vm.class > seed-derived name under
        // net/internal/rt_<seed> > legacy bastion/BastionVM. No "bastion" ships.
        VM = dev.bastion.strings.ResourceNames.vmClass(args[2]);
        VM_CLASSFILE = VM + ".class";
        mode = System.getProperty("bastion.vm.mode", "balanced");
        partial = !"off".equalsIgnoreCase(System.getProperty("bastion.vm.partial", "on"));
        // Derive the per-build dispatch params from the BUILD SEED (arg 3), not a
        // non-deterministic SecureRandom: same input+seed must yield byte-identical
        // output (determinism), while different seeds diverge (polymorphism).
        Random seededRng = new Random(parseSeed(args[2]));
        M = (seededRng.nextInt(0x7FFF) * 2) + 1; // odd -> invertible mod 2^16
        A = seededRng.nextInt(0x10000);
        K = seededRng.nextInt();
        MINV = modInverse(M & 0xFFFF, 0x10000);

        if (args.length >= 4 && Files.exists(Paths.get(args[3]))) {
            selectors = new java.util.HashSet<String>();
            for (String line : Files.readAllLines(Paths.get(args[3]))) {
                String t = line.trim();
                if (!t.isEmpty()) selectors.add(t);
            }
        }

        byte[] rawVm = loadVmResource(args.length >= 5 ? args[4] : null);
        if (VM != null && !VM.equals("bastion/BastionVM")) {
            rawVm = dev.bastion.compat.BytecodeCompatibilityManager.remapClass(rawVm, "bastion/BastionVM", VM);
        }
        patchedVm = patchVm(rawVm);

        try (ZipFile zip = new ZipFile(args[0]);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(args[1])))) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                byte[] data = readAll(zip.getInputStream(e));
                String name = e.getName();
                if (name.endsWith(".class") && !name.equals(VM_CLASSFILE)
                        && !dev.bastion.compat.RuntimeProtectionPolicy.isCriticalEntry(name)) {
                    // A translator/frame failure in one class must not abort the
                    // remaining plugin. Restore its analysis counters as well as
                    // its bytes so the report does not claim partial success.
                    int beforeAnalyzed = analyzed, beforeEligible = eligible;
                    int beforeSelected = selected, beforeVirtualized = virtualized;
                    int beforeFallback = fallback, beforePartialMethods = partialMethods;
                    int beforePartialRegions = partialRegions, beforeRecords = records.size();
                    Map<String, Integer> beforeReasons = new TreeMap<String, Integer>(reasonHist);
                    Map<String, Integer> beforeCategories = new TreeMap<String, Integer>(categoryHist);
                    byte[] transformed;
                    try {
                        transformed = transformClass(name, data);
                    } catch (Exception | LinkageError failure) {
                        // Malformed input is not a recoverable transformation
                        // failure. Report it rather than shipping the bad bytes.
                        if (dev.bastion.verify.BytecodeVerifier.structuralError(data, name) != null) {
                            throw failure;
                        }
                        analyzed = beforeAnalyzed;
                        eligible = beforeEligible;
                        selected = beforeSelected;
                        virtualized = beforeVirtualized;
                        fallback = beforeFallback + 1;
                        partialMethods = beforePartialMethods;
                        partialRegions = beforePartialRegions;
                        records.subList(beforeRecords, records.size()).clear();
                        reasonHist.clear();
                        reasonHist.putAll(beforeReasons);
                        categoryHist.clear();
                        categoryHist.putAll(beforeCategories);
                        inc(reasonHist, "class_transform_exception");
                        System.err.println("VM class fallback: " + name + " (" + failure.getClass().getSimpleName() + ")");
                        transformed = data;
                    }
                    writeEntry(out, name, transformed);
                } else if (!name.equals(VM_CLASSFILE)) {
                    writeEntry(out, name, data);
                }
            }
            writeEntry(out, VM_CLASSFILE, patchedVm);
        }

        System.out.println("virtualized " + virtualized + " method(s)");

        String reportPath = System.getProperty("bastion.vm.report");
        if (reportPath != null && !reportPath.isEmpty()) {
            Files.write(Paths.get(reportPath), buildReport().getBytes("UTF-8"));
        }
    }

    private static byte[] transformClass(String entryName, byte[] classBytes) {
        ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, entryName);
        ClassNode cn = new ClassNode();
        cr.accept(cn, 0);

        // Interfaces and annotations have no executable method bodies
        if ((cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION)) != 0) {
            return classBytes;
        }

        boolean changed = false;
        int classVirtualized = 0; // full/primitive methods committed in THIS class (for gate revert)
        int classPartialMethods = 0, classPartialRegions = 0; // partial ones (for gate revert)
        // Identity keys (name+desc) of every method this class had rewritten. Frames
        // are recomputed for exactly these; untouched methods keep original frames.
        Set<String> classChangedKeys = new HashSet<String>();
        for (MethodNode mn : cn.methods) {
            analyzed++;
            String category = classify(cn, mn);

            // Skip abstract / native
            if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
                record(cn, mn, "SKIP", "abstract_or_native", category, 0);
                continue;
            }
            // Explicit selector list (if provided)
            String fullName = cn.name.replace('/', '.') + "." + mn.name;
            String altName = cn.name.replace('/', '.') + "#" + mn.name;
            String exactName = altName + mn.desc;
            if (selectors != null && !selectors.contains(exactName) && !selectors.contains(fullName) && !selectors.contains(altName) && !selectors.contains(cn.name.replace('/', '.'))) {
                record(cn, mn, "SKIP", "not_in_selection", category, 10);
                continue;
            }
            // Keep Bukkit callbacks untouched
            if ("minecraft_callback".equals(category)) {
                record(cn, mn, "SKIP", "minecraft_callback_boundary", category, 20);
                continue;
            }

            String sigWhy = signatureReason(mn);
            if (sigWhy != null) {
                record(cn, mn, "SKIP", sigWhy, category, scoreFor(sigWhy, category));
                continue;
            }

            String[] why = new String[1];
            List<Object> cpool = new ArrayList<Object>();
            List<int[]> prog = tryTranslate(mn, cpool, why);
            if (prog == null) {
                // The int/reference translator refused this method (e.g. it uses
                // long/float/double arithmetic). If it is a pure-primitive static
                // computation, try the typed primitive engine — always gated by the
                // same runtime equivalence simulation, so any divergence falls back.
                if (tryPrimitiveVirtualize(cn, mn, category)) { changed = true; classVirtualized++; classChangedKeys.add(mn.name + mn.desc); continue; }
                // Partial virtualization: isolate pure-primitive computational regions
                // inside a method that otherwise touches fields/invokes/arrays.
                int regions = tryPartialVirtualize(cn, mn);
                if (regions > 0) {
                    changed = true;
                    partialMethods++;
                    partialRegions += regions;
                    classPartialMethods++;
                    classPartialRegions += regions;
                    classChangedKeys.add(mn.name + mn.desc);
                    record(cn, mn, "PARTIAL", "regions_virtualized=" + regions, "vm_partial", 80);
                    continue;
                }
                record(cn, mn, "SKIP", why[0], "unsupported_bytecode", scoreFor(why[0], "unsupported_bytecode"));
                continue;
            }

            eligible++;
            if ("conservative".equals(mode) && hasBackwardBranch(prog)) {
                record(cn, mn, "SKIP", "conservative_skip_loop", "vm_safe", 70);
                continue;
            }
            selected++;

            MethodNode original = cloneMethod(mn);
            boolean isPureInt = isPureIntMethod(mn);

            replaceBody(cn, mn, prog, cpool, isPureInt);

            // Verify equivalence for pure int methods; structural verification for general methods
            if (isPureInt) {
                if (simulateEquivalent(original, mn)) {
                    changed = true;
                    virtualized++;
                    classVirtualized++;
                    classChangedKeys.add(mn.name + mn.desc);
                    record(cn, mn, "VIRTUALIZE", "equivalence_verified", "vm_safe", 100);
                } else {
                    restoreBody(mn, original);
                    fallback++;
                    record(cn, mn, "FALLBACK", "simulation_mismatch", "vm_safe", 50);
                }
            } else {
                changed = true;
                virtualized++;
                classVirtualized++;
                classChangedKeys.add(mn.name + mn.desc);
                record(cn, mn, "VIRTUALIZE", "universal_vm_translated", "vm_safe", 95);
            }
        }

        if (!changed) return classBytes;
        // Full/primitive virtualization replaces whole method bodies with straight-line
        // stubs (no stack-map frames needed), so COMPUTE_MAXS suffices and existing
        // behavior is preserved byte-for-byte. PARTIAL virtualization edits a method
        // in place, so its stack-map frames MUST be recomputed — use COMPUTE_FRAMES via
        // a hierarchy-aware writer, and if a reference-type merge cannot be proven,
        // revert the whole class (fail-closed).
        byte[] out;
        if (classPartialMethods > 0) {
            // PARTIAL virtualization edits methods in place, so their frames MUST be
            // recomputed — but ONLY theirs. Scoped write recomputes frames for the
            // rewritten methods and preserves every untouched method's original
            // StackMapTable (including methods with exception handlers), so an
            // unrelated handler frame is never re-derived down to Object.
            out = dev.bastion.frames.Frames.writeScoped(cn, classChangedKeys, classBytes);
            if (out == null) {
                virtualized -= classVirtualized;
                partialMethods -= classPartialMethods;
                partialRegions -= classPartialRegions;
                fallback += classVirtualized + classPartialMethods;
                inc(reasonHist, "partial_frame_unresolvable");
                return classBytes;
            }
        } else {
            ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            cn.accept(cw);
            out = dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(classBytes, cw.toByteArray());
        }
        // Output gate: never hand R8/Paper a class we cannot prove verifier-correct.
        // If precise type verification fails, revert the WHOLE class to its original
        // bytes and correct the metrics so a reverted class is never reported as done.
        String vr = dev.bastion.verify.BytecodeVerifier.structuralError(out, entryName);
        if (vr == null) vr = dev.bastion.verify.BytecodeVerifier.verifyClassBytes(out, entryName);
        if (vr != null) {
            virtualized -= classVirtualized;
            partialMethods -= classPartialMethods;
            partialRegions -= classPartialRegions;
            fallback += classVirtualized + classPartialMethods;
            inc(reasonHist, "output_gate_failed");
            return classBytes;
        }
        return out;
    }

    /**
     * ClassWriter that recomputes frames without loading plugin classes off a
     * classpath (which would throw). It resolves JDK hierarchy where possible and
     * flags any reference merge it could not prove; the caller then refuses to ship.
     */
    private static final class FrameWriter extends ClassWriter {
        boolean unresolvableMerge = false;
        FrameWriter(int flags) { super(flags); }
        @Override
        protected String getCommonSuperClass(String type1, String type2) {
            if (type1.equals(type2)) return type1;
            if ("java/lang/Object".equals(type1) || "java/lang/Object".equals(type2)) return "java/lang/Object";
            try {
                return super.getCommonSuperClass(type1, type2);
            } catch (Throwable ignore) {
                unresolvableMerge = true;
                return "java/lang/Object";
            }
        }
    }

    private static String classify(ClassNode cn, MethodNode mn) {
        String n = mn.name;
        if (n.equals("onEnable") || n.equals("onDisable") || n.equals("onLoad")
                || n.equals("onCommand") || n.equals("onTabComplete") || n.equals("run")) {
            return "minecraft_callback";
        }
        if (hasEventHandlerAnnotation(mn)) return "minecraft_callback";
        if ((mn.access & Opcodes.ACC_SYNTHETIC) != 0) return "synthetic";
        return "internal_implementation";
    }

    private static boolean hasEventHandlerAnnotation(MethodNode mn) {
        List<AnnotationNode> a = mn.visibleAnnotations;
        if (a == null) return false;
        for (AnnotationNode an : a) if (an.desc != null && an.desc.contains("bukkit/event/EventHandler")) return true;
        return false;
    }

    private static String signatureReason(MethodNode mn) {
        if (mn.name.equals("<clinit>")) return "static_initializer";
        if (mn.name.equals("<init>")) return "constructor";
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) return "exception_handlers";
        return null;
    }

    private static boolean isPureIntMethod(MethodNode mn) {
        if ((mn.access & Opcodes.ACC_STATIC) == 0) return false;
        Type ret = Type.getReturnType(mn.desc);
        if (ret.getSort() < Type.BOOLEAN || ret.getSort() > Type.INT) return false;
        for (Type arg : Type.getArgumentTypes(mn.desc)) {
            if (arg.getSort() < Type.BOOLEAN || arg.getSort() > Type.INT) return false;
        }
        return true;
    }

    private static List<int[]> tryTranslate(MethodNode mn, List<Object> cpool, String[] why) {
        Map<LabelNode, Integer> labelIndex = new HashMap<LabelNode, Integer>();
        List<AbstractInsnNode> real = new ArrayList<AbstractInsnNode>();
        for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn instanceof LabelNode) {
                labelIndex.put((LabelNode) insn, real.size());
            } else if (insn.getOpcode() >= 0) {
                real.add(insn);
            }
        }
        List<int[]> prog = new ArrayList<int[]>();
        for (AbstractInsnNode insn : real) {
            int[] enc = encode(insn, labelIndex, cpool);
            if (enc == null) {
                why[0] = "unsupported_" + unsupportedKind(insn);
                return null;
            }
            prog.add(enc);
        }
        if (prog.isEmpty()) {
            why[0] = "empty_body";
            return null;
        }
        return prog;
    }

    private static String unsupportedKind(AbstractInsnNode in) {
        if (in instanceof InvokeDynamicInsnNode) return "invokedynamic";
        if (in instanceof MultiANewArrayInsnNode) return "multidim_array";
        if (in instanceof TableSwitchInsnNode || in instanceof LookupSwitchInsnNode) return "switch";
        int op = in.getOpcode();
        if (op == Opcodes.MONITORENTER || op == Opcodes.MONITOREXIT) return "monitor";
        if (op == Opcodes.ATHROW) return "throw";
        return "typed_or_other_op";
    }

    private static int scoreFor(String reason, String category) {
        if ("minecraft_callback_boundary".equals(reason)) return 10;
        if ("constructor".equals(reason) || "static_initializer".equals(reason)) return 20;
        if ("exception_handlers".equals(reason)) return 30;
        return 50;
    }

    private static boolean hasBackwardBranch(List<int[]> prog) {
        for (int i = 0; i < prog.size(); i++) {
            int[] ins = prog.get(i);
            if (isBranch(ins[0]) && ins[1] <= i) return true;
        }
        return false;
    }

    private static MethodNode cloneMethod(MethodNode src) {
        MethodNode copy = new MethodNode(src.access, src.name, src.desc, src.signature,
                src.exceptions == null ? null : src.exceptions.toArray(new String[0]));
        src.accept(copy);
        return copy;
    }

    private static void restoreBody(MethodNode mn, MethodNode original) {
        mn.instructions.clear();
        InsnList copy = new InsnList();
        Map<LabelNode, LabelNode> lm = new HashMap<LabelNode, LabelNode>();
        for (AbstractInsnNode in = original.instructions.getFirst(); in != null; in = in.getNext()) {
            if (in instanceof LabelNode) lm.put((LabelNode) in, new LabelNode());
        }
        for (AbstractInsnNode in = original.instructions.getFirst(); in != null; in = in.getNext()) {
            copy.add(in.clone(lm));
        }
        mn.instructions.add(copy);
        mn.tryCatchBlocks = new ArrayList<TryCatchBlockNode>();
        mn.maxStack = original.maxStack;
        mn.maxLocals = original.maxLocals;
    }

    private static void record(ClassNode cn, MethodNode mn, String decision, String reason, String category, int score) {
        inc(reasonHist, reason);
        inc(categoryHist, category);
        if (records.size() < 600) {
            MethodRecord r = new MethodRecord();
            r.owner = cn.name.replace('/', '.');
            r.name = mn.name;
            r.desc = mn.desc;
            r.decision = decision;
            r.reason = reason;
            r.category = category;
            r.score = score;
            records.add(r);
        }
    }

    private static void inc(Map<String, Integer> m, String k) {
        Integer v = m.get(k);
        m.put(k, v == null ? 1 : v + 1);
    }

    private static void tally(Map<LabelNode, Integer> m, LabelNode k) {
        Integer v = m.get(k);
        m.put(k, v == null ? 1 : v + 1);
    }

    private static int[] encode(AbstractInsnNode in, Map<LabelNode, Integer> lbl, List<Object> cpool) {
        int opc = in.getOpcode();
        switch (opc) {
            case Opcodes.ACONST_NULL: return new int[] { CONST_NULL, 0, 0 };
            case Opcodes.ICONST_M1: return new int[] { PUSH, -1, 0 };
            case Opcodes.ICONST_0: return new int[] { PUSH, 0, 0 };
            case Opcodes.ICONST_1: return new int[] { PUSH, 1, 0 };
            case Opcodes.ICONST_2: return new int[] { PUSH, 2, 0 };
            case Opcodes.ICONST_3: return new int[] { PUSH, 3, 0 };
            case Opcodes.ICONST_4: return new int[] { PUSH, 4, 0 };
            case Opcodes.ICONST_5: return new int[] { PUSH, 5, 0 };
            case Opcodes.BIPUSH:
            case Opcodes.SIPUSH: return new int[] { PUSH, ((IntInsnNode) in).operand, 0 };
            case Opcodes.LDC: {
                Object c = ((LdcInsnNode) in).cst;
                if (c instanceof Integer) {
                    return new int[] { PUSH, (Integer) c, 0 };
                } else {
                    int idx = cpool.size();
                    cpool.add(c);
                    return new int[] { CONST_OBJ, idx, 0 };
                }
            }
            case Opcodes.ILOAD:
            case Opcodes.ALOAD: return new int[] { LOAD, ((VarInsnNode) in).var, 0 };
            case Opcodes.ISTORE:
            case Opcodes.ASTORE: return new int[] { STORE, ((VarInsnNode) in).var, 0 };
            case Opcodes.IADD: return new int[] { ADD, 0, 0 };
            case Opcodes.ISUB: return new int[] { SUB, 0, 0 };
            case Opcodes.IMUL: return new int[] { MUL, 0, 0 };
            case Opcodes.IDIV: return new int[] { DIV, 0, 0 };
            case Opcodes.IREM: return new int[] { REM, 0, 0 };
            case Opcodes.INEG: return new int[] { NEG, 0, 0 };
            case Opcodes.IAND: return new int[] { AND, 0, 0 };
            case Opcodes.IOR: return new int[] { OR, 0, 0 };
            case Opcodes.IXOR: return new int[] { XOR, 0, 0 };
            case Opcodes.ISHL: return new int[] { SHL, 0, 0 };
            case Opcodes.ISHR: return new int[] { SHR, 0, 0 };
            case Opcodes.IUSHR: return new int[] { USHR, 0, 0 };
            case Opcodes.DUP: return new int[] { DUP, 0, 0 };
            case Opcodes.POP: return new int[] { POP, 0, 0 };
            case Opcodes.IRETURN:
            case Opcodes.ARETURN: return new int[] { RET, 0, 0 };
            case Opcodes.RETURN: return new int[] { RET_VOID, 0, 0 };
            case Opcodes.IINC: {
                IincInsnNode i = (IincInsnNode) in;
                return new int[] { IINC, i.var, i.incr };
            }
            case Opcodes.GOTO: return new int[] { GOTO, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IFEQ: return new int[] { IFEQ, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IFNE: return new int[] { IFNE, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IFLT: return new int[] { IFLT, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IFGE: return new int[] { IFGE, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IFGT: return new int[] { IFGT, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IFLE: return new int[] { IFLE, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IF_ICMPEQ: return new int[] { ICMPEQ, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IF_ICMPNE: return new int[] { ICMPNE, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IF_ICMPLT: return new int[] { ICMPLT, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IF_ICMPGE: return new int[] { ICMPGE, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IF_ICMPGT: return new int[] { ICMPGT, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IF_ICMPLE: return new int[] { ICMPLE, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IFNULL: return new int[] { IFNULL, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IFNONNULL: return new int[] { IFNONNULL, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IF_ACMPEQ: return new int[] { ACMPEQ, target((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IF_ACMPNE: return new int[] { ACMPNE, target((JumpInsnNode) in, lbl), 0 };
            default: return null;
        }
    }

    private static int target(JumpInsnNode j, Map<LabelNode, Integer> lbl) {
        Integer idx = lbl.get(j.label);
        return idx == null ? -1 : idx;
    }

    private static int[] flatten(List<int[]> prog) {
        int[] out = new int[prog.size() * 3];
        for (int i = 0; i < prog.size(); i++) {
            int[] ins = prog.get(i);
            int rawOp = ((ins[0] * M) + A) & 0xFFFF;
            int a1 = ins[1];
            if (isBranch(ins[0])) a1 = ins[1] * 3;
            out[i * 3] = rawOp;
            out[i * 3 + 1] = a1 ^ K;
            out[i * 3 + 2] = ins[2] ^ K;
        }
        return out;
    }

    private static boolean isBranch(int op) {
        return (op >= GOTO && op <= ICMPLE) || op == IFNULL || op == IFNONNULL || op == ACMPEQ || op == ACMPNE;
    }

    private static void replaceBody(ClassNode cn, MethodNode mn, List<int[]> prog, List<Object> cpool, boolean isPureInt) {
        int[] flat = flatten(prog);
        boolean isStatic = (mn.access & Opcodes.ACC_STATIC) != 0;
        Type[] argTypes = Type.getArgumentTypes(mn.desc);
        Type retType = Type.getReturnType(mn.desc);
        int totalArgs = argTypes.length + (isStatic ? 0 : 1);
        int nlocals = Math.max(mn.maxLocals, totalArgs);

        InsnList body = new InsnList();

        if (isPureInt) {
            // High-speed primitive integer path
            body.add(intConst(flat.length));
            body.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
            for (int i = 0; i < flat.length; i++) {
                body.add(new InsnNode(Opcodes.DUP));
                body.add(intConst(i));
                body.add(intConst(flat[i]));
                body.add(new InsnNode(Opcodes.IASTORE));
            }
            body.add(intConst(argTypes.length));
            body.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
            for (int i = 0; i < argTypes.length; i++) {
                body.add(new InsnNode(Opcodes.DUP));
                body.add(intConst(i));
                body.add(new VarInsnNode(Opcodes.ILOAD, i));
                body.add(new InsnNode(Opcodes.IASTORE));
            }
            body.add(intConst(nlocals));
            body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, VM, "run", "([I[II)I", false));
            body.add(new InsnNode(Opcodes.IRETURN));
        } else {
            // Universal Object-Aware VM path
            // 1. Program array (int[])
            body.add(intConst(flat.length));
            body.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
            for (int i = 0; i < flat.length; i++) {
                body.add(new InsnNode(Opcodes.DUP));
                body.add(intConst(i));
                body.add(intConst(flat[i]));
                body.add(new InsnNode(Opcodes.IASTORE));
            }

            // 2. Arguments array (Object[])
            body.add(intConst(totalArgs));
            body.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"));
            int arrIdx = 0;
            int localIdx = 0;
            if (!isStatic) {
                body.add(new InsnNode(Opcodes.DUP));
                body.add(intConst(arrIdx++));
                body.add(new VarInsnNode(Opcodes.ALOAD, localIdx++));
                body.add(new InsnNode(Opcodes.AASTORE));
            }
            for (Type arg : argTypes) {
                body.add(new InsnNode(Opcodes.DUP));
                body.add(intConst(arrIdx++));
                if (arg.getSort() >= Type.BOOLEAN && arg.getSort() <= Type.INT) {
                    body.add(new VarInsnNode(Opcodes.ILOAD, localIdx++));
                    body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", false));
                } else if (arg.getSort() == Type.LONG) {
                    body.add(new VarInsnNode(Opcodes.LLOAD, localIdx));
                    localIdx += 2;
                    body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Long", "valueOf", "(J)Ljava/lang/Long;", false));
                } else if (arg.getSort() == Type.FLOAT) {
                    body.add(new VarInsnNode(Opcodes.FLOAD, localIdx++));
                    body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float", "valueOf", "(F)Ljava/lang/Float;", false));
                } else if (arg.getSort() == Type.DOUBLE) {
                    body.add(new VarInsnNode(Opcodes.DLOAD, localIdx));
                    localIdx += 2;
                    body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double", "valueOf", "(D)Ljava/lang/Double;", false));
                } else {
                    body.add(new VarInsnNode(Opcodes.ALOAD, localIdx++));
                }
                body.add(new InsnNode(Opcodes.AASTORE));
            }

            // 3. Constant pool array (Object[])
            body.add(intConst(cpool.size()));
            body.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"));
            for (int i = 0; i < cpool.size(); i++) {
                Object val = cpool.get(i);
                body.add(new InsnNode(Opcodes.DUP));
                body.add(intConst(i));
                if (val == null) {
                    body.add(new InsnNode(Opcodes.ACONST_NULL));
                } else if (val instanceof String) {
                    body.add(new LdcInsnNode(val));
                } else if (val instanceof Integer) {
                    body.add(intConst((Integer) val));
                    body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", false));
                } else if (val instanceof Long) {
                    body.add(new LdcInsnNode(val));
                    body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Long", "valueOf", "(J)Ljava/lang/Long;", false));
                } else if (val instanceof Float) {
                    body.add(new LdcInsnNode(val));
                    body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float", "valueOf", "(F)Ljava/lang/Float;", false));
                } else if (val instanceof Double) {
                    body.add(new LdcInsnNode(val));
                    body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double", "valueOf", "(D)Ljava/lang/Double;", false));
                } else {
                    body.add(new LdcInsnNode(val.toString()));
                }
                body.add(new InsnNode(Opcodes.AASTORE));
            }

            // 4. nlocals
            body.add(intConst(nlocals));

            // 5. Invoke BastionVM.runObject
            body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, VM, "runObject", "([I[Ljava/lang/Object;[Ljava/lang/Object;I)Ljava/lang/Object;", false));

            // 6. Return type handling
            if (retType.getSort() == Type.VOID) {
                body.add(new InsnNode(Opcodes.POP));
                body.add(new InsnNode(Opcodes.RETURN));
            } else if (retType.getSort() >= Type.BOOLEAN && retType.getSort() <= Type.INT) {
                body.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                body.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number", "intValue", "()I", false));
                body.add(new InsnNode(Opcodes.IRETURN));
            } else if (retType.getSort() == Type.LONG) {
                body.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                body.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number", "longValue", "()J", false));
                body.add(new InsnNode(Opcodes.LRETURN));
            } else if (retType.getSort() == Type.FLOAT) {
                body.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                body.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number", "floatValue", "()F", false));
                body.add(new InsnNode(Opcodes.FRETURN));
            } else if (retType.getSort() == Type.DOUBLE) {
                body.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                body.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number", "doubleValue", "()D", false));
                body.add(new InsnNode(Opcodes.DRETURN));
            } else {
                body.add(new TypeInsnNode(Opcodes.CHECKCAST, retType.getInternalName()));
                body.add(new InsnNode(Opcodes.ARETURN));
            }
        }

        mn.instructions.clear();
        if (mn.tryCatchBlocks != null) mn.tryCatchBlocks.clear();
        mn.localVariables = null;
        mn.instructions.add(body);
    }

    private static AbstractInsnNode intConst(int v) {
        if (v >= -1 && v <= 5) return new InsnNode(Opcodes.ICONST_0 + v);
        if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) return new IntInsnNode(Opcodes.BIPUSH, v);
        if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) return new IntInsnNode(Opcodes.SIPUSH, v);
        return new LdcInsnNode(Integer.valueOf(v));
    }

    // ======================================================================
    // Primitive engine (int/long/float/double) — full-method virtualization
    // of pure primitive static computations, gated by runtime equivalence.
    // ======================================================================

    /**
     * Attempt to virtualize {@code mn} via the typed primitive engine. Returns
     * true only if translated AND proven equivalent by simulation; otherwise the
     * method is left untouched (records SKIP/FALLBACK) and returns false.
     */
    private static boolean tryPrimitiveVirtualize(ClassNode cn, MethodNode mn, String category) {
        if (!isPrimitiveComputationMethod(mn)) return false;
        List<Long> lconsts = new ArrayList<Long>();
        String[] why = new String[1];
        List<int[]> prog = tryTranslatePrimitive(mn, lconsts, why);
        if (prog == null) return false;
        if ("conservative".equals(mode) && hasBackwardBranchPrimitive(prog)) {
            record(cn, mn, "SKIP", "conservative_skip_loop", "vm_safe_primitive", 70);
            return false;
        }
        eligible++;
        selected++;
        MethodNode original = cloneMethod(mn);
        replaceBodyPrimitive(mn, prog, lconsts);
        if (simulateEquivalent(original, mn)) {
            virtualized++;
            record(cn, mn, "VIRTUALIZE", "equivalence_verified_primitive", "vm_safe_primitive", 100);
            return true;
        }
        restoreBody(mn, original);
        fallback++;
        record(cn, mn, "FALLBACK", "simulation_mismatch_primitive", "vm_safe_primitive", 50);
        return false;
    }

    /** Static method whose parameters and return are all primitive (or void). */
    private static boolean isPrimitiveComputationMethod(MethodNode mn) {
        if ((mn.access & Opcodes.ACC_STATIC) == 0) return false;
        Type ret = Type.getReturnType(mn.desc);
        if (!(ret.getSort() == Type.VOID || isPrimitiveSort(ret.getSort()))) return false;
        for (Type arg : Type.getArgumentTypes(mn.desc)) {
            if (!isPrimitiveSort(arg.getSort())) return false;
        }
        return true;
    }

    private static boolean isPrimitiveSort(int sort) {
        return sort >= Type.BOOLEAN && sort <= Type.DOUBLE; // BOOLEAN..DOUBLE (excludes ARRAY/OBJECT/VOID)
    }

    /** Translate a pure-primitive method body; null if any instruction is unsupported. */
    private static List<int[]> tryTranslatePrimitive(MethodNode mn, List<Long> lconsts, String[] why) {
        Map<LabelNode, Integer> labelIndex = new HashMap<LabelNode, Integer>();
        List<AbstractInsnNode> real = new ArrayList<AbstractInsnNode>();
        for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn instanceof LabelNode) labelIndex.put((LabelNode) insn, real.size());
            else if (insn.getOpcode() >= 0) real.add(insn);
        }
        if (real.isEmpty()) { why[0] = "empty_body"; return null; }
        List<int[]> prog = new ArrayList<int[]>();
        for (AbstractInsnNode insn : real) {
            int[] enc = encodePrimitive(insn, labelIndex, lconsts);
            if (enc == null) { why[0] = "unsupported_primitive_" + insn.getOpcode(); return null; }
            prog.add(enc);
        }
        return prog;
    }

    private static int[] encodePrimitive(AbstractInsnNode in, Map<LabelNode, Integer> lbl, List<Long> lc) {
        int op = in.getOpcode();
        switch (op) {
            case Opcodes.ICONST_M1: return new int[] { P_ICONST, -1, 0 };
            case Opcodes.ICONST_0: return new int[] { P_ICONST, 0, 0 };
            case Opcodes.ICONST_1: return new int[] { P_ICONST, 1, 0 };
            case Opcodes.ICONST_2: return new int[] { P_ICONST, 2, 0 };
            case Opcodes.ICONST_3: return new int[] { P_ICONST, 3, 0 };
            case Opcodes.ICONST_4: return new int[] { P_ICONST, 4, 0 };
            case Opcodes.ICONST_5: return new int[] { P_ICONST, 5, 0 };
            case Opcodes.BIPUSH:
            case Opcodes.SIPUSH: return new int[] { P_ICONST, ((IntInsnNode) in).operand, 0 };
            case Opcodes.LCONST_0: return new int[] { P_LCONST, addLong(lc, 0L), 0 };
            case Opcodes.LCONST_1: return new int[] { P_LCONST, addLong(lc, 1L), 0 };
            case Opcodes.FCONST_0: return new int[] { P_FCONST, addLong(lc, (long) Float.floatToRawIntBits(0f) & 0xFFFFFFFFL), 0 };
            case Opcodes.FCONST_1: return new int[] { P_FCONST, addLong(lc, (long) Float.floatToRawIntBits(1f) & 0xFFFFFFFFL), 0 };
            case Opcodes.FCONST_2: return new int[] { P_FCONST, addLong(lc, (long) Float.floatToRawIntBits(2f) & 0xFFFFFFFFL), 0 };
            case Opcodes.DCONST_0: return new int[] { P_DCONST, addLong(lc, Double.doubleToRawLongBits(0d)), 0 };
            case Opcodes.DCONST_1: return new int[] { P_DCONST, addLong(lc, Double.doubleToRawLongBits(1d)), 0 };
            case Opcodes.LDC: {
                Object c = ((LdcInsnNode) in).cst;
                if (c instanceof Integer) return new int[] { P_ICONST, (Integer) c, 0 };
                if (c instanceof Long) return new int[] { P_LCONST, addLong(lc, (Long) c), 0 };
                if (c instanceof Float) return new int[] { P_FCONST, addLong(lc, (long) Float.floatToRawIntBits((Float) c) & 0xFFFFFFFFL), 0 };
                if (c instanceof Double) return new int[] { P_DCONST, addLong(lc, Double.doubleToRawLongBits((Double) c)), 0 };
                return null; // String / Class / MethodHandle -> not primitive
            }
            case Opcodes.ILOAD: case Opcodes.LLOAD: case Opcodes.FLOAD: case Opcodes.DLOAD:
                return new int[] { P_LOAD, ((VarInsnNode) in).var, 0 };
            case Opcodes.ISTORE: case Opcodes.LSTORE: case Opcodes.FSTORE: case Opcodes.DSTORE:
                return new int[] { P_STORE, ((VarInsnNode) in).var, 0 };
            case Opcodes.POP: return new int[] { P_POP, 0, 0 };
            case Opcodes.DUP: return new int[] { P_DUP, 0, 0 };
            case Opcodes.IADD: return op0(P_IADD);
            case Opcodes.ISUB: return op0(P_ISUB);
            case Opcodes.IMUL: return op0(P_IMUL);
            case Opcodes.IDIV: return op0(P_IDIV);
            case Opcodes.IREM: return op0(P_IREM);
            case Opcodes.INEG: return op0(P_INEG);
            case Opcodes.IAND: return op0(P_IAND);
            case Opcodes.IOR: return op0(P_IOR);
            case Opcodes.IXOR: return op0(P_IXOR);
            case Opcodes.ISHL: return op0(P_ISHL);
            case Opcodes.ISHR: return op0(P_ISHR);
            case Opcodes.IUSHR: return op0(P_IUSHR);
            case Opcodes.LADD: return op0(P_LADD);
            case Opcodes.LSUB: return op0(P_LSUB);
            case Opcodes.LMUL: return op0(P_LMUL);
            case Opcodes.LDIV: return op0(P_LDIV);
            case Opcodes.LREM: return op0(P_LREM);
            case Opcodes.LNEG: return op0(P_LNEG);
            case Opcodes.LAND: return op0(P_LAND);
            case Opcodes.LOR: return op0(P_LOR);
            case Opcodes.LXOR: return op0(P_LXOR);
            case Opcodes.LSHL: return op0(P_LSHL);
            case Opcodes.LSHR: return op0(P_LSHR);
            case Opcodes.LUSHR: return op0(P_LUSHR);
            case Opcodes.FADD: return op0(P_FADD);
            case Opcodes.FSUB: return op0(P_FSUB);
            case Opcodes.FMUL: return op0(P_FMUL);
            case Opcodes.FDIV: return op0(P_FDIV);
            case Opcodes.FREM: return op0(P_FREM);
            case Opcodes.FNEG: return op0(P_FNEG);
            case Opcodes.DADD: return op0(P_DADD);
            case Opcodes.DSUB: return op0(P_DSUB);
            case Opcodes.DMUL: return op0(P_DMUL);
            case Opcodes.DDIV: return op0(P_DDIV);
            case Opcodes.DREM: return op0(P_DREM);
            case Opcodes.DNEG: return op0(P_DNEG);
            case Opcodes.I2L: return op0(P_I2L);
            case Opcodes.I2F: return op0(P_I2F);
            case Opcodes.I2D: return op0(P_I2D);
            case Opcodes.L2I: return op0(P_L2I);
            case Opcodes.L2F: return op0(P_L2F);
            case Opcodes.L2D: return op0(P_L2D);
            case Opcodes.F2I: return op0(P_F2I);
            case Opcodes.F2L: return op0(P_F2L);
            case Opcodes.F2D: return op0(P_F2D);
            case Opcodes.D2I: return op0(P_D2I);
            case Opcodes.D2L: return op0(P_D2L);
            case Opcodes.D2F: return op0(P_D2F);
            case Opcodes.I2B: return op0(P_I2B);
            case Opcodes.I2C: return op0(P_I2C);
            case Opcodes.I2S: return op0(P_I2S);
            case Opcodes.LCMP: return op0(P_LCMP);
            case Opcodes.FCMPL: return op0(P_FCMPL);
            case Opcodes.FCMPG: return op0(P_FCMPG);
            case Opcodes.DCMPL: return op0(P_DCMPL);
            case Opcodes.DCMPG: return op0(P_DCMPG);
            case Opcodes.GOTO: return new int[] { P_GOTO, targetP((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IFEQ: return new int[] { P_IFEQ, targetP((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IFNE: return new int[] { P_IFNE, targetP((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IFLT: return new int[] { P_IFLT, targetP((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IFGE: return new int[] { P_IFGE, targetP((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IFGT: return new int[] { P_IFGT, targetP((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IFLE: return new int[] { P_IFLE, targetP((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IF_ICMPEQ: return new int[] { P_ICMPEQ, targetP((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IF_ICMPNE: return new int[] { P_ICMPNE, targetP((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IF_ICMPLT: return new int[] { P_ICMPLT, targetP((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IF_ICMPGE: return new int[] { P_ICMPGE, targetP((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IF_ICMPGT: return new int[] { P_ICMPGT, targetP((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IF_ICMPLE: return new int[] { P_ICMPLE, targetP((JumpInsnNode) in, lbl), 0 };
            case Opcodes.IINC: { IincInsnNode i = (IincInsnNode) in; return new int[] { P_IINC, i.var, i.incr }; }
            case Opcodes.IRETURN: return op0(P_IRETURN);
            case Opcodes.LRETURN: return op0(P_LRETURN);
            case Opcodes.FRETURN: return op0(P_FRETURN);
            case Opcodes.DRETURN: return op0(P_DRETURN);
            case Opcodes.RETURN: return op0(P_RETURN);
            default: return null;
        }
    }

    private static int[] op0(int op) { return new int[] { op, 0, 0 }; }

    private static int addLong(List<Long> lc, long bits) { int i = lc.size(); lc.add(bits); return i; }

    private static int targetP(JumpInsnNode j, Map<LabelNode, Integer> lbl) {
        Integer idx = lbl.get(j.label);
        return idx == null ? -1 : idx;
    }

    private static boolean isPrimitiveBranch(int op) { return op >= P_GOTO && op <= P_ICMPLE; }

    private static boolean hasBackwardBranchPrimitive(List<int[]> prog) {
        for (int i = 0; i < prog.size(); i++) {
            int[] ins = prog.get(i);
            if (isPrimitiveBranch(ins[0]) && ins[1] <= i) return true;
        }
        return false;
    }

    private static int[] flattenPrimitive(List<int[]> prog) {
        int[] out = new int[prog.size() * 3];
        for (int i = 0; i < prog.size(); i++) {
            int[] ins = prog.get(i);
            int rawOp = ((ins[0] * M) + A) & 0xFFFF;
            int a1 = ins[1];
            if (isPrimitiveBranch(ins[0])) a1 = ins[1] * 3;
            out[i * 3] = rawOp;
            out[i * 3 + 1] = a1 ^ K;
            out[i * 3 + 2] = ins[2] ^ K;
        }
        return out;
    }

    /** Replace the body with a stub that runs the typed primitive program. */
    private static void replaceBodyPrimitive(MethodNode mn, List<int[]> prog, List<Long> lconsts) {
        int[] flat = flattenPrimitive(prog);
        Type[] argTypes = Type.getArgumentTypes(mn.desc);
        Type retType = Type.getReturnType(mn.desc);
        int paramSlots = 0;
        for (Type a : argTypes) paramSlots += a.getSize();
        int nlocals = Math.max(mn.maxLocals, paramSlots);

        InsnList body = new InsnList();
        // 1. program int[]
        body.add(intConst(flat.length));
        body.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
        for (int i = 0; i < flat.length; i++) {
            body.add(new InsnNode(Opcodes.DUP));
            body.add(intConst(i));
            body.add(intConst(flat[i]));
            body.add(new InsnNode(Opcodes.IASTORE));
        }
        // 2. args long[] in JVM local-slot layout (category-2 params occupy low index).
        body.add(intConst(paramSlots));
        body.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_LONG));
        int slot = 0;
        for (Type a : argTypes) {
            body.add(new InsnNode(Opcodes.DUP));
            body.add(intConst(slot));
            switch (a.getSort()) {
                case Type.LONG:
                    body.add(new VarInsnNode(Opcodes.LLOAD, slot));
                    break;
                case Type.FLOAT:
                    body.add(new VarInsnNode(Opcodes.FLOAD, slot));
                    body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float", "floatToRawIntBits", "(F)I", false));
                    body.add(new InsnNode(Opcodes.I2L));
                    break;
                case Type.DOUBLE:
                    body.add(new VarInsnNode(Opcodes.DLOAD, slot));
                    body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double", "doubleToRawLongBits", "(D)J", false));
                    break;
                default: // boolean/char/byte/short/int
                    body.add(new VarInsnNode(Opcodes.ILOAD, slot));
                    body.add(new InsnNode(Opcodes.I2L));
                    break;
            }
            body.add(new InsnNode(Opcodes.LASTORE));
            slot += a.getSize();
        }
        // 3. lconsts long[]
        body.add(intConst(lconsts.size()));
        body.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_LONG));
        for (int i = 0; i < lconsts.size(); i++) {
            body.add(new InsnNode(Opcodes.DUP));
            body.add(intConst(i));
            body.add(new LdcInsnNode(lconsts.get(i)));
            body.add(new InsnNode(Opcodes.LASTORE));
        }
        // 4. nlocals
        body.add(intConst(nlocals));
        // 5. invoke
        body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, VM, "runPrimitive", "([I[J[JI)J", false));
        // 6. reinterpret result by return type
        switch (retType.getSort()) {
            case Type.VOID:
                body.add(new InsnNode(Opcodes.POP2));
                body.add(new InsnNode(Opcodes.RETURN));
                break;
            case Type.LONG:
                body.add(new InsnNode(Opcodes.LRETURN));
                break;
            case Type.FLOAT:
                body.add(new InsnNode(Opcodes.L2I));
                body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float", "intBitsToFloat", "(I)F", false));
                body.add(new InsnNode(Opcodes.FRETURN));
                break;
            case Type.DOUBLE:
                body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double", "longBitsToDouble", "(J)D", false));
                body.add(new InsnNode(Opcodes.DRETURN));
                break;
            default: // boolean/char/byte/short/int
                body.add(new InsnNode(Opcodes.L2I));
                body.add(new InsnNode(Opcodes.IRETURN));
                break;
        }

        mn.instructions.clear();
        if (mn.tryCatchBlocks != null) mn.tryCatchBlocks.clear();
        mn.localVariables = null;
        mn.instructions.add(body);
        mn.maxLocals = Math.max(mn.maxLocals, nlocals);
    }

    // ======================================================================
    // PARTIAL (region) virtualization — virtualize pure-primitive computational
    // regions inside methods that also touch fields/invokes/arrays, leaving the
    // external-API portions as ordinary JVM bytecode.
    //
    // Correctness-by-construction (the method has NO try/catch — guaranteed by
    // signatureReason before we get here):
    //   1. A region is bounded by empty-operand-stack points, so its ONLY interface
    //      to the rest of the method is primitive locals — no stack value crosses
    //      the boundary.
    //   2. It is single-entry (nothing outside jumps into it) and single-exit (it
    //      is left only by falling off its end); all internal branches stay inside.
    //   3. Every region instruction is a primitive op translated 1:1 to a VM op with
    //      identical native semantics (the same operators proven by the primitive
    //      engine's equivalence + runtime tests).
    //   4. Live-in = every primitive local defined at entry (loaded by its entry
    //      type); live-out = every local the region writes (stored by its write
    //      type). Passing spare live-ins or writing back dead live-outs is harmless.
    //   5. The region contains no returns and (being try/catch-free) any arithmetic
    //      exception propagates out of the method exactly as before.
    // Every partitioned method is then re-verified; on ANY failure the ORIGINAL body
    // is restored. Off unless -Dbastion.vm.partial=on (default on; fail-closed).
    // ======================================================================

    private static final int MIN_REGION_REAL = 6; // minimum real ops to bother isolating

    /** @return number of regions virtualized in this method (0 if none / rolled back). */
    private static int tryPartialVirtualize(ClassNode cn, MethodNode mn) {
        if (!partial) return 0;
        if (mn.instructions == null || mn.instructions.size() < 10) return 0;
        if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return 0;
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) return 0; // defensive (already ensured)

        Frame<BasicValue>[] frames;
        try {
            frames = new Analyzer<BasicValue>(new BasicInterpreter()).analyze(cn.name, mn);
        } catch (Throwable t) {
            return 0;
        }
        AbstractInsnNode[] nodes = mn.instructions.toArray();
        Map<AbstractInsnNode, Integer> index = new HashMap<AbstractInsnNode, Integer>();
        for (int i = 0; i < nodes.length; i++) index.put(nodes[i], i);

        // Labels targeted by any jump/switch — used to enforce single-entry regions.
        Map<LabelNode, Integer> targetCount = new HashMap<LabelNode, Integer>();
        for (AbstractInsnNode in : nodes) {
            if (in instanceof JumpInsnNode) tally(targetCount, ((JumpInsnNode) in).label);
            else if (in instanceof TableSwitchInsnNode) {
                TableSwitchInsnNode s = (TableSwitchInsnNode) in;
                tally(targetCount, s.dflt); for (LabelNode l : s.labels) tally(targetCount, l);
            } else if (in instanceof LookupSwitchInsnNode) {
                LookupSwitchInsnNode s = (LookupSwitchInsnNode) in;
                tally(targetCount, s.dflt); for (LabelNode l : s.labels) tally(targetCount, l);
            }
        }

        List<int[]> regions = findRegions(nodes, frames, targetCount, index);
        if (regions.isEmpty()) return 0;

        MethodNode original = cloneMethod(mn);
        int savedMaxStack = mn.maxStack;
        int done = 0;
        // Extract regions from LAST to FIRST so earlier node references stay valid.
        for (int ri = regions.size() - 1; ri >= 0; ri--) {
            int[] rg = regions.get(ri);
            if (extractRegion(mn, nodes, frames, rg[0], rg[1], index)) done++;
        }
        if (done == 0) return 0;
        // The stub marshals arrays, so it may need a deeper operand stack than the
        // original body. Give the verifier's analyzer enough headroom; the final
        // class write (COMPUTE_MAXS) computes the exact value.
        mn.maxStack = savedMaxStack + 16;

        // Fail-closed: verify the whole rewritten method; restore original on any doubt.
        String vr = dev.bastion.verify.BytecodeVerifier.verifyMethod(cn, mn);
        if (vr != null) {
            restoreBody(mn, original);
            inc(reasonHist, "partial_rollback");
            return 0;
        }
        return done;
    }

    /** Collect maximal single-entry/single-exit primitive regions as [startNode,endNode] (inclusive). */
    private static List<int[]> findRegions(AbstractInsnNode[] nodes, Frame<BasicValue>[] frames,
                                           Map<LabelNode, Integer> targetCount, Map<AbstractInsnNode, Integer> index) {
        List<int[]> out = new ArrayList<int[]>();
        int n = nodes.length;
        int i = 0;
        while (i < n) {
            // Region must start at a real, region-encodable op with an empty stack.
            if (nodes[i].getOpcode() < 0 || frames[i] == null || frames[i].getStackSize() != 0
                    || !isRegionOp(nodes[i]) || isReturn(nodes[i].getOpcode())) { i++; continue; }
            int start = i;
            int lastReal = i;
            int j = i;
            boolean ok = true;
            while (j < n) {
                AbstractInsnNode nd = nodes[j];
                int op = nd.getOpcode();
                if (op < 0) { j++; continue; } // labels/lines/frames
                if (isReturn(op) || !isRegionOp(nd)) break;
                lastReal = j;
                j++;
            }
            // Trim the region back to the LAST point where the stack is empty (so the
            // region is left with an empty stack). Scan real insns in (start..lastReal].
            int end = -1;
            // A cut is valid AFTER real insn k if the next real insn has empty stack,
            // or k is the terminal real op leaving stack empty. Find the furthest such k.
            int prevRealEnd = -1;
            for (int k = lastReal; k > start; k--) {
                if (nodes[k].getOpcode() < 0) continue;
                int nextReal = nextRealIndex(nodes, k + 1);
                boolean leavesEmpty = (nextReal == -1) || (frames[nextReal] != null && frames[nextReal].getStackSize() == 0);
                if (leavesEmpty) { end = k; break; }
            }
            if (end < 0) { i = lastReal + 1; continue; }

            if (regionValid(nodes, frames, targetCount, index, start, end)) {
                out.add(new int[] { start, end });
                i = end + 1;
            } else {
                i = start + 1;
            }
        }
        return out;
    }

    /** A region is valid iff single-entry, all internal branches internal, and worth it. */
    private static boolean regionValid(AbstractInsnNode[] nodes, Frame<BasicValue>[] frames,
                                       Map<LabelNode, Integer> targetCount, Map<AbstractInsnNode, Integer> index,
                                       int start, int end) {
        // The region's single exit is the first real instruction after it. An internal
        // branch may target inside the region (loops/ifs) or this one exit point; any
        // other out-of-region target would make it multi-exit and is refused.
        int exitReal = nextRealIndex(nodes, end + 1);
        int realCount = 0, storeCount = 0, branchCount = 0;
        for (int k = start; k <= end; k++) {
            AbstractInsnNode nd = nodes[k];
            int op = nd.getOpcode();
            if (op < 0) {
                // A label inside the region may only be targeted from WITHIN the region.
                if (nd instanceof LabelNode) {
                    Integer tc = targetCount.get((LabelNode) nd);
                    if (tc != null && tc > 0) {
                        if (labelTargetedFromOutside((LabelNode) nd, nodes, index, start, end)) return false;
                    }
                }
                continue;
            }
            realCount++;
            if (op == Opcodes.ISTORE || op == Opcodes.LSTORE || op == Opcodes.FSTORE
                    || op == Opcodes.DSTORE || op == Opcodes.IINC) storeCount++;
            if (nd instanceof JumpInsnNode) {
                branchCount++;
                Integer t = index.get(((JumpInsnNode) nd).label);
                if (t == null) return false;
                int tr = nextRealIndex(nodes, t);
                boolean internal = tr >= start && tr <= end;
                boolean isExit = tr == exitReal && exitReal >= 0;
                if (!internal && !isExit) return false; // multi-exit / escapes region
            }
        }
        if (realCount < MIN_REGION_REAL || storeCount == 0) return false;
        // The very first real op must not be a jump target from outside (single entry).
        // Leading labels belong to the region's entry; ensure none is externally targeted.
        for (int k = start; k <= end; k++) {
            if (nodes[k].getOpcode() >= 0) break;
            if (nodes[k] instanceof LabelNode && labelTargetedFromOutside((LabelNode) nodes[k], nodes, index, start, end)) return false;
        }
        return true;
    }

    private static boolean labelTargetedFromOutside(LabelNode label, AbstractInsnNode[] nodes,
                                                    Map<AbstractInsnNode, Integer> index, int start, int end) {
        for (AbstractInsnNode in : nodes) {
            Integer pos = index.get(in);
            boolean inside = pos != null && pos >= start && pos <= end;
            if (inside) continue;
            if (in instanceof JumpInsnNode && ((JumpInsnNode) in).label == label) return true;
            if (in instanceof TableSwitchInsnNode) {
                TableSwitchInsnNode s = (TableSwitchInsnNode) in;
                if (s.dflt == label) return true;
                for (LabelNode l : s.labels) if (l == label) return true;
            }
            if (in instanceof LookupSwitchInsnNode) {
                LookupSwitchInsnNode s = (LookupSwitchInsnNode) in;
                if (s.dflt == label) return true;
                for (LabelNode l : s.labels) if (l == label) return true;
            }
        }
        return false;
    }

    /** Rewrite region [start,end] into a runRegion call. Returns false if it declines. */
    private static boolean extractRegion(MethodNode mn, AbstractInsnNode[] nodes, Frame<BasicValue>[] frames,
                                         int start, int end, Map<AbstractInsnNode, Integer> index) {
        // Real instructions and internal-label indices.
        List<AbstractInsnNode> real = new ArrayList<AbstractInsnNode>();
        Map<LabelNode, Integer> regionLbl = new HashMap<LabelNode, Integer>();
        for (int k = start; k <= end; k++) {
            AbstractInsnNode nd = nodes[k];
            if (nd instanceof LabelNode) regionLbl.put((LabelNode) nd, real.size());
            else if (nd.getOpcode() >= 0) real.add(nd);
        }
        // Translate. Branches targeting the region's single exit encode to a
        // past-the-end index, so runRegion terminates and returns the locals.
        int exitIndex = real.size();
        List<int[]> prog = new ArrayList<int[]>();
        List<Long> lconsts = new ArrayList<Long>();
        for (AbstractInsnNode nd : real) {
            int[] enc = encodePrimitiveRegion(nd, regionLbl, exitIndex, lconsts);
            if (enc == null) return false;
            prog.add(enc);
        }
        // live-in: primitive locals defined at entry frame.
        Frame<BasicValue> entry = frames[start];
        Frame<BasicValue> exit;
        int nextReal = nextRealIndex(nodes, end + 1);
        exit = (nextReal == -1) ? null : frames[nextReal];
        int maxLocals = mn.maxLocals;
        List<int[]> liveIn = new ArrayList<int[]>(); // {slot, sort}
        for (int s = 0; s < entry.getLocals() && s < maxLocals; s++) {
            BasicValue v = entry.getLocal(s);
            Type t = v == null ? null : v.getType();
            if (t == null) continue;
            int sort = t.getSort();
            if (sort >= Type.BOOLEAN && sort <= Type.DOUBLE) liveIn.add(new int[] { s, sort });
        }
        // live-out: slots written in the region, typed by the store opcode (last write wins).
        Map<Integer, Integer> writeSort = new LinkedHashMap<Integer, Integer>();
        for (AbstractInsnNode nd : real) {
            int op = nd.getOpcode();
            if (op == Opcodes.ISTORE) writeSort.put(((VarInsnNode) nd).var, Type.INT);
            else if (op == Opcodes.LSTORE) writeSort.put(((VarInsnNode) nd).var, Type.LONG);
            else if (op == Opcodes.FSTORE) writeSort.put(((VarInsnNode) nd).var, Type.FLOAT);
            else if (op == Opcodes.DSTORE) writeSort.put(((VarInsnNode) nd).var, Type.DOUBLE);
            else if (op == Opcodes.IINC) { int var = ((IincInsnNode) nd).var; if (!writeSort.containsKey(var)) writeSort.put(var, Type.INT); }
        }
        if (writeSort.isEmpty()) return false;

        int[] flat = flattenPrimitive(prog);
        int tmp = mn.maxLocals;              // fresh slot for the returned locals array
        int nlocals = Math.max(mn.maxLocals, maxLocals);

        InsnList stub = new InsnList();
        // program int[]
        stub.add(intConst(flat.length));
        stub.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
        for (int i = 0; i < flat.length; i++) {
            stub.add(new InsnNode(Opcodes.DUP));
            stub.add(intConst(i));
            stub.add(intConst(flat[i]));
            stub.add(new InsnNode(Opcodes.IASTORE));
        }
        // locals long[nlocals], filled with live-in values (by entry type).
        stub.add(intConst(nlocals));
        stub.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_LONG));
        for (int[] li : liveIn) {
            int s = li[0], sort = li[1];
            stub.add(new InsnNode(Opcodes.DUP));
            stub.add(intConst(s));
            loadLocalAsBits(stub, s, sort);
            stub.add(new InsnNode(Opcodes.LASTORE));
        }
        // lconsts long[]
        stub.add(intConst(lconsts.size()));
        stub.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_LONG));
        for (int i = 0; i < lconsts.size(); i++) {
            stub.add(new InsnNode(Opcodes.DUP));
            stub.add(intConst(i));
            stub.add(new LdcInsnNode(lconsts.get(i)));
            stub.add(new InsnNode(Opcodes.LASTORE));
        }
        stub.add(intConst(nlocals));
        stub.add(new MethodInsnNode(Opcodes.INVOKESTATIC, VM, "runRegion", "([I[J[JI)[J", false));
        stub.add(new VarInsnNode(Opcodes.ASTORE, tmp));
        // write back live-out locals (by write type).
        for (Map.Entry<Integer, Integer> e : writeSort.entrySet()) {
            int s = e.getKey(), sort = e.getValue();
            stub.add(new VarInsnNode(Opcodes.ALOAD, tmp));
            stub.add(intConst(s));
            stub.add(new InsnNode(Opcodes.LALOAD));
            storeBitsToLocal(stub, s, sort);
        }

        // Splice: insert stub before `start`, then remove nodes[start..end].
        AbstractInsnNode anchor = nodes[start];
        mn.instructions.insertBefore(anchor, stub);
        for (int k = start; k <= end; k++) {
            mn.instructions.remove(nodes[k]);
        }
        mn.maxLocals = Math.max(mn.maxLocals, tmp + 1);
        return true;
    }

    /** Load local slot `s` (JVM sort) and convert to raw long bits on the stack. */
    private static void loadLocalAsBits(InsnList out, int s, int sort) {
        switch (sort) {
            case Type.LONG: out.add(new VarInsnNode(Opcodes.LLOAD, s)); break;
            case Type.FLOAT:
                out.add(new VarInsnNode(Opcodes.FLOAD, s));
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float", "floatToRawIntBits", "(F)I", false));
                out.add(new InsnNode(Opcodes.I2L));
                break;
            case Type.DOUBLE:
                out.add(new VarInsnNode(Opcodes.DLOAD, s));
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double", "doubleToRawLongBits", "(D)J", false));
                break;
            default:
                out.add(new VarInsnNode(Opcodes.ILOAD, s));
                out.add(new InsnNode(Opcodes.I2L));
                break;
        }
    }

    /** Convert raw long bits on the stack to `sort` and store into local slot `s`. */
    private static void storeBitsToLocal(InsnList out, int s, int sort) {
        switch (sort) {
            case Type.LONG: out.add(new VarInsnNode(Opcodes.LSTORE, s)); break;
            case Type.FLOAT:
                out.add(new InsnNode(Opcodes.L2I));
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float", "intBitsToFloat", "(I)F", false));
                out.add(new VarInsnNode(Opcodes.FSTORE, s));
                break;
            case Type.DOUBLE:
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double", "longBitsToDouble", "(J)D", false));
                out.add(new VarInsnNode(Opcodes.DSTORE, s));
                break;
            default:
                out.add(new InsnNode(Opcodes.L2I));
                out.add(new VarInsnNode(Opcodes.ISTORE, s));
                break;
        }
    }

    /**
     * Like encodePrimitive but branch targets are region-relative: an internal
     * target uses its region index; a target that left the region (its single exit,
     * already validated) encodes to {@code exitIndex} (past-the-end → terminate).
     */
    private static int[] encodePrimitiveRegion(AbstractInsnNode in, Map<LabelNode, Integer> regionLbl, int exitIndex, List<Long> lc) {
        if (in instanceof JumpInsnNode) {
            int pop = pBranchOp(in.getOpcode());
            if (pop < 0) return null;
            Integer t = regionLbl.get(((JumpInsnNode) in).label);
            int target = (t != null) ? t : exitIndex;
            return new int[] { pop, target, 0 };
        }
        return encodePrimitive(in, regionLbl, lc);
    }

    /** Map an ASM branch opcode to its primitive-engine logical opcode, or -1. */
    private static int pBranchOp(int op) {
        switch (op) {
            case Opcodes.GOTO: return P_GOTO;
            case Opcodes.IFEQ: return P_IFEQ;
            case Opcodes.IFNE: return P_IFNE;
            case Opcodes.IFLT: return P_IFLT;
            case Opcodes.IFGE: return P_IFGE;
            case Opcodes.IFGT: return P_IFGT;
            case Opcodes.IFLE: return P_IFLE;
            case Opcodes.IF_ICMPEQ: return P_ICMPEQ;
            case Opcodes.IF_ICMPNE: return P_ICMPNE;
            case Opcodes.IF_ICMPLT: return P_ICMPLT;
            case Opcodes.IF_ICMPGE: return P_ICMPGE;
            case Opcodes.IF_ICMPGT: return P_ICMPGT;
            case Opcodes.IF_ICMPLE: return P_ICMPLE;
            default: return -1;
        }
    }

    /**
     * True iff this instruction may appear inside a virtualizable primitive region:
     * a pure primitive const/load/store/arith/convert/compare, an INT-conditioned
     * branch or GOTO, or IINC. Excludes returns, reference ops, field/invoke/array,
     * new/checkcast, switch, monitor, invokedynamic, and category-2 stack juggling.
     */
    private static boolean isRegionOp(AbstractInsnNode in) {
        int op = in.getOpcode();
        switch (op) {
            // int / primitive constants and typed load/store
            case Opcodes.ICONST_M1: case Opcodes.ICONST_0: case Opcodes.ICONST_1: case Opcodes.ICONST_2:
            case Opcodes.ICONST_3: case Opcodes.ICONST_4: case Opcodes.ICONST_5:
            case Opcodes.BIPUSH: case Opcodes.SIPUSH:
            case Opcodes.LCONST_0: case Opcodes.LCONST_1:
            case Opcodes.FCONST_0: case Opcodes.FCONST_1: case Opcodes.FCONST_2:
            case Opcodes.DCONST_0: case Opcodes.DCONST_1:
            case Opcodes.ILOAD: case Opcodes.LLOAD: case Opcodes.FLOAD: case Opcodes.DLOAD:
            case Opcodes.ISTORE: case Opcodes.LSTORE: case Opcodes.FSTORE: case Opcodes.DSTORE:
            case Opcodes.POP: case Opcodes.DUP:
            // arithmetic
            case Opcodes.IADD: case Opcodes.ISUB: case Opcodes.IMUL: case Opcodes.IDIV: case Opcodes.IREM:
            case Opcodes.INEG: case Opcodes.IAND: case Opcodes.IOR: case Opcodes.IXOR:
            case Opcodes.ISHL: case Opcodes.ISHR: case Opcodes.IUSHR:
            case Opcodes.LADD: case Opcodes.LSUB: case Opcodes.LMUL: case Opcodes.LDIV: case Opcodes.LREM:
            case Opcodes.LNEG: case Opcodes.LAND: case Opcodes.LOR: case Opcodes.LXOR:
            case Opcodes.LSHL: case Opcodes.LSHR: case Opcodes.LUSHR:
            case Opcodes.FADD: case Opcodes.FSUB: case Opcodes.FMUL: case Opcodes.FDIV: case Opcodes.FREM: case Opcodes.FNEG:
            case Opcodes.DADD: case Opcodes.DSUB: case Opcodes.DMUL: case Opcodes.DDIV: case Opcodes.DREM: case Opcodes.DNEG:
            // conversions & comparisons
            case Opcodes.I2L: case Opcodes.I2F: case Opcodes.I2D: case Opcodes.L2I: case Opcodes.L2F: case Opcodes.L2D:
            case Opcodes.F2I: case Opcodes.F2L: case Opcodes.F2D: case Opcodes.D2I: case Opcodes.D2L: case Opcodes.D2F:
            case Opcodes.I2B: case Opcodes.I2C: case Opcodes.I2S:
            case Opcodes.LCMP: case Opcodes.FCMPL: case Opcodes.FCMPG: case Opcodes.DCMPL: case Opcodes.DCMPG:
            // int-conditioned control flow (targets validated separately) + iinc
            case Opcodes.GOTO:
            case Opcodes.IFEQ: case Opcodes.IFNE: case Opcodes.IFLT: case Opcodes.IFGE: case Opcodes.IFGT: case Opcodes.IFLE:
            case Opcodes.IF_ICMPEQ: case Opcodes.IF_ICMPNE: case Opcodes.IF_ICMPLT:
            case Opcodes.IF_ICMPGE: case Opcodes.IF_ICMPGT: case Opcodes.IF_ICMPLE:
            case Opcodes.IINC:
                return true;
            case Opcodes.LDC: {
                Object c = ((LdcInsnNode) in).cst;
                return c instanceof Integer || c instanceof Long || c instanceof Float || c instanceof Double;
            }
            default:
                return false;
        }
    }

    private static boolean isReturn(int op) {
        return op == Opcodes.IRETURN || op == Opcodes.LRETURN || op == Opcodes.FRETURN
                || op == Opcodes.DRETURN || op == Opcodes.ARETURN || op == Opcodes.RETURN;
    }

    private static int nextRealIndex(AbstractInsnNode[] nodes, int from) {
        for (int i = from; i < nodes.length; i++) if (nodes[i].getOpcode() >= 0) return i;
        return -1;
    }

    // --- Equivalence Simulation for Pure Int Methods ---
    static final class SimLoader extends ClassLoader {
        private final Map<String, byte[]> defs;
        SimLoader(ClassLoader parent, Map<String, byte[]> defs) { super(parent); this.defs = defs; }
        @Override protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            synchronized (getClassLoadingLock(name)) {
                Class<?> c = findLoadedClass(name);
                if (c == null && defs.containsKey(name)) {
                    byte[] b = defs.get(name);
                    c = defineClass(name, b, 0, b.length);
                }
                if (c == null) c = super.loadClass(name, false);
                if (resolve) resolveClass(c);
                return c;
            }
        }
    }

    private static int simCtr = 0;

    private static boolean simulateEquivalent(final MethodNode original, final MethodNode transformed) {
        try {
            final String on = "bastion/vm/SimO" + simCtr;
            final String vn = "bastion/vm/SimV" + (simCtr++);
            byte[] ob = buildSim(on, original);
            byte[] vb = buildSim(vn, transformed);
            Map<String, byte[]> defsO = new HashMap<String, byte[]>();
            defsO.put(on.replace('/', '.'), ob);
            Map<String, byte[]> defsV = new HashMap<String, byte[]>();
            defsV.put(vn.replace('/', '.'), vb);
            // Register the patched VM under its ACTUAL (possibly renamed) name: the
            // transformed body invokes VM.run, and when the pipeline renames the VM
            // class (-Dbastion.vm.class) the patched bytes carry that name — keying
            // it as "bastion.BastionVM" would leave the equivalence run unable to
            // load the VM, forcing every pure-int method to fall back.
            defsV.put(VM.replace('/', '.'), patchedVm);
            ClassLoader parent = Virtualize.class.getClassLoader();
            final Method mo = new SimLoader(parent, defsO).loadClass(on.replace('/', '.')).getDeclaredMethod("m", paramClasses(original.desc));
            final Method mv = new SimLoader(parent, defsV).loadClass(vn.replace('/', '.')).getDeclaredMethod("m", paramClasses(original.desc));
            mo.setAccessible(true);
            mv.setAccessible(true);
            final Object[][] vectors = inputVectors(original.desc);
            final boolean[] ok = { true };
            Thread t = new Thread(new Runnable() {
                public void run() {
                    for (Object[] args : vectors) {
                        Object r1 = invokeCapture(mo, args);
                        Object r2 = invokeCapture(mv, args);
                        if (!equalResult(r1, r2)) { ok[0] = false; return; }
                    }
                }
            });
            t.setDaemon(true);
            t.start();
            t.join(3000);
            if (t.isAlive()) return false;
            return ok[0];
        } catch (Throwable any) {
            return false;
        }
    }

    private static byte[] buildSim(String internalName, MethodNode src) {
        ClassNode c = new ClassNode();
        c.version = Opcodes.V1_8;
        c.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL;
        c.name = internalName;
        c.superName = "java/lang/Object";
        MethodNode m = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "m", src.desc, null, null);
        src.accept(m);
        c.methods.add(m);
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        c.accept(cw);
        return cw.toByteArray();
    }

    private static Class<?>[] paramClasses(String desc) {
        Type[] args = Type.getArgumentTypes(desc);
        Class<?>[] out = new Class<?>[args.length];
        for (int i = 0; i < args.length; i++) out[i] = primitiveClass(args[i].getSort());
        return out;
    }

    private static Class<?> primitiveClass(int sort) {
        switch (sort) {
            case Type.BOOLEAN: return boolean.class;
            case Type.CHAR: return char.class;
            case Type.BYTE: return byte.class;
            case Type.SHORT: return short.class;
            case Type.INT: return int.class;
            case Type.LONG: return long.class;
            case Type.FLOAT: return float.class;
            case Type.DOUBLE: return double.class;
            default: return int.class;
        }
    }

    /**
     * Deterministic input vectors covering type-appropriate edge cases (overflow
     * boundaries, division-by-zero, and for float/double NaN/±Inf/±0.0) plus a
     * fixed-seed random sweep. Each interesting index sets every argument to that
     * type's k-th edge value; this is a strong equivalence oracle, and any miss
     * simply causes a conservative fallback (never an unsafe commit).
     */
    private static Object[][] inputVectors(String desc) {
        Type[] args = Type.getArgumentTypes(desc);
        int arity = args.length;
        if (arity == 0) return new Object[][] { new Object[0] };
        Random r = new Random(0x5EEDL);
        List<Object[]> rows = new ArrayList<Object[]>();
        for (int k = 0; k < 20; k++) {
            Object[] row = new Object[arity];
            for (int i = 0; i < arity; i++) row[i] = interestingValue(args[i].getSort(), k);
            rows.add(row);
        }
        for (int n = 0; n < 60; n++) {
            Object[] row = new Object[arity];
            for (int i = 0; i < arity; i++) row[i] = randomValue(args[i].getSort(), r);
            rows.add(row);
        }
        return rows.toArray(new Object[rows.size()][]);
    }

    // Int edge values are magnitude-bounded (<= 1,000,000): a raw int argument is
    // frequently a loop bound, and feeding 2^31 would make a correct loop method
    // run for billions of iterations and time the oracle out (a spurious fallback).
    // Arithmetic overflow is still exercised — by the multiply/shift chains inside
    // the methods themselves, and by the LONG edges below — and every VM primitive
    // op delegates to the native Java operator, so extreme inputs add no correctness
    // signal the native operator does not already guarantee.
    private static final int[] INT_EDGES = { 0, 1, -1, 2, 3, 7, 42, 100, -100, 255, -255,
            65535, 1000000, -1000000, 31, 32, 63, 128, -128, 7 };
    private static final long[] LONG_EDGES = { 0L, 1L, -1L, 2L, 42L, -42L, Long.MAX_VALUE, Long.MIN_VALUE,
            0x7FFFFFFFFFFFFFFFL, 0x8000000000000000L, 4294967296L, -4294967296L, 1000000007L, -1000000007L,
            255L, 63L, 64L, 100L, -100L, 3L };
    private static final float[] FLOAT_EDGES = { 0f, -0f, 1f, -1f, 2f, 0.5f, -0.5f, 3.14159f, Float.NaN,
            Float.POSITIVE_INFINITY, Float.NEGATIVE_INFINITY, Float.MAX_VALUE, Float.MIN_VALUE, 1e30f, -1e30f,
            100f, -100f, 42.5f, 0.1f, 1e-30f };
    private static final double[] DOUBLE_EDGES = { 0d, -0d, 1d, -1d, 2d, 0.5d, -0.5d, 3.141592653589793d, Double.NaN,
            Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY, Double.MAX_VALUE, Double.MIN_VALUE, 1e300d, -1e300d,
            100d, -100d, 42.5d, 0.1d, 1e-300d };

    private static Object interestingValue(int sort, int k) {
        switch (sort) {
            case Type.BOOLEAN: return (k & 1) == 1;
            case Type.CHAR: return (char) (INT_EDGES[k % INT_EDGES.length] & 0xFFFF);
            case Type.BYTE: return (byte) INT_EDGES[k % INT_EDGES.length];
            case Type.SHORT: return (short) INT_EDGES[k % INT_EDGES.length];
            case Type.INT: return INT_EDGES[k % INT_EDGES.length];
            case Type.LONG: return LONG_EDGES[k % LONG_EDGES.length];
            case Type.FLOAT: return FLOAT_EDGES[k % FLOAT_EDGES.length];
            case Type.DOUBLE: return DOUBLE_EDGES[k % DOUBLE_EDGES.length];
            default: return 0;
        }
    }

    private static Object randomValue(int sort, Random r) {
        switch (sort) {
            case Type.BOOLEAN: return r.nextBoolean();
            case Type.CHAR: return (char) r.nextInt(0x10000);
            case Type.BYTE: return (byte) r.nextInt();
            case Type.SHORT: return (short) r.nextInt();
            case Type.INT: return r.nextInt(2000001) - 1000000; // bounded (see INT_EDGES)
            case Type.LONG: return r.nextLong();
            case Type.FLOAT: {
                int pick = r.nextInt(6);
                if (pick == 0) return Float.intBitsToFloat(r.nextInt()); // any bit pattern (incl NaN)
                return (r.nextFloat() - 0.5f) * (float) Math.pow(10, r.nextInt(20) - 6);
            }
            case Type.DOUBLE: {
                int pick = r.nextInt(6);
                if (pick == 0) return Double.longBitsToDouble(r.nextLong());
                return (r.nextDouble() - 0.5d) * Math.pow(10, r.nextInt(40) - 12);
            }
            default: return 0;
        }
    }

    private static Object invokeCapture(Method m, Object[] args) {
        try {
            return m.invoke(null, args);
        } catch (InvocationTargetException ite) {
            return ite.getCause() == null ? ite : ite.getCause();
        } catch (Throwable t) {
            return t;
        }
    }

    private static boolean equalResult(Object r1, Object r2) {
        if (r1 == null && r2 == null) return true;
        if (r1 instanceof Throwable && r2 instanceof Throwable) {
            return r1.getClass().equals(r2.getClass());
        }
        if (r1 == null || r2 == null) return false;
        return r1.equals(r2);
    }

    private static String buildReport() {
        StringBuilder b = new StringBuilder();
        b.append('{');
        b.append("\"mode\":").append(str(mode)).append(',');
        b.append("\"analyzed\":").append(analyzed).append(',');
        b.append("\"eligible\":").append(eligible).append(',');
        b.append("\"selected\":").append(selected).append(',');
        b.append("\"virtualized\":").append(virtualized).append(',');
        b.append("\"partialMethods\":").append(partialMethods).append(',');
        b.append("\"partialRegions\":").append(partialRegions).append(',');
        b.append("\"fallback\":").append(fallback).append(',');
        int cov = analyzed == 0 ? 0 : (int) Math.round(virtualized * 100.0 / analyzed);
        b.append("\"coveragePct\":").append(cov).append(',');
        b.append("\"reasons\":").append(histJson(reasonHist)).append(',');
        b.append("\"categories\":").append(histJson(categoryHist)).append(',');
        b.append("\"methods\":[");
        List<MethodRecord> ordered = new ArrayList<MethodRecord>(records);
        ordered.sort(new java.util.Comparator<MethodRecord>() {
            public int compare(MethodRecord x, MethodRecord y) { return rank(x) - rank(y); }
        });
        int limit = Math.min(ordered.size(), 400);
        for (int i = 0; i < limit; i++) {
            MethodRecord r = ordered.get(i);
            if (i > 0) b.append(',');
            b.append('{')
             .append("\"owner\":").append(str(r.owner)).append(',')
             .append("\"name\":").append(str(r.name)).append(',')
             .append("\"desc\":").append(str(r.desc)).append(',')
             .append("\"decision\":").append(str(r.decision)).append(',')
             .append("\"reason\":").append(str(r.reason)).append(',')
             .append("\"category\":").append(str(r.category)).append(',')
             .append("\"score\":").append(r.score)
             .append('}');
        }
        b.append("]}");
        return b.toString();
    }

    private static int rank(MethodRecord r) {
        if ("VIRTUALIZE".equals(r.decision)) return 0;
        if ("FALLBACK".equals(r.decision)) return 1;
        return 2;
    }

    private static String histJson(Map<String, Integer> m) {
        StringBuilder b = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Integer> e : m.entrySet()) {
            if (!first) b.append(',');
            first = false;
            b.append(str(e.getKey())).append(':').append(e.getValue());
        }
        return b.append('}').toString();
    }

    private static String str(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c == '\n') b.append("\\n");
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    private static byte[] patchVm(byte[] vmBytes) {
        // Route through the version-adapting reader: a VM class compiled by a newer
        // JDK than the bundled ASM natively parses (e.g. Java 25 / v69 vs ASM's v67)
        // must not hard-crash the whole virtualization pass.
        ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(vmBytes, "bastion/BastionVM");
        ClassNode cn = new ClassNode();
        cr.accept(cn, 0);
        if (VM != null && !VM.equals("bastion/BastionVM")) {
            cn.name = VM;
        }
        int[] want = { 0x51515151, 0x52525252, 0x53535353 };
        int[] val = { A, MINV, K };
        boolean[] done = new boolean[3];
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
                if (in instanceof LdcInsnNode && ((LdcInsnNode) in).cst instanceof Integer) {
                    int c = (Integer) ((LdcInsnNode) in).cst;
                    for (int i = 0; i < 3; i++) if (c == want[i]) { ((LdcInsnNode) in).cst = val[i]; done[i] = true; }
                }
            }
        }
        for (int i = 0; i < 3; i++) if (!done[i]) throw new IllegalStateException("VM sentinel " + i + " not found");
        ClassWriter cw = new ClassWriter(0);
        cn.accept(cw);
        // Preserve the VM class's original version header (the reader may have
        // temporarily down-adapted it for parsing).
        return dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(vmBytes, cw.toByteArray());
    }

    /** Parse the build seed leniently: full/partial hex, else a stable FNV hash. */
    private static long parseSeed(String hex) {
        if (hex == null) return 0x9E3779B97F4A7C15L;
        try {
            String h = hex.length() > 16 ? hex.substring(0, 16) : hex;
            return Long.parseUnsignedLong(h, 16);
        } catch (Throwable t) {
            long acc = 0xCBF29CE484222325L;
            for (int i = 0; i < hex.length(); i++) { acc ^= hex.charAt(i); acc *= 0x100000001B3L; }
            return acc;
        }
    }

    private static int modInverse(int a, int mod) {
        int t = 0, newt = 1, r = mod, newr = a;
        while (newr != 0) {
            int q = r / newr;
            int tmp = t - q * newt; t = newt; newt = tmp;
            tmp = r - q * newr; r = newr; newr = tmp;
        }
        if (t < 0) t += mod;
        return t & (mod - 1);
    }

    private static byte[] loadVmResource(String path) throws Exception {
        if (path != null) return Files.readAllBytes(Paths.get(path));
        try (InputStream in = Virtualize.class.getResourceAsStream("/bastion/BastionVM.class")) {
            if (in == null) throw new IllegalStateException("BastionVM.class not on classpath");
            return readAll(in);
        }
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    /** Fixed zip-entry timestamp so identical input+seed yields byte-identical jars. */
    private static final long FIXED_ENTRY_TIME = 1000L * 60 * 60 * 24 * 365 * 10; // 1980-ish, deterministic

    private static void writeEntry(ZipOutputStream out, String name, byte[] data) throws Exception {
        ZipEntry e = new ZipEntry(name);
        e.setTime(FIXED_ENTRY_TIME);
        out.putNextEntry(e);
        out.write(data);
        out.closeEntry();
    }

    private Virtualize() {}
}
