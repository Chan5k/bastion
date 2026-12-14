package dev.bastion.audit;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * READ-ONLY VM coverage audit (no bytecode is transformed or written).
 *
 * Classifies every method in a corpus of jars/dirs by the SAME eligibility rules
 * the real {@code dev.bastion.vm.Virtualize} transformer applies, and aggregates
 * the reasons methods are refused so VM expansion can be data-driven. The set of
 * VM-encodable opcodes below is kept in lock-step with {@code Virtualize.encode}
 * (any opcode that method translates, and nothing else).
 *
 *   java -cp Main.jar:asm... dev.bastion.audit.VmCoverageAudit <jarOrDir> [<jarOrDir> ...]
 */
public final class VmCoverageAudit {

    // --- aggregate counters ---------------------------------------------------
    private static long classesScanned, classesWithEligible;
    private static long methodsScanned, methodsEligible, methodsPureInt;
    private static long methodsPrimitiveEligible; // NEW: pure-primitive (long/float/double) static methods
    private static long insnsTotal, insnsInEligible;
    // First-rejection-reason histogram (the TOP BLOCKERS view).
    private static final Map<String, long[]> reason = new TreeMap<String, long[]>();
    // Independent capability presence across ALL scanned methods (a method can hit many).
    private static final Map<String, long[]> capability = new TreeMap<String, long[]>();
    // Partial-virtualization opportunity: methods rejected only for calls/fields/arrays
    // that still contain a substantial pure-primitive-computation core.
    private static long partialCandidates;

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("usage: VmCoverageAudit <jarOrDir> [<jarOrDir> ...]");
            System.exit(2);
        }
        for (String a : args) scanPath(Paths.get(a));

        StringBuilder b = new StringBuilder();
        b.append("=== BASTION VM COVERAGE AUDIT (read-only) ===\n");
        b.append("classesScanned=").append(classesScanned).append('\n');
        b.append("classesWithEligibleMethod=").append(classesWithEligible).append('\n');
        b.append("methodsScanned=").append(methodsScanned).append('\n');
        b.append("methodsEligible(int/ref translator)=").append(methodsEligible)
         .append(" (pureInt=").append(methodsPureInt).append(")\n");
        b.append("methodsEligible(NEW primitive engine, long/float/double)=").append(methodsPrimitiveEligible).append('\n');
        long totalEligible = methodsEligible + methodsPrimitiveEligible;
        b.append("methodsEligibleTOTAL=").append(totalEligible)
         .append(" methodCoveragePct=").append(pct(totalEligible, methodsScanned)).append("%")
         .append(" (was ").append(pct(methodsEligible, methodsScanned)).append("%)\n");
        b.append("partialVirtualizationCandidates=").append(partialCandidates)
         .append(" (").append(pct(partialCandidates, methodsScanned)).append("% of methods)\n");
        b.append("instructionsTotal=").append(insnsTotal)
         .append(" instructionsInEligibleMethods=").append(insnsInEligible)
         .append(" (").append(pct(insnsInEligible, insnsTotal)).append("%)\n");

        b.append("\n--- TOP BLOCKERS (first rejection reason, sorted by frequency) ---\n");
        List<Map.Entry<String, long[]>> reasons = new ArrayList<Map.Entry<String, long[]>>(reason.entrySet());
        reasons.sort((x, y) -> Long.compare(y.getValue()[0], x.getValue()[0]));
        for (Map.Entry<String, long[]> e : reasons) {
            b.append(String.format("  %-28s %8d  (%s%% of methods)%n", e.getKey(), e.getValue()[0], pct(e.getValue()[0], methodsScanned)));
        }

        b.append("\n--- CAPABILITY PRESENCE (independent; a method may hit several) ---\n");
        List<Map.Entry<String, long[]>> caps = new ArrayList<Map.Entry<String, long[]>>(capability.entrySet());
        caps.sort((x, y) -> Long.compare(y.getValue()[0], x.getValue()[0]));
        for (Map.Entry<String, long[]> e : caps) {
            b.append(String.format("  %-28s %8d  (%s%% of methods)%n", e.getKey(), e.getValue()[0], pct(e.getValue()[0], methodsScanned)));
        }
        String out = b.toString();
        System.out.println(out);
        String reportPath = System.getProperty("bastion.audit.report");
        if (reportPath != null) Files.write(Paths.get(reportPath), out.getBytes("UTF-8"));
    }

    private static void scanPath(Path p) throws Exception {
        if (Files.isDirectory(p)) {
            for (Path c : (Iterable<Path>) Files.walk(p)::iterator) {
                String n = c.toString();
                if (n.endsWith(".jar")) scanJar(c);
                else if (n.endsWith(".class")) scanClass(Files.readAllBytes(c));
            }
        } else if (p.toString().endsWith(".jar")) {
            scanJar(p);
        } else if (p.toString().endsWith(".class")) {
            scanClass(Files.readAllBytes(p));
        }
    }

    private static void scanJar(Path jar) {
        try (ZipFile zip = new ZipFile(jar.toFile())) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory() || !e.getName().endsWith(".class")) continue;
                try (InputStream in = zip.getInputStream(e)) {
                    scanClass(in.readAllBytes());
                } catch (Throwable ignore) { /* skip unreadable */ }
            }
        } catch (Throwable ignore) { /* skip unreadable jar */ }
    }

    private static void scanClass(byte[] bytes) {
        ClassNode cn;
        try {
            ClassReader cr = new ClassReader(bytes);
            cn = new ClassNode();
            cr.accept(cn, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        } catch (Throwable t) {
            return; // version we can't parse etc. — not counted
        }
        classesScanned++;
        boolean interfaceOrAnn = (cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION)) != 0;
        boolean anyEligible = false;
        for (MethodNode mn : cn.methods) {
            methodsScanned++;
            int cnt = realInsnCount(mn);
            insnsTotal += cnt;
            recordCapabilities(mn);
            String r = rejectionReason(cn, mn, interfaceOrAnn);
            if (r == null) {
                methodsEligible++;
                insnsInEligible += cnt;
                if (isPureInt(mn)) methodsPureInt++;
                anyEligible = true;
                bump(reason, "ELIGIBLE");
            } else {
                bump(reason, r);
                if (isPrimitiveEligible(cn, mn, interfaceOrAnn)) { methodsPrimitiveEligible++; anyEligible = true; }
                else if (isPartialCandidate(cn, mn, r)) partialCandidates++;
            }
        }
        if (anyEligible) classesWithEligible++;
    }

    // --- eligibility (mirrors Virtualize) ------------------------------------

    /** @return null if fully VM-eligible, else the first rejection reason. */
    private static String rejectionReason(ClassNode cn, MethodNode mn, boolean interfaceOrAnn) {
        if (interfaceOrAnn) return "interface_or_annotation";
        if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return "abstract_or_native";
        if ("<clinit>".equals(mn.name)) return "static_initializer";
        if ("<init>".equals(mn.name)) return "constructor";
        if (isCallback(mn)) return "minecraft_callback";
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) return "exception_handlers";
        String op = firstUnsupportedOpcodeKind(mn);
        if (op != null) return op;
        if (realInsnCount(mn) == 0) return "empty_body";
        return null;
    }

    /** The first opcode Virtualize.encode() cannot translate, bucketed by family. */
    private static String firstUnsupportedOpcodeKind(MethodNode mn) {
        for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
            if (in.getOpcode() < 0) continue;
            if (!encodable(in.getOpcode())) return bucket(in);
        }
        return null;
    }

    /** EXACTLY the opcode set Virtualize.encode() translates today. */
    private static boolean encodable(int op) {
        switch (op) {
            case Opcodes.ACONST_NULL:
            case Opcodes.ICONST_M1: case Opcodes.ICONST_0: case Opcodes.ICONST_1:
            case Opcodes.ICONST_2: case Opcodes.ICONST_3: case Opcodes.ICONST_4: case Opcodes.ICONST_5:
            case Opcodes.BIPUSH: case Opcodes.SIPUSH: case Opcodes.LDC:
            case Opcodes.ILOAD: case Opcodes.ALOAD: case Opcodes.ISTORE: case Opcodes.ASTORE:
            case Opcodes.IADD: case Opcodes.ISUB: case Opcodes.IMUL: case Opcodes.IDIV: case Opcodes.IREM:
            case Opcodes.INEG: case Opcodes.IAND: case Opcodes.IOR: case Opcodes.IXOR:
            case Opcodes.ISHL: case Opcodes.ISHR: case Opcodes.IUSHR:
            case Opcodes.DUP: case Opcodes.POP:
            case Opcodes.IRETURN: case Opcodes.ARETURN: case Opcodes.RETURN: case Opcodes.IINC:
            case Opcodes.GOTO:
            case Opcodes.IFEQ: case Opcodes.IFNE: case Opcodes.IFLT: case Opcodes.IFGE: case Opcodes.IFGT: case Opcodes.IFLE:
            case Opcodes.IF_ICMPEQ: case Opcodes.IF_ICMPNE: case Opcodes.IF_ICMPLT:
            case Opcodes.IF_ICMPGE: case Opcodes.IF_ICMPGT: case Opcodes.IF_ICMPLE:
            case Opcodes.IFNULL: case Opcodes.IFNONNULL: case Opcodes.IF_ACMPEQ: case Opcodes.IF_ACMPNE:
                return true;
            default:
                return false;
        }
    }

    /**
     * Mirrors {@code Virtualize.tryPrimitiveVirtualize} static eligibility: a
     * static, pure-primitive-signature method whose every opcode the primitive
     * engine can translate. (The runtime equivalence gate is applied later by the
     * transformer; this counts the translatable opportunity.)
     */
    private static boolean isPrimitiveEligible(ClassNode cn, MethodNode mn, boolean interfaceOrAnn) {
        if (interfaceOrAnn) return false;
        if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_STATIC)) != Opcodes.ACC_STATIC) return false;
        if ("<clinit>".equals(mn.name) || "<init>".equals(mn.name)) return false;
        if (isCallback(mn)) return false;
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) return false;
        Type ret = Type.getReturnType(mn.desc);
        if (!(ret.getSort() == Type.VOID || (ret.getSort() >= Type.BOOLEAN && ret.getSort() <= Type.DOUBLE))) return false;
        for (Type a : Type.getArgumentTypes(mn.desc)) {
            if (!(a.getSort() >= Type.BOOLEAN && a.getSort() <= Type.DOUBLE)) return false;
        }
        boolean any = false;
        for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
            if (in.getOpcode() < 0) continue;
            any = true;
            if (!primitiveEncodable(in)) return false;
        }
        return any;
    }

    /** EXACTLY the opcode set Virtualize.encodePrimitive() translates. */
    private static boolean primitiveEncodable(AbstractInsnNode in) {
        int op = in.getOpcode();
        if (encodable(op)) {
            // int/ref-shared forms the primitive engine also handles, minus reference ops.
            switch (op) {
                case Opcodes.ACONST_NULL: case Opcodes.ALOAD: case Opcodes.ASTORE:
                case Opcodes.ARETURN: case Opcodes.IFNULL: case Opcodes.IFNONNULL:
                case Opcodes.IF_ACMPEQ: case Opcodes.IF_ACMPNE:
                    return false; // reference ops -> not a primitive computation
                case Opcodes.LDC: {
                    Object c = ((org.objectweb.asm.tree.LdcInsnNode) in).cst;
                    return c instanceof Integer || c instanceof Long || c instanceof Float || c instanceof Double;
                }
                default: return true;
            }
        }
        switch (op) {
            case Opcodes.LCONST_0: case Opcodes.LCONST_1:
            case Opcodes.FCONST_0: case Opcodes.FCONST_1: case Opcodes.FCONST_2:
            case Opcodes.DCONST_0: case Opcodes.DCONST_1:
            case Opcodes.LLOAD: case Opcodes.FLOAD: case Opcodes.DLOAD:
            case Opcodes.LSTORE: case Opcodes.FSTORE: case Opcodes.DSTORE:
            case Opcodes.LADD: case Opcodes.LSUB: case Opcodes.LMUL: case Opcodes.LDIV: case Opcodes.LREM:
            case Opcodes.LNEG: case Opcodes.LAND: case Opcodes.LOR: case Opcodes.LXOR:
            case Opcodes.LSHL: case Opcodes.LSHR: case Opcodes.LUSHR:
            case Opcodes.FADD: case Opcodes.FSUB: case Opcodes.FMUL: case Opcodes.FDIV: case Opcodes.FREM: case Opcodes.FNEG:
            case Opcodes.DADD: case Opcodes.DSUB: case Opcodes.DMUL: case Opcodes.DDIV: case Opcodes.DREM: case Opcodes.DNEG:
            case Opcodes.I2L: case Opcodes.I2F: case Opcodes.I2D: case Opcodes.L2I: case Opcodes.L2F: case Opcodes.L2D:
            case Opcodes.F2I: case Opcodes.F2L: case Opcodes.F2D: case Opcodes.D2I: case Opcodes.D2L: case Opcodes.D2F:
            case Opcodes.I2B: case Opcodes.I2C: case Opcodes.I2S:
            case Opcodes.LCMP: case Opcodes.FCMPL: case Opcodes.FCMPG: case Opcodes.DCMPL: case Opcodes.DCMPG:
            case Opcodes.LRETURN: case Opcodes.FRETURN: case Opcodes.DRETURN:
                return true;
            default:
                return false;
        }
    }

    private static String bucket(AbstractInsnNode in) {
        int op = in.getOpcode();
        switch (op) {
            case Opcodes.INVOKEVIRTUAL: case Opcodes.INVOKESTATIC:
            case Opcodes.INVOKEINTERFACE: case Opcodes.INVOKESPECIAL:
                return "op_invoke";
            case Opcodes.INVOKEDYNAMIC: return "op_invokedynamic";
            case Opcodes.GETFIELD: case Opcodes.PUTFIELD:
            case Opcodes.GETSTATIC: case Opcodes.PUTSTATIC:
                return "op_field_access";
            case Opcodes.IALOAD: case Opcodes.LALOAD: case Opcodes.FALOAD: case Opcodes.DALOAD:
            case Opcodes.AALOAD: case Opcodes.BALOAD: case Opcodes.CALOAD: case Opcodes.SALOAD:
            case Opcodes.IASTORE: case Opcodes.LASTORE: case Opcodes.FASTORE: case Opcodes.DASTORE:
            case Opcodes.AASTORE: case Opcodes.BASTORE: case Opcodes.CASTORE: case Opcodes.SASTORE:
            case Opcodes.ARRAYLENGTH: case Opcodes.NEWARRAY: case Opcodes.ANEWARRAY:
            case Opcodes.MULTIANEWARRAY:
                return "op_array";
            case Opcodes.NEW: return "op_new_object";
            case Opcodes.CHECKCAST: case Opcodes.INSTANCEOF: return "op_checkcast_instanceof";
            case Opcodes.ATHROW: return "op_athrow";
            case Opcodes.MONITORENTER: case Opcodes.MONITOREXIT: return "op_monitor";
            case Opcodes.TABLESWITCH: case Opcodes.LOOKUPSWITCH: return "op_switch";
            case Opcodes.JSR: case Opcodes.RET: return "op_jsr_ret";
            default:
                if (isLongFloatDouble(op)) return "op_long_float_double";
                if (op == Opcodes.DUP_X1 || op == Opcodes.DUP_X2 || op == Opcodes.DUP2
                        || op == Opcodes.DUP2_X1 || op == Opcodes.DUP2_X2 || op == Opcodes.SWAP || op == Opcodes.POP2)
                    return "op_stack_shape";
                if (op == Opcodes.I2B || op == Opcodes.I2C || op == Opcodes.I2S) return "op_int_narrowing_conv";
                return "op_other";
        }
    }

    private static boolean isLongFloatDouble(int op) {
        return (op >= Opcodes.LADD && op <= Opcodes.DREM)      // long/float/double arithmetic
                || (op >= Opcodes.LNEG && op <= Opcodes.DNEG)
                || (op >= Opcodes.LSHL && op <= Opcodes.LXOR)
                || (op >= Opcodes.I2L && op <= Opcodes.I2D)     // conversions
                || (op >= Opcodes.L2I && op <= Opcodes.D2F)
                || op == Opcodes.LCMP || (op >= Opcodes.FCMPL && op <= Opcodes.DCMPG)
                || (op >= Opcodes.LCONST_0 && op <= Opcodes.DCONST_1)
                || (op >= Opcodes.LLOAD && op <= Opcodes.DLOAD)
                || (op >= Opcodes.LSTORE && op <= Opcodes.DSTORE)
                || (op >= Opcodes.LRETURN && op <= Opcodes.DRETURN);
    }

    private static void recordCapabilities(MethodNode mn) {
        boolean invoke = false, field = false, array = false, indy = false, monitor = false,
                sw = false, athrow = false, lfd = false, newobj = false, cast = false, tc = false;
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) tc = true;
        for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
            int op = in.getOpcode();
            if (op < 0) continue;
            switch (op) {
                case Opcodes.INVOKEVIRTUAL: case Opcodes.INVOKESTATIC:
                case Opcodes.INVOKEINTERFACE: case Opcodes.INVOKESPECIAL: invoke = true; break;
                case Opcodes.INVOKEDYNAMIC: indy = true; break;
                case Opcodes.GETFIELD: case Opcodes.PUTFIELD:
                case Opcodes.GETSTATIC: case Opcodes.PUTSTATIC: field = true; break;
                case Opcodes.MONITORENTER: case Opcodes.MONITOREXIT: monitor = true; break;
                case Opcodes.TABLESWITCH: case Opcodes.LOOKUPSWITCH: sw = true; break;
                case Opcodes.ATHROW: athrow = true; break;
                case Opcodes.NEW: newobj = true; break;
                case Opcodes.CHECKCAST: case Opcodes.INSTANCEOF: cast = true; break;
                default:
                    if (op >= Opcodes.IALOAD && op <= Opcodes.SASTORE) array = true;
                    else if (op == Opcodes.ARRAYLENGTH || op == Opcodes.NEWARRAY
                            || op == Opcodes.ANEWARRAY || op == Opcodes.MULTIANEWARRAY) array = true;
                    else if (isLongFloatDouble(op)) lfd = true;
            }
        }
        if (invoke) bump(capability, "uses_invoke");
        if (field) bump(capability, "uses_field");
        if (array) bump(capability, "uses_array");
        if (indy) bump(capability, "uses_invokedynamic");
        if (monitor) bump(capability, "uses_monitor");
        if (sw) bump(capability, "uses_switch");
        if (athrow) bump(capability, "uses_athrow");
        if (lfd) bump(capability, "uses_long_float_double");
        if (newobj) bump(capability, "uses_new_object");
        if (cast) bump(capability, "uses_checkcast_instanceof");
        if (tc) bump(capability, "uses_try_catch");
    }

    /**
     * A method that only fails for calls/fields/arrays but still has a substantial
     * pure-primitive computation core is a candidate for region partitioning.
     */
    private static boolean isPartialCandidate(ClassNode cn, MethodNode mn, String reason) {
        if (!("op_invoke".equals(reason) || "op_field_access".equals(reason)
                || "op_array".equals(reason) || "op_checkcast_instanceof".equals(reason)
                || "op_new_object".equals(reason) || "op_long_float_double".equals(reason))) {
            return false;
        }
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) return false;
        // Count contiguous pure-int computational instructions (loads/stores/arith/branches).
        int pure = 0, maxRun = 0;
        for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
            int op = in.getOpcode();
            if (op < 0) continue;
            if (encodable(op) && op != Opcodes.ALOAD && op != Opcodes.ASTORE
                    && op != Opcodes.ARETURN && op != Opcodes.RETURN) {
                pure++; maxRun = Math.max(maxRun, pure);
            } else {
                pure = 0;
            }
        }
        return maxRun >= 4; // a non-trivial arithmetic/branch run worth isolating
    }

    // --- helpers -------------------------------------------------------------

    private static boolean isCallback(MethodNode mn) {
        String n = mn.name;
        if (n.equals("onEnable") || n.equals("onDisable") || n.equals("onLoad")
                || n.equals("onCommand") || n.equals("onTabComplete") || n.equals("run")) return true;
        if (mn.visibleAnnotations != null) {
            for (Object o : mn.visibleAnnotations) {
                org.objectweb.asm.tree.AnnotationNode an = (org.objectweb.asm.tree.AnnotationNode) o;
                if (an.desc != null && an.desc.contains("bukkit/event/EventHandler")) return true;
            }
        }
        return false;
    }

    private static boolean isPureInt(MethodNode mn) {
        if ((mn.access & Opcodes.ACC_STATIC) == 0) return false;
        Type ret = Type.getReturnType(mn.desc);
        if (ret.getSort() < Type.BOOLEAN || ret.getSort() > Type.INT) return false;
        for (Type arg : Type.getArgumentTypes(mn.desc)) {
            if (arg.getSort() < Type.BOOLEAN || arg.getSort() > Type.INT) return false;
        }
        return true;
    }

    private static int realInsnCount(MethodNode mn) {
        int c = 0;
        for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
            if (in.getOpcode() >= 0) c++;
        }
        return c;
    }

    private static void bump(Map<String, long[]> m, String k) {
        long[] v = m.get(k);
        if (v == null) { v = new long[1]; m.put(k, v); }
        v[0]++;
    }

    private static String pct(long a, long b) {
        if (b == 0) return "0.0";
        return String.format("%.1f", (a * 100.0) / b);
    }

    private VmCoverageAudit() {}
}
