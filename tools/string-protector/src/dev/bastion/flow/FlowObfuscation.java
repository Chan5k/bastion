package dev.bastion.flow;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

/**
 * Verifier-gated control-flow transforms corresponding to Skidfuscator's
 * Flow Range, Flow Condition, Flow Exception, Flow Exception Return and Flow
 * Switch families. The first four production-safe families are enabled whenever
 * this pass runs. Exception Return is deliberately opt-in because it routes real
 * returns through an exception handler and therefore has measurable runtime cost.
 *
 * <p>Every changed class is emitted through scoped frame recomputation and three
 * independent validation gates. A class that cannot be proven valid is restored
 * byte-for-byte and its attempted metrics are reported as rolled back.</p>
 */
public final class FlowObfuscation {
    private static final long STABLE_TIME = 315532800000L;

    /** Mutable counters: methods, range, condition, exception, exception-return, switch, rollback. */
    public static final class Stats {
        public int methods, range, condition, exception, exceptionReturn, switches, rolledBack;

        void add(Stats other) {
            methods += other.methods;
            range += other.range;
            condition += other.condition;
            exception += other.exception;
            exceptionReturn += other.exceptionReturn;
            switches += other.switches;
            rolledBack += other.rolledBack;
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: FlowObfuscation <inJar> <outJar> <seedHex> [exceptionReturn]");
            System.exit(2);
        }
        long seed = parseSeed(args[2]);
        boolean exceptionReturn = args.length >= 4 && Boolean.parseBoolean(args[3]);
        Stats total = new Stats();
        try (ZipFile zip = new ZipFile(args[0]);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(args[1])))) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                byte[] data = readAll(zip.getInputStream(entry));
                if (entry.getName().endsWith(".class")) {
                    Stats classStats = new Stats();
                    data = transform(entry.getName(), data, seed, exceptionReturn, classStats);
                    total.add(classStats);
                }
                ZipEntry next = new ZipEntry(entry.getName());
                long time = entry.getTime();
                next.setTime(time >= 0 ? time : STABLE_TIME);
                out.putNextEntry(next);
                out.write(data);
                out.closeEntry();
            }
        }
        System.out.println("flow-obfuscation: methods=" + total.methods
                + " range=" + total.range
                + " condition=" + total.condition
                + " exception=" + total.exception
                + " exceptionReturn=" + total.exceptionReturn
                + " switch=" + total.switches
                + " rolledBack=" + total.rolledBack);
    }

    /** Transform one class transactionally; package-visible for the regression suite. */
    static byte[] transform(String entryName, byte[] original, long seed,
                            boolean enableExceptionReturn, Stats committed) {
        if (dev.bastion.compat.RuntimeProtectionPolicy.isCriticalEntry(entryName)) return original;
        final ClassNode cn;
        try {
            ClassReader reader = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(original, entryName);
            cn = new ClassNode();
            reader.accept(cn, 0);
        } catch (Throwable ignored) {
            return original;
        }

        Stats attempted = new Stats();
        Set<String> changed = new HashSet<String>();
        Random classRng = new Random(seed ^ ((long) entryName.hashCode() << 19));

        for (MethodNode method : cn.methods) {
            if (!eligible(method)) continue;
            Random rng = new Random(classRng.nextLong() ^ method.name.hashCode() ^ method.desc.hashCode());
            boolean methodChanged = false;

            int n = obfuscateConditions(method, rng);
            attempted.condition += n;
            methodChanged |= n > 0;

            n = obfuscateSwitches(method, rng);
            attempted.switches += n;
            methodChanged |= n > 0;

            // Exception-return is added before the entry trampolines so its
            // synthetic handlers are outside the original body and are not
            // accidentally selected as insertion anchors by later transforms.
            if (enableExceptionReturn) {
                n = obfuscateReturns(method);
                attempted.exceptionReturn += n;
                methodChanged |= n > 0;
            }

            if (addExceptionRange(method)) {
                attempted.range++;
                methodChanged = true;
            }
            if (addBogusExceptionEdge(method, rng)) {
                attempted.exception++;
                methodChanged = true;
            }

            if (methodChanged) {
                attempted.methods++;
                changed.add(method.name + method.desc);
            }
        }

        if (changed.isEmpty()) return original;
        byte[] output = dev.bastion.frames.Frames.writeScoped(cn, changed, original);
        boolean valid = output != null
                && dev.bastion.verify.BytecodeVerifier.structuralError(output, entryName) == null
                && dev.bastion.verify.BytecodeVerifier.verifyClassBytes(output, entryName) == null
                && dev.bastion.verify.InvocationReferenceVerifier.verifyClassBytes(output, entryName) == null;
        if (!valid) {
            committed.rolledBack += attempted.methods;
            return original;
        }
        committed.add(attempted);
        return output;
    }

    private static boolean eligible(MethodNode method) {
        if (method.instructions == null || method.instructions.size() < 4) return false;
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return false;
        // Exception edges before invokespecial are fragile because of JVM's
        // uninitialised-this verifier type. Class initialisers are kept lean and
        // deterministic as well.
        return !"<init>".equals(method.name) && !"<clinit>".equals(method.name);
    }

    /**
     * Hide equality predicates behind a per-site XOR bijection. For unary
     * comparisons, x == 0 becomes (x ^ mask) == mask. For binary comparisons,
     * both operands are XORed with the same mask. Relational comparisons are left
     * alone because XOR does not preserve signed ordering.
     */
    private static int obfuscateConditions(MethodNode method, Random rng) {
        int changed = 0;
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; ) {
            AbstractInsnNode next = insn.getNext();
            if (insn instanceof JumpInsnNode) {
                JumpInsnNode jump = (JumpInsnNode) insn;
                int op = jump.getOpcode();
                int mask = nonZero(rng);
                InsnList replacement = new InsnList();
                if (op == Opcodes.IFEQ || op == Opcodes.IFNE) {
                    replacement.add(pushInt(mask));
                    replacement.add(new InsnNode(Opcodes.IXOR));
                    replacement.add(pushInt(mask));
                    replacement.add(new JumpInsnNode(op == Opcodes.IFEQ ? Opcodes.IF_ICMPEQ : Opcodes.IF_ICMPNE, jump.label));
                } else if (op == Opcodes.IF_ICMPEQ || op == Opcodes.IF_ICMPNE) {
                    // Stack: a,b -> a,(b^m) -> (b^m),a -> (b^m),(a^m) -> (a^m),(b^m)
                    replacement.add(pushInt(mask));
                    replacement.add(new InsnNode(Opcodes.IXOR));
                    replacement.add(new InsnNode(Opcodes.SWAP));
                    replacement.add(pushInt(mask));
                    replacement.add(new InsnNode(Opcodes.IXOR));
                    replacement.add(new InsnNode(Opcodes.SWAP));
                    replacement.add(new JumpInsnNode(op, jump.label));
                }
                if (replacement.size() > 0) {
                    method.instructions.insertBefore(insn, replacement);
                    method.instructions.remove(insn);
                    changed++;
                }
            }
            insn = next;
        }
        return changed;
    }

    /** XOR-mask each switch input and rewrite its keys through the same bijection. */
    private static int obfuscateSwitches(MethodNode method, Random rng) {
        int changed = 0;
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; ) {
            AbstractInsnNode next = insn.getNext();
            if (insn instanceof LookupSwitchInsnNode) {
                LookupSwitchInsnNode old = (LookupSwitchInsnNode) insn;
                int mask = nonZero(rng);
                List<KeyLabel> pairs = new ArrayList<KeyLabel>();
                for (int i = 0; i < old.keys.size(); i++) {
                    pairs.add(new KeyLabel(old.keys.get(i).intValue() ^ mask, old.labels.get(i)));
                }
                replaceSwitch(method, insn, mask, old.dflt, pairs);
                changed++;
            } else if (insn instanceof TableSwitchInsnNode) {
                TableSwitchInsnNode old = (TableSwitchInsnNode) insn;
                int mask = nonZero(rng);
                List<KeyLabel> pairs = new ArrayList<KeyLabel>();
                for (int i = 0; i < old.labels.size(); i++) {
                    pairs.add(new KeyLabel((old.min + i) ^ mask, old.labels.get(i)));
                }
                replaceSwitch(method, insn, mask, old.dflt, pairs);
                changed++;
            }
            insn = next;
        }
        return changed;
    }

    private static void replaceSwitch(MethodNode method, AbstractInsnNode old, int mask,
                                      LabelNode dflt, List<KeyLabel> pairs) {
        pairs.sort(Comparator.comparingInt(p -> p.key));
        int[] keys = new int[pairs.size()];
        LabelNode[] labels = new LabelNode[pairs.size()];
        for (int i = 0; i < pairs.size(); i++) {
            keys[i] = pairs.get(i).key;
            labels[i] = pairs.get(i).label;
        }
        InsnList replacement = new InsnList();
        replacement.add(pushInt(mask));
        replacement.add(new InsnNode(Opcodes.IXOR));
        replacement.add(new LookupSwitchInsnNode(dflt, keys, labels));
        method.instructions.insertBefore(old, replacement);
        method.instructions.remove(old);
    }

    /** Route each real return through a narrow, first-priority exception handler. */
    private static int obfuscateReturns(MethodNode method) {
        Type returnType = Type.getReturnType(method.desc);
        int store = returnType.getSort() == Type.VOID ? -1 : returnType.getOpcode(Opcodes.ISTORE);
        int load = returnType.getSort() == Type.VOID ? -1 : returnType.getOpcode(Opcodes.ILOAD);
        int returnOp = returnType.getOpcode(Opcodes.IRETURN);
        int slot = method.maxLocals;
        if (returnType.getSort() != Type.VOID) method.maxLocals += returnType.getSize();

        List<TryCatchBlockNode> handlers = new ArrayList<TryCatchBlockNode>();
        int changed = 0;
        // Snapshot the original body: each transformed return appends a handler
        // containing its own real return, which must not recursively be tunneled.
        AbstractInsnNode[] originalBody = method.instructions.toArray();
        for (AbstractInsnNode insn : originalBody) {
            int op = insn.getOpcode();
            if (op == returnOp) {
                LabelNode start = new LabelNode();
                LabelNode end = new LabelNode();
                LabelNode handler = new LabelNode();
                InsnList tunnel = new InsnList();
                if (store >= 0) tunnel.add(new VarInsnNode(store, slot));
                tunnel.add(start);
                tunnel.add(new InsnNode(Opcodes.ACONST_NULL));
                tunnel.add(new InsnNode(Opcodes.ATHROW));
                tunnel.add(end);
                method.instructions.insertBefore(insn, tunnel);
                method.instructions.remove(insn);

                InsnList exit = new InsnList();
                exit.add(handler);
                exit.add(new InsnNode(Opcodes.POP));
                if (load >= 0) exit.add(new VarInsnNode(load, slot));
                exit.add(new InsnNode(returnOp));
                method.instructions.add(exit);
                handlers.add(new TryCatchBlockNode(start, end, handler, "java/lang/NullPointerException"));
                changed++;
            }
        }
        if (changed == 0 && returnType.getSort() != Type.VOID) method.maxLocals -= returnType.getSize();
        // First priority prevents an enclosing user catch(Throwable/Exception)
        // from observing the synthetic NullPointerException.
        method.tryCatchBlocks.addAll(0, handlers);
        return changed;
    }

    /** Add an always-taken exception trampoline around the method entry. */
    private static boolean addExceptionRange(MethodNode method) {
        AbstractInsnNode anchor = firstReal(method);
        if (anchor == null) return false;
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode handler = new LabelNode();
        LabelNode body = new LabelNode();
        InsnList prefix = new InsnList();
        prefix.add(start);
        prefix.add(new InsnNode(Opcodes.ACONST_NULL));
        prefix.add(new InsnNode(Opcodes.ATHROW));
        prefix.add(end);
        prefix.add(handler);
        prefix.add(new InsnNode(Opcodes.POP));
        prefix.add(new JumpInsnNode(Opcodes.GOTO, body));
        prefix.add(body);
        method.instructions.insertBefore(anchor, prefix);
        method.tryCatchBlocks.add(0, new TryCatchBlockNode(start, end, handler, "java/lang/NullPointerException"));
        return true;
    }

    /** Add a never-taken opaque edge to a bogus throwing block. */
    private static boolean addBogusExceptionEdge(MethodNode method, Random rng) {
        AbstractInsnNode anchor = firstReal(method);
        if (anchor == null) return false;
        LabelNode bogus = new LabelNode();
        InsnList guard = new InsnList();
        loadOpacitySource(method, guard);
        guard.add(new InsnNode(Opcodes.DUP));
        guard.add(new InsnNode(Opcodes.ICONST_1));
        guard.add(new InsnNode(Opcodes.ISUB));
        guard.add(new InsnNode(Opcodes.IMUL));
        guard.add(new InsnNode(Opcodes.ICONST_1));
        guard.add(new InsnNode(Opcodes.IAND));
        guard.add(new JumpInsnNode(Opcodes.IFNE, bogus)); // n*(n-1) is always even
        method.instructions.insertBefore(anchor, guard);

        String[] exceptions = {
                "java/lang/IllegalStateException", "java/lang/ArithmeticException",
                "java/lang/IllegalArgumentException", "java/lang/RuntimeException"
        };
        String type = exceptions[rng.nextInt(exceptions.length)];
        InsnList dead = new InsnList();
        dead.add(bogus);
        dead.add(new TypeInsnNode(Opcodes.NEW, type));
        dead.add(new InsnNode(Opcodes.DUP));
        dead.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, type, "<init>", "()V", false));
        dead.add(new InsnNode(Opcodes.ATHROW));
        method.instructions.add(dead);
        return true;
    }

    /** Prefer an analysis-unknown numeric parameter; use nanoTime only as fallback. */
    private static void loadOpacitySource(MethodNode method, InsnList output) {
        int slot = (method.access & Opcodes.ACC_STATIC) != 0 ? 0 : 1;
        for (Type argument : Type.getArgumentTypes(method.desc)) {
            int sort = argument.getSort();
            if (sort >= Type.BOOLEAN && sort <= Type.INT) {
                output.add(new VarInsnNode(Opcodes.ILOAD, slot));
                return;
            }
            if (sort == Type.LONG) {
                output.add(new VarInsnNode(Opcodes.LLOAD, slot));
                output.add(new InsnNode(Opcodes.L2I));
                return;
            }
            slot += argument.getSize();
        }
        output.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/System", "nanoTime", "()J", false));
        output.add(new InsnNode(Opcodes.L2I));
    }

    private static AbstractInsnNode firstReal(MethodNode method) {
        AbstractInsnNode node = method.instructions.getFirst();
        while (node != null && node.getOpcode() < 0) node = node.getNext();
        return node;
    }

    private static int nonZero(Random rng) {
        int value;
        do value = rng.nextInt(); while (value == 0);
        return value;
    }

    private static AbstractInsnNode pushInt(int value) {
        if (value >= -1 && value <= 5) return new InsnNode(Opcodes.ICONST_0 + value);
        if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) return new org.objectweb.asm.tree.IntInsnNode(Opcodes.BIPUSH, value);
        if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) return new org.objectweb.asm.tree.IntInsnNode(Opcodes.SIPUSH, value);
        return new LdcInsnNode(Integer.valueOf(value));
    }

    private static long parseSeed(String value) {
        if (value == null) return 0x9E3779B97F4A7C15L;
        try {
            String hex = value.length() > 16 ? value.substring(0, 16) : value;
            return Long.parseUnsignedLong(hex, 16);
        } catch (Throwable ignored) {
            long hash = 0xCBF29CE484222325L;
            for (int i = 0; i < value.length(); i++) {
                hash ^= value.charAt(i);
                hash *= 0x100000001B3L;
            }
            return hash;
        }
    }

    private static byte[] readAll(InputStream input) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int count;
        while ((count = input.read(buffer)) != -1) output.write(buffer, 0, count);
        return output.toByteArray();
    }

    private static final class KeyLabel {
        final int key;
        final LabelNode label;
        KeyLabel(int key, LabelNode label) { this.key = key; this.label = label; }
    }

    private FlowObfuscation() {}
}
