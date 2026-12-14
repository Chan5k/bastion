package dev.bastion.cf;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.*;

/**
 * Control-flow / data-flow obfuscation via SEMANTICS-PRESERVING instruction
 * substitution and constant splitting. Deliberately introduces NO new branches,
 * so it needs no stack-map recomputation and carries no verifier-correctness
 * risk — every rewrite is a local, provably-equivalent transformation on the
 * integer operand stack. It complements virtualization (which removes the CFG of
 * high-value methods entirely) and advanced-IR block reordering.
 *
 * Strategy families (all int-only, stack-neutral in effect, exact under 32-bit
 * two's-complement wraparound — no overflow/float/exception semantics touched):
 *
 *   ADD_SPLIT    push v      →  push a ; push (v-a) ; IADD     (a + (v-a) == v)
 *   SUB_SPLIT    push v      →  push a ; push (a-v) ; ISUB     (a - (a-v) == v)
 *   XOR_MASK     push v      →  push (v^k) ; push k ; IXOR     (v ^ k ^ k == v)
 *   ADD_IDENTITY IADD        →  INEG ; ISUB                    (x + y == x - (-y))
 *   SUB_IDENTITY ISUB        →  INEG ; IADD                    (x - y == x + (-y))
 *
 * NESTED SPLITTING: the operand constants of a split are themselves hidden to a
 * bounded random depth, so the result is an arithmetic TREE (e.g.
 * {@code ((a1+a2) ^ (k1-k2))}) rather than a single foldable pair — a decompiler
 * must constant-fold the whole tree instead of one instruction. Exactness is
 * preserved at every level (all rewrites are exact under 32/64-bit wraparound).
 *
 * WIDTHS: both {@code int} literals and {@code long} literals ({@code LDC} of a
 * {@code Long} — timestamps, bit masks, ids) are hidden with the width-correct
 * ops (I* / L*). Float/double are deliberately NOT touched (bit-exact reassembly
 * would risk precision/NaN-canonicalization differences).
 *
 * DETERMINISM (§Part 32) & POLYMORPHISM (§Part 10): all randomness is derived
 * from the build seed passed as arg 3. The same input + same seed produce
 * byte-identical output; a different seed enables a different family mix and
 * different split/mask constants, so builds diverge structurally on purpose.
 *
 * BUDGET (§Part 19): constant hiding is applied to non-trivial int literals up
 * to a per-method budget so a tiny method is never exploded into a huge one.
 *
 *   java -cp Main.jar:asm... dev.bastion.cf.ControlFlow <inJar> <outJar> <seedHex>
 */
public final class ControlFlow {

    // Strategy-family flags (bit positions in the per-build enabled mask).
    private static final int F_ADD_SPLIT    = 1;
    private static final int F_SUB_SPLIT    = 1 << 1;
    private static final int F_XOR_MASK     = 1 << 2;
    private static final int F_ADD_IDENTITY = 1 << 3;
    private static final int F_SUB_IDENTITY = 1 << 4;
    private static final int F_ALL =
            F_ADD_SPLIT | F_SUB_SPLIT | F_XOR_MASK | F_ADD_IDENTITY | F_SUB_IDENTITY;

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: ControlFlow <inJar> <outJar> <seedHex>");
            System.exit(2);
        }
        long seed = parseSeed(args[2]);

        int methods = 0;
        int dataflow = 0;
        try (ZipFile zip = new ZipFile(args[0]);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(args[1])))) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                byte[] data = readAll(zip.getInputStream(e));
                if (e.getName().endsWith(".class")) {
                    int[] n = new int[2]; // [methodsChanged, dataflowTransforms]
                    data = transform(e.getName(), data, seed, n);
                    methods += n[0];
                    dataflow += n[1];
                }
                out.putNextEntry(new ZipEntry(e.getName()));
                out.write(data);
                out.closeEntry();
            }
        }
        // First clause keeps the historical, machine-parsed contract; the second
        // exposes the finer data-flow count the pipeline records as a metric.
        System.out.println("control-flow: transformed " + methods + " method(s) dataflow=" + dataflow);
    }

    static byte[] transform(String entryName, byte[] classBytes, long seed, int[] count) {
        if (dev.bastion.compat.RuntimeProtectionPolicy.isCriticalEntry(entryName)) return classBytes;
        ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, entryName);
        ClassNode cn = new ClassNode();
        cr.accept(cn, 0);
        // Snapshot metric counters so a class that fails the output gate reverts to
        // its original bytes AND its (unshipped) counts, keeping metrics truthful.
        int c0 = count[0], c1 = count[1];

        // Per-class deterministic RNG (seed mixed with the class name) so classes
        // diverge from each other while the whole build stays reproducible.
        Random rng = new Random(seed ^ ((long) entryName.hashCode() << 21));

        // Constant-hiding family subset varies per build for polymorphism (§10);
        // at least one is always enabled. The arithmetic-identity rewrites
        // (IADD/ISUB) are always applied — cheap, always safe, and they preserve
        // the invariant that any method containing an add/sub is transformed.
        int enabledConst = (int) (seed & (F_ADD_SPLIT | F_SUB_SPLIT | F_XOR_MASK));
        if (enabledConst == 0) enabledConst = F_ADD_SPLIT | F_SUB_SPLIT | F_XOR_MASK;
        int enabled = enabledConst | F_ADD_IDENTITY | F_SUB_IDENTITY;

        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null || mn.instructions.size() == 0) continue;
            if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;

            // Budget: bound the number of constant substitutions to keep growth
            // proportional to method size (§Part 19).
            int budget = Math.min(Math.max(4, mn.instructions.size() / 3), 64);
            int used = 0;
            boolean changed = false;

            for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; ) {
                AbstractInsnNode next = insn.getNext();
                int op = insn.getOpcode();

                if (op == Opcodes.IADD && (enabled & F_ADD_IDENTITY) != 0) {
                    InsnList r = new InsnList();
                    r.add(new InsnNode(Opcodes.INEG));
                    r.add(new InsnNode(Opcodes.ISUB));
                    mn.instructions.insertBefore(insn, r);
                    mn.instructions.remove(insn);
                    changed = true;
                    count[1]++;
                } else if (op == Opcodes.ISUB && (enabled & F_SUB_IDENTITY) != 0) {
                    InsnList r = new InsnList();
                    r.add(new InsnNode(Opcodes.INEG));
                    r.add(new InsnNode(Opcodes.IADD));
                    mn.instructions.insertBefore(insn, r);
                    mn.instructions.remove(insn);
                    changed = true;
                    count[1]++;
                } else if (isIntPush(insn)) {
                    Integer v = intValue(insn);
                    // Hide non-trivial literals deterministically (within budget);
                    // leave tiny ICONST values alone to avoid pointless bloat.
                    if (v != null && used < budget && isNonTrivial(v)) {
                        InsnList r = pushHidden(v, enabled, rng, pickDepth(rng));
                        if (r != null) {
                            mn.instructions.insertBefore(insn, r);
                            mn.instructions.remove(insn);
                            changed = true;
                            count[1]++;
                            used++;
                        }
                    }
                } else if (isLongLdc(insn)) {
                    long lv = (Long) ((LdcInsnNode) insn).cst;
                    // 0L/1L are emitted as LCONST_* (never LDC), so any LDC Long is
                    // worth hiding. Bounded by the same per-method budget.
                    if (used < budget) {
                        InsnList r = pushLongHidden(lv, enabled, rng, pickDepth(rng));
                        if (r != null) {
                            mn.instructions.insertBefore(insn, r);
                            mn.instructions.remove(insn);
                            changed = true;
                            count[1]++;
                            used++;
                        }
                    }
                }
                insn = next;
            }
            if (changed) count[0]++;
        }

        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cn.accept(cw);
        byte[] out = dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(classBytes, cw.toByteArray());
        // Output gate: these substitutions are stack-neutral and add no branches,
        // so existing frames stay valid — but never ship a class we cannot prove
        // verifier-correct. On failure revert this class (bytes AND counters).
        if (dev.bastion.verify.BytecodeVerifier.structuralError(out, entryName) != null
                || dev.bastion.verify.BytecodeVerifier.verifyClassBytes(out, entryName) != null) {
            count[0] = c0;
            count[1] = c1;
            return classBytes;
        }
        return out;
    }

    /** Non-trivial = worth hiding: outside the compact ICONST_M1..ICONST_5 range. */
    private static boolean isNonTrivial(int v) {
        return v < -1 || v > 5;
    }

    /** Random top-level split depth for a constant: 1 or 2 (bounded code growth). */
    private static int pickDepth(Random rng) {
        return 1 + rng.nextInt(2);
    }

    /** Child recursion depth: usually shrinks, sometimes stops early to keep trees uneven and small. */
    private static int childDepth(Random rng, int depth) {
        return (depth <= 1 || rng.nextBoolean()) ? 0 : depth - 1;
    }

    private static List<Integer> enabledFamilies(int enabled) {
        List<Integer> fams = new ArrayList<>();
        if ((enabled & F_ADD_SPLIT) != 0) fams.add(F_ADD_SPLIT);
        if ((enabled & F_SUB_SPLIT) != 0) fams.add(F_SUB_SPLIT);
        if ((enabled & F_XOR_MASK) != 0) fams.add(F_XOR_MASK);
        return fams;
    }

    /**
     * Emit instructions that leave the int {@code v} on the stack, split into an
     * arithmetic tree of bounded {@code depth}. Every level is exact under 32-bit
     * two's-complement wraparound, so the reconstructed value equals {@code v}
     * bit-for-bit. At depth 0 (or with no split family enabled) emits a plain push.
     */
    private static InsnList pushHidden(int v, int enabled, Random rng, int depth) {
        InsnList r = new InsnList();
        List<Integer> fams = enabledFamilies(enabled);
        if (depth <= 0 || fams.isEmpty()) { r.add(pushInt(v)); return r; }
        int fam = fams.get(rng.nextInt(fams.size()));
        int a, b, op;
        if (fam == F_ADD_SPLIT)      { a = rng.nextInt(); b = v - a; op = Opcodes.IADD; }
        else if (fam == F_SUB_SPLIT) { a = rng.nextInt(); b = a - v; op = Opcodes.ISUB; }
        else                         { int k = rng.nextInt(); a = v ^ k; b = k; op = Opcodes.IXOR; }
        r.add(pushHidden(a, enabled, rng, childDepth(rng, depth)));
        r.add(pushHidden(b, enabled, rng, childDepth(rng, depth)));
        r.add(new InsnNode(op));
        return r;
    }

    /** Long-width analogue of {@link #pushHidden}; exact under 64-bit wraparound. */
    private static InsnList pushLongHidden(long v, int enabled, Random rng, int depth) {
        InsnList r = new InsnList();
        List<Integer> fams = enabledFamilies(enabled);
        if (depth <= 0 || fams.isEmpty()) { r.add(pushLong(v)); return r; }
        int fam = fams.get(rng.nextInt(fams.size()));
        long a, b; int op;
        if (fam == F_ADD_SPLIT)      { a = rng.nextLong(); b = v - a; op = Opcodes.LADD; }
        else if (fam == F_SUB_SPLIT) { a = rng.nextLong(); b = a - v; op = Opcodes.LSUB; }
        else                         { long k = rng.nextLong(); a = v ^ k; b = k; op = Opcodes.LXOR; }
        r.add(pushLongHidden(a, enabled, rng, childDepth(rng, depth)));
        r.add(pushLongHidden(b, enabled, rng, childDepth(rng, depth)));
        r.add(new InsnNode(op));
        return r;
    }

    private static boolean isLongLdc(AbstractInsnNode in) {
        return in.getOpcode() == Opcodes.LDC && ((LdcInsnNode) in).cst instanceof Long;
    }

    private static AbstractInsnNode pushLong(long v) {
        if (v == 0L) return new InsnNode(Opcodes.LCONST_0);
        if (v == 1L) return new InsnNode(Opcodes.LCONST_1);
        return new LdcInsnNode(Long.valueOf(v));
    }

    private static boolean isIntPush(AbstractInsnNode in) {
        int op = in.getOpcode();
        if (op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5) return true;
        if (op == Opcodes.BIPUSH || op == Opcodes.SIPUSH) return true;
        return op == Opcodes.LDC && ((LdcInsnNode) in).cst instanceof Integer;
    }

    private static Integer intValue(AbstractInsnNode in) {
        int op = in.getOpcode();
        if (op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5) return op - Opcodes.ICONST_0;
        if (op == Opcodes.BIPUSH || op == Opcodes.SIPUSH) return ((IntInsnNode) in).operand;
        if (op == Opcodes.LDC && ((LdcInsnNode) in).cst instanceof Integer) return (Integer) ((LdcInsnNode) in).cst;
        return null;
    }

    private static AbstractInsnNode pushInt(int v) {
        if (v >= -1 && v <= 5) return new InsnNode(Opcodes.ICONST_0 + v);
        if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) return new IntInsnNode(Opcodes.BIPUSH, v);
        if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) return new IntInsnNode(Opcodes.SIPUSH, v);
        return new LdcInsnNode(Integer.valueOf(v));
    }

    /** Parse the build seed leniently: full/partial hex, else a fixed constant. */
    private static long parseSeed(String hex) {
        if (hex == null) return 0x9E3779B97F4A7C15L;
        try {
            String h = hex.length() > 16 ? hex.substring(0, 16) : hex;
            return Long.parseUnsignedLong(h, 16);
        } catch (Throwable t) {
            // Non-hex seed (e.g. a short token): derive a stable value from it so
            // the build is still deterministic for that exact seed string.
            long acc = 0xCBF29CE484222325L;
            for (int i = 0; i < hex.length(); i++) {
                acc ^= hex.charAt(i);
                acc *= 0x100000001B3L;
            }
            return acc;
        }
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private ControlFlow() {}
}
