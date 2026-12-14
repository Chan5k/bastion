package dev.bastion.opaque;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Random;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

/**
 * Opaque-predicate / bogus-control-flow pass.
 *
 * <p>Inserts, at each eligible method's entry (a provably empty-stack point where
 * locals are exactly the parameters), an <em>always-true</em> predicate that a
 * static analyser cannot fold, guarding a never-executed bogus block. Because the
 * predicate's truth is not statically decidable, an optimizer (including the
 * downstream R8) cannot prove the bogus branch dead and prune it, and a
 * decompiler must render a branch whose outcome it cannot determine.
 *
 * <p>Rather than a single hardcoded expression, guards are drawn from a <em>family
 * framework</em> (see {@link Family}). Each family is a distinct integer identity
 * that holds for <em>every</em> {@code int} value under two's-complement wraparound
 * — e.g. {@code (S*(S-1))&1 == 0} (product of consecutive integers is even),
 * {@code (S*S)&2 == 0} (squares are 0 or 1 mod 4), {@code (S|1) != 0}. The family
 * and the opacity source {@code S} are chosen per guard from the build seed, so:
 * (a) no single peephole pattern strips every guard, and (b) the same input under
 * two different seeds yields structurally different guards (build diversification,
 * PHASE 14). The opacity source {@code S} is preferentially an existing {@code int}/
 * {@code long} method parameter — genuinely analysis-unknown, zero runtime cost and
 * no {@code nanoTime} fingerprint — falling back to {@link System#nanoTime()} only
 * when the method has no numeric parameter. Because every family is true at every
 * runtime value, the guarded bogus block is never entered and semantics are exactly
 * preserved.
 *
 * <p>Guards are also <em>chained</em>: a method sometimes receives 2-3 stacked
 * guards (distinct families and opacity sources) that all branch to one bogus
 * block, so an analyst must clear the whole chain rather than a single pattern.
 *
 * <p>Inserting a branch changes the method's control flow, so frames are
 * recomputed for exactly the changed methods via {@link
 * dev.bastion.frames.Frames#writeScoped} (fail-closed), and every emitted class
 * passes {@link dev.bastion.verify.BytecodeVerifier} before it is shipped — a
 * class that cannot be proven verifier-correct reverts to its original bytes.
 *
 *   java -cp ... dev.bastion.opaque.OpaquePredicates &lt;inJar&gt; &lt;outJar&gt; &lt;seedHex&gt;
 */
public final class OpaquePredicates {

    /** Fixed 1980-01-01 DOS epoch for entries whose source time is unknown (reproducibility). */
    private static final long STABLE_TIME = 315532800000L;

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: OpaquePredicates <inJar> <outJar> <seedHex>");
            System.exit(2);
        }
        long seed = parseSeed(args[2]);
        int methods = 0, classes = 0;
        try (ZipFile zip = new ZipFile(args[0]);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(args[1])))) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                byte[] data = readAll(zip.getInputStream(e));
                if (e.getName().endsWith(".class")) {
                    int[] n = new int[1];
                    data = transform(e.getName(), data, seed, n);
                    if (n[0] > 0) { classes++; methods += n[0]; }
                }
                // Preserve the source entry's timestamp so the output jar is
                // byte-reproducible for the same input+seed (a fresh ZipEntry would
                // otherwise stamp the current time at 2-second DOS granularity,
                // making the artifact hash non-deterministic). PHASE 14.
                ZipEntry ne = new ZipEntry(e.getName());
                long t = e.getTime();
                ne.setTime(t >= 0 ? t : STABLE_TIME);
                out.putNextEntry(ne);
                out.write(data);
                out.closeEntry();
            }
        }
        System.out.println("opaque-predicates: guarded " + methods + " method(s) across " + classes + " class(es)");
    }

    static byte[] transform(String entryName, byte[] classBytes, long seed, int[] count) {
        final ClassNode cn;
        try {
            ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, entryName);
            cn = new ClassNode();
            cr.accept(cn, 0);
        } catch (Throwable t) {
            return classBytes;
        }
        Random rng = new Random(seed ^ ((long) entryName.hashCode() << 17));
        Set<String> changed = new HashSet<String>();

        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null || mn.instructions.size() == 0) continue;
            if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
            if ("<clinit>".equals(mn.name)) continue; // keep class-init lean & side-effect-order clean
            // Budget by size so tiny accessors are not bloated.
            if (mn.instructions.size() < 6) continue;
            insertGuards(cn, mn, rng);
            changed.add(mn.name + mn.desc);
        }

        if (changed.isEmpty()) return classBytes;

        byte[] out = dev.bastion.frames.Frames.writeScoped(cn, changed, classBytes);
        if (out == null) return classBytes; // fail-closed: could not prove frames
        // Output gate: structural (write-time) + precise type + invocation-reference
        // validation. The structural check catches serialization-level corruption
        // (e.g. mis-ordered LocalVariableTable/exception labels) that the data-flow
        // verifier below never triggers — a class that fails ANY check reverts to its
        // original bytes, so the pass is strictly fail-closed.
        if (dev.bastion.verify.BytecodeVerifier.structuralError(out, entryName) != null) return classBytes;
        if (dev.bastion.verify.BytecodeVerifier.verifyClassBytes(out, entryName) != null) return classBytes;
        if (dev.bastion.verify.InvocationReferenceVerifier.verifyClassBytes(out, entryName) != null) return classBytes;
        count[0] = changed.size();
        return out;
    }

    /**
     * An always-true integer identity used as an opaque predicate. Each family
     * consumes a single analysis-unknown {@code int} {@code S} (already on the
     * stack) and leaves an {@code int} test value; the guard jumps to the bogus
     * block on {@link #jumpToBogus} — the condition under which the predicate would
     * be <em>false</em>, which never occurs, so the bogus block is dead at runtime.
     *
     * <p>Every identity is verified to hold for all {@code int} values under
     * two's-complement (mod 2^32) arithmetic, so overflow cannot make it false.
     */
    private enum Family {
        /** {@code (S*(S-1)) & 1} == 0 — consecutive integers, product even. */
        CONSEC_PARITY(Opcodes.IFNE) {
            void emit(InsnList l) {
                l.add(new InsnNode(Opcodes.DUP));           // S S
                l.add(new InsnNode(Opcodes.ICONST_1));
                l.add(new InsnNode(Opcodes.ISUB));          // S (S-1)
                l.add(new InsnNode(Opcodes.IMUL));          // S*(S-1)
                l.add(new InsnNode(Opcodes.ICONST_1));
                l.add(new InsnNode(Opcodes.IAND));          // &1  -> 0 always
            }
        },
        /** {@code (S*S) & 2} == 0 — squares are 0 or 1 mod 4, so bit1 is never set. */
        SQUARE_MOD4(Opcodes.IFNE) {
            void emit(InsnList l) {
                l.add(new InsnNode(Opcodes.DUP));           // S S
                l.add(new InsnNode(Opcodes.IMUL));          // S*S
                l.add(new InsnNode(Opcodes.ICONST_2));
                l.add(new InsnNode(Opcodes.IAND));          // &2  -> 0 always
            }
        },
        /** {@code (S*S + S) & 1} == 0 — S*(S+1) is even. */
        SQUARE_PLUS(Opcodes.IFNE) {
            void emit(InsnList l) {
                l.add(new InsnNode(Opcodes.DUP));           // S S
                l.add(new InsnNode(Opcodes.DUP));           // S S S
                l.add(new InsnNode(Opcodes.IMUL));          // S (S*S)
                l.add(new InsnNode(Opcodes.IADD));          // S*S+S
                l.add(new InsnNode(Opcodes.ICONST_1));
                l.add(new InsnNode(Opcodes.IAND));          // &1  -> 0 always
            }
        },
        /** {@code (S|1) != 0} — OR-ing in bit0 forces a non-zero low bit. */
        OR_ONE_NONZERO(Opcodes.IFEQ) {
            void emit(InsnList l) {
                l.add(new InsnNode(Opcodes.ICONST_1));
                l.add(new InsnNode(Opcodes.IOR));           // S|1  -> !=0 always
            }
        },
        /** {@code (S|(S+1)) & 1} == 1 — one of S, S+1 is odd. */
        OR_CONSEC_ODD(Opcodes.IFEQ) {
            void emit(InsnList l) {
                l.add(new InsnNode(Opcodes.DUP));           // S S
                l.add(new InsnNode(Opcodes.ICONST_1));
                l.add(new InsnNode(Opcodes.IADD));          // S (S+1)
                l.add(new InsnNode(Opcodes.IOR));           // S|(S+1)
                l.add(new InsnNode(Opcodes.ICONST_1));
                l.add(new InsnNode(Opcodes.IAND));          // &1  -> 1 always
            }
        };

        final int jumpToBogus;
        Family(int jumpToBogus) { this.jumpToBogus = jumpToBogus; }
        /** Append the identity computation; consumes the int S on the stack, leaves an int. */
        abstract void emit(InsnList l);

        static final Family[] VALUES = values();
    }

    /** Bogus exception types, varied per guard so the dead block is not a constant fingerprint. */
    private static final String[] BOGUS_EXCEPTIONS = {
        "java/lang/IllegalStateException",
        "java/lang/ArithmeticException",
        "java/lang/RuntimeException",
        "java/lang/IllegalArgumentException",
    };

    /**
     * Prepend {@code if (!P(S)) goto BOGUS;} — where {@code P} is a seed-selected
     * always-true {@link Family} over a seed-selected opacity source {@code S} — and
     * append the BOGUS block (junk arithmetic then {@code athrow}) after the body.
     * The body's own RETURN/ATHROW mean control never falls into BOGUS, and because
     * {@code P} is true at every runtime value the guard is never taken either.
     */
    private static void insertGuards(ClassNode cn, MethodNode mn, Random rng) {
        // PARTITION-AWARE PLACEMENT: compute region-safe interior points on the
        // ORIGINAL method BEFORE inserting anything, so the analysis sees clean code.
        // These are empty-stack statement boundaries OUTSIDE try/catch, synchronized
        // and constructor pre-super regions (see dev.bastion.partition.RegionSafety):
        // safe regions get protected, unsafe regions are preserved verbatim.
        java.util.List<AbstractInsnNode> interior =
                dev.bastion.partition.RegionSafety.safeInsertionPoints(cn, mn);

        // SSA/IR analysis of the ORIGINAL method: lets a guard key on a live, provably
        // VARIABLE int local (a genuine runtime value a per-method folder cannot prove
        // constant) instead of an arbitrary parameter. Best-effort; null -> fall back.
        dev.bastion.ssa.SsaAnalysis ssa = dev.bastion.ssa.SsaAnalysis.of(mn);
        AbstractInsnNode entryAnchor = mn.instructions.getFirst();
        while (entryAnchor != null && entryAnchor.getOpcode() < 0) entryAnchor = entryAnchor.getNext();

        // ENTRY CHAIN: usually one guard, sometimes 2-3 stacked guards (distinct
        // families and opacity sources) all branching to one shared bogus block, so
        // an analyst must defeat the whole chain rather than one peephole pattern.
        LabelNode entryBogus = new LabelNode();
        int chain = 1
                + (rng.nextInt(100) < 40 ? 1 : 0)
                + (rng.nextInt(100) < 15 ? 1 : 0);
        InsnList pre = new InsnList();
        for (int i = 0; i < chain; i++) appendGuardTest(mn, rng, pre, entryBogus, ssa, entryAnchor);
        mn.instructions.insert(pre);
        mn.instructions.add(buildBogus(rng, entryBogus));

        // INTERIOR GUARDS: a bounded number of guards placed at region-safe points,
        // each with its OWN bogus block (single predecessor -> trivial frames). This
        // raises protection density beyond the method entry without ever touching an
        // unsafe region. Bounded to keep code growth / runtime cost small (PHASE 19);
        // the whole-class output gate fail-closes if any placement cannot be proven.
        if (mn.instructions.size() >= 24 && !interior.isEmpty()) {
            int cap = Math.min(interior.size(), 1 + mn.instructions.size() / 96);
            if (cap > 2) cap = 2;
            Set<AbstractInsnNode> used = new HashSet<AbstractInsnNode>();
            for (int k = 0; k < cap; k++) {
                AbstractInsnNode p = interior.get(rng.nextInt(interior.size()));
                if (!used.add(p)) continue; // don't double-guard the same point
                LabelNode b = new LabelNode();
                InsnList g = new InsnList();
                appendGuardTest(mn, rng, g, b, ssa, p);   // SSA anchored at this interior point
                mn.instructions.insertBefore(p, g);
                mn.instructions.add(buildBogus(rng, b));
            }
        }

        mn.maxStack = Math.max(mn.maxStack, 4);
    }

    /** Append one always-true guard: {@code loadS; family(S); if(!P) goto bogus}. */
    private static void appendGuardTest(MethodNode mn, Random rng, InsnList l, LabelNode bogus,
                                        dev.bastion.ssa.SsaAnalysis ssa, AbstractInsnNode anchor) {
        Family family = Family.VALUES[rng.nextInt(Family.VALUES.length)];
        if (!emitSsaOpacity(rng, l, ssa, anchor)) {
            loadOpacitySource(mn, rng, l);   // fallback: parameter or nanoTime
        }
        family.emit(l);                  // consumes the int S, leaves the int test value
        l.add(new JumpInsnNode(family.jumpToBogus, bogus)); // never taken
    }

    /**
     * Push an SSA-chosen opacity source: a local the {@link dev.bastion.ssa.SsaAnalysis}
     * proves is <em>live</em> and genuinely <em>variable</em> (not constant) of int
     * category at {@code anchor}. Because the value is provably non-constant, the
     * always-true identity built over it cannot be constant-folded by a per-method
     * simplifier. Returns false when no such local is available (caller falls back).
     */
    private static boolean emitSsaOpacity(Random rng, InsnList l,
                                          dev.bastion.ssa.SsaAnalysis ssa, AbstractInsnNode anchor) {
        if (ssa == null || anchor == null) return false;
        java.util.List<Integer> cands = ssa.variableIntLocalsAt(anchor);
        if (cands.isEmpty()) return false;
        int slot = cands.get(rng.nextInt(cands.size()));
        l.add(new VarInsnNode(Opcodes.ILOAD, slot));
        return true;
    }

    /** Build a never-reached bogus block: junk int ops then {@code throw new <exc>()}. */
    private static InsnList buildBogus(Random rng, LabelNode bogus) {
        String exc = BOGUS_EXCEPTIONS[rng.nextInt(BOGUS_EXCEPTIONS.length)];
        InsnList post = new InsnList();
        post.add(bogus);
        post.add(pushInt(rng.nextInt()));
        post.add(pushInt(rng.nextInt() | 1));
        post.add(new InsnNode(Opcodes.IMUL));
        post.add(new InsnNode(Opcodes.POP));
        post.add(new TypeInsnNode(Opcodes.NEW, exc));
        post.add(new InsnNode(Opcodes.DUP));
        post.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, exc, "<init>", "()V", false));
        post.add(new InsnNode(Opcodes.ATHROW));
        return post;
    }

    /**
     * Emit code that pushes a single analysis-unknown {@code int} {@code S}. Prefers
     * an existing {@code int}-category or {@code long} parameter (free, no runtime
     * call, no fingerprint); falls back to {@link System#nanoTime()} truncated to int
     * when the method exposes no numeric parameter. Reading a parameter local at
     * method entry is always definitely-assigned and side-effect free.
     */
    private static void loadOpacitySource(MethodNode mn, Random rng, InsnList l) {
        boolean isStatic = (mn.access & Opcodes.ACC_STATIC) != 0;
        // 1-in-4 guards use nanoTime even when a param exists, for source diversity.
        boolean preferNano = rng.nextInt(4) == 0;
        if (!preferNano) {
            Type[] args = Type.getArgumentTypes(mn.desc);
            int slot = isStatic ? 0 : 1;
            for (Type a : args) {
                int sort = a.getSort();
                if (sort >= Type.BOOLEAN && sort <= Type.INT) {   // boolean,char,byte,short,int
                    l.add(new VarInsnNode(Opcodes.ILOAD, slot));
                    return;
                }
                if (sort == Type.LONG) {
                    l.add(new VarInsnNode(Opcodes.LLOAD, slot));
                    l.add(new InsnNode(Opcodes.L2I));             // truncate: low bits keep every identity valid
                    return;
                }
                slot += a.getSize();
            }
        }
        // Fallback: nanoTime() -> int. Genuinely unknown at analysis time.
        l.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/System", "nanoTime", "()J", false));
        l.add(new InsnNode(Opcodes.L2I));
    }

    private static AbstractInsnNode pushInt(int v) {
        if (v >= -1 && v <= 5) return new InsnNode(Opcodes.ICONST_0 + v);
        if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) return new org.objectweb.asm.tree.IntInsnNode(Opcodes.BIPUSH, v);
        if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) return new org.objectweb.asm.tree.IntInsnNode(Opcodes.SIPUSH, v);
        return new LdcInsnNode(Integer.valueOf(v));
    }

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

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private OpaquePredicates() {}
}
