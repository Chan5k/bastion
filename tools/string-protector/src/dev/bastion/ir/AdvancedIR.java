package dev.bastion.ir;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.BasicVerifier;
import org.objectweb.asm.tree.analysis.Frame;

/**
 * Advanced-IR control-flow restructuring pass (Part 2 emission).
 *
 * This is the Java-side emitter behind the `controlFlowEngine` = advanced /
 * adaptive policy. It performs a REAL, verifier-gated, fail-closed transform:
 *
 *   1. Build a basic-block CFG for the method, cutting ONLY at points where the
 *      operand stack is provably empty (established by dataflow analysis). An
 *      empty-stack boundary has a trivially computable stack-map frame, which is
 *      what makes reordering safe to verify.
 *   2. Reorder the blocks and stitch them back together with GOTOs that preserve
 *      the exact original execution order. The behaviour is identical; the
 *      control-flow graph a decompiler reconstructs is not.
 *   3. Re-emit with full frame computation, then VERIFY the method with ASM's
 *      BasicVerifier and re-parse the class. If anything fails, the original
 *      method is restored untouched. We never ship an unverified method.
 *
 * Safety exclusions (kept conservative on purpose — matches the TS policy):
 *   - methods with try/catch handlers (reordering could change protected ranges),
 *   - constructors / static initialisers (uninitialised-this / init ordering),
 *   - methods containing jsr/ret,
 *   - methods the analyzer cannot analyse.
 *
 * Selected methods are supplied by the pipeline in a selector file, one
 * `internalOwner methodName methodDescriptor` per line. Nothing is transformed
 * that is not both selected AND provably safe here.
 *
 *   java -cp Main.jar:asm... dev.bastion.ir.AdvancedIR <inJar> <outJar> <seedHex> <selectorFile>
 */
public final class AdvancedIR {

    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.err.println("usage: AdvancedIR <inJar> <outJar> <seedHex> <selectorFile>");
            System.exit(2);
        }
        Set<String> selected = loadSelectors(args[3]);
        long seed = parseSeed(args[2]);

        int applied = 0;
        int skipped = 0;
        try (ZipFile zip = new ZipFile(args[0]);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(args[1])))) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                byte[] data = readAll(zip.getInputStream(e));
                if (e.getName().endsWith(".class") && hasSelectedFor(e.getName(), selected)
                        && !dev.bastion.compat.RuntimeProtectionPolicy.isCriticalEntry(e.getName())) {
                    int[] counts = new int[2]; // [applied, skipped]
                    data = transformClass(e.getName(), data, selected, seed, counts);
                    applied += counts[0];
                    skipped += counts[1];
                }
                out.putNextEntry(new ZipEntry(e.getName()));
                out.write(data);
                out.closeEntry();
            }
        }
        System.out.println("advanced-ir: applied=" + applied + " skipped=" + skipped);
    }

    /** Transform every selected+safe method in one class, verifying each. */
    private static byte[] transformClass(String entryName, byte[] classBytes, Set<String> selected, long seed, int[] counts) {
        final ClassNode working;
        final ClassNode pristine;
        try {
            working = read(entryName, classBytes);
            pristine = read(entryName, classBytes);
        } catch (Throwable t) {
            return classBytes; // unparneable here -> leave untouched (other passes own it)
        }

        Map<String, MethodNode> pristineByKey = new HashMap<>();
        for (MethodNode mn : pristine.methods) {
            pristineByKey.put(mn.name + mn.desc, mn);
        }

        Random rng = new Random(seed ^ working.name.hashCode());
        boolean anyChange = false;
        // Fold per-class success into the reported total only after the whole class
        // survives the final gate, so a silent revert is never counted as applied.
        int classApplied = 0;
        // Methods whose blocks this pass reordered. Only these get their frames
        // recomputed at write time; untouched methods keep their original frames.
        Set<String> changedKeys = new HashSet<>();

        for (MethodNode mn : working.methods) {
            String key = working.name + " " + mn.name + " " + mn.desc;
            if (!selected.contains(key)) continue;
            if (!isSafeMethod(mn)) { counts[1]++; continue; }

            InsnList original = cloneInsns(mn);
            List<org.objectweb.asm.tree.TryCatchBlockNode> originalTcb = new ArrayList<>(mn.tryCatchBlocks);

            boolean transformed;
            try {
                transformed = restructure(working.name, mn, rng);
            } catch (Throwable t) {
                transformed = false;
            }
            if (!transformed) { counts[1]++; continue; }

            // Verify: BasicVerifier dataflow + a real re-parse of the whole class.
            // Whole-class writability gate, SCOPED to the methods changed so far, so a
            // valid restructure is never rejected because a whole-class frame recompute
            // would disturb an unrelated sibling method.
            boolean ok = verifyMethod(working.name, mn);
            if (ok) {
                changedKeys.add(mn.name + mn.desc);
                byte[] probe = dev.bastion.frames.Frames.writeScoped(working, changedKeys, classBytes);
                ok = probe != null
                        && dev.bastion.verify.BytecodeVerifier.verifyClassBytes(probe, entryName) == null;
                if (!ok) changedKeys.remove(mn.name + mn.desc);
            }
            if (ok) {
                classApplied++;
                anyChange = true;
            } else {
                // Restore this method's body from the pristine copy. Fail-closed.
                mn.instructions = cloneInsns(pristineByKey.get(mn.name + mn.desc));
                mn.tryCatchBlocks = originalTcb;
                counts[1]++;
                // Keep pristine InsnList reference intact for other work.
                if (mn.instructions.size() == 0) mn.instructions = original;
            }
        }

        if (!anyChange) return classBytes;

        byte[] outBytes;
        try {
            // Scoped write: recompute frames ONLY for reordered methods; preserve
            // every untouched method's original StackMapTable verbatim.
            outBytes = dev.bastion.frames.Frames.writeScoped(working, changedKeys, classBytes);
        } catch (Throwable t) {
            outBytes = null;
        }
        // Final whole-class gate: version-safe reparse AND precise type verification
        // of the emitted frames. If the class cannot be proven correct, ship the
        // ORIGINAL bytes and count those methods as skipped, never as applied.
        if (outBytes == null
                || dev.bastion.verify.BytecodeVerifier.structuralError(outBytes, entryName) != null
                || dev.bastion.verify.BytecodeVerifier.verifyClassBytes(outBytes, entryName) != null) {
            counts[1] += classApplied;
            return classBytes;
        }
        counts[0] += classApplied;
        return outBytes;
    }

    /**
     * Reorder the method's basic blocks, preserving execution order via GOTOs.
     * Returns true if a restructuring was actually applied.
     */
    private static boolean restructure(String owner, MethodNode mn, Random rng) throws Exception {
        if (mn.instructions == null || mn.instructions.size() < 6) return false;

        // Dataflow to find empty-operand-stack boundaries (safe cut points).
        Analyzer<BasicValue> analyzer = new Analyzer<>(new BasicVerifier());
        Frame<BasicValue>[] frames = analyzer.analyze(owner, mn);
        AbstractInsnNode[] nodes = mn.instructions.toArray();

        // A block boundary sits at a real instruction whose operand stack is
        // empty. Crucially, a boundary must include any label(s) that decorate
        // that instruction, so branch targets land at the START of the block —
        // otherwise a jump to that label would land at the tail of the PREVIOUS
        // block and fall through into the wrong code.
        java.util.TreeSet<Integer> starts = new java.util.TreeSet<>();
        starts.add(0);
        for (int i = 1; i < nodes.length; i++) {
            AbstractInsnNode n = nodes[i];
            if (n.getOpcode() < 0) continue;          // labels / line numbers / frames
            Frame<BasicValue> f = frames[i];
            if (f == null) continue;                   // unreachable
            if (f.getStackSize() != 0) continue;
            int s = i;
            while (s > 0 && nodes[s - 1].getOpcode() < 0) s--; // back up over labels/frames
            if (s > 0) starts.add(s);
        }
        List<Integer> cutIdx = new ArrayList<>(starts);
        if (cutIdx.size() < 3) return false;           // not enough blocks to matter

        // Materialize blocks as [start,end) index ranges over `nodes`.
        List<int[]> blocks = new ArrayList<>();
        for (int b = 0; b < cutIdx.size(); b++) {
            int start = cutIdx.get(b);
            int end = (b + 1 < cutIdx.size()) ? cutIdx.get(b + 1) : nodes.length;
            blocks.add(new int[]{start, end});
        }

        int nBlocks = blocks.size();
        LabelNode[] startLabel = new LabelNode[nBlocks];
        for (int b = 0; b < nBlocks; b++) startLabel[b] = new LabelNode();

        // Determine which blocks fall through to their original successor.
        boolean[] fallsThrough = new boolean[nBlocks];
        for (int b = 0; b < nBlocks; b++) {
            AbstractInsnNode last = lastReal(nodes, blocks.get(b)[0], blocks.get(b)[1]);
            fallsThrough[b] = last == null || !isUnconditionalTransfer(last.getOpcode());
        }
        // The final block must not require a fallthrough target.
        if (fallsThrough[nBlocks - 1]) return false;

        // Shuffle emission order of blocks 0..n-1 (keep a real permutation).
        List<Integer> order = new ArrayList<>();
        for (int b = 0; b < nBlocks; b++) order.add(b);
        Collections.shuffle(order, rng);
        // No-op guard: if shuffle happened to keep identity, force a rotation.
        boolean identity = true;
        for (int i = 0; i < order.size(); i++) if (order.get(i) != i) { identity = false; break; }
        if (identity) Collections.rotate(order, 1);

        // Rebuild the instruction list.
        InsnList out = new InsnList();
        out.add(new JumpInsnNode(Opcodes.GOTO, startLabel[0])); // enter at original block 0
        for (int idx = 0; idx < order.size(); idx++) {
            int b = order.get(idx);
            out.add(startLabel[b]);
            int[] range = blocks.get(b);
            for (int i = range[0]; i < range[1]; i++) {
                out.add(nodes[i]);
            }
            if (fallsThrough[b]) {
                out.add(new JumpInsnNode(Opcodes.GOTO, startLabel[b + 1]));
            }
        }
        mn.instructions = out;
        // Local-variable debug ranges assume the ORIGINAL physical layout: after
        // reordering blocks, a local's [start,end) can invert and its emitted
        // `length` overflows (u2 wraparound), corrupting the LocalVariableTable so
        // that any later ASM reader crashes. Reordered methods therefore shed
        // their local-variable debug tables (consistent with obfuscation; line
        // numbers are single-label references and remain valid).
        mn.localVariables = null;
        return true;
    }

    // --- verification --------------------------------------------------------

    private static boolean verifyMethod(String owner, MethodNode mn) {
        try {
            new Analyzer<>(new BasicVerifier()).analyze(owner, mn);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    private static boolean verifyClassWritable(ClassNode cn) {
        try {
            // Write with full frame computation; throws on inconsistent frames.
            HierarchyAwareWriter cw = new HierarchyAwareWriter(ClassWriter.COMPUTE_FRAMES, cn);
            cn.accept(cw);
            // If any reference-type merge could not be resolved to a real common
            // supertype, the emitted frame used an Object fallback that the JVM's
            // real verifier might reject at load time. Refuse to accept it.
            if (cw.unresolvableMerge) return false;
            // Authoritative gate: version-safe reparse AND precise reference/array
            // type verification of the emitted frames. A reference-blind check
            // (BasicVerifier) would accept an Object-widened slot where the bytecode
            // requires a concrete UUID/byte[]/char[]; SimpleVerifier rejects it.
            return dev.bastion.verify.BytecodeVerifier.verifyClassBytes(cw.toByteArray(), cn.name + ".class") == null;
        } catch (Throwable t) {
            return false;
        }
    }

    private static byte[] writeClass(ClassNode cn, byte[] originalBytes) {
        HierarchyAwareWriter cw = new HierarchyAwareWriter(ClassWriter.COMPUTE_FRAMES, cn);
        cn.accept(cw);
        if (cw.unresolvableMerge) {
            // Should not happen (each accepted method already passed the gate),
            // but never ship an unproven frame: fall back to the original bytes.
            throw new IllegalStateException("unresolvable frame merge at final write");
        }
        return dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(originalBytes, cw.toByteArray());
    }

    /**
     * A ClassWriter whose getCommonSuperClass never loads plugin classes off a
     * classpath (which would throw). It resolves within the class being written
     * where possible and otherwise falls back to Object. Any resulting imprecise
     * frame is caught by verification, which restores the original method.
     */
    private static final class HierarchyAwareWriter extends ClassWriter {
        /** Set when a reference-type merge could not be proven (Object fallback). */
        boolean unresolvableMerge = false;
        HierarchyAwareWriter(int flags, ClassNode cn) {
            super(flags);
        }
        @Override
        protected String getCommonSuperClass(String type1, String type2) {
            if (type1.equals(type2)) return type1;
            if ("java/lang/Object".equals(type1) || "java/lang/Object".equals(type2)) return "java/lang/Object";
            // Try the JDK hierarchy without ever throwing.
            try {
                return super.getCommonSuperClass(type1, type2);
            } catch (Throwable ignore) {
                // One side is a class we cannot load (e.g. a plugin/API type not on
                // this classpath): we cannot prove the correct common supertype, so
                // flag it and return Object. The caller refuses to ship this frame.
                unresolvableMerge = true;
                return "java/lang/Object";
            }
        }
    }

    // --- helpers -------------------------------------------------------------

    private static boolean isSafeMethod(MethodNode mn) {
        if (mn.instructions == null || mn.instructions.size() == 0) return false;
        if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return false;
        if ("<init>".equals(mn.name) || "<clinit>".equals(mn.name)) return false;
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) return false;
        for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
            int op = in.getOpcode();
            if (op == Opcodes.JSR || op == Opcodes.RET) return false;
            if (op == Opcodes.INVOKEDYNAMIC) return false; // preserved verbatim elsewhere
        }
        return true;
    }

    private static AbstractInsnNode lastReal(AbstractInsnNode[] nodes, int start, int end) {
        for (int i = end - 1; i >= start; i--) {
            if (nodes[i].getOpcode() >= 0) return nodes[i];
        }
        return null;
    }

    private static boolean isUnconditionalTransfer(int op) {
        switch (op) {
            case Opcodes.GOTO:
            case Opcodes.RET:
            case Opcodes.TABLESWITCH:
            case Opcodes.LOOKUPSWITCH:
            case Opcodes.IRETURN:
            case Opcodes.LRETURN:
            case Opcodes.FRETURN:
            case Opcodes.DRETURN:
            case Opcodes.ARETURN:
            case Opcodes.RETURN:
            case Opcodes.ATHROW:
                return true;
            default:
                return false;
        }
    }

    private static InsnList cloneInsns(MethodNode mn) {
        if (mn == null || mn.instructions == null) return new InsnList();
        // Clone via a scratch MethodNode by re-accepting: simplest faithful copy
        // is to re-read from the pristine class, but here we duplicate labels.
        Map<LabelNode, LabelNode> map = new HashMap<>();
        for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
            if (in instanceof LabelNode) map.put((LabelNode) in, new LabelNode());
        }
        InsnList copy = new InsnList();
        for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
            copy.add(in.clone(map));
        }
        return copy;
    }

    private static ClassNode read(String entryName, byte[] classBytes) {
        ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, entryName);
        ClassNode cn = new ClassNode();
        cr.accept(cn, 0);
        return cn;
    }

    private static boolean hasSelectedFor(String entryName, Set<String> selected) {
        String owner = entryName.substring(0, entryName.length() - ".class".length());
        for (String s : selected) {
            if (s.startsWith(owner + " ")) return true;
        }
        return false;
    }

    private static Set<String> loadSelectors(String path) {
        Set<String> out = new HashSet<>();
        try {
            for (String line : Files.readAllLines(Paths.get(path))) {
                String t = line.trim();
                if (t.isEmpty() || t.startsWith("#")) continue;
                out.add(t);
            }
        } catch (Throwable ignore) {
            // No selector file -> transform nothing.
        }
        return out;
    }

    private static long parseSeed(String hex) {
        try {
            String h = hex.length() > 16 ? hex.substring(0, 16) : hex;
            return Long.parseUnsignedLong(h, 16);
        } catch (Throwable t) {
            return 0x9E3779B97F4A7C15L;
        }
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private AdvancedIR() {}
}
