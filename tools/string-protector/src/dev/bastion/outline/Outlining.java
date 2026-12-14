package dev.bastion.outline;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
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
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;
import org.objectweb.asm.tree.analysis.SimpleVerifier;

/**
 * Compatibility-aware method OUTLINING (PHASE 12, the region-extraction half).
 *
 * <p>Extracts a self-contained region of a method into a fresh
 * {@code private static synthetic} helper and replaces it with a call. This
 * fragments a method's control flow across synthetic helpers — a decompiler can no
 * longer render the method as one readable body, and cross-method analysis is
 * required to reassemble the logic.
 *
 * <p><b>Interprocedural seed-threading (GEN3-style).</b> Each helper takes a
 * trailing {@code int} seed parameter; the single call site passes a fixed value
 * {@code K}, and the helper opens with a guard {@code if (seed*A + B != C) throw}
 * where {@code C = K*A + B} is precomputed. At runtime {@code seed == K} so the
 * guard never fires, but the predicate is <em>not</em> algebraically always-true —
 * it holds only for {@code seed == K} — so a symbolic or peephole simplifier
 * cannot fold it without interprocedural knowledge of the caller's argument. The
 * boundary is one Bastion synthesized (a fresh {@code private static synthetic}
 * helper with exactly one caller and no external/reflection/framework visibility),
 * so this achieves GEN3 opacity with none of the compatibility risk of rewriting a
 * plugin's own method signatures.
 *
 * <p>Correctness is guaranteed by <b>conservative region selection</b> plus the
 * shared fail-closed output gate. A region {@code [P,Q)} is outlined ONLY when:
 * <ul>
 *   <li>{@code P} and {@code Q} are provably <b>empty-stack</b> statement
 *       boundaries in a region {@link dev.bastion.partition.RegionSafety} deems
 *       safe (outside try/catch, synchronized and constructor pre-super regions);</li>
 *   <li>the region is <b>single-entry / single-exit</b> — no branch, switch,
 *       {@code return}, {@code athrow}, {@code jsr}/{@code ret} crosses the
 *       boundary, and no exception-table label lies inside it;</li>
 *   <li>it has <b>at most {@value #MAX_LIVEOUT} live-out locals</b> — locals it
 *       writes that are read after the region. Zero → a {@code void} helper; exactly
 *       one → the helper returns that value and the caller stores it back; 2..N →
 *       the helper boxes them into an {@code Object[]} (primitives via {@code
 *       valueOf}) that the caller unpacks (unbox / checkcast) into the originals.
 *       More than N is skipped to bound cost. Live-in locals become parameters
 *       (typed from the frame at {@code P}); live-out types come from the frame at
 *       the exit {@code Q}.</li>
 * </ul>
 * Anything the analysis cannot prove is skipped, and if the emitted class fails
 * structural / precise-type / invocation-reference verification the whole class
 * reverts to its original bytes. So outlining never changes observable behaviour:
 * the helper runs exactly where the region did, with the same inputs, and returns
 * nothing because nothing after the region depended on its locals.
 *
 *   java -cp ... dev.bastion.outline.Outlining &lt;inJar&gt; &lt;outJar&gt; &lt;seedHex&gt;
 */
public final class Outlining {

    private static final long STABLE_TIME = 315532800000L;
    private static final int MIN_LEN = 6;    // don't outline trivial runs
    private static final int MAX_LEN = 40;   // bound helper size / code growth
    private static final int MAX_REGIONS_PER_METHOD = 3;
    private static final int MIN_METHOD_SIZE = 32;
    private static final int MAX_LIVEOUT = 4;   // 0=void, 1=direct return, 2..4=boxed Object[]

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: Outlining <inJar> <outJar> <seedHex>");
            System.exit(2);
        }
        long seed = parseSeed(args[2]);
        int outlined = 0, classes = 0;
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
                    if (n[0] > 0) { classes++; outlined += n[0]; }
                }
                ZipEntry ne = new ZipEntry(e.getName());
                long t = e.getTime();
                ne.setTime(t >= 0 ? t : STABLE_TIME);
                out.putNextEntry(ne);
                out.write(data);
                out.closeEntry();
            }
        }
        System.out.println("outlining: extracted " + outlined + " seed-threaded region(s) across " + classes + " class(es)");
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
        Random rng = new Random(seed ^ ((long) entryName.hashCode() << 13));
        Set<String> changed = new HashSet<String>();
        Set<String> existingNames = new HashSet<String>();
        for (MethodNode mn : cn.methods) existingNames.add(mn.name + mn.desc);

        List<MethodNode> toAdd = new ArrayList<MethodNode>();
        // Snapshot the method list: we append helpers as we go but must not analyse them.
        List<MethodNode> originals = new ArrayList<MethodNode>(cn.methods);
        int applied = 0;

        for (MethodNode mn : originals) {
            if (mn.instructions == null || mn.instructions.size() < MIN_METHOD_SIZE) continue;
            if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_SYNTHETIC)) != 0) continue;
            if ("<init>".equals(mn.name) || "<clinit>".equals(mn.name)) continue;

            Frame<BasicValue>[] frames = analyze(cn, mn);
            if (frames == null) continue;
            boolean[] unsafe = dev.bastion.partition.RegionSafety.unsafeMask(mn);
            if (unsafe == null) continue;

            List<Region> regions = findRegions(mn, frames, unsafe);
            if (regions.isEmpty()) continue;

            // Outline in REVERSE program order so earlier regions' node refs stay valid.
            int placed = 0;
            for (int i = regions.size() - 1; i >= 0 && placed < MAX_REGIONS_PER_METHOD; i--) {
                Region r = regions.get(i);
                String hname = uniqueName(existingNames, rng);
                MethodNode helper = buildHelper(cn, mn, r, hname, rng);
                if (helper == null) continue;
                spliceCall(cn, mn, r, helper);
                existingNames.add(helper.name + helper.desc);
                toAdd.add(helper);
                changed.add(mn.name + mn.desc);
                changed.add(helper.name + helper.desc);
                applied++;
                placed++;
            }
            // Debug tables may reference labels we moved into the helper; drop them for
            // this method (obfuscation discards debug info anyway). Prevents dangling
            // LocalVariableTable labels at write time.
            if (placed > 0) {
                mn.localVariables = null;
                mn.visibleLocalVariableAnnotations = null;
                mn.invisibleLocalVariableAnnotations = null;
            }
        }

        if (applied == 0) return classBytes;
        cn.methods.addAll(toAdd);

        byte[] out = dev.bastion.frames.Frames.writeScoped(cn, changed, classBytes);
        if (out == null) return classBytes; // fail-closed: frames unprovable
        if (dev.bastion.verify.BytecodeVerifier.structuralError(out, entryName) != null) return classBytes;
        if (dev.bastion.verify.BytecodeVerifier.verifyClassBytes(out, entryName) != null) return classBytes;
        if (dev.bastion.verify.InvocationReferenceVerifier.verifyClassBytes(out, entryName) != null) return classBytes;
        count[0] = applied;
        return out;
    }

    /** A validated outlinable region and its live-in parameter plan. */
    private static final class Region {
        int pIdx, qIdx;               // [pIdx, qIdx) over the instruction array
        List<Integer> paramSlots;     // live-in local slots, ascending
        List<Type> paramTypes;        // precise types of those slots at P
        int seedK;                    // interprocedural seed value the call site passes
        // Live-out locals the helper must hand back: 0 -> void; 1 -> returned directly;
        // 2..MAX_LIVEOUT -> boxed into an Object[] and unpacked at the call site.
        final List<Integer> liveOutSlots = new ArrayList<Integer>();
        final List<Type> liveOutTypes = new ArrayList<Type>();
    }

    /** Precise-type dataflow frames; null if the method cannot be analysed. */
    private static Frame<BasicValue>[] analyze(ClassNode cn, MethodNode mn) {
        try {
            Analyzer<BasicValue> a = new Analyzer<BasicValue>(new RelaxedVerifier(cn));
            a.analyze(cn.name, mn);
            return a.getFrames();
        } catch (Throwable t) {
            return null;
        }
    }

    private static List<Region> findRegions(MethodNode mn, Frame<BasicValue>[] frames, boolean[] unsafe) {
        List<Region> out = new ArrayList<Region>();
        AbstractInsnNode[] arr = mn.instructions.toArray();
        int n = arr.length;

        // Boundary indices: real instruction, reachable, empty stack, region-safe.
        List<Integer> bounds = new ArrayList<Integer>();
        for (int i = 0; i < n; i++) {
            if (arr[i].getOpcode() < 0) continue;
            if (frames[i] == null) continue;               // unreachable
            if (frames[i].getStackSize() != 0) continue;   // not a statement boundary
            if (unsafe[i]) continue;
            bounds.add(i);
        }

        int bi = 0;
        while (bi < bounds.size() && out.size() < MAX_REGIONS_PER_METHOD * 3) {
            int p = bounds.get(bi);
            Region best = null;
            // Prefer the largest valid region starting at p (within MAX_LEN).
            for (int bj = bounds.size() - 1; bj > bi; bj--) {
                int q = bounds.get(bj);
                int len = realCount(arr, p, q);
                if (len < MIN_LEN || len > MAX_LEN) continue;
                Region r = validate(mn, arr, frames, unsafe, p, q);
                if (r != null) { best = r; break; }
            }
            if (best != null) {
                out.add(best);
                // Continue searching after this region's end.
                while (bi < bounds.size() && bounds.get(bi) < best.qIdx) bi++;
            } else {
                bi++;
            }
        }
        return out;
    }

    /** Validate [p,q) and, if outlinable, return its Region (with live-in plan). */
    private static Region validate(MethodNode mn, AbstractInsnNode[] arr, Frame<BasicValue>[] frames,
                                   boolean[] unsafe, int p, int q) {
        // 1. every index in range must be safe & reachable.
        for (int k = p; k < q; k++) {
            if (frames[k] == null) return null;
            if (unsafe[k]) return null;
        }
        // 2. no exception-table label inside the range; no try range straddling it.
        if (mn.tryCatchBlocks != null) {
            for (TryCatchBlockNode t : mn.tryCatchBlocks) {
                int s = indexOf(arr, t.start), e = indexOf(arr, t.end), h = indexOf(arr, t.handler);
                if (inRange(s, p, q) || inRange(e, p, q) || inRange(h, p, q)) return null;
            }
        }
        // 3. control-flow containment + no method-exit ops.
        Set<LabelNode> inside = new HashSet<LabelNode>();
        for (int k = p; k < q; k++) if (arr[k] instanceof LabelNode) inside.add((LabelNode) arr[k]);
        for (int k = p; k < q; k++) {
            AbstractInsnNode in = arr[k];
            int op = in.getOpcode();
            switch (in.getType()) {
                case AbstractInsnNode.JUMP_INSN:
                    if (!inside.contains(((JumpInsnNode) in).label)) return null;
                    break;
                case AbstractInsnNode.TABLESWITCH_INSN: {
                    TableSwitchInsnNode ts = (TableSwitchInsnNode) in;
                    if (!inside.contains(ts.dflt)) return null;
                    for (LabelNode l : ts.labels) if (!inside.contains(l)) return null;
                    break;
                }
                case AbstractInsnNode.LOOKUPSWITCH_INSN: {
                    LookupSwitchInsnNode ls = (LookupSwitchInsnNode) in;
                    if (!inside.contains(ls.dflt)) return null;
                    for (LabelNode l : ls.labels) if (!inside.contains(l)) return null;
                    break;
                }
                default:
                    break;
            }
            if (isMethodExit(op)) return null;   // return/athrow/jsr/ret must not be outlined
        }
        // 4. no jump from OUTSIDE the range may target a label INSIDE it (single entry).
        for (int k = 0; k < arr.length; k++) {
            if (k >= p && k < q) continue;
            AbstractInsnNode in = arr[k];
            switch (in.getType()) {
                case AbstractInsnNode.JUMP_INSN:
                    if (inside.contains(((JumpInsnNode) in).label)) return null;
                    break;
                case AbstractInsnNode.TABLESWITCH_INSN: {
                    TableSwitchInsnNode ts = (TableSwitchInsnNode) in;
                    if (inside.contains(ts.dflt)) return null;
                    for (LabelNode l : ts.labels) if (inside.contains(l)) return null;
                    break;
                }
                case AbstractInsnNode.LOOKUPSWITCH_INSN: {
                    LookupSwitchInsnNode ls = (LookupSwitchInsnNode) in;
                    if (inside.contains(ls.dflt)) return null;
                    for (LabelNode l : ls.labels) if (inside.contains(l)) return null;
                    break;
                }
                default:
                    break;
            }
        }

        // 5. locals: classify first-touch (read vs write) inside region.
        Map<Integer, Boolean> firstIsRead = new HashMap<Integer, Boolean>(); // slot -> firstTouchIsRead
        Set<Integer> writtenInside = new HashSet<Integer>();
        for (int k = p; k < q; k++) {
            AbstractInsnNode in = arr[k];
            if (in instanceof VarInsnNode) {
                int slot = ((VarInsnNode) in).var;
                boolean read = isLoad(in.getOpcode());
                firstIsRead.putIfAbsent(slot, read);
                if (!read) writtenInside.add(slot);
            } else if (in instanceof IincInsnNode) {
                int slot = ((IincInsnNode) in).var;
                firstIsRead.putIfAbsent(slot, true); // iinc reads then writes
                writtenInside.add(slot);
            }
        }
        // 6. live-out: slots written inside AND read outside. Zero -> void helper;
        //    one -> returned directly; 2..MAX_LIVEOUT -> boxed into an Object[] the
        //    caller unpacks; more than MAX_LIVEOUT -> skip (bounds cost).
        java.util.Set<Integer> liveOut = new java.util.TreeSet<Integer>();
        for (int slot : writtenInside) {
            for (int k = 0; k < arr.length; k++) {
                if (k >= p && k < q) continue;
                AbstractInsnNode in = arr[k];
                boolean readsOutside =
                        (in instanceof VarInsnNode && ((VarInsnNode) in).var == slot && isLoad(in.getOpcode()))
                        || (in instanceof IincInsnNode && ((IincInsnNode) in).var == slot);
                if (readsOutside) { liveOut.add(slot); break; }
            }
        }
        if (liveOut.size() > MAX_LIVEOUT) return null;
        List<Integer> liveOutSlots = new ArrayList<Integer>();
        List<Type> liveOutTypes = new ArrayList<Type>();
        for (int slot : liveOut) {
            // Type the region leaves in the local, from the frame at the exit (Q).
            // Definitely-assigned there since the original reads it later.
            BasicValue v = frames[q].getLocal(slot);
            if (v == null || v == BasicValue.UNINITIALIZED_VALUE) return null;
            Type ty = v.getType();
            if (ty == null) return null;
            int s = ty.getSort();
            if (s == Type.VOID || s == Type.METHOD) return null;
            liveOutSlots.add(slot);
            liveOutTypes.add(ty);
        }
        // 7. live-in = slots whose first touch inside is a read; must be defined & typed at P.
        List<Integer> paramSlots = new ArrayList<Integer>();
        List<Type> paramTypes = new ArrayList<Type>();
        List<Integer> keys = new ArrayList<Integer>(firstIsRead.keySet());
        java.util.Collections.sort(keys);
        for (int slot : keys) {
            if (!firstIsRead.get(slot)) continue; // written first -> region-internal, not a param
            BasicValue v = frames[p].getLocal(slot);
            if (v == null || v == BasicValue.UNINITIALIZED_VALUE) return null;
            Type ty = v.getType();
            if (ty == null) return null;
            int sort = ty.getSort();
            if (sort == Type.VOID || sort == Type.METHOD) return null;
            paramSlots.add(slot);
            paramTypes.add(ty);
        }
        if (paramTypes.size() > 12) return null; // keep signatures sane

        Region r = new Region();
        r.pIdx = p; r.qIdx = q; r.paramSlots = paramSlots; r.paramTypes = paramTypes;
        r.liveOutSlots.addAll(liveOutSlots); r.liveOutTypes.addAll(liveOutTypes);
        return r;
    }

    /** Build the outlined helper (void, static, private, synthetic). Null on any snag. */
    private static MethodNode buildHelper(ClassNode cn, MethodNode mn, Region r, String name, Random rng) {
        try {
            AbstractInsnNode[] arr = mn.instructions.toArray();
            // Old->new local slot map: live-in params first, THEN the interprocedural
            // seed param, THEN region-internal locals.
            Map<Integer, Integer> map = new HashMap<Integer, Integer>();
            int next = 0;
            for (int i = 0; i < r.paramSlots.size(); i++) {
                map.put(r.paramSlots.get(i), next);
                next += r.paramTypes.get(i).getSize();
            }
            int seedSlot = next;   // trailing int seed parameter
            next += 1;
            // Region-internal locals (touched but not params) get fresh slots.
            for (int k = r.pIdx; k < r.qIdx; k++) {
                AbstractInsnNode in = arr[k];
                int slot = -1, size = 1;
                if (in instanceof VarInsnNode) {
                    slot = ((VarInsnNode) in).var;
                    size = isCat2(in.getOpcode()) ? 2 : 1;
                } else if (in instanceof IincInsnNode) {
                    slot = ((IincInsnNode) in).var;
                }
                if (slot >= 0 && !map.containsKey(slot)) { map.put(slot, next); next += size; }
            }

            // INTERPROCEDURAL SEED-KEYED GUARD (GEN3-style). The caller passes a fixed
            // value K in the seed param; here we branch on f(seed) == C where
            // C = K*A + B is precomputed. At runtime seed==K so the predicate holds and
            // control falls into the real body; but f(seed)==C is NOT algebraically
            // always-true (it holds only for seed==K), so a symbolic/peephole simplifier
            // cannot fold it without interprocedural knowledge of the caller's argument.
            int a = rng.nextInt() | 1;          // nonzero multiplier
            int b = rng.nextInt();
            int k = rng.nextInt();
            int c = k * a + b;                  // exact under 32-bit wraparound
            r.seedK = k;

            LabelNode bogus = new LabelNode();
            InsnList body = new InsnList();
            body.add(new VarInsnNode(Opcodes.ILOAD, seedSlot));   // seed
            body.add(pushInt(a)); body.add(new InsnNode(Opcodes.IMUL));
            body.add(pushInt(b)); body.add(new InsnNode(Opcodes.IADD));  // t = seed*a + b
            body.add(pushInt(c));
            body.add(new JumpInsnNode(Opcodes.IF_ICMPNE, bogus));  // t != C -> bogus (never at runtime)

            // Clone the region with a fresh label set, then remap local indices.
            Map<LabelNode, LabelNode> labelMap = new HashMap<LabelNode, LabelNode>();
            for (int j = r.pIdx; j < r.qIdx; j++)
                if (arr[j] instanceof LabelNode) labelMap.put((LabelNode) arr[j], new LabelNode());
            for (int j = r.pIdx; j < r.qIdx; j++) {
                AbstractInsnNode cl = arr[j].clone(labelMap);
                if (cl instanceof VarInsnNode) ((VarInsnNode) cl).var = map.get(((VarInsnNode) arr[j]).var);
                else if (cl instanceof IincInsnNode) ((IincInsnNode) cl).var = map.get(((IincInsnNode) arr[j]).var);
                body.add(cl);
            }
            // Return the live-out value(s): void / single value / boxed Object[].
            int nOut = r.liveOutSlots.size();
            if (nOut == 0) {
                body.add(new InsnNode(Opcodes.RETURN));
            } else if (nOut == 1) {
                Type t = r.liveOutTypes.get(0);
                body.add(new VarInsnNode(t.getOpcode(Opcodes.ILOAD), map.get(r.liveOutSlots.get(0))));
                body.add(new InsnNode(t.getOpcode(Opcodes.IRETURN)));
            } else {
                // Build Object[]{ box(out0), box(out1), ... } and return it.
                body.add(pushInt(nOut));
                body.add(new org.objectweb.asm.tree.TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"));
                for (int i = 0; i < nOut; i++) {
                    Type t = r.liveOutTypes.get(i);
                    body.add(new InsnNode(Opcodes.DUP));
                    body.add(pushInt(i));
                    body.add(new VarInsnNode(t.getOpcode(Opcodes.ILOAD), map.get(r.liveOutSlots.get(i))));
                    box(body, t);
                    body.add(new InsnNode(Opcodes.AASTORE));
                }
                body.add(new InsnNode(Opcodes.ARETURN));
            }
            // Dead bogus block: reached only if a caller passed the wrong seed (never).
            body.add(bogus);
            body.add(new org.objectweb.asm.tree.TypeInsnNode(Opcodes.NEW, "java/lang/IllegalStateException"));
            body.add(new InsnNode(Opcodes.DUP));
            body.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/IllegalStateException", "<init>", "()V", false));
            body.add(new InsnNode(Opcodes.ATHROW));

            StringBuilder desc = new StringBuilder("(");
            for (Type t : r.paramTypes) desc.append(t.getDescriptor());
            desc.append("I)");   // trailing seed param
            desc.append(nOut == 0 ? "V" : nOut == 1 ? r.liveOutTypes.get(0).getDescriptor() : "[Ljava/lang/Object;");

            MethodNode h = new MethodNode(Opcodes.ASM9,
                    Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                    name, desc.toString(), null, null);
            h.instructions = body;
            h.tryCatchBlocks = new ArrayList<TryCatchBlockNode>();
            h.maxStack = 0;   // recomputed by Frames.writeScoped (COMPUTE_MAXS)
            h.maxLocals = 0;
            return h;
        } catch (Throwable t) {
            return null;
        }
    }

    /** Replace the region with {@code loads...; push seedK; invokestatic helper}. */
    private static void spliceCall(ClassNode cn, MethodNode mn, Region r, MethodNode helper) {
        AbstractInsnNode[] arr = mn.instructions.toArray();
        AbstractInsnNode anchor = arr[r.pIdx];

        InsnList call = new InsnList();
        for (int i = 0; i < r.paramSlots.size(); i++) {
            Type t = r.paramTypes.get(i);
            call.add(new VarInsnNode(t.getOpcode(Opcodes.ILOAD), r.paramSlots.get(i)));
        }
        call.add(pushInt(r.seedK));   // interprocedural seed passed to the callee
        boolean itf = (cn.access & Opcodes.ACC_INTERFACE) != 0;
        call.add(new MethodInsnNode(Opcodes.INVOKESTATIC, cn.name, helper.name, helper.desc, itf));
        // Store the returned live-out value(s) back into the original local(s).
        int nOut = r.liveOutSlots.size();
        if (nOut == 1) {
            Type t = r.liveOutTypes.get(0);
            call.add(new VarInsnNode(t.getOpcode(Opcodes.ISTORE), r.liveOutSlots.get(0)));
        } else if (nOut > 1) {
            // Stack: [arr]. Unpack each element, unbox/checkcast, store; then discard arr.
            for (int i = 0; i < nOut; i++) {
                Type t = r.liveOutTypes.get(i);
                call.add(new InsnNode(Opcodes.DUP));
                call.add(pushInt(i));
                call.add(new InsnNode(Opcodes.AALOAD));
                unbox(call, t);
                call.add(new VarInsnNode(t.getOpcode(Opcodes.ISTORE), r.liveOutSlots.get(i)));
            }
            call.add(new InsnNode(Opcodes.POP)); // discard the Object[]
        }
        mn.instructions.insertBefore(anchor, call);

        // Remove the original region instructions [pIdx, qIdx).
        for (int k = r.pIdx; k < r.qIdx; k++) mn.instructions.remove(arr[k]);
    }

    /** Box a primitive on the stack into its wrapper (refs pass through) for Object[] storage. */
    private static void box(InsnList l, Type t) {
        switch (t.getSort()) {
            case Type.BOOLEAN: case Type.CHAR: case Type.BYTE: case Type.SHORT: case Type.INT:
                l.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", false)); break;
            case Type.LONG:
                l.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Long", "valueOf", "(J)Ljava/lang/Long;", false)); break;
            case Type.FLOAT:
                l.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float", "valueOf", "(F)Ljava/lang/Float;", false)); break;
            case Type.DOUBLE:
                l.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double", "valueOf", "(D)Ljava/lang/Double;", false)); break;
            default: break; // OBJECT / ARRAY: already a reference
        }
    }

    /** Unbox / checkcast an Object[] element back to {@code t} before storing into a local. */
    private static void unbox(InsnList l, Type t) {
        switch (t.getSort()) {
            case Type.BOOLEAN: case Type.CHAR: case Type.BYTE: case Type.SHORT: case Type.INT:
                l.add(new org.objectweb.asm.tree.TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Integer"));
                l.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Integer", "intValue", "()I", false)); break;
            case Type.LONG:
                l.add(new org.objectweb.asm.tree.TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Long"));
                l.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Long", "longValue", "()J", false)); break;
            case Type.FLOAT:
                l.add(new org.objectweb.asm.tree.TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Float"));
                l.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Float", "floatValue", "()F", false)); break;
            case Type.DOUBLE:
                l.add(new org.objectweb.asm.tree.TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Double"));
                l.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Double", "doubleValue", "()D", false)); break;
            case Type.ARRAY:
                l.add(new org.objectweb.asm.tree.TypeInsnNode(Opcodes.CHECKCAST, t.getDescriptor())); break;
            default: // OBJECT
                l.add(new org.objectweb.asm.tree.TypeInsnNode(Opcodes.CHECKCAST, t.getInternalName())); break;
        }
    }

    private static AbstractInsnNode pushInt(int v) {
        if (v >= -1 && v <= 5) return new InsnNode(Opcodes.ICONST_0 + v);
        if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) return new org.objectweb.asm.tree.IntInsnNode(Opcodes.BIPUSH, v);
        if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) return new org.objectweb.asm.tree.IntInsnNode(Opcodes.SIPUSH, v);
        return new org.objectweb.asm.tree.LdcInsnNode(Integer.valueOf(v));
    }

    // ---- small helpers ----

    private static int realCount(AbstractInsnNode[] arr, int p, int q) {
        int c = 0;
        for (int k = p; k < q; k++) if (arr[k].getOpcode() >= 0) c++;
        return c;
    }

    private static boolean isLoad(int op) { return op >= Opcodes.ILOAD && op <= Opcodes.ALOAD; }
    private static boolean isCat2(int op) {
        return op == Opcodes.LLOAD || op == Opcodes.DLOAD || op == Opcodes.LSTORE || op == Opcodes.DSTORE;
    }
    private static boolean isMethodExit(int op) {
        return (op >= Opcodes.IRETURN && op <= Opcodes.RETURN)
                || op == Opcodes.ATHROW || op == Opcodes.JSR || op == Opcodes.RET;
    }
    private static boolean inRange(int i, int p, int q) { return i >= p && i < q; }

    private static int indexOf(AbstractInsnNode[] arr, AbstractInsnNode t) {
        if (t == null) return -1;
        for (int i = 0; i < arr.length; i++) if (arr[i] == t) return i;
        return -1;
    }

    private static String uniqueName(Set<String> existing, Random rng) {
        for (int tries = 0; tries < 64; tries++) {
            String name = "$bo" + Integer.toHexString(rng.nextInt()); // synthetic-looking, valid identifier
            boolean clash = false;
            for (String e : existing) if (e.startsWith(name + "(")) { clash = true; break; }
            if (!clash) return name;
        }
        return "$bastionOutlined" + Integer.toHexString(rng.nextInt());
    }

    /** SimpleVerifier tolerant of unresolvable plugin/API types (never throws on merge). */
    private static final class RelaxedVerifier extends SimpleVerifier {
        RelaxedVerifier(ClassNode cn) {
            super(Opcodes.ASM9, Type.getObjectType(cn.name),
                    Type.getObjectType(cn.superName == null ? "java/lang/Object" : cn.superName),
                    ifaceTypes(cn), (cn.access & Opcodes.ACC_INTERFACE) != 0);
            setClassLoader(dev.bastion.frames.Frames.auxLoader());
        }
        private static List<Type> ifaceTypes(ClassNode cn) {
            List<Type> l = new ArrayList<Type>();
            if (cn.interfaces != null) for (String i : cn.interfaces) l.add(Type.getObjectType(i));
            return l;
        }
        @Override protected boolean isSubTypeOf(BasicValue v, BasicValue e) {
            try { return super.isSubTypeOf(v, e); } catch (Throwable t) { return true; }
        }
        @Override public BasicValue merge(BasicValue v, BasicValue w) {
            try { return super.merge(v, w); }
            catch (Throwable t) { return (v == null || w == null) ? BasicValue.UNINITIALIZED_VALUE : BasicValue.REFERENCE_VALUE; }
        }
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

    private Outlining() {}
}
