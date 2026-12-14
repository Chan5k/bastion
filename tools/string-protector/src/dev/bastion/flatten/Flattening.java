package dev.bastion.flatten;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.BasicVerifier;
import org.objectweb.asm.tree.analysis.Frame;

/**
 * TRUE control-flow flattening (state-machine dispatch).
 *
 * Unlike {@code dev.bastion.ir.AdvancedIR} — which REORDERS basic blocks while
 * preserving their original fall-through/GOTO edges — this pass DISSOLVES the
 * method's control-flow graph into a dispatcher loop driven by a synthetic
 * method-local state variable. After transformation every original block is
 * reachable ONLY through the central switch, and every original CFG edge is
 * represented as an explicit state assignment. A decompiler recovers a
 * dispatcher + state machine, not the original if/else/loop structure.
 *
 * Correctness model (fail-closed, conservative):
 *   - Basic-block boundaries are taken ONLY at points where dataflow proves the
 *     operand stack is empty, so no value ever needs to cross a dispatcher edge
 *     (no spilling). Any method with a branch target that is not such an
 *     empty-stack boundary is SKIPPED.
 *   - Excluded outright: constructors, static initialisers, synchronized methods,
 *     monitors, try/catch, invokedynamic, jsr/ret, unreachable/dead code, methods
 *     below/above the complexity budget, and anything the verifier later rejects.
 *   - Every transformed method is re-verified (BasicVerifier + COMPUTE_FRAMES
 *     write + full reparse). On ANY failure the ORIGINAL method body is restored
 *     byte-for-byte. One method never invalidates the class or the jar.
 *   - All randomness (state keys, physical block order) derives from the build
 *     seed, so output is byte-identical for a given input+seed and legitimately
 *     different across seeds.
 *
 * Selected methods are supplied by the pipeline in a selector file, one
 * {@code internalOwner methodName methodDescriptor} per line; nothing is
 * transformed that is not both selected AND provably safe here.
 *
 *   java -cp Main.jar:asm... dev.bastion.flatten.Flattening <inJar> <outJar> <seedHex> <selectorFile>
 */
public final class Flattening {

    // --- skip-reason accounting (truthful metrics) ---------------------------
    private static final class Stats {
        int considered, eligible, flattened, skipped, rolledBack, regions, edges;
        final Map<String, Integer> skipReasons = new HashMap<>();
        void skip(String reason) { skipped++; skipReasons.merge(reason, 1, Integer::sum); }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.err.println("usage: Flattening <inJar> <outJar> <seedHex> <selectorFile>");
            System.exit(2);
        }
        Set<String> selected = loadSelectors(args[3]);
        long seed = parseSeed(args[2]);
        Stats stats = new Stats();

        try (ZipFile zip = new ZipFile(args[0]);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(args[1])))) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                byte[] data = readAll(zip.getInputStream(e));
                if (e.getName().endsWith(".class") && hasSelectedFor(e.getName(), selected)
                        && !dev.bastion.compat.RuntimeProtectionPolicy.isCriticalEntry(e.getName())) {
                    data = transformClass(e.getName(), data, selected, seed, stats);
                }
                ZipEntry oe = new ZipEntry(e.getName());
                oe.setTime(FIXED_ENTRY_TIME); // deterministic output (byte-identical per seed)
                out.putNextEntry(oe);
                out.write(data);
                out.closeEntry();
            }
        }

        StringBuilder reasons = new StringBuilder();
        for (Map.Entry<String, Integer> r : stats.skipReasons.entrySet()) {
            if (reasons.length() > 0) reasons.append(',');
            reasons.append(r.getKey()).append('=').append(r.getValue());
        }
        System.out.println("flattening: considered=" + stats.considered
                + " eligible=" + stats.eligible
                + " flattened=" + stats.flattened
                + " skipped=" + stats.skipped
                + " rolledBack=" + stats.rolledBack
                + " regions=" + stats.regions
                + " edges=" + stats.edges
                + " skipReasons{" + reasons + "}");
    }

    /** Transform every selected+safe method in one class, verifying each. */
    private static byte[] transformClass(String entryName, byte[] classBytes, Set<String> selected, long seed, Stats stats) {
        final ClassNode working;
        final ClassNode pristine;
        try {
            working = read(entryName, classBytes);
            pristine = read(entryName, classBytes);
        } catch (Throwable t) {
            return classBytes; // unparseable here -> leave to other passes
        }

        Map<String, MethodNode> pristineByKey = new HashMap<>();
        for (MethodNode mn : pristine.methods) pristineByKey.put(mn.name + mn.desc, mn);

        boolean anyChange = false;
        // Counters for THIS class are folded into global stats only after the whole
        // class survives the final gate, so a silent revert can never be reported as
        // a successful flatten.
        int classFlattened = 0, classRegions = 0, classEdges = 0;
        // Identity keys (name+desc) of methods this pass actually rewrote. Only these
        // get their frames recomputed at write time; every OTHER method — including
        // any with exception handlers — keeps its original, already-valid frames.
        Set<String> changedKeys = new HashSet<>();

        for (MethodNode mn : working.methods) {
            String key = working.name + " " + mn.name + " " + mn.desc;
            if (!selected.contains(key)) continue;
            stats.considered++;

            String reason = ineligibilityReason(mn);
            if (reason != null) { stats.skip(reason); continue; }

            // Per-method deterministic RNG from the build seed.
            Random rng = new Random(seed ^ (long) (working.name + " " + mn.name + mn.desc).hashCode() * 0x9E3779B97F4A7C15L);

            InsnList savedInsns = cloneInsns(mn);
            int savedMaxLocals = mn.maxLocals, savedMaxStack = mn.maxStack;
            List<org.objectweb.asm.tree.LocalVariableNode> savedLocals = mn.localVariables;

            Plan plan;
            try {
                plan = analyzeAndPlan(working.name, mn);
            } catch (Throwable t) {
                plan = Plan.skip("analysisFailure");
            }
            if (plan.skipReason != null) { stats.skip(plan.skipReason); continue; }
            stats.eligible++;

            boolean emitted;
            try {
                emitted = emitFlattened(mn, plan, rng);
            } catch (Throwable t) {
                emitted = false;
            }
            if (!emitted) {
                restore(mn, savedInsns, savedMaxLocals, savedMaxStack, savedLocals);
                stats.skip("emitFailure");
                continue;
            }

            boolean vm = verifyMethod(working.name, mn);
            // Whole-class writability gate, but SCOPED: recompute frames only for the
            // methods changed so far (this one included) and preserve every untouched
            // method's frames. This checks exactly what will ship and never rejects a
            // valid flatten because of an unrelated sibling (e.g. a lambda/invokedynamic
            // or try/catch method) whose frames a whole-class recompute would disturb.
            boolean vc = false;
            if (vm) {
                changedKeys.add(mn.name + mn.desc);
                byte[] probe = dev.bastion.frames.Frames.writeScoped(working, changedKeys, classBytes);
                vc = probe != null
                        && dev.bastion.verify.BytecodeVerifier.verifyClassBytes(probe, entryName) == null;
                if (!vc) changedKeys.remove(mn.name + mn.desc);
            }
            boolean ok = vm && vc;
            if (System.getenv("FLATTEN_DEBUG") != null && !ok) {
                System.err.println("ROLLBACK " + mn.name + mn.desc + " verifyMethod=" + vm + " verifyClass=" + vc);
            }
            if (ok) {
                classFlattened++;
                classRegions += plan.regionCount;
                classEdges += plan.edgeCount;
                anyChange = true;
            } else {
                // Fail closed: restore this method's exact original body.
                restore(mn, cloneInsns(pristineByKey.get(mn.name + mn.desc)), savedMaxLocals, savedMaxStack, savedLocals);
                stats.rolledBack++;
            }
        }

        if (!anyChange) return classBytes;

        byte[] outBytes;
        try {
            // Scoped write: recompute frames ONLY for the methods we flattened, and
            // preserve every untouched method's original StackMapTable verbatim.
            outBytes = dev.bastion.frames.Frames.writeScoped(working, changedKeys, classBytes);
        } catch (Throwable t) {
            outBytes = null;
        }
        // Final whole-class gate: version-safe reparse AND precise type verification
        // of the emitted frames. If the class cannot be proven correct we ship the
        // ORIGINAL bytes untouched — and report those methods as rolled back rather
        // than flattened, so the metrics never overstate what actually shipped.
        if (outBytes == null
                || dev.bastion.verify.BytecodeVerifier.structuralError(outBytes, entryName) != null
                || dev.bastion.verify.BytecodeVerifier.verifyClassBytes(outBytes, entryName) != null) {
            stats.rolledBack += classFlattened;
            if (classFlattened > 0) stats.skipReasons.merge("finalGateFailed", classFlattened, Integer::sum);
            return classBytes;
        }
        stats.flattened += classFlattened;
        stats.regions += classRegions;
        stats.edges += classEdges;
        return outBytes;
    }

    // --- eligibility ---------------------------------------------------------

    /** Returns a skip-reason string, or null if the method passes the hard gates. */
    private static String ineligibilityReason(MethodNode mn) {
        if (mn.instructions == null || mn.instructions.size() == 0) return "empty";
        if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return "abstractOrNative";
        if ((mn.access & Opcodes.ACC_SYNCHRONIZED) != 0) return "synchronized";
        if ("<init>".equals(mn.name)) return "constructor";
        if ("<clinit>".equals(mn.name)) return "clinit";
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) return "exceptionHandlers";
        for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
            int op = in.getOpcode();
            if (op == Opcodes.JSR || op == Opcodes.RET) return "jsrRet";
            if (op == Opcodes.INVOKEDYNAMIC) return "invokedynamic";
            if (op == Opcodes.MONITORENTER || op == Opcodes.MONITOREXIT) return "monitor";
        }
        if (mn.instructions.size() > MAX_INSNS) return "sizeBudget";
        return null;
    }

    /** Fixed zip-entry timestamp so identical input+seed yields byte-identical jars. */
    private static final long FIXED_ENTRY_TIME = 1000L * 60 * 60 * 24 * 365 * 10; // 1980-ish, deterministic
    private static final int MAX_INSNS = 2000;
    private static final int MAX_REGIONS = 150;
    private static final int MIN_REGIONS = 3;

    // --- CFG extraction + flattening plan ------------------------------------

    /** Terminator classification for a region. */
    private enum TermKind { CONDITIONAL, GOTO, SWITCH, RETURN_OR_THROW, FALLTHROUGH }

    private static final class Region {
        int start, end;          // [start,end) over the node array
        int lastRealIdx;         // index of the terminator (or last real insn)
        TermKind kind;
        // successor region ids (index-order ids):
        int takenRegion = -1, fallRegion = -1, gotoRegion = -1;
        int[] switchCaseKeys;    // for SWITCH: the literal case keys
        int[] switchCaseRegions; // parallel region ids
        int switchDefaultRegion = -1;
    }

    private static final class Plan {
        String skipReason;
        AbstractInsnNode[] nodes;
        List<Region> regions;
        int regionCount, edgeCount;
        /** Per-local-slot kind to pre-initialise at method entry (0 = leave alone). */
        int[] initKinds;
        static Plan skip(String r) { Plan p = new Plan(); p.skipReason = r; return p; }
    }

    // Local-slot kinds. 1=int-family, 2=long, 3=float, 4=double, 5=reference.
    private static int kindOfSort(int sort) {
        switch (sort) {
            case Type.BOOLEAN: case Type.CHAR: case Type.BYTE: case Type.SHORT: case Type.INT: return 1;
            case Type.LONG: return 2;
            case Type.FLOAT: return 3;
            case Type.DOUBLE: return 4;
            case Type.ARRAY: case Type.OBJECT: return 5;
            default: return 0;
        }
    }

    /**
     * Compute the pre-initialisation plan for local slots. After flattening every
     * block enters through the dispatcher, so a slot that is undefined on the
     * entry path but defined on a back-edge merges to TOP and the verifier rejects
     * any region that reads it. Pre-initialising every NON-PARAMETER slot to a
     * typed default at method entry makes the slot defined at the dispatcher for
     * all paths; the value is always overwritten before a real read (the original
     * assigns before use on every path), so runtime semantics are unchanged.
     *
     * Returns null (and a skip reason set by the caller) when a slot is used with
     * more than one primitive kind (javac slot reuse across disjoint scopes) —
     * conservatively unsupported.
     */
    private static int[] computeInitKinds(MethodNode mn, Frame<BasicValue>[] frames, boolean[] conflict) {
        int maxLocals = mn.maxLocals;
        int[] kinds = new int[maxLocals];
        boolean[] reserved = new boolean[maxLocals]; // high half of long/double
        for (Frame<BasicValue> f : frames) {
            if (f == null) continue;
            for (int s = 0; s < maxLocals && s < f.getLocals(); s++) {
                BasicValue v = f.getLocal(s);
                if (v == null) continue;
                Type t = v.getType();
                if (t == null) continue;
                int k = kindOfSort(t.getSort());
                if (k == 0) continue;
                if (kinds[s] == 0) kinds[s] = k;
                else if (kinds[s] != k) { conflict[0] = true; return null; }
                if ((k == 2 || k == 4) && s + 1 < maxLocals) reserved[s + 1] = true;
            }
        }
        int paramSlots = (mn.access & Opcodes.ACC_STATIC) != 0 ? 0 : 1;
        for (Type at : Type.getArgumentTypes(mn.desc)) paramSlots += at.getSize();

        int[] init = new int[maxLocals];
        for (int s = paramSlots; s < maxLocals; s++) {
            if (reserved[s]) continue;      // never touch a long/double high half
            init[s] = kinds[s];             // 0 leaves the slot alone
        }
        return init;
    }

    private static Plan analyzeAndPlan(String owner, MethodNode mn) throws Exception {
        Analyzer<BasicValue> analyzer = new Analyzer<>(new BasicVerifier());
        Frame<BasicValue>[] frames = analyzer.analyze(owner, mn);
        AbstractInsnNode[] nodes = mn.instructions.toArray();

        // Empty-operand-stack cut points (region starts). Back up over
        // labels/frames/lines so a region begins at its first REAL instruction's
        // leading decorations — but the recorded start is the real instruction.
        TreeSet<Integer> starts = new TreeSet<>();
        starts.add(firstRealIndex(nodes, 0));
        for (int i = 0; i < nodes.length; i++) {
            AbstractInsnNode n = nodes[i];
            if (n.getOpcode() < 0) continue;
            Frame<BasicValue> f = frames[i];
            if (f == null) return Plan.skip("deadCode"); // unreachable real insn
            if (f.getStackSize() == 0) starts.add(i);
        }
        List<Integer> startList = new ArrayList<>(starts);
        if (startList.size() < MIN_REGIONS) return Plan.skip("complexityTooLow");
        if (startList.size() > MAX_REGIONS) return Plan.skip("complexityTooHigh");

        // region id (index order) -> start index; and start index -> region id.
        Map<Integer, Integer> startToRegion = new HashMap<>();
        for (int b = 0; b < startList.size(); b++) startToRegion.put(startList.get(b), b);

        List<Region> regions = new ArrayList<>();
        for (int b = 0; b < startList.size(); b++) {
            Region r = new Region();
            r.start = startList.get(b);
            r.end = (b + 1 < startList.size()) ? startList.get(b + 1) : nodes.length;
            r.lastRealIdx = lastRealIndex(nodes, r.start, r.end);
            if (r.lastRealIdx < 0) return Plan.skip("emptyRegion");
            regions.add(r);
        }

        int edges = 0;
        for (int b = 0; b < regions.size(); b++) {
            Region r = regions.get(b);
            AbstractInsnNode last = nodes[r.lastRealIdx];
            int op = last.getOpcode();
            if (isConditional(op)) {
                r.kind = TermKind.CONDITIONAL;
                Integer taken = resolveRegion(((JumpInsnNode) last).label, nodes, startToRegion);
                if (taken == null) return Plan.skip("branchTargetNotBoundary");
                if (b + 1 >= regions.size()) return Plan.skip("danglingFallthrough");
                r.takenRegion = taken;
                r.fallRegion = b + 1;
                edges += 2;
            } else if (op == Opcodes.GOTO) {
                r.kind = TermKind.GOTO;
                Integer t = resolveRegion(((JumpInsnNode) last).label, nodes, startToRegion);
                if (t == null) return Plan.skip("branchTargetNotBoundary");
                r.gotoRegion = t;
                edges += 1;
            } else if (op == Opcodes.TABLESWITCH || op == Opcodes.LOOKUPSWITCH) {
                r.kind = TermKind.SWITCH;
                if (!planSwitch(last, nodes, startToRegion, r)) return Plan.skip("branchTargetNotBoundary");
                edges += r.switchCaseRegions.length + 1;
            } else if (isReturnOrThrow(op)) {
                r.kind = TermKind.RETURN_OR_THROW;
            } else {
                // No branch terminator -> falls through to the next region.
                if (b + 1 >= regions.size()) return Plan.skip("danglingFallthrough");
                r.kind = TermKind.FALLTHROUGH;
                r.fallRegion = b + 1;
                edges += 1;
            }
        }

        boolean[] conflict = new boolean[1];
        int[] initKinds = computeInitKinds(mn, frames, conflict);
        if (conflict[0] || initKinds == null) return Plan.skip("slotTypeConflict");

        Plan p = new Plan();
        p.nodes = nodes;
        p.regions = regions;
        p.regionCount = regions.size();
        p.edgeCount = edges;
        p.initKinds = initKinds;
        return p;
    }

    private static boolean planSwitch(AbstractInsnNode last, AbstractInsnNode[] nodes, Map<Integer, Integer> startToRegion, Region r) {
        List<Integer> keys = new ArrayList<>();
        List<Integer> regs = new ArrayList<>();
        List<LabelNode> labels;
        List<Integer> keyList;
        LabelNode dflt;
        if (last.getOpcode() == Opcodes.LOOKUPSWITCH) {
            LookupSwitchInsnNode s = (LookupSwitchInsnNode) last;
            labels = s.labels; keyList = s.keys; dflt = s.dflt;
        } else {
            TableSwitchInsnNode s = (TableSwitchInsnNode) last;
            labels = s.labels; keyList = new ArrayList<>();
            for (int k = s.min; k <= s.max; k++) keyList.add(k);
            dflt = s.dflt;
        }
        for (int i = 0; i < labels.size(); i++) {
            Integer reg = resolveRegion(labels.get(i), nodes, startToRegion);
            if (reg == null) return false;
            keys.add(keyList.get(i));
            regs.add(reg);
        }
        Integer dr = resolveRegion(dflt, nodes, startToRegion);
        if (dr == null) return false;
        r.switchDefaultRegion = dr;
        r.switchCaseKeys = new int[keys.size()];
        r.switchCaseRegions = new int[regs.size()];
        for (int i = 0; i < keys.size(); i++) { r.switchCaseKeys[i] = keys.get(i); r.switchCaseRegions[i] = regs.get(i); }
        return true;
    }

    /** Resolve a branch target label to a region id, or null if it is not an empty-stack region boundary. */
    private static Integer resolveRegion(LabelNode label, AbstractInsnNode[] nodes, Map<Integer, Integer> startToRegion) {
        int idx = indexOf(nodes, label);
        if (idx < 0) return null;
        int real = firstRealIndex(nodes, idx);
        if (real < 0) return null;
        return startToRegion.get(real);
    }

    // --- emission ------------------------------------------------------------

    private static boolean emitFlattened(MethodNode mn, Plan plan, Random rng) {
        int n = plan.regions.size();
        AbstractInsnNode[] nodes = plan.nodes;
        int stateSlot = mn.maxLocals; // fresh method-local int slot

        // Seed-derived DISTINCT physical state keys, one per region.
        int[] keys = distinctKeys(rng, n);

        LabelNode dispatch = new LabelNode();
        LabelNode[] caseLabel = new LabelNode[n];
        for (int b = 0; b < n; b++) caseLabel[b] = new LabelNode();

        InsnList out = new InsnList();
        // Pre-initialise non-parameter local slots so every slot is defined at the
        // dispatcher merge (values are dead — always overwritten before a real read).
        for (int s = 0; s < plan.initKinds.length; s++) {
            switch (plan.initKinds[s]) {
                case 1: out.add(new InsnNode(Opcodes.ICONST_0)); out.add(new VarInsnNode(Opcodes.ISTORE, s)); break;
                case 2: out.add(new InsnNode(Opcodes.LCONST_0)); out.add(new VarInsnNode(Opcodes.LSTORE, s)); break;
                case 3: out.add(new InsnNode(Opcodes.FCONST_0)); out.add(new VarInsnNode(Opcodes.FSTORE, s)); break;
                case 4: out.add(new InsnNode(Opcodes.DCONST_0)); out.add(new VarInsnNode(Opcodes.DSTORE, s)); break;
                case 5: out.add(new InsnNode(Opcodes.ACONST_NULL)); out.add(new VarInsnNode(Opcodes.ASTORE, s)); break;
                default: break;
            }
        }
        // prologue: state = keys[entryRegion=0]; fall into dispatcher.
        out.add(pushInt(keys[0]));
        out.add(new VarInsnNode(Opcodes.ISTORE, stateSlot));
        out.add(dispatch);
        out.add(new VarInsnNode(Opcodes.ILOAD, stateSlot));
        // dispatcher: LOOKUPSWITCH(sorted physical key -> region case label).
        Integer[] order = new Integer[n];
        for (int b = 0; b < n; b++) order[b] = b;
        java.util.Arrays.sort(order, (x, y) -> Integer.compare(keys[x], keys[y]));
        int[] sortedKeys = new int[n];
        LabelNode[] sortedLabels = new LabelNode[n];
        for (int i = 0; i < n; i++) { sortedKeys[i] = keys[order[i]]; sortedLabels[i] = caseLabel[order[i]]; }
        out.add(new LookupSwitchInsnNode(caseLabel[0], sortedKeys, sortedLabels)); // default unreachable

        // Emit regions in a seed-shuffled PHYSICAL order (semantics independent of
        // layout — every entry is via the dispatcher).
        List<Integer> emitOrder = new ArrayList<>();
        for (int b = 0; b < n; b++) emitOrder.add(b);
        Collections.shuffle(emitOrder, rng);

        for (int b : emitOrder) {
            Region r = plan.regions.get(b);
            out.add(caseLabel[b]);
            switch (r.kind) {
                case RETURN_OR_THROW:
                    // Body INCLUDING the terminal return/athrow.
                    copyBody(out, nodes, r.start, r.lastRealIdx + 1);
                    break;
                case FALLTHROUGH:
                    copyBody(out, nodes, r.start, r.end);
                    transition(out, keys[r.fallRegion], stateSlot, dispatch);
                    break;
                case GOTO:
                    copyBody(out, nodes, r.start, r.lastRealIdx); // drop the GOTO
                    transition(out, keys[r.gotoRegion], stateSlot, dispatch);
                    break;
                case CONDITIONAL: {
                    copyBody(out, nodes, r.start, r.lastRealIdx); // drop the IF
                    int cc = nodes[r.lastRealIdx].getOpcode();
                    LabelNode taken = new LabelNode();
                    out.add(new JumpInsnNode(cc, taken)); // same condition, same operands
                    transition(out, keys[r.fallRegion], stateSlot, dispatch); // not taken
                    out.add(taken);
                    transition(out, keys[r.takenRegion], stateSlot, dispatch); // taken
                    break;
                }
                case SWITCH: {
                    copyBody(out, nodes, r.start, r.lastRealIdx); // drop the switch
                    LabelNode[] caseStubs = new LabelNode[r.switchCaseRegions.length];
                    for (int i = 0; i < caseStubs.length; i++) caseStubs[i] = new LabelNode();
                    LabelNode dfltStub = new LabelNode();
                    // Rebuild as a LOOKUPSWITCH (keys must be ascending + distinct).
                    Integer[] idx = new Integer[r.switchCaseKeys.length];
                    for (int i = 0; i < idx.length; i++) idx[i] = i;
                    java.util.Arrays.sort(idx, (x, y) -> Integer.compare(r.switchCaseKeys[x], r.switchCaseKeys[y]));
                    int[] sk = new int[idx.length];
                    LabelNode[] sl = new LabelNode[idx.length];
                    for (int i = 0; i < idx.length; i++) { sk[i] = r.switchCaseKeys[idx[i]]; sl[i] = caseStubs[idx[i]]; }
                    out.add(new LookupSwitchInsnNode(dfltStub, sk, sl));
                    for (int i = 0; i < caseStubs.length; i++) {
                        out.add(caseStubs[i]);
                        transition(out, keys[r.switchCaseRegions[i]], stateSlot, dispatch);
                    }
                    out.add(dfltStub);
                    transition(out, keys[r.switchDefaultRegion], stateSlot, dispatch);
                    break;
                }
                default:
                    return false;
            }
        }

        mn.instructions = out;
        mn.maxLocals = Math.max(mn.maxLocals, stateSlot + 1);
        mn.localVariables = null; // physical layout changed; LVT ranges are invalid
        return true;
    }

    /** state = key; goto dispatch. */
    private static void transition(InsnList out, int key, int stateSlot, LabelNode dispatch) {
        out.add(pushInt(key));
        out.add(new VarInsnNode(Opcodes.ISTORE, stateSlot));
        out.add(new JumpInsnNode(Opcodes.GOTO, dispatch));
    }

    /** Copy the REAL instructions in [from,to), stripping labels/lines/frames. */
    private static void copyBody(InsnList out, AbstractInsnNode[] nodes, int from, int to) {
        Map<LabelNode, LabelNode> noLabels = new HashMap<>();
        for (int i = from; i < to; i++) {
            AbstractInsnNode in = nodes[i];
            if (in instanceof LabelNode || in instanceof LineNumberNode || in instanceof FrameNode) continue;
            out.add(in.clone(noLabels));
        }
    }

    private static int[] distinctKeys(Random rng, int n) {
        LinkedHashSet<Integer> set = new LinkedHashSet<>();
        while (set.size() < n) set.add(rng.nextInt());
        int[] keys = new int[n];
        int i = 0;
        for (int k : set) keys[i++] = k;
        return keys;
    }

    // --- verification (mirrors AdvancedIR) -----------------------------------

    private static boolean verifyMethod(String owner, MethodNode mn) {
        try {
            new Analyzer<>(new BasicVerifier()).analyze(owner, mn);
            return true;
        } catch (Throwable t) {
            if (System.getenv("FLATTEN_DEBUG") != null) {
                System.err.println("  verifyMethod " + mn.name + mn.desc + " -> " + t);
            }
            return false;
        }
    }

    private static boolean verifyClassWritable(ClassNode cn) {
        try {
            HierarchyAwareWriter cw = new HierarchyAwareWriter(ClassWriter.COMPUTE_FRAMES);
            cn.accept(cw);
            if (cw.unresolvableMerge) return false;
            // Authoritative gate: reparse (version-safe) and run PRECISE reference/
            // array type verification on the actual emitted frames. BasicVerifier is
            // reference-blind and would accept an Object-widened slot where the
            // bytecode needs a concrete UUID/byte[]/char[]; SimpleVerifier does not.
            return dev.bastion.verify.BytecodeVerifier.verifyClassBytes(cw.toByteArray(), cn.name + ".class") == null;
        } catch (Throwable t) {
            return false;
        }
    }

    private static byte[] writeClass(ClassNode cn, byte[] originalBytes) {
        HierarchyAwareWriter cw = new HierarchyAwareWriter(ClassWriter.COMPUTE_FRAMES);
        cn.accept(cw);
        if (cw.unresolvableMerge) throw new IllegalStateException("unresolvable frame merge at final write");
        return dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(originalBytes, cw.toByteArray());
    }

    private static final class HierarchyAwareWriter extends ClassWriter {
        boolean unresolvableMerge = false;
        HierarchyAwareWriter(int flags) { super(flags); }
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

    // --- helpers -------------------------------------------------------------

    private static void restore(MethodNode mn, InsnList insns, int maxLocals, int maxStack,
                                List<org.objectweb.asm.tree.LocalVariableNode> locals) {
        mn.instructions = insns;
        mn.maxLocals = maxLocals;
        mn.maxStack = maxStack;
        mn.localVariables = locals;
    }

    private static boolean isConditional(int op) {
        return (op >= Opcodes.IFEQ && op <= Opcodes.IF_ACMPNE) || op == Opcodes.IFNULL || op == Opcodes.IFNONNULL;
    }

    private static boolean isReturnOrThrow(int op) {
        switch (op) {
            case Opcodes.IRETURN: case Opcodes.LRETURN: case Opcodes.FRETURN:
            case Opcodes.DRETURN: case Opcodes.ARETURN: case Opcodes.RETURN:
            case Opcodes.ATHROW:
                return true;
            default:
                return false;
        }
    }

    private static int firstRealIndex(AbstractInsnNode[] nodes, int from) {
        for (int i = from; i < nodes.length; i++) if (nodes[i].getOpcode() >= 0) return i;
        return -1;
    }

    private static int lastRealIndex(AbstractInsnNode[] nodes, int start, int end) {
        for (int i = end - 1; i >= start; i--) if (nodes[i].getOpcode() >= 0) return i;
        return -1;
    }

    private static int indexOf(AbstractInsnNode[] nodes, AbstractInsnNode target) {
        for (int i = 0; i < nodes.length; i++) if (nodes[i] == target) return i;
        return -1;
    }

    private static AbstractInsnNode pushInt(int v) {
        if (v >= -1 && v <= 5) return new InsnNode(Opcodes.ICONST_0 + v);
        if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) return new IntInsnNode(Opcodes.BIPUSH, v);
        if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) return new IntInsnNode(Opcodes.SIPUSH, v);
        return new LdcInsnNode(Integer.valueOf(v));
    }

    private static InsnList cloneInsns(MethodNode mn) {
        if (mn == null || mn.instructions == null) return new InsnList();
        Map<LabelNode, LabelNode> map = new HashMap<>();
        for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
            if (in instanceof LabelNode) map.put((LabelNode) in, new LabelNode());
        }
        InsnList copy = new InsnList();
        for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) copy.add(in.clone(map));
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
        for (String s : selected) if (s.startsWith(owner + " ")) return true;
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
        } catch (Throwable ignore) { /* no selector file -> transform nothing */ }
        return out;
    }

    private static long parseSeed(String hex) {
        try {
            String h = hex.length() > 16 ? hex.substring(0, 16) : hex;
            return Long.parseUnsignedLong(h, 16);
        } catch (Throwable t) {
            long acc = 0xCBF29CE484222325L;
            for (int i = 0; i < (hex == null ? 0 : hex.length()); i++) { acc ^= hex.charAt(i); acc *= 0x100000001B3L; }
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

    private Flattening() {}
}
