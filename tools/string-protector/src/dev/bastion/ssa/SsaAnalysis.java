package dev.bastion.ssa;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

/**
 * SSA-form analysis over a method's local variables — the "IR depth" layer:
 * dominators &amp; dominance frontiers ({@link Dominators}), φ-placement at iterated
 * dominance frontiers, dominator-tree renaming into versioned defs, def-use chains,
 * a constant lattice (SCCP-lite), and liveness. It is <b>pure analysis</b>: it never
 * emits or mutates bytecode, so it carries zero verifier risk. Transforms query it
 * (e.g. "give me a live, genuinely-variable int local here") to become smarter
 * without any transform-and-lower round trip.
 *
 * <p>SSA is built over locals, not the operand stack: local def/use is exactly what
 * the transforms need, and staying off the stack keeps the model simple and exact.
 * Build via {@link #of(MethodNode)}; returns {@code null} if the method cannot be
 * analysed (callers must fall back).
 */
public final class SsaAnalysis {

    public enum ConstKind { CONSTANT, VARIABLE, UNKNOWN }
    public enum Cat { INT, LONG, FLOAT, DOUBLE, REF, OTHER }

    /** A single static definition of a local (method parameter, store, iinc, or φ). */
    public static final class Def {
        enum Kind { PARAM, STORE, IINC, PHI }
        Kind kind; int block; int local; int version = -1;
        AbstractInsnNode insn;                       // STORE/IINC site (null for PARAM/PHI)
        final List<Def> phiIn = new ArrayList<Def>();// φ operands, one per predecessor
        Cat cat = Cat.OTHER;
        ConstKind constKind = ConstKind.UNKNOWN;
        long constVal;
        public Cat category() { return cat; }
        public ConstKind constant() { return constKind; }
        public long constValue() { return constVal; }
    }

    private final Cfg cfg;
    private final Dominators dom;
    private final Map<AbstractInsnNode, Map<Integer, Def>> reaching; // real insn -> (local -> reaching def)
    private final Map<Def, List<AbstractInsnNode>> defUses;
    private final List<Integer>[] liveOut;     // block id -> live-out locals
    private final int maxLocals;

    @SuppressWarnings("unchecked")
    private SsaAnalysis(Cfg cfg, Dominators dom, Map<AbstractInsnNode, Map<Integer, Def>> reaching,
                        Map<Def, List<AbstractInsnNode>> defUses, List<Integer>[] liveOut, int maxLocals) {
        this.cfg = cfg; this.dom = dom; this.reaching = reaching; this.defUses = defUses;
        this.liveOut = liveOut; this.maxLocals = maxLocals;
    }

    // ---- public query API ----------------------------------------------------

    public Cfg cfg() { return cfg; }
    public Dominators dominators() { return dom; }

    /** The SSA def of {@code local} reaching the point just before {@code insn} (or null). */
    public Def reachingDef(AbstractInsnNode insn, int local) {
        Map<Integer, Def> m = reaching.get(insn);
        return m == null ? null : m.get(local);
    }

    /** All uses of a def (def-use chain). */
    public List<AbstractInsnNode> uses(Def def) {
        List<AbstractInsnNode> u = defUses.get(def);
        return u == null ? java.util.Collections.<AbstractInsnNode>emptyList() : u;
    }

    /** Constant classification of {@code local} as seen just before {@code insn}. */
    public ConstKind constKindAt(AbstractInsnNode insn, int local) {
        Def d = reachingDef(insn, local);
        return d == null ? ConstKind.UNKNOWN : d.constKind;
    }

    /** True if {@code local} is live just before {@code insn}. */
    public boolean liveAt(AbstractInsnNode insn, int local) {
        Cfg.Block b = cfg.blockOf(insn);
        if (b == null) return false;
        int at = cfg.indexOf(insn);
        // Live if read at/after `at` within the block before any redefinition,
        // else if it survives to block end (live-out) with no intervening def.
        for (int k = at; k < b.end; k++) {
            AbstractInsnNode in = cfg.insns[k];
            if (isLoad(in, local)) return true;
            if (isDef(in, local)) return false; // redefined before any use
        }
        return liveOut[b.id].contains(Integer.valueOf(local));
    }

    /**
     * Locals that are, just before {@code insn}: live, of int category, and provably
     * NOT constant (a genuine runtime-variable value) — ideal opacity sources for a
     * predicate a per-method folder cannot simplify. Ascending slot order.
     */
    public List<Integer> variableIntLocalsAt(AbstractInsnNode insn) {
        List<Integer> out = new ArrayList<Integer>();
        for (int v = 0; v < maxLocals; v++) {
            Def d = reachingDef(insn, v);
            if (d == null || d.cat != Cat.INT) continue;
            if (d.constKind != ConstKind.VARIABLE) continue;
            if (!liveAt(insn, v)) continue;
            out.add(v);
        }
        return out;
    }

    // ---- construction --------------------------------------------------------

    @SuppressWarnings("unchecked")
    public static SsaAnalysis of(MethodNode mn) {
        try {
            if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return null;
            Cfg cfg = Cfg.build(mn);
            if (cfg == null) return null;
            Dominators dom = Dominators.compute(cfg);
            int maxLocals = Math.max(mn.maxLocals, computeMaxLocalRef(cfg) + 2);

            // 1. Def sites per local + param defs at entry.
            List<Set<Integer>> defSites = new ArrayList<Set<Integer>>(); // local -> block ids
            for (int i = 0; i < maxLocals; i++) defSites.add(new HashSet<Integer>());
            Map<Integer, Cat> paramCat = new HashMap<Integer, Cat>();
            paramDefs(mn, paramCat);
            for (int lv : paramCat.keySet()) defSites.get(lv).add(0);
            for (Cfg.Block b : cfg.blocks) {
                for (int k = b.start; k < b.end; k++) {
                    AbstractInsnNode in = cfg.insns[k];
                    int dl = defLocal(in);
                    if (dl >= 0 && dl < maxLocals) defSites.get(dl).add(b.id);
                }
            }

            // 2. φ placement at iterated dominance frontiers.
            //    phis[block][local] = φ Def.
            List<Map<Integer, Def>> phis = new ArrayList<Map<Integer, Def>>();
            for (int i = 0; i < cfg.blocks.size(); i++) phis.add(new HashMap<Integer, Def>());
            for (int v = 0; v < maxLocals; v++) {
                if (defSites.get(v).isEmpty()) continue;
                Deque<Integer> work = new ArrayDeque<Integer>(defSites.get(v));
                Set<Integer> hasPhi = new HashSet<Integer>();
                Set<Integer> everOnWork = new HashSet<Integer>(defSites.get(v));
                while (!work.isEmpty()) {
                    int x = work.poll();
                    if (!dom.reachable(x)) continue;
                    for (int y : dom.dominanceFrontier(x)) {
                        if (hasPhi.add(y)) {
                            Def phi = new Def();
                            phi.kind = Def.Kind.PHI; phi.block = y; phi.local = v;
                            phis.get(y).put(v, phi);
                            if (everOnWork.add(y)) work.add(y);
                        }
                    }
                }
            }

            // 3. Rename over the dominator tree; record reaching defs for every real insn,
            //    fill φ operands, and build def-use chains.
            Renamer rn = new Renamer(cfg, dom, phis, paramCat, maxLocals);
            rn.run();

            // 4. Constant lattice over all defs (SCCP-lite to fixpoint).
            constantLattice(rn.allDefs, rn.reaching);

            // 5. Liveness (backward dataflow), for liveAt().
            List<Integer>[] liveOut = liveness(cfg, maxLocals);

            return new SsaAnalysis(cfg, dom, rn.reaching, rn.defUses, liveOut, maxLocals);
        } catch (Throwable t) {
            return null;
        }
    }

    /** Dominator-tree renaming: versions locals, records reaching defs, fills φ operands. */
    private static final class Renamer {
        final Cfg cfg; final Dominators dom; final List<Map<Integer, Def>> phis;
        final Map<Integer, Cat> paramCat; final int maxLocals;
        final Deque<Def>[] stacks;
        final int[][] children;                 // dom-tree children per block
        int versionCounter = 0;
        final Map<AbstractInsnNode, Map<Integer, Def>> reaching = new HashMap<AbstractInsnNode, Map<Integer, Def>>();
        final Map<Def, List<AbstractInsnNode>> defUses = new HashMap<Def, List<AbstractInsnNode>>();
        final List<Def> allDefs = new ArrayList<Def>();

        @SuppressWarnings("unchecked")
        Renamer(Cfg cfg, Dominators dom, List<Map<Integer, Def>> phis, Map<Integer, Cat> paramCat, int maxLocals) {
            this.cfg = cfg; this.dom = dom; this.phis = phis; this.paramCat = paramCat; this.maxLocals = maxLocals;
            this.stacks = new Deque[maxLocals];
            for (int i = 0; i < maxLocals; i++) stacks[i] = new ArrayDeque<Def>();
            // dom-tree children
            int n = cfg.blocks.size();
            List<List<Integer>> ch = new ArrayList<List<Integer>>();
            for (int i = 0; i < n; i++) ch.add(new ArrayList<Integer>());
            for (int b = 0; b < n; b++) { int id = dom.immediateDominator(b); if (id >= 0) ch.get(id).add(b); }
            children = new int[n][];
            for (int i = 0; i < n; i++) { children[i] = new int[ch.get(i).size()]; for (int j = 0; j < children[i].length; j++) children[i][j] = ch.get(i).get(j); }
        }

        void run() {
            // Param defs live from entry.
            for (Map.Entry<Integer, Cat> e : paramCat.entrySet()) {
                Def d = new Def(); d.kind = Def.Kind.PARAM; d.block = 0; d.local = e.getKey();
                d.cat = e.getValue(); d.version = versionCounter++;
                stacks[e.getKey()].push(d); allDefs.add(d);
            }
            renameIterative();
        }

        /** Iterative dominator-tree walk with an explicit undo log (no recursion depth risk). */
        void renameIterative() {
            Deque<int[]> stack = new ArrayDeque<int[]>(); // {block, phase} phase 0=enter,1=exit
            Deque<List<Def>> pushed = new ArrayDeque<List<Def>>();
            stack.push(new int[]{0, 0});
            while (!stack.isEmpty()) {
                int[] fr = stack.peek();
                int b = fr[0];
                if (fr[1] == 0) {
                    fr[1] = 1;
                    List<Def> localPushed = new ArrayList<Def>();
                    enter(b, localPushed);
                    pushed.push(localPushed);
                    for (int c : children[b]) stack.push(new int[]{c, 0});
                } else {
                    stack.pop();
                    for (Def d : pushed.pop()) stacks[d.local].pop();
                }
            }
        }

        void enter(int b, List<Def> localPushed) {
            Cfg.Block blk = cfg.blocks.get(b);
            // φ defs first.
            for (Map.Entry<Integer, Def> e : phis.get(b).entrySet()) {
                Def phi = e.getValue(); phi.version = versionCounter++;
                stacks[e.getKey()].push(phi); localPushed.add(phi); allDefs.add(phi);
            }
            for (int k = blk.start; k < blk.end; k++) {
                AbstractInsnNode in = cfg.insns[k];
                if (in.getOpcode() < 0) continue;
                // record reaching defs for every real insn (snapshot of current tops)
                Map<Integer, Def> snap = null;
                int useL = useLocal(in);
                int defL = defLocal(in);
                if (useL >= 0) {
                    Def top = stacks[useL].peek();
                    if (top != null) { addUse(top, in); }
                }
                // snapshot ALL current defs (for reachingDef queries at arbitrary points)
                for (int v = 0; v < maxLocals; v++) {
                    Def top = stacks[v].peek();
                    if (top != null) { if (snap == null) snap = new HashMap<Integer, Def>(); snap.put(v, top); }
                }
                if (snap != null) reaching.put(in, snap);
                if (defL >= 0) {
                    Def d = new Def(); d.kind = (in instanceof IincInsnNode) ? Def.Kind.IINC : Def.Kind.STORE;
                    d.block = b; d.local = defL; d.insn = in; d.cat = catOf(in); d.version = versionCounter++;
                    stacks[defL].push(d); localPushed.add(d); allDefs.add(d);
                }
            }
            // fill φ operands of successors.
            for (int s : blk.succ) {
                for (Map.Entry<Integer, Def> e : phis.get(s).entrySet()) {
                    Def top = stacks[e.getKey()].peek();
                    if (top != null) e.getValue().phiIn.add(top);
                }
            }
        }

        void addUse(Def d, AbstractInsnNode in) {
            List<AbstractInsnNode> l = defUses.get(d);
            if (l == null) { l = new ArrayList<AbstractInsnNode>(); defUses.put(d, l); }
            l.add(in);
        }
    }

    // ---- constant lattice ----------------------------------------------------

    private static void constantLattice(List<Def> defs, Map<AbstractInsnNode, Map<Integer, Def>> reaching) {
        boolean changed = true;
        int guard = 0;
        while (changed && guard++ < 10000) {
            changed = false;
            for (Def d : defs) {
                ConstKind before = d.constKind; long bv = d.constVal;
                evalDef(d, reaching);
                if (d.constKind != before || d.constVal != bv) changed = true;
            }
        }
        // Any still-UNKNOWN def is treated as VARIABLE (safe: never claim a false constant).
        for (Def d : defs) if (d.constKind == ConstKind.UNKNOWN) d.constKind = ConstKind.VARIABLE;
    }

    private static void evalDef(Def d, Map<AbstractInsnNode, Map<Integer, Def>> reaching) {
        switch (d.kind) {
            case PARAM: d.constKind = ConstKind.VARIABLE; return;
            case PHI: {
                ConstKind k = ConstKind.UNKNOWN; long val = 0; boolean first = true;
                for (Def in : d.phiIn) {
                    if (in.constKind == ConstKind.VARIABLE) { d.constKind = ConstKind.VARIABLE; return; }
                    if (in.constKind == ConstKind.UNKNOWN) continue; // ignore for now
                    if (first) { k = ConstKind.CONSTANT; val = in.constVal; first = false; }
                    else if (val != in.constVal) { d.constKind = ConstKind.VARIABLE; return; }
                }
                if (k == ConstKind.CONSTANT) { d.constKind = ConstKind.CONSTANT; d.constVal = val; }
                return;
            }
            case IINC: {
                Long prev = incoming(d.insn, d.local, reaching);
                if (prev != null) { d.constKind = ConstKind.CONSTANT; d.constVal = prev + ((IincInsnNode) d.insn).incr; }
                else d.constKind = ConstKind.VARIABLE;
                return;
            }
            case STORE: {
                AbstractInsnNode prod = prevReal(d.insn);
                Long c = literalOf(prod);
                if (c != null) { d.constKind = ConstKind.CONSTANT; d.constVal = c; return; }
                // copy: load w ; store v  -> value of w reaching the load
                if (prod instanceof VarInsnNode && isLoadOp(prod.getOpcode())) {
                    Def src = reach(reaching, prod, ((VarInsnNode) prod).var);
                    if (src != null && src.constKind == ConstKind.CONSTANT) { d.constKind = ConstKind.CONSTANT; d.constVal = src.constVal; return; }
                    if (src != null && src.constKind == ConstKind.VARIABLE) { d.constKind = ConstKind.VARIABLE; return; }
                    return; // leave UNKNOWN until src resolves
                }
                d.constKind = ConstKind.VARIABLE;
                return;
            }
            default: d.constKind = ConstKind.VARIABLE;
        }
    }

    private static Long incoming(AbstractInsnNode iinc, int local, Map<AbstractInsnNode, Map<Integer, Def>> reaching) {
        Def src = reach(reaching, iinc, local);
        return (src != null && src.constKind == ConstKind.CONSTANT) ? Long.valueOf(src.constVal) : null;
    }

    private static Def reach(Map<AbstractInsnNode, Map<Integer, Def>> reaching, AbstractInsnNode in, int local) {
        Map<Integer, Def> m = reaching.get(in);
        return m == null ? null : m.get(local);
    }

    /** The int/long literal a producer instruction pushes, or null if not a simple literal. */
    private static Long literalOf(AbstractInsnNode in) {
        if (in == null) return null;
        int op = in.getOpcode();
        if (op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5) return (long) (op - Opcodes.ICONST_0);
        if (op == Opcodes.BIPUSH || op == Opcodes.SIPUSH) return (long) ((IntInsnNode) in).operand;
        if (op == Opcodes.LCONST_0) return 0L;
        if (op == Opcodes.LCONST_1) return 1L;
        if (op == Opcodes.LDC) { Object c = ((LdcInsnNode) in).cst; if (c instanceof Integer) return (long) (Integer) c; if (c instanceof Long) return (Long) c; }
        return null;
    }

    // ---- liveness ------------------------------------------------------------

    @SuppressWarnings("unchecked")
    private static List<Integer>[] liveness(Cfg cfg, int maxLocals) {
        int n = cfg.blocks.size();
        Set<Integer>[] use = new Set[n];
        Set<Integer>[] def = new Set[n];
        Set<Integer>[] in = new Set[n];
        Set<Integer>[] out = new Set[n];
        for (int b = 0; b < n; b++) {
            use[b] = new HashSet<Integer>(); def[b] = new HashSet<Integer>();
            in[b] = new HashSet<Integer>(); out[b] = new HashSet<Integer>();
            Cfg.Block blk = cfg.blocks.get(b);
            for (int k = blk.start; k < blk.end; k++) {
                AbstractInsnNode ins = cfg.insns[k];
                int u = useLocal(ins);
                if (u >= 0 && !def[b].contains(u)) use[b].add(u);
                int d = defLocal(ins);
                // IINC uses then defs; already added to use above via useLocal.
                if (d >= 0 && !(ins instanceof IincInsnNode)) def[b].add(d);
                else if (ins instanceof IincInsnNode) def[b].add(d);
            }
        }
        boolean changed = true;
        while (changed) {
            changed = false;
            for (int b = n - 1; b >= 0; b--) {
                Set<Integer> newOut = new HashSet<Integer>();
                for (int s : cfg.blocks.get(b).succ) newOut.addAll(in[s]);
                Set<Integer> newIn = new HashSet<Integer>(use[b]);
                for (int v : newOut) if (!def[b].contains(v)) newIn.add(v);
                if (!newOut.equals(out[b]) || !newIn.equals(in[b])) { out[b] = newOut; in[b] = newIn; changed = true; }
            }
        }
        List<Integer>[] liveOut = new List[n];
        for (int b = 0; b < n; b++) liveOut[b] = new ArrayList<Integer>(out[b]);
        return liveOut;
    }

    // ---- instruction classification helpers ----------------------------------

    private static void paramDefs(MethodNode mn, Map<Integer, Cat> out) {
        int slot = 0;
        if ((mn.access & Opcodes.ACC_STATIC) == 0) { out.put(0, Cat.REF); slot = 1; }
        for (Type a : Type.getArgumentTypes(mn.desc)) { out.put(slot, catOfType(a)); slot += a.getSize(); }
    }

    private static int computeMaxLocalRef(Cfg cfg) {
        int max = 0;
        for (AbstractInsnNode in : cfg.insns) {
            if (in instanceof VarInsnNode) max = Math.max(max, ((VarInsnNode) in).var + 1);
            else if (in instanceof IincInsnNode) max = Math.max(max, ((IincInsnNode) in).var + 1);
        }
        return max;
    }

    static int defLocal(AbstractInsnNode in) {
        if (in instanceof VarInsnNode && isStoreOp(in.getOpcode())) return ((VarInsnNode) in).var;
        if (in instanceof IincInsnNode) return ((IincInsnNode) in).var;
        return -1;
    }
    static int useLocal(AbstractInsnNode in) {
        if (in instanceof VarInsnNode && isLoadOp(in.getOpcode())) return ((VarInsnNode) in).var;
        if (in instanceof IincInsnNode) return ((IincInsnNode) in).var;
        return -1;
    }
    private static boolean isLoad(AbstractInsnNode in, int local) {
        return (in instanceof VarInsnNode && isLoadOp(in.getOpcode()) && ((VarInsnNode) in).var == local)
                || (in instanceof IincInsnNode && ((IincInsnNode) in).var == local);
    }
    private static boolean isDef(AbstractInsnNode in, int local) {
        return (in instanceof VarInsnNode && isStoreOp(in.getOpcode()) && ((VarInsnNode) in).var == local)
                || (in instanceof IincInsnNode && ((IincInsnNode) in).var == local);
    }
    private static boolean isLoadOp(int op) { return op >= Opcodes.ILOAD && op <= Opcodes.ALOAD; }
    private static boolean isStoreOp(int op) { return op >= Opcodes.ISTORE && op <= Opcodes.ASTORE; }

    private static Cat catOf(AbstractInsnNode in) {
        if (in instanceof IincInsnNode) return Cat.INT;
        int op = in.getOpcode();
        switch (op) {
            case Opcodes.ISTORE: case Opcodes.ILOAD: return Cat.INT;
            case Opcodes.LSTORE: case Opcodes.LLOAD: return Cat.LONG;
            case Opcodes.FSTORE: case Opcodes.FLOAD: return Cat.FLOAT;
            case Opcodes.DSTORE: case Opcodes.DLOAD: return Cat.DOUBLE;
            case Opcodes.ASTORE: case Opcodes.ALOAD: return Cat.REF;
            default: return Cat.OTHER;
        }
    }
    private static Cat catOfType(Type t) {
        switch (t.getSort()) {
            case Type.BOOLEAN: case Type.CHAR: case Type.BYTE: case Type.SHORT: case Type.INT: return Cat.INT;
            case Type.LONG: return Cat.LONG;
            case Type.FLOAT: return Cat.FLOAT;
            case Type.DOUBLE: return Cat.DOUBLE;
            default: return Cat.REF;
        }
    }
    private static AbstractInsnNode prevReal(AbstractInsnNode in) {
        for (AbstractInsnNode p = in == null ? null : in.getPrevious(); p != null; p = p.getPrevious())
            if (p.getOpcode() >= 0) return p;
        return null;
    }
}
