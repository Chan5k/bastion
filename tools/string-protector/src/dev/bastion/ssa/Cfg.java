package dev.bastion.ssa;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;

/**
 * Basic-block control-flow graph over a method's instruction array — the substrate
 * the {@link Dominators} and {@link SsaAnalysis} layers build on. Pure analysis: it
 * never mutates the method.
 *
 * <p>Leaders are the method entry, every branch/switch/handler target, and the
 * instruction after any control-transfer. Edges cover fall-through, jump and switch
 * targets, and — conservatively — an exception edge from every block overlapping a
 * {@code try} range to that range's handler (a handler is reachable from anywhere in
 * its protected region). Indices are into {@link #insns}, the method's instruction
 * array (pseudo-nodes included, so an index maps 1:1 to an {@link AbstractInsnNode}).
 */
public final class Cfg {

    /** A maximal straight-line run of instructions [start, end) with block-id edges. */
    public static final class Block {
        public final int id;
        public final int start, end;                 // [start, end) over insns
        public final List<Integer> succ = new ArrayList<Integer>();
        public final List<Integer> pred = new ArrayList<Integer>();
        Block(int id, int start, int end) { this.id = id; this.start = start; this.end = end; }
    }

    public final MethodNode method;
    public final AbstractInsnNode[] insns;
    public final List<Block> blocks;
    private final int[] blockOfIndex;   // insn index -> block id (-1 for unreachable pseudo tails)

    private Cfg(MethodNode mn, AbstractInsnNode[] insns, List<Block> blocks, int[] blockOfIndex) {
        this.method = mn; this.insns = insns; this.blocks = blocks; this.blockOfIndex = blockOfIndex;
    }

    public Block entry() { return blocks.isEmpty() ? null : blocks.get(0); }
    public Block blockOf(AbstractInsnNode in) {
        int i = indexOf(in);
        return i < 0 ? null : blockContaining(i);
    }
    public Block blockContaining(int insnIndex) {
        int id = insnIndex >= 0 && insnIndex < blockOfIndex.length ? blockOfIndex[insnIndex] : -1;
        return id < 0 ? null : blocks.get(id);
    }
    public int indexOf(AbstractInsnNode in) {
        Integer i = index.get(in);
        return i == null ? -1 : i.intValue();
    }
    private final Map<AbstractInsnNode, Integer> index = new HashMap<AbstractInsnNode, Integer>();

    /** Build the CFG, or return null if the method has no code. */
    public static Cfg build(MethodNode mn) {
        if (mn.instructions == null || mn.instructions.size() == 0) return null;
        AbstractInsnNode[] arr = mn.instructions.toArray();
        int n = arr.length;

        boolean[] leader = new boolean[n];
        leader[0] = true;
        for (int i = 0; i < n; i++) {
            AbstractInsnNode in = arr[i];
            int type = in.getType();
            int op = in.getOpcode();
            if (type == AbstractInsnNode.JUMP_INSN) {
                mark(leader, idx(arr, ((JumpInsnNode) in).label));
                if (i + 1 < n) leader[i + 1] = true; // fall-through leader (also for conditional)
            } else if (type == AbstractInsnNode.TABLESWITCH_INSN) {
                TableSwitchInsnNode ts = (TableSwitchInsnNode) in;
                mark(leader, idx(arr, ts.dflt));
                for (LabelNode l : ts.labels) mark(leader, idx(arr, l));
                if (i + 1 < n) leader[i + 1] = true;
            } else if (type == AbstractInsnNode.LOOKUPSWITCH_INSN) {
                LookupSwitchInsnNode ls = (LookupSwitchInsnNode) in;
                mark(leader, idx(arr, ls.dflt));
                for (LabelNode l : ls.labels) mark(leader, idx(arr, l));
                if (i + 1 < n) leader[i + 1] = true;
            } else if (isReturnOrThrow(op)) {
                if (i + 1 < n) leader[i + 1] = true;
            }
        }
        if (mn.tryCatchBlocks != null) {
            for (TryCatchBlockNode t : mn.tryCatchBlocks) {
                mark(leader, idx(arr, t.start));
                mark(leader, idx(arr, t.handler));
                int e = idx(arr, t.end);
                if (e >= 0) mark(leader, e);
            }
        }

        // Build blocks from leaders (a block runs from a leader to just before the next).
        List<Block> blocks = new ArrayList<Block>();
        int[] blockOfIndex = new int[n];
        java.util.Arrays.fill(blockOfIndex, -1);
        int i = 0;
        while (i < n) {
            int s = i;
            int j = i + 1;
            while (j < n && !leader[j]) j++;
            Block b = new Block(blocks.size(), s, j);
            for (int k = s; k < j; k++) blockOfIndex[k] = b.id;
            blocks.add(b);
            i = j;
        }

        Cfg cfg = new Cfg(mn, arr, blocks, blockOfIndex);
        for (int k = 0; k < n; k++) cfg.index.put(arr[k], k);

        // Edges.
        for (Block b : blocks) {
            AbstractInsnNode last = lastReal(arr, b);
            int lop = last == null ? -1 : last.getOpcode();
            int ltype = last == null ? -1 : last.getType();
            boolean fall = true;
            if (ltype == AbstractInsnNode.JUMP_INSN) {
                cfg.addEdge(b, cfg.blockAt(idx(arr, ((JumpInsnNode) last).label)));
                if (lop == Opcodes.GOTO) fall = false;
            } else if (ltype == AbstractInsnNode.TABLESWITCH_INSN) {
                TableSwitchInsnNode ts = (TableSwitchInsnNode) last;
                cfg.addEdge(b, cfg.blockAt(idx(arr, ts.dflt)));
                for (LabelNode l : ts.labels) cfg.addEdge(b, cfg.blockAt(idx(arr, l)));
                fall = false;
            } else if (ltype == AbstractInsnNode.LOOKUPSWITCH_INSN) {
                LookupSwitchInsnNode ls = (LookupSwitchInsnNode) last;
                cfg.addEdge(b, cfg.blockAt(idx(arr, ls.dflt)));
                for (LabelNode l : ls.labels) cfg.addEdge(b, cfg.blockAt(idx(arr, l)));
                fall = false;
            } else if (isReturnOrThrow(lop)) {
                fall = false;
            }
            if (fall && b.end < n) cfg.addEdge(b, cfg.blockContaining(b.end));
        }
        // Exception edges: any block overlapping [start,end) -> handler.
        if (mn.tryCatchBlocks != null) {
            for (TryCatchBlockNode t : mn.tryCatchBlocks) {
                int s = idx(arr, t.start), e = idx(arr, t.end), h = idx(arr, t.handler);
                if (s < 0 || e < 0 || h < 0) continue;
                Block hb = cfg.blockAt(h);
                for (Block b : blocks) if (b.start < e && b.end > s) cfg.addEdge(b, hb);
            }
        }
        return cfg;
    }

    private Block blockAt(int insnIndex) { return blockContaining(insnIndex); }

    private void addEdge(Block from, Block to) {
        if (from == null || to == null) return;
        if (!from.succ.contains(to.id)) from.succ.add(to.id);
        if (!to.pred.contains(from.id)) to.pred.add(from.id);
    }

    private static AbstractInsnNode lastReal(AbstractInsnNode[] arr, Block b) {
        for (int k = b.end - 1; k >= b.start; k--) if (arr[k].getOpcode() >= 0) return arr[k];
        return null;
    }

    private static void mark(boolean[] leader, int i) { if (i >= 0 && i < leader.length) leader[i] = true; }
    private static int idx(AbstractInsnNode[] arr, AbstractInsnNode t) {
        if (t == null) return -1;
        for (int i = 0; i < arr.length; i++) if (arr[i] == t) return i;
        return -1;
    }
    private static boolean isReturnOrThrow(int op) {
        return (op >= Opcodes.IRETURN && op <= Opcodes.RETURN) || op == Opcodes.ATHROW;
    }
}
