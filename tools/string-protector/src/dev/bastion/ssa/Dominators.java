package dev.bastion.ssa;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Dominator tree and dominance frontiers over a {@link Cfg}, via the
 * Cooper-Harvey-Kennedy iterative algorithm ("A Simple, Fast Dominance Algorithm").
 * Pure analysis. Blocks unreachable from entry have {@code idom == -1} and are
 * excluded from the tree.
 */
public final class Dominators {

    private final Cfg cfg;
    private final int[] idom;                 // block id -> immediate dominator id (-1 = none/unreachable)
    private final int[] rpoOrder;             // reverse-postorder sequence of block ids
    private final int[] rpoIndex;             // block id -> position in rpoOrder (-1 unreachable)
    private final List<Set<Integer>> domFrontier;

    private Dominators(Cfg cfg, int[] idom, int[] rpoOrder, int[] rpoIndex, List<Set<Integer>> df) {
        this.cfg = cfg; this.idom = idom; this.rpoOrder = rpoOrder; this.rpoIndex = rpoIndex; this.domFrontier = df;
    }

    public int immediateDominator(int block) { return idom[block]; }
    public boolean reachable(int block) { return rpoIndex[block] >= 0; }

    /** True if {@code a} dominates {@code b} (walk b's idom chain to a; a dominates itself). */
    public boolean dominates(int a, int b) {
        if (a == b) return true;
        for (int x = b; x != -1; x = idom[x]) if (x == a) return true;
        return false;
    }

    public Set<Integer> dominanceFrontier(int block) { return domFrontier.get(block); }

    public static Dominators compute(Cfg cfg) {
        int n = cfg.blocks.size();
        int[] rpoOrder = reversePostorder(cfg);
        int[] rpoIndex = new int[n];
        java.util.Arrays.fill(rpoIndex, -1);
        for (int i = 0; i < rpoOrder.length; i++) rpoIndex[rpoOrder[i]] = i;

        int[] idom = new int[n];
        java.util.Arrays.fill(idom, -1);
        int entry = 0;
        idom[entry] = entry;
        boolean changed = true;
        while (changed) {
            changed = false;
            for (int oi = 0; oi < rpoOrder.length; oi++) {
                int b = rpoOrder[oi];
                if (b == entry) continue;
                int newIdom = -1;
                for (int p : cfg.blocks.get(b).pred) {
                    if (idom[p] == -1) continue;      // predecessor not yet processed
                    newIdom = (newIdom == -1) ? p : intersect(p, newIdom, idom, rpoIndex);
                }
                if (newIdom != -1 && idom[b] != newIdom) { idom[b] = newIdom; changed = true; }
            }
        }
        idom[entry] = -1; // entry has no immediate dominator

        // Dominance frontiers (CHK): for each join block b, walk each predecessor up the
        // idom chain until the runner is b's idom, adding b to each runner's frontier.
        List<Set<Integer>> df = new ArrayList<Set<Integer>>();
        for (int i = 0; i < n; i++) df.add(new HashSet<Integer>());
        for (int b = 0; b < n; b++) {
            if (rpoIndex[b] < 0) continue;
            List<Integer> preds = cfg.blocks.get(b).pred;
            if (preds.size() < 2) continue;
            int bIdom = idom[b];
            for (int p : preds) {
                int runner = p;
                while (runner != -1 && runner != bIdom) {
                    df.get(runner).add(b);
                    runner = idom[runner];
                }
            }
        }
        return new Dominators(cfg, idom, rpoOrder, rpoIndex, df);
    }

    /** CHK intersect: climb both fingers by RPO number until they meet. */
    private static int intersect(int a, int b, int[] idom, int[] rpoIndex) {
        while (a != b) {
            while (rpoIndex[a] > rpoIndex[b]) a = idom[a];
            while (rpoIndex[b] > rpoIndex[a]) b = idom[b];
        }
        return a;
    }

    private static int[] reversePostorder(Cfg cfg) {
        int n = cfg.blocks.size();
        boolean[] seen = new boolean[n];
        List<Integer> post = new ArrayList<Integer>();
        // Iterative DFS to avoid stack overflow on large methods.
        int[] stackNode = new int[n * 2 + 4];
        int[] stackIter = new int[n * 2 + 4];
        int sp = 0;
        stackNode[sp] = 0; stackIter[sp] = 0; seen[0] = true; sp++;
        while (sp > 0) {
            int b = stackNode[sp - 1];
            int it = stackIter[sp - 1];
            List<Integer> succ = cfg.blocks.get(b).succ;
            if (it < succ.size()) {
                stackIter[sp - 1]++;
                int s = succ.get(it);
                if (!seen[s]) { seen[s] = true; stackNode[sp] = s; stackIter[sp] = 0; sp++; }
            } else {
                post.add(b);
                sp--;
            }
        }
        int[] rpo = new int[post.size()];
        for (int i = 0; i < post.size(); i++) rpo[i] = post.get(post.size() - 1 - i);
        return rpo;
    }
}
