package dev.bastion.ssa;

import java.util.List;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

/**
 * Correctness tests for the SSA/IR analysis layer: dominators &amp; dominance
 * frontiers, φ placement, the constant lattice (constant vs variable, including
 * φ-merges), def-use, and liveness — checked against hand-built methods with a
 * known control-flow structure.
 */
public final class SsaAnalysisTest {
    static int failures = 0, checks = 0;

    public static void main(String[] a) throws Exception {
        ClassNode cn = load(build());

        // --- diamond with a VARIABLE φ: r = (n>0)?10:20 ---
        SsaAnalysis f = SsaAnalysis.of(find(cn, "f"));
        ok(f != null, "SSA built for f");
        Cfg.Block merge = mergeBlock(f);
        ok(merge != null && merge.pred.size() == 2, "diamond merge block found (2 preds)");
        // dominance frontier: each arm has the merge in its DF; idom(merge) is the branch.
        boolean dfOk = true;
        for (int p : merge.pred) dfOk &= f.dominators().dominanceFrontier(p).contains(merge.id);
        ok(dfOk, "merge is in the dominance frontier of both arms");
        int branch = f.dominators().immediateDominator(merge.id);
        ok(branch >= 0 && f.cfg().blocks.get(branch).succ.size() == 2, "idom(merge) is the 2-way branch block");
        // r (slot 1) at the return is a φ, classified VARIABLE (10 vs 20).
        AbstractInsnNode loadR = firstLoad(find(cn, "f"), 1);
        SsaAnalysis.Def dr = f.reachingDef(loadR, 1);
        ok(dr != null && dr.constant() == SsaAnalysis.ConstKind.VARIABLE, "r is a VARIABLE φ (10 vs 20)");

        // --- diamond with a CONSTANT φ: r = (n>0)?10:10 ---
        SsaAnalysis g = SsaAnalysis.of(find(cn, "g"));
        AbstractInsnNode loadRg = firstLoad(find(cn, "g"), 1);
        SsaAnalysis.Def drg = g.reachingDef(loadRg, 1);
        ok(drg != null && drg.constant() == SsaAnalysis.ConstKind.CONSTANT && drg.constValue() == 10,
                "r is a CONSTANT φ (10 vs 10) = 10");

        // --- constant + variable + liveness: int a=7; return a+n; ---
        MethodNode hm = find(cn, "h");
        SsaAnalysis h = SsaAnalysis.of(hm);
        AbstractInsnNode loadA = firstLoad(hm, 1);   // ILOAD a
        AbstractInsnNode loadN = firstLoad(hm, 0);   // ILOAD n
        ok(h.constKindAt(loadA, 1) == SsaAnalysis.ConstKind.CONSTANT, "a is CONSTANT at use");
        ok(h.constKindAt(loadN, 0) == SsaAnalysis.ConstKind.VARIABLE, "n (param) is VARIABLE at use");
        List<Integer> vars = h.variableIntLocalsAt(loadA);
        ok(vars.contains(0) && !vars.contains(1), "variable-int locals at the return: n yes, a no");
        ok(h.liveAt(loadA, 0), "n is live at the return expression");

        // def-use: the store of a has exactly the one use (ILOAD a).
        SsaAnalysis.Def defA = h.reachingDef(loadA, 1);
        ok(defA != null && h.uses(defA).contains(loadA), "def-use chain links a's store to its load");

        System.out.println();
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures > 0) { System.out.println("SSA TEST FAILED"); System.exit(1); }
        System.out.println("SSA TEST PASSED");
    }

    static Cfg.Block mergeBlock(SsaAnalysis s) {
        for (Cfg.Block b : s.cfg().blocks) if (b.pred.size() >= 2) return b;
        return null;
    }

    static byte[] build() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "demo/S", null, "java/lang/Object", null);
        diamond(cw, "f", 10, 20);
        diamond(cw, "g", 10, 10);
        // static int h(int n){ int a=7; return a+n; }   (n=0, a=1)
        MethodVisitor h = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "h", "(I)I", null, null);
        h.visitCode();
        h.visitIntInsn(Opcodes.BIPUSH, 7); h.visitVarInsn(Opcodes.ISTORE, 1);
        h.visitVarInsn(Opcodes.ILOAD, 1); h.visitVarInsn(Opcodes.ILOAD, 0); h.visitInsn(Opcodes.IADD); h.visitInsn(Opcodes.IRETURN);
        h.visitMaxs(0, 0); h.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    /** static int <name>(int n){ int r; if(n>0) r=then; else r=els; return r; }  (n=0, r=1) */
    static void diamond(ClassWriter cw, String name, int then, int els) {
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, name, "(I)I", null, null);
        mv.visitCode();
        Label lElse = new Label(), lMerge = new Label();
        mv.visitVarInsn(Opcodes.ILOAD, 0); mv.visitJumpInsn(Opcodes.IFLE, lElse);
        mv.visitIntInsn(Opcodes.BIPUSH, then); mv.visitVarInsn(Opcodes.ISTORE, 1); mv.visitJumpInsn(Opcodes.GOTO, lMerge);
        mv.visitLabel(lElse);
        mv.visitIntInsn(Opcodes.BIPUSH, els); mv.visitVarInsn(Opcodes.ISTORE, 1);
        mv.visitLabel(lMerge);
        mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0); mv.visitEnd();
    }

    static AbstractInsnNode firstLoad(MethodNode mn, int slot) {
        for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext())
            if (in instanceof VarInsnNode && in.getOpcode() == Opcodes.ILOAD && ((VarInsnNode) in).var == slot) return in;
        return null;
    }

    static ClassNode load(byte[] b) { ClassNode cn = new ClassNode(); new ClassReader(b).accept(cn, 0); return cn; }
    static MethodNode find(ClassNode cn, String n) { for (MethodNode m : cn.methods) if (m.name.equals(n)) return m; throw new RuntimeException("no " + n); }

    static void ok(boolean c, String label) {
        checks++;
        System.out.println((c ? "  ok  : " : "  FAIL: ") + label);
        if (!c) failures++;
    }

    private SsaAnalysisTest() {}
}
