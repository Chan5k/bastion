package dev.bastion.frames;

import java.util.Collections;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.ClassReader;

/**
 * Regression test for the {@link Frames#writeScoped} LocalVariableTable label
 * bug: a method compiled WITH debug info (a LocalVariableTable) whose control
 * flow is changed must, after scoped frame recomputation, still serialize
 * cleanly. Before the fix, {@code materialize} replaced the instruction list
 * (and its labels) but left {@code localVariables} pointing at the old labels,
 * so the emitted class failed with "Invalid start/end label (must be visited
 * first)" — exactly the failure seen on real plugins.
 */
public final class FramesTest {
    static int failures = 0, checks = 0;

    public static void main(String[] a) throws Exception {
        // Build: static int g(int n){ int s=0; for(int i=0;i<n;i++) s+=i; return s; }
        // WITH a LocalVariableTable (start/end labels for n, s, i).
        byte[] original = buildWithLocals();

        // Sanity: the source class must actually carry a LocalVariableTable.
        ok(hasLocalVars(original), "fixture has a LocalVariableTable");

        // Parse, mutate control flow (prepend an always-false guard branch so the
        // method's frames must be recomputed), and write scoped.
        ClassNode cn = new ClassNode();
        new ClassReader(original).accept(cn, 0);
        MethodNode g = null;
        for (MethodNode m : cn.methods) if (m.name.equals("g")) g = m;
        ok(g != null && g.localVariables != null && !g.localVariables.isEmpty(),
                "method g carries local variables");

        // Insert a trivial extra branch to force a frame recomputation.
        org.objectweb.asm.tree.LabelNode skip = new org.objectweb.asm.tree.LabelNode();
        InsnList pre = new InsnList();
        pre.add(new InsnNode(Opcodes.ICONST_0));
        pre.add(new org.objectweb.asm.tree.JumpInsnNode(Opcodes.IFEQ, skip)); // always taken -> no-op
        pre.add(new InsnNode(Opcodes.NOP));
        pre.add(skip);
        g.instructions.insert(pre);
        g.maxStack = Math.max(g.maxStack, 1);

        byte[] out = Frames.writeScoped(cn, Collections.singleton("g" + g.desc), original);
        ok(out != null, "writeScoped produced bytes (frames proven)");

        // The real assertion: the emitted class serializes cleanly. Before the fix
        // this returned a "structural: ... Invalid start label" reason.
        String struct = out == null ? "null-output" : dev.bastion.verify.BytecodeVerifier.structuralError(out, "demo/G");
        ok(struct == null, "emitted class is structurally valid" + (struct == null ? "" : " (" + struct + ")"));

        // And it still preserves a LocalVariableTable (debug info not dropped).
        ok(out != null && hasLocalVars(out), "LocalVariableTable preserved after scoped write");

        System.out.println();
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures > 0) { System.out.println("FRAMES TEST FAILED"); System.exit(1); }
        System.out.println("FRAMES TEST PASSED");
    }

    static byte[] buildWithLocals() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "demo/G", null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "g", "(I)I", null, null);
        mv.visitCode();
        Label start = new Label(), loop = new Label(), end = new Label(), ret = new Label();
        mv.visitLabel(start);
        mv.visitInsn(Opcodes.ICONST_0); mv.visitVarInsn(Opcodes.ISTORE, 1); // s
        mv.visitInsn(Opcodes.ICONST_0); mv.visitVarInsn(Opcodes.ISTORE, 2); // i
        mv.visitLabel(loop);
        mv.visitVarInsn(Opcodes.ILOAD, 2); mv.visitVarInsn(Opcodes.ILOAD, 0);
        mv.visitJumpInsn(Opcodes.IF_ICMPGE, end);
        mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitVarInsn(Opcodes.ILOAD, 2); mv.visitInsn(Opcodes.IADD);
        mv.visitVarInsn(Opcodes.ISTORE, 1);
        mv.visitIincInsn(2, 1);
        mv.visitJumpInsn(Opcodes.GOTO, loop);
        mv.visitLabel(end);
        mv.visitVarInsn(Opcodes.ILOAD, 1);
        mv.visitLabel(ret);
        mv.visitInsn(Opcodes.IRETURN);
        // LocalVariableTable — this is what triggered the bug.
        mv.visitLocalVariable("n", "I", null, start, ret, 0);
        mv.visitLocalVariable("s", "I", null, start, ret, 1);
        mv.visitLocalVariable("i", "I", null, loop, end, 2);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static boolean hasLocalVars(byte[] cls) {
        ClassNode cn = new ClassNode();
        new ClassReader(cls).accept(cn, 0);
        for (MethodNode m : cn.methods)
            if (m.localVariables != null && !m.localVariables.isEmpty()) return true;
        return false;
    }

    static void ok(boolean c, String label) {
        checks++;
        System.out.println((c ? "  ok  : " : "  FAIL: ") + label);
        if (!c) failures++;
    }

    private FramesTest() {}
}
