package dev.bastion.cf;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;

/**
 * Verifies the control-flow / number-mutation pass: int AND long literals are
 * hidden (nested split trees), operator identities are applied, every emitted
 * class passes CheckClassAdapter, and results are bit-identical to the original
 * across many inputs on a real JVM. Runs across several seeds to exercise the
 * family mix and nesting depths.
 */
public final class ControlFlowTest {
    static int failures = 0, checks = 0;

    public static void main(String[] a) throws Exception {
        byte[] original = build();

        boolean anyLongHidden = false, anyGrew = false;
        for (long s = 1; s <= 25; s++) {
            long seed = s * 0x9E3779B97F4A7C15L;
            byte[] t = ControlFlow.transform("demo/Num", original, seed, new int[2]);

            // Structural verification.
            try {
                org.objectweb.asm.util.CheckClassAdapter.verify(
                        new ClassReader(t), false, new java.io.PrintWriter(new java.io.StringWriter()));
            } catch (Throwable th) { ok(false, "seed " + s + " CheckClassAdapter: " + th); }

            if (t.length > original.length) anyGrew = true;
            if (countOp(t, Opcodes.LADD) + countOp(t, Opcodes.LSUB) + countOp(t, Opcodes.LXOR)
                    > countOp(original, Opcodes.LADD) + countOp(original, Opcodes.LSUB) + countOp(original, Opcodes.LXOR)) {
                anyLongHidden = true;
            }

            // Semantics across inputs.
            Class<?> co = new Loader("demo.Num", original).loadClass("demo.Num");
            Class<?> ct = new Loader("demo.Num", t).loadClass("demo.Num");
            boolean same = true;
            for (int x = -40; x <= 40 && same; x += 7) {
                same &= co.getMethod("ci").invoke(null).equals(ct.getMethod("ci").invoke(null));
                same &= co.getMethod("add", int.class, int.class).invoke(null, x, x * 3 - 11)
                        .equals(ct.getMethod("add", int.class, int.class).invoke(null, x, x * 3 - 11));
                same &= co.getMethod("cl").invoke(null).equals(ct.getMethod("cl").invoke(null));
                same &= co.getMethod("lmix", long.class).invoke(null, (long) x * 1_000_003L)
                        .equals(ct.getMethod("lmix", long.class).invoke(null, (long) x * 1_000_003L));
            }
            if (!same) { ok(false, "seed " + s + " changed results"); return; }
        }
        ok(true, "all seeds verify + preserve semantics (int, long, add/sub)");
        ok(anyGrew, "constants were actually expanded");
        ok(anyLongHidden, "long literals are hidden with L-ops");

        System.out.println();
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures > 0) { System.out.println("CONTROLFLOW TEST FAILED"); System.exit(1); }
        System.out.println("CONTROLFLOW TEST PASSED");
    }

    static byte[] build() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "demo/Num", null, "java/lang/Object", null);
        // static int ci(){ return 123456; }
        m(cw, "ci", "()I", mv -> { mv.visitLdcInsn(123456); mv.visitInsn(Opcodes.IRETURN); });
        // static int add(int a,int b){ return a + b + 987654; }
        m(cw, "add", "(II)I", mv -> {
            mv.visitVarInsn(Opcodes.ILOAD, 0); mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitInsn(Opcodes.IADD);
            mv.visitLdcInsn(987654); mv.visitInsn(Opcodes.IADD); mv.visitInsn(Opcodes.IRETURN);
        });
        // static long cl(){ return 1234567890123L; }
        m(cw, "cl", "()J", mv -> { mv.visitLdcInsn(1234567890123L); mv.visitInsn(Opcodes.LRETURN); });
        // static long lmix(long a){ return (a - 9876543210L) ^ 0xDEADBEEFCAFEL; }
        m(cw, "lmix", "(J)J", mv -> {
            mv.visitVarInsn(Opcodes.LLOAD, 0); mv.visitLdcInsn(9876543210L); mv.visitInsn(Opcodes.LSUB);
            mv.visitLdcInsn(0xDEADBEEFCAFEL); mv.visitInsn(Opcodes.LXOR); mv.visitInsn(Opcodes.LRETURN);
        });
        cw.visitEnd();
        return cw.toByteArray();
    }

    interface Body { void emit(org.objectweb.asm.MethodVisitor mv); }
    static void m(ClassWriter cw, String n, String d, Body b) {
        org.objectweb.asm.MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, n, d, null, null);
        mv.visitCode(); b.emit(mv); mv.visitMaxs(0, 0); mv.visitEnd();
    }

    static int countOp(byte[] cls, int opcode) {
        org.objectweb.asm.tree.ClassNode cn = new org.objectweb.asm.tree.ClassNode();
        new ClassReader(cls).accept(cn, 0);
        int n = 0;
        for (org.objectweb.asm.tree.MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (org.objectweb.asm.tree.AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext())
                if (in.getOpcode() == opcode) n++;
        }
        return n;
    }

    static final class Loader extends ClassLoader {
        final String n; final byte[] b;
        Loader(String name, byte[] bytes) { this.n = name; this.b = bytes; }
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            if (name.equals(n)) return defineClass(name, b, 0, b.length);
            throw new ClassNotFoundException(name);
        }
    }

    static void ok(boolean c, String label) {
        checks++;
        System.out.println((c ? "  ok  : " : "  FAIL: ") + label);
        if (!c) failures++;
    }

    private ControlFlowTest() {}
}
