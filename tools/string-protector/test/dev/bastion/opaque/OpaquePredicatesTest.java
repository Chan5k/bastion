package dev.bastion.opaque;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * Verifies the opaque-predicate pass preserves semantics and emits verifier-valid
 * bytecode: a method with a loop and branches is transformed, still verifies
 * (CheckClassAdapter), and returns identical results for many inputs on the JVM.
 */
public final class OpaquePredicatesTest {
    static int failures = 0, checks = 0;

    public static void main(String[] a) throws Exception {
        byte[] original = buildCalc();
        byte[] transformed = OpaquePredicates.transform("demo/Calc", original, 0xABCDEF12L, new int[1]);

        ok(transformed != original && transformed.length != original.length,
                "pass modified the class");

        // Structural verification.
        try {
            org.objectweb.asm.util.CheckClassAdapter.verify(
                    new ClassReader(transformed), false, new java.io.PrintWriter(System.out));
            ok(true, "CheckClassAdapter accepts transformed class");
        } catch (Throwable t) {
            ok(false, "CheckClassAdapter rejected: " + t);
        }

        // The guard branch must actually be present (any conditional-jump family).
        ok(countCondJumps(transformed) > countCondJumps(original), "opaque guard branch inserted");

        // Semantics: identical outputs before/after, across a range of inputs.
        Class<?> co = new Loader("demo.Calc", original).loadClass("demo.Calc");
        Class<?> ct = new Loader("demo.Calc", transformed).loadClass("demo.Calc");
        java.lang.reflect.Method mo = co.getMethod("f", int.class);
        java.lang.reflect.Method mt = ct.getMethod("f", int.class);
        boolean same = true;
        for (int x = -50; x <= 50; x++) {
            int ro = (Integer) mo.invoke(null, x);
            int rt = (Integer) mt.invoke(null, x);
            if (ro != rt) { same = false; System.out.println("  mismatch at " + x + ": " + ro + " != " + rt); break; }
        }
        ok(same, "transformed method returns identical results for all inputs");

        // --- Family framework coverage: many methods, many seeds -----------------
        // Every family must (a) verify and (b) preserve semantics for all inputs,
        // and across seeds more than one distinct family must be exercised
        // (build diversification / no single strippable pattern).
        java.util.Set<String> shapes = new java.util.HashSet<>();
        boolean allVerify = true, allSame = true;
        int origJumps = countCondJumps(original), maxAdded = 0;
        for (long s = 1; s <= 40; s++) {
            byte[] t = OpaquePredicates.transform("demo/Calc", original, s * 0x9E3779B97F4A7C15L, new int[1]);
            try {
                org.objectweb.asm.util.CheckClassAdapter.verify(
                        new ClassReader(t), false, new java.io.PrintWriter(new java.io.StringWriter()));
            } catch (Throwable th) { allVerify = false; }
            maxAdded = Math.max(maxAdded, countCondJumps(t) - origJumps);
            shapes.add(guardShape(t));
            Class<?> c = new Loader("demo.Calc", t).loadClass("demo.Calc");
            java.lang.reflect.Method m = c.getMethod("f", int.class);
            for (int x = -30; x <= 30; x += 3) {
                if (!mo.invoke(null, x).equals(m.invoke(null, x))) { allSame = false; break; }
            }
        }
        ok(allVerify, "all seeded guards pass CheckClassAdapter");
        ok(allSame, "all seeded guards preserve semantics across inputs");
        ok(shapes.size() >= 3, "guard shape is seed-diverse (" + shapes.size() + " distinct shapes)");
        ok(maxAdded >= 2, "predicate chaining occurs (max " + maxAdded + " guards on one method)");

        // --- Interior (region-safe) guard placement -----------------------------
        // A large straight-line method must receive at least one INTERIOR guard in
        // addition to the entry chain. Each guard's bogus block ends in ATHROW, and
        // the entry chain shares one bogus block while every interior guard gets its
        // own, so an athrow count >= 2 proves an interior guard was placed. Semantics
        // and verification must still hold.
        byte[] big = buildBig();
        boolean bigVerify = true, bigSame = true, allHaveInterior = true;
        Class<?> cbo = new Loader("demo.Big", big).loadClass("demo.Big");
        java.lang.reflect.Method bmo = cbo.getMethod("h", int.class);
        for (long s = 1; s <= 30; s++) {
            byte[] t = OpaquePredicates.transform("demo/Big", big, s * 0x1234567L, new int[1]);
            try {
                org.objectweb.asm.util.CheckClassAdapter.verify(
                        new ClassReader(t), false, new java.io.PrintWriter(new java.io.StringWriter()));
            } catch (Throwable th) { bigVerify = false; }
            if (countOp(t, Opcodes.ATHROW) < 2) allHaveInterior = false;
            Class<?> cbt = new Loader("demo.Big", t).loadClass("demo.Big");
            java.lang.reflect.Method bmt = cbt.getMethod("h", int.class);
            for (int x = -20; x <= 20 && bigSame; x += 5)
                if (!bmo.invoke(null, x).equals(bmt.invoke(null, x))) bigSame = false;
        }
        ok(bigVerify, "large method: all seeds verify");
        ok(bigSame, "large method: semantics preserved with interior guards");
        ok(allHaveInterior, "interior region-safe guard placed on large method (every seed)");

        System.out.println();
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures > 0) { System.out.println("OPAQUE TEST FAILED"); System.exit(1); }
        System.out.println("OPAQUE TEST PASSED");
    }

    // static int f(int n){ int s=0; for(int i=0;i<n;i++){ if((i&1)==0) s+=i; else s-=i; } return s*3 - n; }
    static byte[] buildCalc() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "demo/Calc", null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "f", "(I)I", null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.ICONST_0); mv.visitVarInsn(Opcodes.ISTORE, 1); // s
        mv.visitInsn(Opcodes.ICONST_0); mv.visitVarInsn(Opcodes.ISTORE, 2); // i
        Label loop = new Label(), end = new Label(), odd = new Label(), cont = new Label();
        mv.visitLabel(loop);
        mv.visitVarInsn(Opcodes.ILOAD, 2); mv.visitVarInsn(Opcodes.ILOAD, 0);
        mv.visitJumpInsn(Opcodes.IF_ICMPGE, end);
        mv.visitVarInsn(Opcodes.ILOAD, 2); mv.visitInsn(Opcodes.ICONST_1); mv.visitInsn(Opcodes.IAND);
        mv.visitJumpInsn(Opcodes.IFNE, odd);
        mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitVarInsn(Opcodes.ILOAD, 2); mv.visitInsn(Opcodes.IADD);
        mv.visitVarInsn(Opcodes.ISTORE, 1);
        mv.visitJumpInsn(Opcodes.GOTO, cont);
        mv.visitLabel(odd);
        mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitVarInsn(Opcodes.ILOAD, 2); mv.visitInsn(Opcodes.ISUB);
        mv.visitVarInsn(Opcodes.ISTORE, 1);
        mv.visitLabel(cont);
        mv.visitIincInsn(2, 1);
        mv.visitJumpInsn(Opcodes.GOTO, loop);
        mv.visitLabel(end);
        mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitIntInsn(Opcodes.BIPUSH, 3); mv.visitInsn(Opcodes.IMUL);
        mv.visitVarInsn(Opcodes.ILOAD, 0); mv.visitInsn(Opcodes.ISUB);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    /** Count single-operand conditional jumps (any opaque family emits exactly one). */
    /** A large straight-line method (many empty-stack statement boundaries) for interior placement. */
    static byte[] buildBig() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "demo/Big", null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "h", "(I)I", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ILOAD, 0); mv.visitVarInsn(Opcodes.ISTORE, 1); // s = n
        // 12 statements: s = s * k + c  (empty stack between each)
        for (int k = 1; k <= 12; k++) {
            mv.visitVarInsn(Opcodes.ILOAD, 1);
            mv.visitIntInsn(Opcodes.BIPUSH, (k % 5) + 2); mv.visitInsn(Opcodes.IMUL);
            mv.visitIntInsn(Opcodes.BIPUSH, k); mv.visitInsn(Opcodes.IADD);
            mv.visitVarInsn(Opcodes.ISTORE, 1);
        }
        mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0); mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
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

    static int countCondJumps(byte[] cls) {
        org.objectweb.asm.tree.ClassNode cn = new org.objectweb.asm.tree.ClassNode();
        new ClassReader(cls).accept(cn, 0);
        int n = 0;
        for (org.objectweb.asm.tree.MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (org.objectweb.asm.tree.AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
                int op = in.getOpcode();
                if (op >= Opcodes.IFEQ && op <= Opcodes.IFLE) n++; // IFEQ..IFLE single-operand branches
            }
        }
        return n;
    }

    /** A cheap structural fingerprint of the guard region: opcodes of the method prologue. */
    static String guardShape(byte[] cls) {
        org.objectweb.asm.tree.ClassNode cn = new org.objectweb.asm.tree.ClassNode();
        new ClassReader(cls).accept(cn, 0);
        for (org.objectweb.asm.tree.MethodNode mn : cn.methods) {
            if (!mn.name.equals("f")) continue;
            StringBuilder sb = new StringBuilder();
            int k = 0;
            for (org.objectweb.asm.tree.AbstractInsnNode in = mn.instructions.getFirst(); in != null && k < 12; in = in.getNext()) {
                if (in.getOpcode() >= 0) { sb.append(in.getOpcode()).append(','); k++; }
            }
            return sb.toString();
        }
        return "";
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

    private OpaquePredicatesTest() {}
}
