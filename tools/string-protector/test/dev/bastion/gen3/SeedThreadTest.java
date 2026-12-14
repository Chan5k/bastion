package dev.bastion.gen3;

import java.util.ArrayList;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Verifies interprocedural seed-threading: an eligible private-static method gains
 * a trailing int seed parameter and a seed-keyed guard, all call sites pass the
 * key, the class still verifies, and behaviour is identical. Also checks the two
 * critical exclusions: classes that participate in nesting, and methods referenced
 * by a MethodHandle, are left untouched.
 */
public final class SeedThreadTest {
    static int failures = 0, checks = 0;

    public static void main(String[] a) throws Exception {
        // --- main case: helper(int,int) threaded; run(int) semantics preserved ---
        byte[] original = buildG3();
        boolean allVerify = true, allSame = true, everThreaded = false;
        java.lang.reflect.Method rmo = new Loader("demo.G3", original).loadClass("demo.G3").getMethod("run", int.class);
        for (long s = 1; s <= 20; s++) {
            int[] n = new int[1];
            byte[] t = SeedThread.transform("demo/G3", original, s * 0x9E3779B97F4A7C15L, n);
            if (n[0] > 0) everThreaded = true;
            try {
                org.objectweb.asm.util.CheckClassAdapter.verify(
                        new ClassReader(t), false, new java.io.PrintWriter(new java.io.StringWriter()));
            } catch (Throwable th) { allVerify = false; System.out.println("  verify fail: " + th); }
            java.lang.reflect.Method rmt = new Loader("demo.G3", t).loadClass("demo.G3").getMethod("run", int.class);
            for (int x = -30; x <= 30 && allSame; x += 5)
                if (!rmo.invoke(null, x).equals(rmt.invoke(null, x))) allSame = false;
        }
        ok(everThreaded, "an eligible private-static method was threaded");
        ok(allVerify, "all threaded classes pass CheckClassAdapter");
        ok(allSame, "threading preserves run() semantics across inputs");

        // helper's descriptor gained a trailing int param (2 -> 3 args, last is int).
        byte[] t1 = SeedThread.transform("demo/G3", original, 42L, new int[1]);
        MethodNode helper = method(t1, "helper");
        ok(helper != null && org.objectweb.asm.Type.getArgumentTypes(helper.desc).length == 3
                && org.objectweb.asm.Type.getArgumentTypes(helper.desc)[2].getSort() == org.objectweb.asm.Type.INT,
                "helper gained a trailing int seed parameter");
        ok(dev.bastion.verify.BytecodeVerifier.structuralError(t1, "demo/G3") == null, "passes write-time structural gate");
        ok(dev.bastion.verify.BytecodeVerifier.verifyClassBytes(t1, "demo/G3") == null, "passes precise-type gate");

        // --- exclusion 1: a class that participates in nesting is skipped entirely ---
        byte[] nested = withNestMember(buildG3());
        byte[] nt = SeedThread.transform("demo/G3", nested, 42L, new int[1]);
        ok(method(nt, "helper").desc.equals(method(nested, "helper").desc),
                "class with a nest member is left untouched (helper desc unchanged)");

        // --- exclusion 2: a method referenced by a MethodHandle is not threaded ---
        byte[] handled = buildWithHandleRef();
        MethodNode hBefore = method(handled, "target");
        byte[] ht = SeedThread.transform("demo/H", handled, 42L, new int[1]);
        ok(method(ht, "target").desc.equals(hBefore.desc),
                "method used as a MethodHandle is not threaded (desc unchanged)");

        System.out.println();
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures > 0) { System.out.println("SEED-THREAD TEST FAILED"); System.exit(1); }
        System.out.println("SEED-THREAD TEST PASSED");
    }

    // demo/G3: public run(int) calls private static helper(int,int) at two sites.
    static byte[] buildG3() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "demo/G3", null, "java/lang/Object", null);
        // private static int helper(int a, int b){ int t=a*b; t=t+7; return t-a; }
        MethodVisitor h = cw.visitMethod(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "helper", "(II)I", null, null);
        h.visitCode();
        h.visitVarInsn(Opcodes.ILOAD, 0); h.visitVarInsn(Opcodes.ILOAD, 1); h.visitInsn(Opcodes.IMUL); h.visitVarInsn(Opcodes.ISTORE, 2); // t=a*b
        h.visitVarInsn(Opcodes.ILOAD, 2); h.visitIntInsn(Opcodes.BIPUSH, 7); h.visitInsn(Opcodes.IADD); h.visitVarInsn(Opcodes.ISTORE, 2); // t=t+7
        h.visitVarInsn(Opcodes.ILOAD, 2); h.visitVarInsn(Opcodes.ILOAD, 0); h.visitInsn(Opcodes.ISUB); h.visitInsn(Opcodes.IRETURN);      // return t-a
        h.visitMaxs(0, 0); h.visitEnd();
        // public static int run(int n){ return helper(n, n+1) + helper(n*2, 3); }
        MethodVisitor r = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "run", "(I)I", null, null);
        r.visitCode();
        r.visitVarInsn(Opcodes.ILOAD, 0); r.visitVarInsn(Opcodes.ILOAD, 0); r.visitInsn(Opcodes.ICONST_1); r.visitInsn(Opcodes.IADD);
        r.visitMethodInsn(Opcodes.INVOKESTATIC, "demo/G3", "helper", "(II)I", false);
        r.visitVarInsn(Opcodes.ILOAD, 0); r.visitInsn(Opcodes.ICONST_2); r.visitInsn(Opcodes.IMUL); r.visitInsn(Opcodes.ICONST_3);
        r.visitMethodInsn(Opcodes.INVOKESTATIC, "demo/G3", "helper", "(II)I", false);
        r.visitInsn(Opcodes.IADD); r.visitInsn(Opcodes.IRETURN);
        r.visitMaxs(0, 0); r.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    /** Add a NestMembers entry so the class reads as participating in nesting. */
    static byte[] withNestMember(byte[] cls) {
        ClassNode cn = new ClassNode();
        new ClassReader(cls).accept(cn, 0);
        cn.nestMembers = new ArrayList<String>();
        cn.nestMembers.add("demo/G3$Inner");
        ClassWriter cw = new ClassWriter(0);
        cn.accept(cw);
        return cw.toByteArray();
    }

    // demo/H: target() is referenced by a MethodHandle via invokedynamic bsm arg.
    static byte[] buildWithHandleRef() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "demo/H", null, "java/lang/Object", null);
        MethodVisitor t = cw.visitMethod(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "target", "(I)I", null, null);
        t.visitCode();
        t.visitVarInsn(Opcodes.ILOAD, 0); t.visitInsn(Opcodes.ICONST_2); t.visitInsn(Opcodes.IMUL); t.visitInsn(Opcodes.IRETURN);
        t.visitMaxs(0, 0); t.visitEnd();
        // A method that references target as a MethodHandle constant (LDC).
        MethodVisitor u = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "use", "()Ljava/lang/Object;", null, null);
        u.visitCode();
        u.visitLdcInsn(new Handle(Opcodes.H_INVOKESTATIC, "demo/H", "target", "(I)I", false));
        u.visitInsn(Opcodes.ARETURN);
        u.visitMaxs(0, 0); u.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static MethodNode method(byte[] cls, String name) {
        ClassNode cn = new ClassNode();
        new ClassReader(cls).accept(cn, 0);
        for (MethodNode m : cn.methods) if (m.name.equals(name)) return m;
        return null;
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

    private SeedThreadTest() {}
}
