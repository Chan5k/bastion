package dev.bastion.outline;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Verifies method outlining: a self-contained, zero-live-out region is extracted
 * into a private static helper, the class still verifies (CheckClassAdapter), and
 * behaviour is bit-identical — BOTH the return value AND the heap side effects the
 * region performed (writes into a static array). Runs across seeds; the region is
 * detected deterministically, so every seed must produce a helper.
 */
public final class OutliningTest {
    static int failures = 0, checks = 0;

    public static void main(String[] a) throws Exception {
        byte[] original = build();

        boolean everOutlined = false, allVerify = true, allSame = true;
        for (long s = 1; s <= 20; s++) {
            byte[] t = Outlining.transform("demo/O", original, s * 0x9E3779B97F4A7C15L, new int[1]);
            try {
                org.objectweb.asm.util.CheckClassAdapter.verify(
                        new ClassReader(t), false, new java.io.PrintWriter(new java.io.StringWriter()));
            } catch (Throwable th) { allVerify = false; System.out.println("  verify fail seed " + s + ": " + th); }

            if (hasHelper(t)) everOutlined = true;

            // Semantics: return value + full SINK side-effect array, fresh loaders each n.
            for (int n = -17; n <= 17; n += 5) {
                Object[] ro = invoke(original, n);
                Object[] rt = invoke(t, n);
                if (!ro[0].equals(rt[0]) || !java.util.Arrays.equals((int[]) ro[1], (int[]) rt[1])) {
                    allSame = false;
                    System.out.println("  mismatch n=" + n + " seed=" + s
                            + " ret " + ro[0] + " vs " + rt[0]
                            + " sink " + java.util.Arrays.toString((int[]) ro[1]) + " vs " + java.util.Arrays.toString((int[]) rt[1]));
                    break;
                }
            }
        }

        ok(everOutlined, "a region was outlined into a private static helper");
        ok(allVerify, "all outlined classes pass CheckClassAdapter");
        ok(allSame, "outlined method preserves return value AND heap side effects");
        ok(helperTakesSeed(Outlining.transform("demo/O", original, 7L, new int[1])),
                "outlined helper carries a threaded seed parameter (int before return)");

        // --- single live-out: run2's region returns a value the caller stores back ---
        boolean run2Verify = true, run2Same = true, sawValueHelper = false;
        java.lang.reflect.Method rmo = new Loader("demo.O", original).loadClass("demo.O").getMethod("run2", int.class);
        for (long s = 1; s <= 20; s++) {
            byte[] tt = Outlining.transform("demo/O", original, s * 0x1000193L, new int[1]);
            try {
                org.objectweb.asm.util.CheckClassAdapter.verify(
                        new ClassReader(tt), false, new java.io.PrintWriter(new java.io.StringWriter()));
            } catch (Throwable th) { run2Verify = false; }
            if (helperReturnsValue(tt)) sawValueHelper = true;
            java.lang.reflect.Method rmt = new Loader("demo.O", tt).loadClass("demo.O").getMethod("run2", int.class);
            for (int x = -25; x <= 25 && run2Same; x += 5)
                if (!rmo.invoke(null, x).equals(rmt.invoke(null, x))) run2Same = false;
        }
        ok(sawValueHelper, "single-live-out region outlined into a value-returning helper");
        ok(run2Verify, "single-live-out helpers verify");
        ok(run2Same, "single-live-out outlining preserves run2 semantics");

        // --- multi live-out: run3's region returns two locals via a boxed Object[] ---
        boolean run3Verify = true, run3Same = true, sawArrayHelper = false;
        java.lang.reflect.Method r3o = new Loader("demo.O", original).loadClass("demo.O").getMethod("run3", int.class);
        for (long s = 1; s <= 20; s++) {
            byte[] tt = Outlining.transform("demo/O", original, s * 0x85EBCA6BL, new int[1]);
            try {
                org.objectweb.asm.util.CheckClassAdapter.verify(
                        new ClassReader(tt), false, new java.io.PrintWriter(new java.io.StringWriter()));
            } catch (Throwable th) { run3Verify = false; }
            if (helperReturnsArray(tt)) sawArrayHelper = true;
            java.lang.reflect.Method r3t = new Loader("demo.O", tt).loadClass("demo.O").getMethod("run3", int.class);
            for (int x = -25; x <= 25 && run3Same; x += 5)
                if (!r3o.invoke(null, x).equals(r3t.invoke(null, x))) run3Same = false;
        }
        ok(sawArrayHelper, "multi-live-out region outlined into a boxed Object[] helper");
        ok(run3Verify, "multi-live-out helpers verify");
        ok(run3Same, "multi-live-out outlining preserves run3 semantics");

        // Structural + type gate must also accept it.
        byte[] t = Outlining.transform("demo/O", original, 0xC0FFEEL, new int[1]);
        ok(dev.bastion.verify.BytecodeVerifier.structuralError(t, "demo/O") == null, "passes write-time structural gate");
        ok(dev.bastion.verify.BytecodeVerifier.verifyClassBytes(t, "demo/O") == null, "passes precise-type gate");

        System.out.println();
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures > 0) { System.out.println("OUTLINING TEST FAILED"); System.exit(1); }
        System.out.println("OUTLINING TEST PASSED");
    }

    /** Load demo.O, call run(n), return {Integer ret, int[] SINK snapshot}. */
    static Object[] invoke(byte[] cls, int n) throws Exception {
        Class<?> c = new Loader("demo.O", cls).loadClass("demo.O");
        int ret = (Integer) c.getMethod("run", int.class).invoke(null, n);
        int[] sink = (int[]) c.getField("SINK").get(null);
        return new Object[] { ret, sink.clone() };
    }

    static boolean hasHelper(byte[] cls) {
        ClassNode cn = new ClassNode();
        new ClassReader(cls).accept(cn, 0);
        for (MethodNode m : cn.methods) if (m.name.startsWith("$bo")) return true;
        return false;
    }

    static boolean helperTakesSeed(byte[] cls) {
        ClassNode cn = new ClassNode();
        new ClassReader(cls).accept(cn, 0);
        // Seed is the last parameter (an int) before the ')': desc contains "I)".
        for (MethodNode m : cn.methods) if (m.name.startsWith("$bo") && m.desc.contains("I)")) return true;
        return false;
    }

    static boolean helperReturnsValue(byte[] cls) {
        ClassNode cn = new ClassNode();
        new ClassReader(cls).accept(cn, 0);
        for (MethodNode m : cn.methods) if (m.name.startsWith("$bo") && !m.desc.endsWith(")V")) return true;
        return false;
    }

    static boolean helperReturnsArray(byte[] cls) {
        ClassNode cn = new ClassNode();
        new ClassReader(cls).accept(cn, 0);
        for (MethodNode m : cn.methods) if (m.name.startsWith("$bo") && m.desc.endsWith(")[Ljava/lang/Object;")) return true;
        return false;
    }

    // static int[] SINK = new int[8];
    // static int run(int n){ int r=n*2; int t=n+r; SINK[0]=t; t=t*3; SINK[1]=t; t=t-n; SINK[2]=t; t=t+r; SINK[3]=t; return r+SINK[3]; }
    static byte[] build() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "demo/O", null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "SINK", "[I", null, null).visitEnd();

        MethodVisitor ci = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        ci.visitCode();
        ci.visitIntInsn(Opcodes.BIPUSH, 8); ci.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_INT);
        ci.visitFieldInsn(Opcodes.PUTSTATIC, "demo/O", "SINK", "[I");
        ci.visitInsn(Opcodes.RETURN); ci.visitMaxs(0, 0); ci.visitEnd();

        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "run", "(I)I", null, null);
        mv.visitCode();
        // r = n * 2   (locals: n=0, r=1, t=2)
        mv.visitVarInsn(Opcodes.ILOAD, 0); mv.visitInsn(Opcodes.ICONST_2); mv.visitInsn(Opcodes.IMUL); mv.visitVarInsn(Opcodes.ISTORE, 1);
        // --- region begins (empty stack) ---
        mv.visitVarInsn(Opcodes.ILOAD, 0); mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitInsn(Opcodes.IADD); mv.visitVarInsn(Opcodes.ISTORE, 2); // t=n+r
        sink(mv, 0); // SINK[0]=t
        mv.visitVarInsn(Opcodes.ILOAD, 2); mv.visitIntInsn(Opcodes.BIPUSH, 3); mv.visitInsn(Opcodes.IMUL); mv.visitVarInsn(Opcodes.ISTORE, 2); // t=t*3
        sink(mv, 1);
        mv.visitVarInsn(Opcodes.ILOAD, 2); mv.visitVarInsn(Opcodes.ILOAD, 0); mv.visitInsn(Opcodes.ISUB); mv.visitVarInsn(Opcodes.ISTORE, 2); // t=t-n
        sink(mv, 2);
        mv.visitVarInsn(Opcodes.ILOAD, 2); mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitInsn(Opcodes.IADD); mv.visitVarInsn(Opcodes.ISTORE, 2); // t=t+r
        sink(mv, 3);
        // --- region ends (empty stack) ---
        mv.visitVarInsn(Opcodes.ILOAD, 1);
        mv.visitFieldInsn(Opcodes.GETSTATIC, "demo/O", "SINK", "[I"); mv.visitInsn(Opcodes.ICONST_3); mv.visitInsn(Opcodes.IALOAD);
        mv.visitInsn(Opcodes.IADD); mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0); mv.visitEnd();

        // run2(int n): a region with a SINGLE live-out local w (read after the region)
        // -> helper must return w and the caller store it back.
        MethodVisitor m2 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "run2", "(I)I", null, null);
        m2.visitCode();
        // r = n + 1   (locals: n=0, r=1, w=2)
        m2.visitVarInsn(Opcodes.ILOAD, 0); m2.visitInsn(Opcodes.ICONST_1); m2.visitInsn(Opcodes.IADD); m2.visitVarInsn(Opcodes.ISTORE, 1);
        // --- region begins (empty stack): w computed from n and r ---
        m2.visitVarInsn(Opcodes.ILOAD, 0); m2.visitVarInsn(Opcodes.ILOAD, 1); m2.visitInsn(Opcodes.IMUL); m2.visitVarInsn(Opcodes.ISTORE, 2); // w=n*r
        for (int i = 1; i <= 8; i++) { // pad so method size >= 32 and region is substantial
            m2.visitVarInsn(Opcodes.ILOAD, 2); m2.visitLdcInsn(100000 + i); m2.visitInsn(Opcodes.IADD);
            m2.visitVarInsn(Opcodes.ILOAD, 0); m2.visitInsn(Opcodes.IXOR); m2.visitVarInsn(Opcodes.ISTORE, 2); // w=(w+c)^n
        }
        // --- region ends (empty stack); w is live-out ---
        m2.visitVarInsn(Opcodes.ILOAD, 2); m2.visitVarInsn(Opcodes.ILOAD, 1); m2.visitInsn(Opcodes.IADD); m2.visitInsn(Opcodes.IRETURN); // return w + r
        m2.visitMaxs(0, 0); m2.visitEnd();

        // run3(int n): a region with TWO live-out locals (x, y) -> helper boxes them
        // into an Object[] the caller unpacks. (n=0, r=1, x=2, y=3)
        MethodVisitor m3 = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "run3", "(I)I", null, null);
        m3.visitCode();
        m3.visitVarInsn(Opcodes.ILOAD, 0); m3.visitInsn(Opcodes.ICONST_1); m3.visitInsn(Opcodes.IADD); m3.visitVarInsn(Opcodes.ISTORE, 1); // r=n+1
        // --- region begins (empty stack): x and y computed from n, r ---
        m3.visitVarInsn(Opcodes.ILOAD, 0); m3.visitVarInsn(Opcodes.ILOAD, 1); m3.visitInsn(Opcodes.IMUL); m3.visitVarInsn(Opcodes.ISTORE, 2); // x=n*r
        m3.visitVarInsn(Opcodes.ILOAD, 0); m3.visitVarInsn(Opcodes.ILOAD, 1); m3.visitInsn(Opcodes.ISUB); m3.visitVarInsn(Opcodes.ISTORE, 3); // y=n-r
        for (int i = 1; i <= 5; i++) {
            m3.visitVarInsn(Opcodes.ILOAD, 2); m3.visitLdcInsn(100000 + i); m3.visitInsn(Opcodes.IADD);
            m3.visitVarInsn(Opcodes.ILOAD, 0); m3.visitInsn(Opcodes.IXOR); m3.visitVarInsn(Opcodes.ISTORE, 2); // x=(x+c)^n
            m3.visitVarInsn(Opcodes.ILOAD, 3); m3.visitIntInsn(Opcodes.BIPUSH, 3); m3.visitInsn(Opcodes.IMUL);
            m3.visitVarInsn(Opcodes.ILOAD, 1); m3.visitInsn(Opcodes.IADD); m3.visitVarInsn(Opcodes.ISTORE, 3); // y=y*3+r
        }
        // --- region ends (empty stack); x and y are BOTH live-out ---
        m3.visitVarInsn(Opcodes.ILOAD, 2); m3.visitVarInsn(Opcodes.ILOAD, 3); m3.visitInsn(Opcodes.IADD);
        m3.visitVarInsn(Opcodes.ILOAD, 1); m3.visitInsn(Opcodes.IADD); m3.visitInsn(Opcodes.IRETURN); // return x + y + r
        m3.visitMaxs(0, 0); m3.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    /** SINK[i] = t  (t at local 2). */
    static void sink(MethodVisitor mv, int i) {
        mv.visitFieldInsn(Opcodes.GETSTATIC, "demo/O", "SINK", "[I");
        mv.visitIntInsn(Opcodes.BIPUSH, i);
        mv.visitVarInsn(Opcodes.ILOAD, 2);
        mv.visitInsn(Opcodes.IASTORE);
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

    private OutliningTest() {}
}
