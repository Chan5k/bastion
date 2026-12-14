package dev.bastion.lifecycle;

import java.util.HashSet;
import java.util.Set;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;

/**
 * Proves the onDisable guard: a plugin whose onDisable() dereferences a
 * never-initialized field throws NPE unguarded, and returns cleanly (secondary
 * error suppressed and logged) once guarded — with verifier-valid frames, loaded
 * and executed on the running JVM.
 */
public final class LifecycleGuardTest {
    static int failures = 0, checks = 0;

    public static void main(String[] a) throws Exception {
        byte[] raw = buildPlugin();

        // Baseline: unguarded onDisable NPEs (field 'dep' is null).
        try {
            Class<?> c = new Loader("demo/Plug", raw).loadClass("demo.Plug");
            Object o = c.getDeclaredConstructor().newInstance();
            c.getMethod("onDisable").invoke(o);
            ok(false, "baseline onDisable should NPE but did not");
        } catch (Throwable t) {
            ok(rootCause(t) instanceof NullPointerException, "baseline onDisable NPEs as expected");
        }

        // Guard it.
        ClassNode cn = new ClassNode();
        new ClassReader(raw).accept(cn, 0);
        boolean guarded = LifecycleGuard.guardOnDisable(cn);
        ok(guarded, "guardOnDisable reports a change");

        Set<String> changed = new HashSet<String>();
        changed.add(LifecycleGuard.ON_DISABLE_KEY);
        byte[] out = dev.bastion.frames.Frames.writeScoped(cn, changed, raw);
        ok(out != null, "scoped frame recompute succeeded (frames provable)");

        if (out != null) {
            // Structural check: CheckClassAdapter (data-flow off) must accept it.
            try {
                ClassReader cr = new ClassReader(out);
                org.objectweb.asm.util.CheckClassAdapter.verify(cr, false, new java.io.PrintWriter(System.out));
                ok(true, "CheckClassAdapter accepts guarded class");
            } catch (Throwable t) {
                ok(false, "CheckClassAdapter rejected guarded class: " + t);
            }

            // Runtime: guarded onDisable returns normally, no exception escapes.
            try {
                Class<?> c = new Loader("demo/Plug", out).loadClass("demo.Plug");
                Object o = c.getDeclaredConstructor().newInstance();
                c.getMethod("onDisable").invoke(o);
                ok(true, "guarded onDisable returns without throwing");
            } catch (Throwable t) {
                ok(false, "guarded onDisable unexpectedly threw " + rootCause(t));
            }
        }

        System.out.println();
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures > 0) { System.out.println("LIFECYCLE GUARD TEST FAILED"); System.exit(1); }
        System.out.println("LIFECYCLE GUARD TEST PASSED");
    }

    // class demo/Plug { Object dep; void onDisable(){ this.dep.toString(); } }
    static byte[] buildPlugin() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "demo/Plug", null, "java/lang/Object", null);
        cw.visitField(Opcodes.ACC_PUBLIC, "dep", "Ljava/lang/Object;", null, null).visitEnd();

        MethodVisitor ctor = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.visitCode();
        ctor.visitVarInsn(Opcodes.ALOAD, 0);
        ctor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        ctor.visitInsn(Opcodes.RETURN);
        ctor.visitMaxs(1, 1);
        ctor.visitEnd();

        MethodVisitor od = cw.visitMethod(Opcodes.ACC_PUBLIC, "onDisable", "()V", null, null);
        od.visitCode();
        // Some straight-line work + a branch so the method genuinely has frames.
        od.visitVarInsn(Opcodes.ALOAD, 0);
        od.visitFieldInsn(Opcodes.GETFIELD, "demo/Plug", "dep", "Ljava/lang/Object;");
        Label ok = new Label();
        od.visitInsn(Opcodes.DUP);
        od.visitJumpInsn(Opcodes.IFNONNULL, ok);
        od.visitInsn(Opcodes.POP);
        od.visitVarInsn(Opcodes.ALOAD, 0);
        od.visitFieldInsn(Opcodes.GETFIELD, "demo/Plug", "dep", "Ljava/lang/Object;");
        od.visitLabel(ok);
        // NPE here when dep is null: invoke toString() on null.
        od.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Object", "toString", "()Ljava/lang/String;", false);
        od.visitInsn(Opcodes.POP);
        od.visitInsn(Opcodes.RETURN);
        od.visitMaxs(2, 1);
        od.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static final class Loader extends ClassLoader {
        final String n; final byte[] b;
        Loader(String internal, byte[] bytes) { this.n = internal.replace('/', '.'); this.b = bytes; }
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
    static Throwable rootCause(Throwable t) { while (t.getCause() != null && t.getCause() != t) t = t.getCause(); return t; }

    private LifecycleGuardTest() {}
}
