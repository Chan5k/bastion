package dev.bastion.verify;

import java.util.HashMap;
import java.util.Map;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * Standalone regression harness for the "must be Methodref constant"
 * (IncompatibleClassChangeError) family of failures. Runnable via {@code main}
 * (no JUnit dependency): exits 0 on success, non-zero with a diagnostic on
 * failure. It covers, per the JVM spec, every invocation-reference invariant the
 * pipeline must hold — and reproduces the exact Vault runtime failure on the
 * live JVM, then proves the fixed form links cleanly.
 */
public final class InvocationReferenceReproTest {
    static int failures = 0;
    static int checks = 0;

    public static void main(String[] a) throws Exception {
        InvocationReferenceVerifier.OwnerKind kinds = name -> {
            if ("demo/Iface".equals(name)) return Boolean.TRUE;   // interface
            if ("demo/Klass".equals(name)) return Boolean.FALSE;  // class
            if ("iv".equals(name)) return Boolean.FALSE;          // renamed accessor class
            return null;                                          // undecidable
        };

        // invokevirtual on a class (Methodref) -> VALID
        ok(InvocationReferenceVerifier.check(Opcodes.INVOKEVIRTUAL, false, "demo/Klass", kinds) == null,
                "invokevirtual on normal class (Methodref)");
        // invokevirtual with InterfaceMethodref -> INVALID (needs no resolution)
        bad(InvocationReferenceVerifier.check(Opcodes.INVOKEVIRTUAL, true, "demo/Klass", kinds),
                "invokevirtual with InterfaceMethodref rejected");
        // invokeinterface on an interface (InterfaceMethodref) -> VALID
        ok(InvocationReferenceVerifier.check(Opcodes.INVOKEINTERFACE, true, "demo/Iface", kinds) == null,
                "invokeinterface on interface (InterfaceMethodref)");
        // invokeinterface with Methodref -> INVALID (needs no resolution)
        bad(InvocationReferenceVerifier.check(Opcodes.INVOKEINTERFACE, false, "demo/Iface", kinds),
                "invokeinterface with Methodref rejected");
        // invokeinterface on a class owner -> INVALID
        bad(InvocationReferenceVerifier.check(Opcodes.INVOKEINTERFACE, false, "demo/Klass", kinds),
                "invokeinterface on class owner rejected");
        // invokestatic on a JDK class (Methodref) -> VALID (java.lang.Integer.valueOf style)
        ok(InvocationReferenceVerifier.check(Opcodes.INVOKESTATIC, false, "java/lang/Integer", classpath()) == null,
                "invokestatic on JDK class (Methodref)");
        // THE Vault bug: invokestatic on a class carrying InterfaceMethodref -> INVALID
        bad(InvocationReferenceVerifier.check(Opcodes.INVOKESTATIC, true, "iv", kinds),
                "invokestatic on class with InterfaceMethodref rejected (Vault iv.ryu)");
        // invokestatic on an interface static method (Java 8+), InterfaceMethodref -> VALID
        ok(InvocationReferenceVerifier.check(Opcodes.INVOKESTATIC, true, "demo/Iface", kinds) == null,
                "invokestatic on interface static method Java 8+ (InterfaceMethodref)");
        // invokestatic on an interface with Methodref -> INVALID
        bad(InvocationReferenceVerifier.check(Opcodes.INVOKESTATIC, false, "demo/Iface", kinds),
                "invokestatic on interface with Methodref rejected");
        // invokespecial interface default super-call (Java 8+), InterfaceMethodref -> VALID
        ok(InvocationReferenceVerifier.check(Opcodes.INVOKESPECIAL, true, "demo/Iface", kinds) == null,
                "invokespecial interface default super-call Java 8+ (InterfaceMethodref)");
        // invokespecial on a class (Methodref) -> VALID
        ok(InvocationReferenceVerifier.check(Opcodes.INVOKESPECIAL, false, "demo/Klass", kinds) == null,
                "invokespecial on class (Methodref)");
        // undecidable third-party owner: invokestatic+InterfaceMethodref is NOT guessed
        ok(InvocationReferenceVerifier.check(Opcodes.INVOKESTATIC, true, "third/party/Unknown", kinds) == null,
                "unresolved owner is not guessed (no false positive)");

        // End-to-end against real bytecode + real JVM linkage.
        e2e();

        System.out.println();
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures > 0) {
            System.out.println("REGRESSION TEST FAILED (" + failures + " failure(s))");
            System.exit(1);
        }
        System.out.println("REGRESSION TEST PASSED");
    }

    static InvocationReferenceVerifier.OwnerKind classpath() {
        return InvocationReferenceVerifier.classLoaderResolver(
                InvocationReferenceReproTest.class.getClassLoader());
    }

    static void e2e() throws Exception {
        String accessor = "iv"; // pretend post-R8 accessor name (a concrete class)
        byte[] good = buildCaller(accessor, false); // Methodref (fixed pass output)
        byte[] evil = buildCaller(accessor, true);  // InterfaceMethodref (old-bug output)

        InvocationReferenceVerifier.OwnerKind r =
                InvocationReferenceVerifier.knownClassResolver(null, accessor);

        ok(InvocationReferenceVerifier.verifyClassBytes(good, "demo/Caller", r) == null,
                "verifier accepts fixed invokestatic (Methodref)");
        String why = InvocationReferenceVerifier.verifyClassBytes(evil, "demo/Caller", r);
        bad(why, "verifier rejects old-bug invokestatic (InterfaceMethodref)");
        if (why != null) System.out.println("    detail: " + why);

        byte[] acc = buildAccessorClass(accessor);

        // Real JVM linkage of the FIXED caller: must link and run.
        try {
            Loader lg = new Loader(accessor, acc, "demo/Caller", good);
            Class<?> c = lg.loadClass("demo.Caller");
            c.getMethod("run").invoke(null);
            ok(true, "JVM links and runs fixed caller (Methodref)");
        } catch (Throwable t) {
            ok(false, "JVM links fixed caller -> unexpectedly threw " + rootCause(t));
        }

        // Real JVM linkage of the OLD-BUG caller: must fail exactly as Vault did.
        try {
            Loader le = new Loader(accessor, acc, "demo/Caller", evil);
            Class<?> c = le.loadClass("demo.Caller");
            c.getMethod("run").invoke(null);
            ok(false, "JVM SHOULD have rejected InterfaceMethodref invokestatic but did not");
        } catch (Throwable t) {
            Throwable rt = rootCause(t);
            boolean icce = rt instanceof IncompatibleClassChangeError
                    || String.valueOf(rt.getMessage()).contains("must be Methodref");
            ok(icce, "JVM reproduces Vault failure: " + rt.getClass().getName()
                    + ": " + firstLine(rt.getMessage()));
        }
    }

    // demo.Caller.run(): invokestatic <accessor>.getResource((Object)null,"x"); pop.
    static byte[] buildCaller(String accessor, boolean itf) {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "demo/Caller", null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "run", "()V", null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitLdcInsn("x");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, accessor, "getResource",
                "(Ljava/lang/Object;Ljava/lang/String;)Ljava/io/InputStream;", itf);
        mv.visitInsn(Opcodes.POP);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(2, 0);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    // A concrete class named <accessor> with static getResource(Object,String)->InputStream.
    static byte[] buildAccessorClass(String accessor) {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL, accessor, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "getResource",
                "(Ljava/lang/Object;Ljava/lang/String;)Ljava/io/InputStream;", null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(1, 2);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static final class Loader extends ClassLoader {
        final Map<String, byte[]> defs = new HashMap<String, byte[]>();
        Loader(String internal1, byte[] b1, String internal2, byte[] b2) {
            defs.put(internal1.replace('/', '.'), b1);
            defs.put(internal2.replace('/', '.'), b2);
        }
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            byte[] b = defs.get(name);
            if (b == null) throw new ClassNotFoundException(name);
            return defineClass(name, b, 0, b.length);
        }
    }

    static void ok(boolean cond, String label) {
        checks++;
        System.out.println((cond ? "  ok  : " : "  FAIL: ") + label);
        if (!cond) failures++;
    }

    static void bad(String reason, String label) {
        checks++;
        if (reason == null) { failures++; System.out.println("  FAIL: " + label + " (expected rejection, got none)"); }
        else System.out.println("  ok  : " + label);
    }

    static Throwable rootCause(Throwable t) {
        while (t.getCause() != null && t.getCause() != t) t = t.getCause();
        return t;
    }

    static String firstLine(String s) {
        if (s == null) return "";
        int i = s.indexOf('\n');
        return i < 0 ? s : s.substring(0, i);
    }

    private InvocationReferenceReproTest() {}
}
