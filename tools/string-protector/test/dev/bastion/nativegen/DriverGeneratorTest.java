package dev.bastion.nativegen;

import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.AbstractInsnNode;

/** Native and Java fallback must agree across overflow and signed-shift inputs. */
public final class DriverGeneratorTest {
    private static int checks;
    private static int failures;

    public static void main(String[] args) throws Exception {
        if (!compilerAvailable()) {
            System.out.println("NATIVE DRIVER TEST SKIPPED (no C compiler)");
            return;
        }
        Path dir = Files.createTempDirectory("bastion-native-test-");
        Path original = dir.resolve("input.jar");
        Path protectedJar = dir.resolve("protected.jar");
        try (ZipOutputStream jar = new ZipOutputStream(Files.newOutputStream(original))) {
            jar.putNextEntry(new ZipEntry("demo/Target.class"));
            jar.write(targetClass());
            jar.closeEntry();
        }
        DriverGenerator.main(new String[] { original.toString(), protectedJar.toString(), "0123456789abcdef", "-" });
        String helper = null;
        boolean binary = false;
        try (ZipFile jar = new ZipFile(protectedJar.toFile())) {
            Enumeration<? extends ZipEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                String name = entries.nextElement().getName();
                if (name.endsWith(".class") && !name.equals("demo/Target.class")) helper = name.substring(0, name.length() - 6).replace('/', '.');
                if (name.endsWith(".so") || name.endsWith(".dll") || name.endsWith(".dylib")) binary = true;
            }
        }
        ok(binary, "per-build native library embedded");
        ok(helper != null, "build-specific Java loader embedded");
        if (helper != null) {
            String originalArch = System.getProperty("os.arch");
            try (URLClassLoader nativeLoader = new URLClassLoader(new URL[] { protectedJar.toUri().toURL() }, null)) {
                Class<?> driver = nativeLoader.loadClass(helper);
                ok(Boolean.TRUE.equals(driver.getMethod("available").invoke(null)), "matching native driver loads");
                verifyResults(nativeLoader, "native path matches Java semantics");
            }
            try {
                System.setProperty("os.arch", "unsupported");
                try (URLClassLoader fallbackLoader = new URLClassLoader(new URL[] { protectedJar.toUri().toURL() }, null)) {
                    Class<?> driver = fallbackLoader.loadClass(helper);
                    ok(Boolean.FALSE.equals(driver.getMethod("available").invoke(null)), "unsupported architecture uses fallback");
                    verifyResults(fallbackLoader, "fallback path matches Java semantics");
                }
            } finally {
                if (originalArch != null) System.setProperty("os.arch", originalArch);
            }

            Path tampered = dir.resolve("tampered.jar");
            try (ZipFile source = new ZipFile(protectedJar.toFile());
                 ZipOutputStream target = new ZipOutputStream(Files.newOutputStream(tampered))) {
                Enumeration<? extends ZipEntry> entries = source.entries();
                while (entries.hasMoreElements()) {
                    ZipEntry entry = entries.nextElement();
                    byte[] bytes;
                    try (java.io.InputStream stream = source.getInputStream(entry)) { bytes = stream.readAllBytes(); }
                    if (entry.getName().endsWith(".so") || entry.getName().endsWith(".dll") || entry.getName().endsWith(".dylib")) {
                        bytes[bytes.length - 1] ^= 1;
                    }
                    target.putNextEntry(new ZipEntry(entry.getName()));
                    target.write(bytes);
                    target.closeEntry();
                }
            }
            try (URLClassLoader tamperedLoader = new URLClassLoader(new URL[] { tampered.toUri().toURL() }, null)) {
                Class<?> driver = tamperedLoader.loadClass(helper);
                boolean rejected = false;
                try { driver.getMethod("available").invoke(null); }
                catch (java.lang.reflect.InvocationTargetException error) {
                    rejected = error.getCause() instanceof IllegalStateException;
                }
                ok(rejected, "altered native library fails closed on its supported platform");
            }
        }
        Path nativeOnlyJar = dir.resolve("native-only.jar");
        DriverGenerator.main(new String[] { original.toString(), nativeOnlyJar.toString(), "fedcba9876543210", "-", "native-only" });
        try (ZipFile jar = new ZipFile(nativeOnlyJar.toFile())) {
            ClassNode node = new ClassNode();
            try (java.io.InputStream stream = jar.getInputStream(jar.getEntry("demo/Target.class"))) {
                new ClassReader(stream.readAllBytes()).accept(node, 0);
            }
            boolean exposed = false;
            for (MethodNode method : node.methods) if (method.name.equals("secret")) {
                for (AbstractInsnNode insn : method.instructions) {
                    if (insn.getOpcode() == Opcodes.IMUL || insn.getOpcode() == Opcodes.IINC) exposed = true;
                }
            }
            ok(!exposed, "native-only method has no original Java arithmetic");
        }
        String originalArch = System.getProperty("os.arch");
        try (URLClassLoader strictLoader = new URLClassLoader(new URL[] { nativeOnlyJar.toUri().toURL() }, null)) {
            verifyResults(strictLoader, "native-only path matches Java semantics");
        }
        try {
            System.setProperty("os.arch", "unsupported");
            try (URLClassLoader strictLoader = new URLClassLoader(new URL[] { nativeOnlyJar.toUri().toURL() }, null)) {
                boolean rejected = false;
                try { strictLoader.loadClass("demo.Target").getMethod("call", int.class, int.class).invoke(null, 1, 2); }
                catch (java.lang.reflect.InvocationTargetException error) { rejected = error.getCause() instanceof IllegalStateException; }
                ok(rejected, "native-only method fails closed on unsupported architecture");
            }
        } finally {
            if (originalArch != null) System.setProperty("os.arch", originalArch);
        }
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures != 0) System.exit(1);
        System.out.println("NATIVE DRIVER TEST PASSED");
    }

    private static void verifyResults(URLClassLoader loader, String label) throws Exception {
        java.lang.reflect.Method call = loader.loadClass("demo.Target").getMethod("call", int.class, int.class);
        boolean good = true;
        int[] values = { Integer.MIN_VALUE, -98765, -1, 0, 1, 17, 98765, Integer.MAX_VALUE };
        for (int a : values) for (int b : values) {
            int expected = ((a * b + 7) ^ a) << 3;
            if (((Integer) call.invoke(null, a, b)).intValue() != expected) good = false;
        }
        ok(good, label);
    }

    private static byte[] targetClass() {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "demo/Target", null, "java/lang/Object", null);
        MethodVisitor secret = writer.visitMethod(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "secret", "(II)I", null, null);
        secret.visitCode();
        secret.visitVarInsn(Opcodes.ILOAD, 0);
        secret.visitVarInsn(Opcodes.ILOAD, 1);
        secret.visitInsn(Opcodes.IMUL);
        secret.visitVarInsn(Opcodes.ISTORE, 2);
        secret.visitIincInsn(2, 7);
        secret.visitVarInsn(Opcodes.ILOAD, 2);
        secret.visitVarInsn(Opcodes.ILOAD, 0);
        secret.visitInsn(Opcodes.IXOR);
        secret.visitInsn(Opcodes.ICONST_3);
        secret.visitInsn(Opcodes.ISHL);
        secret.visitInsn(Opcodes.IRETURN);
        secret.visitMaxs(0, 0);
        secret.visitEnd();
        MethodVisitor call = writer.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "call", "(II)I", null, null);
        call.visitCode();
        call.visitVarInsn(Opcodes.ILOAD, 0);
        call.visitVarInsn(Opcodes.ILOAD, 1);
        call.visitMethodInsn(Opcodes.INVOKESTATIC, "demo/Target", "secret", "(II)I", false);
        call.visitInsn(Opcodes.IRETURN);
        call.visitMaxs(0, 0);
        call.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static boolean compilerAvailable() {
        String compiler = System.getenv("CC");
        if (compiler == null || compiler.isBlank()) compiler = System.getProperty("os.name", "").startsWith("Windows") ? "clang" : "gcc";
        try {
            Process process = new ProcessBuilder(compiler, "--version").start();
            return process.waitFor() == 0;
        } catch (Exception ignored) {
            return false;
        }
    }

    private static void ok(boolean condition, String label) {
        checks++;
        System.out.println((condition ? "  ok  : " : "  FAIL: ") + label);
        if (!condition) failures++;
    }

    private DriverGeneratorTest() {}
}
