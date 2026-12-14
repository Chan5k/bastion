package dev.bastion.strings;

import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Verifies per-site authenticated string protection: the plaintext is absent,
 * repeated literals get distinct payloads, schedule variants execute, and
 * modified payloads fail at invokedynamic bootstrap.
 */
public final class StringIndyTest {
    static int failures = 0, checks = 0;
    static final String SECRET = "TopSecretValue_9f3a";

    public static void main(String[] a) throws Exception {
        Path dir = Files.createTempDirectory("strindy");
        Path src = dir.resolve("demo/Sec.java");
        Files.createDirectories(src.getParent());
        StringBuilder source = new StringBuilder("package demo; public class Sec { public static String secret(){ return \"")
                .append(SECRET).append("\"; } public static String again(){ return \"")
                .append(SECRET).append("\"; } public static String[] many(){ return new String[]{");
        for (int i = 0; i < 64; i++) source.append(i == 0 ? "" : ",").append("\"site-").append(i).append("\"");
        source.append("}; } }");
        Files.write(src, source.toString().getBytes("UTF-8"));

        JavaCompiler jc = ToolProvider.getSystemJavaCompiler();
        Path classes = dir.resolve("classes");
        Files.createDirectories(classes);
        ok(jc.run(null, null, null, "--release", "17", "-d", classes.toString(), src.toString()) == 0, "demo compiled");

        Path in = dir.resolve("in.jar");
        jarDir(classes, in);
        Path out = dir.resolve("out.jar");
        Main.main(new String[] { in.toString(), out.toString(), "0badc0ffee123456" });

        ClassNode sec = readClass(out, "demo/Sec.class");
        ok(hasIndy(sec), "string load is invokedynamic");
        ok(!hasPlaintext(sec, SECRET), "plaintext absent from demo.Sec constant pool");
        java.util.List<String> repeated = new java.util.ArrayList<String>();
        java.util.Set<Integer> schedules = new java.util.HashSet<Integer>();
        for (MethodNode mn : sec.methods) if (mn.instructions != null)
            for (AbstractInsnNode insn : mn.instructions)
                if (insn instanceof InvokeDynamicInsnNode) {
                    InvokeDynamicInsnNode indy = (InvokeDynamicInsnNode) insn;
                    schedules.add(((Integer) indy.bsmArgs[1]).intValue() & 3);
                    if (mn.name.equals("secret") || mn.name.equals("again")) repeated.add((String) indy.bsmArgs[0]);
                }
        ok(repeated.size() == 2, "two protected repeated-literal call sites present");
        if (repeated.size() == 2) {
            ok(!repeated.get(0).equals(repeated.get(1)), "identical literals have distinct ciphertexts");
            ok(!repeated.get(0).substring(0, 32).equals(repeated.get(1).substring(0, 32)),
                    "each call site has a distinct 128-bit key salt");
        }
        ok(schedules.size() == 4, "all four key-schedule shapes occur across 66 sites");
        Path secondBuild = dir.resolve("out-second.jar");
        Main.main(new String[] { in.toString(), secondBuild.toString(), "0badc0ffee123456" });
        ClassNode rebuilt = readClass(secondBuild, "demo/Sec.class");
        String secondPayload = null;
        for (MethodNode mn : rebuilt.methods) if (mn.name.equals("secret"))
            for (AbstractInsnNode insn : mn.instructions) if (insn instanceof InvokeDynamicInsnNode)
                secondPayload = (String) ((InvokeDynamicInsnNode) insn).bsmArgs[0];
        ok(secondPayload != null && secondPayload.equals(repeated.get(0)),
                "same input and seed reproduce the encrypted site");
        Path differentSeed = dir.resolve("out-different.jar");
        Main.main(new String[] { in.toString(), differentSeed.toString(), "1234567890abcdef" });
        ClassNode diversified = readClass(differentSeed, "demo/Sec.class");
        String differentPayload = null;
        for (MethodNode mn : diversified.methods) if (mn.name.equals("secret"))
            for (AbstractInsnNode insn : mn.instructions) if (insn instanceof InvokeDynamicInsnNode)
                differentPayload = (String) ((InvokeDynamicInsnNode) insn).bsmArgs[0];
        ok(differentPayload != null && !differentPayload.equals(repeated.get(0)),
                "different seeds diversify the encrypted site");

        ClassNode dec = firstDecryptor(out);
        ok(dec != null, "decryptor class present");
        if (dec != null) {
            boolean hasBootstrap = false, hasBulkEntry = false;
            for (MethodNode mn : dec.methods) {
                if ("bootstrap".equals(mn.name)) hasBootstrap = true;
                if ((mn.access & Opcodes.ACC_PUBLIC) != 0 && (mn.access & Opcodes.ACC_STATIC) != 0
                        && "(Ljava/lang/String;)Ljava/lang/String;".equals(mn.desc)) hasBulkEntry = true;
            }
            ok(hasBootstrap, "decryptor exposes bootstrap()");
            ok(!hasBulkEntry, "decryptor has NO public (String)String bulk entry method");
        }

        // Runtime decrypt via bootstrap (platform parent so the jar's patched
        // decryptor is used, not any copy on the system classpath).
        URLClassLoader cl = new URLClassLoader(new URL[] { out.toUri().toURL() }, ClassLoader.getPlatformClassLoader());
        Object r = Class.forName("demo.Sec", true, cl).getMethod("secret").invoke(null);
        ok(SECRET.equals(r), "decrypts correctly at runtime: " + r);
        ok(SECRET.equals(Class.forName("demo.Sec", true, cl).getMethod("again").invoke(null)),
                "second independent call site decrypts correctly");
        String[] many = (String[]) Class.forName("demo.Sec", true, cl).getMethod("many").invoke(null);
        boolean all = many.length == 64;
        for (int i = 0; i < many.length; i++) all &= many[i].equals("site-" + i);
        ok(all, "all key-schedule variants decrypt correctly at runtime");
        cl.close();

        Path tampered = dir.resolve("tampered.jar");
        ClassNode damaged = readClass(out, "demo/Sec.class");
        for (MethodNode mn : damaged.methods) if (mn.name.equals("secret"))
            for (AbstractInsnNode insn : mn.instructions) if (insn instanceof InvokeDynamicInsnNode) {
                InvokeDynamicInsnNode indy = (InvokeDynamicInsnNode) insn;
                String payload = (String) indy.bsmArgs[0];
                char last = payload.charAt(payload.length() - 1);
                indy.bsmArgs[0] = payload.substring(0, payload.length() - 1) + (last == '0' ? '1' : '0');
            }
        ClassWriter writer = new ClassWriter(0);
        damaged.accept(writer);
        try (ZipFile z = new ZipFile(out.toFile());
             ZipOutputStream dst = new ZipOutputStream(Files.newOutputStream(tampered))) {
            java.util.Enumeration<? extends ZipEntry> entries = z.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                dst.putNextEntry(new ZipEntry(entry.getName()));
                dst.write(entry.getName().equals("demo/Sec.class") ? writer.toByteArray() : z.getInputStream(entry).readAllBytes());
                dst.closeEntry();
            }
        }
        try (URLClassLoader broken = new URLClassLoader(new URL[] { tampered.toUri().toURL() }, ClassLoader.getPlatformClassLoader())) {
            boolean rejected = false;
            try { Class.forName("demo.Sec", true, broken).getMethod("secret").invoke(null); }
            catch (java.lang.reflect.InvocationTargetException error) {
                rejected = error.getCause() instanceof BootstrapMethodError;
            }
            ok(rejected, "modified authenticated payload fails closed");
        }

        System.out.println();
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures > 0) { System.out.println("STRING-INDY TEST FAILED"); System.exit(1); }
        System.out.println("STRING-INDY TEST PASSED");
    }

    static boolean hasIndy(ClassNode cn) {
        for (MethodNode mn : cn.methods)
            if (mn.instructions != null)
                for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext())
                    if (in.getOpcode() == Opcodes.INVOKEDYNAMIC) return true;
        return false;
    }

    static boolean hasPlaintext(ClassNode cn, String s) {
        for (MethodNode mn : cn.methods)
            if (mn.instructions != null)
                for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext())
                    if (in instanceof LdcInsnNode && s.equals(((LdcInsnNode) in).cst)) return true;
        return false;
    }

    static ClassNode firstDecryptor(Path jar) throws Exception {
        // The decryptor now ships under a seed-derived, vendor-neutral name.
        String expect = ResourceNames.stringsClass("0badc0ffee123456") + ".class";
        try (ZipFile z = new ZipFile(jar.toFile())) {
            java.util.Enumeration<? extends ZipEntry> en = z.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.getName().equals(expect)) {
                    ClassNode cn = new ClassNode();
                    new ClassReader(z.getInputStream(e).readAllBytes()).accept(cn, 0);
                    return cn;
                }
            }
        }
        return null;
    }

    static ClassNode readClass(Path jar, String entry) throws Exception {
        try (ZipFile z = new ZipFile(jar.toFile())) {
            ClassNode cn = new ClassNode();
            new ClassReader(z.getInputStream(z.getEntry(entry)).readAllBytes()).accept(cn, 0);
            return cn;
        }
    }

    static void jarDir(Path root, Path jar) throws Exception {
        try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(jar))) {
            Files.walk(root).filter(Files::isRegularFile).forEach(p -> {
                try {
                    z.putNextEntry(new ZipEntry(root.relativize(p).toString().replace('\\', '/')));
                    z.write(Files.readAllBytes(p));
                    z.closeEntry();
                } catch (Exception ex) { throw new RuntimeException(ex); }
            });
        }
    }

    static void ok(boolean c, String label) {
        checks++;
        System.out.println((c ? "  ok  : " : "  FAIL: ") + label);
        if (!c) failures++;
    }

    private StringIndyTest() {}
}
