package dev.bastion.indy;

import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * End-to-end test for the invokedynamic indirection pass: compiles a class that
 * makes static, virtual and interface calls, rewrites it, then loads the result
 * on the running JVM and checks every method returns identically — proving the
 * bootstrap re-links the hidden call graph correctly.
 */
public final class IndirectionTest {
    static int failures = 0, checks = 0;

    public static void main(String[] a) throws Exception {
        Path dir = Files.createTempDirectory("indy");
        Path src = dir.resolve("demo/Uses.java");
        Files.createDirectories(src.getParent());
        Files.write(src, SOURCE.getBytes("UTF-8"));

        JavaCompiler jc = ToolProvider.getSystemJavaCompiler();
        Path classes = dir.resolve("classes");
        Files.createDirectories(classes);
        int rc = jc.run(null, null, null, "--release", "17", "-d", classes.toString(), src.toString());
        ok(rc == 0, "demo compiled");

        Path in = dir.resolve("in.jar");
        jarDir(classes, in);
        Path out = dir.resolve("out.jar");
        Indirection.main(new String[] { in.toString(), out.toString(), "cafef00dbaadf00d" });

        ok(countIndy(out, "demo/Uses.class") > 0, "invokedynamic sites present after pass");
        ok(!hasDirectCall(out, "demo/Uses.class", "java/lang/Integer", "parseInt"),
                "direct Integer.parseInt call replaced");

        // Parent on the PLATFORM loader (not system): the system classpath holds an
        // unpatched BastionIndy (out/), and delegation would otherwise resolve the
        // bootstrap class to that stale copy instead of the patched one in the jar.
        // In a real plugin the runtime exists only inside the jar, so no such clash.
        ClassLoader plat = ClassLoader.getPlatformClassLoader();
        ClassLoader plain = new URLClassLoader(new URL[] { in.toUri().toURL() }, plat);
        ClassLoader prot = new URLClassLoader(new URL[] { out.toUri().toURL() }, plat);
        Class<?> cp = Class.forName("demo.Uses", true, plain);
        Class<?> cq = Class.forName("demo.Uses", true, prot);

        eq(cp, cq, "s", new Class[] { String.class }, "41");
        eq(cp, cq, "v", new Class[] { String.class }, "hello world");
        eq(cp, cq, "self", new Class[] {}, (Object[]) null);
        List<String> list = Arrays.asList("alpha", "beta");
        eq(cp, cq, "i", new Class[] { List.class }, list);

        System.out.println();
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures > 0) { System.out.println("INDIRECTION TEST FAILED"); System.exit(1); }
        System.out.println("INDIRECTION TEST PASSED");
    }

    static void eq(Class<?> cp, Class<?> cq, String m, Class<?>[] sig, Object... args) throws Exception {
        Object rp = cp.getMethod(m, sig).invoke(null, args);
        Object rq = cq.getMethod(m, sig).invoke(null, args);
        ok(java.util.Objects.equals(rp, rq), m + "(...) identical: " + rp + " == " + rq);
    }

    static int countIndy(Path jar, String entry) throws Exception {
        ClassNode cn = readClass(jar, entry);
        int n = 0;
        for (MethodNode mn : cn.methods)
            if (mn.instructions != null)
                for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext())
                    if (in.getOpcode() == Opcodes.INVOKEDYNAMIC) n++;
        return n;
    }

    static boolean hasDirectCall(Path jar, String entry, String owner, String name) throws Exception {
        ClassNode cn = readClass(jar, entry);
        for (MethodNode mn : cn.methods)
            if (mn.instructions != null)
                for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext())
                    if (in instanceof org.objectweb.asm.tree.MethodInsnNode) {
                        org.objectweb.asm.tree.MethodInsnNode mi = (org.objectweb.asm.tree.MethodInsnNode) in;
                        if (owner.equals(mi.owner) && name.equals(mi.name)) return true;
                    }
        return false;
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
                    String name = root.relativize(p).toString().replace('\\', '/');
                    z.putNextEntry(new ZipEntry(name));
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

    static final String SOURCE =
            "package demo;\n"
            + "import java.util.*;\n"
            + "public class Uses {\n"
            + "  public static int s(String x){ return Integer.parseInt(x) + 1; }\n"
            + "  public static int v(String x){ return x.substring(1).length() * 2; }\n"
            + "  public static int i(List<String> l){ return l.size() + l.get(0).length(); }\n"
            + "  public static String self(){ return helper() + \"-\" + inst().tag(); }\n"
            + "  static String helper(){ return \"H\"; }\n"
            + "  static Uses inst(){ return new Uses(); }\n"
            + "  String tag(){ return \"T\"; }\n"
            + "}\n";

    private IndirectionTest() {}
}
