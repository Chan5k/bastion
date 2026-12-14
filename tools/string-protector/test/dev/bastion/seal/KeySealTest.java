package dev.bastion.seal;

import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;

/**
 * Verifies tamper-coupling: a sealed jar decrypts correctly when intact, and
 * decryption BREAKS when any sealed class is altered — proving the key is bound to
 * the shipped bytes rather than gated by a removable check.
 */
public final class KeySealTest {
    static int failures = 0, checks = 0;
    static final String SECRET = "SealedSecret_7Q";

    public static void main(String[] a) throws Exception {
        Path dir = Files.createTempDirectory("keyseal");
        Path srcSec = dir.resolve("demo/Sec.java");
        Path srcOther = dir.resolve("demo/Other.java");
        Files.createDirectories(srcSec.getParent());
        Files.write(srcSec, ("package demo; public class Sec { public static String secret(){ return \"" + SECRET + "\"; } }").getBytes("UTF-8"));
        Files.write(srcOther, "package demo; public class Other { public static int v(){ return 123; } }".getBytes("UTF-8"));

        JavaCompiler jc = ToolProvider.getSystemJavaCompiler();
        Path classes = dir.resolve("classes");
        Files.createDirectories(classes);
        ok(jc.run(null, null, null, "--release", "17", "-d", classes.toString(), srcSec.toString(), srcOther.toString()) == 0, "demo compiled");

        Path in = dir.resolve("in.jar");
        jarDir(classes, in);
        Path enc = dir.resolve("enc.jar");
        dev.bastion.strings.Main.main(new String[] { in.toString(), enc.toString(), "5eal5eed12345678" });

        // Baseline: encrypted-but-unsealed decrypts fine.
        ok(SECRET.equals(secret(enc)), "unsealed build decrypts correctly (baseline)");

        // Seal it (material now lives in the jar's resource; no sidecar needed).
        Path sealed = dir.resolve("sealed.jar");
        // Pass the SAME seed so KeySeal resolves the same vendor-neutral key/seal paths as Main.
        KeySeal.main(new String[] { enc.toString(), sealed.toString(), "5eal5eed12345678" });
        String sealName = dev.bastion.strings.ResourceNames.sealResource("5eal5eed12345678");
        ok(!sealName.contains("bastion"), "seal resource name carries no vendor marker (" + sealName + ")");
        ok(hasEntry(sealed, sealName), "seal list resource written");
        ok(SECRET.equals(secret(sealed)), "sealed build STILL decrypts correctly when intact");

        // Tamper a sealed (non-decryptor, non-caller) class: flip bytes of demo/Other.
        Path tampered = dir.resolve("tampered.jar");
        tamperEntry(sealed, tampered, "demo/Other.class");
        Object r = secret(tampered);
        ok(r instanceof BootstrapMethodError, "tampering a sealed class fails closed (got " + r + ")");

        // Removing the seal list must also break it (can't bypass by deleting marker).
        Path noseal = dir.resolve("noseal.jar");
        dropEntry(sealed, noseal, sealName);
        Object r2 = secret(noseal);
        ok(r2 instanceof BootstrapMethodError, "deleting the seal list fails closed (got " + r2 + ")");

        System.out.println();
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures > 0) { System.out.println("KEY-SEAL TEST FAILED"); System.exit(1); }
        System.out.println("KEY-SEAL TEST PASSED");
    }

    static Object secret(Path jar) throws Exception {
        URLClassLoader cl = new URLClassLoader(new URL[] { jar.toUri().toURL() }, ClassLoader.getPlatformClassLoader());
        try {
            try {
                return Class.forName("demo.Sec", true, cl).getMethod("secret").invoke(null);
            } catch (java.lang.reflect.InvocationTargetException e) {
                return e.getCause();
            }
        } finally {
            cl.close();
        }
    }

    static boolean hasEntry(Path jar, String name) throws Exception {
        try (ZipFile z = new ZipFile(jar.toFile())) { return z.getEntry(name) != null; }
    }

    static void tamperEntry(Path src, Path dst, String target) throws Exception {
        try (ZipFile zip = new ZipFile(src.toFile());
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(dst))) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                byte[] data = zip.getInputStream(e).readAllBytes();
                if (e.getName().equals(target)) {
                    byte[] t = new byte[data.length + 1];
                    System.arraycopy(data, 0, t, 0, data.length);
                    t[data.length] = 0x7F; // append a byte: never loaded, only hashed
                    data = t;
                }
                out.putNextEntry(new ZipEntry(e.getName()));
                out.write(data);
                out.closeEntry();
            }
        }
    }

    static void dropEntry(Path src, Path dst, String target) throws Exception {
        try (ZipFile zip = new ZipFile(src.toFile());
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(dst))) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory() || e.getName().equals(target)) continue;
                byte[] data = zip.getInputStream(e).readAllBytes();
                out.putNextEntry(new ZipEntry(e.getName()));
                out.write(data);
                out.closeEntry();
            }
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

    private KeySealTest() {}
}
