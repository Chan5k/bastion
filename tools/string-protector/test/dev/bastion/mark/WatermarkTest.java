package dev.bastion.mark;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;

/**
 * Verifies watermark embed + tamper-tolerant extraction: the tag round-trips, and
 * still recovers after the resource and several carrier classes are removed.
 */
public final class WatermarkTest {
    static int failures = 0, checks = 0;

    public static void main(String[] a) throws Exception {
        Path dir = Files.createTempDirectory("wmtest");
        Path in = dir.resolve("in.jar");
        Path out = dir.resolve("out.jar");
        buildJar(in, 30); // 30 trivial classes

        String id = "LICENSE-ACME-2026-0042";
        String want = hex(sha256(id.getBytes("UTF-8")));

        Watermark.main(new String[] { in.toString(), out.toString(), id });

        String got = hex(Watermark.extract(out.toString()));
        ok(want.equals(got), "embedded tag extracts exactly (" + safe(got) + ")");

        // Tamper: drop the resource AND ~half the class entries, keep the rest.
        Path tampered = dir.resolve("tampered.jar");
        stripSome(out, tampered);
        String got2 = hex(Watermark.extract(tampered.toString()));
        ok(want.equals(got2), "tag survives resource loss + partial carrier removal (" + safe(got2) + ")");

        System.out.println();
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures > 0) { System.out.println("WATERMARK TEST FAILED"); System.exit(1); }
        System.out.println("WATERMARK TEST PASSED");
    }

    static void buildJar(Path jar, int nClasses) throws Exception {
        try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(jar))) {
            for (int i = 0; i < nClasses; i++) {
                String name = "demo/C" + i;
                ClassWriter cw = new ClassWriter(0);
                cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, name, null, "java/lang/Object", null);
                cw.visitEnd();
                z.putNextEntry(new ZipEntry(name + ".class"));
                z.write(cw.toByteArray());
                z.closeEntry();
            }
        }
    }

    // Remove META-INF/bastion.wm and every other .class entry.
    static void stripSome(Path src, Path dst) throws Exception {
        try (ZipFile zip = new ZipFile(src.toFile());
             ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(dst))) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            int i = 0;
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                if (e.getName().equals("META-INF/bastion.wm")) continue; // drop resource
                if (e.getName().endsWith(".class") && (i++ % 2 == 0)) continue; // drop half the classes
                byte[] data = zip.getInputStream(e).readAllBytes();
                z.putNextEntry(new ZipEntry(e.getName()));
                z.write(data);
                z.closeEntry();
            }
        }
    }

    static byte[] sha256(byte[] b) throws Exception { return MessageDigest.getInstance("SHA-256").digest(b); }
    static String hex(byte[] b) { if (b == null) return null; StringBuilder s = new StringBuilder(); for (byte x : b) s.append(String.format("%02x", x & 0xFF)); return s.toString(); }
    static String safe(String s) { return s == null ? "<none>" : s.substring(0, Math.min(12, s.length())) + "..."; }

    static void ok(boolean c, String label) {
        checks++;
        System.out.println((c ? "  ok  : " : "  FAIL: ") + label);
        if (!c) failures++;
    }

    private WatermarkTest() {}
}
