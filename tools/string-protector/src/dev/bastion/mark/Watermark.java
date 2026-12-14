package dev.bastion.mark;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;

/**
 * Per-license / per-build watermarking with redundant, tamper-tolerant recovery.
 *
 * <p>Embeds a 256-bit tag = {@code SHA-256(watermark-id)} into the jar three ways:
 * <ol>
 *   <li>As four synthetic {@code private static final long} fields
 *       ({@code $bwm0..$bwm3}) carrying {@code ConstantValue} attributes, injected
 *       into up to {@code SPREAD} randomly-chosen classes. Constant-pool residency
 *       means the bits are diffused through the class files, and majority voting
 *       across the copies recovers the tag even if some carriers are stripped or
 *       edited.</li>
 *   <li>As a redundant resource {@code META-INF/bastion.wm} (raw 32 bytes).</li>
 * </ol>
 *
 * <p>Run this LAST in the pipeline (after R8), so shrinking never removes the
 * synthetic fields. Extraction ({@code --extract}) recovers the tag by majority
 * vote over every carrier found, then falls back to the resource.
 *
 *   embed:   java -cp ... dev.bastion.mark.Watermark <inJar> <outJar> <watermarkId>
 *   extract: java -cp ... dev.bastion.mark.Watermark --extract <jar>
 */
public final class Watermark {

    private static final String[] F = { "$bwm0", "$bwm1", "$bwm2", "$bwm3" };
    private static final String RESOURCE = "META-INF/bastion.wm";
    private static final int SPREAD = 24; // max carrier classes

    public static void main(String[] args) throws Exception {
        if (args.length >= 2 && "--extract".equals(args[0])) {
            String hex = toHex(extract(args[1]));
            System.out.println("watermark: " + (hex == null ? "<none>" : hex));
            return;
        }
        if (args.length < 3) {
            System.err.println("usage: Watermark <inJar> <outJar> <watermarkId>  |  Watermark --extract <jar>");
            System.exit(2);
        }
        long[] tag = toLongs(sha256(args[2].getBytes("UTF-8")));
        byte[] raw = fromLongs(tag);

        // Choose carriers deterministically from the id so a rebuild is stable.
        Random rng = new Random(tag[0] ^ tag[1] ^ tag[2] ^ tag[3]);
        List<String> classNames = new ArrayList<String>();
        try (ZipFile zip = new ZipFile(args[0])) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (!e.isDirectory() && e.getName().endsWith(".class")) classNames.add(e.getName());
            }
        }
        java.util.Collections.sort(classNames);
        java.util.Collections.shuffle(classNames, rng);
        java.util.Set<String> carriers = new java.util.HashSet<String>(
                classNames.subList(0, Math.min(SPREAD, classNames.size())));

        int marked = 0;
        try (ZipFile zip = new ZipFile(args[0]);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(args[1])))) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                String name = e.getName();
                if (name.equals(RESOURCE)) continue; // rewritten below
                byte[] data = readAll(zip.getInputStream(e));
                if (carriers.contains(name)) {
                    byte[] m = inject(data, tag);
                    if (m != null) { data = m; marked++; }
                }
                writeEntry(out, name, data);
            }
            writeEntry(out, RESOURCE, raw);
        }
        System.out.println("watermark: embedded tag in " + marked + " class(es) + resource");
    }

    /** Add the four synthetic constant fields (idempotent: skips if already present). */
    static byte[] inject(byte[] classBytes, long[] tag) {
        try {
            ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, "wm");
            ClassNode cn = new ClassNode();
            cr.accept(cn, 0);
            // Do not mark interfaces/annotations (field shape constraints) — keep it simple/safe.
            if ((cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION)) != 0) return null;
            for (FieldNode existing : cn.fields) {
                if (F[0].equals(existing.name)) return null; // already marked
            }
            int acc = Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL | Opcodes.ACC_SYNTHETIC;
            for (int i = 0; i < 4; i++) {
                cn.fields.add(new FieldNode(acc, F[i], "J", null, Long.valueOf(tag[i])));
            }
            ClassWriter cw = new ClassWriter(0);
            cn.accept(cw);
            return dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(classBytes, cw.toByteArray());
        } catch (Throwable t) {
            return null;
        }
    }

    /** Recover the 32-byte tag: majority vote over carriers, else the resource. */
    public static byte[] extract(String jar) throws Exception {
        @SuppressWarnings("unchecked")
        Map<Long, Integer>[] votes = new HashMap[4];
        for (int i = 0; i < 4; i++) votes[i] = new HashMap<Long, Integer>();
        byte[] resource = null;

        try (ZipFile zip = new ZipFile(jar)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                if (e.getName().equals(RESOURCE)) { resource = readAll(zip.getInputStream(e)); continue; }
                if (!e.getName().endsWith(".class")) continue;
                try {
                    ClassNode cn = new ClassNode();
                    new ClassReader(readAll(zip.getInputStream(e))).accept(cn, 0);
                    for (FieldNode fn : cn.fields) {
                        for (int i = 0; i < 4; i++) {
                            if (F[i].equals(fn.name) && fn.value instanceof Long) {
                                vote(votes[i], (Long) fn.value);
                            }
                        }
                    }
                } catch (Throwable ignore) { /* skip unreadable class */ }
            }
        }

        long[] tag = new long[4];
        boolean haveAll = true;
        for (int i = 0; i < 4; i++) {
            Long best = argmax(votes[i]);
            if (best == null) { haveAll = false; break; }
            tag[i] = best.longValue();
        }
        if (haveAll) return fromLongs(tag);
        if (resource != null && resource.length == 32) return resource;
        return null;
    }

    private static void vote(Map<Long, Integer> m, Long v) {
        Integer c = m.get(v);
        m.put(v, Integer.valueOf(c == null ? 1 : c.intValue() + 1));
    }

    private static Long argmax(Map<Long, Integer> m) {
        Long best = null; int bc = -1;
        for (Map.Entry<Long, Integer> e : m.entrySet()) {
            if (e.getValue().intValue() > bc) { bc = e.getValue().intValue(); best = e.getKey(); }
        }
        return best;
    }

    private static long[] toLongs(byte[] b) {
        long[] o = new long[4];
        for (int i = 0; i < 4; i++) {
            long v = 0;
            for (int j = 0; j < 8; j++) v = (v << 8) | (b[i * 8 + j] & 0xFF);
            o[i] = v;
        }
        return o;
    }

    private static byte[] fromLongs(long[] l) {
        byte[] b = new byte[32];
        for (int i = 0; i < 4; i++) for (int j = 0; j < 8; j++) b[i * 8 + j] = (byte) (l[i] >>> (8 * (7 - j)));
        return b;
    }

    private static byte[] sha256(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }

    private static String toHex(byte[] b) {
        if (b == null) return null;
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x & 0xFF));
        return sb.toString();
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private static void writeEntry(ZipOutputStream out, String name, byte[] data) throws Exception {
        out.putNextEntry(new ZipEntry(name));
        out.write(data);
        out.closeEntry();
    }

    private Watermark() {}
}
