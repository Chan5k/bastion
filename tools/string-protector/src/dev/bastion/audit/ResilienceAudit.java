package dev.bastion.audit;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Static resilience scorer: measures, over a jar, proxies for how much an analyst
 * can recover, so each obfuscation change can be evaluated rather than guessed.
 *
 * <p>Metrics (all static, decompiler-independent so it runs anywhere):
 * <ul>
 *   <li><b>readableStrings</b> — LDC String constants that look like human text.
 *       A high count means the string protector left plaintext behind. Lower is
 *       better.</li>
 *   <li><b>branchDensity</b> — conditional jumps + switches per method. Flattening
 *       / opaque predicates push this up; it correlates with decompiler
 *       difficulty.</li>
 *   <li><b>indyCalls</b> — invokedynamic sites (call-graph indirection). Higher is
 *       stronger.</li>
 *   <li><b>avgMethodSize</b> — larger methods (virtualization stubs, flattened
 *       dispatch) resist clean decompilation.</li>
 *   <li><b>watermarked</b> — presence of the Bastion watermark carriers.</li>
 * </ul>
 *
 * <p>The composite score (0..100) is a heuristic, not a guarantee; its value is in
 * the <em>delta</em> between a plain and a protected build, and between successive
 * protection profiles. Use {@code --compare a.jar b.jar} to print that delta.
 *
 *   score:   java -cp ... dev.bastion.audit.ResilienceAudit <jar>
 *   compare: java -cp ... dev.bastion.audit.ResilienceAudit --compare <plain.jar> <protected.jar>
 */
public final class ResilienceAudit {

    public static final class Metrics {
        public int classes, methods, readableStrings, branches, indyCalls, insns;
        public int fingerprintMarkers;   // "bastion" in an entry path or a string constant (vendor leakage; lower is better)
        public boolean watermarked;

        public double branchDensity() { return methods == 0 ? 0 : (double) branches / methods; }
        public double avgMethodSize() { return methods == 0 ? 0 : (double) insns / methods; }

        /** Heuristic 0..100: rewards low plaintext, high branch density, indy, size, watermark. */
        public int score() {
            double s = 0;
            // Plaintext penalty: 0 readable strings → full 35 pts; decays with count/method.
            double rsPerMethod = methods == 0 ? 0 : (double) readableStrings / methods;
            s += 35.0 * Math.exp(-3.0 * rsPerMethod);
            // Branch density: saturating reward up to ~25 pts.
            s += 25.0 * (1 - Math.exp(-0.6 * branchDensity()));
            // Method size: saturating reward up to ~20 pts (bigger = flattened/virtualized).
            s += 20.0 * (1 - Math.exp(-avgMethodSize() / 40.0));
            // Indy indirection: up to ~15 pts.
            double indyPerMethod = methods == 0 ? 0 : (double) indyCalls / methods;
            s += 15.0 * (1 - Math.exp(-8.0 * indyPerMethod));
            // Watermark provenance: 5 pts.
            s += watermarked ? 5.0 : 0.0;
            // Vendor-fingerprint leakage penalty: any "bastion" marker undermines the
            // point of hiding the toolchain, so dock a flat 10 pts when present.
            if (fingerprintMarkers > 0) s -= 10.0;
            return (int) Math.round(Math.max(0, Math.min(100, s)));
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length >= 3 && "--compare".equals(args[0])) {
            Metrics a = analyze(args[1]);
            Metrics b = analyze(args[2]);
            System.out.println("resilience compare:");
            printRow("classes", a.classes, b.classes);
            printRow("methods", a.methods, b.methods);
            printRow("readableStrings", a.readableStrings, b.readableStrings);
            System.out.printf("  %-18s %10.2f -> %10.2f%n", "branchDensity", a.branchDensity(), b.branchDensity());
            System.out.printf("  %-18s %10.2f -> %10.2f%n", "avgMethodSize", a.avgMethodSize(), b.avgMethodSize());
            printRow("indyCalls", a.indyCalls, b.indyCalls);
            printRow("fingerprintLeak", a.fingerprintMarkers, b.fingerprintMarkers);
            System.out.printf("  %-18s %10s -> %10s%n", "watermarked", a.watermarked, b.watermarked);
            System.out.printf("  %-18s %10d -> %10d   (%+d)%n", "SCORE", a.score(), b.score(), b.score() - a.score());
            return;
        }
        if (args.length < 1) {
            System.err.println("usage: ResilienceAudit <jar>  |  ResilienceAudit --compare <plain.jar> <protected.jar>");
            System.exit(2);
        }
        Metrics m = analyze(args[0]);
        System.out.println("resilience: classes=" + m.classes + " methods=" + m.methods
                + " readableStrings=" + m.readableStrings
                + String.format(" branchDensity=%.2f avgMethodSize=%.2f", m.branchDensity(), m.avgMethodSize())
                + " indyCalls=" + m.indyCalls + " fingerprintLeak=" + m.fingerprintMarkers
                + " watermarked=" + m.watermarked
                + " SCORE=" + m.score() + "/100");
    }

    private static void printRow(String k, int a, int b) {
        System.out.printf("  %-18s %10d -> %10d   (%+d)%n", k, a, b, b - a);
    }

    public static Metrics analyze(String jar) throws Exception {
        Metrics m = new Metrics();
        try (ZipFile zip = new ZipFile(jar)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                String name = e.getName();
                if (name.equals("META-INF/bastion.wm")) m.watermarked = true;
                if (name.toLowerCase().contains("bastion")) m.fingerprintMarkers++; // vendor-named entry
                if (!name.endsWith(".class")) continue;
                byte[] data = readAll(zip.getInputStream(e));
                try {
                    ClassNode cn = new ClassNode();
                    // Use the version-tolerant reader so v69 (Java 25) plugin classes are
                    // measured too — a plain ClassReader would throw and silently skip them.
                    dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(data, name).accept(cn, 0);
                    m.classes++;
                    for (MethodNode mn : cn.methods) {
                        m.methods++;
                        if (mn.instructions == null) continue;
                        for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
                            m.insns++;
                            int op = in.getOpcode();
                            if (isBranch(op)) m.branches++;
                            if (op == Opcodes.INVOKEDYNAMIC) m.indyCalls++;
                            if (in instanceof LdcInsnNode) {
                                Object c = ((LdcInsnNode) in).cst;
                                if (c instanceof String) {
                                    if (looksReadable((String) c)) m.readableStrings++;
                                    if (((String) c).toLowerCase().contains("bastion")) m.fingerprintMarkers++; // vendor string constant
                                }
                            }
                        }
                    }
                    for (Object f : cn.fields) {
                        if (((org.objectweb.asm.tree.FieldNode) f).name.startsWith("$bwm")) { m.watermarked = true; break; }
                    }
                } catch (Throwable ignore) { /* skip unreadable */ }
            }
        }
        return m;
    }

    private static boolean isBranch(int op) {
        return (op >= Opcodes.IFEQ && op <= Opcodes.IF_ACMPNE)
                || op == Opcodes.IFNULL || op == Opcodes.IFNONNULL
                || op == Opcodes.TABLESWITCH || op == Opcodes.LOOKUPSWITCH;
    }

    /** Heuristic: mostly-letters, has a space or is a plausible word/message. */
    private static boolean looksReadable(String s) {
        if (s.length() < 4 || s.length() > 512) return false;
        int letters = 0, spaces = 0, printable = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isLetter(c)) letters++;
            else if (c == ' ') spaces++;
            if (c >= 0x20 && c < 0x7F) printable++;
        }
        if (printable < s.length()) return false;          // non-ASCII/control → not plain text
        if (letters < s.length() * 0.6) return false;       // mostly letters
        // Exclude pure-hex blobs (encrypted ciphertext is hex) and descriptors.
        if (s.matches("[0-9a-fA-F]{8,}")) return false;
        if (s.indexOf('(') >= 0 && s.indexOf(')') >= 0) return false; // method descriptor-ish
        return letters >= 3 || spaces > 0;
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private ResilienceAudit() {}
}
