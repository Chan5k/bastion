package dev.bastion.indy;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Call-graph indirection: rewrites eligible {@code invokestatic} /
 * {@code invokevirtual} / {@code invokeinterface} into {@code invokedynamic}
 * sites linked by {@link bastion.BastionIndy}. The real owner and name are
 * carried as encrypted bootstrap arguments, so the static call graph is hidden;
 * the JVM supplies the caller's {@code Lookup} to the bootstrap, which resolves
 * the true target with the caller's own access rights.
 *
 * <p>Each rewrite has the same net stack effect as the original invoke, so
 * existing stack-map frames stay valid — no recomputation needed. Every emitted
 * class passes {@link dev.bastion.verify.BytecodeVerifier} and
 * {@link dev.bastion.verify.InvocationReferenceVerifier}; a class that cannot be
 * proven correct reverts to its original bytes.
 *
 *   java -cp ... dev.bastion.indy.Indirection &lt;inJar&gt; &lt;outJar&gt; &lt;seedHex&gt;
 */
public final class Indirection {

    private static String INDY_OWNER = System.getProperty("bastion.indy.class", "bastion/BastionIndy").replace('.', '/');
    private static String INDY_CLASSFILE = INDY_OWNER + ".class";
    private static final long PLACEHOLDER_KEY = 0x5555555555555555L;

    private static final String BSM_DESC =
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
            + "ILjava/lang/String;Ljava/lang/String;)Ljava/lang/invoke/CallSite;";

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: Indirection <inJar> <outJar> <seedHex>");
            System.exit(2);
        }
        // Vendor-neutral by default: -Dbastion.indy.class > seed-derived name under
        // net/internal/rt_<seed> > legacy bastion/BastionIndy. No "bastion" ships.
        INDY_OWNER = dev.bastion.strings.ResourceNames.indyClass(args[2]);
        INDY_CLASSFILE = INDY_OWNER + ".class";
        long seed = parseSeed(args[2]);
        long key = mix(seed) | 1L; // non-zero

        byte[] runtime = loadRuntime();
        if (!INDY_OWNER.equals("bastion/BastionIndy")) {
            runtime = dev.bastion.compat.BytecodeCompatibilityManager.remapClass(runtime, "bastion/BastionIndy", INDY_OWNER);
        }
        runtime = patchKey(runtime, key);

        int sites = 0, classes = 0;
        try (ZipFile zip = new ZipFile(args[0]);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(args[1])))) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                String name = e.getName();
                if (name.equals(INDY_CLASSFILE) || name.equals("bastion/BastionIndy.class")) continue;
                byte[] data = readAll(zip.getInputStream(e));
                if (name.endsWith(".class")) {
                    int[] n = new int[1];
                    data = transform(name, data, key, n);
                    if (n[0] > 0) { sites += n[0]; classes++; }
                }
                writeEntry(out, name, data);
            }
            writeEntry(out, INDY_CLASSFILE, runtime);
        }
        System.out.println("indirection: rewrote " + sites + " call site(s) across " + classes + " class(es)");
    }

    static byte[] transform(String entryName, byte[] classBytes, long key, int[] count) {
        final ClassNode cn;
        try {
            ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, entryName);
            cn = new ClassNode();
            cr.accept(cn, 0);
        } catch (Throwable t) {
            return classBytes;
        }
        Handle bsm = new Handle(Opcodes.H_INVOKESTATIC, INDY_OWNER, "bootstrap", BSM_DESC, false);
        int changed = 0;

        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null || mn.instructions.size() == 0) continue;
            if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
            // Budget growth proportional to method size.
            int budget = Math.min(Math.max(8, mn.instructions.size() / 4), 128);
            int used = 0;

            for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; ) {
                AbstractInsnNode next = insn.getNext();
                if (insn instanceof MethodInsnNode && used < budget) {
                    MethodInsnNode min = (MethodInsnNode) insn;
                    int kind = kindOf(min.getOpcode());
                    if (kind != 0 && eligible(min)) {
                        String indyDesc = indyDescriptor(kind, min.owner, min.desc);
                        InvokeDynamicInsnNode indy = new InvokeDynamicInsnNode(
                                "l", indyDesc, bsm,
                                Integer.valueOf(kind),
                                enc(min.owner, key),
                                enc(min.name, key));
                        mn.instructions.insertBefore(min, indy);
                        mn.instructions.remove(min);
                        changed++;
                        used++;
                    }
                }
                insn = next;
            }
        }

        if (changed == 0) return classBytes;
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cn.accept(cw);
        byte[] out = dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(classBytes, cw.toByteArray());
        // Stack-neutral rewrite: frames stay valid, but never ship an unprovable class.
        if (dev.bastion.verify.BytecodeVerifier.structuralError(out, entryName) != null) return classBytes;
        if (dev.bastion.verify.BytecodeVerifier.verifyClassBytes(out, entryName) != null) return classBytes;
        if (dev.bastion.verify.InvocationReferenceVerifier.verifyClassBytes(out, entryName) != null) return classBytes;
        count[0] = changed;
        return out;
    }

    private static int kindOf(int op) {
        if (op == Opcodes.INVOKESTATIC) return bastionKindStatic();
        if (op == Opcodes.INVOKEVIRTUAL) return bastionKindVirtual();
        if (op == Opcodes.INVOKEINTERFACE) return bastionKindInterface();
        return 0;
    }

    // Mirror BastionIndy.KIND_* without a compile dependency on package-private consts.
    private static int bastionKindStatic() { return 1; }
    private static int bastionKindVirtual() { return 2; }
    private static int bastionKindInterface() { return 3; }

    /** Conservative eligibility: only rewrites that the bootstrap will resolve. */
    private static boolean eligible(MethodInsnNode min) {
        if (min.name.charAt(0) == '<') return false;               // <init>/<clinit>
        if (min.owner.charAt(0) == '[') return false;              // array methods (e.g. clone)
        if (min.owner.startsWith("bastion/")) return false;        // don't indirect our own runtime
        if (min.owner.startsWith("java/lang/invoke/")) return false; // signature-polymorphic / MH internals
        // A well-formed method descriptor only.
        if (min.desc.isEmpty() || min.desc.charAt(0) != '(') return false;
        return true;
    }

    /** For virtual/interface, prepend the receiver type; static keeps its descriptor. */
    private static String indyDescriptor(int kind, String owner, String desc) {
        if (kind == bastionKindStatic()) return desc;
        Type ret = Type.getReturnType(desc);
        Type[] args = Type.getArgumentTypes(desc);
        StringBuilder sb = new StringBuilder("(L").append(owner).append(';');
        for (Type t : args) sb.append(t.getDescriptor());
        sb.append(')').append(ret.getDescriptor());
        return sb.toString();
    }

    // --- build-time encoder (must match BastionIndy.dec) ----------------------
    static String enc(String s, long key) {
        byte[] b;
        try { b = s.getBytes("UTF-8"); } catch (Exception e) { b = s.getBytes(); }
        long k = key;
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (int i = 0; i < b.length; i++) {
            k = k * 0x5851F42D4C957F2DL + 0x14057B7EF767814FL;
            int x = (b[i] ^ (byte) (k >>> 56)) & 0xFF;
            sb.append(Character.forDigit(x >>> 4, 16)).append(Character.forDigit(x & 0xF, 16));
        }
        return sb.toString();
    }

    private static byte[] patchKey(byte[] classBytes, long key) {
        ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, "bastion/BastionIndy");
        ClassNode cn = new ClassNode();
        cr.accept(cn, 0);
        if (!INDY_OWNER.equals("bastion/BastionIndy")) cn.name = INDY_OWNER;
        boolean patched = false;
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
                if (in instanceof LdcInsnNode && ((LdcInsnNode) in).cst instanceof Long
                        && ((Long) ((LdcInsnNode) in).cst).longValue() == PLACEHOLDER_KEY) {
                    ((LdcInsnNode) in).cst = Long.valueOf(key);
                    patched = true;
                }
            }
        }
        if (!patched) throw new IllegalStateException("BastionIndy key placeholder not found");
        ClassWriter cw = new ClassWriter(0);
        cn.accept(cw);
        return dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(classBytes, cw.toByteArray());
    }

    private static byte[] loadRuntime() throws Exception {
        try (InputStream in = Indirection.class.getResourceAsStream("/bastion/BastionIndy.class")) {
            if (in != null) return readAll(in);
        }
        java.nio.file.Path local = Paths.get("tools/string-protector/out", "bastion/BastionIndy.class");
        if (Files.exists(local)) return Files.readAllBytes(local);
        throw new IllegalStateException("Could not find bastion/BastionIndy.class");
    }

    private static long mix(long z) {
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    private static long parseSeed(String hex) {
        if (hex == null) return 0x9E3779B97F4A7C15L;
        try {
            String h = hex.length() > 16 ? hex.substring(0, 16) : hex;
            return Long.parseUnsignedLong(h, 16);
        } catch (Throwable t) {
            long acc = 0xCBF29CE484222325L;
            for (int i = 0; i < hex.length(); i++) { acc ^= hex.charAt(i); acc *= 0x100000001B3L; }
            return acc;
        }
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

    private Indirection() {}
}
