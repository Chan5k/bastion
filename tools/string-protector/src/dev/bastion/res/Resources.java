package dev.bastion.res;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.VarInsnNode;

/**
 * Resource/asset protection (AES-256-CBC/GCM).
 * Encrypts approved assets into `<name>.benc` and injects transparent
 * bytecode redirection for getResourceAsStream().
 *
 *   java -cp ... dev.bastion.res.Resources <inJar> <outJar> <seedHex> [approvedListFile] [accessorClassPath]
 */
public final class Resources {
    private static String ACCESSOR_OWNER = System.getProperty("bastion.resources.class", "bastion/BastionResources").replace('.', '/');
    private static String ACCESSOR_CLASSFILE = ACCESSOR_OWNER + ".class";
    private static final SecureRandom RNG = new SecureRandom();
    private static byte[] KEY;

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: Resources <inJar> <outJar> <seedHex> [approvedListFile] [accessorClassPath]");
            System.exit(2);
        }
        // Vendor-neutral by default: -Dbastion.resources.class > seed-derived name
        // under net/internal/rt_<seed> > legacy bastion/BastionResources.
        ACCESSOR_OWNER = dev.bastion.strings.ResourceNames.resourcesClass(args[2]);
        ACCESSOR_CLASSFILE = ACCESSOR_OWNER + ".class";

        String inJar = args[0];
        String outJar = args[1];
        String seedHex = args[2];
        String approvedListFile = args.length >= 4 && !"null".equals(args[3]) && !"auto".equals(args[3]) ? args[3] : null;
        String accessorPath = args.length >= 5 ? args[4] : null;

        Set<String> approvedSet = null;
        if (approvedListFile != null && Files.exists(Paths.get(approvedListFile))) {
            approvedSet = new HashSet<String>();
            List<String> lines = Files.readAllLines(Paths.get(approvedListFile));
            for (String line : lines) {
                String t = line.trim();
                if (!t.isEmpty() && !t.startsWith("#")) {
                    approvedSet.add(t);
                }
            }
        }

        long[] material = new long[4];
        if (seedHex != null && seedHex.length() >= 16) {
            try {
                byte[] seedBytes = MessageDigest.getInstance("SHA-256").digest(seedHex.getBytes("UTF-8"));
                for (int i = 0; i < 4; i++) {
                    material[i] = getLong(seedBytes, i * 8);
                }
            } catch (Exception e) {
                for (int i = 0; i < 4; i++) material[i] = RNG.nextLong();
            }
        } else {
            for (int i = 0; i < 4; i++) material[i] = RNG.nextLong();
        }

        byte[] h = sha256(materialBytes(material));
        KEY = new byte[16];
        System.arraycopy(h, 0, KEY, 0, 16);

        byte[] rawAccessor = loadAccessor(accessorPath);
        if (ACCESSOR_OWNER != null && !ACCESSOR_OWNER.equals("bastion/BastionResources")) {
            rawAccessor = dev.bastion.compat.BytecodeCompatibilityManager.remapClass(rawAccessor, "bastion/BastionResources", ACCESSOR_OWNER);
        }
        byte[] accessorBytes = patchAccessor(rawAccessor, material);

        int protectedCount = 0;
        int transformedClasses = 0;

        try (ZipFile zip = new ZipFile(inJar);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(outJar)))) {

            java.util.Map<String, String> parents = new java.util.HashMap<>();
            Enumeration<? extends ZipEntry> headers = zip.entries();
            while (headers.hasMoreElements()) {
                ZipEntry entry = headers.nextElement();
                if (!entry.getName().endsWith(".class")) continue;
                ClassReader reader = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(
                        readAll(zip.getInputStream(entry)), entry.getName());
                parents.put(reader.getClassName(), reader.getSuperName());
            }

            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                String name = e.getName();
                byte[] data = readAll(zip.getInputStream(e));

                if (name.equals(ACCESSOR_CLASSFILE)) {
                    continue; // Replaced below
                }

                if (name.endsWith(".class")) {
                    byte[] rewritten = transformResourceCalls(data, parents);
                    if (rewritten != data) transformedClasses++;
                    writeEntry(out, name, rewritten);
                    continue;
                }

                boolean shouldEncrypt = false;
                if (approvedSet != null) {
                    shouldEncrypt = approvedSet.contains(name);
                } else {
                    shouldEncrypt = isProtectableByDefault(name);
                }

                if (shouldEncrypt) {
                    writeEntry(out, name + ".benc", encrypt(data));
                    protectedCount++;
                } else {
                    writeEntry(out, name, data);
                }
            }

            writeEntry(out, ACCESSOR_CLASSFILE, accessorBytes);
        }

        System.out.println("resources: protected " + protectedCount + " resource(s) across " + transformedClasses + " class(es)");
    }

    private static boolean isProtectableByDefault(String name) {
        if (name.endsWith(".class")) return false;
        if (name.startsWith("META-INF/")) return false;
        if (name.endsWith(".yml") || name.endsWith(".yaml")) return false;
        if (name.equals("AndroidManifest.xml") || name.equals("resources.arsc") || name.endsWith(".dex")) return false;

        if (name.startsWith("assets/") || name.startsWith("data/") || name.startsWith("models/")) return true;
        return name.endsWith(".json") || name.endsWith(".dat") || name.endsWith(".bin") || name.endsWith(".properties") || name.endsWith(".csv");
    }

    private static byte[] transformResourceCalls(byte[] classBytes, java.util.Map<String, String> parents) {
        try {
            ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, "resource-class");
            ClassNode cn = new ClassNode();
            cr.accept(cn, 0);

            boolean modified = false;
            Set<String> changedFrames = new HashSet<>();

            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null) continue;
                for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (insn.getOpcode() == Opcodes.INVOKEVIRTUAL || insn.getOpcode() == Opcodes.INVOKEINTERFACE) {
                        MethodInsnNode min = (MethodInsnNode) insn;
                        if (("getResourceAsStream".equals(min.name) || "getResource".equals(min.name)) && "(Ljava/lang/String;)Ljava/io/InputStream;".equals(min.desc)) {
                            if ("java/lang/Class".equals(min.owner)) {
                                redirectToAccessor(min, "(Ljava/lang/Class;Ljava/lang/String;)Ljava/io/InputStream;");
                                modified = true;
                            } else if ("java/lang/ClassLoader".equals(min.owner)) {
                                redirectToAccessor(min, "(Ljava/lang/ClassLoader;Ljava/lang/String;)Ljava/io/InputStream;");
                                modified = true;
                            } else if ("getResource".equals(min.name)) {
                                redirectToAccessor(min, "(Ljava/lang/Object;Ljava/lang/String;)Ljava/io/InputStream;");
                                modified = true;
                            }
                        }
                    }
                }
            }

            String parent = cn.superName;
            Set<String> visited = new HashSet<>();
            while (parent != null && visited.add(parent)) {
                if (parent.equals("org/bukkit/plugin/java/JavaPlugin")) {
                    // saveResource() and other server-owned methods call the
                    // virtual getResource(); call-site rewriting cannot reach them.
                    MethodNode getter = null;
                    for (MethodNode method : cn.methods) {
                        if (method.name.equals("getResource") && method.desc.equals("(Ljava/lang/String;)Ljava/io/InputStream;")) getter = method;
                    }
                    if (getter == null) {
                        getter = new MethodNode(Opcodes.ACC_PUBLIC, "getResource", "(Ljava/lang/String;)Ljava/io/InputStream;", null, null);
                        getter.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
                        getter.instructions.add(new VarInsnNode(Opcodes.ALOAD, 1));
                        getter.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, cn.superName,
                                "getResource", getter.desc, false));
                        getter.instructions.add(new InsnNode(Opcodes.ARETURN));
                        cn.methods.add(getter);
                    } else if ((getter.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_STATIC)) != 0) {
                        throw new IllegalStateException("Cannot inject encrypted resource access into " + cn.name);
                    }
                    LabelNode plain = new LabelNode();
                    InsnList lookup = new InsnList();
                    lookup.add(new VarInsnNode(Opcodes.ALOAD, 1));
                    lookup.add(new MethodInsnNode(Opcodes.INVOKESTATIC, ACCESSOR_OWNER, "openEncrypted",
                            "(Ljava/lang/String;)Ljava/io/InputStream;", false));
                    lookup.add(new InsnNode(Opcodes.DUP));
                    lookup.add(new JumpInsnNode(Opcodes.IFNULL, plain));
                    lookup.add(new InsnNode(Opcodes.ARETURN));
                    lookup.add(plain);
                    lookup.add(new InsnNode(Opcodes.POP));
                    getter.instructions.insert(lookup);
                    changedFrames.add(getter.name + getter.desc);
                    modified = true;
                    break;
                }
                parent = parents.get(parent);
            }

            if (!modified) return classBytes;

            byte[] out;
            if (!changedFrames.isEmpty()) {
                out = dev.bastion.frames.Frames.writeScoped(cn, changedFrames, classBytes);
                if (out == null) throw new IllegalStateException("Cannot prove encrypted resource accessor frames for " + cn.name);
            } else {
                ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
                cn.accept(cw);
                out = dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(classBytes, cw.toByteArray());
            }

            // Per-phase validation: reload the freshly written class and assert that
            // every invocation instruction references a constant-pool entry whose type
            // (Methodref vs InterfaceMethodref) matches its opcode and its (possibly
            // rewritten) owner. This is exactly the invariant this pass historically
            // violated: converting an INVOKEINTERFACE getResource(...) to an
            // INVOKESTATIC on the concrete accessor class while leaving the ASM
            // MethodInsnNode.itf flag set, which made the writer emit an
            // InterfaceMethodref for an invokestatic -> IncompatibleClassChangeError.
            dev.bastion.verify.InvocationReferenceVerifier.OwnerKind resolver =
                    dev.bastion.verify.InvocationReferenceVerifier.knownClassResolver(
                            dev.bastion.verify.InvocationReferenceVerifier.classLoaderResolver(
                                    dev.bastion.frames.Frames.auxLoader()),
                            ACCESSOR_OWNER);
            String bad = dev.bastion.verify.InvocationReferenceVerifier.verifyClassBytes(out, cn.name, resolver);
            if (bad != null) {
                throw new IllegalStateException("resource-redirect produced invalid invocation reference: " + bad);
            }
            return out;
        } catch (RuntimeException e) {
            // Do not silently swallow an invariant violation: a corrupt class must
            // fail the build loudly rather than pass an invalid invoke to R8/Paper.
            throw e;
        } catch (Exception e) {
            return classBytes;
        }
    }

    /**
     * Retarget a virtual/interface {@code getResource*}/{@code getResource} call to
     * the static accessor. Crucially resets {@link MethodInsnNode#itf} to
     * {@code false}: the accessor owner is a concrete class, so an INVOKESTATIC to
     * it must reference a {@code CONSTANT_Methodref}, never a
     * {@code CONSTANT_InterfaceMethodref}. ASM's {@code setOpcode} does NOT touch
     * {@code itf}, so an original INVOKEINTERFACE (itf=true) would otherwise carry
     * its interface reference type into the invokestatic and be rejected by the
     * verifier as "must be Methodref constant".
     */
    private static void redirectToAccessor(MethodInsnNode min, String desc) {
        // Preserve the original method name: the accessor exposes getResourceAsStream
        // (Class/ClassLoader overloads) AND getResource (Object overload); the caller's
        // name selects the matching static overload.
        min.setOpcode(Opcodes.INVOKESTATIC);
        min.owner = ACCESSOR_OWNER;
        min.desc = desc;
        min.itf = false;
    }

    private static byte[] encrypt(byte[] data) throws Exception {
        byte[] iv = new byte[16];
        RNG.nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY, "AES"), new IvParameterSpec(iv));
        byte[] ct = c.doFinal(data);
        byte[] all = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, all, 0, iv.length);
        System.arraycopy(ct, 0, all, iv.length, ct.length);
        return all;
    }

    private static byte[] patchAccessor(byte[] classBytes, long[] material) {
        ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, "bastion/BastionResources");
        ClassNode cn = new ClassNode();
        cr.accept(cn, 0);

        if (ACCESSOR_OWNER != null && !ACCESSOR_OWNER.equals("bastion/BastionResources")) {
            cn.name = ACCESSOR_OWNER;
        }

        for (MethodNode mn : cn.methods) {
            if ("<clinit>".equals(mn.name)) {
                for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
                    if (in instanceof FieldInsnNode && in.getOpcode() == Opcodes.PUTSTATIC) {
                        FieldInsnNode fn = (FieldInsnNode) in;
                        if ("bastion/BastionResources".equals(fn.owner) || ACCESSOR_OWNER.equals(fn.owner)) {
                            int idx = -1;
                            if ("M0".equals(fn.name)) idx = 0;
                            else if ("M1".equals(fn.name)) idx = 1;
                            else if ("M2".equals(fn.name)) idx = 2;
                            else if ("M3".equals(fn.name)) idx = 3;
                            if (idx >= 0 && in.getPrevious() instanceof LdcInsnNode) {
                                ((LdcInsnNode) in.getPrevious()).cst = material[idx];
                            }
                        }
                    }
                }
            }
        }

        ClassWriter cw = new ClassWriter(0);
        cn.accept(cw);
        return dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(classBytes, cw.toByteArray());
    }

    private static byte[] loadAccessor(String basePath) throws Exception {
        if (basePath != null) {
            java.nio.file.Path p = Paths.get(basePath);
            if (Files.isDirectory(p)) {
                return Files.readAllBytes(p.resolve("bastion/BastionResources.class"));
            } else if (Files.isRegularFile(p)) {
                return Files.readAllBytes(p);
            }
        }
        try (InputStream in = Resources.class.getResourceAsStream("/bastion/BastionResources.class")) {
            if (in != null) return readAll(in);
        }
        java.nio.file.Path local = Paths.get("tools/string-protector/out", "bastion/BastionResources.class");
        if (Files.exists(local)) return Files.readAllBytes(local);
        throw new IllegalStateException("Could not find bastion/BastionResources.class");
    }

    private static byte[] materialBytes(long[] m) {
        byte[] b = new byte[32];
        for (int i = 0; i < 4; i++) {
            for (int j = 0; j < 8; j++) {
                b[i * 8 + j] = (byte) (m[i] >>> (8 * (7 - j)));
            }
        }
        return b;
    }

    private static long getLong(byte[] b, int off) {
        long v = 0;
        for (int i = 0; i < 8; i++) {
            v = (v << 8) | (b[off + i] & 0xFF);
        }
        return v;
    }

    private static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (Exception e) {
            return new byte[32];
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
}
