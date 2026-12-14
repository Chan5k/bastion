package dev.bastion.strings;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Random;
import javax.crypto.Mac;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * String-encryption bytecode pass (ASM), v4. Runs BEFORE R8.
 *
 *   java -cp Main.jar:asm... dev.bastion.strings.Main <inputJar> <outputJar> <seedHex>
 *
 * Each protected literal gets its own salt, nonce, authenticated AES-GCM
 * ciphertext, and SHA-256-derived key. The site selects one of four key-schedule
 * shapes and resolves via invokedynamic. All key material ships in the client;
 * this resists static extraction but cannot keep runtime plaintext secret.
 */
public final class Main {
    private static String DECRYPTOR = System.getProperty("bastion.strings.class", "bastion/BastionStrings").replace('.', '/');
    private static String DECRYPTOR_CLASSFILE = DECRYPTOR + ".class";

    /**
     * Resolved per-build key-material resource path (no leading slash; the jar entry
     * name). Set from {@link ResourceNames#keyResource} — vendor-neutral, seed-derived.
     */
    private static String MATERIAL_RESOURCE = "META-INF/bastion.k";

    /** Number of independently shaped, per-site key schedules. */
    private static final int SCHEDULES = 4;

    /** Bootstrap descriptor for the string-decrypt invokedynamic sites. */
    private static final String STRING_BSM_DESC =
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
            + "Ljava/lang/String;I)Ljava/lang/invoke/CallSite;";

    private static Random RNG = new SecureRandom();
    private static final int[] SCHEDULE_BAG = { 0, 1, 2, 3 };
    private static int scheduleCursor = SCHEDULES;

    private static byte[] baseKey;      // 32 bytes, = SHA-256(material)

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: Main <inputJar> <outputJar> <seedHex> [decryptorClassPath]");
            System.exit(2);
        }
        String inJar = args[0];
        String outJar = args[1];
        String seedArg = args[2];
        // A build seed is an obfuscation input, never a secret. Couple the
        // deterministic stream to the entire pre-string-pass jar so reusing a
        // seed with different input cannot reuse an AES-GCM key/nonce sequence.
        RNG = new DeterministicRng(inputSeed(inJar, seedArg));
        for (int i = 0; i < SCHEDULES; i++) SCHEDULE_BAG[i] = i;
        scheduleCursor = SCHEDULES;

        // Decryptor class name: -Dbastion.strings.class (worker) > seed-derived
        // vendor-neutral default > legacy. So the plain CLI never ships
        // "bastion/BastionStrings" either.
        DECRYPTOR = ResourceNames.stringsClass(seedArg);
        DECRYPTOR_CLASSFILE = DECRYPTOR + ".class";

        // FINGERPRINT MINIMIZATION (PHASE 20): resolve vendor-neutral, seed-derived
        // resource paths for the key material (and seal). Defaults derive from the
        // seed so even the plain CLI never ships a "bastion.k"; the worker overrides
        // with its rt_<seed> scheme via -Dbastion.strings.key_resource for a single
        // coherent runtime namespace. The decryptor's compiled-in path constants are
        // rewritten to match below, so the literal "bastion" appears nowhere.
        String keyResource  = ResourceNames.keyResource(seedArg);   // no leading slash (jar entry)
        String sealResource = ResourceNames.sealResource(seedArg);  // no leading slash
        MATERIAL_RESOURCE = keyResource;

        // Per-build key material: four random longs → 32 bytes → SHA-256 = base key.
        long[] material = new long[4];
        for (int i = 0; i < 4; i++) material[i] = RNG.nextLong();
        baseKey = sha256(materialBytes(material));

        byte[] decryptorRaw = args.length >= 4
                ? Files.readAllBytes(Paths.get(args[3]))
                : loadDecryptorResource();
        if (DECRYPTOR != null && !DECRYPTOR.equals("bastion/BastionStrings")) {
            decryptorRaw = dev.bastion.compat.BytecodeCompatibilityManager.remapClass(decryptorRaw, "bastion/BastionStrings", DECRYPTOR);
        }
        // Rewrite the decryptor's compiled-in resource-path constants to the resolved,
        // vendor-neutral names, so the runtime reads the same paths we write below and
        // the strings "/META-INF/bastion.k" / ".seal" never appear inside the class.
        java.util.Map<String, String> pathRepl = new java.util.HashMap<String, String>();
        pathRepl.put(ResourceNames.ORIG_KEY, "/" + keyResource);
        pathRepl.put(ResourceNames.ORIG_SEAL, "/" + sealResource);
        decryptorRaw = rewriteStringConstants(decryptorRaw, pathRepl);
        byte[] decryptorBytes = buildDecryptor(decryptorRaw);

        int transformedStrings = 0;
        int transformedClasses = 0;

        try (ZipFile zip = new ZipFile(inJar);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(outJar)))) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry e = entries.nextElement();
                if (e.isDirectory()) continue;
                byte[] data = readAll(zip.getInputStream(e));
                String name = e.getName();
                if (name.endsWith(".class") && !name.equals(DECRYPTOR_CLASSFILE)) {
                    int[] count = new int[1];
                    byte[] transformed = transformClass(name, data, count);
                    if (count[0] > 0) transformedClasses++;
                    transformedStrings += count[0];
                    writeEntry(out, name, transformed);
                } else if (!name.equals(DECRYPTOR_CLASSFILE)) {
                    writeEntry(out, name, data);
                }
            }
            writeEntry(out, DECRYPTOR_CLASSFILE, decryptorBytes);
            // Per-build key material as a resource (see BastionStrings.KM_RESOURCE):
            // stored here rather than as bytecode constants so R8 cannot restructure
            // it, and so the final KeySeal pass can XOR-couple it to the jar hash by
            // rewriting a resource (reliable) instead of patching post-R8 bytecode.
            writeEntry(out, MATERIAL_RESOURCE, materialBytes(material));
        }

        System.out.println("string-protector: encrypted " + transformedStrings
                + " string(s) across " + transformedClasses + " class(es), " + SCHEDULES + " key schedules");
    }

    /** Replace exact String LDC operands and String field ConstantValues per {@code repl}. */
    private static byte[] rewriteStringConstants(byte[] classBytes, java.util.Map<String, String> repl) {
        ClassReader cr = new ClassReader(classBytes);
        ClassNode cn = new ClassNode();
        cr.accept(cn, 0);
        for (MethodNode m : cn.methods) {
            if (m.instructions == null) continue;
            for (AbstractInsnNode in = m.instructions.getFirst(); in != null; in = in.getNext()) {
                if (in instanceof LdcInsnNode) {
                    LdcInsnNode l = (LdcInsnNode) in;
                    if (l.cst instanceof String && repl.containsKey(l.cst)) l.cst = repl.get((String) l.cst);
                }
            }
        }
        if (cn.fields != null) {
            for (FieldNode f : cn.fields) {
                if (f.value instanceof String && repl.containsKey(f.value)) f.value = repl.get((String) f.value);
            }
        }
        ClassWriter cw = new ClassWriter(0);
        cn.accept(cw);
        return cw.toByteArray();
    }

    // --- class transformation -------------------------------------------------
    private static byte[] transformClass(String entryName, byte[] classBytes, int[] count) {
        ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, entryName);
        ClassNode cn = new ClassNode();
        cr.accept(cn, 0);

        // Decryption is emitted as invokedynamic (Java 7+/major>=51). Bukkit/Paper
        // plugins are always v52+; on the rare pre-7 class, leave strings untouched
        // rather than emit an unsupported/inaccessible decrypt path.
        if ((cn.version & 0xFFFF) < 51) return classBytes;

        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; ) {
                AbstractInsnNode next = insn.getNext();
                if (insn instanceof LdcInsnNode) {
                    LdcInsnNode ldc = (LdcInsnNode) insn;
                    if (ldc.cst instanceof String && shouldEncrypt((String) ldc.cst)) {
                        mn.instructions.insertBefore(insn, decryptCall((String) ldc.cst));
                        mn.instructions.remove(insn);
                        count[0]++;
                    }
                }
                insn = next;
            }
        }

        // Strip plaintext ConstantValue attributes (see v1 rationale).
        boolean isInterfaceOrAnnotation =
                (cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION)) != 0;
        InsnList clinitPrelude = new InsnList();
        if (!isInterfaceOrAnnotation) {
            for (FieldNode fn : cn.fields) {
                if (!(fn.value instanceof String) || !shouldEncrypt((String) fn.value)) continue;
                boolean isStatic = (fn.access & Opcodes.ACC_STATIC) != 0;
                String plain = (String) fn.value;
                fn.value = null;
                if (isStatic) {
                    clinitPrelude.add(decryptCall(plain));
                    clinitPrelude.add(new org.objectweb.asm.tree.FieldInsnNode(
                            Opcodes.PUTSTATIC, cn.name, fn.name, fn.desc));
                }
                count[0]++;
            }
        }
        if (clinitPrelude.size() > 0) {
            MethodNode clinit = findOrCreateClinit(cn);
            clinit.instructions.insert(clinitPrelude);
        }

        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cn.accept(cw);
        return dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(classBytes, cw.toByteArray());
    }

    /**
     * INVOKEDYNAMIC ()String linked by {@code DECRYPTOR.bootstrap}; the ciphertext
     * and key-schedule index ride as bootstrap static arguments. Net stack effect
     * (push one String) is identical to the LDC it replaces, so no frames change.
     * There is no public {@code eXX(String)} entry method to call in bulk.
     */
    private static InsnList decryptCall(String plain) {
        if (scheduleCursor == SCHEDULES) {
            for (int i = SCHEDULES - 1; i > 0; i--) {
                int j = RNG.nextInt(i + 1);
                int swap = SCHEDULE_BAG[i];
                SCHEDULE_BAG[i] = SCHEDULE_BAG[j];
                SCHEDULE_BAG[j] = swap;
            }
            scheduleCursor = 0;
        }
        int entry = (RNG.nextInt() & ~3) | SCHEDULE_BAG[scheduleCursor++];
        String hex = encrypt(plain, entry);
        InsnList list = new InsnList();
        Handle bsm = new Handle(Opcodes.H_INVOKESTATIC, DECRYPTOR, "bootstrap", STRING_BSM_DESC, false);
        list.add(new InvokeDynamicInsnNode("s", "()Ljava/lang/String;", bsm, hex, Integer.valueOf(entry)));
        return list;
    }

    private static boolean shouldEncrypt(String s) {
        return s.length() > 0;
    }

    private static MethodNode findOrCreateClinit(ClassNode cn) {
        for (MethodNode mn : cn.methods) if (mn.name.equals("<clinit>")) return mn;
        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.instructions.add(new InsnNode(Opcodes.RETURN));
        cn.methods.add(clinit);
        return clinit;
    }

    // --- crypto (must match bastion.BastionStrings) ---------------------------
    private static byte[] entryKey(int entry, byte[] salt) {
        byte[] seed = new byte[baseKey.length + salt.length + 4];
        if ((entry & 1) == 0) {
            System.arraycopy(baseKey, 0, seed, 0, baseKey.length);
            System.arraycopy(salt, 0, seed, baseKey.length, salt.length);
        } else {
            System.arraycopy(salt, 0, seed, 0, salt.length);
            System.arraycopy(baseKey, 0, seed, salt.length, baseKey.length);
        }
        for (int i = 0; i < 4; i++) seed[seed.length - 4 + i] = (byte) (entry >>> (24 - 8 * i));
        byte[] h = sha256(seed);
        if ((entry & 2) != 0) h = sha256(h);
        byte[] k = new byte[16];
        System.arraycopy(h, 0, k, 0, 16);
        return k;
    }

    private static String encrypt(String plain, int entry) {
        try {
            byte[] salt = new byte[16];
            byte[] nonce = new byte[12];
            RNG.nextBytes(salt);
            RNG.nextBytes(nonce);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(entryKey(entry, salt), "AES"), new GCMParameterSpec(128, nonce));
            byte[] ct = c.doFinal(plain.getBytes("UTF-8"));
            byte[] all = new byte[salt.length + nonce.length + ct.length];
            System.arraycopy(salt, 0, all, 0, salt.length);
            System.arraycopy(nonce, 0, all, salt.length, nonce.length);
            System.arraycopy(ct, 0, all, salt.length + nonce.length, ct.length);
            return toHex(all);
        } catch (Exception e) {
            throw new RuntimeException("encrypt failed", e);
        }
    }

    private static byte[] materialBytes(long[] m) {
        byte[] b = new byte[32];
        for (int i = 0; i < 4; i++) {
            long v = m[i];
            for (int j = 0; j < 8; j++) b[i * 8 + j] = (byte) (v >>> (8 * (7 - j)));
        }
        return b;
    }

    private static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static byte[] inputSeed(String path, String seed) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(seed.getBytes("UTF-8"));
        try (InputStream in = Files.newInputStream(Paths.get(path))) {
            byte[] chunk = new byte[8192];
            int n;
            while ((n = in.read(chunk)) != -1) digest.update(chunk, 0, n);
        }
        return digest.digest();
    }

    /** HMAC-SHA256 counter stream; retains the full 256-bit build/input seed. */
    private static final class DeterministicRng extends Random {
        private final Mac mac;
        private long counter;
        private byte[] block = new byte[0];
        private int position;

        DeterministicRng(byte[] seed) throws Exception {
            mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(seed, "HmacSHA256"));
        }

        @Override
        protected synchronized int next(int bits) {
            int value = 0;
            for (int i = 0; i < 4; i++) {
                if (position == block.length) {
                    byte[] input = new byte[8];
                    long c = counter++;
                    for (int j = 7; j >= 0; j--) { input[j] = (byte) c; c >>>= 8; }
                    block = mac.doFinal(input);
                    position = 0;
                }
                value = (value << 8) | (block[position++] & 0xff);
            }
            return value >>> (32 - bits);
        }
    }

    /**
     * Build the injected decryptor. The per-build key material is NOT embedded as
     * bytecode constants: it ships in the resource {@code MATERIAL_RESOURCE}
     * so R8 cannot restructure it and KeySeal can XOR-couple it reliably. It also
     * synthesizes no public {@code eXX} entry methods — decryption is reached only
     * through {@code DECRYPTOR.bootstrap} (invokedynamic).
     */
    private static byte[] buildDecryptor(byte[] classBytes) {
        ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, "bastion/BastionStrings");
        ClassNode cn = new ClassNode();
        cr.accept(cn, 0);

        if (DECRYPTOR != null && !DECRYPTOR.equals("bastion/BastionStrings")) {
            cn.name = DECRYPTOR;
        }

        ClassWriter cw = new ClassWriter(0);
        cn.accept(cw);
        return dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(classBytes, cw.toByteArray());
    }

    // --- helpers --------------------------------------------------------------
    private static byte[] loadDecryptorResource() throws Exception {
        try (InputStream in = Main.class.getResourceAsStream("/bastion/BastionStrings.class")) {
            if (in == null) throw new IllegalStateException("BastionStrings.class not on classpath; pass its path as arg 4");
            return readAll(in);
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
        ZipEntry entry = new ZipEntry(name);
        entry.setTime(0L);
        out.putNextEntry(entry);
        out.write(data);
        out.closeEntry();
    }

    private static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x & 0xFF));
        return sb.toString();
    }
}
