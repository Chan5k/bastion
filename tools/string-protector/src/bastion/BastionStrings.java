package bastion;

import java.lang.invoke.CallSite;
import java.lang.invoke.ConstantCallSite;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.security.MessageDigest;

/**
 * Runtime for salted, per-site AES-GCM strings. A runtime attacker can still
 * observe plaintext; no client-side encryption can prevent that.
 */
public final class BastionStrings {
    // Patched per build (distinct placeholders → per-build random longs). These
    // are numeric constants, not greppable strings.
    // Per-build key material (four longs) lives in the resource META-INF/bastion.k,
    // NOT as bytecode constants: R8 aggressively restructures numeric constants
    // (packing them into synthesized arrays), which makes a post-R8 bytecode patch
    // unreliable, whereas resource files pass through R8 untouched. KeySeal
    // XOR-couples this resource to the jar hash; unsealed builds ship it verbatim.
    private static final String KM_RESOURCE = "/META-INF/bastion.k";
    private static volatile long[] MAT;

    private BastionStrings() {}

    /**
     * Invokedynamic bootstrap for string decryption (v3). The transformer replaces
     * each encrypted-string load with an {@code invokedynamic ()String} site that
     * links here; the ciphertext and entry index are bootstrap static arguments.
     *
     * <p>Invokedynamic removes an obvious public {@code decrypt(String)} entry
     * and resolves each site once into a {@link ConstantCallSite}. This is not an
     * access-control boundary: an attacker with the JAR can inspect bootstrap
     * arguments and call or instrument the decryptor.
     *
     * @param caller      caller Lookup (supplied by the JVM)
     * @param invokedName ignored (opaque site name)
     * @param type        must be {@code ()Ljava/lang/String;}
     * @param hex         ciphertext (hex)
     * @param entry       per-string key-schedule index
     */
    public static CallSite bootstrap(MethodHandles.Lookup caller, String invokedName, MethodType type,
                                     String hex, int entry) {
        String plain = dec(entry, hex);
        return new ConstantCallSite(MethodHandles.constant(String.class, plain));
    }

    /**
     * Decrypt core. Reached from {@link #bootstrap} (one call per site, at link
     * time). After obfuscation this core has no stable name. Each entry index uses
     * a different derived key.
     */
    static String dec(int entry, String hex) {
        try {
            byte[] all = unhex(hex);
            if (all.length < 45) throw new IllegalArgumentException("truncated string payload");
            byte[] salt = new byte[16];
            byte[] nonce = new byte[12];
            System.arraycopy(all, 0, salt, 0, salt.length);
            System.arraycopy(all, salt.length, nonce, 0, nonce.length);
            byte[] ct = new byte[all.length - salt.length - nonce.length];
            System.arraycopy(all, salt.length + nonce.length, ct, 0, ct.length);
            // Use reflection with runtime-built type/method names so no
            // javax.crypto.* class or "AES..." string appears in the constant
            // pool as a static signature.
            ensure();
            Object cipher = mGetInstance.invoke(null, alg());
            Object key = cKeySpec.newInstance(entryKey(entry, salt), sym());
            Object ivp = cGcmSpec.newInstance(Integer.valueOf(128), nonce);
            mInit.invoke(cipher, Integer.valueOf(2), key, ivp);
            byte[] pt = (byte[]) mDoFinal.invoke(cipher, ct);
            return new String(pt, charset()).intern();
        } catch (Exception e) {
            throw new IllegalStateException("String payload authentication failed", e);
        }
    }

    // Cached reflection handles (resolved once). No javax.crypto.* type appears
    // in this class's constant pool; every name is assembled at runtime.
    private static Class<?> cipherCls;
    private static Method mGetInstance, mInit, mDoFinal;
    private static Constructor<?> cKeySpec, cGcmSpec;

    private static synchronized void ensure() throws Exception {
        if (cipherCls != null) return;
        cipherCls = Class.forName(s(new int[] {
            'j','a','v','a','x','.','c','r','y','p','t','o','.','C','i','p','h','e','r' }));
        Class<?> keySpecCls = Class.forName(s(new int[] {
            'j','a','v','a','x','.','c','r','y','p','t','o','.','s','p','e','c','.','S','e','c','r','e','t','K','e','y','S','p','e','c' }));
        Class<?> gcmSpecCls = Class.forName(s(new int[] {
            'j','a','v','a','x','.','c','r','y','p','t','o','.','s','p','e','c','.','G','C','M','P','a','r','a','m','e','t','e','r','S','p','e','c' }));
        Class<?> keyCls = Class.forName(s(new int[] {
            'j','a','v','a','.','s','e','c','u','r','i','t','y','.','K','e','y' }));
        Class<?> algCls = Class.forName(s(new int[] {
            'j','a','v','a','.','s','e','c','u','r','i','t','y','.','s','p','e','c','.','A','l','g','o','r','i','t','h','m','P','a','r','a','m','e','t','e','r','S','p','e','c' }));
        mGetInstance = cipherCls.getMethod(s(new int[] { 'g','e','t','I','n','s','t','a','n','c','e' }), String.class);
        mInit = cipherCls.getMethod(s(new int[] { 'i','n','i','t' }), int.class, keyCls, algCls);
        mDoFinal = cipherCls.getMethod(s(new int[] { 'd','o','F','i','n','a','l' }), byte[].class);
        cKeySpec = keySpecCls.getConstructor(byte[].class, String.class);
        cGcmSpec = gcmSpecCls.getConstructor(int.class, byte[].class);
    }

    private static String s(int[] c) {
        char[] a = new char[c.length];
        for (int i = 0; i < c.length; i++) a[i] = (char) c[i];
        return new String(a);
    }

    private static long[] material() {
        long[] m = MAT;
        if (m != null) return m;
        long[] out = new long[4];
        byte[] b = readResource(KM_RESOURCE);
        if (b == null || b.length != 32) throw new IllegalStateException("String key material is missing or corrupt");
        for (int i = 0; i < 4; i++) {
            long v = 0;
            for (int j = 0; j < 8; j++) v = (v << 8) | (b[i * 8 + j] & 0xFF);
            out[i] = v;
        }
        MAT = out;
        return out;
    }

    private static byte[] baseKey() {
        long[] m = material();
        long[] s = sealMix(); // {0,0,0,0} unless the build was sealed (tamper-coupling)
        byte[] mat = new byte[32];
        for (int i = 0; i < 4; i++) putLong(mat, i * 8, m[i] ^ s[i]);
        return sha256(mat); // 32 bytes
    }

    // --- tamper-coupling (KeySeal) --------------------------------------------
    // If the build was sealed, the key material was XOR-patched with a hash of the
    // shipped classes. Here we recompute that hash over the exact entries the seal
    // pass listed (resource META-INF/bastion.seal) and XOR it back, recovering the
    // original material only when NOTHING listed has been altered. A tampered class,
    // a removed entry, or a deleted seal list all change (or void) the hash, so the
    // key comes out wrong and decryption yields garbage — there is no branch to NOP.
    private static volatile long[] sealCache;

    private static long[] sealMix() {
        long[] c = sealCache;
        if (c != null) return c;
        long[] zero = { 0L, 0L, 0L, 0L };
        try {
            byte[] list = readResource("/META-INF/bastion.seal");
            if (list == null) { sealCache = zero; return zero; } // unsealed build
            java.io.File jar = ownJar();
            if (jar == null) { sealCache = zero; return zero; }  // cannot self-read: stay neutral
            MessageDigest md = MessageDigest.getInstance(digestName());
            java.util.zip.ZipFile zf = new java.util.zip.ZipFile(jar);
            try {
                for (String name : new String(list, charset()).split("\n")) {
                    String n = name.trim();
                    if (n.isEmpty()) continue;
                    java.util.zip.ZipEntry e = zf.getEntry(n);
                    if (e == null) { md.update((byte) 0); continue; } // missing → alters hash
                    md.update(sha256(readAll(zf.getInputStream(e))));
                }
            } finally {
                zf.close();
            }
            byte[] h = md.digest();
            long[] out = new long[4];
            for (int i = 0; i < 4; i++) {
                long v = 0;
                for (int j = 0; j < 8; j++) v = (v << 8) | (h[i * 8 + j] & 0xFF);
                out[i] = v;
            }
            sealCache = out;
            return out;
        } catch (Throwable t) {
            sealCache = zero;
            return zero;
        }
    }

    private static java.io.File ownJar() {
        try {
            java.security.CodeSource cs = BastionStrings.class.getProtectionDomain().getCodeSource();
            if (cs == null || cs.getLocation() == null) return null;
            java.io.File f = new java.io.File(cs.getLocation().toURI());
            return f.isFile() ? f : null;
        } catch (Throwable t) {
            return null;
        }
    }

    private static byte[] readResource(String path) {
        try (java.io.InputStream in = BastionStrings.class.getResourceAsStream(path)) {
            return in == null ? null : readAll(in);
        } catch (Throwable t) {
            return null;
        }
    }

    private static byte[] readAll(java.io.InputStream in) throws Exception {
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private static byte[] entryKey(int entry, byte[] salt) {
        byte[] base = baseKey();
        byte[] seed = new byte[base.length + salt.length + 4];
        if ((entry & 1) == 0) {
            System.arraycopy(base, 0, seed, 0, base.length);
            System.arraycopy(salt, 0, seed, base.length, salt.length);
        } else {
            System.arraycopy(salt, 0, seed, 0, salt.length);
            System.arraycopy(base, 0, seed, salt.length, base.length);
        }
        for (int i = 0; i < 4; i++) seed[seed.length - 4 + i] = (byte) (entry >>> (24 - 8 * i));
        byte[] h = sha256(seed);
        if ((entry & 2) != 0) h = sha256(h);
        byte[] k = new byte[16];
        System.arraycopy(h, 0, k, 0, 16);
        return k;
    }

    private static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance(digestName()).digest(b);
        } catch (Exception e) {
            throw new IllegalStateException("String key derivation failed", e);
        }
    }

    // --- mechanism strings built at runtime (no plaintext constants) ----------
    private static String alg() {
        return new String(new char[] {
            'A', 'E', 'S', '/', 'G', 'C', 'M', '/', 'N', 'o', 'P', 'a', 'd', 'd', 'i', 'n', 'g',
        });
    }

    private static String sym() {
        return new String(new char[] { 'A', 'E', 'S' });
    }

    private static String charset() {
        return new String(new char[] { 'U', 'T', 'F', '-', '8' });
    }

    private static String digestName() {
        return new String(new char[] { 'S', 'H', 'A', '-', '2', '5', '6' });
    }

    private static byte[] unhex(String s) {
        byte[] o = new byte[s.length() / 2];
        for (int i = 0; i < o.length; i++) {
            o[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return o;
    }

    private static void putLong(byte[] b, int off, long v) {
        for (int i = 0; i < 8; i++) b[off + i] = (byte) (v >>> (8 * (7 - i)));
    }
}
