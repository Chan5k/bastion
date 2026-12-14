package bastion;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.security.MessageDigest;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Runtime accessor and transparent stream loader for Bastion-protected resources/assets.
 *
 * Selected resource files are AES-CBC encrypted at build time and stored as
 * `<name>.benc`. At runtime, {@code load(name)} or {@code getResourceAsStream(caller, name)}
 * locates the encrypted blob on the classpath and decrypts it on the fly.
 *
 * Zero third-party dependencies, reflection-built cipher (no static crypto signatures in constant pool).
 */
public final class BastionResources {
    private static long M0 = 0x1111111111111111L;
    private static long M1 = 0x2222222222222222L;
    private static long M2 = 0x3333333333333333L;
    private static long M3 = 0x4444444444444444L;

    private static final ConcurrentHashMap<String, byte[]> C = new ConcurrentHashMap<String, byte[]>();

    private BastionResources() {}

    /** Decrypt a protected resource by its original name, or null if absent. */
    public static byte[] load(String name) {
        if (name == null) return null;
        String clean = name.startsWith("/") ? name.substring(1) : name;
        byte[] cached = C.get(clean);
        if (cached != null) return cached;
        try {
            InputStream in = BastionResources.class.getResourceAsStream("/" + clean + ".benc");
            if (in == null) {
                in = BastionResources.class.getClassLoader().getResourceAsStream(clean + ".benc");
            }
            if (in == null) return null;
            byte[] all = readAll(in);
            byte[] iv = new byte[16];
            System.arraycopy(all, 0, iv, 0, 16);
            byte[] ct = new byte[all.length - 16];
            System.arraycopy(all, 16, ct, 0, ct.length);
            ensure();
            Object cipher = mGetInstance.invoke(null, alg());
            Object key = cKeySpec.newInstance(baseKey(), sym());
            Object ivp = cIvSpec.newInstance(iv);
            mInit.invoke(cipher, Integer.valueOf(2), key, ivp);
            byte[] pt = (byte[]) mDoFinal.invoke(cipher, ct);
            C.put(clean, pt);
            return pt;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Transparent replacement for Class.getResourceAsStream(String) and
     * ClassLoader.getResourceAsStream(String).
     */
    public static InputStream getResourceAsStream(Class<?> caller, String name) {
        if (name == null) return null;
        byte[] data = load(name);
        if (data != null) {
            return new ByteArrayInputStream(data);
        }
        if (caller != null) {
            try {
                return caller.getResourceAsStream(name);
            } catch (Throwable ignored) {}
        }
        return BastionResources.class.getResourceAsStream(name);
    }

    public static InputStream getResourceAsStream(ClassLoader cl, String name) {
        if (name == null) return null;
        byte[] data = load(name);
        if (data != null) {
            return new ByteArrayInputStream(data);
        }
        if (cl != null) {
            try {
                return cl.getResourceAsStream(name);
            } catch (Throwable ignored) {}
        }
        return BastionResources.class.getClassLoader().getResourceAsStream(name);
    }

    public static InputStream getResource(Object plugin, String name) {
        if (name == null) return null;
        byte[] data = load(name);
        if (data != null) {
            return new ByteArrayInputStream(data);
        }
        if (plugin != null) {
            try {
                return (InputStream) plugin.getClass().getMethod("getResource", String.class).invoke(plugin, name);
            } catch (Throwable ignored) {
                try {
                    return plugin.getClass().getClassLoader().getResourceAsStream(name);
                } catch (Throwable ignored2) {}
            }
        }
        return BastionResources.class.getResourceAsStream(name);
    }

    /** Used by injected JavaPlugin overrides, including calls made inside Bukkit. */
    public static InputStream openEncrypted(String name) {
        byte[] data = load(name);
        return data == null ? null : new ByteArrayInputStream(data);
    }

    private static byte[] baseKey() {
        byte[] mat = new byte[32];
        putLong(mat, 0, M0);
        putLong(mat, 8, M1);
        putLong(mat, 16, M2);
        putLong(mat, 24, M3);
        byte[] h = sha256(mat);
        byte[] k = new byte[16];
        System.arraycopy(h, 0, k, 0, 16);
        return k;
    }

    private static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance(s(new int[] { 'S', 'H', 'A', '-', '2', '5', '6' })).digest(b);
        } catch (Exception e) {
            return new byte[32];
        }
    }

    private static Class<?> cipherCls;
    private static Method mGetInstance, mInit, mDoFinal;
    private static Constructor<?> cKeySpec, cIvSpec;

    private static synchronized void ensure() throws Exception {
        if (cipherCls != null) return;
        cipherCls = Class.forName(s(new int[] {
            'j','a','v','a','x','.','c','r','y','p','t','o','.','C','i','p','h','e','r' }));
        Class<?> keySpecCls = Class.forName(s(new int[] {
            'j','a','v','a','x','.','c','r','y','p','t','o','.','s','p','e','c','.','S','e','c','r','e','t','K','e','y','S','p','e','c' }));
        Class<?> ivSpecCls = Class.forName(s(new int[] {
            'j','a','v','a','x','.','c','r','y','p','t','o','.','s','p','e','c','.','I','v','P','a','r','a','m','e','t','e','r','S','p','e','c' }));
        Class<?> keyCls = Class.forName(s(new int[] { 'j','a','v','a','.','s','e','c','u','r','i','t','y','.','K','e','y' }));
        Class<?> algCls = Class.forName(s(new int[] {
            'j','a','v','a','.','s','e','c','u','r','i','t','y','.','s','p','e','c','.','A','l','g','o','r','i','t','h','m','P','a','r','a','m','e','t','e','r','S','p','e','c' }));
        mGetInstance = cipherCls.getMethod(s(new int[] { 'g','e','t','I','n','s','t','a','n','c','e' }), String.class);
        mInit = cipherCls.getMethod(s(new int[] { 'i','n','i','t' }), int.class, keyCls, algCls);
        mDoFinal = cipherCls.getMethod(s(new int[] { 'd','o','F','i','n','a','l' }), byte[].class);
        cKeySpec = keySpecCls.getConstructor(byte[].class, String.class);
        cIvSpec = ivSpecCls.getConstructor(byte[].class);
    }

    private static String alg() {
        return new String(new char[] {
            'A', 'E', 'S', '/', 'C', 'B', 'C', '/', 'P', 'K', 'C', 'S', '5', 'P', 'a', 'd', 'd', 'i', 'n', 'g' });
    }

    private static String sym() {
        return new String(new char[] { 'A', 'E', 'S' });
    }

    private static String s(int[] c) {
        char[] a = new char[c.length];
        for (int i = 0; i < c.length; i++) a[i] = (char) c[i];
        return new String(a);
    }

    private static void putLong(byte[] b, int off, long v) {
        for (int i = 0; i < 8; i++) b[off + i] = (byte) (v >>> (8 * (7 - i)));
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }
}
