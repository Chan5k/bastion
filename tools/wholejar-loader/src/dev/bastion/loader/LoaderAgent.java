package dev.bastion.loader;

import java.io.File;
import java.io.InputStream;
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.ProtectionDomain;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.Enumeration;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Restores Bastion class payloads directly in the JVM's class definition path. */
public final class LoaderAgent {
    private static final String ROOT = "META-INF/bastion/wholejar/";
    private static volatile byte[] sessionKey;

    private LoaderAgent() {}

    public static void agentmain(String jarPath, Instrumentation instrumentation) {
        // A class already defined from an encrypted stub cannot be replaced by
        // installing a transformer later. Fail during plugin startup instead
        // of allowing a delayed NoSuchMethodError in gameplay.
        if (jarPath != null && !jarPath.isEmpty()) {
            try {
                File plugin = new File(jarPath).getCanonicalFile();
                try (JarFile jar = new JarFile(plugin)) {
                    for (Class<?> loaded : instrumentation.getAllLoadedClasses()) {
                        ProtectionDomain domain = loaded.getProtectionDomain();
                        if (domain == null || domain.getCodeSource() == null) continue;
                        URL source = domain.getCodeSource().getLocation();
                        if (!"file".equals(source.getProtocol())
                                || !source.getPath().endsWith(plugin.getName())
                                || !plugin.equals(new File(source.toURI()).getCanonicalFile())) continue;
                        String name = loaded.getName().replace('.', '/');
                        if (jar.getJarEntry(payloadPath(name)) != null) {
                            throw new IllegalStateException("Encrypted class loaded before Bastion bootstrap: " + name);
                        }
                    }
                }
            } catch (Exception failure) {
                throw new IllegalStateException("Bastion cannot audit early-loaded plugin classes", failure);
            }
        }
        premain(jarPath, instrumentation);
    }

    public static void premain(String ignored, Instrumentation instrumentation) {
        instrumentation.addTransformer(new ClassFileTransformer() {
            @Override
            public byte[] transform(ClassLoader loader, String name, Class<?> redef,
                    ProtectionDomain domain, byte[] stub) {
                if (name == null || redef != null || domain == null || domain.getCodeSource() == null) return null;
                try {
                    URL url = domain.getCodeSource().getLocation();
                    if (!"file".equals(url.getProtocol())) return null;
                    File file = new File(url.toURI());
                    if (!file.isFile() || !file.getName().endsWith(".jar")) return null;
                    try (JarFile jar = new JarFile(file)) {
                        JarEntry payload = jar.getJarEntry(payloadPath(name));
                        if (payload == null) return null;
                        byte[] key = resolveKey(jar);
                        byte[] encrypted = read(jar, payload);
                        if (key.length != 32 || encrypted.length < 29) {
                            throw new IllegalStateException("Bastion payload is invalid");
                        }
                        byte[] nonce = Arrays.copyOfRange(encrypted, 0, 12);
                        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                                new GCMParameterSpec(128, nonce));
                        cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
                        byte[] plain = cipher.doFinal(encrypted, 12, encrypted.length - 12);
                        if (plain.length < 8 || plain[0] != (byte) 0xca || plain[1] != (byte) 0xfe
                                || plain[2] != (byte) 0xba || plain[3] != (byte) 0xbe) {
                            throw new IllegalStateException("Bastion decrypted class is invalid");
                        }
                        return convertPluginClass(loader, name, plain);
                    }
                } catch (Exception failure) {
                    throw new IllegalStateException("Bastion cannot restore " + name, failure);
                }
            }
        });
    }

    /** Bukkit's conversion normally runs before defineClass, on the encrypted stub. */
    private static byte[] convertPluginClass(ClassLoader loader, String name, byte[] plain)
            throws Exception {
        if (loader == null || !loader.getClass().getName()
                .equals("org.bukkit.plugin.java.PluginClassLoader")) return plain;
        // Use the descriptor owned by the actual defining loader, including its
        // api-version. The plugin instance is not available during early loading.
        java.lang.reflect.Field field = loader.getClass().getDeclaredField("description");
        field.setAccessible(true);
        Object description = field.get(loader);
        Class<?> bukkit = Class.forName("org.bukkit.Bukkit", false, loader);
        Class<?> descriptionType = Class.forName("org.bukkit.plugin.PluginDescriptionFile", false, loader);
        Class<?> unsafeType = Class.forName("org.bukkit.UnsafeValues", false, loader);
        Object unsafe = bukkit.getMethod("getUnsafe").invoke(null);
        byte[] converted = (byte[]) unsafeType.getMethod("processClass", descriptionType,
                String.class, byte[].class).invoke(unsafe, description, name.replace('/', '.'), plain);
        if (converted == null || converted.length < 8) {
            throw new IllegalStateException("Invalid class conversion result");
        }
        return converted;
    }

    private static byte[] read(JarFile jar, JarEntry entry) throws Exception {
        try (InputStream in = jar.getInputStream(entry)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
            return out.toByteArray();
        }
    }

    private static synchronized byte[] resolveKey(JarFile jar) throws Exception {
        if (sessionKey != null) return sessionKey;
        String endpoint = "__REMOTE_URL__";
        if (!endpoint.isEmpty()) {
            sessionKey = fetchRemoteKey(endpoint, "__REMOTE_TOKEN__");
            return sessionKey;
        }
        JarEntry keyEntry = jar.getJarEntry(ROOT + "k");
        if (keyEntry == null) throw new IllegalStateException("Bastion loader key missing");
        byte[] key = read(jar, keyEntry);
        byte[] mask = Base64.getDecoder().decode("__PACK_KEY_MASK__");
        if (key.length != 32 || mask.length != key.length) {
            throw new IllegalStateException("Bastion loader mask is invalid");
        }
        for (int i = 0; i < key.length; i++) key[i] ^= mask[i];
        sessionKey = key;
        return key;
    }

    private static byte[] fetchRemoteKey(String baseUrl, String token) throws Exception {
        String fingerprint = serverFingerprint();
        long timestamp = System.currentTimeMillis() / 1000L;
        int dot = token.indexOf('.');
        if (dot < 0) throw new IllegalStateException("Invalid loader entitlement");
        byte[] proofKey = Base64.getUrlDecoder().decode(token.substring(dot + 1));
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(proofKey, "HmacSHA256"));
        byte[] proof = mac.doFinal((timestamp + "\nloader-key\n" + fingerprint + "\n")
                .getBytes(StandardCharsets.UTF_8));
        String signature = Base64.getUrlEncoder().withoutPadding().encodeToString(proof);
        URL url = new URL(baseUrl.replaceAll("/+$", "") + "/v1/license/loader-key");
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        try {
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setConnectTimeout(8000);
            conn.setReadTimeout(8000);
            conn.setDoOutput(true);
            String domain = "";
            try { domain = InetAddress.getLocalHost().getHostName(); } catch (Exception ignored) {}
            String body = "{\"token\":\"" + token + "\",\"serverFingerprint\":\""
                    + fingerprint + "\",\"domain\":\"" + jsonEscape(domain)
                    + "\",\"timestamp\":" + timestamp + ",\"requestSignature\":\""
                    + signature + "\"}";
            try (OutputStream out = conn.getOutputStream()) {
                out.write(body.getBytes(StandardCharsets.UTF_8));
            }
            if (conn.getResponseCode() != 200) {
                throw new IllegalStateException("Loader authorization failed (HTTP "
                        + conn.getResponseCode() + ")");
            }
            byte[] key;
            try (InputStream in = conn.getInputStream()) {
                ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                byte[] block = new byte[64];
                int n;
                while ((n = in.read(block)) != -1) {
                    bytes.write(block, 0, n);
                    if (bytes.size() > 32) throw new IllegalStateException("Invalid loader key response");
                }
                key = bytes.toByteArray();
            }
            if (key.length != 32) throw new IllegalStateException("Invalid loader key response");
            return key;
        } finally {
            conn.disconnect();
        }
    }

    private static String serverFingerprint() {
        try {
            StringBuilder data = new StringBuilder();
            data.append(System.getProperty("os.name", "")).append('|');
            data.append(System.getProperty("os.arch", "")).append('|');
            data.append(Runtime.getRuntime().availableProcessors()).append('|');
            Enumeration<NetworkInterface> nics = NetworkInterface.getNetworkInterfaces();
            if (nics != null) while (nics.hasMoreElements()) {
                NetworkInterface nic = nics.nextElement();
                if (!nic.isLoopback() && nic.getHardwareAddress() != null) {
                    for (byte b : nic.getHardwareAddress()) data.append(String.format("%02x", b));
                    break;
                }
            }
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest(data.toString().getBytes(StandardCharsets.UTF_8));
            StringBuilder result = new StringBuilder();
            for (byte b : hash) result.append(String.format("%02x", b));
            return result.toString();
        } catch (Exception failure) {
            return "fallback-server-fp";
        }
    }

    private static String jsonEscape(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static String payloadPath(String name) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest((ROOT + name).getBytes(StandardCharsets.UTF_8));
        return ROOT + "c/" + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(Arrays.copyOf(digest, 16));
    }
}
