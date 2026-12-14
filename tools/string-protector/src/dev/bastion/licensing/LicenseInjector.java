package dev.bastion.licensing;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Enumeration;
import java.util.Collections;
import java.util.Arrays;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Bytecode transformer that injects Bastion Licensing into a Java / Minecraft JAR.
 *
 *   java -cp ... dev.bastion.licensing.LicenseInjector <inJar> <outJar> <publicKeyB64> <licenseToken> <validationUrl> [pluginMainClass] [runtimeClassPath]
 */
public final class LicenseInjector {
    private static String RUNTIME_OWNER = System.getProperty("bastion.licensing.class", "bastion/BastionLicensing");
    private static String RUNTIME_CLASSFILE = RUNTIME_OWNER + ".class";
    private static String TOKEN_PATH = System.getProperty("bastion.licensing.token_path", "META-INF/bastion.lic");
    private static String INTEGRITY_PATH = System.getProperty("bastion.licensing.integrity_path", "/META-INF/bastion.integrity");
    private static String ON_TAMPER = System.getProperty("bastion.licensing.on_tamper", "require_revalidation");
    private static String REMOTE_HARDENING = System.getProperty("bastion.licensing.remote_hardening", "false");
    private static String TELEMETRY = System.getProperty("bastion.licensing.telemetry", "false");
    private static String REQUIRE_SIGNED_INTEGRITY = System.getProperty("bastion.licensing.require_signed_integrity", "false");
    private static String AUTO_RECOVERY = System.getProperty("bastion.licensing.auto_recovery", "false");
    private static String RECOVERY_LOCAL_HTTP = System.getProperty("bastion.licensing.recovery_local_http", "false");
    private static boolean EMBED_ONLY = Boolean.getBoolean("bastion.licensing.embed_only");

    public static void main(String[] args) throws Exception {
        if (args.length < 5) {
            System.err.println("usage: LicenseInjector <inJar> <outJar> <pubKeyB64> <licenseToken> <validationUrl> [pluginMainClass] [runtimeClassPath]");
            System.exit(2);
        }
        String inJar = args[0];
        String outJar = args[1];
        String pubKey = args[2];
        String token = args[3];
        String validationUrl = args[4];
        String targetMain = (args.length >= 6 && !"auto".equals(args[5]) && !"null".equals(args[5])) ? args[5].replace('.', '/') : null;
        String runtimePath = args.length >= 7 ? args[6] : null;

        String sysClass = System.getProperty("bastion.licensing.class");
        if (sysClass != null && !sysClass.isEmpty()) {
            RUNTIME_OWNER = sysClass.replace('.', '/');
            RUNTIME_CLASSFILE = RUNTIME_OWNER + ".class";
        }
        String sysToken = System.getProperty("bastion.licensing.token_path");
        if (sysToken != null && !sysToken.isEmpty()) {
            TOKEN_PATH = sysToken;
        }
        String sysIntegrity = System.getProperty("bastion.licensing.integrity_path");
        if (sysIntegrity != null && !sysIntegrity.isEmpty()) {
            INTEGRITY_PATH = sysIntegrity;
        }
        String sysOnTamper = System.getProperty("bastion.licensing.on_tamper");
        if (sysOnTamper != null && !sysOnTamper.isEmpty()) {
            ON_TAMPER = sysOnTamper;
        }

        byte[] runtimeBytes = loadRuntime(runtimePath, "bastion/BastionLicensing.class");
        // Discover any nested/synthetic companion classes (BastionLicensing$1,
        // enum switch-map classes, etc.). They MUST ship alongside the main class
        // or the JVM throws NoClassDefFoundError at plugin enable time. Empty in
        // the common case (the runtime uses lambdas, not inner classes), but this
        // keeps the injector correct if a future change reintroduces a nested class.
        java.util.Map<String, byte[]> nested = discoverNestedRuntimes(runtimePath);
        java.util.Map<String, String> renameMap = new java.util.HashMap<>();
        if (RUNTIME_OWNER != null && !RUNTIME_OWNER.equals("bastion/BastionLicensing")) {
            renameMap.put("bastion/BastionLicensing", RUNTIME_OWNER);
            for (String n : nested.keySet()) {
                renameMap.put(n, RUNTIME_OWNER + n.substring("bastion/BastionLicensing".length()));
            }
            // Remap the main class with the FULL map so its InnerClasses attribute
            // and any nested-class references are renamed consistently.
            runtimeBytes = remapWithMap(runtimeBytes, "bastion/BastionLicensing", renameMap);
        }
        String helperPath = "";
        String helperKey = "";
        String helperClass = "";
        byte[] sealedHelper = null;
        if ("true".equalsIgnoreCase(AUTO_RECOVERY)) {
            byte[] identity = java.security.MessageDigest.getInstance("SHA-256")
                    .digest((RUNTIME_OWNER + ":" + token).getBytes("UTF-8"));
            StringBuilder shortName = new StringBuilder();
            for (int i = 0; i < 12; i++) shortName.append(String.format("%02x", identity[i]));
            helperPath = "META-INF/" + shortName + "/" + shortName.reverse().toString();
            shortName.reverse();
            helperClass = RUNTIME_OWNER + "$x" + shortName;
            byte[] helperBytes = loadRuntime(null, "bastion/RecoveryHelper.class");
            helperBytes = dev.bastion.compat.BytecodeCompatibilityManager.remapClass(
                    helperBytes, "bastion/RecoveryHelper", helperClass);
            helperBytes = patchHelperKey(helperBytes, pubKey);
            byte[] key = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(("helper-key:" + RUNTIME_OWNER + ":" + token).getBytes("UTF-8"));
            byte[] nonce = java.util.Arrays.copyOf(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(("helper-nonce:" + RUNTIME_OWNER + ":" + token).getBytes("UTF-8")), 12);
            javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(javax.crypto.Cipher.ENCRYPT_MODE,
                    new javax.crypto.spec.SecretKeySpec(key, "AES"),
                    new javax.crypto.spec.GCMParameterSpec(128, nonce));
            cipher.updateAAD(helperPath.getBytes("UTF-8"));
            byte[] encrypted = cipher.doFinal(helperBytes);
            sealedHelper = new byte[nonce.length + encrypted.length];
            System.arraycopy(nonce, 0, sealedHelper, 0, nonce.length);
            System.arraycopy(encrypted, 0, sealedHelper, nonce.length, encrypted.length);
            helperKey = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(key);
        }
        byte[] patchedRuntime = patchRuntime(runtimeBytes, pubKey, token, validationUrl,
                RUNTIME_OWNER, TOKEN_PATH, INTEGRITY_PATH, ON_TAMPER,
                helperPath, helperKey, helperClass.replace('/', '.'));

        // Pre-remap the companion classes and key them by their final classfile path.
        java.util.Map<String, byte[]> nestedOut = new java.util.LinkedHashMap<>();
        for (java.util.Map.Entry<String, byte[]> ne : nested.entrySet()) {
            String finalName = renameMap.isEmpty() ? ne.getKey() : renameMap.getOrDefault(ne.getKey(), ne.getKey());
            byte[] b = renameMap.isEmpty() ? ne.getValue() : remapWithMap(ne.getValue(), ne.getKey(), renameMap);
            nestedOut.put(finalName + ".class", b);
        }

        // Discover main class if not explicitly provided
        String discoveredMain = targetMain;
        String pluginName = "Plugin";
        String pluginVersion = "1.0.0";

        try (ZipFile zip = new ZipFile(inJar)) {
            // Match the analyzer and Paper's descriptor selection when both exist.
            ZipEntry pe = zip.getEntry("paper-plugin.yml");
            if (pe == null) pe = zip.getEntry("plugin.yml");
            if (pe != null) {
                String yml = new String(readAll(zip.getInputStream(pe)), "UTF-8");
                for (String line : yml.split("\r?\n")) {
                    if ("true".equalsIgnoreCase(AUTO_RECOVERY)
                            && pe.getName().equals("paper-plugin.yml")
                            && (line.startsWith("bootstrapper:") || line.startsWith("loader:"))) {
                        String value = line.substring(line.indexOf(':') + 1).trim();
                        if (!value.isEmpty() && !value.equals("null") && !value.equals("~")) {
                            throw new IllegalStateException("Auto-recovery does not support Paper bootstrapper or loader classes before the main-class guard");
                        }
                    }
                    line = line.trim();
                    if (line.startsWith("main:")) {
                        String m = line.substring(5).trim().replace('\'', ' ').replace('"', ' ').trim();
                        if (discoveredMain == null) discoveredMain = m.replace('.', '/');
                    } else if (line.startsWith("name:")) {
                        pluginName = line.substring(5).trim().replace('\'', ' ').replace('"', ' ').trim();
                    } else if (line.startsWith("version:")) {
                        pluginVersion = line.substring(8).trim().replace('\'', ' ').replace('"', ' ').trim();
                    }
                }
            }
        }

        if (discoveredMain != null && !discoveredMain.endsWith(".class")) {
            discoveredMain = discoveredMain + ".class";
        }

        if ("true".equalsIgnoreCase(AUTO_RECOVERY)) {
            try (ZipFile zip = new ZipFile(inJar)) {
                if (discoveredMain == null || zip.getEntry(discoveredMain) == null) {
                    throw new IllegalStateException("Auto-recovery requires an injectable base main class");
                }
                Enumeration<? extends ZipEntry> entries = zip.entries();
                while (entries.hasMoreElements()) {
                    String name = entries.nextElement().getName();
                    if (name.startsWith("META-INF/versions/") && name.endsWith("/" + discoveredMain)) {
                        throw new IllegalStateException("Auto-recovery does not support versioned main classes before the main-class guard");
                    }
                }
            }
        }

        int injectedHooks = 0;
        try (ZipFile zip = new ZipFile(inJar);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(outJar)))) {

            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                String name = e.getName();
                byte[] data = readAll(zip.getInputStream(e));

                if (name.equals(RUNTIME_CLASSFILE) || name.equals("bastion/BastionLicensing.class")) {
                    continue; // Replaced with fresh runtime
                }
                if (name.startsWith("bastion/BastionLicensing$") || nestedOut.containsKey(name)) {
                    continue; // Replaced with the freshly-remapped companion classes
                }

                if (discoveredMain != null && name.equals(discoveredMain)) {
                    byte[] hooked = injectHook(name, data, pluginName, pluginVersion);
                    writeEntry(out, name, hooked, e.getTime());
                    if (!Arrays.equals(data, hooked)) injectedHooks++;
                } else {
                    writeEntry(out, name, data, e.getTime());
                }
            }

            // Write licensing runtime under configured class path
            writeEntry(out, RUNTIME_CLASSFILE, patchedRuntime, 0L);

            // Write any companion/nested runtime classes alongside it.
            for (java.util.Map.Entry<String, byte[]> ne : nestedOut.entrySet()) {
                writeEntry(out, ne.getKey(), ne.getValue(), 0L);
            }
            if (sealedHelper != null) writeEntry(out, helperPath, sealedHelper, 0L);

            // Whole-jar builds keep the signed token in the encrypted runtime
            // class instead of exposing a separate token resource.
            if (!EMBED_ONLY) writeEntry(out, TOKEN_PATH, token.getBytes("UTF-8"), 0L);
        }

        System.out.println("licensing: injected runtime (" + nestedOut.size() + " companion class(es)) and " + injectedHooks + " hook(s) into " + outJar);
    }

    private static byte[] patchHelperKey(byte[] bytes, String publicKey) {
        ClassNode node = new ClassNode();
        new ClassReader(bytes).accept(node, 0);
        int replacements = 0;
        for (MethodNode method : node.methods) {
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (insn instanceof LdcInsnNode ldc
                        && "PLACEHOLDER_RECOVERY_PUBLIC_KEY".equals(ldc.cst)) {
                    ldc.cst = publicKey;
                    replacements++;
                }
                if (insn instanceof LdcInsnNode ldc
                        && "PLACEHOLDER_RECOVERY_LOCAL_HTTP".equals(ldc.cst)) ldc.cst = RECOVERY_LOCAL_HTTP;
            }
        }
        if (replacements != 1) throw new IllegalStateException("Recovery helper key pinning failed");
        ClassWriter writer = new ClassWriter(0);
        node.accept(writer);
        return writer.toByteArray();
    }

    private static byte[] injectHook(String entryName, byte[] classBytes, String pluginName, String pluginVersion) {
        try {
            ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, entryName);
            ClassNode cn = new ClassNode();
            cr.accept(cn, 0);

            // Retain the lifecycle hook for the traditional licensing boundary.
            MethodNode target = null;
            for (MethodNode mn : cn.methods) {
                if ("onEnable".equals(mn.name) && "()V".equals(mn.desc)) {
                    target = mn;
                    break;
                }
            }
            if (target == null) {
                for (MethodNode mn : cn.methods) {
                    if ("onLoad".equals(mn.name) && "()V".equals(mn.desc)) {
                        target = mn;
                        break;
                    }
                }
            }

            java.util.Set<String> modifiedMethods = new java.util.HashSet<>();
            if (target != null && target.instructions != null) {
                InsnList hook = new InsnList();
                hook.add(new LdcInsnNode(pluginName));
                hook.add(new LdcInsnNode(pluginVersion));
                hook.add(new MethodInsnNode(
                    Opcodes.INVOKESTATIC,
                    RUNTIME_OWNER,
                    "checkOrHalt",
                    "(Ljava/lang/String;Ljava/lang/String;)Z",
                    false
                ));
                hook.add(new InsnNode(Opcodes.POP));
                target.instructions.insert(hook);
                modifiedMethods.add(target.name + target.desc);
            }

            // Paper's PluginClassLoader calls Class.forName(main, true, loader)
            // before it constructs the JavaPlugin instance. For recovery builds,
            // run the same fail-closed check before the main class's own static
            // initializer body. Superclass initialization can still run first.
            if ("true".equalsIgnoreCase(AUTO_RECOVERY)) {
                MethodNode clinit = null;
                for (MethodNode mn : cn.methods) {
                    if ("<clinit>".equals(mn.name) && "()V".equals(mn.desc)) {
                        clinit = mn;
                        break;
                    }
                }
                if (clinit == null) {
                    clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
                    clinit.instructions.add(new InsnNode(Opcodes.RETURN));
                    cn.methods.add(clinit);
                }
                InsnList early = new InsnList();
                early.add(new LdcInsnNode(pluginName));
                early.add(new LdcInsnNode(pluginVersion));
                early.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME_OWNER,
                        "checkOrHalt", "(Ljava/lang/String;Ljava/lang/String;)Z", false));
                early.add(new InsnNode(Opcodes.POP));
                clinit.instructions.insert(early);
                modifiedMethods.add("<clinit>()V");
            }

            if (modifiedMethods.isEmpty()) return classBytes;
            byte[] out = dev.bastion.frames.Frames.writeScoped(
                    cn, modifiedMethods, classBytes);
            if (out == null) return classBytes;
            if (dev.bastion.verify.BytecodeVerifier.structuralError(out, entryName) != null) return classBytes;
            if (dev.bastion.verify.BytecodeVerifier.verifyClassBytes(out, entryName) != null) return classBytes;
            if (dev.bastion.verify.InvocationReferenceVerifier.verifyClassBytes(out, entryName) != null) return classBytes;
            return out;
        } catch (Throwable e) {
            return classBytes;
        }
    }

    private static byte[] patchRuntime(byte[] classBytes, String pubKey, String token, String validationUrl,
                                        String targetOwner, String tokenPath, String integrityPath, String onTamper,
                                        String helperPath, String helperKey, String helperClass) {
        ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, "bastion/BastionLicensing");
        ClassNode cn = new ClassNode();
        cr.accept(cn, 0);

        if (targetOwner != null && !targetOwner.equals("bastion/BastionLicensing")) {
            cn.name = targetOwner;
        }

        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
                if (in instanceof LdcInsnNode && ((LdcInsnNode) in).cst instanceof String) {
                    String s = (String) ((LdcInsnNode) in).cst;
                    if ("PLACEHOLDER_PUBLIC_KEY_BASE64URL".equals(s)) {
                        ((LdcInsnNode) in).cst = pubKey;
                    } else if ("PLACEHOLDER_LICENSE_TOKEN_DATA".equals(s)) {
                        ((LdcInsnNode) in).cst = token;
                    } else if ("http://localhost:4000".equals(s)) {
                        ((LdcInsnNode) in).cst = validationUrl;
                    } else if ("/META-INF/bastion.integrity".equals(s) || "META-INF/bastion.integrity".equals(s)) {
                        ((LdcInsnNode) in).cst = integrityPath;
                    } else if ("/META-INF/bastion.lic".equals(s) || "META-INF/bastion.lic".equals(s)) {
                        ((LdcInsnNode) in).cst = tokenPath;
                    } else if ("PLACEHOLDER_ON_TAMPER".equals(s)) {
                        ((LdcInsnNode) in).cst = onTamper;
                    } else if ("PLACEHOLDER_REMOTE_HARDENING".equals(s)) {
                        ((LdcInsnNode) in).cst = REMOTE_HARDENING;
                    } else if ("PLACEHOLDER_TELEMETRY".equals(s)) {
                        ((LdcInsnNode) in).cst = TELEMETRY;
                    } else if ("PLACEHOLDER_REQUIRE_SIGNED_INTEGRITY".equals(s)) {
                        ((LdcInsnNode) in).cst = REQUIRE_SIGNED_INTEGRITY;
                    } else if ("PLACEHOLDER_AUTO_RECOVERY".equals(s)) {
                        ((LdcInsnNode) in).cst = AUTO_RECOVERY;
                    } else if ("PLACEHOLDER_RECOVERY_LOCAL_HTTP".equals(s)) {
                        ((LdcInsnNode) in).cst = RECOVERY_LOCAL_HTTP;
                    } else if ("PLACEHOLDER_RECOVERY_HELPER_PATH".equals(s)) {
                        ((LdcInsnNode) in).cst = helperPath;
                    } else if ("PLACEHOLDER_RECOVERY_HELPER_KEY".equals(s)) {
                        ((LdcInsnNode) in).cst = helperKey;
                    } else if ("PLACEHOLDER_RECOVERY_HELPER_CLASS".equals(s)) {
                        ((LdcInsnNode) in).cst = helperClass;
                    }
                }
            }
        }

        ClassWriter cw = new ClassWriter(0);
        cn.accept(cw);
        return dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(classBytes, cw.toByteArray());
    }

    /** Remap a class with a full name map (outer class + all nested classes). */
    private static byte[] remapWithMap(byte[] classBytes, String readerName, java.util.Map<String, String> map) {
        org.objectweb.asm.ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, readerName);
        org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(0);
        org.objectweb.asm.commons.ClassRemapper rm =
            new org.objectweb.asm.commons.ClassRemapper(cw, new org.objectweb.asm.commons.SimpleRemapper(map));
        cr.accept(rm, 0);
        return dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(classBytes, cw.toByteArray());
    }

    /**
     * Find nested/synthetic companion classes of the licensing runtime
     * (bastion/BastionLicensing$*) so they can be shipped alongside the main class.
     * Returns internal-name → bytes, or an empty map on any failure (the common
     * case: the runtime uses lambdas and has no companion class files).
     */
    private static java.util.Map<String, byte[]> discoverNestedRuntimes(String basePath) {
        java.util.Map<String, byte[]> map = new java.util.LinkedHashMap<>();
        try {
            // 1) Explicit runtime path: a compiled-output directory.
            if (basePath != null) {
                java.nio.file.Path p = Paths.get(basePath);
                if (Files.isDirectory(p)) {
                    collectNestedFromDir(p.resolve("bastion"), map);
                    return map;
                }
                if (Files.isRegularFile(p)) return map; // single .class file: no siblings known
            }
            // 2) Classpath resource: locate the jar or directory holding the main class.
            java.net.URL url = LicenseInjector.class.getResource("/bastion/BastionLicensing.class");
            if (url != null) {
                if ("jar".equals(url.getProtocol())) {
                    java.net.JarURLConnection jc = (java.net.JarURLConnection) url.openConnection();
                    try (java.util.jar.JarFile jf = jc.getJarFile()) {
                        java.util.Enumeration<java.util.jar.JarEntry> en = jf.entries();
                        while (en.hasMoreElements()) {
                            java.util.jar.JarEntry je = en.nextElement();
                            String n = je.getName();
                            if (n.startsWith("bastion/BastionLicensing$") && n.endsWith(".class")) {
                                map.put(n.substring(0, n.length() - 6), readAll(jf.getInputStream(je)));
                            }
                        }
                    }
                    return map;
                }
                if ("file".equals(url.getProtocol())) {
                    java.nio.file.Path cls = Paths.get(url.toURI());
                    if (cls.getParent() != null) collectNestedFromDir(cls.getParent(), map);
                    if (!map.isEmpty()) return map;
                }
            }
            // 3) Local build-output fallback.
            if (map.isEmpty()) collectNestedFromDir(Paths.get("tools/string-protector/out/bastion"), map);
        } catch (Throwable ignored) {
            // Best-effort: an empty map preserves the previous single-class behavior.
        }
        return map;
    }

    private static void collectNestedFromDir(java.nio.file.Path dir, java.util.Map<String, byte[]> map) throws Exception {
        if (dir == null || !Files.isDirectory(dir)) return;
        try (java.util.stream.Stream<java.nio.file.Path> s = Files.list(dir)) {
            for (java.nio.file.Path f : (Iterable<java.nio.file.Path>) s::iterator) {
                String fn = f.getFileName().toString();
                if (fn.startsWith("BastionLicensing$") && fn.endsWith(".class")) {
                    map.put("bastion/" + fn.substring(0, fn.length() - 6), Files.readAllBytes(f));
                }
            }
        }
    }

    private static byte[] loadRuntime(String basePath, String filename) throws Exception {
        if (basePath != null) {
            java.nio.file.Path p = Paths.get(basePath);
            if (Files.isDirectory(p)) {
                return Files.readAllBytes(p.resolve(filename));
            } else if (Files.isRegularFile(p)) {
                return Files.readAllBytes(p);
            }
        }
        try (InputStream in = LicenseInjector.class.getResourceAsStream("/" + filename)) {
            if (in != null) return readAll(in);
        }
        java.nio.file.Path local = Paths.get("tools/string-protector/out", filename);
        if (Files.exists(local)) return Files.readAllBytes(local);
        throw new IllegalStateException("Could not find " + filename);
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private static void writeEntry(ZipOutputStream out, String name, byte[] data) throws Exception {
        writeEntry(out, name, data, 0L);
    }

    private static void writeEntry(ZipOutputStream out, String name, byte[] data, long time) throws Exception {
        ZipEntry entry = new ZipEntry(name);
        entry.setTime(time >= 0L ? time : 0L);
        out.putNextEntry(entry);
        out.write(data);
        out.closeEntry();
    }
}
