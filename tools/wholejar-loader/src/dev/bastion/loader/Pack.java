package dev.bastion.loader;

import java.io.FileOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.net.URI;
import java.security.SecureRandom;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;
import java.util.jar.Attributes;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;

/** Encrypts JVM classes while leaving valid loader-visible class stubs. */
public final class Pack {
    private static final String ROOT = "META-INF/bastion/wholejar/";
    private static final String SELF_ATTACH = "dev/bastion/loader/SelfAttach";
    private static final String LOADER_AGENT = "dev/bastion/loader/LoaderAgent";
    private static final String ATTACH_HELPER = "dev/bastion/loader/AttachHelper";
    private static final Pattern DESCRIPTOR_ENTRY = Pattern.compile(
            "(?m)^(main|bootstrapper|loader):\\s*['\"]?([A-Za-z_$][A-Za-z0-9_.$]*)");

    private Pack() {}

    private static void put(JarOutputStream out, String path, byte[] data) throws Exception {
        JarEntry entry = new JarEntry(path);
        out.putNextEntry(entry);
        out.write(data);
        out.closeEntry();
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3 || args.length > 10) {
            System.err.println("usage: Pack <input.jar> <output.jar> <tool.jar> [--self|plain-class-names] [--encrypt class-name] [--remote] [--agent-output path]");
            System.exit(2);
        }
        boolean selfAttach = false;
        boolean remote = false;
        String agentOutput = null;
        String forceEncrypt = null;
        Set<String> plain = new HashSet<>();
        for (int i = 3; i < args.length; i++) {
            if ("--self".equals(args[i])) {
                selfAttach = true;
            } else if ("--remote".equals(args[i])) {
                remote = true;
            } else if ("--agent-output".equals(args[i]) && i + 1 < args.length) {
                agentOutput = args[++i];
            } else if ("--encrypt".equals(args[i]) && i + 1 < args.length) {
                forceEncrypt = args[++i].replace('.', '/');
            } else if (!args[i].isEmpty()) {
                plain.addAll(Arrays.asList(args[i].split(",")));
            }
        }
        SecureRandom random = new SecureRandom();
        String resourceRoot = "META-INF/" + randomName(random) + "/";
        String agentEntry = resourceRoot + randomName(random);
        String payloadDir = resourceRoot + randomName(random) + "/";
        Map<String, String> classNames = new HashMap<>();
        String packageName = randomName(random);
        classNames.put(SELF_ATTACH, packageName + "/" + randomName(random));
        classNames.put(LOADER_AGENT, packageName + "/" + randomName(random));
        classNames.put(LOADER_AGENT + "$1", classNames.get(LOADER_AGENT) + "$1");
        classNames.put(ATTACH_HELPER, packageName + "/" + randomName(random));
        Remapper remapper = runtimeRemapper(classNames, random);
        String installMethod = remapper.mapMethodName(SELF_ATTACH, "install", "(Ljava/lang/Class;)V");
        byte[] key = new byte[32];
        String remoteUrl = "";
        String remoteToken = "";
        if (remote) {
            BufferedReader secretInput = new BufferedReader(new InputStreamReader(
                    System.in, StandardCharsets.UTF_8));
            remoteUrl = secretInput.readLine();
            remoteToken = secretInput.readLine();
            String keyText = secretInput.readLine();
            if (remoteUrl == null || remoteToken == null
                    || remoteToken.isEmpty() || keyText == null) {
                throw new IllegalArgumentException("Remote loader inputs are incomplete");
            }
            URI endpoint = URI.create(remoteUrl);
            boolean localHttp = "http".equalsIgnoreCase(endpoint.getScheme())
                    && ("localhost".equalsIgnoreCase(endpoint.getHost())
                    || "127.0.0.1".equals(endpoint.getHost())
                    || "::1".equals(endpoint.getHost()));
            if ((!"https".equalsIgnoreCase(endpoint.getScheme()) && !localHttp)
                    || endpoint.getUserInfo() != null) {
                throw new IllegalArgumentException("Remote loader requires HTTPS outside localhost");
            }
            key = Base64.getDecoder().decode(keyText);
            if (key.length != 32) throw new IllegalArgumentException("Remote loader key must be 32 bytes");
        } else {
            random.nextBytes(key);
        }
        byte[] keyMask = new byte[32];
        random.nextBytes(keyMask);
        byte[] maskedKey = key.clone();
        for (int i = 0; i < maskedKey.length; i++) maskedKey[i] ^= keyMask[i];
        String keyMaskText = Base64.getEncoder().encodeToString(keyMask);
        int packed = 0;
        int remapSensitive = 0;
        int plainKept = 0;
        try (JarFile input = new JarFile(args[0]);
                JarOutputStream out = new JarOutputStream(new FileOutputStream(args[1]))) {
            if (input.getJarEntry(ROOT + "key.bin") != null) {
                throw new IllegalArgumentException("JAR is already protected by the Bastion loader");
            }
            Set<String> entryNames = new HashSet<>();
            if (selfAttach) {
                if (input.getJarEntry(classNames.get(SELF_ATTACH) + ".class") != null) {
                    throw new IllegalArgumentException("Bundled loader name conflicts with input JAR");
                }
                Map<String, byte[]> classes = readClasses(input);
                entryNames = descriptorEntries(input);
                if (entryNames.isEmpty()) throw new IllegalArgumentException("Plugin entry class not found");
                for (String entryName : entryNames) {
                    if (!classes.containsKey(entryName)) {
                        throw new IllegalArgumentException("Plugin entry class missing: " + entryName);
                    }
                    keepHierarchy(entryName, classes, plain);
                    keepEntryReferences(entryName, classes, plain);
                }
                if (forceEncrypt != null) {
                    if (entryNames.contains(forceEncrypt) || !classes.containsKey(forceEncrypt)) {
                        throw new IllegalArgumentException("Unsafe or missing forced encrypted class: " + forceEncrypt);
                    }
                    plain.remove(forceEncrypt);
                }
            }
            Enumeration<JarEntry> entries = input.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                String path = entry.getName();
                if (entry.isDirectory()) continue;
                byte[] original;
                try (java.io.InputStream in = input.getInputStream(entry)) { original = in.readAllBytes(); }
                // Multi-release entries use a versioned JAR path that differs
                // from their bytecode class name. Their base and versioned
                // variants can share the same name, so the agent cannot select
                // a unique encrypted payload by class name. Preserve them.
                if (!path.endsWith(".class") || path.startsWith("META-INF/versions/")
                        || path.equals("module-info.class")
                        || path.endsWith("/package-info.class")) {
                    put(out, path, original);
                    continue;
                }
                String name = path.substring(0, path.length() - 6);
                ClassReader reader = new ClassReader(original);
                if (!reader.getClassName().equals(name)) {
                    throw new IllegalArgumentException("Class entry name mismatch: " + path);
                }
                if (plain.contains(name)) {
                    put(out, path, selfAttach && entryNames.contains(name)
                            ? injectSelfAttach(original, name, classNames.get(SELF_ATTACH), installMethod) : original);
                    plainKept++;
                    continue;
                }
                // Paper/Bukkit may rewrite direct server-internal references in
                // processClass before defineClass. The agent restores bytes at
                // defineClass, so those classes must follow the normal path.
                if (needsServerRemapping(original)) {
                    put(out, path, original);
                    remapSensitive++;
                    continue;
                }
                put(out, path, stub(reader));
                byte[] nonce = new byte[12];
                random.nextBytes(nonce);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                        new GCMParameterSpec(128, nonce));
                cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
                byte[] ciphertext = cipher.doFinal(original);
                byte[] payload = Arrays.copyOf(nonce, nonce.length + ciphertext.length);
                System.arraycopy(ciphertext, 0, payload, nonce.length, ciphertext.length);
                put(out, payloadPath(resourceRoot, payloadDir, name), payload);
                packed++;
            }
            if (!remote) put(out, resourceRoot + "k", maskedKey);
            try (JarFile tool = new JarFile(args[2])) {
                if (selfAttach) {
                    put(out, classNames.get(SELF_ATTACH) + ".class",
                            remapClass(read(tool, tool.getJarEntry(SELF_ATTACH + ".class")),
                                    remapper, resourceRoot, agentEntry, payloadDir,
                                    classNames, keyMaskText,
                                    remoteUrl, remoteToken, random));
                }
                byte[] agentBytes = buildRuntimeAgent(tool, remapper, resourceRoot,
                        agentEntry, payloadDir,
                        classNames, keyMaskText, remoteUrl, remoteToken, random);
                if (agentOutput != null) Files.write(Paths.get(agentOutput), agentBytes);
                if (selfAttach) {
                    byte[] nonce = new byte[12];
                    random.nextBytes(nonce);
                    Cipher seal = Cipher.getInstance("AES/GCM/NoPadding");
                    seal.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyMask, "AES"),
                            new GCMParameterSpec(128, nonce));
                    seal.updateAAD(agentEntry.getBytes(StandardCharsets.UTF_8));
                    byte[] ciphertext = seal.doFinal(agentBytes);
                    byte[] sealed = Arrays.copyOf(nonce, nonce.length + ciphertext.length);
                    System.arraycopy(ciphertext, 0, sealed, nonce.length, ciphertext.length);
                    put(out, agentEntry, sealed);
                } else {
                    put(out, agentEntry, agentBytes);
                }
            }
        }
        System.out.println("packed=" + packed);
        System.out.println("remapSensitive=" + remapSensitive);
        System.out.println("agentEntry=" + agentEntry);
        if (selfAttach) System.out.println("plainKept=" + plainKept);
    }

    private static byte[] read(JarFile jar, JarEntry entry) throws Exception {
        try (java.io.InputStream in = jar.getInputStream(entry)) { return in.readAllBytes(); }
    }

    private static String randomName(SecureRandom random) {
        byte[] value = new byte[8];
        random.nextBytes(value);
        StringBuilder name = new StringBuilder("x");
        for (byte item : value) {
            name.append(Character.forDigit((item >>> 4) & 15, 16));
            name.append(Character.forDigit(item & 15, 16));
        }
        return name.toString();
    }

    private static String payloadPath(String resourceRoot, String payloadDir, String name) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest((resourceRoot + name).getBytes(StandardCharsets.UTF_8));
        return payloadDir + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(Arrays.copyOf(digest, 16));
    }

    private static Remapper runtimeRemapper(Map<String, String> classNames, SecureRandom random) {
        Map<String, String> methods = new HashMap<>();
        Map<String, String> fields = new HashMap<>();
        return new Remapper() {
            @Override
            public String map(String name) {
                return classNames.getOrDefault(name, name);
            }

            @Override
            public String mapMethodName(String owner, String name, String descriptor) {
                if (!classNames.containsKey(owner) || name.startsWith("<")
                        || (owner.equals(LOADER_AGENT) && (name.equals("agentmain") || name.equals("premain")))
                        || (owner.equals(ATTACH_HELPER) && name.equals("main"))
                        || (owner.equals(LOADER_AGENT + "$1") && name.equals("transform"))) return name;
                return methods.computeIfAbsent(owner + "#" + name + descriptor, ignored -> randomName(random));
            }

            @Override
            public String mapFieldName(String owner, String name, String descriptor) {
                if (!classNames.containsKey(owner)) return name;
                return fields.computeIfAbsent(owner + "#" + name + descriptor, ignored -> randomName(random));
            }
        };
    }

    private static String rewriteString(String value, String resourceRoot,
            String agentEntry, String payloadDir,
            Map<String, String> classNames, String keyMaskText,
            String remoteUrl, String remoteToken) {
        if ("__PACK_KEY_MASK__".equals(value)) return keyMaskText;
        if ("__REMOTE_URL__".equals(value)) return remoteUrl;
        if ("__REMOTE_TOKEN__".equals(value)) return remoteToken;
        return value.replace(ROOT + "loader-agent.jar", agentEntry)
                .replace(ROOT + "c/", payloadDir)
                .replace(ROOT, resourceRoot)
                .replace("dev.bastion.loader.AttachHelper", classNames.get(ATTACH_HELPER).replace('/', '.'))
                .replace("Bastion", "Runtime")
                .replace("bastion-", "runtime-");
    }

    private static byte[] remapClass(byte[] original, Remapper remapper,
            String resourceRoot, String agentEntry, String payloadDir,
            Map<String, String> classNames,
            String keyMaskText, String remoteUrl, String remoteToken, SecureRandom random) {
        ClassReader reader = new ClassReader(original);
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        int stringKey = 1 + random.nextInt(255);
        String decodeName = randomName(random);
        ClassVisitor strings = new ClassVisitor(Opcodes.ASM9, writer) {
            private String owner;

            @Override
            public void visit(int version, int access, String name, String signature,
                    String superName, String[] interfaces) {
                owner = name;
                super.visit(version, access, name, signature, superName, interfaces);
            }

            @Override
            public void visitSource(String source, String debug) {
                // Do not retain the readable runtime source file names.
            }

            @Override
            public FieldVisitor visitField(int access, String name, String descriptor,
                    String signature, Object value) {
                // javac inlines constant String fields; retaining ConstantValue
                // would expose the original fixed resource prefix.
                return super.visitField(access, name, descriptor, signature,
                        value instanceof String ? null : value);
            }

            @Override
            public MethodVisitor visitMethod(int access, String name, String descriptor,
                    String signature, String[] exceptions) {
                MethodVisitor output = super.visitMethod(access, name, descriptor, signature, exceptions);
                return new MethodVisitor(Opcodes.ASM9, output) {
                    @Override
                    public void visitLdcInsn(Object value) {
                        if (value instanceof String) {
                            String rewritten = rewriteString((String) value, resourceRoot,
                                    agentEntry, payloadDir, classNames,
                                    keyMaskText, remoteUrl, remoteToken);
                            byte[] encoded = rewritten.getBytes(StandardCharsets.UTF_8);
                            for (int i = 0; i < encoded.length; i++) encoded[i] ^= (byte) stringKey;
                            super.visitLdcInsn(Base64.getEncoder().encodeToString(encoded));
                            super.visitMethodInsn(Opcodes.INVOKESTATIC, owner, decodeName,
                                    "(Ljava/lang/String;)Ljava/lang/String;", false);
                        } else {
                            super.visitLdcInsn(value);
                        }
                    }

                    @Override
                    public void visitInvokeDynamicInsn(String name, String descriptor,
                            Handle bootstrapMethodHandle, Object... bootstrapMethodArguments) {
                        for (int i = 0; i < bootstrapMethodArguments.length; i++) {
                            Object value = bootstrapMethodArguments[i];
                            if (value instanceof String) {
                                bootstrapMethodArguments[i] = rewriteString(
                                        (String) value, resourceRoot, agentEntry, payloadDir,
                                        classNames,
                                        keyMaskText, remoteUrl, remoteToken);
                            }
                        }
                        super.visitInvokeDynamicInsn(name, descriptor,
                                bootstrapMethodHandle, bootstrapMethodArguments);
                    }
                };
            }

            @Override
            public void visitEnd() {
                addStringDecoder(super.visitMethod(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                        decodeName, "(Ljava/lang/String;)Ljava/lang/String;", null, null), stringKey);
                super.visitEnd();
            }
        };
        reader.accept(new ClassRemapper(strings, remapper), 0);
        return writer.toByteArray();
    }

    private static void addStringDecoder(MethodVisitor method, int key) {
        method.visitCode();
        method.visitMethodInsn(Opcodes.INVOKESTATIC, "java/util/Base64", "getDecoder",
                "()Ljava/util/Base64$Decoder;", false);
        method.visitVarInsn(Opcodes.ALOAD, 0);
        method.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/util/Base64$Decoder", "decode",
                "(Ljava/lang/String;)[B", false);
        method.visitVarInsn(Opcodes.ASTORE, 1);
        method.visitInsn(Opcodes.ICONST_0);
        method.visitVarInsn(Opcodes.ISTORE, 2);
        Label loop = new Label();
        Label done = new Label();
        method.visitLabel(loop);
        method.visitFrame(Opcodes.F_APPEND, 2, new Object[] {"[B", Opcodes.INTEGER}, 0, null);
        method.visitVarInsn(Opcodes.ILOAD, 2);
        method.visitVarInsn(Opcodes.ALOAD, 1);
        method.visitInsn(Opcodes.ARRAYLENGTH);
        method.visitJumpInsn(Opcodes.IF_ICMPGE, done);
        method.visitVarInsn(Opcodes.ALOAD, 1);
        method.visitVarInsn(Opcodes.ILOAD, 2);
        method.visitInsn(Opcodes.DUP2);
        method.visitInsn(Opcodes.BALOAD);
        method.visitIntInsn(Opcodes.SIPUSH, key);
        method.visitInsn(Opcodes.IXOR);
        method.visitInsn(Opcodes.I2B);
        method.visitInsn(Opcodes.BASTORE);
        method.visitIincInsn(2, 1);
        method.visitJumpInsn(Opcodes.GOTO, loop);
        method.visitLabel(done);
        method.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        method.visitTypeInsn(Opcodes.NEW, "java/lang/String");
        method.visitInsn(Opcodes.DUP);
        method.visitVarInsn(Opcodes.ALOAD, 1);
        method.visitFieldInsn(Opcodes.GETSTATIC, "java/nio/charset/StandardCharsets", "UTF_8",
                "Ljava/nio/charset/Charset;");
        method.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/String", "<init>",
                "([BLjava/nio/charset/Charset;)V", false);
        method.visitInsn(Opcodes.ARETURN);
        method.visitMaxs(0, 0);
        method.visitEnd();
    }

    private static byte[] buildRuntimeAgent(JarFile tool, Remapper remapper,
            String resourceRoot, String agentEntry, String payloadDir,
            Map<String, String> classNames,
            String keyMaskText, String remoteUrl, String remoteToken,
            SecureRandom random) throws Exception {
        Manifest manifest = new Manifest();
        Attributes attributes = manifest.getMainAttributes();
        attributes.putValue("Manifest-Version", "1.0");
        String agentName = classNames.get(LOADER_AGENT).replace('/', '.');
        attributes.putValue("Premain-Class", agentName);
        attributes.putValue("Agent-Class", agentName);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (JarOutputStream agent = new JarOutputStream(bytes, manifest)) {
            for (String originalName : new String[] {LOADER_AGENT, LOADER_AGENT + "$1", ATTACH_HELPER}) {
                put(agent, classNames.get(originalName) + ".class",
                        remapClass(read(tool, tool.getJarEntry(originalName + ".class")),
                                remapper, resourceRoot, agentEntry, payloadDir,
                                classNames, keyMaskText,
                                remoteUrl, remoteToken, random));
            }
        }
        return bytes.toByteArray();
    }

    private static Map<String, byte[]> readClasses(JarFile jar) throws Exception {
        Map<String, byte[]> classes = new HashMap<>();
        Enumeration<JarEntry> cursor = jar.entries();
        while (cursor.hasMoreElements()) {
            JarEntry entry = cursor.nextElement();
            String path = entry.getName();
            if (!entry.isDirectory() && path.endsWith(".class")) {
                classes.put(path.substring(0, path.length() - 6), read(jar, entry));
            }
        }
        return classes;
    }

    private static Set<String> descriptorEntries(JarFile jar) throws Exception {
        Set<String> result = new HashSet<>();
        for (String path : new String[] {"plugin.yml", "paper-plugin.yml"}) {
            JarEntry descriptor = jar.getJarEntry(path);
            if (descriptor == null) continue;
            String yaml = new String(read(jar, descriptor), StandardCharsets.UTF_8);
            Matcher matcher = DESCRIPTOR_ENTRY.matcher(yaml);
            while (matcher.find()) result.add(matcher.group(2).replace('.', '/'));
        }
        return result;
    }

    private static void keepHierarchy(String name, Map<String, byte[]> classes, Set<String> plain) {
        if (!plain.add(name)) return;
        byte[] bytes = classes.get(name);
        if (bytes == null) return;
        ClassReader reader = new ClassReader(bytes);
        if (reader.getSuperName() != null) keepHierarchy(reader.getSuperName(), classes, plain);
        for (String iface : reader.getInterfaces()) keepHierarchy(iface, classes, plain);
    }

    private static void keepEntryReferences(String entry, Map<String, byte[]> classes, Set<String> plain) {
        Set<String> constants = utf8Constants(classes.get(entry));
        for (String candidate : classes.keySet()) {
            if (candidate.equals(entry)) continue;
            String descriptor = "L" + candidate;
            for (String constant : constants) {
                if (constant.equals(candidate) || constant.contains(descriptor + ";")
                        || constant.contains(descriptor + "<")) {
                    keepHierarchy(candidate, classes, plain);
                    break;
                }
            }
        }
    }

    private static Set<String> utf8Constants(byte[] bytes) {
        Set<String> values = new HashSet<>();
        int count = ((bytes[8] & 0xff) << 8) | (bytes[9] & 0xff);
        int offset = 10;
        for (int i = 1; i < count; i++) {
            int tag = bytes[offset++] & 0xff;
            switch (tag) {
                case 1:
                    int length = ((bytes[offset] & 0xff) << 8) | (bytes[offset + 1] & 0xff);
                    offset += 2;
                    values.add(new String(bytes, offset, length, StandardCharsets.UTF_8));
                    offset += length;
                    break;
                case 3: case 4: case 9: case 10: case 11: case 12: case 17: case 18:
                    offset += 4;
                    break;
                case 5: case 6:
                    offset += 8;
                    i++;
                    break;
                case 7: case 8: case 16: case 19: case 20:
                    offset += 2;
                    break;
                case 15:
                    offset += 3;
                    break;
                default:
                    throw new IllegalArgumentException("Unsupported class constant pool tag: " + tag);
            }
        }
        return values;
    }

    private static byte[] injectSelfAttach(byte[] original, String name,
            String attachClass, String installMethod) {
        ClassReader reader = new ClassReader(original);
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        ClassVisitor visitor = new ClassVisitor(Opcodes.ASM9, writer) {
            private boolean hasClinit;

            @Override
            public MethodVisitor visitMethod(int access, String methodName, String desc,
                    String signature, String[] exceptions) {
                MethodVisitor output = super.visitMethod(access, methodName, desc, signature, exceptions);
                if (!"<clinit>".equals(methodName)) return output;
                hasClinit = true;
                return new MethodVisitor(Opcodes.ASM9, output) {
                    @Override
                    public void visitCode() {
                        super.visitCode();
                        selfAttachCall(this, name, attachClass, installMethod);
                    }
                };
            }

            @Override
            public void visitEnd() {
                if (!hasClinit) {
                    MethodVisitor method = super.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
                    method.visitCode();
                    selfAttachCall(method, name, attachClass, installMethod);
                    method.visitInsn(Opcodes.RETURN);
                    method.visitMaxs(0, 0);
                    method.visitEnd();
                }
                super.visitEnd();
            }
        };
        reader.accept(visitor, 0);
        return writer.toByteArray();
    }

    private static void selfAttachCall(MethodVisitor method, String name,
            String attachClass, String installMethod) {
        method.visitLdcInsn(Type.getObjectType(name));
        method.visitMethodInsn(Opcodes.INVOKESTATIC, attachClass, installMethod,
                "(Ljava/lang/Class;)V", false);
    }

    private static boolean needsServerRemapping(byte[] classBytes) {
        String pool = new String(classBytes, StandardCharsets.ISO_8859_1);
        return pool.contains("net/minecraft/") || pool.contains("net.minecraft.")
                || pool.contains("org/bukkit/craftbukkit/")
                || pool.contains("org.bukkit.craftbukkit.");
    }

    private static byte[] stub(ClassReader reader) {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        writer.visit(reader.readShort(6), reader.getAccess(), reader.getClassName(), null,
                reader.getSuperName(), reader.getInterfaces());
        // A missing startup agent must fail visibly rather than silently loading
        // a plugin whose protected method bodies are absent.
        MethodVisitor method = writer.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        method.visitCode();
        method.visitTypeInsn(Opcodes.NEW, "java/lang/IllegalStateException");
        method.visitInsn(Opcodes.DUP);
        method.visitLdcInsn("Component initialization failed");
        method.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/IllegalStateException", "<init>",
                "(Ljava/lang/String;)V", false);
        method.visitInsn(Opcodes.ATHROW);
        method.visitMaxs(0, 0);
        method.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }
}
