package dev.bastion.nativegen;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

/**
 * Builds a distinct JNI driver for each protected JAR. It lifts small, pure,
 * straight-line integer methods into C and routes those methods through the
 * native implementation when the matching, hash-checked library can be loaded.
 * The original Java body is retained as a portable fallback. Unsupported
 * bytecode is never translated, and every changed class is verifier-gated.
 */
public final class DriverGenerator {
    private static final String TEMPLATE = "bastion/DriverRuntime";
    private static final long STABLE_TIME = 315532800000L;

    private static final class Candidate {
        final String owner;
        final MethodNode method;
        final int id;
        final int arguments;
        final int mask;

        Candidate(String owner, MethodNode method, int id, int arguments, int mask) {
            this.owner = owner;
            this.method = method;
            this.id = id;
            this.arguments = arguments;
            this.mask = mask;
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.err.println("usage: DriverGenerator <inJar> <outJar> <seedHex> <selectorFileOrDash> [native-only|portable]");
            System.exit(2);
        }
        boolean nativeOnly = args.length > 4 && args[4].equals("native-only");
        if (args.length > 4 && !nativeOnly && !args[4].equals("portable")) throw new IllegalArgumentException("unknown driver mode");
        Result result = transform(Paths.get(args[0]), Paths.get(args[1]), args[2], args[3], nativeOnly);
        System.out.println("native-driver: selected=" + result.selected + " lifted=" + result.lifted
                + " rolledBack=" + result.rolledBack + " target=" + result.target
                + " bytes=" + result.binaryBytes);
        for (String selector : result.liftedSelectors) System.out.println("native-driver-method: " + selector);
    }

    private static final class Result {
        int selected;
        int lifted;
        int rolledBack;
        int binaryBytes;
        String target = "none";
        final List<String> liftedSelectors = new ArrayList<String>();
    }

    private static Result transform(Path input, Path output, String seed, String selectorPath, boolean nativeOnly) throws Exception {
        Result result = new Result();
        Set<String> selectors = readSelectors(selectorPath);
        boolean explicit = !selectors.isEmpty();
        String token = hex(sha256(seed.getBytes(StandardCharsets.UTF_8))).substring(0, 16);
        String runtime = "p" + token.substring(0, 8) + "/D" + token.substring(8);
        String resourceRoot = "META-INF/" + token + "/native";
        Random rng = new Random(parseSeed(seed));
        Map<String, byte[]> originals = new HashMap<String, byte[]>();
        Map<String, ClassNode> classes = new HashMap<String, ClassNode>();
        List<Candidate> candidates = new ArrayList<Candidate>();

        try (ZipFile zip = new ZipFile(input.toFile())) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (!entry.getName().endsWith(".class") || entry.getName().startsWith("META-INF/versions/")) continue;
                byte[] bytes = readAll(zip.getInputStream(entry));
                if (entry.getName().equals(runtime + ".class")) throw new IllegalStateException("driver class collision");
                ClassNode node;
                try {
                    node = new ClassNode();
                    dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(bytes, entry.getName()).accept(node, 0);
                } catch (Throwable ignored) {
                    continue;
                }
                originals.put(entry.getName(), bytes);
                classes.put(entry.getName(), node);
                if (dev.bastion.compat.RuntimeProtectionPolicy.isCriticalEntry(entry.getName())) continue;
                if ((node.access & Opcodes.ACC_INTERFACE) != 0) continue;
                for (MethodNode method : node.methods) {
                    String key = node.name + "#" + method.name + method.desc;
                    if (explicit && !selectors.contains(key)) continue;
                    if (!explicit && (method.access & Opcodes.ACC_PRIVATE) == 0) continue;
                    int argc = eligible(method);
                    if (argc < 0) continue;
                    candidates.add(new Candidate(node.name, method, candidates.size(), argc, rng.nextInt()));
                }
            }
            result.selected = candidates.size();
            if (candidates.isEmpty()) {
                copyJar(zip, output, new HashMap<String, byte[]>(), null, null, null);
                return result;
            }

            String target = target();
            if (target.equals("unsupported")) throw new IllegalStateException("native driver target is unsupported on this worker");
            result.target = target;
            Path temp = Files.createTempDirectory(output.toAbsolutePath().getParent(), "driver-build-");
            Path source = temp.resolve("driver.c");
            Path library = temp.resolve("driver" + extension(target));
            try {
                Files.writeString(source, generateC(runtime, candidates), StandardCharsets.UTF_8);
                compile(source, library, target);
                byte[] binary = Files.readAllBytes(library);
                String checksum = hex(sha256(binary));
                result.binaryBytes = binary.length;

                Map<String, byte[]> changed = new HashMap<String, byte[]>();
                for (Map.Entry<String, ClassNode> entry : classes.entrySet()) {
                    List<Candidate> own = new ArrayList<Candidate>();
                    for (Candidate candidate : candidates) if (candidate.owner.equals(entry.getValue().name)) own.add(candidate);
                    if (own.isEmpty()) continue;
                    Set<String> keys = new HashSet<String>();
                    for (Candidate candidate : own) {
                        wrap(candidate.method, candidate, runtime, nativeOnly);
                        keys.add(candidate.method.name + candidate.method.desc);
                    }
                    byte[] old = originals.get(entry.getKey());
                    byte[] rewritten = dev.bastion.frames.Frames.writeScoped(entry.getValue(), keys, old);
                    if (rewritten == null
                            || dev.bastion.verify.BytecodeVerifier.structuralError(rewritten, entry.getKey()) != null
                            || dev.bastion.verify.BytecodeVerifier.verifyClassBytes(rewritten, entry.getKey()) != null
                            || dev.bastion.verify.InvocationReferenceVerifier.verifyClassBytes(rewritten, entry.getKey()) != null) {
                        result.rolledBack += own.size();
                    } else {
                        changed.put(entry.getKey(), rewritten);
                        result.lifted += own.size();
                        for (Candidate candidate : own) {
                            result.liftedSelectors.add(candidate.owner + "#" + candidate.method.name + candidate.method.desc);
                        }
                    }
                }
                if (result.lifted == 0) {
                    copyJar(zip, output, changed, null, null, null);
                    return result;
                }
                byte[] helper = runtimeClass(runtime, resourceRoot, checksum, target);
                String binaryPath = resourceRoot + "/" + target + "/driver" + extension(target);
                copyJar(zip, output, changed, runtime + ".class", helper,
                        new AbstractMapEntry(binaryPath, binary));
            } finally {
                Files.deleteIfExists(library);
                Files.deleteIfExists(source);
                Files.deleteIfExists(temp);
            }
        }
        return result;
    }

    private static void wrap(MethodNode method, Candidate candidate, String runtime, boolean nativeOnly) {
        LabelNode fallback = new LabelNode();
        InsnList prologue = new InsnList();
        if (nativeOnly) {
            prologue.add(new MethodInsnNode(Opcodes.INVOKESTATIC, runtime, "requireAvailable", "()V", false));
        } else {
            prologue.add(new MethodInsnNode(Opcodes.INVOKESTATIC, runtime, "available", "()Z", false));
            prologue.add(new JumpInsnNode(Opcodes.IFEQ, fallback));
        }
        prologue.add(push(candidate.id));
        for (int i = 0; i < 4; i++) {
            if (i < candidate.arguments) prologue.add(new VarInsnNode(Opcodes.ILOAD, i));
            else prologue.add(new InsnNode(Opcodes.ICONST_0));
        }
        prologue.add(new MethodInsnNode(Opcodes.INVOKESTATIC, runtime, "run", "(IIIII)I", false));
        prologue.add(push(candidate.mask));
        prologue.add(new InsnNode(Opcodes.IXOR));
        prologue.add(new InsnNode(Opcodes.IRETURN));
        if (nativeOnly) method.instructions = prologue;
        else {
            prologue.add(fallback);
            method.instructions.insert(prologue);
        }
    }

    private static int eligible(MethodNode method) {
        if ((method.access & (Opcodes.ACC_STATIC | Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_SYNCHRONIZED)) != Opcodes.ACC_STATIC) return -1;
        if (method.name.startsWith("<") || method.tryCatchBlocks != null && !method.tryCatchBlocks.isEmpty()) return -1;
        if (Type.getReturnType(method.desc).getSort() != Type.INT) return -1;
        Type[] args = Type.getArgumentTypes(method.desc);
        if (args.length < 1 || args.length > 4) return -1;
        for (Type arg : args) if (arg.getSort() != Type.INT) return -1;
        if (method.instructions == null || method.maxLocals > 64 || method.maxStack > 64) return -1;
        int real = 0, returns = 0;
        for (AbstractInsnNode insn : method.instructions) {
            int op = insn.getOpcode();
            if (op < 0) continue;
            real++;
            if (op == Opcodes.IRETURN) { returns++; continue; }
            if (op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5) continue;
            if (op == Opcodes.BIPUSH || op == Opcodes.SIPUSH) continue;
            if (op == Opcodes.LDC && ((LdcInsnNode) insn).cst instanceof Integer) continue;
            if (op == Opcodes.ILOAD || op == Opcodes.ISTORE || op == Opcodes.IINC) continue;
            if (op == Opcodes.IADD || op == Opcodes.ISUB || op == Opcodes.IMUL || op == Opcodes.INEG
                    || op == Opcodes.IAND || op == Opcodes.IOR || op == Opcodes.IXOR
                    || op == Opcodes.ISHL || op == Opcodes.ISHR || op == Opcodes.IUSHR) continue;
            return -1;
        }
        return real >= 4 && real <= 256 && returns == 1 ? args.length : -1;
    }

    private static String generateC(String runtime, List<Candidate> candidates) {
        StringBuilder source = new StringBuilder();
        source.append("#include <jni.h>\n#include <stdint.h>\n");
        source.append("JNIEXPORT jint JNICALL Java_").append(runtime.replace('/', '_'))
                .append("_run(JNIEnv *env, jclass cls, jint id, jint a, jint b, jint c, jint d) {\n");
        source.append("  (void)env; (void)cls;\n  switch (id) {\n");
        for (Candidate candidate : candidates) {
            source.append("    case ").append(candidate.id).append(": {\n");
            source.append("      uint32_t l[64] = {(uint32_t)a,(uint32_t)b,(uint32_t)c,(uint32_t)d};\n");
            source.append("      uint32_t s[64]; int sp = 0; uint32_t x, y;\n");
            for (AbstractInsnNode insn : candidate.method.instructions) {
                int op = insn.getOpcode();
                if (op < 0) continue;
                if (op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5) source.append("      s[sp++] = ").append(op - Opcodes.ICONST_0).append("u;\n");
                else if (op == Opcodes.BIPUSH || op == Opcodes.SIPUSH) source.append("      s[sp++] = (uint32_t)").append(((IntInsnNode) insn).operand).append(";\n");
                else if (op == Opcodes.LDC) source.append("      s[sp++] = (uint32_t)").append(((Integer) ((LdcInsnNode) insn).cst).intValue()).append(";\n");
                else if (op == Opcodes.ILOAD) source.append("      s[sp++] = l[").append(((VarInsnNode) insn).var).append("];\n");
                else if (op == Opcodes.ISTORE) source.append("      l[").append(((VarInsnNode) insn).var).append("] = s[--sp];\n");
                else if (op == Opcodes.IINC) {
                    org.objectweb.asm.tree.IincInsnNode inc = (org.objectweb.asm.tree.IincInsnNode) insn;
                    source.append("      l[").append(inc.var).append("] += (uint32_t)").append(inc.incr).append(";\n");
                } else if (op == Opcodes.INEG) source.append("      s[sp-1] = 0u - s[sp-1];\n");
                else if (op == Opcodes.IRETURN) source.append("      return (jint)(s[--sp] ^ ").append(unsigned(candidate.mask)).append("u);\n");
                else {
                    source.append("      y = s[--sp]; x = s[--sp]; s[sp++] = ");
                    switch (op) {
                        case Opcodes.IADD: source.append("x + y"); break;
                        case Opcodes.ISUB: source.append("x - y"); break;
                        case Opcodes.IMUL: source.append("x * y"); break;
                        case Opcodes.IAND: source.append("x & y"); break;
                        case Opcodes.IOR: source.append("x | y"); break;
                        case Opcodes.IXOR: source.append("x ^ y"); break;
                        case Opcodes.ISHL: source.append("x << (y & 31u)"); break;
                        case Opcodes.IUSHR: source.append("x >> (y & 31u)"); break;
                        case Opcodes.ISHR: source.append("(x >> (y & 31u)) | ((x & 0x80000000u) && (y & 31u) ? (~0u << (32u - (y & 31u))) : 0u)"); break;
                        default: throw new IllegalStateException("unsupported opcode " + op);
                    }
                    source.append(";\n");
                }
            }
            source.append("    }\n");
        }
        source.append("    default: return 0;\n  }\n}\n");
        return source.toString();
    }

    private static long unsigned(int value) { return Integer.toUnsignedLong(value); }

    private static byte[] runtimeClass(String name, String resource, String digest, String target) throws Exception {
        byte[] template;
        try (InputStream input = DriverGenerator.class.getClassLoader().getResourceAsStream(TEMPLATE + ".class")) {
            if (input == null) throw new IllegalStateException("driver runtime template missing");
            template = readAll(input);
        }
        ClassNode node = new ClassNode();
        new ClassReader(template).accept(node, 0);
        for (MethodNode method : node.methods) {
            for (AbstractInsnNode insn : method.instructions) {
                if (insn instanceof LdcInsnNode && ((LdcInsnNode) insn).cst instanceof String) {
                    String constant = (String) ((LdcInsnNode) insn).cst;
                    ((LdcInsnNode) insn).cst = constant.replace("__DRIVER_RESOURCE__", resource)
                            .replace("__DRIVER_SHA256__", digest)
                            .replace("__DRIVER_TARGET__", target);
                }
            }
        }
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        node.accept(new ClassRemapper(writer, new Remapper() {
            @Override public String map(String internalName) {
                return TEMPLATE.equals(internalName) ? name : internalName;
            }
        }));
        return writer.toByteArray();
    }

    private static void compile(Path source, Path library, String target) throws Exception {
        String javaHome = System.getProperty("java.home");
        Path include = Paths.get(javaHome, "include");
        String platform = target.startsWith("windows") ? "win32" : target.startsWith("macos") ? "darwin" : "linux";
        if (!Files.exists(include.resolve("jni.h"))) throw new IllegalStateException("JDK JNI headers unavailable: " + include);
        String configured = System.getenv("CC");
        String compiler = configured != null && !configured.isBlank() ? configured : platform.equals("win32") ? "clang" : platform.equals("darwin") ? "clang" : "gcc";
        List<String> command = new ArrayList<String>();
        command.add(compiler);
        command.add(target.startsWith("macos") ? "-dynamiclib" : "-shared");
        if (!target.startsWith("windows")) command.add("-fPIC");
        command.add("-O2");
        command.add("-fvisibility=hidden");
        command.add("-I" + include.toString());
        command.add("-I" + include.resolve(platform).toString());
        command.add(source.toString());
        command.add("-o");
        command.add(library.toString());
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        boolean finished = process.waitFor(60, TimeUnit.SECONDS);
        if (!finished) { process.destroyForcibly(); throw new IllegalStateException("native driver compiler timed out"); }
        String output = new String(readAll(process.getInputStream()), StandardCharsets.UTF_8);
        if (process.exitValue() != 0 || !Files.isRegularFile(library)) {
            throw new IllegalStateException("native driver compiler failed: " + output.trim());
        }
    }

    private static String target() {
        String os = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT);
        String arch = System.getProperty("os.arch", "").toLowerCase(java.util.Locale.ROOT);
        os = os.contains("win") ? "windows" : os.contains("mac") ? "macos" : os.contains("linux") ? "linux" : "unsupported";
        arch = arch.equals("amd64") || arch.equals("x86_64") ? "x64"
                : arch.equals("aarch64") || arch.equals("arm64") ? "arm64" : "unsupported";
        return os.equals("unsupported") || arch.equals("unsupported") ? "unsupported" : os + "-" + arch;
    }

    private static String extension(String target) {
        return target.startsWith("windows") ? ".dll" : target.startsWith("macos") ? ".dylib" : ".so";
    }

    private static Set<String> readSelectors(String path) throws Exception {
        if (path.equals("-")) return new HashSet<String>();
        Set<String> selectors = new HashSet<String>();
        for (String line : Files.readAllLines(Paths.get(path), StandardCharsets.UTF_8)) {
            String value = line.trim();
            if (!value.isEmpty() && !value.startsWith("#")) selectors.add(value);
        }
        return selectors;
    }

    private static void copyJar(ZipFile input, Path output, Map<String, byte[]> changed,
                                String helperName, byte[] helper, AbstractMapEntry binary) throws Exception {
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(output))) {
            Enumeration<? extends ZipEntry> entries = input.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                ZipEntry next = new ZipEntry(entry.getName());
                next.setTime(entry.getTime() >= 0 ? entry.getTime() : STABLE_TIME);
                out.putNextEntry(next);
                byte[] bytes = changed.get(entry.getName());
                out.write(bytes != null ? bytes : readAll(input.getInputStream(entry)));
                out.closeEntry();
            }
            if (helperName != null) add(out, helperName, helper);
            if (binary != null) add(out, binary.name, binary.data);
        }
    }

    private static void add(ZipOutputStream out, String name, byte[] bytes) throws Exception {
        ZipEntry entry = new ZipEntry(name);
        entry.setTime(STABLE_TIME);
        out.putNextEntry(entry);
        out.write(bytes);
        out.closeEntry();
    }

    private static final class AbstractMapEntry {
        final String name;
        final byte[] data;
        AbstractMapEntry(String name, byte[] data) { this.name = name; this.data = data; }
    }

    private static byte[] sha256(byte[] bytes) throws Exception { return MessageDigest.getInstance("SHA-256").digest(bytes); }
    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) out.append(String.format("%02x", value & 0xff));
        return out.toString();
    }
    private static long parseSeed(String seed) {
        try { return Long.parseUnsignedLong(seed.substring(0, Math.min(16, seed.length())), 16); }
        catch (Exception ignored) { return seed.hashCode() * 0x9E3779B97F4A7C15L; }
    }
    private static AbstractInsnNode push(int value) {
        if (value >= -1 && value <= 5) return new InsnNode(Opcodes.ICONST_0 + value);
        if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) return new IntInsnNode(Opcodes.BIPUSH, value);
        if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) return new IntInsnNode(Opcodes.SIPUSH, value);
        return new LdcInsnNode(Integer.valueOf(value));
    }
    private static byte[] readAll(InputStream input) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int n;
        while ((n = input.read(buffer)) != -1) out.write(buffer, 0, n);
        return out.toByteArray();
    }

    private DriverGenerator() {}
}
