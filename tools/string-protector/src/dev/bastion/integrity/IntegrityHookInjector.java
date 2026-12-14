package dev.bastion.integrity;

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
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Injects STANDALONE runtime integrity verification into a Minecraft plugin —
 * with NO licensing required. It embeds the BastionLicensing runtime (which also
 * hosts the integrity verifier + on-tamper policy) and injects a call to
 * {@code checkIntegrityOnly(name, version)} at the start of the plugin's
 * {@code onEnable}/{@code onLoad}. At runtime the plugin re-verifies its own
 * signed/hashed integrity manifest against the physical jar and, if tampered,
 * applies the configured on-tamper policy (never destructive).
 *
 * Runs BEFORE R8 (so the runtime + hook are renamed and kept); the integrity
 * MANIFEST is generated afterwards as the pipeline's final step, so it hashes the
 * final bytes including this runtime.
 *
 *   java -cp ... dev.bastion.integrity.IntegrityHookInjector <inJar> <outJar> <onTamper> <integrityPath> [pluginMainClass] [runtimeClassPath]
 */
public final class IntegrityHookInjector {
    private static String RUNTIME_OWNER = System.getProperty("bastion.licensing.class", "bastion/BastionLicensing");
    private static String RUNTIME_CLASSFILE = RUNTIME_OWNER + ".class";

    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.err.println("usage: IntegrityHookInjector <inJar> <outJar> <onTamper> <integrityPath> [pluginMainClass] [runtimeClassPath]");
            System.exit(2);
        }
        String inJar = args[0];
        String outJar = args[1];
        String onTamper = args[2];
        String integrityPath = args[3];
        String targetMain = (args.length >= 5 && !"auto".equals(args[4]) && !"null".equals(args[4])) ? args[4].replace('.', '/') : null;
        String runtimePath = args.length >= 6 ? args[5] : null;

        String sysClass = System.getProperty("bastion.licensing.class");
        if (sysClass != null && !sysClass.isEmpty()) {
            RUNTIME_OWNER = sysClass.replace('.', '/');
            RUNTIME_CLASSFILE = RUNTIME_OWNER + ".class";
        }

        byte[] runtimeBytes = loadRuntime(runtimePath, "bastion/BastionLicensing.class");
        if (RUNTIME_OWNER != null && !RUNTIME_OWNER.equals("bastion/BastionLicensing")) {
            runtimeBytes = dev.bastion.compat.BytecodeCompatibilityManager.remapClass(runtimeBytes, "bastion/BastionLicensing", RUNTIME_OWNER);
        }
        byte[] patchedRuntime = patchRuntime(runtimeBytes, RUNTIME_OWNER, onTamper, integrityPath);

        // Discover the plugin main class + name/version from the descriptor.
        String discoveredMain = targetMain;
        String pluginName = "Plugin";
        String pluginVersion = "1.0.0";
        try (ZipFile zip = new ZipFile(inJar)) {
            ZipEntry pe = zip.getEntry("plugin.yml");
            if (pe == null) pe = zip.getEntry("paper-plugin.yml");
            if (pe != null) {
                String yml = new String(readAll(zip.getInputStream(pe)), "UTF-8");
                for (String line : yml.split("\r?\n")) {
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
        if (discoveredMain != null && !discoveredMain.endsWith(".class")) discoveredMain = discoveredMain + ".class";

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
                    continue; // replaced with the patched runtime below
                }
                if (discoveredMain != null && name.equals(discoveredMain)) {
                    data = injectHook(name, data, pluginName, pluginVersion);
                    injectedHooks++;
                }
                writeEntry(out, name, data);
            }
            writeEntry(out, RUNTIME_CLASSFILE, patchedRuntime);
        }

        System.out.println("integrity-hook: injected runtime and " + injectedHooks + " hook(s) into " + outJar);
    }

    private static byte[] injectHook(String entryName, byte[] classBytes, String pluginName, String pluginVersion) {
        try {
            ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, entryName);
            ClassNode cn = new ClassNode();
            cr.accept(cn, 0);

            MethodNode target = null;
            for (MethodNode mn : cn.methods) {
                if ("onEnable".equals(mn.name) && "()V".equals(mn.desc)) { target = mn; break; }
            }
            if (target == null) {
                for (MethodNode mn : cn.methods) {
                    if ("onLoad".equals(mn.name) && "()V".equals(mn.desc)) { target = mn; break; }
                }
            }
            if (target != null && target.instructions != null) {
                InsnList hook = new InsnList();
                hook.add(new LdcInsnNode(pluginName));
                hook.add(new LdcInsnNode(pluginVersion));
                hook.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME_OWNER, "checkIntegrityOnly",
                        "(Ljava/lang/String;Ljava/lang/String;)Z", false));
                hook.add(new InsnNode(Opcodes.POP));
                target.instructions.insert(hook);
            }

            // Defensive lifecycle hardening: wrap onDisable() so a secondary NPE
            // during failed-enable teardown cannot mask the primary error. This
            // introduces an exception handler, so onDisable's frames must be
            // recomputed (scoped, fail-closed). The onEnable hook above is
            // straight-line code inserted at the method head and keeps its original
            // frames valid, so it does NOT need recomputation.
            boolean guarded = dev.bastion.lifecycle.LifecycleGuard.guardOnDisable(cn);
            if (guarded) {
                java.util.Set<String> changed = new java.util.HashSet<String>();
                changed.add(dev.bastion.lifecycle.LifecycleGuard.ON_DISABLE_KEY);
                byte[] scoped = dev.bastion.frames.Frames.writeScoped(cn, changed, classBytes);
                if (scoped != null) return scoped;
                // Fail-closed: could not prove onDisable's frames (plugin hierarchy
                // not on the aux classpath). Re-emit with ONLY the onEnable hook so
                // the primary integrity feature is never regressed by the guard.
                return reinjectWithoutGuard(classBytes, entryName, pluginName, pluginVersion);
            }

            ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            cn.accept(cw);
            return dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(classBytes, cw.toByteArray());
        } catch (Exception e) {
            return classBytes; // fail-safe: leave the class unchanged
        }
    }

    /** Re-emit the class with only the onEnable/onLoad integrity hook (no onDisable guard). */
    private static byte[] reinjectWithoutGuard(byte[] classBytes, String entryName, String pluginName, String pluginVersion) {
        try {
            ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, entryName);
            ClassNode cn = new ClassNode();
            cr.accept(cn, 0);
            MethodNode target = null;
            for (MethodNode mn : cn.methods) {
                if ("onEnable".equals(mn.name) && "()V".equals(mn.desc)) { target = mn; break; }
            }
            if (target == null) {
                for (MethodNode mn : cn.methods) {
                    if ("onLoad".equals(mn.name) && "()V".equals(mn.desc)) { target = mn; break; }
                }
            }
            if (target != null && target.instructions != null) {
                InsnList hook = new InsnList();
                hook.add(new LdcInsnNode(pluginName));
                hook.add(new LdcInsnNode(pluginVersion));
                hook.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME_OWNER, "checkIntegrityOnly",
                        "(Ljava/lang/String;Ljava/lang/String;)Z", false));
                hook.add(new InsnNode(Opcodes.POP));
                target.instructions.insert(hook);
            }
            ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            cn.accept(cw);
            return dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(classBytes, cw.toByteArray());
        } catch (Exception e) {
            return classBytes;
        }
    }

    /** Patch the on-tamper policy + integrity resource path into the runtime. */
    private static byte[] patchRuntime(byte[] classBytes, String targetOwner, String onTamper, String integrityPath) {
        ClassReader cr = new ClassReader(classBytes);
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
                    if ("PLACEHOLDER_ON_TAMPER".equals(s)) {
                        ((LdcInsnNode) in).cst = onTamper;
                    } else if ("/META-INF/bastion.integrity".equals(s) || "META-INF/bastion.integrity".equals(s)) {
                        ((LdcInsnNode) in).cst = integrityPath;
                    }
                }
            }
        }
        ClassWriter cw = new ClassWriter(0);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static byte[] loadRuntime(String basePath, String filename) throws Exception {
        if (basePath != null) {
            java.nio.file.Path p = Paths.get(basePath);
            if (Files.isDirectory(p)) return Files.readAllBytes(p.resolve(filename));
            if (Files.isRegularFile(p)) return Files.readAllBytes(p);
        }
        try (InputStream in = IntegrityHookInjector.class.getResourceAsStream("/" + filename)) {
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
        out.putNextEntry(new ZipEntry(name));
        out.write(data);
        out.closeEntry();
    }

    private IntegrityHookInjector() {}
}
