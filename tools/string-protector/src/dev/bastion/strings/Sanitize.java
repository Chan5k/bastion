package dev.bastion.strings;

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
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.LineNumberNode;

/**
 * Post-R8 sanitizer. Round-trips every class through ASM, which rebuilds the
 * constant pool from referenced entries only — pruning dead constants such as
 * the R8 build marker (`~~R8{...version...}`) that fingerprints the toolchain.
 *
 *   java -cp Main.jar:asm... dev.bastion.strings.Sanitize <inJar> <outJar>
 */
public final class Sanitize {
    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: Sanitize <inJar> <outJar>");
            System.exit(2);
        }
        int cleaned = 0;
        String debugMode = args.length >= 3 ? args[2] : "preserve";
        try (ZipFile zip = new ZipFile(args[0]);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(args[1])))) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry e = entries.nextElement();
                if (e.isDirectory()) continue;
                byte[] data = readAll(zip.getInputStream(e));
                if (e.getName().endsWith(".class")) {
                    try {
                        ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(data, e.getName());
                        ClassNode cn = new ClassNode();
                        cr.accept(cn, 0);
                        if ("minimal".equals(debugMode) || "strip".equals(debugMode)) {
                            cn.sourceDebug = null;
                            if ("strip".equals(debugMode)) cn.sourceFile = null;
                            else cn.sourceFile = "SourceFile";
                            for (MethodNode method : cn.methods) {
                                method.localVariables = null;
                                method.parameters = null;
                                if ("strip".equals(debugMode) && method.instructions != null) {
                                    for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; ) {
                                        AbstractInsnNode next = insn.getNext();
                                        if (insn instanceof LineNumberNode) method.instructions.remove(insn);
                                        insn = next;
                                    }
                                }
                            }
                        }
                        ClassWriter cw = new ClassWriter(0);
                        // SKIP_DEBUG keeps behavior; the fresh pool drops unused
                        // markers. Frames are preserved from the original.
                        cn.accept(cw);
                        data = dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(data, cw.toByteArray());
                        cleaned++;
                    } catch (Throwable t) {
                        // Leave anything unparseable untouched.
                    }
                }
                out.putNextEntry(new ZipEntry(e.getName()));
                out.write(data);
                out.closeEntry();
            }
        }
        System.out.println("sanitize: rewrote " + cleaned + " class(es)");
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }
}
