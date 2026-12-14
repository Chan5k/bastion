import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * Builds an input jar whose class calls {@code Plugin.getResource(String)} via
 * INVOKEINTERFACE on an interface owner (exactly the Bukkit/Paper
 * {@code org.bukkit.plugin.Plugin} shape). This is the real-world pattern that
 * makes the resource-redirect pass emit an InterfaceMethodref for the rewritten
 * invokestatic when the itf flag is not cleared.
 */
public final class MakeInterfaceResourceJar {
    public static void main(String[] args) throws Exception {
        String out = args[0];
        try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(Paths.get(out)))) {
            put(z, "demo/Plugin.class", pluginIface());
            put(z, "demo/MyPlugin.class", caller());
            put(z, "plugin.yml", "name: Demo\nmain: demo.MyPlugin\nversion: 1.0.0\n".getBytes("UTF-8"));
        }
        System.out.println("wrote " + out);
    }

    // interface demo/Plugin { InputStream getResource(String); }
    static byte[] pluginIface() {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT | Opcodes.ACC_INTERFACE,
                "demo/Plugin", null, "java/lang/Object", null);
        cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT, "getResource",
                "(Ljava/lang/String;)Ljava/io/InputStream;", null, null).visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    // class demo/MyPlugin { static InputStream grab(Plugin p){ return p.getResource("config.yml"); } }
    static byte[] caller() {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "demo/MyPlugin", null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "grab",
                "(Ldemo/Plugin;)Ljava/io/InputStream;", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitLdcInsn("config.yml");
        // INVOKEINTERFACE demo/Plugin.getResource(String)InputStream  (itf = true)
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "demo/Plugin", "getResource",
                "(Ljava/lang/String;)Ljava/io/InputStream;", true);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(2, 1);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    static void put(ZipOutputStream z, String name, byte[] data) throws Exception {
        z.putNextEntry(new ZipEntry(name));
        z.write(data);
        z.closeEntry();
    }

    private MakeInterfaceResourceJar() {}
}
