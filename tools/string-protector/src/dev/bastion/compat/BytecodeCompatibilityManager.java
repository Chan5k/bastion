package dev.bastion.compat;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.SimpleRemapper;

/**
 * Centralized bytecode version compatibility manager for Bastion.
 *
 * Responsibilities:
 *  - Inspects each class independently (supports mixed-version JARs).
 *  - Maps classfile major versions to Java versions (Java 8 -> 52 ... Java 25 -> 69, Java 26 -> 70, etc.).
 *  - Probes and adapts ASM parser capabilities dynamically.
 *  - Provides structured compatibility diagnostics and informative error messages.
 *  - Preserves exact target bytecode version headers on transformed output.
 */
public final class BytecodeCompatibilityManager {

    private static final int CLASS_MAGIC = 0xCAFEBABE;
    private static final int MAX_SUPPORTED_ASM_MAJOR;
    private static final String ASM_BACKEND_VERSION = "ASM 9.9";

    static {
        // Probe maximum major version supported natively by the loaded ASM ClassReader
        int max = 65; // Default safe baseline (Java 21)
        try {
            // Test V25 (69), V24 (68), V23 (67), V22 (66), V21 (65)
            for (int candidate = 75; candidate >= 52; candidate--) {
                byte[] probe = createDummyClassBytes(candidate);
                try {
                    new ClassReader(probe);
                    max = candidate;
                    break;
                } catch (IllegalArgumentException ignored) {
                    // candidate too high for native ClassReader
                }
            }
        } catch (Throwable t) {
            max = 65;
        }
        MAX_SUPPORTED_ASM_MAJOR = max;
    }

    private BytecodeCompatibilityManager() {}

    /**
     * Metadata descriptor for a class file header.
     */
    public static final class ClassFileVersionInfo {
        public final String className;
        public final int majorVersion;
        public final int minorVersion;
        public final String javaVersion;
        public final boolean isClassFile;

        public ClassFileVersionInfo(String className, int majorVersion, int minorVersion, String javaVersion, boolean isClassFile) {
            this.className = className;
            this.majorVersion = majorVersion;
            this.minorVersion = minorVersion;
            this.javaVersion = javaVersion;
            this.isClassFile = isClassFile;
        }

        @Override
        public String toString() {
            return "ClassFileVersionInfo{" +
                    "class='" + className + '\'' +
                    ", major=" + majorVersion +
                    ", minor=" + minorVersion +
                    ", java='" + javaVersion + '\'' +
                    '}';
        }
    }

    /**
     * Actionable exception thrown when bytecode genuinely cannot be parsed or is corrupted.
     */
    public static class BytecodeVersionException extends RuntimeException {
        private final String className;
        private final int majorVersion;
        private final String targetJavaVersion;

        public BytecodeVersionException(String className, int majorVersion, String targetJavaVersion, String message) {
            super(formatMessage(className, majorVersion, targetJavaVersion, message));
            this.className = className;
            this.majorVersion = majorVersion;
            this.targetJavaVersion = targetJavaVersion;
        }

        public BytecodeVersionException(String className, int majorVersion, String targetJavaVersion, String message, Throwable cause) {
            super(formatMessage(className, majorVersion, targetJavaVersion, message), cause);
            this.className = className;
            this.majorVersion = majorVersion;
            this.targetJavaVersion = targetJavaVersion;
        }

        private static String formatMessage(String className, int majorVersion, String targetJavaVersion, String detail) {
            StringBuilder sb = new StringBuilder();
            sb.append("\n[Bastion Bytecode Compatibility Error]\n");
            sb.append("  Target class:       ").append(className != null ? className : "<unknown>").append("\n");
            sb.append("  Class file version: ").append(majorVersion > 0 ? String.valueOf(majorVersion) : "<invalid>").append("\n");
            sb.append("  Target Java version:").append(targetJavaVersion != null ? targetJavaVersion : "<unknown>").append("\n");
            sb.append("  ASM backend:        ").append(ASM_BACKEND_VERSION).append("\n");
            sb.append("  Error detail:       ").append(detail).append("\n");
            return sb.toString();
        }

        public String getClassName() { return className; }
        public int getMajorVersion() { return majorVersion; }
        public String getTargetJavaVersion() { return targetJavaVersion; }
    }

    /**
     * Maps JVM classfile major version to human-readable Java version string.
     * Supports legacy, current, and all future Java releases generically.
     */
    public static String mapMajorToJavaVersion(int majorVersion) {
        if (majorVersion < 45) return "pre-1.1 (" + majorVersion + ")";
        if (majorVersion == 45) return "1.1";
        if (majorVersion == 46) return "1.2";
        if (majorVersion == 47) return "1.3";
        if (majorVersion == 48) return "1.4";
        return String.valueOf(majorVersion - 44);
    }

    /**
     * Inspects the first 8 bytes of a classfile without allocating complex AST structures.
     */
    public static ClassFileVersionInfo inspect(byte[] classBytes, String fallbackName) {
        if (classBytes == null || classBytes.length < 8) {
            throw new BytecodeVersionException(fallbackName, 0, "unknown",
                    "File is too small to contain a valid JVM classfile header (" + (classBytes == null ? 0 : classBytes.length) + " bytes).");
        }

        int magic = ((classBytes[0] & 0xFF) << 24) |
                    ((classBytes[1] & 0xFF) << 16) |
                    ((classBytes[2] & 0xFF) << 8)  |
                    (classBytes[3] & 0xFF);

        if (magic != CLASS_MAGIC) {
            throw new BytecodeVersionException(fallbackName, 0, "unknown",
                    "Invalid classfile magic header: expected 0xCAFEBABE, got 0x" + Integer.toHexString(magic).toUpperCase());
        }

        int minor = ((classBytes[4] & 0xFF) << 8) | (classBytes[5] & 0xFF);
        int major = ((classBytes[6] & 0xFF) << 8) | (classBytes[7] & 0xFF);

        String javaVersion = mapMajorToJavaVersion(major);
        String className = extractInternalClassName(classBytes, fallbackName);

        return new ClassFileVersionInfo(className, major, minor, javaVersion, true);
    }

    /**
     * Creates an ASM ClassReader capable of reading bytecode of ANY Java version.
     * If the class version exceeds the current ASM library's native version constant,
     * this method dynamically adapts the class header for reading while tracking original metadata.
     */
    public static ClassReader createClassReader(byte[] classBytes, String entryName) {
        ClassFileVersionInfo info = inspect(classBytes, entryName);

        boolean needsAdaptation = info.majorVersion > MAX_SUPPORTED_ASM_MAJOR;
        String status = needsAdaptation ? "adapted (v" + info.majorVersion + " -> v" + MAX_SUPPORTED_ASM_MAJOR + ")" : "compatible";

        if (Boolean.getBoolean("bastion.verbose") || needsAdaptation) {
            System.out.println("[Bastion] Detected class: " + info.className);
            System.out.println("[Bastion] Class file version: " + info.majorVersion);
            System.out.println("[Bastion] Target Java version: " + info.javaVersion);
            System.out.println("[Bastion] ASM backend: " + ASM_BACKEND_VERSION);
            System.out.println("[Bastion] Bytecode parser: " + status);
            System.out.println("[Bastion] Continuing transformation...");
        }

        byte[] parseTarget = classBytes;
        if (needsAdaptation) {
            parseTarget = classBytes.clone();
            parseTarget[6] = (byte) ((MAX_SUPPORTED_ASM_MAJOR >> 8) & 0xFF);
            parseTarget[7] = (byte) (MAX_SUPPORTED_ASM_MAJOR & 0xFF);
        }

        try {
            return new ClassReader(parseTarget);
        } catch (IllegalArgumentException e) {
            // Fallback retry with safe baseline version
            if (!needsAdaptation) {
                try {
                    byte[] fallback = classBytes.clone();
                    fallback[6] = (byte) ((MAX_SUPPORTED_ASM_MAJOR >> 8) & 0xFF);
                    fallback[7] = (byte) (MAX_SUPPORTED_ASM_MAJOR & 0xFF);
                    return new ClassReader(fallback);
                } catch (Throwable ignored) {}
            }
            throw new BytecodeVersionException(info.className, info.majorVersion, info.javaVersion,
                    "ASM parser failed on class " + info.className + " (" + e.getMessage() + ")", e);
        } catch (Throwable t) {
            throw new BytecodeVersionException(info.className, info.majorVersion, info.javaVersion,
                    "Unrecoverable error parsing classfile: " + t.getMessage(), t);
        }
    }

    /**
     * Finalizes transformed class bytes by restoring the exact original classfile
     * major and minor version headers (e.g. Java 25 / 69).
     */
    public static byte[] finalizeClassBytes(byte[] originalClassBytes, byte[] transformedClassBytes) {
        if (originalClassBytes != null && originalClassBytes.length >= 8 &&
            transformedClassBytes != null && transformedClassBytes.length >= 8) {
            transformedClassBytes[4] = originalClassBytes[4];
            transformedClassBytes[5] = originalClassBytes[5];
            transformedClassBytes[6] = originalClassBytes[6];
            transformedClassBytes[7] = originalClassBytes[7];
        }
        return transformedClassBytes;
    }

    public static int getMaxSupportedAsmMajorVersion() {
        return MAX_SUPPORTED_ASM_MAJOR;
    }

    public static String getAsmBackendVersion() {
        return ASM_BACKEND_VERSION;
    }

    /**
     * Safely reads the class internal name from the constant pool without a full AST parse.
     */
    private static String extractInternalClassName(byte[] data, String fallback) {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(data))) {
            if (in.readInt() != CLASS_MAGIC) return fallback;
            in.readUnsignedShort(); // minor
            in.readUnsignedShort(); // major
            int cpCount = in.readUnsignedShort();
            String[] utf8 = new String[cpCount];
            int[] classInfo = new int[cpCount];

            for (int i = 1; i < cpCount; i++) {
                int tag = in.readUnsignedByte();
                switch (tag) {
                    case 1: // UTF8
                        utf8[i] = in.readUTF();
                        break;
                    case 7: // Class
                        classInfo[i] = in.readUnsignedShort();
                        break;
                    case 3: // Integer
                    case 4: // Float
                    case 9: // Fieldref
                    case 10: // Methodref
                    case 11: // InterfaceMethodref
                    case 12: // NameAndType
                    case 18: // InvokeDynamic
                        in.skipBytes(4);
                        break;
                    case 5: // Long
                    case 6: // Double
                        in.skipBytes(8);
                        i++; // Long and double take two slots
                        break;
                    case 8: // String
                    case 16: // MethodType
                    case 19: // Module
                    case 20: // Package
                        in.skipBytes(2);
                        break;
                    case 15: // MethodHandle
                        in.skipBytes(3);
                        break;
                    case 17: // Dynamic
                        in.skipBytes(4);
                        break;
                    default:
                        return fallback;
                }
            }

            in.readUnsignedShort(); // access flags
            int thisClassIdx = in.readUnsignedShort();
            if (thisClassIdx > 0 && thisClassIdx < cpCount) {
                int nameIdx = classInfo[thisClassIdx];
                if (nameIdx > 0 && nameIdx < cpCount && utf8[nameIdx] != null) {
                    return utf8[nameIdx];
                }
            }
        } catch (Throwable ignored) {}
        return fallback;
    }

    private static byte[] createDummyClassBytes(int majorVersion) {
        // Minimal valid class file for testing ClassReader support
        // public class Dummy extends java.lang.Object
        byte[] bytes = new byte[] {
            (byte)0xCA, (byte)0xFE, (byte)0xBA, (byte)0xBE, // magic
            0x00, 0x00,                                     // minor = 0
            (byte)((majorVersion >> 8) & 0xFF), (byte)(majorVersion & 0xFF), // major
            0x00, 0x05,                                     // cp count = 5
            0x07, 0x00, 0x02,                               // cp[1] = Class #2
            0x01, 0x00, 0x05, 0x44, 0x75, 0x6D, 0x6D, 0x79, // cp[2] = Utf8 "Dummy"
            0x07, 0x00, 0x04,                               // cp[3] = Class #4
            0x01, 0x00, 0x10, 0x6A, 0x61, 0x76, 0x61, 0x2F, // cp[4] = Utf8 "java/lang/Object"
            0x6C, 0x61, 0x6E, 0x67, 0x2F, 0x4F, 0x62, 0x6A, 0x65, 0x63, 0x74,
            0x00, 0x01,                                     // access = ACC_PUBLIC
            0x00, 0x01,                                     // this = cp[1]
            0x00, 0x03,                                     // super = cp[3]
            0x00, 0x00,                                     // interfaces count = 0
            0x00, 0x00,                                     // fields count = 0
            0x00, 0x00,                                     // methods count = 0
            0x00, 0x00                                      // attributes count = 0
        };
        return bytes;
    }

    /**
     * Remaps an internal class name (e.g. "bastion/BastionStrings" -> "com/example/rt_1234/b")
     * across all fields, methods, instructions, and type references in a class.
     */
    public static byte[] remapClass(byte[] classBytes, String oldName, String newName) {
        if (oldName == null || newName == null || oldName.equals(newName)) return classBytes;
        try {
            ClassReader cr = createClassReader(classBytes, oldName);
            ClassWriter cw = new ClassWriter(0);
            ClassRemapper remapper = new ClassRemapper(cw, new SimpleRemapper(oldName, newName));
            cr.accept(remapper, 0);
            return finalizeClassBytes(classBytes, cw.toByteArray());
        } catch (Exception e) {
            return classBytes;
        }
    }
}
