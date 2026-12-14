package dev.bastion.verify;

import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Validates that every method-invocation instruction references a constant-pool
 * entry of the correct type for its opcode, per the JVM specification (JVMS
 * §6.5 invoke*, §4.4.2 CONSTANT_Methodref / CONSTANT_InterfaceMethodref).
 *
 * <p>This is the check that the frame/type verifiers ({@link BytecodeVerifier},
 * {@code CheckClassAdapter}) structurally CANNOT make: in the ASM tree model the
 * Methodref-vs-InterfaceMethodref distinction is a single boolean
 * ({@link MethodInsnNode#itf}), and both the reader and the writer faithfully
 * round-trip whatever tag is present. A transform that flips an opcode without
 * fixing {@code itf} (or rebuilds an invocation with the wrong tag) produces a
 * class that reparses cleanly and passes data-flow verification, yet the real JVM
 * rejects at link time with:
 *
 * <pre>java.lang.IncompatibleClassChangeError:
 *   Method '...' must be Methodref constant</pre>
 *
 * <p>Invariants enforced (JVMS):
 * <ul>
 *   <li>{@code invokevirtual}  -&gt; MUST be Methodref (never an interface).</li>
 *   <li>{@code invokeinterface} -&gt; MUST be InterfaceMethodref.</li>
 *   <li>{@code invokestatic} / {@code invokespecial} -&gt; Methodref when the owner
 *       is a class, InterfaceMethodref when the owner is an interface (Java 8+
 *       interface {@code static}/{@code default}/{@code private} methods). The tag
 *       is therefore validated against the ACTUAL post-transformation owner kind,
 *       never inferred from the original symbolic reference.</li>
 * </ul>
 *
 * <p>The two contradictions that need no type resolution ({@code invokevirtual}
 * with an interface tag, {@code invokeinterface} with a class tag) are always
 * decided. The {@code invokestatic}/{@code invokespecial} tag check requires
 * knowing whether the owner is a class or an interface; that decision is
 * delegated to an {@link OwnerKind} resolver. When the owner cannot be resolved
 * (an absent third-party type) the tag check is skipped rather than guessed, so
 * this verifier never false-positives on classes whose owners are off-classpath.
 */
public final class InvocationReferenceVerifier {

    private InvocationReferenceVerifier() {}

    /** Decides whether an internal owner name is an interface. */
    public interface OwnerKind {
        /** @return TRUE if interface, FALSE if class/array, null if undecidable. */
        Boolean isInterface(String internalOwner);
    }

    /** A single invalid invocation, with everything needed to locate and fix it. */
    public static final class Finding {
        public final String className;
        public final String methodName;
        public final String methodDesc;
        public final int insnIndex;     // instruction index within the method
        public final String opcode;
        public final String owner;
        public final String name;
        public final String desc;
        public final String referenceType; // as currently emitted
        public final String reason;

        Finding(String className, String methodName, String methodDesc, int insnIndex,
                String opcode, String owner, String name, String desc, boolean itf, String reason) {
            this.className = className;
            this.methodName = methodName;
            this.methodDesc = methodDesc;
            this.insnIndex = insnIndex;
            this.opcode = opcode;
            this.owner = owner;
            this.name = name;
            this.desc = desc;
            this.referenceType = itf ? "CONSTANT_InterfaceMethodref" : "CONSTANT_Methodref";
            this.reason = reason;
        }

        @Override
        public String toString() {
            return className + "." + methodName + methodDesc
                    + " @insn#" + insnIndex
                    + " " + opcode + " " + owner + "." + name + desc
                    + " [ref=" + referenceType + "] : " + reason;
        }
    }

    /**
     * Verify with a classloader-backed owner resolver over {@code loader}.
     *
     * @return {@code null} if every invocation is valid, else a one-line reason
     *         for the FIRST hard violation (also see {@link #findAll}).
     */
    public static String verifyClassBytes(byte[] classBytes, String entryName, ClassLoader loader) {
        return verifyClassBytes(classBytes, entryName, classLoaderResolver(loader));
    }

    /** Verify with the default auxiliary classloader resolver. */
    public static String verifyClassBytes(byte[] classBytes, String entryName) {
        return verifyClassBytes(classBytes, entryName, dev.bastion.frames.Frames.auxLoader());
    }

    /** Verify with an explicit owner-kind resolver. */
    public static String verifyClassBytes(byte[] classBytes, String entryName, OwnerKind resolver) {
        List<Finding> findings = findAll(classBytes, entryName, resolver);
        return findings.isEmpty() ? null : findings.get(0).toString();
    }

    /** Full scan: every invalid invocation in the class. */
    public static List<Finding> findAll(byte[] classBytes, String entryName, OwnerKind resolver) {
        List<Finding> out = new ArrayList<Finding>();
        final ClassNode cn;
        try {
            ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, entryName);
            cn = new ClassNode();
            cr.accept(cn, 0);
        } catch (Throwable t) {
            out.add(new Finding(entryName, "<class>", "", -1, "<reparse>", "", "", "", false,
                    "reparse failed: " + t.getClass().getSimpleName()));
            return out;
        }
        if (resolver == null) resolver = classLoaderResolver(dev.bastion.frames.Frames.auxLoader());

        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            int idx = -1;
            for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                idx++;
                if (!(insn instanceof MethodInsnNode)) continue;
                MethodInsnNode min = (MethodInsnNode) insn;
                int op = min.getOpcode();
                String reason = check(op, min.itf, min.owner, resolver);
                if (reason != null) {
                    out.add(new Finding(cn.name, mn.name, mn.desc, idx, opcodeName(op),
                            min.owner, min.name, min.desc, min.itf, reason));
                }
            }
        }
        return out;
    }

    /**
     * The core decision. Returns a failure reason, or {@code null} if valid.
     */
    static String check(int opcode, boolean itf, String owner, OwnerKind resolver) {
        switch (opcode) {
            case Opcodes.INVOKEVIRTUAL:
                if (itf) {
                    return "invokevirtual requires a CONSTANT_Methodref but the reference is an "
                            + "InterfaceMethodref (itf=true)";
                }
                if (Boolean.TRUE.equals(resolver.isInterface(owner))) {
                    return "invokevirtual targets interface owner '" + owner
                            + "'; interface methods must use invokeinterface/invokestatic/invokespecial";
                }
                return null;

            case Opcodes.INVOKEINTERFACE:
                if (!itf) {
                    return "invokeinterface requires a CONSTANT_InterfaceMethodref but the reference is a "
                            + "Methodref (itf=false)";
                }
                if (Boolean.FALSE.equals(resolver.isInterface(owner))) {
                    return "invokeinterface targets class owner '" + owner
                            + "'; a class method must use invokevirtual/invokestatic/invokespecial";
                }
                return null;

            case Opcodes.INVOKESTATIC:
            case Opcodes.INVOKESPECIAL: {
                Boolean iface = resolver.isInterface(owner);
                if (iface == null) return null; // owner off-classpath: do not guess
                if (iface.booleanValue() && !itf) {
                    return opcodeName(opcode) + " on interface owner '" + owner
                            + "' requires a CONSTANT_InterfaceMethodref but the reference is a Methodref (itf=false)";
                }
                if (!iface.booleanValue() && itf) {
                    // The exact Vault failure: an invokestatic to a concrete class
                    // carrying an InterfaceMethodref tag.
                    return opcodeName(opcode) + " on class owner '" + owner
                            + "' requires a CONSTANT_Methodref but the reference is an InterfaceMethodref (itf=true)";
                }
                return null;
            }
            default:
                return null; // not an invoke*
        }
    }

    /** Owner resolver backed by a classloader (reflective interface test). */
    public static OwnerKind classLoaderResolver(final ClassLoader loader) {
        final ClassLoader cl = (loader == null) ? dev.bastion.frames.Frames.auxLoader() : loader;
        return new OwnerKind() {
            @Override
            public Boolean isInterface(String internalOwner) {
                if (internalOwner == null || internalOwner.isEmpty()) return null;
                if (internalOwner.charAt(0) == '[') return Boolean.FALSE; // array: behaves as a class
                try {
                    Class<?> c = Class.forName(internalOwner.replace('/', '.'), false, cl);
                    return Boolean.valueOf(Modifier.isInterface(c.getModifiers()));
                } catch (Throwable t) {
                    return null; // undecidable
                }
            }
        };
    }

    /**
     * Resolver that answers for a fixed set of known-concrete (non-interface)
     * owners and defers to {@code fallback} for everything else. Used at phase
     * boundaries where a freshly-generated accessor class is not yet on any
     * classpath but is known to be a concrete class.
     */
    public static OwnerKind knownClassResolver(final OwnerKind fallback, final String... concreteClassOwners) {
        final java.util.Set<String> classes = new java.util.HashSet<String>();
        for (String c : concreteClassOwners) if (c != null) classes.add(c);
        return new OwnerKind() {
            @Override
            public Boolean isInterface(String internalOwner) {
                if (classes.contains(internalOwner)) return Boolean.FALSE;
                return fallback == null ? null : fallback.isInterface(internalOwner);
            }
        };
    }

    static String opcodeName(int op) {
        switch (op) {
            case Opcodes.INVOKEVIRTUAL:   return "invokevirtual";
            case Opcodes.INVOKESTATIC:    return "invokestatic";
            case Opcodes.INVOKESPECIAL:   return "invokespecial";
            case Opcodes.INVOKEINTERFACE: return "invokeinterface";
            default:                      return "opcode#" + op;
        }
    }
}
