package dev.bastion.verify;

import java.util.ArrayList;
import java.util.List;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.SimpleVerifier;

/**
 * Type-precise bytecode verification gate shared by every transformation pass.
 *
 * <p>Why this exists: ASM's {@code BasicVerifier} collapses ALL reference and
 * array types to a single lattice value, so it silently accepts a frame that
 * declares {@code java/lang/Object} where the bytecode actually requires
 * {@code java/util/UUID}, {@code byte[]} or {@code char[]}. That is exactly the
 * shape of the Paper {@code VerifyError}s and R8 "Invalid stack map table"
 * failures Bastion was shipping: a control-flow transform routed disjoint
 * reference scopes through a common merge point, {@code COMPUTE_FRAMES} widened
 * the shared local slot to {@code Object}, and the reference-blind gate never
 * noticed. {@code SimpleVerifier} tracks precise reference/array types and
 * reproduces the JVM verifier's assignability checks, so it catches the defect
 * before the class is ever handed to R8 or Paper.
 *
 * <p>Unresolvable third-party/plugin types (not on the tool classpath) are
 * treated conservatively: the verifier cannot DISPROVE such a merge, so it is
 * permitted here and left to the writer's {@code getCommonSuperClass} guard
 * (which flags any Object-fallback merge it could not prove). Concrete JDK and
 * array types — which is what every reported failure involved — always resolve,
 * so genuine narrowing violations are still caught.
 */
public final class BytecodeVerifier {

    private BytecodeVerifier() {}

    /**
     * Verify every method of a written class using precise type analysis.
     *
     * @param classBytes the emitted class bytes (frames already computed)
     * @param entryName  jar entry / diagnostic name
     * @return {@code null} if every method is verifier-correct, else a short
     *         human-readable reason for the first failure found
     */
    public static String verifyClassBytes(byte[] classBytes, String entryName) {
        return verifyClassBytes(classBytes, entryName, dev.bastion.frames.Frames.auxLoader());
    }

    /** As {@link #verifyClassBytes(byte[], String)} but resolving types via {@code loader}. */
    public static String verifyClassBytes(byte[] classBytes, String entryName, ClassLoader loader) {
        final ClassNode cn;
        try {
            ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, entryName);
            cn = new ClassNode();
            cr.accept(cn, 0);
        } catch (Throwable t) {
            return "reparse_failed:" + t.getClass().getSimpleName();
        }
        for (MethodNode mn : cn.methods) {
            String r = verifyMethod(cn, mn, loader);
            if (r != null) return mn.name + mn.desc + " -> " + r;
        }
        return null;
    }

    /**
     * Write-time structural validation: run the emitted bytes through
     * {@link org.objectweb.asm.util.CheckClassAdapter} into a {@link
     * org.objectweb.asm.ClassWriter}, exactly as the final {@link JarVerifier}
     * does. This catches serialization-level corruption that the data-flow
     * {@link Analyzer} never triggers — dangling / mis-ordered
     * {@code LocalVariableTable} and exception-table labels, malformed descriptors,
     * bad frame shapes and switch/branch-target ownership — because those errors
     * are thrown while the class is being <em>rewritten</em>, not while it is being
     * analysed in memory. It never loads a referenced type, so it cannot
     * false-positive on classes whose supertypes are absent from the classpath.
     *
     * <p>Every mutating pass should call this on its output and revert the class to
     * its original bytes when it returns non-{@code null}, so a structurally invalid
     * class is never shipped (fail-closed).
     *
     * @return {@code null} if the class serializes cleanly, else a short reason.
     */
    public static String structuralError(byte[] classBytes, String entryName) {
        try {
            ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, entryName);
            org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(0);
            org.objectweb.asm.util.CheckClassAdapter cca =
                    new org.objectweb.asm.util.CheckClassAdapter(Opcodes.ASM9, cw, false) {};
            cr.accept(cca, 0);
            return null;
        } catch (Throwable t) {
            String m = t.getMessage();
            return "structural: " + t.getClass().getSimpleName()
                    + (m == null ? "" : ": " + m.replaceAll("\\s+", " ").trim());
        }
    }

    /**
     * Verify a single method with precise reference/array typing.
     *
     * @return {@code null} if the method passes, else a short failure reason.
     */
    public static String verifyMethod(ClassNode cn, MethodNode mn) {
        return verifyMethod(cn, mn, dev.bastion.frames.Frames.auxLoader());
    }

    /** As {@link #verifyMethod(ClassNode, MethodNode)} but resolving types via {@code loader}. */
    public static String verifyMethod(ClassNode cn, MethodNode mn, ClassLoader loader) {
        if (mn.instructions == null || mn.instructions.size() == 0) return null;
        if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return null;
        try {
            Type self = Type.getObjectType(cn.name);
            Type superType = Type.getObjectType(cn.superName == null ? "java/lang/Object" : cn.superName);
            List<Type> ifaces = new ArrayList<Type>();
            if (cn.interfaces != null) for (String i : cn.interfaces) ifaces.add(Type.getObjectType(i));
            boolean isInterface = (cn.access & Opcodes.ACC_INTERFACE) != 0;
            RelaxedVerifier verifier = new RelaxedVerifier(self, superType, ifaces, isInterface, loader);
            new Analyzer<BasicValue>(verifier).analyze(cn.name, mn);
            return null;
        } catch (Throwable t) {
            String m = t.getMessage();
            return t.getClass().getSimpleName() + (m == null ? "" : ": " + m.replaceAll("\\s+", " ").trim());
        }
    }

    /**
     * {@link SimpleVerifier} that is permissive ONLY when it cannot load a type
     * (third-party/plugin classes absent from the tool classpath). It never
     * relaxes a check it can actually decide, so JDK/array narrowing violations
     * — every reported failure — are still rejected.
     */
    static final class RelaxedVerifier extends SimpleVerifier {
        RelaxedVerifier(Type currentClass, Type currentSuperClass, List<Type> currentClassInterfaces, boolean isInterface) {
            this(currentClass, currentSuperClass, currentClassInterfaces, isInterface, dev.bastion.frames.Frames.auxLoader());
        }

        RelaxedVerifier(Type currentClass, Type currentSuperClass, List<Type> currentClassInterfaces, boolean isInterface, ClassLoader loader) {
            super(Opcodes.ASM9, currentClass, currentSuperClass, currentClassInterfaces, isInterface);
            // Resolve plugin/API types off the supplied classpath (the jar under
            // verification and any auxiliary API jars), so real narrowing violations
            // against third-party types are actually decided instead of permissively
            // passed — and the plugin's OWN renamed classes resolve too.
            setClassLoader(loader == null ? dev.bastion.frames.Frames.auxLoader() : loader);
        }

        @Override
        protected boolean isSubTypeOf(BasicValue value, BasicValue expected) {
            try {
                return super.isSubTypeOf(value, expected);
            } catch (Throwable unresolved) {
                // A type we cannot load: cannot disprove the relation, so allow it.
                return true;
            }
        }

        @Override
        public BasicValue merge(BasicValue v, BasicValue w) {
            try {
                return super.merge(v, w);
            } catch (Throwable unresolved) {
                // Unresolvable common supertype: widen to a plain reference. Any
                // frame that genuinely depended on this merge is separately
                // rejected by the writer's getCommonSuperClass guard.
                if (v == null || w == null) return BasicValue.UNINITIALIZED_VALUE;
                return BasicValue.REFERENCE_VALUE;
            }
        }
    }
}
