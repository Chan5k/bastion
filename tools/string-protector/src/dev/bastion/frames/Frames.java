package dev.bastion.frames;

import java.io.File;
import java.net.URL;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Shared, verifier-correct frame (StackMapTable) recomputation core for every
 * Bastion control-flow pass.
 *
 * <p>Two architectural guarantees, both required to emit JVM-valid bytecode for
 * arbitrary plugins:
 *
 * <ol>
 *   <li><b>Scoped recomputation.</b> A StackMapTable is a <em>derived</em>
 *       artifact — it may only be recomputed for methods whose control flow a
 *       transform actually changed. This class recomputes frames for exactly the
 *       set of changed methods and leaves every other method's original frames
 *       byte-for-byte intact. That is the difference between a correct emitter
 *       and the old whole-class {@code COMPUTE_FRAMES} write, which re-derived
 *       frames for <em>untouched</em> methods too — including methods with
 *       exception handlers — and could widen a precise verifier type to
 *       {@code java/lang/Object}, producing the classic
 *       "Type 'java/lang/Object' is not assignable to 'java/lang/Throwable'"
 *       load-time {@code VerifyError} at a handler entry.</li>
 *
 *   <li><b>Hierarchy-aware merges.</b> Frame merges must resolve the real common
 *       supertype. When the plugin's own classes / third-party API (Bukkit,
 *       Paper, Kotlin stdlib, …) are supplied on an auxiliary classpath
 *       ({@code BASTION_AUX_CLASSPATH} env or {@code -Dbastion.aux.classpath}),
 *       {@link HierarchyWriter} resolves them and computes the correct verifier
 *       type instead of falling back to {@code Object}. When a type genuinely
 *       cannot be resolved the writer records it and the caller fails closed
 *       (restores the original method), so an unprovable frame is never shipped.</li>
 * </ol>
 */
public final class Frames {

    private Frames() {}

    // --- auxiliary classpath (plugin + API jars) -----------------------------

    private static volatile ClassLoader AUX = buildAuxLoader();

    private static ClassLoader buildAuxLoader() {
        String cp = System.getProperty("bastion.aux.classpath");
        if (cp == null || cp.isEmpty()) cp = System.getenv("BASTION_AUX_CLASSPATH");
        ClassLoader parent = Frames.class.getClassLoader();
        if (cp == null || cp.isEmpty()) return parent;
        List<URL> urls = new ArrayList<URL>();
        for (String part : cp.split(java.util.regex.Pattern.quote(File.pathSeparator))) {
            String t = part.trim();
            if (t.isEmpty()) continue;
            try {
                urls.add(Paths.get(t).toUri().toURL());
            } catch (Throwable ignore) { /* skip malformed entry */ }
        }
        if (urls.isEmpty()) return parent;
        try {
            return new java.net.URLClassLoader(urls.toArray(new URL[0]), parent);
        } catch (Throwable t) {
            return parent;
        }
    }

    /** The class loader used to resolve plugin/API type hierarchy (never null). */
    public static ClassLoader auxLoader() {
        return AUX;
    }

    // --- hierarchy-aware writer ----------------------------------------------

    /**
     * {@link ClassWriter} that resolves the common-supertype of two internal
     * types using the auxiliary classpath and a knowledge of the class currently
     * being written (whose own name is not loadable). Any merge it cannot prove
     * sets {@link #unresolvable} and returns {@code Object}; the caller then
     * refuses to ship the class.
     */
    public static final class HierarchyWriter extends ClassWriter {
        public boolean unresolvable = false;
        private final String selfName;
        private final String selfSuper;
        private final ClassLoader loader;

        public HierarchyWriter(int flags, ClassNode selfClass, ClassLoader loader) {
            super(flags);
            this.selfName = selfClass == null ? null : selfClass.name;
            this.selfSuper = selfClass == null || selfClass.superName == null
                    ? "java/lang/Object" : selfClass.superName;
            this.loader = loader == null ? auxLoader() : loader;
        }

        @Override
        protected ClassLoader getClassLoader() {
            return loader;
        }

        @Override
        protected String getCommonSuperClass(String type1, String type2) {
            if (type1.equals(type2)) return type1;
            if ("java/lang/Object".equals(type1) || "java/lang/Object".equals(type2)) {
                return "java/lang/Object";
            }
            // The class under construction is not loadable; stand in its (loadable)
            // superclass. This is a safe over-approximation for frame types — an
            // over-wide merge is still caught by the post-write verifier gate.
            String r1 = selfName != null && selfName.equals(type1) ? selfSuper : type1;
            String r2 = selfName != null && selfName.equals(type2) ? selfSuper : type2;
            if (r1.equals(r2)) return r1;
            try {
                return super.getCommonSuperClass(r1, r2);
            } catch (Throwable unresolved) {
                // One side is a type the auxiliary classpath cannot load: we cannot
                // prove the correct common supertype. Flag it; the caller fails closed.
                unresolvable = true;
                return "java/lang/Object";
            }
        }
    }

    // --- scoped frame recomputation ------------------------------------------

    /**
     * Recompute frames for {@code changedKeys} only, then write the whole class
     * preserving every untouched method's original StackMapTable.
     *
     * @param cn          the class to write (already transformed in place)
     * @param changedKeys method identity keys ({@code name + desc}) whose control
     *                    flow a transform altered and whose frames must be
     *                    recomputed; every other method keeps its frames verbatim
     * @param originalBytes original class bytes, for version-header preservation
     * @return the emitted bytes, or {@code null} if any changed method's frames
     *         could not be proven (caller must fall back to the original class)
     */
    public static byte[] writeScoped(ClassNode cn, Set<String> changedKeys, byte[] originalBytes) {
        ClassLoader loader = auxLoader();
        // 1. Materialize recomputed frames for each changed method in isolation, so
        //    the whole-class write can then use COMPUTE_MAXS (which preserves the
        //    frames already attached to every method, changed and unchanged alike).
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null || mn.instructions.size() == 0) continue;
            String key = mn.name + mn.desc;
            if (changedKeys != null && !changedKeys.contains(key)) continue;
            if (!materialize(cn, mn, loader)) return null;
        }
        // 2. Whole-class write: COMPUTE_MAXS only. Untouched methods keep their
        //    original frames; changed methods keep the frames materialized above.
        try {
            HierarchyWriter cw = new HierarchyWriter(ClassWriter.COMPUTE_MAXS, cn, loader);
            cn.accept(cw);
            if (cw.unresolvable) return null;
            return dev.bastion.compat.BytecodeCompatibilityManager.finalizeClassBytes(originalBytes, cw.toByteArray());
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * Recompute {@code mn}'s frames by writing a single-method carrier class with
     * {@code COMPUTE_FRAMES} and reading the frames back in as {@link
     * org.objectweb.asm.tree.FrameNode}s. Returns false (fail closed) if the
     * frames cannot be proven with the available hierarchy.
     */
    private static boolean materialize(ClassNode cn, MethodNode mn, ClassLoader loader) {
        try {
            ClassNode carrier = new ClassNode();
            carrier.version = cn.version;
            carrier.access = cn.access & ~org.objectweb.asm.Opcodes.ACC_INTERFACE
                    & ~org.objectweb.asm.Opcodes.ACC_ANNOTATION
                    & ~org.objectweb.asm.Opcodes.ACC_ABSTRACT;
            carrier.name = cn.name;
            carrier.superName = cn.superName == null ? "java/lang/Object" : cn.superName;
            carrier.interfaces = cn.interfaces;
            carrier.methods.add(mn);

            HierarchyWriter cw = new HierarchyWriter(
                    ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS, cn, loader);
            carrier.accept(cw);
            if (cw.unresolvable) return false;
            byte[] bytes = cw.toByteArray();

            ClassReader cr = new ClassReader(bytes);
            ClassNode rb = new ClassNode();
            cr.accept(rb, 0);
            MethodNode recomputed = null;
            for (MethodNode m : rb.methods) {
                if (m.name.equals(mn.name) && m.desc.equals(mn.desc)) { recomputed = m; break; }
            }
            if (recomputed == null) return false;
            mn.instructions = recomputed.instructions;
            mn.maxStack = recomputed.maxStack;
            mn.maxLocals = recomputed.maxLocals;
            // The read-back created a FRESH set of LabelNode objects for the new
            // instruction list, so EVERY structure that references labels must be
            // taken from the read-back too — otherwise it still points at the old
            // labels, which are no longer in the instruction list, and the class
            // fails to serialize ("Invalid start/end label — must be visited first").
            //   - tryCatchBlocks: handler table (start/end/handler labels)
            //   - localVariables: LocalVariableTable scope (start/end labels)
            //   - {visible,invisible}LocalVariableAnnotations: TypeAnnotation ranges
            mn.tryCatchBlocks = recomputed.tryCatchBlocks;
            mn.localVariables = recomputed.localVariables;
            mn.visibleLocalVariableAnnotations = recomputed.visibleLocalVariableAnnotations;
            mn.invisibleLocalVariableAnnotations = recomputed.invisibleLocalVariableAnnotations;
            return true;
        } catch (Throwable t) {
            return false;
        }
    }
}
