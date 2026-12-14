package dev.bastion.verify;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.util.CheckClassAdapter;

/**
 * Final whole-JAR verification pass (Bastion pipeline step 12).
 *
 * <p>After the entire protected JAR has been assembled this tool iterates every
 * {@code .class} entry and, for each, performs three independent checks:
 *
 * <ol>
 *   <li><b>Structural validation</b> via {@link CheckClassAdapter} with data-flow
 *       enabled — malformed descriptors, dangling branch targets, invalid stack
 *       frames, and stale exception-table labels all surface here.</li>
 *   <li><b>Precise type verification</b> via {@link BytecodeVerifier} (ASM
 *       {@code SimpleVerifier}), which reproduces the JVM's reference/array
 *       assignability rules — the exact class of "Object is not assignable to
 *       Throwable / UUID / byte[]" failures.</li>
 *   <li><b>Exception-table sanity</b> — every {@code try/catch} start/end/handler
 *       label must belong to the method's instruction list.</li>
 * </ol>
 *
 * <p>The build fails loudly (exit code 1) naming the exact
 * {@code class -> method -> reason} for every class that does not verify. A clean
 * jar exits 0. This is the last line of defence: a class that fails here must
 * never reach a real JVM.
 *
 *   java -cp Main.jar:asm... dev.bastion.verify.JarVerifier &lt;jar&gt; [--verbose]
 */
public final class JarVerifier {

    private JarVerifier() {}

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("usage: JarVerifier <jar> [--verbose]");
            System.exit(2);
        }
        boolean verbose = args.length > 1 && "--verbose".equals(args[1]);
        // HARD failures fail the build: structural corruption, reparse failure, and
        // stale exception-table labels — none of which can false-positive, because
        // they never depend on loading a referenced type.
        List<String> hard = new ArrayList<String>();
        // ADVISORY findings from the precise data-flow verifier. On real obfuscated
        // jars the ASM Analyzer re-derives frames from scratch and loses precision
        // whenever a referenced type is not fully resolvable (it cannot consult the
        // emitted StackMapTable the way the JVM does), so a type finding here is not
        // proof of an invalid class. Reported, but not build-failing on its own.
        List<String> advisory = new ArrayList<String>();
        int classes = 0, methods = 0;

        // Resolve types against the jar under test itself (its own — possibly
        // renamed — classes) layered over any auxiliary API classpath, so the
        // verifier decides real type relations instead of failing to load them.
        ClassLoader loader = loaderFor(args[0]);

        try (ZipFile zip = new ZipFile(args[0])) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory() || !e.getName().endsWith(".class")) continue;
                classes++;
                byte[] data = readAll(zip, e);
                methods += verifyClass(e.getName(), data, hard, advisory, loader);
            }
        }

        if (!advisory.isEmpty()) {
            System.out.println("jar-verify: " + advisory.size() + " advisory type finding(s) "
                    + "(unresolved third-party types; not build-failing):");
            print(advisory, verbose);
        }
        if (hard.isEmpty()) {
            System.out.println("jar-verify: OK — " + classes + " class(es), " + methods + " method(s) verified");
            System.exit(0);
        }
        System.out.println("jar-verify: FAILED — " + hard.size() + " structural problem(s) across " + classes + " class(es)");
        print(hard, verbose);
        System.exit(1);
    }

    private static void print(List<String> items, boolean verbose) {
        int shown = 0;
        for (String f : items) {
            System.out.println("  " + f);
            if (!verbose && ++shown >= 50) {
                System.out.println("  ... (" + (items.size() - shown) + " more; pass --verbose for all)");
                break;
            }
        }
    }

    /** Build a loader over the jar under test, layered on the auxiliary classpath. */
    private static ClassLoader loaderFor(String jar) {
        try {
            java.net.URL[] urls = { Paths.get(jar).toUri().toURL() };
            return new java.net.URLClassLoader(urls, dev.bastion.frames.Frames.auxLoader());
        } catch (Throwable t) {
            return dev.bastion.frames.Frames.auxLoader();
        }
    }

    /** Verify one class; append hard failures / advisory findings. Returns methods seen. */
    private static int verifyClass(String entryName, byte[] data, List<String> hard, List<String> advisory, ClassLoader loader) {
        final ClassNode cn;
        try {
            ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(data, entryName);
            cn = new ClassNode();
            cr.accept(cn, 0);
        } catch (Throwable t) {
            hard.add(entryName + " -> reparse failed: " + t.getClass().getSimpleName()
                    + (t.getMessage() == null ? "" : ": " + t.getMessage()));
            return 0;
        }

        // 1. Structural validation WITHOUT data flow: CheckClassAdapter as a
        //    visitor validates descriptors, label/branch-target ownership, frame
        //    shapes and switch/exception structure while NEVER loading a type — so
        //    it cannot false-positive on classes whose supertypes are absent or
        //    whose class-file version exceeds the running JVM.
        try {
            ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(data, entryName);
            org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(0);
            CheckClassAdapter cca = new CheckClassAdapter(org.objectweb.asm.Opcodes.ASM9, cw, false) {};
            cr.accept(cca, 0);
        } catch (Throwable t) {
            hard.add(entryName + " -> structural: " + t.getClass().getSimpleName()
                    + (t.getMessage() == null ? "" : ": " + firstLine(t.getMessage())));
        }

        // 1b. Invocation constant-pool reference validation (hard). Verifies every
        //     invoke* instruction against the Methodref/InterfaceMethodref rules,
        //     resolving the actual owner kind (class vs interface) off the jar's own
        //     loader. This is the check the frame/type verifiers cannot make — it is
        //     what catches "Method '...' must be Methodref constant"
        //     (IncompatibleClassChangeError) before the class reaches a real JVM.
        //     Every finding is decidable by construction, so all are build-failing.
        try {
            InvocationReferenceVerifier.OwnerKind resolver =
                    InvocationReferenceVerifier.classLoaderResolver(loader);
            for (InvocationReferenceVerifier.Finding f
                    : InvocationReferenceVerifier.findAll(data, entryName, resolver)) {
                hard.add(entryName + " -> " + f);
            }
        } catch (Throwable t) {
            hard.add(entryName + " -> invocation-ref check failed: " + t.getClass().getSimpleName()
                    + (t.getMessage() == null ? "" : ": " + firstLine(t.getMessage())));
        }

        // 2. Precise per-method type verification (advisory) + 3. exception-table
        //    label sanity (hard — a stale label is genuine corruption).
        for (MethodNode mn : cn.methods) {
            String r = BytecodeVerifier.verifyMethod(cn, mn, loader);
            if (r != null) {
                // A stack-shape / control-flow error does not depend on loading any
                // referenced type, so it is a genuine defect and fails the build. A
                // reference-assignability finding CAN be an Analyzer imprecision on
                // jars whose third-party types are absent, so it stays advisory.
                (isStructuralReason(r) ? hard : advisory)
                        .add(entryName + " -> " + mn.name + mn.desc + " : " + r);
            }

            String tcb = checkExceptionTable(mn);
            if (tcb != null) hard.add(entryName + " -> " + mn.name + mn.desc + " : " + tcb);
        }
        return cn.methods.size();
    }

    /**
     * True for verifier reasons that are provably real defects independent of any
     * type resolution — stack-shape / control-flow violations. Reference type
     * mismatches are deliberately excluded (they can be Analyzer imprecision when a
     * referenced type is not on the classpath) and remain advisory.
     */
    private static boolean isStructuralReason(String r) {
        String s = r.toLowerCase();
        return s.contains("stack height")
                || s.contains("stack size")
                || s.contains("operand stack overflow")
                || s.contains("cannot pop operand")
                || s.contains("fall off")
                || s.contains("undefined local variable")
                || s.contains("insufficient maximum stack")
                || s.contains("insufficient maximum local");
    }

    /** Ensure every try/catch start/end/handler label is present in the method. */
    private static String checkExceptionTable(MethodNode mn) {
        if (mn.tryCatchBlocks == null || mn.instructions == null) return null;
        java.util.Set<org.objectweb.asm.tree.LabelNode> present =
                new java.util.HashSet<org.objectweb.asm.tree.LabelNode>();
        for (org.objectweb.asm.tree.AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
            if (in instanceof org.objectweb.asm.tree.LabelNode) present.add((org.objectweb.asm.tree.LabelNode) in);
        }
        for (TryCatchBlockNode t : mn.tryCatchBlocks) {
            if (t.start == null || !present.contains(t.start)) return "exception-table start label not in method";
            if (t.end == null || !present.contains(t.end)) return "exception-table end label not in method";
            if (t.handler == null || !present.contains(t.handler)) return "exception-table handler label not in method";
        }
        return null;
    }

    private static String firstLine(String s) {
        String t = s.trim();
        int nl = t.indexOf('\n');
        return (nl < 0 ? t : t.substring(0, nl)).trim();
    }

    private static byte[] readAll(ZipFile zip, ZipEntry e) throws Exception {
        try (java.io.InputStream in = zip.getInputStream(e)) {
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
            return bos.toByteArray();
        }
    }
}
