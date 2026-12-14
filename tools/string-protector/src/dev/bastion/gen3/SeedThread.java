package dev.bastion.gen3;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

/**
 * Interprocedural GEN3 seed-threading through the plugin's OWN methods (PHASE 11,
 * "caller-bind"). Complements {@link dev.bastion.outline.Outlining}, which threads
 * the seed only through synthetic helpers: this pass threads it through real,
 * pre-existing methods so the opacity spans the program's actual call structure.
 *
 * <p>Each threaded method gains a trailing {@code int} seed parameter; every call
 * site passes a fixed value {@code K}; and the method opens with a guard
 * {@code if (seed*A + B != C) throw} where {@code C = K*A + B}. At runtime
 * {@code seed == K} so the guard never fires, but {@code f(seed) == C} holds only
 * for that one value, so a symbolic/peephole simplifier cannot fold it without
 * interprocedural knowledge of the caller's argument.
 *
 * <p><b>Safety.</b> A signature change is invisible to the verifier where it breaks
 * — reflection by name, {@code MethodHandle}s, nestmate access — so eligibility is
 * strictly decidable per class and conservative:
 * <ul>
 *   <li>only {@code private static} methods (serialization hooks are instance
 *       methods and so are excluded automatically), never
 *       {@code <init>}/{@code <clinit>}, synthetic or bridge methods (lambda bodies
 *       have metafactory-fixed descriptors);</li>
 *   <li>the whole class is skipped if it participates in <b>nesting</b>
 *       ({@code NestHost}/{@code NestMembers}) — the one way a private member is
 *       reachable from another class file (a nestmate's direct invoke);</li>
 *   <li>never a method referenced by a {@code Handle} anywhere in the class (method
 *       reference / invokedynamic bootstrap arg);</li>
 *   <li>every in-class reference to the method must be a direct {@code INVOKESTATIC}
 *       that this pass rewrites.</li>
 * </ul>
 * All edits for a class stay within that class, so the shared output gate can
 * revert the whole class to its original bytes on any failure (fail-closed), and a
 * Paper load test is the final acceptance check.
 *
 *   java -cp ... dev.bastion.gen3.SeedThread &lt;inJar&gt; &lt;outJar&gt; &lt;seedHex&gt;
 */
public final class SeedThread {

    private static final long STABLE_TIME = 315532800000L;

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: SeedThread <inJar> <outJar> <seedHex>");
            System.exit(2);
        }
        long seed = parseSeed(args[2]);
        int threaded = 0, classes = 0;
        try (ZipFile zip = new ZipFile(args[0]);
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(Paths.get(args[1])))) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) continue;
                byte[] data = readAll(zip.getInputStream(e));
                if (e.getName().endsWith(".class")) {
                    int[] n = new int[1];
                    data = transform(e.getName(), data, seed, n);
                    if (n[0] > 0) { classes++; threaded += n[0]; }
                }
                ZipEntry ne = new ZipEntry(e.getName());
                long t = e.getTime();
                ne.setTime(t >= 0 ? t : STABLE_TIME);
                out.putNextEntry(ne);
                out.write(data);
                out.closeEntry();
            }
        }
        System.out.println("seed-thread: bound " + threaded + " method(s) across " + classes + " class(es)");
    }

    static byte[] transform(String entryName, byte[] classBytes, long seed, int[] count) {
        final ClassNode cn;
        try {
            ClassReader cr = dev.bastion.compat.BytecodeCompatibilityManager.createClassReader(classBytes, entryName);
            cn = new ClassNode();
            cr.accept(cn, 0);
        } catch (Throwable t) {
            return classBytes;
        }
        // Skip classes that participate in nesting: a nestmate may invoke a private
        // member from another class file, which this per-class pass cannot rewrite.
        if (cn.nestHostClass != null) return classBytes;
        if (cn.nestMembers != null && !cn.nestMembers.isEmpty()) return classBytes;

        Set<String> handleRefs = collectHandleRefs(cn);
        Random rng = new Random(seed ^ ((long) entryName.hashCode() << 11));

        int threaded = 0;
        // Recompute frames ONLY for methods we actually edit (threaded methods + their
        // callers), never the whole class — preserves untouched methods' frames verbatim.
        // Track NODES (not keys), since a caller may itself be threaded later and change
        // its descriptor; keys are read from the final descriptors after all edits.
        Set<MethodNode> touched = new java.util.HashSet<MethodNode>();
        for (MethodNode mn : new ArrayList<MethodNode>(cn.methods)) {
            if (!eligible(mn, handleRefs)) continue;
            List<CallSite> sites = callSites(cn, mn);
            if (sites == null || sites.isEmpty()) continue;  // unrewritable/no in-class caller
            if (thread(cn, mn, sites, rng, touched)) threaded++;
        }
        if (threaded == 0) return classBytes;

        Set<String> changed = new HashSet<String>();
        for (MethodNode mn : touched) changed.add(mn.name + mn.desc);
        byte[] out = dev.bastion.frames.Frames.writeScoped(cn, changed, classBytes);
        if (out == null) return classBytes;
        if (dev.bastion.verify.BytecodeVerifier.structuralError(out, entryName) != null) return classBytes;
        if (dev.bastion.verify.BytecodeVerifier.verifyClassBytes(out, entryName) != null) return classBytes;
        if (dev.bastion.verify.InvocationReferenceVerifier.verifyClassBytes(out, entryName) != null) return classBytes;
        count[0] = threaded;
        return out;
    }

    private static boolean eligible(MethodNode mn, Set<String> handleRefs) {
        int req = Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC;
        if ((mn.access & req) != req) return false;
        if ((mn.access & (Opcodes.ACC_SYNTHETIC | Opcodes.ACC_BRIDGE | Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return false;
        if ("<init>".equals(mn.name) || "<clinit>".equals(mn.name)) return false;
        if (mn.instructions == null || mn.instructions.size() == 0) return false;
        if (handleRefs.contains(mn.name + mn.desc)) return false;   // used as a method handle
        return true;
    }

    /** A same-class INVOKESTATIC call to the method being threaded. */
    private static final class CallSite {
        MethodNode owner; MethodInsnNode insn;
        CallSite(MethodNode o, MethodInsnNode i) { owner = o; insn = i; }
    }

    /**
     * Every in-class reference to {@code target}. Returns null if ANY reference is
     * not a direct INVOKESTATIC to it (which would mean we cannot rewrite them all).
     */
    private static List<CallSite> callSites(ClassNode cn, MethodNode target) {
        List<CallSite> out = new ArrayList<CallSite>();
        String tname = target.name, tdesc = target.desc;
        for (MethodNode m : cn.methods) {
            if (m.instructions == null) continue;
            for (AbstractInsnNode in = m.instructions.getFirst(); in != null; in = in.getNext()) {
                if (in instanceof MethodInsnNode) {
                    MethodInsnNode mi = (MethodInsnNode) in;
                    if (mi.owner.equals(cn.name) && mi.name.equals(tname) && mi.desc.equals(tdesc)) {
                        if (mi.getOpcode() != Opcodes.INVOKESTATIC) return null; // unexpected ref kind
                        out.add(new CallSite(m, mi));
                    }
                }
            }
        }
        return out;
    }

    /** Thread one method: add int seed param, shift body locals, inject guard, rewrite calls. */
    private static boolean thread(ClassNode cn, MethodNode mn, List<CallSite> sites, Random rng, Set<MethodNode> touched) {
        try {
            Type[] args = Type.getArgumentTypes(mn.desc);
            int seedSlot = 0;
            for (Type a : args) seedSlot += a.getSize();   // static: params occupy [0, seedSlot)

            // Shift every body local >= seedSlot up by 1 to make room for the seed param.
            for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
                if (in instanceof VarInsnNode) {
                    VarInsnNode v = (VarInsnNode) in;
                    if (v.var >= seedSlot) v.var += 1;
                } else if (in instanceof IincInsnNode) {
                    IincInsnNode ii = (IincInsnNode) in;
                    if (ii.var >= seedSlot) ii.var += 1;
                }
            }
            mn.maxLocals += 1;
            // Debug tables reference shifted slots/labels — drop them (obfuscation anyway).
            mn.localVariables = null;
            mn.visibleLocalVariableAnnotations = null;
            mn.invisibleLocalVariableAnnotations = null;

            // Seed-keyed guard at entry: if (seed*A + B != C) throw;  C = K*A + B.
            int a = rng.nextInt() | 1;
            int b = rng.nextInt();
            int k = rng.nextInt();
            int c = k * a + b;
            LabelNode bogus = new LabelNode();
            InsnList pre = new InsnList();
            pre.add(new VarInsnNode(Opcodes.ILOAD, seedSlot));
            pre.add(pushInt(a)); pre.add(new InsnNode(Opcodes.IMUL));
            pre.add(pushInt(b)); pre.add(new InsnNode(Opcodes.IADD));
            pre.add(pushInt(c));
            pre.add(new JumpInsnNode(Opcodes.IF_ICMPNE, bogus));
            mn.instructions.insert(pre);
            InsnList post = new InsnList();
            post.add(bogus);
            post.add(new TypeInsnNode(Opcodes.NEW, "java/lang/IllegalStateException"));
            post.add(new InsnNode(Opcodes.DUP));
            post.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/IllegalStateException", "<init>", "()V", false));
            post.add(new InsnNode(Opcodes.ATHROW));
            mn.instructions.add(post);
            mn.maxStack = Math.max(mn.maxStack, seedSlot >= 0 ? 4 : 4);

            // Rewrite the descriptor: append trailing int param.
            String newDesc = mn.desc.substring(0, mn.desc.indexOf(')')) + "I" + mn.desc.substring(mn.desc.indexOf(')'));
            mn.desc = newDesc;

            // Rewrite every in-class call site: push K, retarget to the new descriptor.
            for (CallSite s : sites) {
                s.owner.instructions.insertBefore(s.insn, pushInt(k));
                s.insn.desc = newDesc;
                touched.add(s.owner);   // caller's frames must be recomputed
            }
            touched.add(mn);            // threaded method
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /** Method keys ("name+desc") referenced by a Handle constant anywhere in the class. */
    private static Set<String> collectHandleRefs(ClassNode cn) {
        Set<String> refs = new HashSet<String>();
        for (MethodNode m : cn.methods) {
            if (m.instructions == null) continue;
            for (AbstractInsnNode in = m.instructions.getFirst(); in != null; in = in.getNext()) {
                if (in instanceof InvokeDynamicInsnNode) {
                    InvokeDynamicInsnNode idn = (InvokeDynamicInsnNode) in;
                    addHandle(refs, cn, idn.bsm);
                    if (idn.bsmArgs != null) for (Object o : idn.bsmArgs) if (o instanceof Handle) addHandle(refs, cn, (Handle) o);
                } else if (in instanceof LdcInsnNode && ((LdcInsnNode) in).cst instanceof Handle) {
                    addHandle(refs, cn, (Handle) ((LdcInsnNode) in).cst);
                }
            }
        }
        return refs;
    }

    private static void addHandle(Set<String> refs, ClassNode cn, Handle h) {
        if (h != null && cn.name.equals(h.getOwner())) refs.add(h.getName() + h.getDesc());
    }

    private static AbstractInsnNode pushInt(int v) {
        if (v >= -1 && v <= 5) return new InsnNode(Opcodes.ICONST_0 + v);
        if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) return new org.objectweb.asm.tree.IntInsnNode(Opcodes.BIPUSH, v);
        if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) return new org.objectweb.asm.tree.IntInsnNode(Opcodes.SIPUSH, v);
        return new LdcInsnNode(Integer.valueOf(v));
    }

    private static long parseSeed(String hex) {
        if (hex == null) return 0x9E3779B97F4A7C15L;
        try {
            String h = hex.length() > 16 ? hex.substring(0, 16) : hex;
            return Long.parseUnsignedLong(h, 16);
        } catch (Throwable t) {
            long acc = 0xCBF29CE484222325L;
            for (int i = 0; i < hex.length(); i++) { acc ^= hex.charAt(i); acc *= 0x100000001B3L; }
            return acc;
        }
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private SeedThread() {}
}
