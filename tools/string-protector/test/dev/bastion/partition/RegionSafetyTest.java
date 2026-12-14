package dev.bastion.partition;

import java.util.List;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Unit tests for {@link RegionSafety}: the region analyzer must find empty-stack
 * interior points in a plain method, and must EXCLUDE points inside try/catch
 * ranges, synchronized regions, and a constructor's pre-super region — the exact
 * boundaries the prompt says method partitioning must never cross.
 */
public final class RegionSafetyTest {
    static int failures = 0, checks = 0;

    public static void main(String[] a) throws Exception {
        ClassNode cn = load(build());

        MethodNode plain = find(cn, "plain");
        MethodNode tryM  = find(cn, "withTry");
        MethodNode syncM = find(cn, "withSync");
        MethodNode ctor  = find(cn, "<init>");
        MethodNode refl  = find(cn, "reflect");

        // 1. Plain method exposes interior safe points, all empty-stack & non-unsafe.
        List<AbstractInsnNode> ps = RegionSafety.safeInsertionPoints(cn, plain);
        ok(!ps.isEmpty(), "plain method has safe interior points (" + ps.size() + ")");
        ok(allEmptyStackNonUnsafe(cn, plain, ps), "every returned point is empty-stack & outside unsafe regions");

        // 2. try/catch: no returned point lies inside a protected range, and at least
        //    one empty-stack point INSIDE the range was correctly excluded.
        ok(noPointInMaskedRegion(cn, tryM), "try/catch: no safe point inside a protected range");
        ok(excludedSomeEmptyStackInside(cn, tryM), "try/catch: an empty-stack point inside the range was excluded");

        // 3. synchronized: no returned point inside the monitor region.
        ok(noPointInMaskedRegion(cn, syncM), "synchronized: no safe point inside the monitor region");
        ok(excludedSomeEmptyStackInside(cn, syncM), "synchronized: an empty-stack point inside the region was excluded");

        // 4. constructor: nothing at/before the super() call is offered.
        ok(ctorPreSuperExcluded(cn, ctor), "constructor: pre-super region fully excluded");

        // 5. reflection detection.
        ok(RegionSafety.usesReflection(refl), "reflection use detected");
        ok(!RegionSafety.usesReflection(plain), "plain method not flagged reflective");

        System.out.println();
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures > 0) { System.out.println("REGION-SAFETY TEST FAILED"); System.exit(1); }
        System.out.println("REGION-SAFETY TEST PASSED");
    }

    // ---- assertions helpers ----

    static boolean allEmptyStackNonUnsafe(ClassNode cn, MethodNode mn, List<AbstractInsnNode> ps) {
        int[] h = RegionSafety.stackHeights(cn, mn);
        boolean[] u = RegionSafety.unsafeMask(mn);
        AbstractInsnNode[] arr = mn.instructions.toArray();
        for (AbstractInsnNode p : ps) {
            int i = idx(arr, p);
            if (i < 0 || h[i] != 0 || u[i]) return false;
        }
        return true;
    }

    static boolean noPointInMaskedRegion(ClassNode cn, MethodNode mn) {
        boolean[] u = RegionSafety.unsafeMask(mn);
        AbstractInsnNode[] arr = mn.instructions.toArray();
        for (AbstractInsnNode p : RegionSafety.safeInsertionPoints(cn, mn)) {
            int i = idx(arr, p);
            if (i >= 0 && u[i]) return false;
        }
        return true;
    }

    /** There exists an empty-stack real insn inside an unsafe region that is NOT returned. */
    static boolean excludedSomeEmptyStackInside(ClassNode cn, MethodNode mn) {
        int[] h = RegionSafety.stackHeights(cn, mn);
        boolean[] u = RegionSafety.unsafeMask(mn);
        AbstractInsnNode[] arr = mn.instructions.toArray();
        java.util.Set<AbstractInsnNode> safe = new java.util.HashSet<AbstractInsnNode>(RegionSafety.safeInsertionPoints(cn, mn));
        for (int i = 0; i < arr.length; i++) {
            if (arr[i].getOpcode() < 0) continue;
            if (u[i] && h[i] == 0 && !safe.contains(arr[i])) return true;
        }
        return false;
    }

    static boolean ctorPreSuperExcluded(ClassNode cn, MethodNode ctor) {
        AbstractInsnNode[] arr = ctor.instructions.toArray();
        boolean[] u = RegionSafety.unsafeMask(ctor);
        int superIdx = -1;
        for (int i = 0; i < arr.length; i++) {
            if (arr[i].getOpcode() == Opcodes.INVOKESPECIAL
                    && "<init>".equals(((org.objectweb.asm.tree.MethodInsnNode) arr[i]).name)) { superIdx = i; break; }
        }
        if (superIdx < 0) return false;
        for (int i = 0; i <= superIdx; i++) if (!u[i]) return false; // all masked
        for (AbstractInsnNode p : RegionSafety.safeInsertionPoints(cn, ctor))
            if (idx(arr, p) <= superIdx) return false;               // none offered
        return true;
    }

    // ---- fixture ----

    static byte[] build() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "demo/R", null, "java/lang/Object", null);

        // constructor: super(); this ctor body has statements after super().
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(0, 0); mv.visitEnd();

        // static int plain(int n){ int s=0; s=s+n; s=s*3; s=s-1; return s; }
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "plain", "(I)I", null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.ICONST_0); mv.visitVarInsn(Opcodes.ISTORE, 1);
        mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitVarInsn(Opcodes.ILOAD, 0); mv.visitInsn(Opcodes.IADD); mv.visitVarInsn(Opcodes.ISTORE, 1);
        mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitIntInsn(Opcodes.BIPUSH, 3); mv.visitInsn(Opcodes.IMUL); mv.visitVarInsn(Opcodes.ISTORE, 1);
        mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitInsn(Opcodes.ICONST_1); mv.visitInsn(Opcodes.ISUB); mv.visitVarInsn(Opcodes.ISTORE, 1);
        mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0); mv.visitEnd();

        // static int withTry(int n){ int s=0; try{ s=100/n; s=s+n; s=s*2; }catch(ArithmeticException e){ s=-1; } return s+7; }
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "withTry", "(I)I", null, null);
        mv.visitCode();
        Label ts = new Label(), te = new Label(), tc = new Label(), after = new Label();
        mv.visitInsn(Opcodes.ICONST_0); mv.visitVarInsn(Opcodes.ISTORE, 1);
        mv.visitTryCatchBlock(ts, te, tc, "java/lang/ArithmeticException");
        mv.visitLabel(ts);
        mv.visitIntInsn(Opcodes.BIPUSH, 100); mv.visitVarInsn(Opcodes.ILOAD, 0); mv.visitInsn(Opcodes.IDIV); mv.visitVarInsn(Opcodes.ISTORE, 1);
        mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitVarInsn(Opcodes.ILOAD, 0); mv.visitInsn(Opcodes.IADD); mv.visitVarInsn(Opcodes.ISTORE, 1);
        mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitInsn(Opcodes.ICONST_2); mv.visitInsn(Opcodes.IMUL); mv.visitVarInsn(Opcodes.ISTORE, 1);
        mv.visitLabel(te);
        mv.visitJumpInsn(Opcodes.GOTO, after);
        mv.visitLabel(tc);
        mv.visitInsn(Opcodes.POP); mv.visitInsn(Opcodes.ICONST_M1); mv.visitVarInsn(Opcodes.ISTORE, 1);
        mv.visitLabel(after);
        mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitIntInsn(Opcodes.BIPUSH, 7); mv.visitInsn(Opcodes.IADD); mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0); mv.visitEnd();

        // static int withSync(Object o,int n){ int s=0; monitorenter o; s=n+1; s=s*3; s=s-2; monitorexit o; return s; }
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "withSync", "(Ljava/lang/Object;I)I", null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.ICONST_0); mv.visitVarInsn(Opcodes.ISTORE, 2);
        mv.visitVarInsn(Opcodes.ALOAD, 0); mv.visitInsn(Opcodes.MONITORENTER);
        mv.visitVarInsn(Opcodes.ILOAD, 1); mv.visitInsn(Opcodes.ICONST_1); mv.visitInsn(Opcodes.IADD); mv.visitVarInsn(Opcodes.ISTORE, 2);
        mv.visitVarInsn(Opcodes.ILOAD, 2); mv.visitIntInsn(Opcodes.BIPUSH, 3); mv.visitInsn(Opcodes.IMUL); mv.visitVarInsn(Opcodes.ISTORE, 2);
        mv.visitVarInsn(Opcodes.ILOAD, 2); mv.visitInsn(Opcodes.ICONST_2); mv.visitInsn(Opcodes.ISUB); mv.visitVarInsn(Opcodes.ISTORE, 2);
        mv.visitVarInsn(Opcodes.ALOAD, 0); mv.visitInsn(Opcodes.MONITOREXIT);
        mv.visitVarInsn(Opcodes.ILOAD, 2); mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(0, 0); mv.visitEnd();

        // static Class reflect(String c) throws Exception { return Class.forName(c); }
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "reflect", "(Ljava/lang/String;)Ljava/lang/Class;", null, new String[]{"java/lang/Exception"});
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Class", "forName", "(Ljava/lang/String;)Ljava/lang/Class;", false);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(0, 0); mv.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    static ClassNode load(byte[] b) { ClassNode cn = new ClassNode(); new ClassReader(b).accept(cn, 0); return cn; }
    static MethodNode find(ClassNode cn, String n) { for (MethodNode m : cn.methods) if (m.name.equals(n)) return m; throw new RuntimeException("no " + n); }
    static int idx(AbstractInsnNode[] arr, AbstractInsnNode p) { for (int i = 0; i < arr.length; i++) if (arr[i] == p) return i; return -1; }

    static void ok(boolean c, String label) {
        checks++;
        System.out.println((c ? "  ok  : " : "  FAIL: ") + label);
        if (!c) failures++;
    }

    private RegionSafetyTest() {}
}
