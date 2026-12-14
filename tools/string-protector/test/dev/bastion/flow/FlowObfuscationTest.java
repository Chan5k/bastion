package dev.bastion.flow;

import java.lang.reflect.Method;
import java.util.Arrays;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

/** End-to-end regression coverage for all five flow-transform families. */
public final class FlowObfuscationTest {
    private static int checks;
    private static int failures;

    public static void main(String[] args) throws Exception {
        byte[] original = buildTarget();

        FlowObfuscation.Stats normalStats = new FlowObfuscation.Stats();
        byte[] normal = FlowObfuscation.transform(
                "demo/FlowTarget.class", original, 0x123456789ABCDEFL, false, normalStats);
        ok(!Arrays.equals(original, normal), "normal pass changes the class");
        ok(normalStats.range > 0, "Flow Range applied");
        ok(normalStats.condition > 0, "Flow Condition applied");
        ok(normalStats.exception > 0, "Flow Exception applied");
        ok(normalStats.exceptionReturn == 0, "Flow Exception Return is off by default");
        ok(normalStats.switches > 0, "Flow Switch applied");
        ok(normalStats.rolledBack == 0, "normal pass did not roll back");
        ok(hasOpcode(normal, Opcodes.IF_ICMPNE), "unary equality condition was masked");
        ok(hasOpcode(normal, Opcodes.LOOKUPSWITCH), "switch was rewritten as masked lookup");
        ok(tryCatchCount(normal) > tryCatchCount(original), "exception ranges were emitted");
        verify(normal, "normal pass verifies");
        compareSemantics(original, normal, "normal pass preserves semantics");

        FlowObfuscation.Stats returnStats = new FlowObfuscation.Stats();
        byte[] withReturns = FlowObfuscation.transform(
                "demo/FlowTarget.class", original, 0x123456789ABCDEFL, true, returnStats);
        ok(returnStats.exceptionReturn >= 4, "Flow Exception Return tunneled all return kinds");
        ok(returnStats.rolledBack == 0, "exception-return pass did not roll back");
        ok(countOpcode(withReturns, Opcodes.ATHROW) > countOpcode(normal, Opcodes.ATHROW),
                "return tunnels contain active exception edges");
        verify(withReturns, "exception-return pass verifies");
        compareSemantics(original, withReturns, "exception-return pass preserves semantics");

        FlowObfuscation.Stats deterministicStats = new FlowObfuscation.Stats();
        byte[] sameSeed = FlowObfuscation.transform(
                "demo/FlowTarget.class", original, 0x123456789ABCDEFL, true, deterministicStats);
        ok(Arrays.equals(withReturns, sameSeed), "same input and seed are byte-deterministic");

        System.out.println();
        System.out.println("== " + (checks - failures) + "/" + checks + " checks passed ==");
        if (failures != 0) {
            System.out.println("FLOW OBFUSCATION TEST FAILED");
            System.exit(1);
        }
        System.out.println("FLOW OBFUSCATION TEST PASSED");
    }

    private static void verify(byte[] bytes, String label) {
        try {
            org.objectweb.asm.util.CheckClassAdapter.verify(
                    new ClassReader(bytes), false, new java.io.PrintWriter(new java.io.StringWriter()));
            ok(true, label);
        } catch (Throwable failure) {
            ok(false, label + ": " + failure);
        }
    }

    private static void compareSemantics(byte[] original, byte[] transformed, String label) throws Exception {
        Class<?> before = new Loader(original).loadClass("demo.FlowTarget");
        Class<?> after = new Loader(transformed).loadClass("demo.FlowTarget");
        Method calcBefore = before.getMethod("calc", int.class);
        Method calcAfter = after.getMethod("calc", int.class);
        Method chooseBefore = before.getMethod("choose", int.class);
        Method chooseAfter = after.getMethod("choose", int.class);
        Method wideBefore = before.getMethod("wide", long.class);
        Method wideAfter = after.getMethod("wide", long.class);
        boolean same = true;
        for (int value = -8; value <= 8; value++) {
            same &= calcBefore.invoke(null, value).equals(calcAfter.invoke(null, value));
            same &= chooseBefore.invoke(null, value).equals(chooseAfter.invoke(null, value));
            same &= wideBefore.invoke(null, (long) value).equals(wideAfter.invoke(null, (long) value));
        }
        ok(same, label);
    }

    private static byte[] buildTarget() {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "demo/FlowTarget", null, "java/lang/Object", null);

        MethodVisitor calc = writer.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "calc", "(I)I", null, null);
        calc.visitCode();
        Label nonzero = new Label();
        calc.visitVarInsn(Opcodes.ILOAD, 0);
        calc.visitJumpInsn(Opcodes.IFNE, nonzero);
        calc.visitIntInsn(Opcodes.BIPUSH, 7);
        calc.visitInsn(Opcodes.IRETURN);
        calc.visitLabel(nonzero);
        calc.visitVarInsn(Opcodes.ILOAD, 0);
        calc.visitInsn(Opcodes.ICONST_3);
        calc.visitInsn(Opcodes.IADD);
        calc.visitInsn(Opcodes.IRETURN);
        calc.visitMaxs(0, 0);
        calc.visitEnd();

        MethodVisitor choose = writer.visitMethod(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "choose", "(I)Ljava/lang/String;", null, null);
        choose.visitCode();
        Label one = new Label(), two = new Label(), other = new Label();
        choose.visitVarInsn(Opcodes.ILOAD, 0);
        choose.visitTableSwitchInsn(1, 2, other, one, two);
        choose.visitLabel(one);
        choose.visitLdcInsn("one");
        choose.visitInsn(Opcodes.ARETURN);
        choose.visitLabel(two);
        choose.visitLdcInsn("two");
        choose.visitInsn(Opcodes.ARETURN);
        choose.visitLabel(other);
        choose.visitLdcInsn("other");
        choose.visitInsn(Opcodes.ARETURN);
        choose.visitMaxs(0, 0);
        choose.visitEnd();

        MethodVisitor wide = writer.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "wide", "(J)J", null, null);
        wide.visitCode();
        wide.visitVarInsn(Opcodes.LLOAD, 0);
        wide.visitLdcInsn(Long.valueOf(11L));
        wide.visitInsn(Opcodes.LADD);
        wide.visitInsn(Opcodes.LRETURN);
        wide.visitMaxs(0, 0);
        wide.visitEnd();

        MethodVisitor nothing = writer.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "nothing", "()V", null, null);
        nothing.visitCode();
        nothing.visitInsn(Opcodes.RETURN);
        nothing.visitMaxs(0, 0);
        nothing.visitEnd();

        writer.visitEnd();
        return writer.toByteArray();
    }

    private static boolean hasOpcode(byte[] bytes, int opcode) {
        return countOpcode(bytes, opcode) > 0;
    }

    private static int countOpcode(byte[] bytes, int opcode) {
        ClassNode node = new ClassNode();
        new ClassReader(bytes).accept(node, 0);
        int count = 0;
        for (MethodNode method : node.methods) {
            for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                if (insn.getOpcode() == opcode) count++;
            }
        }
        return count;
    }

    private static int tryCatchCount(byte[] bytes) {
        ClassNode node = new ClassNode();
        new ClassReader(bytes).accept(node, 0);
        int count = 0;
        for (MethodNode method : node.methods) count += method.tryCatchBlocks.size();
        return count;
    }

    private static void ok(boolean condition, String label) {
        checks++;
        System.out.println((condition ? "  ok  : " : "  FAIL: ") + label);
        if (!condition) failures++;
    }

    private static final class Loader extends ClassLoader {
        private final byte[] bytes;
        Loader(byte[] bytes) { this.bytes = bytes; }
        @Override protected Class<?> findClass(String name) throws ClassNotFoundException {
            if ("demo.FlowTarget".equals(name)) return defineClass(name, bytes, 0, bytes.length);
            throw new ClassNotFoundException(name);
        }
    }

    private FlowObfuscationTest() {}
}
