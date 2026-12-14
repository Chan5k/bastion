package dev.bastion.lifecycle;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.VarInsnNode;

/**
 * Defensive lifecycle hardening for plugin main classes.
 *
 * <p>Motivation: when {@code onEnable} aborts — e.g. a class fails to link with an
 * {@code IncompatibleClassChangeError} — the plugin's initialization-dependent
 * fields are left null. Bukkit/Paper then still calls {@code onDisable} during the
 * failed-enable teardown, and cleanup code that dereferences one of those
 * never-initialized fields throws a {@link NullPointerException}. That secondary
 * NPE becomes the last stack trace in the log and <em>masks</em> the real,
 * primary failure that caused the enable to abort.
 *
 * <p>This guard wraps the body of {@code onDisable()} in a
 * {@code try { ... } catch (Throwable t) { ... }} that swallows ONLY the teardown
 * failure and logs a clearly-labelled secondary-error line pointing back at the
 * primary cause. Crucially it does not touch {@code onEnable}; the primary error
 * still propagates and is still reported. This is strictly a hardening of cleanup:
 * an exception escaping {@code onDisable} is already a fault, so catching and
 * logging it is safe and never hides the original failure.
 *
 * <p>Frames for the (now handler-bearing) {@code onDisable} are recomputed in
 * isolation by {@link dev.bastion.frames.Frames#writeScoped}, which fails closed:
 * if the plugin's own hierarchy cannot be proven the caller keeps the unguarded
 * method rather than shipping unverifiable frames.
 */
public final class LifecycleGuard {

    private LifecycleGuard() {}

    /** Method identity ({@code name+desc}) that {@link #guardOnDisable} rewrites. */
    public static final String ON_DISABLE_KEY = "onDisable()V";

    /**
     * Wrap {@code onDisable()V}'s body in a Throwable guard, in place.
     *
     * @return {@code true} if the class had an {@code onDisable()V} that was
     *         guarded (caller must then recompute that method's frames), {@code
     *         false} if there was nothing to do.
     */
    public static boolean guardOnDisable(ClassNode cn) {
        MethodNode md = null;
        for (MethodNode mn : cn.methods) {
            if ("onDisable".equals(mn.name) && "()V".equals(mn.desc)) { md = mn; break; }
        }
        if (md == null || md.instructions == null || md.instructions.size() == 0) return false;
        if ((md.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return false;
        if (isAlreadyGuarded(md)) return false;

        InsnList body = md.instructions;
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode handler = new LabelNode();

        // try { <original body> }
        body.insert(start); // before first instruction
        body.add(end);       // after last instruction (normal completion already RETURNs inside)

        // catch (Throwable t) { System.err.println("[Bastion] ..." + t); return; }
        // Use a fresh local slot for the caught Throwable so we never clobber a live local.
        int tSlot = Math.max(md.maxLocals, 1);
        InsnList h = new InsnList();
        h.add(handler);
        h.add(new VarInsnNode(Opcodes.ASTORE, tSlot));
        h.add(new org.objectweb.asm.tree.FieldInsnNode(
                Opcodes.GETSTATIC, "java/lang/System", "err", "Ljava/io/PrintStream;"));
        h.add(new org.objectweb.asm.tree.TypeInsnNode(Opcodes.NEW, "java/lang/StringBuilder"));
        h.add(new InsnNode(Opcodes.DUP));
        h.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V", false));
        h.add(new LdcInsnNode(GUARD_MESSAGE));
        h.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
                "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false));
        h.add(new VarInsnNode(Opcodes.ALOAD, tSlot));
        h.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
                "(Ljava/lang/Object;)Ljava/lang/StringBuilder;", false));
        h.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString",
                "()Ljava/lang/String;", false));
        h.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println",
                "(Ljava/lang/String;)V", false));
        h.add(new InsnNode(Opcodes.RETURN));
        body.add(h);

        // Register the handler AFTER the labels are in the instruction list.
        if (md.tryCatchBlocks == null) md.tryCatchBlocks = new java.util.ArrayList<TryCatchBlockNode>();
        // Guard block is outermost: prepend so it is tried last (widest scope).
        md.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/Throwable"));

        md.maxLocals = Math.max(md.maxLocals, tSlot + 1);
        // maxStack recomputed on write; ensure a floor for the StringBuilder chain.
        md.maxStack = Math.max(md.maxStack, 3);
        return true;
    }

    private static final String GUARD_MESSAGE =
            "[Bastion] Suppressed a secondary error during plugin onDisable cleanup "
            + "(the plugin likely failed to initialize; see the primary error above). Cause: ";

    /** Heuristic re-entrancy guard: our handler LDCs the marker message. */
    private static boolean isAlreadyGuarded(MethodNode md) {
        for (AbstractInsnNode in = md.instructions.getFirst(); in != null; in = in.getNext()) {
            if (in instanceof LdcInsnNode) {
                Object c = ((LdcInsnNode) in).cst;
                if (c instanceof String && ((String) c).startsWith("[Bastion] Suppressed a secondary error")) {
                    return true;
                }
            }
        }
        return false;
    }
}
