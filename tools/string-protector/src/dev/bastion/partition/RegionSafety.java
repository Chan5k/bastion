package dev.bastion.partition;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

/**
 * Foundation for compatibility-aware method partitioning (PHASE 12).
 *
 * <p>This is a PURE ANALYSIS component — it never mutates bytecode, so it carries
 * no verifier risk and is fully unit-testable. It answers one question a
 * partition-aware transform needs: <em>where in a method is it safe to inject or
 * outline protection, and which regions must be preserved verbatim?</em>
 *
 * <p>A point is treated as a <b>safe insertion point</b> only when ALL hold:
 * <ul>
 *   <li>the operand stack is provably <b>empty</b> there (a statement boundary),
 *       so inserting a stack-neutral guard cannot corrupt an in-flight expression
 *       or the frame at a branch target;</li>
 *   <li>it is <b>not inside any {@code try}/{@code catch} protected range</b> — the
 *       prompt forbids splitting exception-sensitive regions, and a handler's
 *       frame must not be perturbed;</li>
 *   <li>it is <b>not inside a {@code synchronized} region</b>
 *       ({@code monitorenter}…{@code monitorexit}) — monitor pairing must be
 *       preserved exactly;</li>
 *   <li>in a constructor it is <b>after the {@code super()}/{@code this()} call</b>
 *       — before that, {@code this} is uninitialized and the region is off-limits.</li>
 * </ul>
 *
 * <p>The analysis is deliberately conservative: when it cannot prove a point safe
 * (unreachable/undecidable frame, unpaired monitors, missing super-init) it treats
 * the point — or the whole method — as unsafe. It is also generic: nothing here is
 * Minecraft-specific, but {@link #usesReflection} exposes the reflection/method-
 * handle sensitivity a future outliner uses to keep API boundaries intact.
 */
public final class RegionSafety {

    private RegionSafety() {}

    /**
     * Verifier- and region-safe insertion points for {@code mn}, in program order,
     * excluding the method-entry instruction (that is the entry guard's job). Each
     * returned node is a real instruction; a guard inserted <em>before</em> it is
     * at an empty-stack statement boundary outside every unsafe region. Never null;
     * empty when the method exposes no safe interior point.
     */
    public static List<AbstractInsnNode> safeInsertionPoints(ClassNode cn, MethodNode mn) {
        List<AbstractInsnNode> out = new ArrayList<AbstractInsnNode>();
        if (mn.instructions == null || mn.instructions.size() == 0) return out;
        if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return out;

        int[] heights = stackHeights(cn, mn);
        if (heights == null) return out; // could not analyse -> nothing is provably safe
        boolean[] unsafe = unsafeMask(mn);
        if (unsafe == null) return out;  // undecidable region structure -> fail closed

        AbstractInsnNode[] arr = mn.instructions.toArray();
        boolean firstReal = true;
        for (int i = 0; i < arr.length; i++) {
            AbstractInsnNode in = arr[i];
            if (in.getOpcode() < 0) continue; // labels / frames / line numbers are not insertion anchors
            if (firstReal) { firstReal = false; continue; } // skip entry
            if (heights[i] == 0 && !unsafe[i]) out.add(in);
        }
        return out;
    }

    /**
     * Per-instruction operand-stack height (number of stack values BEFORE that
     * instruction). {@code -1} for unreachable/undecidable instructions. Returns
     * {@code null} if the method cannot be analysed at all (fail closed).
     */
    public static int[] stackHeights(ClassNode cn, MethodNode mn) {
        try {
            Analyzer<BasicValue> a = new Analyzer<BasicValue>(new BasicInterpreter());
            a.analyze(cn.name, mn);
            Frame<BasicValue>[] frames = a.getFrames();
            int[] h = new int[frames.length];
            for (int i = 0; i < frames.length; i++) {
                h[i] = frames[i] == null ? -1 : frames[i].getStackSize();
            }
            return h;
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * Per-instruction "unsafe region" mask: {@code true} where a guard must NOT be
     * inserted because the point lies in a try/catch range, a synchronized region,
     * or a constructor's pre-super initialization region. Returns {@code null} if
     * the region structure is undecidable (e.g. unpaired monitors) — caller treats
     * that as the whole method being unsafe.
     */
    public static boolean[] unsafeMask(MethodNode mn) {
        AbstractInsnNode[] arr = mn.instructions.toArray();
        int n = arr.length;
        boolean[] unsafe = new boolean[n];

        // 1. try/catch protected ranges [start, end).
        if (mn.tryCatchBlocks != null) {
            for (TryCatchBlockNode tcb : mn.tryCatchBlocks) {
                int s = indexOf(arr, tcb.start), e = indexOf(arr, tcb.end);
                if (s < 0 || e < 0) return null; // stale label -> undecidable
                for (int i = Math.min(s, e); i < Math.max(s, e); i++) unsafe[i] = true;
            }
        }

        // 2. synchronized regions. Pair monitorenter/monitorexit by nesting depth;
        //    any imbalance makes the whole method unsafe (conservative).
        int depth = 0, regionStart = -1;
        for (int i = 0; i < n; i++) {
            int op = arr[i].getOpcode();
            if (op == Opcodes.MONITORENTER) {
                if (depth == 0) regionStart = i;
                depth++;
            } else if (op == Opcodes.MONITOREXIT) {
                depth--;
                if (depth < 0) return null; // exit without enter -> undecidable
                if (depth == 0 && regionStart >= 0) {
                    for (int j = regionStart; j <= i; j++) unsafe[j] = true;
                    regionStart = -1;
                }
            }
        }
        if (depth != 0) {
            // Unbalanced (an exception-based monitor release pattern the linear scan
            // cannot pair): mark from the first enter to end, conservatively.
            if (regionStart >= 0) for (int j = regionStart; j < n; j++) unsafe[j] = true;
        }

        // 3. constructor pre-super region: everything up to and including the
        //    super()/this() <init> call, where `this` is uninitialized.
        if ("<init>".equals(mn.name)) {
            int superInit = -1;
            int newDepth = 0;
            for (int i = 0; i < n; i++) {
                AbstractInsnNode in = arr[i];
                if (in.getOpcode() == Opcodes.NEW) { newDepth++; continue; }
                if (in.getOpcode() == Opcodes.INVOKESPECIAL) {
                    MethodInsnNode m = (MethodInsnNode) in;
                    if ("<init>".equals(m.name)) {
                        // The FIRST <init> not consumed by a preceding NEW is the
                        // super()/this() call for this constructor.
                        if (newDepth == 0) { superInit = i; break; }
                        newDepth--;
                    }
                }
            }
            if (superInit < 0) {
                // No super-init found -> cannot prove initialization order; unsafe all.
                for (int i = 0; i < n; i++) unsafe[i] = true;
            } else {
                for (int i = 0; i <= superInit; i++) unsafe[i] = true;
            }
        }

        return unsafe;
    }

    /** Reflection / method-handle owners whose presence marks a method API-sensitive. */
    private static final Set<String> REFLECTION_METHODS = new HashSet<String>();
    static {
        for (String s : new String[] {
                "forName", "getMethod", "getDeclaredMethod", "getMethods", "getDeclaredMethods",
                "getField", "getDeclaredField", "getFields", "getDeclaredFields",
                "getConstructor", "getDeclaredConstructor", "newInstance", "invoke", "setAccessible" }) {
            REFLECTION_METHODS.add(s);
        }
    }

    /**
     * True if {@code mn} performs reflection or method-handle operations — generic
     * Java sensitivity a partition-aware outliner must respect (never outline a
     * region that resolves a member by name across the split). Not used to gate
     * simple guard placement (dead-branch guards are inert), but exposed for the
     * outliner and for callers that want to protect around, not across, such calls.
     */
    public static boolean usesReflection(MethodNode mn) {
        if (mn.instructions == null) return false;
        for (AbstractInsnNode in = mn.instructions.getFirst(); in != null; in = in.getNext()) {
            if (!(in instanceof MethodInsnNode)) continue;
            MethodInsnNode m = (MethodInsnNode) in;
            if (m.owner.startsWith("java/lang/reflect/")) return true;
            if (m.owner.startsWith("java/lang/invoke/")) return true;
            if ("java/lang/Class".equals(m.owner) && REFLECTION_METHODS.contains(m.name)) return true;
            if ("java/lang/reflect/AccessibleObject".equals(m.owner) && "setAccessible".equals(m.name)) return true;
        }
        return false;
    }

    private static int indexOf(AbstractInsnNode[] arr, AbstractInsnNode target) {
        if (target == null) return -1;
        for (int i = 0; i < arr.length; i++) if (arr[i] == target) return i;
        return -1;
    }
}
