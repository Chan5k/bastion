package bastion;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

/**
 * Bastion Polymorphic Virtual Machine Runtime.
 *
 * Translates sensitive methods across arbitrary Minecraft plugins into a custom
 * stack-based virtual instruction set executed inside this polymorphic interpreter.
 * Original JVM bytecode is erased and replaced by a VM invocation stub.
 *
 * Features:
 * - Dual Engine: High-speed primitive path (run) + Universal Object path (runObject)
 * - Per-Build Polymorphism: Affine opcode permutation (raw = (op * M + A) mod 2^16)
 *   and XOR operand key masking (K) patched per build seed.
 * - Universal Object Support: Instance methods (this), object references, arrays,
 *   strings, method invocations, field lookups, type casts, and control flow.
 */
public final class BastionVM {
    // Per-build dispatch parameters (distinct sentinels, patched by the builder).
    static int A = 0x51515151;
    static int MINV = 0x52525252;
    static int K = 0x53535353;

    // Logical opcodes (fixed; raw encoding is permuted per build).
    public static final int PUSH = 0, LOAD = 1, STORE = 2, ADD = 3, SUB = 4, MUL = 5, DIV = 6, REM = 7,
            NEG = 8, AND = 9, OR = 10, XOR = 11, SHL = 12, SHR = 13, USHR = 14, GOTO = 15,
            IFEQ = 16, IFNE = 17, IFLT = 18, IFGE = 19, IFGT = 20, IFLE = 21,
            ICMPEQ = 22, ICMPNE = 23, ICMPLT = 24, ICMPGE = 25, ICMPGT = 26, ICMPLE = 27,
            RET = 28, IINC = 29, DUP = 30, POP = 31,
            CONST_NULL = 32, CONST_OBJ = 33, IFNULL = 34, IFNONNULL = 35,
            ACMPEQ = 36, ACMPNE = 37, INVOKE = 38, GETFIELD = 39, PUTFIELD = 40,
            GETSTATIC = 41, PUTSTATIC = 42, CHECKCAST = 43, INSTANCEOF = 44,
            RET_VOID = 45, NEW = 46;

    private BastionVM() {}

    /** Execute a primitive virtual program (fast integer arithmetic). */
    public static int run(int[] p, int[] args, int nlocals) {
        int[] st = new int[256];
        int sp = 0;
        int[] lo = new int[nlocals];
        for (int i = 0; i < args.length; i++) lo[i] = args[i];
        int pc = 0;
        for (;;) {
            int raw = p[pc];
            int a1 = p[pc + 1] ^ K;
            int a2 = p[pc + 2] ^ K;
            pc += 3;
            int op = ((raw - A) * MINV) & 0xFFFF;
            if (op == PUSH) { st[sp++] = a1; }
            else if (op == LOAD) { st[sp++] = lo[a1]; }
            else if (op == STORE) { lo[a1] = st[--sp]; }
            else if (op == ADD) { int y = st[--sp], x = st[--sp]; st[sp++] = x + y; }
            else if (op == SUB) { int y = st[--sp], x = st[--sp]; st[sp++] = x - y; }
            else if (op == MUL) { int y = st[--sp], x = st[--sp]; st[sp++] = x * y; }
            else if (op == DIV) { int y = st[--sp], x = st[--sp]; st[sp++] = x / y; }
            else if (op == REM) { int y = st[--sp], x = st[--sp]; st[sp++] = x % y; }
            else if (op == NEG) { st[sp - 1] = -st[sp - 1]; }
            else if (op == AND) { int y = st[--sp], x = st[--sp]; st[sp++] = x & y; }
            else if (op == OR) { int y = st[--sp], x = st[--sp]; st[sp++] = x | y; }
            else if (op == XOR) { int y = st[--sp], x = st[--sp]; st[sp++] = x ^ y; }
            else if (op == SHL) { int y = st[--sp], x = st[--sp]; st[sp++] = x << y; }
            else if (op == SHR) { int y = st[--sp], x = st[--sp]; st[sp++] = x >> y; }
            else if (op == USHR) { int y = st[--sp], x = st[--sp]; st[sp++] = x >>> y; }
            else if (op == GOTO) { pc = a1; }
            else if (op == IFEQ) { if (st[--sp] == 0) pc = a1; }
            else if (op == IFNE) { if (st[--sp] != 0) pc = a1; }
            else if (op == IFLT) { if (st[--sp] < 0) pc = a1; }
            else if (op == IFGE) { if (st[--sp] >= 0) pc = a1; }
            else if (op == IFGT) { if (st[--sp] > 0) pc = a1; }
            else if (op == IFLE) { if (st[--sp] <= 0) pc = a1; }
            else if (op == ICMPEQ) { int y = st[--sp], x = st[--sp]; if (x == y) pc = a1; }
            else if (op == ICMPNE) { int y = st[--sp], x = st[--sp]; if (x != y) pc = a1; }
            else if (op == ICMPLT) { int y = st[--sp], x = st[--sp]; if (x < y) pc = a1; }
            else if (op == ICMPGE) { int y = st[--sp], x = st[--sp]; if (x >= y) pc = a1; }
            else if (op == ICMPGT) { int y = st[--sp], x = st[--sp]; if (x > y) pc = a1; }
            else if (op == ICMPLE) { int y = st[--sp], x = st[--sp]; if (x <= y) pc = a1; }
            else if (op == IINC) { lo[a1] += a2; }
            else if (op == DUP) { st[sp] = st[sp - 1]; sp++; }
            else if (op == POP) { --sp; }
            else if (op == RET) { return st[--sp]; }
            else throw new IllegalStateException("VM opcode error: " + op);
        }
    }

    /** Execute a universal polymorphic virtual program (objects, methods, arithmetic, branching). */
    public static Object runObject(int[] p, Object[] args, Object[] cpool, int nlocals) {
        Object[] st = new Object[512];
        int sp = 0;
        Object[] lo = new Object[nlocals];
        if (args != null) {
            for (int i = 0; i < args.length && i < nlocals; i++) lo[i] = args[i];
        }
        int pc = 0;
        try {
            for (;;) {
                int raw = p[pc];
                int a1 = p[pc + 1] ^ K;
                int a2 = p[pc + 2] ^ K;
                pc += 3;
                int op = ((raw - A) * MINV) & 0xFFFF;

                if (op == PUSH) {
                    st[sp++] = Integer.valueOf(a1);
                } else if (op == CONST_NULL) {
                    st[sp++] = null;
                } else if (op == CONST_OBJ) {
                    st[sp++] = cpool[a1];
                } else if (op == LOAD) {
                    st[sp++] = lo[a1];
                } else if (op == STORE) {
                    lo[a1] = st[--sp];
                } else if (op == DUP) {
                    st[sp] = st[sp - 1];
                    sp++;
                } else if (op == POP) {
                    --sp;
                } else if (op == ADD) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    st[sp++] = Integer.valueOf(x + y);
                } else if (op == SUB) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    st[sp++] = Integer.valueOf(x - y);
                } else if (op == MUL) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    st[sp++] = Integer.valueOf(x * y);
                } else if (op == DIV) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    st[sp++] = Integer.valueOf(x / y);
                } else if (op == REM) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    st[sp++] = Integer.valueOf(x % y);
                } else if (op == NEG) {
                    st[sp - 1] = Integer.valueOf(-toInt(st[sp - 1]));
                } else if (op == AND) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    st[sp++] = Integer.valueOf(x & y);
                } else if (op == OR) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    st[sp++] = Integer.valueOf(x | y);
                } else if (op == XOR) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    st[sp++] = Integer.valueOf(x ^ y);
                } else if (op == SHL) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    st[sp++] = Integer.valueOf(x << y);
                } else if (op == SHR) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    st[sp++] = Integer.valueOf(x >> y);
                } else if (op == USHR) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    st[sp++] = Integer.valueOf(x >>> y);
                } else if (op == IINC) {
                    lo[a1] = Integer.valueOf(toInt(lo[a1]) + a2);
                } else if (op == GOTO) {
                    pc = a1;
                } else if (op == IFEQ) {
                    if (toInt(st[--sp]) == 0) pc = a1;
                } else if (op == IFNE) {
                    if (toInt(st[--sp]) != 0) pc = a1;
                } else if (op == IFLT) {
                    if (toInt(st[--sp]) < 0) pc = a1;
                } else if (op == IFGE) {
                    if (toInt(st[--sp]) >= 0) pc = a1;
                } else if (op == IFGT) {
                    if (toInt(st[--sp]) > 0) pc = a1;
                } else if (op == IFLE) {
                    if (toInt(st[--sp]) <= 0) pc = a1;
                } else if (op == ICMPEQ) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    if (x == y) pc = a1;
                } else if (op == ICMPNE) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    if (x != y) pc = a1;
                } else if (op == ICMPLT) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    if (x < y) pc = a1;
                } else if (op == ICMPGE) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    if (x >= y) pc = a1;
                } else if (op == ICMPGT) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    if (x > y) pc = a1;
                } else if (op == ICMPLE) {
                    int y = toInt(st[--sp]), x = toInt(st[--sp]);
                    if (x <= y) pc = a1;
                } else if (op == IFNULL) {
                    if (st[--sp] == null) pc = a1;
                } else if (op == IFNONNULL) {
                    if (st[--sp] != null) pc = a1;
                } else if (op == ACMPEQ) {
                    Object y = st[--sp], x = st[--sp];
                    if (x == y) pc = a1;
                } else if (op == ACMPNE) {
                    Object y = st[--sp], x = st[--sp];
                    if (x != y) pc = a1;
                } else if (op == INVOKE) {
                    // a1 = method descriptor/entry in cpool, a2 = argCount (includes receiver if non-static)
                    Object targetRef = cpool[a1];
                    int argc = a2;
                    Object[] callArgs = new Object[argc];
                    for (int i = argc - 1; i >= 0; i--) {
                        callArgs[i] = st[--sp];
                    }
                    Object retVal = invokeMethodOrConstructor(targetRef, callArgs);
                    if (retVal != VOID_SENTINEL) {
                        st[sp++] = retVal;
                    }
                } else if (op == GETFIELD) {
                    Field f = (Field) cpool[a1];
                    Object recv = st[--sp];
                    st[sp++] = f.get(recv);
                } else if (op == PUTFIELD) {
                    Field f = (Field) cpool[a1];
                    Object val = st[--sp];
                    Object recv = st[--sp];
                    f.set(recv, val);
                } else if (op == GETSTATIC) {
                    Field f = (Field) cpool[a1];
                    st[sp++] = f.get(null);
                } else if (op == PUTSTATIC) {
                    Field f = (Field) cpool[a1];
                    Object val = st[--sp];
                    f.set(null, val);
                } else if (op == CHECKCAST) {
                    Class<?> targetCls = (Class<?>) cpool[a1];
                    Object obj = st[sp - 1];
                    if (obj != null && !targetCls.isInstance(obj)) {
                        throw new ClassCastException(obj.getClass().getName() + " cannot be cast to " + targetCls.getName());
                    }
                } else if (op == INSTANCEOF) {
                    Class<?> targetCls = (Class<?>) cpool[a1];
                    Object obj = st[--sp];
                    st[sp++] = (obj != null && targetCls.isInstance(obj)) ? Integer.valueOf(1) : Integer.valueOf(0);
                } else if (op == RET) {
                    return st[--sp];
                } else if (op == RET_VOID) {
                    return null;
                } else {
                    throw new IllegalStateException("Universal VM opcode error: " + op);
                }
            }
        } catch (Throwable t) {
            if (t instanceof RuntimeException) throw (RuntimeException) t;
            if (t instanceof Error) throw (Error) t;
            throw new RuntimeException(t);
        }
    }

    // ---- Primitive engine (int/long/float/double) logical opcodes ------------
    // A faithful primitive-bytecode interpreter over a raw-bits value stack. Each
    // stack/local slot holds one value's raw bits (int sign-extended, long as-is,
    // float via floatToRawIntBits, double via doubleToRawLongBits); every operation
    // reinterprets by its own type, so JVM semantics (overflow, shifts, NaN, ±0.0,
    // exact division/remainder, ArithmeticException on /0) are preserved exactly.
    // Category-2 stack juggling (dup2/pop2/dup_x*/swap) is intentionally NOT modeled
    // here; the translator refuses such methods, keeping this stack strictly
    // one-entry-per-value. Used only for methods proven equivalent by simulation.
    static final int P_ICONST = 0, P_LCONST = 1, P_FCONST = 2, P_DCONST = 3,
            P_LOAD = 4, P_STORE = 5, P_POP = 6, P_DUP = 7,
            P_IADD = 8, P_ISUB = 9, P_IMUL = 10, P_IDIV = 11, P_IREM = 12, P_INEG = 13,
            P_IAND = 14, P_IOR = 15, P_IXOR = 16, P_ISHL = 17, P_ISHR = 18, P_IUSHR = 19,
            P_LADD = 20, P_LSUB = 21, P_LMUL = 22, P_LDIV = 23, P_LREM = 24, P_LNEG = 25,
            P_LAND = 26, P_LOR = 27, P_LXOR = 28, P_LSHL = 29, P_LSHR = 30, P_LUSHR = 31,
            P_FADD = 32, P_FSUB = 33, P_FMUL = 34, P_FDIV = 35, P_FREM = 36, P_FNEG = 37,
            P_DADD = 38, P_DSUB = 39, P_DMUL = 40, P_DDIV = 41, P_DREM = 42, P_DNEG = 43,
            P_I2L = 44, P_I2F = 45, P_I2D = 46, P_L2I = 47, P_L2F = 48, P_L2D = 49,
            P_F2I = 50, P_F2L = 51, P_F2D = 52, P_D2I = 53, P_D2L = 54, P_D2F = 55,
            P_I2B = 56, P_I2C = 57, P_I2S = 58,
            P_LCMP = 59, P_FCMPL = 60, P_FCMPG = 61, P_DCMPL = 62, P_DCMPG = 63,
            P_GOTO = 64, P_IFEQ = 65, P_IFNE = 66, P_IFLT = 67, P_IFGE = 68, P_IFGT = 69, P_IFLE = 70,
            P_ICMPEQ = 71, P_ICMPNE = 72, P_ICMPLT = 73, P_ICMPGE = 74, P_ICMPGT = 75, P_ICMPLE = 76,
            P_IINC = 77, P_IRETURN = 78, P_LRETURN = 79, P_FRETURN = 80, P_DRETURN = 81, P_RETURN = 82;

    /**
     * Execute a primitive virtual program. Returns the result's raw bits (the stub
     * reinterprets by declared return type); void returns 0. {@code lconsts} holds
     * long/float/double constant bits; {@code args} are the parameter slots in JVM
     * local-index layout (category-2 params occupy their low index, high index unused).
     */
    public static long runPrimitive(int[] p, long[] args, long[] lconsts, int nlocals) {
        long[] st = new long[512];
        int sp = 0;
        long[] lo = new long[nlocals];
        if (args != null) {
            for (int i = 0; i < args.length && i < nlocals; i++) lo[i] = args[i];
        }
        int pc = 0;
        for (;;) {
            int raw = p[pc];
            int a1 = p[pc + 1] ^ K;
            int a2 = p[pc + 2] ^ K;
            pc += 3;
            int op = ((raw - A) * MINV) & 0xFFFF;
            switch (op) {
                case P_ICONST: st[sp++] = (long) a1; break;
                case P_LCONST: st[sp++] = lconsts[a1]; break;
                case P_FCONST: st[sp++] = ((long) lconsts[a1]) & 0xFFFFFFFFL; break;
                case P_DCONST: st[sp++] = lconsts[a1]; break;
                case P_LOAD: st[sp++] = lo[a1]; break;
                case P_STORE: lo[a1] = st[--sp]; break;
                case P_POP: --sp; break;
                case P_DUP: st[sp] = st[sp - 1]; sp++; break;
                // int arithmetic
                case P_IADD: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x + y); break; }
                case P_ISUB: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x - y); break; }
                case P_IMUL: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x * y); break; }
                case P_IDIV: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x / y); break; }
                case P_IREM: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x % y); break; }
                case P_INEG: { int x = (int) st[--sp]; st[sp++] = (long) (-x); break; }
                case P_IAND: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x & y); break; }
                case P_IOR:  { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x | y); break; }
                case P_IXOR: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x ^ y); break; }
                case P_ISHL: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x << y); break; }
                case P_ISHR: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x >> y); break; }
                case P_IUSHR:{ int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x >>> y); break; }
                // long arithmetic
                case P_LADD: { long y = st[--sp], x = st[--sp]; st[sp++] = x + y; break; }
                case P_LSUB: { long y = st[--sp], x = st[--sp]; st[sp++] = x - y; break; }
                case P_LMUL: { long y = st[--sp], x = st[--sp]; st[sp++] = x * y; break; }
                case P_LDIV: { long y = st[--sp], x = st[--sp]; st[sp++] = x / y; break; }
                case P_LREM: { long y = st[--sp], x = st[--sp]; st[sp++] = x % y; break; }
                case P_LNEG: { long x = st[--sp]; st[sp++] = -x; break; }
                case P_LAND: { long y = st[--sp], x = st[--sp]; st[sp++] = x & y; break; }
                case P_LOR:  { long y = st[--sp], x = st[--sp]; st[sp++] = x | y; break; }
                case P_LXOR: { long y = st[--sp], x = st[--sp]; st[sp++] = x ^ y; break; }
                case P_LSHL: { int y = (int) st[--sp]; long x = st[--sp]; st[sp++] = x << y; break; }
                case P_LSHR: { int y = (int) st[--sp]; long x = st[--sp]; st[sp++] = x >> y; break; }
                case P_LUSHR:{ int y = (int) st[--sp]; long x = st[--sp]; st[sp++] = x >>> y; break; }
                // float arithmetic
                case P_FADD: { float y = f(st[--sp]), x = f(st[--sp]); st[sp++] = fb(x + y); break; }
                case P_FSUB: { float y = f(st[--sp]), x = f(st[--sp]); st[sp++] = fb(x - y); break; }
                case P_FMUL: { float y = f(st[--sp]), x = f(st[--sp]); st[sp++] = fb(x * y); break; }
                case P_FDIV: { float y = f(st[--sp]), x = f(st[--sp]); st[sp++] = fb(x / y); break; }
                case P_FREM: { float y = f(st[--sp]), x = f(st[--sp]); st[sp++] = fb(x % y); break; }
                case P_FNEG: { float x = f(st[--sp]); st[sp++] = fb(-x); break; }
                // double arithmetic
                case P_DADD: { double y = d(st[--sp]), x = d(st[--sp]); st[sp++] = db(x + y); break; }
                case P_DSUB: { double y = d(st[--sp]), x = d(st[--sp]); st[sp++] = db(x - y); break; }
                case P_DMUL: { double y = d(st[--sp]), x = d(st[--sp]); st[sp++] = db(x * y); break; }
                case P_DDIV: { double y = d(st[--sp]), x = d(st[--sp]); st[sp++] = db(x / y); break; }
                case P_DREM: { double y = d(st[--sp]), x = d(st[--sp]); st[sp++] = db(x % y); break; }
                case P_DNEG: { double x = d(st[--sp]); st[sp++] = db(-x); break; }
                // conversions
                case P_I2L: st[sp - 1] = (long) (int) st[sp - 1]; break;
                case P_I2F: st[sp - 1] = fb((float) (int) st[sp - 1]); break;
                case P_I2D: st[sp - 1] = db((double) (int) st[sp - 1]); break;
                case P_L2I: st[sp - 1] = (long) (int) st[sp - 1]; break;
                case P_L2F: st[sp - 1] = fb((float) st[sp - 1]); break;
                case P_L2D: st[sp - 1] = db((double) st[sp - 1]); break;
                case P_F2I: st[sp - 1] = (long) (int) f(st[sp - 1]); break;
                case P_F2L: st[sp - 1] = (long) f(st[sp - 1]); break;
                case P_F2D: st[sp - 1] = db((double) f(st[sp - 1])); break;
                case P_D2I: st[sp - 1] = (long) (int) d(st[sp - 1]); break;
                case P_D2L: st[sp - 1] = (long) d(st[sp - 1]); break;
                case P_D2F: st[sp - 1] = fb((float) d(st[sp - 1])); break;
                case P_I2B: st[sp - 1] = (long) (byte) (int) st[sp - 1]; break;
                case P_I2C: st[sp - 1] = (long) (char) (int) st[sp - 1]; break;
                case P_I2S: st[sp - 1] = (long) (short) (int) st[sp - 1]; break;
                // comparisons -> int
                case P_LCMP: { long y = st[--sp], x = st[--sp]; st[sp++] = (long) Long.compare(x, y); break; }
                case P_FCMPL: { float y = f(st[--sp]), x = f(st[--sp]); st[sp++] = (long) cmpl(x, y); break; }
                case P_FCMPG: { float y = f(st[--sp]), x = f(st[--sp]); st[sp++] = (long) cmpg(x, y); break; }
                case P_DCMPL: { double y = d(st[--sp]), x = d(st[--sp]); st[sp++] = (long) cmpl(x, y); break; }
                case P_DCMPG: { double y = d(st[--sp]), x = d(st[--sp]); st[sp++] = (long) cmpg(x, y); break; }
                // control flow (int conditions)
                case P_GOTO: pc = a1; break;
                case P_IFEQ: if ((int) st[--sp] == 0) pc = a1; break;
                case P_IFNE: if ((int) st[--sp] != 0) pc = a1; break;
                case P_IFLT: if ((int) st[--sp] < 0) pc = a1; break;
                case P_IFGE: if ((int) st[--sp] >= 0) pc = a1; break;
                case P_IFGT: if ((int) st[--sp] > 0) pc = a1; break;
                case P_IFLE: if ((int) st[--sp] <= 0) pc = a1; break;
                case P_ICMPEQ: { int y = (int) st[--sp], x = (int) st[--sp]; if (x == y) pc = a1; break; }
                case P_ICMPNE: { int y = (int) st[--sp], x = (int) st[--sp]; if (x != y) pc = a1; break; }
                case P_ICMPLT: { int y = (int) st[--sp], x = (int) st[--sp]; if (x < y) pc = a1; break; }
                case P_ICMPGE: { int y = (int) st[--sp], x = (int) st[--sp]; if (x >= y) pc = a1; break; }
                case P_ICMPGT: { int y = (int) st[--sp], x = (int) st[--sp]; if (x > y) pc = a1; break; }
                case P_ICMPLE: { int y = (int) st[--sp], x = (int) st[--sp]; if (x <= y) pc = a1; break; }
                case P_IINC: lo[a1] = (long) ((int) lo[a1] + a2); break;
                case P_IRETURN: return (long) (int) st[--sp];
                case P_LRETURN: return st[--sp];
                case P_FRETURN: return ((long) st[--sp]) & 0xFFFFFFFFL;
                case P_DRETURN: return st[--sp];
                case P_RETURN: return 0L;
                default: throw new IllegalStateException("Primitive VM opcode error: " + op);
            }
        }
    }

    /**
     * Execute a PRIMITIVE REGION extracted from a larger method: a single-entry,
     * single-exit sub-graph that touches only primitive locals and leaves the
     * operand stack empty at its boundary. Runs the program to completion (control
     * falls off the end — regions contain no returns) and returns the final locals
     * so the caller can write the live-out slots back. Shares the exact value model
     * and operators of {@link #runPrimitive}; a cross-check test guards divergence.
     */
    public static long[] runRegion(int[] p, long[] locals, long[] lconsts, int nlocals) {
        long[] st = new long[512];
        int sp = 0;
        long[] lo = new long[nlocals];
        if (locals != null) {
            for (int i = 0; i < locals.length && i < nlocals; i++) lo[i] = locals[i];
        }
        int pc = 0;
        int len = p.length;
        while (pc < len) {
            int raw = p[pc];
            int a1 = p[pc + 1] ^ K;
            int a2 = p[pc + 2] ^ K;
            pc += 3;
            int op = ((raw - A) * MINV) & 0xFFFF;
            switch (op) {
                case P_ICONST: st[sp++] = (long) a1; break;
                case P_LCONST: st[sp++] = lconsts[a1]; break;
                case P_FCONST: st[sp++] = ((long) lconsts[a1]) & 0xFFFFFFFFL; break;
                case P_DCONST: st[sp++] = lconsts[a1]; break;
                case P_LOAD: st[sp++] = lo[a1]; break;
                case P_STORE: lo[a1] = st[--sp]; break;
                case P_POP: --sp; break;
                case P_DUP: st[sp] = st[sp - 1]; sp++; break;
                case P_IADD: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x + y); break; }
                case P_ISUB: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x - y); break; }
                case P_IMUL: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x * y); break; }
                case P_IDIV: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x / y); break; }
                case P_IREM: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x % y); break; }
                case P_INEG: { int x = (int) st[--sp]; st[sp++] = (long) (-x); break; }
                case P_IAND: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x & y); break; }
                case P_IOR:  { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x | y); break; }
                case P_IXOR: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x ^ y); break; }
                case P_ISHL: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x << y); break; }
                case P_ISHR: { int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x >> y); break; }
                case P_IUSHR:{ int y = (int) st[--sp], x = (int) st[--sp]; st[sp++] = (long) (x >>> y); break; }
                case P_LADD: { long y = st[--sp], x = st[--sp]; st[sp++] = x + y; break; }
                case P_LSUB: { long y = st[--sp], x = st[--sp]; st[sp++] = x - y; break; }
                case P_LMUL: { long y = st[--sp], x = st[--sp]; st[sp++] = x * y; break; }
                case P_LDIV: { long y = st[--sp], x = st[--sp]; st[sp++] = x / y; break; }
                case P_LREM: { long y = st[--sp], x = st[--sp]; st[sp++] = x % y; break; }
                case P_LNEG: { long x = st[--sp]; st[sp++] = -x; break; }
                case P_LAND: { long y = st[--sp], x = st[--sp]; st[sp++] = x & y; break; }
                case P_LOR:  { long y = st[--sp], x = st[--sp]; st[sp++] = x | y; break; }
                case P_LXOR: { long y = st[--sp], x = st[--sp]; st[sp++] = x ^ y; break; }
                case P_LSHL: { int y = (int) st[--sp]; long x = st[--sp]; st[sp++] = x << y; break; }
                case P_LSHR: { int y = (int) st[--sp]; long x = st[--sp]; st[sp++] = x >> y; break; }
                case P_LUSHR:{ int y = (int) st[--sp]; long x = st[--sp]; st[sp++] = x >>> y; break; }
                case P_FADD: { float y = f(st[--sp]), x = f(st[--sp]); st[sp++] = fb(x + y); break; }
                case P_FSUB: { float y = f(st[--sp]), x = f(st[--sp]); st[sp++] = fb(x - y); break; }
                case P_FMUL: { float y = f(st[--sp]), x = f(st[--sp]); st[sp++] = fb(x * y); break; }
                case P_FDIV: { float y = f(st[--sp]), x = f(st[--sp]); st[sp++] = fb(x / y); break; }
                case P_FREM: { float y = f(st[--sp]), x = f(st[--sp]); st[sp++] = fb(x % y); break; }
                case P_FNEG: { float x = f(st[--sp]); st[sp++] = fb(-x); break; }
                case P_DADD: { double y = d(st[--sp]), x = d(st[--sp]); st[sp++] = db(x + y); break; }
                case P_DSUB: { double y = d(st[--sp]), x = d(st[--sp]); st[sp++] = db(x - y); break; }
                case P_DMUL: { double y = d(st[--sp]), x = d(st[--sp]); st[sp++] = db(x * y); break; }
                case P_DDIV: { double y = d(st[--sp]), x = d(st[--sp]); st[sp++] = db(x / y); break; }
                case P_DREM: { double y = d(st[--sp]), x = d(st[--sp]); st[sp++] = db(x % y); break; }
                case P_DNEG: { double x = d(st[--sp]); st[sp++] = db(-x); break; }
                case P_I2L: st[sp - 1] = (long) (int) st[sp - 1]; break;
                case P_I2F: st[sp - 1] = fb((float) (int) st[sp - 1]); break;
                case P_I2D: st[sp - 1] = db((double) (int) st[sp - 1]); break;
                case P_L2I: st[sp - 1] = (long) (int) st[sp - 1]; break;
                case P_L2F: st[sp - 1] = fb((float) st[sp - 1]); break;
                case P_L2D: st[sp - 1] = db((double) st[sp - 1]); break;
                case P_F2I: st[sp - 1] = (long) (int) f(st[sp - 1]); break;
                case P_F2L: st[sp - 1] = (long) f(st[sp - 1]); break;
                case P_F2D: st[sp - 1] = db((double) f(st[sp - 1])); break;
                case P_D2I: st[sp - 1] = (long) (int) d(st[sp - 1]); break;
                case P_D2L: st[sp - 1] = (long) d(st[sp - 1]); break;
                case P_D2F: st[sp - 1] = fb((float) d(st[sp - 1])); break;
                case P_I2B: st[sp - 1] = (long) (byte) (int) st[sp - 1]; break;
                case P_I2C: st[sp - 1] = (long) (char) (int) st[sp - 1]; break;
                case P_I2S: st[sp - 1] = (long) (short) (int) st[sp - 1]; break;
                case P_LCMP: { long y = st[--sp], x = st[--sp]; st[sp++] = (long) Long.compare(x, y); break; }
                case P_FCMPL: { float y = f(st[--sp]), x = f(st[--sp]); st[sp++] = (long) cmpl(x, y); break; }
                case P_FCMPG: { float y = f(st[--sp]), x = f(st[--sp]); st[sp++] = (long) cmpg(x, y); break; }
                case P_DCMPL: { double y = d(st[--sp]), x = d(st[--sp]); st[sp++] = (long) cmpl(x, y); break; }
                case P_DCMPG: { double y = d(st[--sp]), x = d(st[--sp]); st[sp++] = (long) cmpg(x, y); break; }
                case P_GOTO: pc = a1; break;
                case P_IFEQ: if ((int) st[--sp] == 0) pc = a1; break;
                case P_IFNE: if ((int) st[--sp] != 0) pc = a1; break;
                case P_IFLT: if ((int) st[--sp] < 0) pc = a1; break;
                case P_IFGE: if ((int) st[--sp] >= 0) pc = a1; break;
                case P_IFGT: if ((int) st[--sp] > 0) pc = a1; break;
                case P_IFLE: if ((int) st[--sp] <= 0) pc = a1; break;
                case P_ICMPEQ: { int y = (int) st[--sp], x = (int) st[--sp]; if (x == y) pc = a1; break; }
                case P_ICMPNE: { int y = (int) st[--sp], x = (int) st[--sp]; if (x != y) pc = a1; break; }
                case P_ICMPLT: { int y = (int) st[--sp], x = (int) st[--sp]; if (x < y) pc = a1; break; }
                case P_ICMPGE: { int y = (int) st[--sp], x = (int) st[--sp]; if (x >= y) pc = a1; break; }
                case P_ICMPGT: { int y = (int) st[--sp], x = (int) st[--sp]; if (x > y) pc = a1; break; }
                case P_ICMPLE: { int y = (int) st[--sp], x = (int) st[--sp]; if (x <= y) pc = a1; break; }
                case P_IINC: lo[a1] = (long) ((int) lo[a1] + a2); break;
                default: throw new IllegalStateException("Region VM opcode error: " + op);
            }
        }
        return lo;
    }

    private static float f(long bits) { return Float.intBitsToFloat((int) bits); }
    private static long fb(float v) { return ((long) Float.floatToRawIntBits(v)) & 0xFFFFFFFFL; }
    private static double d(long bits) { return Double.longBitsToDouble(bits); }
    private static long db(double v) { return Double.doubleToRawLongBits(v); }
    // fcmpl/dcmpl: NaN -> -1 ; fcmpg/dcmpg: NaN -> 1 (exact JVM semantics).
    private static int cmpl(float x, float y) { if (Float.isNaN(x) || Float.isNaN(y)) return -1; return x < y ? -1 : (x == y ? 0 : 1); }
    private static int cmpg(float x, float y) { if (Float.isNaN(x) || Float.isNaN(y)) return 1; return x < y ? -1 : (x == y ? 0 : 1); }
    private static int cmpl(double x, double y) { if (Double.isNaN(x) || Double.isNaN(y)) return -1; return x < y ? -1 : (x == y ? 0 : 1); }
    private static int cmpg(double x, double y) { if (Double.isNaN(x) || Double.isNaN(y)) return 1; return x < y ? -1 : (x == y ? 0 : 1); }

    private static final Object VOID_SENTINEL = new Object();

    private static int toInt(Object o) {
        if (o == null) return 0;
        if (o instanceof Number) return ((Number) o).intValue();
        if (o instanceof Boolean) return ((Boolean) o).booleanValue() ? 1 : 0;
        if (o instanceof Character) return ((Character) o).charValue();
        return 0;
    }

    private static Object invokeMethodOrConstructor(Object ref, Object[] callArgs) throws Exception {
        if (ref instanceof Method) {
            Method m = (Method) ref;
            m.setAccessible(true);
            if (Modifier.isStatic(m.getModifiers())) {
                Object res = m.invoke(null, callArgs);
                return m.getReturnType() == void.class ? VOID_SENTINEL : res;
            } else {
                Object recv = callArgs[0];
                Object[] realArgs = new Object[callArgs.length - 1];
                System.arraycopy(callArgs, 1, realArgs, 0, realArgs.length);
                Object res = m.invoke(recv, realArgs);
                return m.getReturnType() == void.class ? VOID_SENTINEL : res;
            }
        } else if (ref instanceof Constructor) {
            Constructor<?> c = (Constructor<?>) ref;
            c.setAccessible(true);
            return c.newInstance(callArgs);
        }
        return VOID_SENTINEL;
    }
}
