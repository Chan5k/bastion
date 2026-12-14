package bastion;

import java.lang.invoke.CallSite;
import java.lang.invoke.ConstantCallSite;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;

/**
 * Invokedynamic bootstrap that hides the static call graph.
 *
 * <p>The {@code dev.bastion.indy.Indirection} pass rewrites eligible
 * {@code invokestatic} / {@code invokevirtual} / {@code invokeinterface}
 * instructions into {@code invokedynamic} sites that link here. The real owner
 * and method name are NOT in the call-site descriptor — they are passed as
 * bootstrap static arguments in an encrypted form ({@link #dec}), so a static
 * decompiler sees {@code invokedynamic <opaque>} and an encrypted blob instead of
 * {@code obj.method(...)}. The call graph is reconstructed only at first
 * execution.
 *
 * <p>Correctness rests on one JVM guarantee: the bootstrap receives the CALLING
 * class's {@link MethodHandles.Lookup}. Any call that was legal at the original
 * site is therefore resolvable here with identical access — including
 * package-private, protected, and {@code @CallerSensitive} targets (a
 * MethodHandle unreflected through the caller's Lookup binds the caller to that
 * class, preserving semantics). The pass emits a descriptor with the same net
 * stack effect as the original invoke, so no stack-map recomputation is needed.
 */
public final class BastionIndy {

    private BastionIndy() {}

    // Per-build key, patched by the injecting pass (placeholder below).
    private static long K = 0x5555555555555555L;

    static final int KIND_STATIC = 1;
    static final int KIND_VIRTUAL = 2;
    static final int KIND_INTERFACE = 3;

    /**
     * Bootstrap. {@code type} is the call-site type (for virtual/interface its
     * first parameter is the receiver). {@code encOwner}/{@code encName} are the
     * encrypted internal owner and method name.
     */
    public static CallSite bootstrap(MethodHandles.Lookup caller, String invokedName, MethodType type,
                                     int kind, String encOwner, String encName) throws Throwable {
        String owner = dec(encOwner).replace('/', '.');
        String name = dec(encName);
        ClassLoader cl = caller.lookupClass().getClassLoader();
        MethodHandle mh;
        switch (kind) {
            case KIND_STATIC: {
                Class<?> o = Class.forName(owner, false, cl);
                mh = caller.findStatic(o, name, type);
                break;
            }
            case KIND_VIRTUAL:
            case KIND_INTERFACE: {
                // Receiver is the first parameter of the call-site type. findVirtual
                // resolves through the hierarchy and returns a handle whose leading
                // parameter is that receiver, matching `type` exactly.
                Class<?> recv = type.parameterType(0);
                mh = caller.findVirtual(recv, name, type.dropParameterTypes(0, 1));
                break;
            }
            default:
                throw new IllegalStateException("bad indy kind " + kind);
        }
        return new ConstantCallSite(mh.asType(type));
    }

    /** Reverse of the pass's build-time encoder: keystream XOR over a hex string. */
    static String dec(String hex) {
        int n = hex.length() / 2;
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) {
            b[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        long k = K;
        for (int i = 0; i < n; i++) {
            k = k * 0x5851F42D4C957F2DL + 0x14057B7EF767814FL;
            b[i] ^= (byte) (k >>> 56);
        }
        try {
            return new String(b, "UTF-8");
        } catch (Exception e) {
            return new String(b);
        }
    }
}
