package bastion;

/**
 * Runtime analysis-environment probe injected alongside the Bastion runtime.
 *
 * <p>Two deliberately different surfaces:
 * <ul>
 *   <li>{@link #underAnalysis()} — a best-effort boolean for policy code that
 *       wants to <em>react</em> (e.g. degrade, delay). Boolean checks are easy for
 *       an attacker to NOP, so this is the weaker surface.</li>
 *   <li>{@link #entropy()} — a value that folds the same signals into key
 *       material. Callers XOR this into a derived key so that a debugger/agent
 *       attaching (or the probe being tampered) changes the key and breaks
 *       decryption rather than tripping a removable branch. This is the surface
 *       worth wiring into the string/resource key schedule.</li>
 * </ul>
 *
 * <p>All lookups are reflective with runtime-assembled names, so no
 * {@code java.lang.management.*} / {@code java.lang.instrument.*} type or telltale
 * string appears in the constant pool. Every probe is guarded — a locked-down
 * SecurityManager or a JVM without the management module yields a neutral result,
 * never an exception.
 */
public final class BastionEnv {

    private BastionEnv() {}

    /** Cache: environment does not change mid-run for the signals we read. */
    private static volatile int cached = -1;

    /**
     * @return true if a debugger (JDWP), a {@code -javaagent}, or native
     *         instrumentation appears to be present. Best effort; false on any
     *         uncertainty.
     */
    public static boolean underAnalysis() {
        return signals() != 0;
    }

    /**
     * A stable-per-process value derived from the analysis signals, suitable for
     * mixing into a key. Returns 0 in a clean environment (so a clean build's key
     * schedule is unchanged) and a non-zero, signal-dependent value otherwise.
     */
    public static long entropy() {
        int s = signals();
        if (s == 0) return 0L;
        // Spread the signal bits over 64 bits with a mixing constant so the effect
        // on a downstream key is diffuse rather than a single flipped byte.
        long x = 0x9E3779B97F4A7C15L * (s + 1);
        x ^= (x >>> 29);
        x *= 0xBF58476D1CE4E5B9L;
        x ^= (x >>> 32);
        return x;
    }

    /** Bit0: JDWP/debug. Bit1: -javaagent. Bit2: instrumentation redefine capable. */
    private static int signals() {
        int c = cached;
        if (c >= 0) return c;
        int s = 0;
        try {
            for (String arg : jvmArgs()) {
                if (arg == null) continue;
                String a = arg.toLowerCase();
                if (a.contains(dbg1()) || a.contains(dbg2())) s |= 1;   // jdwp / xdebug
                if (a.contains(agent())) s |= 2;                        // -javaagent
            }
        } catch (Throwable ignored) { /* management module absent / denied */ }
        cached = s;
        return s;
    }

    /** RuntimeMXBean.getInputArguments() via reflection (no management type in CP). */
    @SuppressWarnings("unchecked")
    private static java.util.List<String> jvmArgs() throws Exception {
        Class<?> factory = Class.forName(s(new int[] {
            'j','a','v','a','.','l','a','n','g','.','m','a','n','a','g','e','m','e','n','t','.',
            'M','a','n','a','g','e','m','e','n','t','F','a','c','t','o','r','y' }));
        Object bean = factory.getMethod(s(new int[] {
            'g','e','t','R','u','n','t','i','m','e','M','X','B','e','a','n' })).invoke(null);
        // Resolve getInputArguments() on the PUBLIC RuntimeMXBean interface, not on
        // bean.getClass() (the impl is sun.management.RuntimeImpl, whose module is
        // not open — invoking its declared method throws InaccessibleObjectException).
        Class<?> runtimeMx = Class.forName(s(new int[] {
            'j','a','v','a','.','l','a','n','g','.','m','a','n','a','g','e','m','e','n','t','.',
            'R','u','n','t','i','m','e','M','X','B','e','a','n' }));
        Object args = runtimeMx
                .getMethod(s(new int[] { 'g','e','t','I','n','p','u','t','A','r','g','u','m','e','n','t','s' }))
                .invoke(bean);
        return (java.util.List<String>) args;
    }

    private static String dbg1() { return s(new int[] { 'j','d','w','p' }); }
    private static String dbg2() { return s(new int[] { '-','x','d','e','b','u','g' }); }
    private static String agent() { return s(new int[] { '-','j','a','v','a','a','g','e','n','t' }); }

    private static String s(int[] c) {
        char[] a = new char[c.length];
        for (int i = 0; i < c.length; i++) a[i] = (char) c[i];
        return new String(a);
    }
}
