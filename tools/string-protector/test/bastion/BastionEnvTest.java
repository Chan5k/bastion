package bastion;

/**
 * Production-safety invariant for the analysis probe: in a clean environment
 * (no debugger, no agent) it must be neutral — {@code underAnalysis()==false} and
 * {@code entropy()==0} — so that wiring {@code entropy()} into a key schedule
 * leaves a normal server's keys unchanged. (The positive path is exercised
 * manually under {@code -agentlib:jdwp}; it cannot be asserted from inside a
 * normally-launched test JVM.)
 */
public final class BastionEnvTest {
    public static void main(String[] a) {
        int failures = 0;
        boolean ua = BastionEnv.underAnalysis();
        long e = BastionEnv.entropy();
        if (ua) { failures++; System.out.println("  FAIL: underAnalysis() should be false in a clean run"); }
        else System.out.println("  ok  : underAnalysis() == false in clean run");
        if (e != 0L) { failures++; System.out.println("  FAIL: entropy() should be 0 in a clean run, got " + e); }
        else System.out.println("  ok  : entropy() == 0 in clean run (key schedule unchanged)");
        System.out.println();
        if (failures > 0) { System.out.println("BASTION ENV TEST FAILED"); System.exit(1); }
        System.out.println("BASTION ENV TEST PASSED");
    }
    private BastionEnvTest() {}
}
