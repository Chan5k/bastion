package bastion;

import java.lang.reflect.Method;

/**
 * Regression coverage for signed runtime requests and OFFLINE-FIRST, non-blocking,
 * non-destructive remote revocation. Remote denials are applied from a background
 * thread AFTER the plugin has already enabled (online verification never runs on
 * Paper's main thread), so they soft-restrict at runtime and NEVER throw / crash a
 * running server; enforcement re-applies on the next startup. (Offline failures —
 * missing/tampered/expired license — are what refuse enable, in verifyLocal.)
 */
public final class BastionLicensingHardeningTest {
    public static void main(String[] args) throws Exception {
        Method signature = BastionLicensing.class.getDeclaredMethod(
                "requestSignature", String.class, long.class, String.class, String.class, String.class);
        signature.setAccessible(true);
        String token = "e30." + java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(new byte[64]);
        String a = (String) signature.invoke(null, token, 123L, "activation", "fp", "1.0");
        String b = (String) signature.invoke(null, token, 123L, "activation", "fp", "1.0");
        String c = (String) signature.invoke(null, token, 123L, "tamper_detected", "fp", "1.0");
        require(a.length() == 43, "expected base64url HMAC-SHA256");
        require(a.equals(b), "request signatures must be deterministic");
        require(!a.equals(c), "event type must be covered by the signature");

        // applyRemoteDenial runs post-enable on a background thread: never throws.
        Method denial = BastionLicensing.class.getDeclaredMethod("applyRemoteDenial", String.class, String.class);
        denial.setAccessible(true);

        BastionLicensing.ON_TAMPER = "warn";
        denial.invoke(null, "Test", "revoked");
        require(!BastionLicensing.isRestricted(), "warn policy must NOT restrict");

        BastionLicensing.ON_TAMPER = "restrict_feature";
        denial.invoke(null, "Test", "revoked");
        require(BastionLicensing.isRestricted(), "restrict policy must set restricted mode");

        // Strongest policy is still NON-DESTRUCTIVE post-enable: soft-restrict, no throw.
        BastionLicensing.ON_TAMPER = "disable_licensing";
        denial.invoke(null, "Test", "revoked"); // must not throw
        require(BastionLicensing.isRestricted(), "disable policy soft-restricts at runtime (re-checked next startup)");

        System.out.println("BASTION LICENSING HARDENING TEST PASSED");
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
