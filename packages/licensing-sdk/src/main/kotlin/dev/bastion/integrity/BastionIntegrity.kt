package dev.bastion.integrity

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest

/**
 * Runtime application-integrity / anti-tamper checks (Phase 12).
 *
 * Verifies that the running app is the genuine, unmodified build:
 *  - the APK is signed by the expected certificate (repackaged/resigned builds
 *    fail — this is the strongest, most reliable Android tamper signal),
 *  - the package name matches,
 *  - (optionally) a debugger is not attached in release mode.
 *
 * Design goals from the spec:
 *  - No single `if (!valid) exit()` choke point: expose independent checks the
 *    app calls from multiple places, and combine them into a status the app acts
 *    on however it chooses.
 *  - Never destructive. On failure the app decides (warn / disable a feature /
 *    require revalidation). This library never wipes data or "bricks" anything.
 *  - Honest: a determined attacker who patches the app can bypass client-side
 *    checks. This raises the cost and defeats casual repackaging.
 */
object BastionIntegrity {

    data class Policy(
        /** Lowercase hex SHA-256 of the expected signing certificate (DER). */
        val expectedCertSha256: Set<String>,
        val expectedPackage: String,
        /** In release builds, treat an attached debugger as a tamper signal. */
        val flagDebuggerInRelease: Boolean = true,
    )

    sealed interface Result {
        /** All checks passed. */
        data object Ok : Result
        /** One or more checks failed; `reasons` lists which (never throws). */
        data class Failed(val reasons: List<String>) : Result
    }

    /**
     * Run all configured checks. Callers should invoke this from several
     * independent sites (app start, before a sensitive action, on resume) so no
     * single patched call disables enforcement.
     */
    fun verify(context: Context, policy: Policy, isDebugBuild: Boolean = false): Result {
        val reasons = ArrayList<String>()

        if (context.packageName != policy.expectedPackage) {
            reasons.add("package-mismatch")
        }

        val certs = signingCertSha256(context)
        if (certs.isEmpty()) {
            reasons.add("no-signature")
        } else if (certs.none { policy.expectedCertSha256.contains(it) }) {
            reasons.add("signature-mismatch")
        }

        if (!isDebugBuild && policy.flagDebuggerInRelease && android.os.Debug.isDebuggerConnected()) {
            reasons.add("debugger-attached")
        }

        return if (reasons.isEmpty()) Result.Ok else Result.Failed(reasons)
    }

    /** Independent check: is the APK signed by an expected certificate? */
    fun signatureValid(context: Context, expected: Set<String>): Boolean {
        val certs = signingCertSha256(context)
        return certs.isNotEmpty() && certs.any { expected.contains(it) }
    }

    /** Independent check: does the running package match? */
    fun packageValid(context: Context, expected: String): Boolean =
        context.packageName == expected

    /** SHA-256 (hex) of every signing certificate of the current package. */
    private fun signingCertSha256(context: Context): Set<String> {
        return try {
            val pm = context.packageManager
            val pkg = context.packageName
            val signatures: Array<android.content.pm.Signature> =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    @Suppress("DEPRECATION")
                    val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
                    val signing = info.signingInfo ?: return emptySet()
                    if (signing.hasMultipleSigners()) signing.apkContentsSigners
                    else signing.signingCertificateHistory
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures ?: emptyArray()
                }
            val md = MessageDigest.getInstance("SHA-256")
            signatures.map { hex(md.digest(it.toByteArray())) }.toSet()
        } catch (e: Exception) {
            emptySet()
        }
    }

    private fun hex(b: ByteArray): String {
        val sb = StringBuilder(b.size * 2)
        for (x in b) sb.append("%02x".format(x.toInt() and 0xFF))
        return sb.toString()
    }
}
