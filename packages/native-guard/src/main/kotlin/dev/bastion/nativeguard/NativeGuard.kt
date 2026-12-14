package dev.bastion.nativeguard

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest

/**
 * Kotlin binding for the native guard (Phase 14). Optional native-assisted
 * verification: the signing-certificate check and a small gating computation run
 * in C (harder to patch than DEX). Use for a few high-value decisions, not the
 * whole app.
 */
object NativeGuard {
    @Volatile private var loaded = false

    private fun ensureLoaded(): Boolean {
        if (loaded) return true
        return try { System.loadLibrary("bastionguard"); loaded = true; true }
        catch (e: Throwable) { false }
    }

    /** Native cert check; returns false (fail-safe) if the library is unavailable. */
    fun certificateMatches(context: Context, expectedSha256Hex: Set<String>): Boolean {
        if (!ensureLoaded()) return false
        val der = firstSigningCertDer(context) ?: return false
        return nativeCertMatches(der, expectedSha256Hex.toTypedArray())
    }

    /** Route an entitlement value through the native gate (diverges if !ok). */
    fun gate(input: Int, ok: Boolean): Int =
        if (ensureLoaded()) nativeGate(input, ok) else input

    private fun firstSigningCertDer(context: Context): ByteArray? = try {
        val pm = context.packageManager
        val pkg = context.packageName
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
            val s = info.signingInfo ?: return null
            (if (s.hasMultipleSigners()) s.apkContentsSigners else s.signingCertificateHistory)
                ?.firstOrNull()?.toByteArray()
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures?.firstOrNull()?.toByteArray()
        }
    } catch (e: Exception) { null }

    /** Convenience: SHA-256 hex of a DER cert (matches the native computation). */
    fun sha256Hex(der: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(der).joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    private external fun nativeCertMatches(certDer: ByteArray, expectedHex: Array<String>): Boolean
    private external fun nativeGate(input: Int, ok: Boolean): Int
}
