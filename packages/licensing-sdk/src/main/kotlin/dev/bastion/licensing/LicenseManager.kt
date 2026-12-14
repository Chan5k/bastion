package dev.bastion.licensing

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Configuration for the licensing SDK.
 *
 * [publicKeys] maps keyId -> base64url raw Ed25519 public key. Ship the current
 * key(s) in the app; the SDK can also refresh them from the JWKS endpoint to
 * support rotation. NEVER put a private key or API secret here.
 */
data class LicenseConfig(
    val projectId: String,
    val product: String,
    val publicKeys: Map<String, String>,
    val apiBaseUrl: String? = null,
    /** Cache the last valid token so the app works offline between checks. */
    val cacheTokens: Boolean = true,
    /**
     * Offline grace window (hours). A token expired for less than this still
     * verifies (degraded), so a brief network outage doesn't lock out a paying
     * user. Set 0 to disable.
     */
    val graceHours: Long = 72,
)

/**
 * Entry point for on-device licensing.
 *
 * Design: lightweight, no heavy dependencies, no server-side logic. Online
 * activation is optional; verification is always local against the public key.
 */
class LicenseManager private constructor(
    private val appContext: Context,
    private val config: LicenseConfig,
) {
    private val prefs: SharedPreferences =
        appContext.getSharedPreferences("bastion.license", Context.MODE_PRIVATE)

    /** Verify a cached token without any network access. */
    fun check(): LicenseResult {
        val token = prefs.getString(KEY_TOKEN, null)
            ?: return LicenseResult.Invalid(LicenseResult.Reason.MALFORMED)
        val result = TokenVerifier.verify(
            token = token,
            publicKeysRaw = config.publicKeys,
            expectedProduct = config.product,
            expectedDeviceId = deviceId(),
            graceSeconds = config.graceHours * 3600,
            // Rollback resistance: never accept a token older than the newest seen.
            minIssuedAt = prefs.getLong(KEY_LAST_IAT, 0L),
        )
        if (result is LicenseResult.Valid) rememberIssuedAt(result.claims.issuedAt)
        return result
    }

    /**
     * Online activation: binds this device to the license and stores the signed
     * entitlement token. Falls back to any cached token on network failure.
     */
    fun activate(licenseKey: String): LicenseResult {
        val base = config.apiBaseUrl
            ?: return LicenseResult.Invalid(LicenseResult.Reason.NETWORK)
        return try {
            // Fresh per-activation nonce → the returned token is bound to it,
            // so a captured token cannot be replayed into another exchange.
            val nonce = newNonce()
            val body = JSONObject()
                .put("licenseKey", licenseKey)
                .put("deviceId", deviceId())
                .put("deviceName", android.os.Build.MODEL ?: "android")
                .put("nonce", nonce)
            val res = postJson("$base/v1/license/activate", body)
            val token = res.getString("token")
            val verdict = TokenVerifier.verify(
                token = token,
                publicKeysRaw = config.publicKeys,
                expectedProduct = config.product,
                expectedDeviceId = deviceId(),
                expectedNonce = nonce,
                minIssuedAt = prefs.getLong(KEY_LAST_IAT, 0L),
            )
            if (verdict is LicenseResult.Valid) {
                if (config.cacheTokens) prefs.edit().putString(KEY_TOKEN, token).apply()
                rememberIssuedAt(verdict.claims.issuedAt)
            }
            verdict
        } catch (_: Exception) {
            // Offline grace: honor a previously cached, still-valid token.
            check().let { if (it is LicenseResult.Valid) it else LicenseResult.Invalid(LicenseResult.Reason.NETWORK) }
        }
    }

    /** Clears the cached entitlement (e.g. on sign-out). */
    fun deactivate() {
        prefs.edit().remove(KEY_TOKEN).apply()
    }

    /** Stable, non-PII device fingerprint. */
    private fun deviceId(): String {
        prefs.getString(KEY_DEVICE, null)?.let { return it }
        @Suppress("HardwareIds")
        val androidId = android.provider.Settings.Secure.getString(
            appContext.contentResolver,
            android.provider.Settings.Secure.ANDROID_ID,
        ) ?: "unknown"
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("${config.projectId}:$androidId".toByteArray())
        val id = Base64Url.encode(digest).take(32)
        prefs.edit().putString(KEY_DEVICE, id).apply()
        return id
    }

    private fun postJson(urlStr: String, body: JSONObject): JSONObject {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 8000
            readTimeout = 8000
            setRequestProperty("Content-Type", "application/json")
        }
        conn.outputStream.use { it.write(body.toString().toByteArray()) }
        val code = conn.responseCode
        val stream = if (code < 300) conn.inputStream else conn.errorStream
        val text = stream.bufferedReader().use { it.readText() }
        if (code >= 300) throw RuntimeException("activation failed: $code $text")
        return JSONObject(text)
    }

    /** Persist the newest accepted issued-at for rollback resistance. */
    private fun rememberIssuedAt(iat: Long) {
        if (iat > prefs.getLong(KEY_LAST_IAT, 0L)) prefs.edit().putLong(KEY_LAST_IAT, iat).apply()
    }

    private fun newNonce(): String {
        val b = ByteArray(16)
        java.security.SecureRandom().nextBytes(b)
        return Base64Url.encode(b)
    }

    companion object {
        private const val KEY_TOKEN = "token"
        private const val KEY_DEVICE = "device_id"
        private const val KEY_LAST_IAT = "last_iat"

        @Volatile
        private var instance: LicenseManager? = null

        fun initialize(context: Context, config: LicenseConfig): LicenseManager =
            instance ?: synchronized(this) {
                instance ?: LicenseManager(context.applicationContext, config).also { instance = it }
            }

        fun get(): LicenseManager =
            instance ?: error("LicenseManager.initialize(...) must be called first")
    }
}
