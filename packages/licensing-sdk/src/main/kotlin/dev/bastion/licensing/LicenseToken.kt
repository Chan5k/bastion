package dev.bastion.licensing

import org.json.JSONObject

/**
 * Parsed, verified license claims. Field names mirror the compact token format
 * produced by the Bastion server (see packages/shared/src/licensing.ts).
 */
data class LicenseClaims(
    val version: Int,
    val licenseId: String,
    val keyId: String,
    val product: String,
    val type: String,
    val tier: String,
    val issuedAt: Long,
    /** Unix seconds, or null for perpetual licenses. */
    val expiresAt: Long?,
    val deviceId: String?,
    val nonce: String?,
    val features: Map<String, Any?>,
) {
    companion object {
        fun fromJson(json: JSONObject): LicenseClaims {
            val feat = mutableMapOf<String, Any?>()
            json.optJSONObject("feat")?.let { f ->
                for (k in f.keys()) feat[k] = f.get(k)
            }
            return LicenseClaims(
                version = json.getInt("v"),
                licenseId = json.getString("lid"),
                keyId = json.getString("kid"),
                product = json.getString("prd"),
                type = json.getString("typ"),
                tier = json.getString("tier"),
                issuedAt = json.getLong("iat"),
                expiresAt = if (json.isNull("exp")) null else json.getLong("exp"),
                deviceId = if (json.isNull("did")) null else json.optString("did", null),
                nonce = if (json.isNull("nonce")) null else json.optString("nonce", null),
                features = feat,
            )
        }
    }
}

/** Outcome of a license check. The SDK never returns an opaque boolean. */
sealed interface LicenseResult {
    /** Valid; `grace` is true when accepted within the offline grace window. */
    data class Valid(val claims: LicenseClaims, val grace: Boolean = false) : LicenseResult
    data class Expired(val claims: LicenseClaims) : LicenseResult
    data class Invalid(val reason: Reason) : LicenseResult

    enum class Reason {
        MALFORMED, BAD_SIGNATURE, UNKNOWN_KEY, WRONG_PRODUCT, WRONG_DEVICE,
        WRONG_NONCE, ROLLED_BACK, NETWORK
    }
}
