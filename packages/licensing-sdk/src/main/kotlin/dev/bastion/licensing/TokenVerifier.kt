package dev.bastion.licensing

import org.json.JSONObject
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * Offline Ed25519 token verifier. Mirrors packages/licensing/src/token.ts.
 *
 * Token format: base64url(claimsJson) + "." + base64url(signature).
 * The signature covers the exact bytes of the claims segment.
 *
 * Requires Android API 28+ for the built-in Ed25519 provider. On older devices,
 * bundle a Tink/BouncyCastle provider and route [verifyEd25519] through it.
 */
object TokenVerifier {

    /**
     * @param publicKeysRaw map of keyId -> base64url raw 32-byte Ed25519 public key.
     */
    fun verify(
        token: String,
        publicKeysRaw: Map<String, String>,
        expectedProduct: String?,
        expectedDeviceId: String?,
        expectedNonce: String? = null,
        minIssuedAt: Long = 0L,
        graceSeconds: Long = 0L,
        nowSeconds: Long = System.currentTimeMillis() / 1000,
    ): LicenseResult {
        val dot = token.indexOf('.')
        if (dot <= 0 || dot == token.length - 1) return LicenseResult.Invalid(LicenseResult.Reason.MALFORMED)

        val payloadSeg = token.substring(0, dot)
        val sigSeg = token.substring(dot + 1)

        val claims = try {
            LicenseClaims.fromJson(JSONObject(String(Base64Url.decode(payloadSeg), Charsets.UTF_8)))
        } catch (_: Exception) {
            return LicenseResult.Invalid(LicenseResult.Reason.MALFORMED)
        }

        val rawKey = publicKeysRaw[claims.keyId]
            ?: return LicenseResult.Invalid(LicenseResult.Reason.UNKNOWN_KEY)

        val ok = try {
            verifyEd25519(
                message = payloadSeg.toByteArray(Charsets.UTF_8),
                signature = Base64Url.decode(sigSeg),
                publicKey = decodeRawEd25519(Base64Url.decode(rawKey)),
            )
        } catch (_: Exception) {
            false
        }
        if (!ok) return LicenseResult.Invalid(LicenseResult.Reason.BAD_SIGNATURE)

        if (expectedProduct != null && claims.product != expectedProduct) {
            return LicenseResult.Invalid(LicenseResult.Reason.WRONG_PRODUCT)
        }
        if (expectedDeviceId != null && claims.deviceId != null && claims.deviceId != expectedDeviceId) {
            return LicenseResult.Invalid(LicenseResult.Reason.WRONG_DEVICE)
        }
        if (expectedNonce != null && claims.nonce != expectedNonce) {
            return LicenseResult.Invalid(LicenseResult.Reason.WRONG_NONCE)
        }
        if (minIssuedAt > 0L && claims.issuedAt < minIssuedAt) {
            return LicenseResult.Invalid(LicenseResult.Reason.ROLLED_BACK)
        }
        if (claims.expiresAt != null && nowSeconds >= claims.expiresAt) {
            // Accept within the offline grace window (degraded), else expired.
            if (graceSeconds > 0L && nowSeconds < claims.expiresAt + graceSeconds) {
                return LicenseResult.Valid(claims, grace = true)
            }
            return LicenseResult.Expired(claims)
        }
        return LicenseResult.Valid(claims)
    }

    private fun verifyEd25519(message: ByteArray, signature: ByteArray, publicKey: PublicKey): Boolean {
        val sig = Signature.getInstance("Ed25519")
        sig.initVerify(publicKey)
        sig.update(message)
        return sig.verify(signature)
    }

    /** Wrap a raw 32-byte Ed25519 key in the fixed SPKI DER prefix, then decode. */
    private fun decodeRawEd25519(raw: ByteArray): PublicKey {
        require(raw.size == 32) { "Ed25519 public key must be 32 bytes" }
        val prefix = byteArrayOf(
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        )
        val spki = prefix + raw
        return KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(spki))
    }
}
