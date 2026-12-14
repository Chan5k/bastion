package dev.bastion.licensing

import android.util.Base64

/** RFC 4648 base64url without padding, matching the server wire format. */
object Base64Url {
    private const val FLAGS = Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP

    fun encode(bytes: ByteArray): String = Base64.encodeToString(bytes, FLAGS)

    fun decode(s: String): ByteArray = Base64.decode(s, FLAGS)
}
