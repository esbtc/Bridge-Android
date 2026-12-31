package io.github.m4hdisa.bridge

import java.net.URLDecoder

/**
 * Percent-decoding for text other people wrote: share-link names, pool config names, query values.
 * A bare or malformed % (a name ending in "100%", say) is kept as a literal % instead of throwing,
 * so one bad name in a public list can never break connecting or importing. Valid escapes still decode.
 */
internal object PercentDecode {
    private val barePercent = Regex("%(?![0-9a-fA-F]{2})")

    /** [plusIsSpace] as URLDecoder reads it; in a link's name and user part a + is a real plus. */
    fun decode(text: String, plusIsSpace: Boolean = true): String {
        val prepared = (if (plusIsSpace) text else text.replace("+", "%2B"))
            .replace(barePercent, "%25")
        return try {
            URLDecoder.decode(prepared, "UTF-8")
        } catch (_: IllegalArgumentException) {
            text
        }
    }
}
