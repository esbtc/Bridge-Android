package io.github.m4hdisa.bridge

import kotlin.math.min

/**
 * The ipcheck.ing site itself, opened by the user in Bulldozer's own WebView (see ui/IpCheckingScreen): the page
 * loads through the tunnel, so the site checks the exit's address. Only reading text off the page is done here;
 * ipcheck.ing's own score is worked out on its servers, behind the user's own sign-in and free monthly quota.
 */
object IpChecking {
    const val HOME = "https://ipcheck.ing/"

    /** The realm sing-box gives when its local HTTP proxy asks for a password (sagernet/sing protocol/http). */
    const val PROXY_REALM = "sing-box"

    /**
     * Run before any of the page's own scripts, in every frame: WebRTC is taken away. Its connections (STUN, over
     * UDP) don't follow the WebView's proxy, and Bulldozer's own traffic stays outside the VPN, so they would show the
     * phone's real address. The page's WebRTC test then simply finds nothing.
     */
    const val NO_WEBRTC_JS = """(function(){var n=['RTCPeerConnection','webkitRTCPeerConnection','mozRTCPeerConnection','RTCDataChannel','RTCIceCandidate','RTCSessionDescription','RTCRtpSender','RTCRtpReceiver','RTCRtpTransceiver'];for(var i=0;i<n.length;i++){try{Object.defineProperty(window,n[i],{value:undefined,writable:false,configurable:false});}catch(e){try{window[n[i]]=undefined;}catch(f){}}}})();"""

    /** Reads the page's visible text; evaluateJavascript hands it back as a JSON string. */
    const val READ_TEXT_JS = """(function(){try{return (document.body&&document.body.innerText||'').slice(0,300000);}catch(e){return '';}})()"""

    /** The score's label, in the languages ipcheck.ing offers (English first). */
    private val LABEL = Regex(
        """IP\s*Quality|IP\s*质量|IP\s*品質|IP\s*Kalitesi|Qualit[ée]\s*(?:de\s+l['’]\s*)?IP|Качество\s*IP|کیفیت\s*آی\s*‌?پی""",
        RegexOption.IGNORE_CASE,
    )
    private val OUT_OF_100 = Regex("""(?<![\d.])(\d{1,3})\s*/\s*100(?![\d.])""")

    /** Just a number straight after the label ("IP Quality\n74"), not one inside a sentence or a version. */
    private val BARE = Regex("""^(?:\s*score)?[\s:：\-–—]*(\d{1,3})(?=\s|$|/|分|points?)""", RegexOption.IGNORE_CASE)
    private val IPV4 = Regex("""(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])""")

    /** How far after its label the score may be. */
    private const val REACH = 160

    /** Persian and Arabic digits as Latin ones. */
    private fun latinDigits(s: String): String = buildString(s.length) {
        for (c in s) append(
            when (c) {
                in '۰'..'۹' -> '0' + (c - '۰')
                in '٠'..'٩' -> '0' + (c - '٠')
                else -> c
            },
        )
    }

    private fun scoreFrom(text: String, from: Int): Int? {
        for (m in LABEL.findAll(text, from)) {
            val start = m.range.last + 1
            val after = text.substring(start, min(text.length, start + REACH))
            OUT_OF_100.find(after)?.groupValues?.get(1)?.toIntOrNull()?.takeIf { it in 0..100 }?.let { return it }
            BARE.find(after)?.groupValues?.get(1)?.toIntOrNull()?.takeIf { it in 0..100 }?.let { return it }
        }
        return null
    }

    /**
     * The "IP Quality N/100" the page shows, or null when there is none (not signed in, not worked out yet, or the
     * page changed beyond recognition). With `ip`, a score after that address on the page comes first, since the page
     * can show more than one address.
     */
    fun parseScore(pageText: String, ip: String? = null): Int? {
        val text = latinDigits(pageText)
        if (ip != null) {
            val at = IPV4.findAll(text).firstOrNull { it.groupValues[1] == ip }?.range?.first
            if (at != null) scoreFrom(text, at)?.let { return it }
        }
        return scoreFrom(text, 0)
    }

    /** Whether the page shows this address anywhere (the exit's address, when the page went through the tunnel). */
    fun shows(pageText: String, ip: String): Boolean = IPV4.findAll(latinDigits(pageText)).any { it.groupValues[1] == ip }

    /** The IPv4 addresses the page shows, in order, once each. */
    fun addresses(pageText: String): List<String> = IPV4.findAll(latinDigits(pageText)).map { it.groupValues[1] }.distinct().toList()

    /** The text evaluateJavascript handed back (a JSON string literal, or "null"). */
    fun decodeJsString(result: String?): String {
        if (result == null || result == "null") return ""
        return runCatching { org.json.JSONArray("[$result]").optString(0) }.getOrDefault("")
    }

    /**
     * Whether a sign-in page asked for is Google's, which refuses to sign in inside apps' WebViews
     * ("disallowed_useragent") in many apps' WebViews: then the screen points at GitHub sign-in.
     */
    fun isGoogleSignIn(url: String?): Boolean {
        val host = runCatching { java.net.URI(url ?: return false).host }.getOrNull()?.lowercase() ?: return false
        return host == "accounts.google.com" || host.endsWith(".accounts.google.com")
    }

    /**
     * The WebView's user agent without the markers that say "an app's WebView" ("; wv", "Build/…" and "Version/4.0"), so it
     * reads as Chrome on Android. Google refuses OAuth in embedded WebViews ("disallowed_useragent") and looks for
     * exactly these. Only this screen's WebViews use it.
     */
    fun chromeUserAgent(ua: String): String = ua
        .replace(Regex(""";\s*wv(?=\))"""), "")
        .replace(Regex("""\s+Build/[^;)]+"""), "")
        .replace(Regex("""\s*Version/\d+(?:\.\d+)*"""), "")
        .replace(Regex("""\s{2,}"""), " ")
        .trim()

    /**
     * A client-hint brand (Sec-CH-UA, navigator.userAgentData) as Chrome names it: "Android WebView" becomes
     * "Google Chrome", same version; every other brand stays.
     */
    fun chromeBrand(brand: String): String = if (brand.trim().equals("Android WebView", ignoreCase = true)) "Google Chrome" else brand

    /** The hosts ipcheck.ing's sign-in (Firebase Auth, Google, GitHub) talks to; a failed request to one is shown on the screen. */
    fun isSignInHost(url: String?): Boolean {
        val uri = runCatching { java.net.URI(url ?: return false) }.getOrNull() ?: return false
        val host = uri.host?.lowercase() ?: return false
        if ((host == "ipcheck.ing" || host.endsWith(".ipcheck.ing")) && (uri.path ?: "").startsWith("/__/auth")) return true
        val suffixes = listOf(
            "firebaseapp.com", "web.app", "identitytoolkit.googleapis.com", "securetoken.googleapis.com", "www.googleapis.com",
            "apis.google.com", "accounts.google.com", "accounts.youtube.com", "gstatic.com", "github.com", "githubassets.com",
        )
        return suffixes.any { host == it || host.endsWith(".$it") }
    }

    /** "host (reason)" for a failed sign-in request, for the screen. */
    fun failureLine(url: String?, reason: String): String {
        val host = runCatching { java.net.URI(url ?: "").host }.getOrNull() ?: "?"
        return "$host (${reason.take(60)})"
    }

    /**
     * How often the local proxy's password is given. Chromium asks once per connection that has no saved password
     * yet, and a page (and its sign-in) opens many at once, so there is no fixed number of times: the password is
     * given every time, unless sing-box keeps refusing it (more than `max` asks in `windowMs`), which means a wrong
     * password and would loop.
     */
    class ProxyAsks(private val max: Int = 60, private val windowMs: Long = 10_000) {
        private val times = ArrayDeque<Long>()

        @Synchronized
        fun allow(now: Long): Boolean {
            while (times.isNotEmpty() && now - times.first() > windowMs) times.removeFirst()
            if (times.size >= max) return false
            times.addLast(now)
            return true
        }
    }

    /**
     * Whether a WebView's password request is from this session's own local proxy, which gets the tunnel's password:
     * the exact loopback address the proxy override names, and its port when Chromium gives one. Nothing else (no
     * "localhost", no other port, no empty host) is answered, and pages can't reach loopback at all (isBlockedTarget).
     */
    fun isOwnProxy(host: String?, port: Int): Boolean {
        val h = host?.trim()?.lowercase() ?: return false
        if (h == PROXY_HOST) return true
        return h == "$PROXY_HOST:$port"
    }

    /** The address the WebView's proxy override points at. */
    const val PROXY_HOST = "127.0.0.1"

    /**
     * A request the page must not make: to this phone (loopback, which is where Bulldozer's local ports are), or to
     * a private, link-local or otherwise local address written out in the URL, or a non-web scheme.
     */
    fun isBlockedTarget(url: String?): Boolean {
        val uri = runCatching { java.net.URI(url ?: return false) }.getOrNull() ?: return true
        val scheme = uri.scheme?.lowercase() ?: return true
        if (scheme == "data" || scheme == "blob" || scheme == "about") return false
        if (scheme != "https" && scheme != "http" && scheme != "wss" && scheme != "ws") return true
        val host = uri.host?.lowercase()?.removePrefix("[")?.removeSuffix("]") ?: return true
        if (host == "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) return true
        return isLocalAddress(host)
    }

    /** Whether a literal IPv4/IPv6 address is loopback, private, link-local, CGNAT, unspecified or multicast. */
    fun isLocalAddress(host: String): Boolean {
        val v4 = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""").find(host)
        if (v4 != null) {
            val (a, b) = v4.groupValues.drop(1).take(2).map { it.toInt() }
            return a == 0 || a == 10 || a == 127 || (a == 169 && b == 254) || (a == 172 && b in 16..31) ||
                (a == 192 && b == 168) || (a == 100 && b in 64..127) || a >= 224
        }
        if (!host.contains(':')) return false
        val h = host.lowercase()
        if (h == "::1" || h == "::" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("ff")) return true
        // IPv4-mapped (::ffff:127.0.0.1)
        val mapped = h.substringAfterLast(':')
        return h.startsWith("::ffff:") && mapped.contains('.') && isLocalAddress(mapped)
    }

    /**
     * Where the page and its sign-in window may go: ipcheck.ing, its Firebase sign-in (firebaseapp.com / web.app),
     * Google's and GitHub's sign-in pages, and Cloudflare's challenge. Any other page is refused (the user can open
     * it in their own browser), so a link on the site can't take the tunnel-proxied, signed-in WebView elsewhere.
     */
    fun isAllowedPage(url: String?): Boolean {
        val uri = runCatching { java.net.URI(url ?: return false) }.getOrNull() ?: return false
        if (uri.scheme?.lowercase() == "about") return uri.toString() == "about:blank"
        if (uri.scheme?.lowercase() != "https") return false
        val host = uri.host?.lowercase() ?: return false
        val path = uri.path ?: ""
        fun under(domain: String) = host == domain || host.endsWith(".$domain")
        if (under("ipcheck.ing")) return true
        // Firebase's sign-in handler only: any project can put a page on firebaseapp.com / web.app,
        // so the whole of those domains is not let in, only the /__/auth/ path sign-in uses.
        if ((host.endsWith(".firebaseapp.com") || host.endsWith(".web.app")) &&
            (path == "/__/auth" || path.startsWith("/__/auth/"))) return true
        if (host in GOOGLE_SIGN_IN_HOSTS) return true
        if (host == "github.com") return GITHUB_SIGN_IN_PATHS.any { path == it || path.startsWith("$it/") }
        if (host == "challenges.cloudflare.com") return true
        return false
    }

    // No www.google.com: sign-in doesn't need it, and it would let the signed-in WebView wander
    // Google's pages (and whatever they link to) inside the tunnel.
    private val GOOGLE_SIGN_IN_HOSTS = setOf(
        "accounts.google.com", "accounts.youtube.com", "myaccount.google.com", "gds.google.com", "consent.google.com",
    )
    private val GITHUB_SIGN_IN_PATHS = listOf("/login", "/session", "/sessions", "/auth", "/password_reset", "/settings/two_factor_authentication")
}
