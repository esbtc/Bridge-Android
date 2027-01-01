package io.github.m4hdisa.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Reading ipcheck.ing's own "IP Quality N/100" off its page text, and the WebView's helpers around it. */
class IpCheckingTest {
    @Test
    fun scoreOutOf100AfterTheLabel() {
        assertEquals(74, IpChecking.parseScore("IPv4\n88.216.197.28\nLithuania\nIP Quality\n74/100\nLow risk"))
        assertEquals(39, IpChecking.parseScore("IP Quality: 39 / 100"))
        assertEquals(100, IpChecking.parseScore("ip quality 100/100"))
        assertEquals(0, IpChecking.parseScore("IP Quality\n0/100"))
    }

    @Test
    fun bareNumberStraightAfterTheLabel() {
        assertEquals(72, IpChecking.parseScore("IP Quality\n72\nMedium risk"))
        assertEquals(55, IpChecking.parseScore("IP Quality Score\n55 points"))
    }

    @Test
    fun otherLanguagesAndDigits() {
        assertEquals(61, IpChecking.parseScore("IP 质量\n61/100"))
        assertEquals(48, IpChecking.parseScore("Qualité de l'IP : 48/100"))
        assertEquals(74, IpChecking.parseScore("IP Quality ۷۴/۱۰۰"))
    }

    @Test
    fun nothingWithoutAScore() {
        assertNull(IpChecking.parseScore(""))
        assertNull(IpChecking.parseScore("Sign in to see IP Quality. The score goes from 0 to 100."))
        // A version or a sentence number straight after the label isn't the score.
        assertNull(IpChecking.parseScore("IP Quality 2.0 is here"))
        assertNull(IpChecking.parseScore("IP Quality 150/100"))
        assertNull(IpChecking.parseScore("Ping 74/100 ms"))
    }

    @Test
    fun theScoreAfterTheExitAddressComesFirst() {
        val page = "Source A\n1.2.3.4\nIP Quality 20/100\nSource B\n5.6.7.8\nIP Quality 90/100"
        assertEquals(90, IpChecking.parseScore(page, "5.6.7.8"))
        assertEquals(20, IpChecking.parseScore(page, "1.2.3.4"))
        assertEquals(20, IpChecking.parseScore(page, "9.9.9.9"))
        assertEquals(20, IpChecking.parseScore(page))
    }

    @Test
    fun addressesOnThePage() {
        val page = "Your IP 88.216.197.28, DNS 1.1.1.1 and 88.216.197.28 again; version 1.2.3.4.5 isn't one"
        assertTrue(IpChecking.shows(page, "88.216.197.28"))
        assertFalse(IpChecking.shows(page, "88.216.197.2"))
        assertEquals(listOf("88.216.197.28", "1.1.1.1"), IpChecking.addresses(page))
    }

    @Test
    fun javascriptStrings() {
        assertEquals("IP Quality\n74/100", IpChecking.decodeJsString("\"IP Quality\\n74/100\""))
        assertEquals("", IpChecking.decodeJsString("null"))
        assertEquals("", IpChecking.decodeJsString(null))
    }

    @Test
    fun googleSignInAndOwnProxy() {
        assertTrue(IpChecking.isGoogleSignIn("https://accounts.google.com/o/oauth2/v2/auth?client_id=x"))
        assertFalse(IpChecking.isGoogleSignIn("https://ipcheck.ing/"))
        assertFalse(IpChecking.isGoogleSignIn("https://accounts.google.com.evil.example/"))
        assertTrue(IpChecking.isOwnProxy("127.0.0.1", 41234))
        assertTrue(IpChecking.isOwnProxy("127.0.0.1:41234", 41234))
        assertFalse(IpChecking.isOwnProxy("127.0.0.1:41235", 41234))
        assertFalse(IpChecking.isOwnProxy("localhost", 41234))
        assertFalse(IpChecking.isOwnProxy("", 41234))
        assertFalse(IpChecking.isOwnProxy(null, 41234))
        assertFalse(IpChecking.isOwnProxy("ipcheck.ing", 41234))
    }

    @Test
    fun localTargetsAreBlocked() {
        assertTrue(IpChecking.isBlockedTarget("http://127.0.0.1:41234/"))
        assertTrue(IpChecking.isBlockedTarget("http://localhost:9090/"))
        assertTrue(IpChecking.isBlockedTarget("http://192.168.1.1/"))
        assertTrue(IpChecking.isBlockedTarget("http://10.0.0.5/"))
        assertTrue(IpChecking.isBlockedTarget("http://172.20.1.1/"))
        assertTrue(IpChecking.isBlockedTarget("http://[::1]:8080/"))
        assertTrue(IpChecking.isBlockedTarget("http://[fd00::1]/"))
        assertTrue(IpChecking.isBlockedTarget("ws://127.0.0.1:9090/"))
        assertTrue(IpChecking.isBlockedTarget("file:///sdcard/x"))
        assertFalse(IpChecking.isBlockedTarget("https://ipcheck.ing/"))
        assertFalse(IpChecking.isBlockedTarget("https://1.1.1.1/"))
        assertFalse(IpChecking.isBlockedTarget("https://172.32.0.1/"))
    }

    @Test
    fun navigationAllowlist() {
        assertTrue(IpChecking.isAllowedPage("https://ipcheck.ing/"))
        assertTrue(IpChecking.isAllowedPage("https://ipcheck.ing/__/auth/handler?x=1"))
        assertTrue(IpChecking.isAllowedPage("https://ipcheck-ing.firebaseapp.com/__/auth/handler"))
        assertTrue(IpChecking.isAllowedPage("https://ipcheck-ing.web.app/__/auth/iframe"))
        // Any project can put a page on firebaseapp.com / web.app: only the sign-in path is let in.
        assertFalse(IpChecking.isAllowedPage("https://someone-elses.firebaseapp.com/"))
        assertFalse(IpChecking.isAllowedPage("https://someone-elses.web.app/login"))
        assertFalse(IpChecking.isAllowedPage("https://ipcheck-ing.firebaseapp.com/__/authx"))
        assertFalse(IpChecking.isAllowedPage("https://www.google.com/"))
        assertTrue(IpChecking.isAllowedPage("https://accounts.google.com/o/oauth2/v2/auth"))
        assertTrue(IpChecking.isAllowedPage("https://github.com/login/oauth/authorize?client_id=x"))
        assertTrue(IpChecking.isAllowedPage("https://github.com/sessions/two-factor"))
        assertTrue(IpChecking.isAllowedPage("https://challenges.cloudflare.com/cdn-cgi/challenge-platform/x"))
        assertTrue(IpChecking.isAllowedPage("about:blank"))
        assertFalse(IpChecking.isAllowedPage("https://github.com/someone/repo"))
        assertFalse(IpChecking.isAllowedPage("https://example.com/"))
        assertFalse(IpChecking.isAllowedPage("https://ipcheck.ing.evil.example/"))
        assertFalse(IpChecking.isAllowedPage("http://ipcheck.ing/"))
    }

    @Test
    fun userAgentReadsAsChrome() {
        val wv = "Mozilla/5.0 (Linux; Android 14; Pixel 7 Build/UQ1A.240205.004; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.6778.135 Mobile Safari/537.36"
        assertEquals(
            "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36",
            IpChecking.chromeUserAgent(wv),
        )
        val chrome = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
        assertEquals(chrome, IpChecking.chromeUserAgent(chrome))
        assertEquals("Google Chrome", IpChecking.chromeBrand("Android WebView"))
        assertEquals("Chromium", IpChecking.chromeBrand("Chromium"))
        assertEquals("Not_A Brand", IpChecking.chromeBrand("Not_A Brand"))
    }

    @Test
    fun signInHosts() {
        assertTrue(IpChecking.isSignInHost("https://ipcheck.ing/__/auth/handler?apiKey=x"))
        assertTrue(IpChecking.isSignInHost("https://ipcheck.ing/__/auth/iframe"))
        assertFalse(IpChecking.isSignInHost("https://ipcheck.ing/"))
        assertTrue(IpChecking.isSignInHost("https://identitytoolkit.googleapis.com/v1/projects?key=x"))
        assertTrue(IpChecking.isSignInHost("https://apis.google.com/js/api.js"))
        assertTrue(IpChecking.isSignInHost("https://github.com/login/oauth/authorize"))
        assertTrue(IpChecking.isSignInHost("https://ipcheck-bc38c.firebaseapp.com/__/auth/handler"))
        assertFalse(IpChecking.isSignInHost("https://evilgithub.com/"))
        assertFalse(IpChecking.isSignInHost(null))
        assertEquals("apis.google.com (net::ERR_TIMED_OUT)", IpChecking.failureLine("https://apis.google.com/js/api.js", "net::ERR_TIMED_OUT"))
    }

    @Test
    fun proxyPasswordEveryTimeButNotInALoop() {
        val asks = IpChecking.ProxyAsks(max = 5, windowMs = 1_000)
        // Many connections at once each ask: all get it (test-9 gave it only 3 times, so later connections failed).
        repeat(5) { assertTrue(asks.allow(100L + it)) }
        assertFalse(asks.allow(200))
        // Later, asks count again.
        assertTrue(asks.allow(2_000))
    }
}
