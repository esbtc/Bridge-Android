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
        assertTrue(IpChecking.isOwnProxy("127.0.0.1", "sing-box"))
        assertTrue(IpChecking.isOwnProxy("127.0.0.1:41234", null))
        assertFalse(IpChecking.isOwnProxy("ipcheck.ing", "sing-box"))
    }
}
