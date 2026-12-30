package io.github.m4hdisa.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.URL

/** Requests through the tunnel never follow an https page down to plain http, and keys never go to another host. */
class NetRedirectTest {
    @Test
    fun httpsNeverGoesDownToHttp() {
        val from = URL("https://api.example.com/a?x=1")
        assertEquals(URL("https://api.example.com/b"), Net.redirectTarget(from, "/b"))
        assertEquals(URL("https://other.example/c"), Net.redirectTarget(from, "https://other.example/c"))
        assertThrows(IOException::class.java) { Net.redirectTarget(from, "http://api.example.com/b") }
        assertThrows(IOException::class.java) { Net.redirectTarget(from, "ftp://api.example.com/b") }
        // Plain http (ip-api.com's free plan) may still move to https.
        assertEquals(URL("https://ip-api.com/json"), Net.redirectTarget(URL("http://ip-api.com/json"), "https://ip-api.com/json"))
    }

    @Test
    fun keysStayOnTheirHost() {
        val keys = mapOf("IPQS-KEY" to "secret")
        val from = URL("https://ipqualityscore.com/api/json/ip?ip=1.2.3.4")
        assertEquals(keys, Net.headersAfterRedirect(from, URL("https://ipqualityscore.com/other"), keys))
        assertTrue(Net.headersAfterRedirect(from, URL("https://evil.example/steal"), keys).isEmpty())
        assertTrue(Net.headersAfterRedirect(from, URL("https://ipqualityscore.com:8443/x"), keys).isEmpty())
    }
}
