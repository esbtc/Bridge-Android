package io.github.m4hdisa.bridge

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream

/** Bulldozer's local SOCKS ports ask for its local password, and everything that goes through one gives it. */
class LocalSocksTest {
    private val awg = "[Interface]\nPrivateKey = MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\nAddress = 10.8.1.2/32\n\n[Peer]\nPublicKey = ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=\nEndpoint = 203.0.113.1:51820\n"

    private fun outbound(json: String, tag: String): JSONObject {
        val all = JSONObject(json).getJSONArray("outbounds")
        return (0 until all.length()).map { all.getJSONObject(it) }.first { it.getString("tag") == tag }
    }

    @Test
    fun theCredentialsAreRandomAndOnlyForMarkedPorts() {
        assertTrue(LocalSocks.user.length >= 16 && LocalSocks.pass.length >= 32)
        assertNotEquals(LocalSocks.user, LocalSocks.pass)
        LocalSocks.mark(41001)
        assertTrue(LocalSocks.needsAuth(41001))
        assertFalse(LocalSocks.needsAuth(41002))
        assertEquals("socks5://${LocalSocks.user}:${LocalSocks.pass}@127.0.0.1:41001", LocalSocks.url(41001))
        assertEquals("socks5://127.0.0.1:41002", LocalSocks.url(41002))
        LocalSocks.unmark(41001)
        assertFalse(LocalSocks.needsAuth(41001))
        assertEquals(setOf(LocalSocks.ENV_USER, LocalSocks.ENV_PASS), LocalSocks.env().keys)
    }

    @Test
    fun singBoxGivesThePasswordToPortsThatAskForIt() {
        val p = ShareLink.parse(Amnezia.toLink(awg))
        LocalSocks.mark(41010)
        LocalSocks.mark(41012)
        try {
            val built = BoxConfig.build(
                BoxInput(listOf("a" to p), "a", listOf("a"), false, null, null, LocalAccess(9090, "", "s"), LocalAccess(2080, "u", "p"), amneziaPorts = mapOf("a" to 41010), throughPort = 41011),
            )
            val a = outbound(built.json, built.tags.getValue("a"))
            assertEquals(LocalSocks.user, a.getString("username"))
            assertEquals(LocalSocks.pass, a.getString("password"))
            // A port that asks for none (Tor's, Geph's, Aether's) gets none.
            assertFalse(outbound(built.json, BoxConfig.THROUGH_TAG).has("username"))
            val way = BoxConfig.build(BoxInput(emptyList(), Ways.idOf(WayKind.Opera), emptyList(), false, null, null, LocalAccess(9090, "", "s"), LocalAccess(2080, "u", "p"), wayPort = 41012))
            assertEquals(LocalSocks.pass, outbound(way.json, BoxConfig.WAY_TAG).getString("password"))
        } finally {
            LocalSocks.unmark(41010)
            LocalSocks.unmark(41012)
        }
    }

    @Test
    fun xrayTorAndAetherGiveItToo() {
        LocalSocks.mark(41020)
        try {
            val o = JSONObject().put("protocol", "freedom")
            val config = Xray.config(listOf(Xray.Entry(41021, o)), LocalSocks.user, LocalSocks.pass, through = 41020)
            val inbound = config.getJSONArray("inbounds").getJSONObject(0).getJSONObject("settings")
            assertEquals("password", inbound.getString("auth"))
            val through = (0 until config.getJSONArray("outbounds").length()).map { config.getJSONArray("outbounds").getJSONObject(it) }.first { it.getString("tag") == "through" }
            val user = through.getJSONObject("settings").getJSONArray("servers").getJSONObject(0).getJSONArray("users").getJSONObject(0)
            assertEquals(LocalSocks.user, user.getString("user"))
            val torrc = Tor.torrc(9050, "/d", null, "", 41020, emptyList(), "/l", 1)
            assertTrue(torrc.contains("Socks5ProxyUsername ${LocalSocks.user}"))
            assertTrue(torrc.contains("Socks5ProxyPassword ${LocalSocks.pass}"))
            assertFalse(Tor.torrc(9050, "/d", null, "", 41099, emptyList(), "/l", 1).contains("Socks5ProxyUsername"))
            val psiphon = Warp.psiphonArgs(1, "/b", "/d", "DE", 41020)
            assertEquals(LocalSocks.url(41020), psiphon[psiphon.indexOf("--upstream") + 1])
        } finally {
            LocalSocks.unmark(41020)
        }
    }

    @Test
    fun theClientOffersBothAndAnswersThePassword() {
        // The port picks the password (2) and accepts it (1, 0).
        val out = ByteArrayOutputStream()
        LocalSocks.greet(out, DataInputStream(ByteArrayInputStream(byteArrayOf(5, 2, 1, 0))))
        val sent = out.toByteArray()
        assertEquals(listOf<Byte>(5, 2, 0, 2), sent.take(4))
        assertTrue(sent.drop(4).toByteArray().contentEquals(LocalSocks.credentials()))
        // A port that asks for none: nothing more is sent.
        val plain = ByteArrayOutputStream()
        LocalSocks.greet(plain, DataInputStream(ByteArrayInputStream(byteArrayOf(5, 0))))
        assertEquals(4, plain.size())
    }
}
