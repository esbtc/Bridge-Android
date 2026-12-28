package io.github.m4hdisa.bridge

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class AmneziaTest {
    // Keys made up for the test, not anyone's (32 bytes each, base64).
    private val private = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
    private val public = "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA="

    private val awg = """
        [Interface]
        PrivateKey = $private
        Address = 10.8.1.2/32
        DNS = 1.1.1.1
        Jc = 4
        Jmin = 40
        Jmax = 70
        S1 = 52
        S2 = 0
        H1 = 1528357821
        H2 = 1847591234
        H3 = 975318642
        H4 = 1262735122

        [Peer]
        PublicKey = $public
        Endpoint = vpn.example.com:51820
        AllowedIPs = 0.0.0.0/0, ::/0
        PersistentKeepalive = 25
    """.trimIndent()

    @Test
    fun pastedConfBecomesOneServer() {
        val links = ShareLink.extract(awg)
        assertEquals(1, links.size)
        assertTrue(links[0].startsWith("awg://"))
        assertFalse("kept on one line", '\n' in links[0])
        val p = ShareLink.parse(links[0])
        assertTrue(p.usesAmnezia)
        assertFalse(p.usesXray)
        assertEquals("amneziawg", p.kind)
        assertEquals("vpn.example.com", p.host)
        assertEquals(51820, p.port)
        assertEquals("vpn.example.com:51820", p.name)
        // The .conf comes back as it was, for libamnezia.so.
        assertEquals(awg, p.amnezia)
        val s = Amnezia.settings(p.amnezia!!)
        assertEquals("4", s.getValue("interface").getValue("jc"))
        assertEquals("1262735122", s.getValue("interface").getValue("h4"))
        assertEquals("25", s.getValue("peer").getValue("persistentkeepalive"))
    }

    @Test
    fun plainWireGuardAndAName() {
        val wg = "[Interface]\r\nPrivateKey = $private\r\nAddress = 10.0.0.2/32\r\nJc = 0\r\n[Peer]\r\nPublicKey = $public\r\nEndpoint = [2001:db8::1]:443\r\n"
        val p = ShareLink.parse(Amnezia.toLink(wg, "Home + office"))
        assertEquals("wireguard", p.kind)
        assertEquals("2001:db8::1", p.host)
        assertEquals(443, p.port)
        assertEquals("Home + office", p.name)
    }

    @Test
    fun brokenConfIsRefused() {
        assertThrows(LinkException::class.java) { ShareLink.parse(Amnezia.toLink("[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = $public\nEndpoint = 1.2.3.4:1")) }
        assertThrows(LinkException::class.java) { ShareLink.parse(Amnezia.toLink("[Interface]\nPrivateKey = $private\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = $public\nEndpoint = 1.2.3.4")) }
        assertFalse(Amnezia.isConf("vless://x@y:1"))
    }

    @Test
    fun singBoxGoesThroughItsPort() {
        val p = ShareLink.parse(ShareLink.extract(awg)[0])
        val input = BoxInput(
            listOf("a" to p, "b" to p),
            "a",
            listOf("a", "b"),
            false,
            null,
            null,
            LocalAccess(9090, "", "secret"),
            LocalAccess(2080, "user", "pass"),
            amneziaPorts = mapOf("a" to 20100),
        )
        val built = BoxConfig.build(input)
        Configs.write("amnezia", built)
        assertEquals("a config libamnezia.so couldn't take is left out", setOf("a"), built.tags.keys)
        val outbounds = JSONObject(built.json).getJSONArray("outbounds")
        val hop = (0 until outbounds.length()).map { outbounds.getJSONObject(it) }.first { it.getString("tag") == built.tags.getValue("a") }
        assertEquals("socks", hop.getString("type"))
        assertEquals("127.0.0.1", hop.getString("server"))
        assertEquals(20100, hop.getInt("server_port"))
    }
}
