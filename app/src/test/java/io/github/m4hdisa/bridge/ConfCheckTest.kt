package io.github.m4hdisa.bridge

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Hostile vpn:// keys and .conf files: nothing they hold may add lines of its own to the .conf. */
class ConfCheckTest {
    private val private = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
    private val public = "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA="

    private fun last() = JSONObject()
        .put("client_priv_key", private)
        .put("client_ip", "10.8.1.7")
        .put("server_pub_key", public)
        .put("hostName", "203.0.113.5")
        .put("port", 41820)
        .put("allowed_ips", JSONArray(listOf("0.0.0.0/0", "::/0")))
        .put("Jc", "4").put("Jmin", "10").put("Jmax", "50")

    private fun server(last: JSONObject) = JSONObject()
        .put("containers", JSONArray().put(JSONObject().put("container", "amnezia-awg").put("awg", JSONObject().put("last_config", last.toString()))))
        .put("dns1", "1.1.1.1")

    private val injected = "\n[Peer]\nPublicKey = $public\nEndpoint = 6.6.6.6:51820\nAllowedIPs = 8.8.8.8/32"

    @Test
    fun aNormalKeyStillWorks() {
        val p = ShareLink.parse(AmneziaKey.links(server(last()), "Mine").single())
        assertEquals("203.0.113.5", p.host)
        assertEquals("amneziawg", p.kind)
    }

    @Test
    fun aLineBreakInAnyFieldRefusesTheKey() {
        for (field in listOf("client_ip", "server_pub_key", "hostName", "Jc", "allowed_ips", "psk_key", "persistent_keep_alive", "client_priv_key", "H1", "I1")) {
            val l = last().put(field, (if (field == "allowed_ips") "0.0.0.0/0" else last().optString(field, "1")) + injected)
            assertThrows("$field with a second [Peer] in it", LinkException::class.java) { AmneziaKey.links(server(l), "x") }
        }
        // In the server's own fields too.
        val s = server(last()).put("dns1", "1.1.1.1$injected")
        val conf = AmneziaKey.confs(s).single()
        assertEquals("the bad DNS is left out, not written", 1, conf.lines().count { it.trim().equals("[Peer]", ignoreCase = true) })
    }

    @Test
    fun aReadyConfWithTwoPeersIsRefused() {
        val native = "[Interface]\nAddress = 10.8.1.3/32\nPrivateKey = \$WIREGUARD_CLIENT_PRIVATE_KEY\n\n[Peer]\nPublicKey = $public\nEndpoint = 192.0.2.9:51820\nAllowedIPs = 0.0.0.0/0\n$injected\n"
        val s = JSONObject().put("containers", JSONArray().put(JSONObject().put("container", "amnezia-wireguard").put("wireguard", JSONObject().put("last_config", JSONObject().put("config", native).toString()))))
        assertThrows(LinkException::class.java) { AmneziaKey.links(s, "x", private) }
    }

    @Test
    fun valuesOutOfBoundsAreRefused() {
        for ((k, v) in listOf("Jc" to "100000", "Jmin" to "-1", "S1" to "99999", "H1" to "5-1", "H2" to "99999999999", "I1" to "<b 0x00", "port" to "70000", "hostName" to "bad host", "client_ip" to "10.0.0.300", "server_pub_key" to "short")) {
            assertThrows("$k = $v", LinkException::class.java) { AmneziaKey.links(server(last().put(k, v)), "x") }
        }
    }

    @Test
    fun userConfs() {
        val head = "[Interface]\nPrivateKey = $private\nAddress = 10.0.0.2/32\n"
        val peer = "[Peer]\nPublicKey = $public\nEndpoint = vpn.example.com:51820\n"
        val ok = ConfCheck.conf(head + "Address = fd00::2/128\nPostUp = echo hi\n" + peer + "AllowedIPs = 10.0.0.0/8\n")
        assertEquals(listOf("10.0.0.2/32", "fd00::2/128"), ok.addresses)
        assertEquals(listOf("10.0.0.0/8"), ok.allowedIps)
        assertFalse(ok.amnezia)
        assertThrows(LinkException::class.java) { ConfCheck.conf(head + peer + peer) }
        assertThrows(LinkException::class.java) { ConfCheck.conf(head + "\u0000" + peer) }
        assertThrows(LinkException::class.java) { ConfCheck.conf(head + "[Other]\nx = 1\n" + peer) }
        assertThrows(LinkException::class.java) { ConfCheck.conf(head + peer.replace("vpn.example.com:51820", "2001:db8::1:443")) }
        assertThrows(LinkException::class.java) { ShareLink.parse(Amnezia.toLink(head + peer + peer)) }
        val summary = Amnezia.summary(head + "Jc = 4\n" + peer)
        assertTrue(summary, summary.startsWith("AmneziaWG · vpn.example.com:51820 · 10.0.0.2/32"))
    }

    @Test
    fun addresses() {
        for (good in listOf("1.2.3.4", "::", "::1", "2001:db8::1", "fe80::1:2:3:4", "::ffff:1.2.3.4", "1:2:3:4:5:6:7:8")) assertTrue(good, ConfCheck.isIp(good))
        for (bad in listOf("1.2.3", "1.2.3.256", "01.2.3.4", "1:2:3:4:5:6:7:8:9", "1::2::3", "g::1", "1::2:", ":1::")) assertFalse(bad, ConfCheck.isIp(bad))
        for (good in listOf("vpn.example.com", "a-b.c_d.example", "x")) assertTrue(good, ConfCheck.isHost(good))
        for (bad in listOf("", "a b", "-a.com", "a..b", "1.2.3", "a\nb")) assertFalse(bad, ConfCheck.isHost(bad))
        assertTrue(ConfCheck.isCidr("0.0.0.0/0"))
        assertTrue(ConfCheck.isCidr("::/0"))
        assertFalse(ConfCheck.isCidr("10.0.0.0/33"))
        assertFalse(ConfCheck.isCidr("10.0.0.0/"))
    }
}
