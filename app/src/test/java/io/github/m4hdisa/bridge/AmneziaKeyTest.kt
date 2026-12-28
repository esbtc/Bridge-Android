package io.github.m4hdisa.bridge

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.Base64
import java.util.zip.Deflater

/** AmneziaVPN's vpn:// keys, built here the way the AmneziaVPN app builds them (qCompress, base64url). */
class AmneziaKeyTest {
    // Keys made up for the test, not anyone's (32 bytes each, base64).
    private val private = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
    private val public = "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA="
    private val shared = "c2hhcmVkc2hhcmVkc2hhcmVkc2hhcmVkc2hhcmVkISE="

    private fun zlib(bytes: ByteArray): ByteArray {
        val d = Deflater()
        d.setInput(bytes)
        d.finish()
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(1024)
        while (!d.finished()) out.write(buffer, 0, d.deflate(buffer))
        d.end()
        return out.toByteArray()
    }

    /** Qt's qCompress: the length, big-endian, then zlib. */
    private fun qCompress(text: String): ByteArray {
        val bytes = text.toByteArray()
        return ByteBuffer.allocate(4).putInt(bytes.size).array() + zlib(bytes)
    }

    private fun vpn(json: JSONObject) = "vpn://" + Base64.getUrlEncoder().withoutPadding().encodeToString(qCompress(json.toString()))

    /** A self-hosted key as AmneziaVPN's "Share" makes it: AWG 2's settings, ranges and all. */
    private fun selfHosted(): JSONObject {
        val last = JSONObject()
            .put("client_priv_key", private)
            .put("client_pub_key", "ignored")
            .put("client_ip", "10.8.1.7")
            .put("server_pub_key", public)
            .put("psk_key", shared)
            .put("hostName", "203.0.113.5")
            .put("port", 41820)
            .put("mtu", "1280")
            .put("allowed_ips", JSONArray(listOf("0.0.0.0/0", "::/0")))
            .put("persistent_keep_alive", "25")
            .put("Jc", "4").put("Jmin", "10").put("Jmax", "50")
            .put("S1", "64").put("S2", "67").put("S3", "17").put("S4", "14")
            .put("H1", "1083487391-1083521230").put("H2", "1610297734-1610330291").put("H3", "1924436102-1924461212").put("H4", "2116003578-2116024017")
            .put("I1", "<r 2><b 0x858000010001>")
        val awg = JSONObject().put("last_config", last.toString()).put("port", "41820").put("transport_proto", "udp")
        return JSONObject()
            .put("containers", JSONArray().put(JSONObject().put("container", "amnezia-awg").put("awg", awg)))
            .put("defaultContainer", "amnezia-awg")
            .put("description", "My server")
            .put("dns1", "1.1.1.1")
            .put("dns2", "1.0.0.1")
            .put("hostName", "203.0.113.5")
    }

    @Test
    fun selfHostedKeyBecomesAServer() {
        val text = vpn(selfHosted())
        assertTrue(AmneziaKey.isKey("  $text\n"))
        val key = AmneziaKey.decode(text)
        assertFalse(AmneziaKey.needsApi(key))
        val links = AmneziaKey.links(key, AmneziaKey.nameOf(key))
        assertEquals(1, links.size)
        val p = ShareLink.parse(links[0])
        assertTrue(p.usesAmnezia)
        assertEquals("amneziawg", p.kind)
        assertEquals("203.0.113.5", p.host)
        assertEquals(41820, p.port)
        assertEquals("My server", p.name)
        val s = Amnezia.settings(p.amnezia!!)
        val iface = s.getValue("interface")
        val peer = s.getValue("peer")
        assertEquals(private, iface["privatekey"])
        assertEquals("10.8.1.7", iface["address"])
        assertEquals("1.1.1.1, 1.0.0.1", iface["dns"])
        assertEquals("1280", iface["mtu"])
        assertEquals("17", iface["s3"])
        assertEquals("14", iface["s4"])
        assertEquals("1083487391-1083521230", iface["h1"])
        assertEquals("2116003578-2116024017", iface["h4"])
        assertEquals("<r 2><b 0x858000010001>", iface["i1"])
        assertEquals(public, peer["publickey"])
        assertEquals(shared, peer["presharedkey"])
        assertEquals("203.0.113.5:41820", peer["endpoint"])
        assertEquals("0.0.0.0/0, ::/0", peer["allowedips"])
        assertEquals("25", peer["persistentkeepalive"])
    }

    @Test
    fun everyPackingIsRead() {
        val json = selfHosted().toString()
        val forms = listOf(
            vpn(selfHosted()),
            "vpn://" + Base64.getUrlEncoder().encodeToString(qCompress(json)), // with padding
            "vpn://" + Base64.getUrlEncoder().withoutPadding().encodeToString(zlib(json.toByteArray())), // plain zlib
            "vpn://" + Base64.getEncoder().encodeToString(json.toByteArray()), // plain JSON
            "vpn://$json",
        )
        for (form in forms) assertEquals(form.take(30), "My server", AmneziaKey.decode(form).getString("description"))
        assertThrows(LinkException::class.java) { AmneziaKey.decode("vpn://bm90IGpzb24") }
        assertThrows(LinkException::class.java) { AmneziaKey.decode("vpn://*not base64*") }
    }

    @Test
    fun amneziaFreeKeysAskTheApi() {
        // As the Telegram bots hand them out: the older API (config_version 1) and the gateway (2).
        val legacy = JSONObject().put("config_version", 1.0).put("api_endpoint", "https://192.0.2.1/api/v1/request/awg/").put("protocol", "awg")
            .put("name", "AmneziaFree IR").put("description", "AmneziaFree for Iran").put("api_key", "made-up")
        val gateway = JSONObject().put("config_version", 2).put("name", "AmneziaFree IR").put("description", "AmneziaFree for Iran")
            .put("api_config", JSONObject().put("service_type", "amnezia-free").put("service_protocol", "awg").put("user_country_code", "ir"))
            .put("auth_data", JSONObject().put("api_key", "made-up"))
        for (k in listOf(legacy, gateway)) {
            val key = AmneziaKey.decode(vpn(k))
            assertTrue(AmneziaKey.needsApi(key))
            assertEquals("AmneziaFree IR", AmneziaKey.nameOf(key))
        }
        assertFalse(AmneziaKey.needsApi(selfHosted()))
    }

    /**
     * The config Amnezia's API sends back: the client's key is this phone's, AWG settings may sit on
     * the container (older answers), and AWG 3.1's settings and a keepalive range come along.
     */
    @Test
    fun apiConfigTakesThePhonesKey() {
        val last = JSONObject().put("client_ip", "172.29.0.5/32").put("server_pub_key", public).put("hostName", "198.51.100.4")
            .put("port", "39431").put("allowed_ips", JSONArray(listOf("0.0.0.0/0"))).put("persistent_keep_alive", "25-35")
            .put("HeaderProtectionKey", shared).put("RandomTrailers", "true")
        val awg = JSONObject().put("last_config", last.toString()).put("Jc", "3").put("Jmin", "10").put("Jmax", "50").put("H1", "100-200").put("S3", "17")
        val server = JSONObject().put("name", "AmneziaFree IR").put("dns1", "1.1.1.1").put("dns2", "\$SECONDARY_DNS")
            .put("containers", JSONArray().put(JSONObject().put("container", "amnezia-awg2").put("awg", awg)))
        assertTrue("no key, no server", AmneziaKey.links(server, "x").isEmpty())
        val links = AmneziaKey.links(server, AmneziaKey.nameOf(JSONObject(), server), private)
        val p = ShareLink.parse(links.single())
        assertEquals("AmneziaFree IR", p.name)
        assertEquals("amneziawg", p.kind)
        val iface = Amnezia.settings(p.amnezia!!).getValue("interface")
        assertEquals(private, iface["privatekey"])
        assertEquals("1.1.1.1", iface["dns"])
        assertEquals("3", iface["jc"])
        assertEquals("100-200", iface["h1"])
        assertEquals(shared, iface["headerprotectionkey"])
        assertEquals("true", iface["randomtrailers"])
        assertEquals("25-35", Amnezia.settings(p.amnezia!!).getValue("peer")["persistentkeepalive"])
    }

    @Test
    fun readyConfAndPlainWireGuard() {
        // A last_config with only its ready .conf, placeholders and all.
        val native = "[Interface]\nAddress = 10.8.1.3/32\nDNS = \$PRIMARY_DNS, \$SECONDARY_DNS\nPrivateKey = \$WIREGUARD_CLIENT_PRIVATE_KEY\n\n[Peer]\nPublicKey = $public\nEndpoint = 192.0.2.9:51820\nAllowedIPs = 0.0.0.0/0\n"
        val wg = JSONObject().put("last_config", JSONObject().put("config", native).toString())
        val server = JSONObject().put("dns1", "9.9.9.9").put("description", "Plain")
            .put("containers", JSONArray().put(JSONObject().put("container", "amnezia-wireguard").put("wireguard", wg)))
        assertTrue("its key isn't known", AmneziaKey.confs(server).isEmpty())
        val p = ShareLink.parse(AmneziaKey.links(server, "Plain", private).single())
        assertEquals("wireguard", p.kind)
        val iface = Amnezia.settings(p.amnezia!!).getValue("interface")
        assertEquals(private, iface["privatekey"])
        assertEquals("9.9.9.9, 1.0.0.1", iface["dns"])
        // Containers that aren't AmneziaWG or WireGuard are left out; two servers get numbered names.
        val two = JSONObject(selfHosted().toString())
        val containers = two.getJSONArray("containers")
        containers.put(JSONObject(containers.getJSONObject(0).toString()))
        containers.put(JSONObject().put("container", "amnezia-xray").put("xray", JSONObject().put("last_config", "{}")))
        assertEquals(listOf("My server 1", "My server 2"), AmneziaKey.links(two, "My server").map { ShareLink.parse(it).name })
    }
}
