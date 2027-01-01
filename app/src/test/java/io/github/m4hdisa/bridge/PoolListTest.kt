package io.github.m4hdisa.bridge

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/** The public exit pool's list: what is read from it, in what order its configs are tested, and which exits are kept. */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = android.app.Application::class)
class PoolListTest {
    private val uuid = "652c1a22-1b2a-42f0-8b01-16de5ca99da3"
    private val list = listOf(
        "vless://$uuid@203.0.113.1:443?security=reality&sni=cloudflare.com&fp=chrome&pbk=JUkCK2CiHZ92Em3r49FEwQ8HXflDOnPXYWnrSmDG22s&sid=d4b7&type=tcp&flow=xtls-rprx-vision&encryption=none#%F0%9F%87%A9%F0%9F%87%AA%20Germany%20%7C%20VLESS",
        "trojan://secret@203.0.113.2:443?security=tls&sni=example.com&type=ws&path=%2F#%F0%9F%87%B3%F0%9F%87%B1%20Netherlands",
        "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNz@203.0.113.3:8388#%F0%9F%87%A9%F0%9F%87%AA%20Germany%20SS",
        // The same server again, under another name: read once.
        "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNz@203.0.113.3:8388#again",
        // One that doesn't check its server's certificate is left out.
        "trojan://secret@203.0.113.6:443?security=tls&sni=example.com&allowInsecure=1#%F0%9F%87%A9%F0%9F%87%AA%20insecure",
        // UDP-only and unknown kinds are left out.
        "hysteria2://pass@203.0.113.4:443?sni=x.com#hy2",
        "tuic://a:b@203.0.113.5:443#tuic",
        "not a link",
        "",
    ).joinToString("\n")

    private val parsed = PoolList.parse(list) { OwnRelay.outbound(it) }

    @Test
    fun `the list's TCP configs are read once a server, with the country their flag names`() {
        assertEquals(listOf("203.0.113.1:443", "203.0.113.2:443", "203.0.113.3:8388"), parsed.map { it.key })
        assertEquals(listOf("DE", "NL", "DE"), parsed.map { it.flag })
        assertEquals("vless", parsed[0].outbound.getString("protocol"))
        assertEquals("DE", PoolList.flagCountry("🇩🇪 Germany | VLESS"))
        assertEquals("GB", PoolList.flagCountry("x 🇬🇧 UK"))
        assertNull(PoolList.flagCountry("Germany"))
        assertEquals(listOf("DE", "NL"), PoolList.countries(parsed))
    }

    @Test
    fun `configs that worked go first, the cleanest first, then untested in random order, failures last`() {
        val now = 100L * 3600_000
        val more = (10..30).map { PoolList.Candidate("l$it", "203.0.113.$it:443", null, org.json.JSONObject()) }
        val all = parsed + more
        val seen = mapOf(
            "203.0.113.20:443" to PoolList.Seen(true, "DE", 40, 900, now - 3600_000),
            "203.0.113.21:443" to PoolList.Seen(true, "US", 100, 1200, now - 3600_000),
            "203.0.113.22:443" to PoolList.Seen(false, at = now - 3600_000),
            // Worked, but a day and more ago: tested again like a new one.
            "203.0.113.23:443" to PoolList.Seen(true, "FI", 100, 300, now - 30 * 3600_000L),
        )
        val order = PoolList.order(all, "", seen, java.util.Random(1), now)
        assertEquals(all.size, order.size)
        assertEquals(all.toSet(), order.toSet())
        assertEquals(listOf("203.0.113.21:443", "203.0.113.20:443"), order.take(2).map { it.key })
        assertEquals("203.0.113.22:443", order.last().key)
        // Random: another seed, another order of the untested ones.
        assertFalse(order.drop(2).dropLast(1) == PoolList.order(all, "", seen, java.util.Random(2), now).drop(2).dropLast(1))
        // With a country: the ones proved there first, then the ones whose flag says it; one proved elsewhere goes last.
        val de = PoolList.order(all, "de", seen, java.util.Random(1), now)
        assertEquals("203.0.113.20:443", de.first().key)
        assertEquals(setOf("203.0.113.1:443", "203.0.113.3:8388"), de.drop(1).take(2).map { it.key }.toSet())
        assertTrue(de.takeLast(2).map { it.key }.containsAll(listOf("203.0.113.21:443", "203.0.113.22:443")))
    }

    @Test
    fun `exits that answered are kept cleanest first, and only from the chosen country`() {
        val a = IpCheck.Report("1", "DE", hosting = true, proxy = true)
        val b = IpCheck.Report("2", "DE", hosting = false, proxy = false)
        val c = IpCheck.Report("3", "DE", hosting = true, proxy = false)
        val d = IpCheck.Report("4", "DE", hosting = false, proxy = false)
        val found = listOf(a to 300, b to 900, c to 100, d to 400)
        // Bands, not exact scores (the score is the exit's own report): the clean band first even
        // though a poor-band exit is faster; inside a band the measured ping decides.
        val best = PoolList.best(found, { it.first.score }, { it.second }, java.util.Random(1)).map { it.first.ip }
        assertEquals(listOf("4", "2"), best.take(2))
        assertEquals(listOf("3", "1"), best.drop(2))
        // No measurement goes last in its band, however clean.
        val unmeasured = PoolList.best(found + (d to 0), { it.first.score }, { it.second }, java.util.Random(1)).map { it.first.ip }
        assertEquals(listOf("4", "2", "4"), unmeasured.take(3))
        assertEquals(2, PoolList.scoreBand(100))
        assertEquals(1, PoolList.scoreBand(50))
        assertEquals(0, PoolList.scoreBand(49))
        assertEquals(-1, PoolList.scoreBand(null))
        assertTrue(PoolList.fits(b, "de"))
        assertTrue(PoolList.fits(b, ""))
        assertFalse(PoolList.fits(b, "NL"))
        assertFalse(PoolList.fits(null, ""))
    }
}

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = android.app.Application::class)
class PoolHardeningTest {
    @org.junit.Test
    fun `private and loopback servers are left out, public ones and names stay`() {
        for (host in listOf("127.0.0.1", "10.0.0.5", "172.16.0.1", "172.31.255.1", "192.168.1.1", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fd00::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:7f000001", "localhost", "router.lan",
            // Addresses in non-standard forms, single-label names, local/Iranian suffixes.
            "127.1", "2130706433", "0x7f000001", "0x7f.1", "0177.0.0.1", "999.1.1.1", "1.2.3", "router", "nas",
            "printer.home", "server.example.ir", "example.ir")) {
            org.junit.Assert.assertTrue(host, PoolList.isPrivateHost(host))
        }
        for (host in listOf("203.0.113.1", "8.8.8.8", "172.32.0.1", "100.128.0.1", "example.com", "123.example.com", "example.com.", "2606:4700:4700::1111")) {
            org.junit.Assert.assertFalse(host, PoolList.isPrivateHost(host))
        }
        val links = listOf(
            "trojan://secret@127.0.0.1:443?security=tls&sni=example.com#loop",
            "trojan://secret@192.168.1.1:443?security=tls&sni=example.com#lan",
            "trojan://secret@203.0.113.9:443?security=tls&sni=example.com#ok",
        ).joinToString("\n")
        val parsed = PoolList.parse(links) { OwnRelay.outbound(it) }
        org.junit.Assert.assertEquals(listOf("203.0.113.9:443"), parsed.map { it.key })
    }

    @org.junit.Test
    fun `one host and one subnet can only fill so much of the list`() {
        val uuid = "652c1a22-1b2a-42f0-8b01-16de5ca99da3"
        // 30 configs from one /24, on distinct hosts and ports, plus one elsewhere.
        val flood = (1..30).map { "vless://$uuid@203.0.113.$it:443?security=tls&sni=example.com#flood$it" }
        val parsed = PoolList.parse((flood + "vless://$uuid@198.51.100.1:443?security=tls&sni=example.com#other").joinToString("\n")) { OwnRelay.outbound(it) }
        org.junit.Assert.assertEquals(PoolList.MAX_PER_SUBNET, parsed.count { it.key.startsWith("203.0.113.") })
        org.junit.Assert.assertEquals(1, parsed.count { it.key.startsWith("198.51.100.") })
        org.junit.Assert.assertEquals("203.0.113", PoolList.subnetOf("203.0.113.7"))
        org.junit.Assert.assertEquals(null, PoolList.subnetOf("example.com"))
    }
}
