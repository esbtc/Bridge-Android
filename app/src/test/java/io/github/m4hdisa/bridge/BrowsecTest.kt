package io.github.m4hdisa.bridge

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.io.IOException

/**
 * Browsec's free server list and how Bulldozer picks from it. The fixture is Browsec's real answer
 * (GET browsec.com/api/v1/servers?stdomains=1, 2026-12-28), trimmed to six of its countries: free
 * servers in DE, LT and LV, only paid ones in AT and NL, none at all in AU.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = android.app.Application::class)
class BrowsecTest {
    private val fixture = javaClass.getResource("/browsec-servers.json")!!.readText()
    private val servers = Browsec.parse(fixture)

    @Test
    fun `only each country's free servers are taken, never the premium ones`() {
        assertEquals(
            setOf(
                Browsec.Server("DE", "de294.swiftedgeserve.click", 443),
                Browsec.Server("LT", "lt159.staticmirrorhub.fyi", 443),
                Browsec.Server("LT", "lt160.edgecachestatic.link", 443),
                Browsec.Server("LV", "lv305.cdnpulsestatic.link", 443),
                Browsec.Server("LV", "lv304.servefaststatic.work", 24211),
                Browsec.Server("LV", "eu38.cdnpulsestatic.link", 443),
            ),
            servers.toSet(),
        )
        assertEquals(6, servers.size)
        assertTrue(servers.none { it.host.startsWith("de59") || it.host.startsWith("at") || it.host.startsWith("nl") || it.host.startsWith("lv1") })
        assertEquals(setOf("DE", "LT", "LV"), Browsec.countries(servers).toSet())
        // A country's servers keep the list's order.
        assertEquals(listOf("lv305.cdnpulsestatic.link", "lv304.servefaststatic.work", "eu38.cdnpulsestatic.link"), servers.filter { it.country == "LV" }.map { it.host })
    }

    @Test
    fun `a malformed entry is left out and an answer that is not the list throws`() {
        val odd = """{"countries":{"de":{"servers":[{"host":"de1.example.click","port":443},{"host":"","port":443},{"host":"bad host","port":443},{"port":443},{"host":"de2.example.click","port":70000},{"host":"DE3.Example.Click"},"x"]},"xx1":{"servers":[{"host":"a.example.com","port":443}]},"fr":{"premium_servers":[{"host":"fr1.example.click","port":1}]}}}"""
        assertEquals(listOf(Browsec.Server("DE", "de1.example.click", 443), Browsec.Server("DE", "de3.example.click", 443)), Browsec.parse(odd))
        assertEquals(emptyList<Browsec.Server>(), Browsec.parse("""{"countries":{}}"""))
        assertTrue(runCatching { Browsec.parse("""{"error":"nope"}""") }.isFailure)
        assertTrue(runCatching { Browsec.parse("<html>blocked</html>") }.isFailure)
    }

    @Test
    fun `a country gives only its own servers, quickest first, the last good one before the rest`() {
        val lv = Browsec.order(servers, "LV")
        assertEquals(listOf("lv305.cdnpulsestatic.link", "lv304.servefaststatic.work", "eu38.cdnpulsestatic.link"), lv.map { it.host })
        assertEquals(lv, Browsec.order(servers, "lv"))
        assertEquals("eu38.cdnpulsestatic.link", Browsec.order(servers, "LV", last = "eu38.cdnpulsestatic.link:443").first().host)
        val ms = mapOf("lv305.cdnpulsestatic.link:443" to DELAY_FAILED, "lv304.servefaststatic.work:24211" to 90, "eu38.cdnpulsestatic.link:443" to 40)
        assertEquals(listOf("eu38.cdnpulsestatic.link", "lv304.servefaststatic.work", "lv305.cdnpulsestatic.link"), Browsec.order(servers, "LV", ms = ms).map { it.host })
        // A measured answer beats the last good one that didn't answer now.
        assertEquals("eu38.cdnpulsestatic.link", Browsec.order(servers, "LV", last = "lv305.cdnpulsestatic.link:443", ms = ms).first().host)
        // A country with no free server (or no longer in the list) gives nothing to try.
        assertTrue(Browsec.order(servers, "NL").isEmpty())
        assertTrue(Browsec.order(servers, "AT").isEmpty())
    }

    @Test
    fun `Fastest tries every free server, the quickest first`() {
        val ms = servers.associate { it.address to if (it.country == "LT") 30 else 200 } + ("de294.swiftedgeserve.click:443" to 10)
        val all = Browsec.order(servers, "", ms = ms)
        assertEquals(servers.toSet(), all.toSet())
        assertEquals("de294.swiftedgeserve.click", all[0].host)
        assertEquals(setOf("LT"), all.subList(1, 3).map { it.country }.toSet())
    }

    @Test
    fun `a server that doesn't open gives its place to the next`() {
        val lt = Browsec.order(servers, "LT")
        val asked = mutableListOf<String>()
        val (opened, why) = Browsec.firstThatOpens(lt, { false }) { s ->
            asked += s.host
            if (s.host == "lt159.staticmirrorhub.fyi") throw IOException("nothing passed through it")
            "open ${s.host}"
        }
        assertEquals("open lt160.edgecachestatic.link", opened)
        assertEquals(listOf("lt159.staticmirrorhub.fyi", "lt160.edgecachestatic.link"), asked)
        assertEquals(listOf("lt159.staticmirrorhub.fyi: nothing passed through it"), why)
        // None opens: nothing, with every reason.
        val (none, all) = Browsec.firstThatOpens(lt, { false }) { throw IOException("refused") }
        assertNull(none)
        assertEquals(2, all.size)
        // Cancelled: nothing more is tried.
        var tries = 0
        val (stopped, _) = Browsec.firstThatOpens(lt, { tries > 0 }) { tries++; throw IOException("x") }
        assertNull(stopped)
        assertEquals(1, tries)
    }

    @Test
    fun `the Xray outbound is HTTP CONNECT inside TLS with the server's own name`() {
        val s = Browsec.Server("LT", "lt159.staticmirrorhub.fyi", 443)
        val o = Browsec.outbound(s, "89.124.11.28")
        assertEquals("http", o.getString("protocol"))
        val server = o.getJSONObject("settings").getJSONArray("servers").getJSONObject(0)
        assertEquals("89.124.11.28", server.getString("address"))
        assertEquals(443, server.getInt("port"))
        assertFalse(server.has("users"))
        val stream = o.getJSONObject("streamSettings")
        assertEquals("tls", stream.getString("security"))
        assertEquals("lt159.staticmirrorhub.fyi", stream.getJSONObject("tlsSettings").getString("serverName"))
        assertEquals("http/1.1", stream.getJSONObject("tlsSettings").getJSONArray("alpn").getString(0))
        // Inside another way the name goes to its far end.
        assertEquals("lt159.staticmirrorhub.fyi", Browsec.outbound(s).getJSONObject("settings").getJSONArray("servers").getJSONObject(0).getString("address"))
        // In Xray's config, through another way's SOCKS port, with the TLS kept.
        val config = Xray.config(listOf(Xray.Entry(1080, o)), "", "", through = 2080)
        val out = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("through", out.getJSONObject("streamSettings").getJSONObject("sockopt").getString("dialerProxy"))
        assertEquals("tls", out.getJSONObject("streamSettings").getString("security"))
    }

    @Test
    fun `made-up addresses a filtering network answers with are not taken`() {
        for (ip in listOf("10.10.34.35", "127.0.0.1", "0.0.0.0", "192.168.1.1", "169.254.1.1")) assertTrue(ip, Browsec.madeUp(ip))
        for (ip in listOf("89.124.11.28", "185.219.159.119", "37.203.35.6")) assertFalse(ip, Browsec.madeUp(ip))
    }
}
