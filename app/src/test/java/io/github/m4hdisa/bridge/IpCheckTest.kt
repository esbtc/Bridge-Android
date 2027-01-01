package io.github.m4hdisa.bridge

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/**
 * The IP quality check, per ipcheck.ing's method. The answers are real ones (2026-12-29) for three addresses:
 * 104.224.47.183 (ipcheck.ing: 39/100), 88.216.197.28 (ipcheck.ing: 74/100) and a Comcast home line.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = android.app.Application::class)
class IpCheckTest {
    private class Answers(val ip: String, val ipApi: String, val proxycheck: String, val ip2l: String, val sfs: String, val listed: Set<IpCheck.Dnsbl>, val asnCountry: String, val peeringDb: String) {
        fun get(url: String): String? = when {
            url == IpCheck.IP_API -> ipApi
            url == IpCheck.proxycheck(ip) -> proxycheck
            url == IpCheck.ip2location(ip) -> ip2l
            url == IpCheck.stopForumSpam(ip) -> sfs
            url.startsWith("https://dns.google/resolve?name=") -> {
                val list = IpCheck.Dnsbl.entries.first { url.contains(it.zone) }
                if (list in listed) """{"Status":0,"Answer":[{"type":1,"data":"127.0.0.2"}]}""" else """{"Status":3}"""
            }
            url.startsWith("https://stat.ripe.net/") -> """{"data":{"located_resources":[{"location":"$asnCountry"}]}}"""
            url.startsWith("https://www.peeringdb.com/") -> peeringDb
            else -> null
        }
    }

    private val redProxy = Answers(
        "104.224.47.183",
        """{"status":"success","country":"Germany","countryCode":"DE","city":"Berlin","isp":"Red-Proxy","org":"InterLIR LLC","as":"AS219284 payload network","mobile":false,"proxy":false,"hosting":false,"query":"104.224.47.183"}""",
        """{"status":"ok","104.224.47.183":{"asn":"AS219284","provider":"Evgenii Konstantinov","organisation":"InterLIR LLC","isocode":"DE","city":"Frankfurt am Main","proxy":"no","type":"Business","risk":0}}""",
        """{"ip":"104.224.47.183","country_code":"DE","city_name":"Berlin","asn":"219284","as":"Evgenii Konstantinov","is_proxy":false}""",
        """{"success":1,"ip":{"value":"104.224.47.183","frequency":0,"appears":0}}""",
        setOf(IpCheck.Dnsbl.S5h, IpCheck.Dnsbl.Uceprotect),
        "RU",
        """{"data":[{"asn":219284,"info_type":""}]}""",
    )
    private val cherry = Answers(
        "88.216.197.28",
        """{"status":"success","countryCode":"LT","city":"Šiauliai","isp":"UAB Cherry Servers","org":"UAB Nacionalinis Telekomunikaciju Tinklas","as":"AS16125 UAB \"Cherry Servers\"","mobile":false,"proxy":false,"hosting":true,"query":"88.216.197.28"}""",
        """{"status":"ok","88.216.197.28":{"asn":"AS16125","provider":"UAB Cherry Servers","organisation":"UAB Nacionalinis Telekomunikaciju Tinklas","isocode":"LT","city":"Šiauliai","proxy":"no","type":"Hosting","risk":33}}""",
        """{"ip":"88.216.197.28","country_code":"LT","city_name":"Vilnius","asn":"16125","as":"UAB Cherry Servers","is_proxy":false}""",
        """{"success":1,"ip":{"value":"88.216.197.28","frequency":0,"appears":0}}""",
        emptySet(),
        "LT",
        """{"data":[{"asn":16125,"info_type":"Content"}]}""",
    )
    private val comcast = Answers(
        "73.162.10.20",
        """{"status":"success","countryCode":"US","city":"Vallejo","isp":"Comcast Cable Communications","org":"Comcast IP Services, L.L.C.","as":"AS7922 Comcast Cable Communications, LLC","mobile":false,"proxy":false,"hosting":false,"query":"73.162.10.20"}""",
        """{"status":"ok","73.162.10.20":{"asn":"AS7922","provider":"Comcast Cable Communications, LLC","isocode":"US","proxy":"no","type":"Residential","risk":0}}""",
        """{"ip":"73.162.10.20","country_code":"US","asn":"33651","as":"Comcast Cable Communications LLC","is_proxy":false}""",
        """{"success":1,"ip":{"value":"73.162.10.20","frequency":0,"appears":0}}""",
        emptySet(),
        "US",
        """{"data":[{"asn":7922,"info_type":"Cable/DSL/ISP"}]}""",
    )

    @Test
    fun `scores land on ipcheck dot ing's for the addresses it scored`() {
        val red = IpCheck.check({ redProxy.get(it) })!!
        // ipcheck.ing: 39 (data center, proxy, abuse history, ASN-geo mismatch).
        assertEquals(39, red.score)
        assertEquals(true, red.hosting)
        assertEquals(true, red.proxy)
        assertEquals(IpCheck.Abuse.Medium, red.abuse)
        assertEquals(false, red.native)
        assertEquals("RU", red.asnCountry)
        assertEquals(IpCheck.Risk.High, red.risk)
        val lt = IpCheck.check({ cherry.get(it) })!!
        // ipcheck.ing: 74 (data center only).
        assertEquals(72, lt.score)
        assertEquals(true, lt.native)
        assertEquals(IpCheck.Abuse.None, lt.abuse)
        assertEquals(IpCheck.Risk.Medium, lt.risk)
        assertEquals("33/100", lt.metrics["proxycheck.io risk"])
        val home = IpCheck.check({ comcast.get(it) })!!
        assertEquals(100, home.score)
        assertEquals(true, home.residential)
        assertEquals(IpCheck.Risk.Low, home.risk)
        assertTrue(home.clean)
    }

    @Test
    fun `never 100 without a sign of a home or mobile line`() {
        assertEquals(95, IpCheck.Report("1", hosting = false, proxy = false, mobile = false).score)
        assertEquals(100, IpCheck.Report("2", hosting = false, proxy = false, mobile = true).score)
        assertNull(IpCheck.Report("3", country = "DE").score)
        // Two sources agreeing on a VPN weigh more than one; Tor most.
        assertEquals(100 - 22 - 12, IpCheck.Report("4", hosting = true, vpn = true, anonVotes = 1).score)
        assertEquals(100 - 22 - 20, IpCheck.Report("5", hosting = true, vpn = true, anonVotes = 2).score)
        assertEquals(100 - 22 - 45, IpCheck.Report("6", hosting = true, tor = true).score)
        assertEquals(IpCheck.Risk.Low, IpCheck.riskOf(80))
        assertEquals(IpCheck.Risk.Medium, IpCheck.riskOf(50))
        assertEquals(IpCheck.Risk.High, IpCheck.riskOf(49))
    }

    @Test
    fun `names give away proxies, VPNs, hosts and leased space`() {
        assertTrue(IpCheck.hints("Red-Proxy").proxy)
        assertTrue(IpCheck.hints("InterLIR LLC").leasing)
        assertTrue(IpCheck.hints("UAB Cherry Servers").hosting)
        assertTrue(IpCheck.hints("Deac DCR Hosting").hosting)
        assertTrue(IpCheck.hints("ProtonVPN CH2").vpn)
        val home = IpCheck.hints("Comcast Cable Communications", "Deutsche Telekom AG", "Hutchison 3G UK Ltd")
        assertFalse(home.proxy || home.vpn || home.hosting || home.leasing)
        assertNull(IpCheck.fromNames("1", "Comcast", null, null))
        assertEquals(3, IpCheck.fromNames("1", "Red-Proxy", "InterLIR LLC", null)!!.asnLevel)
    }

    @Test
    fun `each source's answer is read`() {
        val a = IpCheck.parseIpApi(cherry.ipApi)!!
        assertEquals("LT", a.country)
        assertEquals("AS16125", a.asn)
        assertEquals("UAB \"Cherry Servers\"", a.asName)
        assertNull(IpCheck.parseIpApi("""{"status":"fail","message":"quota"}"""))
        val v = IpCheck.parseProxycheck("""{"status":"ok","9.9.9.9":{"proxy":"yes","type":"VPN","risk":66}}""", "9.9.9.9")!!
        assertEquals(true, v.vpn)
        assertNull(v.proxy)
        assertEquals(1, v.anonVotes)
        assertNull(IpCheck.parseProxycheck(cherry.proxycheck, "1.1.1.1"))
        assertEquals(listOf(9), IpCheck.parseDoh("""{"Status":0,"Answer":[{"type":1,"data":"127.0.0.9"}]}"""))
        assertEquals(emptyList<Int>(), IpCheck.parseDoh("""{"Status":3}"""))
        assertNull(IpCheck.parseDoh("""{"Status":2}"""))
        val drone = IpCheck.fromDnsbl("1.2.3.4", mapOf(IpCheck.Dnsbl.DroneBl to listOf(9), IpCheck.Dnsbl.TorExit to emptyList()))!!
        assertEquals(true, drone.proxy)
        assertEquals(false, drone.tor)
        assertEquals(1, drone.abuseVotes)
        assertEquals("4.3.2.1.dnsbl.dronebl.org", IpCheck.dnsblName("1.2.3.4", IpCheck.Dnsbl.DroneBl))
        assertNull(IpCheck.dnsblName("2001:db8::1", IpCheck.Dnsbl.DroneBl))
        assertEquals("RU", IpCheck.parseAsnCountry("""{"data":{"located_resources":[{"resource":"219284","location":"RU"}]}}"""))
        assertNull(IpCheck.parsePeeringDb("""{"data":[{"info_type":""}]}"""))
        // Keyless ipapi.is answers without flags: nothing to score.
        assertNull(IpCheck.parseIpapiIs("""{"ip":"1.2.3.4","company":"X","asn":"AS1 X"}"""))
        val keyed = IpCheck.parseIpapiIs("""{"ip":"203.0.113.7","is_datacenter":false,"is_proxy":false,"is_vpn":true,"is_tor":false,"is_abuser":false,"is_mobile":false,"company":{"name":"Example","type":"isp","abuser_score":"0.0004 (Very Low)"},"asn":{"asn":64500,"org":"Example","country":"de","abuser_score":"0.0004 (Very Low)"},"location":{"country_code":"de","city":"Berlin"}}""")!!
        assertEquals(true, keyed.vpn)
        assertEquals("DE", keyed.asnCountry)
        assertEquals(0, keyed.asnLevel)
        val q = IpCheck.parseIpqs("""{"success":true,"fraud_score":90,"proxy":true,"vpn":true,"tor":false,"recent_abuse":true,"connection_type":"Data Center","country_code":"NL"}""", "5.6.7.8")!!
        assertEquals(2, q.abuseVotes)
        assertEquals(true, q.hosting)
        assertEquals("90/100", q.metrics["IPQS fraud score"])
        assertNull(IpCheck.scamalytics("1.2.3.4", "only-key"))
        assertEquals("https://api11.scamalytics.com/v3/me/?key=k&ip=1.2.3.4", IpCheck.scamalytics("1.2.3.4", "me:k"))
        // A user or key with address-shaped characters in it is percent-encoded, not obeyed.
        assertEquals(
            "https://api11.scamalytics.com/v3/a%2Fb%3Fx/?key=k%26ip%3D9.9.9.9%23&ip=1.2.3.4",
            IpCheck.scamalytics("1.2.3.4", "a/b?x:k&ip=9.9.9.9#"),
        )
    }

    @Test
    fun `answers about another address are left out, and a report survives the settings`() {
        val m = IpCheck.merge(listOf(IpCheck.parseIpApi(cherry.ipApi), IpCheck.parseIpApi(comcast.ipApi)))!!
        assertEquals(listOf("ip-api.com"), m.sources)
        val full = IpCheck.check({ redProxy.get(it) })!!
        assertEquals(full, IpCheck.Report.fromJson(full.toJson()))
        assertEquals(39, IpCheck.Report.fromJson(full.toJson()).score)
        assertNull(IpCheck.merge(listOf(null, null)))
    }

    @Test
    fun `the quick check asks ip-api alone, and keys add their sources`() {
        val asked = java.util.Collections.synchronizedList(mutableListOf<String>())
        val quick = IpCheck.check({ asked += it; cherry.get(it) }, full = false)!!
        assertEquals(listOf(IpCheck.IP_API), asked.toList())
        assertEquals(true, quick.hosting)
        asked.clear()
        val headers = java.util.concurrent.ConcurrentHashMap<String, Map<String, String>>()
        IpCheck.check({ asked += it; cherry.get(it) }, keys = IpCheck.Keys(ipapiIs = "K", ipqs = "Q", scamalytics = "u:s", ip2location = "L"), getWith = { url, h -> asked += url; headers[url] = h; cherry.get(url) })
        // The keys go in headers, never in the address.
        assertTrue(asked.contains(IpCheck.ipapiIs("88.216.197.28")))
        assertTrue(asked.contains(IpCheck.ipqs("88.216.197.28")))
        assertEquals(mapOf("Authorization" to "Bearer K"), headers[IpCheck.ipapiIs("88.216.197.28")])
        assertEquals(mapOf("IPQS-KEY" to "Q"), headers[IpCheck.ipqs("88.216.197.28")])
        assertEquals(mapOf("Authorization" to "Bearer L"), headers[IpCheck.ip2location("88.216.197.28")])
        assertTrue(asked.none { "key=K" in it || "/Q/" in it || "key=L" in it })
        assertTrue(asked.any { it.startsWith("https://api11.scamalytics.com/v3/u/") })
        assertEquals(IpCheck.Dnsbl.entries.size, asked.count { it.startsWith("https://dns.google/") })
    }
}
