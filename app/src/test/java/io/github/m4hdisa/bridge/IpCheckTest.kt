package io.github.m4hdisa.bridge

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/** The IP cleanness check: the three sources' answers (real ones, 2026-12-29, through a Geph exit in Lithuania), merged and scored. */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = android.app.Application::class)
class IpCheckTest {
    private val ipApi = """{"status":"success","countryCode":"LT","city":"Šiauliai","isp":"UAB Cherry Servers","org":"UAB Nacionalinis Telekomunikaciju Tinklas","as":"AS16125 UAB \"Cherry Servers\"","mobile":false,"proxy":false,"hosting":true,"query":"88.216.197.28"}"""
    // ipapi.is once its free allowance for the address is spent: no flags, the rest still there.
    private val ipapiIsSpent = """{"ip":"88.216.197.28","hostname":"ip-88-216-197-28.005.ptr.cherryservers.net","is_bogon":false,"company":"UAB Nacionalinis Telekomunikaciju Tinklas","asn":"AS16125 UAB Cherry Servers","city":"Šiauliai","region":"Siauliai","country":"Lithuania"}"""
    private val ipapiIsFull = """{"ip":"203.0.113.7","is_bogon":false,"is_mobile":false,"is_datacenter":false,"is_tor":false,"is_proxy":false,"is_vpn":true,"is_abuser":false,"company":{"name":"Example Home ISP","type":"isp"},"asn":{"asn":64500,"org":"Example"},"location":{"country_code":"de","city":"Berlin"}}"""
    private val proxycheck = """{"status":"ok","88.216.197.28":{"asn":"AS16125","provider":"UAB Cherry Servers","organisation":"UAB Nacionalinis Telekomunikaciju Tinklas","isocode":"LT","city":"Šiauliai","proxy":"no","type":"Hosting"}}"""

    @Test
    fun `each source's answer is read`() {
        val a = IpCheck.parseIpApi(ipApi)!!
        assertEquals("88.216.197.28", a.ip)
        assertEquals("LT", a.country)
        assertEquals("AS16125", a.asn)
        assertEquals(true, a.hosting)
        assertEquals(false, a.proxy)
        assertNull(IpCheck.parseIpApi("""{"status":"fail","message":"quota"}"""))
        val b = IpCheck.parseIpapiIs(ipapiIsSpent)!!
        assertNull(b.hosting)
        assertNull(b.vpn)
        assertEquals("AS16125", b.asn)
        val c = IpCheck.parseIpapiIs(ipapiIsFull)!!
        assertEquals(true, c.vpn)
        assertEquals(false, c.hosting)
        assertEquals("DE", c.country)
        assertEquals("AS64500", c.asn)
        assertEquals("Example Home ISP", c.org)
        val d = IpCheck.parseProxycheck(proxycheck, "88.216.197.28")!!
        assertEquals(true, d.hosting)
        assertEquals(false, d.proxy)
        assertNull(IpCheck.parseProxycheck(proxycheck, "1.1.1.1"))
    }

    @Test
    fun `a data centre's address is medium risk; a proxy in a data centre high; a home line low`() {
        val lt = IpCheck.merge(listOf(IpCheck.parseIpApi(ipApi), IpCheck.parseIpapiIs(ipapiIsSpent), IpCheck.parseProxycheck(proxycheck, "88.216.197.28")))!!
        assertEquals(listOf("ip-api.com", "ipapi.is", "proxycheck.io"), lt.sources)
        assertEquals(65, lt.score)
        assertEquals(IpCheck.Risk.Medium, lt.risk)
        assertFalse(lt.clean)
        assertEquals(20, IpCheck.score(IpCheck.Report("1", hosting = true, proxy = true, vpn = true)))
        assertEquals(IpCheck.Risk.High, IpCheck.riskOf(20))
        val home = IpCheck.Report("2", hosting = false, proxy = false, mobile = true)
        assertEquals(100, home.score)
        assertEquals(IpCheck.Risk.Low, home.risk)
        assertTrue(home.clean)
        assertNull(IpCheck.Report("3", country = "DE").score)
        assertEquals(0, IpCheck.score(IpCheck.Report("4", hosting = true, proxy = true, vpn = true, tor = true, abuser = true)))
    }

    @Test
    fun `answers about another address are left out, and a report survives the settings`() {
        val m = IpCheck.merge(listOf(IpCheck.parseIpApi(ipApi), IpCheck.parseIpapiIs(ipapiIsFull)))!!
        assertEquals(listOf("ip-api.com"), m.sources)
        assertNull(m.vpn)
        assertEquals(m.copy(), IpCheck.Report.fromJson(m.toJson()))
        assertNull(IpCheck.merge(listOf(null, null)))
    }

    @Test
    fun `check asks ip-api first, and the others only when full`() {
        val asked = mutableListOf<String>()
        val get = { url: String -> asked += url; when { url == IpCheck.IP_API -> ipApi; url == IpCheck.IPAPI_IS -> ipapiIsSpent; url.startsWith("https://proxycheck.io/") -> proxycheck; else -> null } }
        assertEquals(true, IpCheck.check(get, full = false)!!.hosting)
        assertEquals(listOf(IpCheck.IP_API), asked)
        asked.clear()
        assertEquals(65, IpCheck.check(get)!!.score)
        assertEquals(listOf(IpCheck.IP_API, IpCheck.IPAPI_IS, IpCheck.proxycheck("88.216.197.28")), asked)
    }
}
