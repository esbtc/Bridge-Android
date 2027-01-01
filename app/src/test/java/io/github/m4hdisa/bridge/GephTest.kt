package io.github.m4hdisa.bridge

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/**
 * Geph's config, control answers and Auto. The net_status fixture is a real answer of geph5-client v0.5.8's
 * control socket (2026-12-29), trimmed to seven exits: four that a free account may use (CA, LT), three Plus only.
 * The conn_info and poll_registration answers are real ones too, the account code left out.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = android.app.Application::class)
class GephTest {
    private val netStatus = JSONObject(javaClass.getResource("/geph-net-status.json")!!.readText())

    @Test
    fun `the config has exactly geph5-client's keys, and the way out`() {
        val c = Geph.config(19909, "/data/x/geph/run.sock", "/data/x/geph/cache.db", "123456789012345678901234", "nl", dryRun = false)
        assertEquals(Geph.CONFIG_KEYS, c.keys().asSequence().toSet())
        assertEquals("127.0.0.1:19909", c.getString("socks5_listen"))
        assertTrue(c.isNull("http_proxy_listen"))
        assertTrue(c.isNull("control_listen"))
        assertEquals("/data/x/geph/run.sock", c.getString("control_listen_unix"))
        assertEquals("NL", c.getJSONObject("exit_constraint").getString("country"))
        assertFalse(c.getBoolean("allow_direct"))
        assertFalse(c.getBoolean("dry_run"))
        assertEquals("123456789012345678901234", c.getJSONObject("credentials").getString("secret"))
        assertEquals(setOf("1500", "1000", "500", "0"), c.getJSONObject("broker").getJSONObject("priority_race").keys().asSequence().toSet())
        // No country: Geph's own choice; a dry run for making an account has no SOCKS port.
        val reg = Geph.config(null, "/s", "/c", null, null, dryRun = true)
        assertEquals("auto", reg.get("exit_constraint"))
        assertTrue(reg.isNull("socks5_listen"))
        assertTrue(reg.getBoolean("dry_run"))
        assertEquals("auto", Geph.exitConstraint("Germany"))
    }

    @Test
    fun `control answers are read, and errors thrown`() {
        val r = JSONObject(Geph.request("poll_registration", 3))
        assertEquals("2.0", r.getString("jsonrpc"))
        assertEquals("poll_registration", r.getString("method"))
        assertEquals(3, r.getJSONArray("params").getInt(0))
        assertEquals(0, Geph.result("""{"jsonrpc":"2.0","result":0,"id":1}"""))
        assertEquals(0.0 to null, Geph.registration(Geph.result("""{"jsonrpc":"2.0","result":{"progress":0.0,"secret":null},"id":1}""")))
        assertEquals(1.0 to "111122223333444455556666", Geph.registration(Geph.result("""{"jsonrpc":"2.0","result":{"progress":1.0,"secret":"111122223333444455556666"},"id":1}""")))
        assertTrue(runCatching { Geph.result("""{"jsonrpc":"2.0","error":{"code":-1,"message":"no such registration"},"id":1}""") }.exceptionOrNull() is Geph.RpcError)
        assertTrue(runCatching { Geph.result("""{"jsonrpc":"2.0","result":{"Err":"bad"},"id":1}""") }.exceptionOrNull() is Geph.RpcError)
        val connected = Geph.result("""{"jsonrpc":"2.0","result":{"sessions":[{"bridge":"51.15.50.231:10824","exit":{"b2e_listen":"88.216.197.28:18001","c2e_listen":"88.216.197.28:18000","city":"Siauliai","country":"LT","expiry":1798513653,"load":0.07}, "protocol":"sosistab3"}],"state":"Connected"},"id":1}""")
        assertEquals(Geph.Exit("LT", "Siauliai", true, 0.07), Geph.connectedExit(connected))
        assertNull(Geph.connectedExit(Geph.result("""{"jsonrpc":"2.0","result":{"state":"Connecting"},"id":1}""")))
        assertTrue(Geph.isPlus(JSONObject().put("plus_expires_unix", System.currentTimeMillis() / 1000 + 3600)))
        assertFalse(Geph.isPlus(JSONObject("""{"bw_consumption":null,"plus_expires_unix":null,"recurring":false,"user_id":1}""")))
    }

    @Test
    fun `a free account sees only the free exits`() {
        val exits = Geph.exits(netStatus)
        assertEquals(7, exits.size)
        assertEquals(listOf("CA", "LT"), Geph.countries(exits, plus = false))
        assertEquals(listOf("CA", "CZ", "LT", "SG", "TW"), Geph.countries(exits, plus = true))
        assertTrue(exits.filter { it.country == "SG" }.none { it.free })
    }

    @Test
    fun `Auto takes the allowed exit that answered quickest lately`() {
        val now = 10L * 24 * 3600_000
        val seen = mapOf("CA" to (180 to now - 3600_000), "LT" to (90 to now - 3600_000), "SG" to (40 to now - 3600_000), "NL" to (30 to now - 5L * 24 * 3600_000))
        // SG is quickest but Plus only; NL was measured too long ago.
        assertEquals("LT", Geph.pickAuto(listOf("CA", "LT", "NL"), seen, now))
        assertNull(Geph.pickAuto(listOf("PL"), seen, now))
        assertNull(Geph.pickAuto(listOf("CA"), emptyMap(), now))
    }

    @Test
    fun `account codes are digits, the kept account and latencies survive`() {
        assertEquals("111122223333444455556666", Geph.cleanCode(" 1111 2222-3333 4444 5555 6666 "))
        assertNull(Geph.cleanCode("hello"))
        assertNull(Geph.cleanCode("1234"))
        val app = ApplicationProvider.getApplicationContext<android.app.Application>()
        assertNull(Geph.secret(app))
        Geph.keep(app, "111122223333444455556666", own = true)
        assertEquals("111122223333444455556666", Geph.secret(app))
        // The code is kept with the encrypted secrets, never in plain text in Geph's own settings.
        org.junit.Assert.assertTrue("gephSecret" in Store.SECRET_KEYS)
        val gephPrefs = app.getSharedPreferences(Geph.PREFS, android.content.Context.MODE_PRIVATE)
        org.junit.Assert.assertFalse(gephPrefs.all.values.any { it == "111122223333444455556666" })
        assertTrue(Geph.ownAccount(app))
        Geph.keepLatency(app, "lt", 120, 1000)
        assertEquals(120 to 1000L, Geph.latencies(app)["LT"])
        Geph.keepExits(app, Geph.exits(netStatus))
        assertEquals(7, Geph.knownExits(app).size)
        Geph.forget(app)
        assertNull(Geph.secret(app))
        assertFalse(Geph.ownAccount(app))
        // A code an older version left in plain text is moved to the secrets and taken out of there.
        gephPrefs.edit().putString("secret", "999988887777666655554444").commit()
        assertEquals("999988887777666655554444", Geph.secret(app))
        org.junit.Assert.assertFalse(gephPrefs.contains("secret"))
        assertEquals("999988887777666655554444", Store(app).gephSecret)
        Geph.forget(app)
        assertNull(Geph.secret(app))
    }
}
