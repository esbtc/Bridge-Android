package io.github.m4hdisa.bridge

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Browsec's free servers, with no account. Browsec's public list (LIST_URL) names, for each country,
 * its free servers ("servers") and its paid ones ("premium_servers"); the free ones take an HTTPS
 * proxy (HTTP CONNECT inside TLS, the server's own name as SNI) with no password. Bulldozer reaches
 * them with the Xray program it already ships (an "http" outbound over TLS), as a local SOCKS port.
 * TCP only: no UDP goes through it. Browsec is a trademark of its owner; Bulldozer is not made,
 * sponsored or endorsed by Browsec.
 */
object Browsec {
    const val LIST_HOST = "browsec.com"
    const val LIST_PATH = "/api/v1/servers?stdomains=1"
    const val LIST_URL = "https://$LIST_HOST$LIST_PATH"

    /** What its free list offered on 2026-12-28, shown until Browsec's own list has come once. */
    val COUNTRIES = listOf("DE", "LT", "LV")

    /** One free server: its country (upper case, as the flags take it), name and port. */
    data class Server(val country: String, val host: String, val port: Int) {
        val address get() = "$host:$port"
    }

    // ---------- the list, without Android ----------

    /**
     * The free servers in Browsec's answer, country by country in its order. Only each country's
     * "servers": "premium_servers" are paid and refuse a client without an account. Anything
     * malformed is left out; an answer that isn't the list at all throws.
     */
    fun parse(json: String): List<Server> {
        val countries = JSONObject(json).getJSONObject("countries")
        val out = mutableListOf<Server>()
        for (code in countries.keys()) {
            if (!Regex("^[a-z]{2}$").matches(code)) continue
            val free = countries.optJSONObject(code)?.optJSONArray("servers") ?: continue
            for (i in 0 until free.length()) {
                val s = free.optJSONObject(i) ?: continue
                val host = s.optString("host").trim().lowercase()
                val port = s.optInt("port", 443)
                if (!Regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$").matches(host) || port !in 1..65535) continue
                out += Server(code.uppercase(), host, port)
            }
        }
        return out.distinctBy { it.address }
    }

    /** The countries with a free server, in the list's order. */
    fun countries(servers: List<Server>): List<String> = servers.map { it.country }.distinct()

    /**
     * The servers to try, in order: for a country only its own, for Fastest (`country` empty) all of
     * them. Those that answered quickest (`ms`, by address; DELAY_FAILED or missing: not measured or
     * no answer) go first, the one that connected last (`last`) before the rest of the same standing.
     * A country Browsec no longer offers gives nothing.
     */
    fun order(servers: List<Server>, country: String, last: String? = null, ms: Map<String, Int> = emptyMap()): List<Server> {
        val mine = if (country.isEmpty()) servers else servers.filter { it.country.equals(country, true) }
        fun rank(s: Server): Int = ms[s.address]?.takeIf { it > 0 } ?: Int.MAX_VALUE
        return mine.withIndex().sortedWith(
            compareBy<IndexedValue<Server>> { rank(it.value) }.thenBy { if (it.value.address == last) 0 else 1 }.thenBy { it.index },
        ).map { it.value }
    }

    /** Tries `servers` in turn until one opens; the reasons the others didn't, for the log and the error. */
    fun <T> firstThatOpens(servers: List<Server>, cancelled: () -> Boolean, open: (Server) -> T): Pair<T?, List<String>> {
        val why = mutableListOf<String>()
        for (s in servers) {
            if (cancelled()) break
            try {
                return open(s) to why
            } catch (e: Exception) {
                why += "${s.host}: ${e.message ?: e.javaClass.simpleName}"
            }
        }
        return null to why
    }

    /**
     * Xray's outbound for one server: HTTP CONNECT inside TLS, the server's name as SNI and in its
     * certificate check, HTTP/1.1 only (Browsec's servers offer nothing else). `ip`: the address looked
     * up on the phone, since Xray can't use the phone's DNS; null leaves the name to the relay's far end.
     */
    fun outbound(s: Server, ip: String? = null): JSONObject = JSONObject()
        .put("protocol", "http")
        .put("settings", JSONObject().put("servers", JSONArray().put(JSONObject().put("address", ip ?: s.host).put("port", s.port))))
        .put(
            "streamSettings",
            JSONObject().put("network", "tcp").put("security", "tls")
                .put("tlsSettings", JSONObject().put("serverName", s.host).put("alpn", JSONArray().put("http/1.1"))),
        )

    /** A looked-up address that a filtering network puts in place of a blocked name's real one. */
    fun madeUp(ip: String): Boolean = runCatching {
        val a = InetAddress.getByName(ip)
        a.isAnyLocalAddress || a.isLoopbackAddress || a.isSiteLocalAddress || a.isLinkLocalAddress || ip.startsWith("10.10.34.")
    }.getOrDefault(true)

    // ---------- on the phone ----------

    private fun dir(context: Context) = File(context.filesDir, "free").also { it.mkdirs() }
    private fun listFile(context: Context) = File(dir(context), "browsec-servers.json")
    private fun lastFile(context: Context) = File(dir(context), "browsec-last.txt")

    /** The last good list Browsec gave, or empty. */
    fun cached(context: Context): List<Server> = runCatching { parse(listFile(context).readText()) }.getOrDefault(emptyList())

    fun lastServer(context: Context): String? = runCatching { lastFile(context).readText().trim().ifEmpty { null } }.getOrNull()

    fun keepLast(context: Context, s: Server) {
        runCatching { lastFile(context).writeText(s.address) }
    }

    /** Keeps an answer that holds at least one free server; returns its servers. */
    private fun keep(context: Context, body: String): List<Server> {
        val servers = parse(body)
        if (servers.isNotEmpty()) runCatching { listFile(context).writeText(body) }
        return servers
    }

    /** Asks Browsec for its list, straight or through a local SOCKS port with no password; empty when nothing usable came. */
    fun fetch(context: Context, through: Int? = null, timeoutMs: Int = 12_000): List<Server> = runCatching {
        val page = if (through == null) Net.direct(LIST_URL, timeoutMs) else Net.getThroughSocks(through, LIST_HOST, LIST_PATH, timeoutMs) ?: throw IOException("no answer")
        if (!page.ok) throw IOException("HTTP ${page.code}")
        keep(context, page.body)
    }.getOrDefault(emptyList())

    /**
     * A server's address as the phone looks it up, or null when it can't be found or the network
     * answers with a made-up one; then it is asked over DNS-over-HTTPS (Cloudflare, Google).
     */
    fun resolve(host: String): String? {
        val plain = runCatching { InetAddress.getAllByName(host).filterIsInstance<Inet4Address>().map { it.hostAddress } }.getOrDefault(emptyList()).filterNotNull()
        plain.firstOrNull { !madeUp(it) }?.let { return it }
        for (url in listOf("https://1.1.1.1/dns-query?ct=application/dns-json&type=A&name=", "https://8.8.8.8/resolve?type=A&name=")) {
            val ip = runCatching {
                val answer = JSONObject(Net.direct(url + host, 6_000).body).optJSONArray("Answer") ?: JSONArray()
                (0 until answer.length()).map { answer.getJSONObject(it) }.firstOrNull { it.optInt("type") == 1 && !madeUp(it.optString("data")) }?.optString("data")
            }.getOrNull()
            if (ip != null) return ip
        }
        return null
    }

    /** How quickly each server's address takes a TCP connection, all at once (ms by address; DELAY_FAILED for none). */
    fun measure(servers: List<Server>, ips: Map<String, String?>, timeoutMs: Int = 2_500): Map<String, Int> {
        if (servers.isEmpty()) return emptyMap()
        val pool = Executors.newFixedThreadPool(servers.size.coerceAtMost(8))
        return try {
            val jobs = servers.associate { s -> s.address to pool.submit<Int> { ips[s.host]?.let { Net.tcpDelay(it, s.port, timeoutMs) } ?: DELAY_FAILED } }
            jobs.mapValues { runCatching { it.value.get(timeoutMs + 1_000L, TimeUnit.MILLISECONDS) }.getOrDefault(DELAY_FAILED) }
        } finally {
            pool.shutdownNow()
        }
    }
}
