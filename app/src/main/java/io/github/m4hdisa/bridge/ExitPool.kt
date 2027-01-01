package io.github.m4hdisa.bridge

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * The public exit pool's list: free Xray configs that a public collector gathers from public subscriptions and
 * channels (github.com/justVisiting992/xray-Config-Collector, its mixed_iran.txt, republished every 12 hours).
 * The idea of using that list behind WARP comes from WayOut (github.com/justVisiting992/WayOut); this is
 * Bulldozer's own code. Without Android in it, so unit tests can check parsing and ordering.
 */
object PoolList {
    const val HOST = "raw.githubusercontent.com"
    const val PATH = "/justVisiting992/xray-Config-Collector/main/mixed_iran.txt"

    /** At most this many configs are read from a list. */
    const val MAX = 25_000

    /** Configs Xray runs over TCP; hysteria2 and tuic are UDP and the way in may not carry it. */
    val SCHEMES = setOf("vless", "vmess", "trojan", "ss")

    /** A config from the list: its link, its server (host:port, to tell repeats apart), and the country its name's flag says. */
    data class Candidate(val link: String, val key: String, val flag: String?, val outbound: JSONObject)

    /** What a test of one config found: whether it carried a request, the country it left from, its score, and when. */
    data class Seen(val ok: Boolean, val country: String? = null, val score: Int? = null, val ms: Int = 0, val at: Long = 0, val ip: String? = null)

    /** A seen config that worked counts for this long; one that didn't waits at the end for this long. */
    const val OK_FRESH_MS = 24 * 3600_000L
    const val FAIL_FRESH_MS = 6 * 3600_000L

    /** "🇩🇪 Germany | …": the country of a name's first flag, from its two regional indicator letters. */
    fun flagCountry(name: String): String? {
        val cps = name.codePoints().toArray()
        for (i in 0 until cps.size - 1) {
            val a = cps[i] - 0x1F1E6
            val b = cps[i + 1] - 0x1F1E6
            if (a in 0..25 && b in 0..25) return "${'A' + a}${'A' + b}"
        }
        return null
    }

    /** At most this many configs from one host, and from one /24 (or IPv6 /64): one operator flooding the list buys no more of it. */
    const val MAX_PER_HOST = 4
    const val MAX_PER_SUBNET = 8

    /**
     * The configs in a list, one link a line, repeats of a server once; `outboundOf` gives Xray's
     * outbound, or null when it can't run one. Left out: configs that don't check their server's
     * certificate, servers at private/loopback/link-local addresses (a public exit has no business
     * pointing inside a network), and more than a few configs from one host or subnet, so a single
     * operator can't fill the list — and with it the pool — with their own exits.
     */
    fun parse(text: String, outboundOf: (String) -> JSONObject?): List<Candidate> {
        val seen = HashSet<String>()
        val perHost = HashMap<String, Int>()
        val perSubnet = HashMap<String, Int>()
        val out = ArrayList<Candidate>()
        for (raw in text.lineSequence()) {
            if (out.size >= MAX) break
            val line = raw.trim()
            val scheme = line.substringBefore("://", "").lowercase()
            if (scheme !in SCHEMES) continue
            val outbound = runCatching { outboundOf(line) }.getOrNull() ?: continue
            // A public config that doesn't check its server's certificate can be anyone's: left out.
            if (isInsecure(line, outbound)) continue
            val (host, port) = serverOf(outbound) ?: continue
            if (isPrivateHost(host)) continue
            val key = "${host.lowercase()}:$port"
            if (!seen.add(key)) continue
            val hostKey = host.lowercase()
            if ((perHost[hostKey] ?: 0) >= MAX_PER_HOST) continue
            val subnet = subnetOf(host)
            if (subnet != null && (perSubnet[subnet] ?: 0) >= MAX_PER_SUBNET) continue
            perHost[hostKey] = (perHost[hostKey] ?: 0) + 1
            if (subnet != null) perSubnet[subnet] = (perSubnet[subnet] ?: 0) + 1
            val name = runCatching { ShareLink.nameOf(line) }.getOrNull() ?: PercentDecode.decode(line.substringAfter('#', ""))
            out += Candidate(line, key, flagCountry(name), outbound)
        }
        return out
    }

    /**
     * Whether a host must not be a public exit's server: an IP literal inside a network (loopback, private,
     * link-local, multicast, unspecified), an address written in a non-standard form some resolvers still
     * read as one (127.1, 2130706433, 0x7f000001, 0177.0.0.1), a single-label name (a machine on the local
     * network, never a public server), or a local/Iranian suffix (.local, .internal, .lan, .home, .ir).
     * Other names pass: they resolve later, through the way in, and are not resolved here.
     */
    fun isPrivateHost(host: String): Boolean {
        val h = host.trim().trim('[', ']').lowercase().removeSuffix(".")
        if (h.isEmpty() || '%' in h) return true
        val v4 = h.split('.').map { it.toIntOrNull() }
        if (v4.size == 4 && v4.all { it != null && it in 0..255 } && h.split('.').none { it.length > 1 && it.startsWith("0") }) {
            val (a, b) = v4[0]!! to v4[1]!!
            return a == 0 || a == 10 || a == 127 || a >= 224 ||
                (a == 172 && b in 16..31) || (a == 192 && b == 168) || (a == 169 && b == 254) ||
                (a == 100 && b in 64..127) || (a == 192 && b == 0) || (a == 198 && b in 18..19)
        }
        if (':' in h) {
            // IPv6 literal: ::1, ::, fe80::/10, fc00::/7, ff00::/8, and IPv4-mapped forms of the above.
            val mapped = h.substringAfterLast(':').takeIf { '.' in it }
            if (mapped != null && isPrivateHost(mapped)) return true
            // ::ffff:7f000001, the mapped form written as one hex number.
            if (h.startsWith("::ffff:") && mapped == null) {
                val rest = h.removePrefix("::ffff:")
                if (rest.length !in 1..8 || rest.toLongOrNull(16) == null) return true
            }
            val mappedHex = h.removePrefix("::ffff:").takeIf { it != h && it.length in 1..8 }
                ?.toLongOrNull(16)
            if (mappedHex != null) {
                return isPrivateHost("${mappedHex shr 24}.${(mappedHex shr 16) and 255}.${(mappedHex shr 8) and 255}.${mappedHex and 255}")
            }
            val head = h.substringBefore(':').ifEmpty { "0" }
            val first = head.toIntOrNull(16) ?: return true
            return h == "::" || h == "::1" || first in 0xfe80..0xfebf || first in 0xfc00..0xfdff || first >= 0xff00
        }
        // A number, or dotted numbers/hex, in any form but the plain dotted quad checked above:
        // 127.1, 2130706433, 0x7f000001, 0x7f.1, 0177.0.0.1, 999.1.1.1.
        val labels = h.split('.')
        if (labels.all { label ->
                label.isNotEmpty() && (label.all { it.isDigit() } ||
                    (label.startsWith("0x") && label.length > 2 && label.drop(2).all { it.isDigit() || it in 'a'..'f' }))
            }) return true
        if ('.' !in h) return true
        return h == "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") ||
            h.endsWith(".lan") || h.endsWith(".home") || h.endsWith(".ir")
    }

    /** The /24 of an IPv4 address, the /64 of an IPv6 one, for telling one operator's exits apart; null for a name. */
    fun subnetOf(host: String): String? {
        val h = host.trim().trim('[', ']').lowercase()
        val v4 = h.split('.')
        if (v4.size == 4 && v4.all { it.toIntOrNull() in 0..255 }) return v4.take(3).joinToString(".")
        if (':' in h) {
            val groups = h.split(':').filter { it.isNotEmpty() }
            if (groups.isNotEmpty()) return groups.take(4).joinToString(":")
        }
        return null
    }

    /** Whether a config skips the server's certificate check (allowInsecure / insecure in its link or its outbound). */
    fun isInsecure(link: String, outbound: JSONObject?): Boolean {
        val query = link.substringBefore('#').substringAfter('?', "")
        val flagged = query.split('&').any { kv ->
            val k = kv.substringBefore('=').lowercase()
            val v = PercentDecode.decode(kv.substringAfter('=', "")).lowercase()
            (k == "allowinsecure" || k == "insecure") && (v == "1" || v == "true")
        }
        if (flagged) return true
        val tls = outbound?.optJSONObject("streamSettings")?.let { it.optJSONObject("tlsSettings") ?: it.optJSONObject("xtlsSettings") }
        return tls?.optBoolean("allowInsecure") == true
    }

    /** The server of an Xray outbound: its flat settings (VLESS, VMess, Trojan) or its first server (Shadowsocks). */
    fun serverOf(o: JSONObject): Pair<String, Int>? {
        val (host, port) = Xray.server(o)
        if (host.isNotEmpty() && port > 0) return host to port
        val s = o.optJSONObject("settings") ?: return null
        val first = (s.optJSONArray("servers") ?: s.optJSONArray("vnext"))?.optJSONObject(0) ?: return null
        return first.optString("address").takeIf { it.isNotEmpty() && first.optInt("port") > 0 }?.let { it to first.optInt("port") }
    }

    /**
     * The order to test configs in, so the cleaner exits come first:
     * 1. configs that worked lately (from the right country, when one is chosen), the best score first;
     * 2. configs not tested lately, in random order, those whose name's flag is the chosen country first;
     * 3. last, configs that failed lately or left from another country than the one chosen.
     */
    fun order(all: List<Candidate>, country: String, seen: Map<String, Seen>, random: java.util.Random, now: Long = System.currentTimeMillis()): List<Candidate> {
        val want = country.uppercase().takeIf { it.length == 2 }
        val good = ArrayList<Candidate>()
        val fresh = ArrayList<Candidate>()
        val flagged = ArrayList<Candidate>()
        val bad = ArrayList<Candidate>()
        for (c in all) {
            val s = seen[c.key]
            when {
                s != null && s.ok && now - s.at < OK_FRESH_MS && (want == null || s.country == want) -> good += c
                s != null && (!s.ok && now - s.at < FAIL_FRESH_MS || s.ok && now - s.at < OK_FRESH_MS && want != null && s.country != want) -> bad += c
                want != null && c.flag == want -> flagged += c
                else -> fresh += c
            }
        }
        // The score is the exit's own report (ip-api over plain HTTP through the exit itself), so it
        // only sorts into broad bands: faking a perfect score wins no place in a cleaner band.
        // Inside a band the measured ping decides (fastest first); unmeasured ones go last in the
        // band, shuffled, so they still get tried.
        val ranked = good.groupBy { scoreBand(seen[it.key]?.score) }.entries.sortedByDescending { it.key }
            .flatMap { (_, band) -> bySpeed(band, { seen[it.key]?.ms ?: 0 }, random) }
        good.clear(); good += ranked
        flagged.shuffle(random)
        fresh.shuffle(random)
        bad.shuffle(random)
        return good + flagged + fresh + bad
    }

    /** A score's broad band: clean (80+), middling (50+), poor, unknown last. */
    fun scoreBand(score: Int?): Int = when {
        score == null -> -1
        score >= 80 -> 2
        score >= 50 -> 1
        else -> 0
    }

    /**
     * Among exits that answered, the ones to use first: the cleanest band first, fastest measured
     * ping first inside it. The score is self-reported by the exit (see order), so an exact score
     * ranking would let an operator who fakes a perfect score always be picked; a band keeps the
     * signal, not the crown, and the ping inside it is measured here, not reported by the exit.
     */
    fun <T> best(found: List<T>, score: (T) -> Int?, ms: (T) -> Int, random: java.util.Random = java.util.Random()): List<T> =
        found.groupBy { scoreBand(score(it)) }.entries.sortedByDescending { it.key }
            .flatMap { (_, band) -> bySpeed(band, ms, random) }

    /** Fastest measured first; no measurement (`ms` <= 0) goes last, shuffled among themselves. */
    private fun <T> bySpeed(band: List<T>, ms: (T) -> Int, random: java.util.Random): List<T> {
        val (measured, unmeasured) = band.partition { ms(it) > 0 }
        return measured.sortedBy { ms(it) } + unmeasured.shuffled(random)
    }

    /** Whether an exit that answered is one to keep: from the chosen country, when one is. */
    fun fits(report: IpCheck.Report?, country: String): Boolean = report != null && (country.isEmpty() || report.country.equals(country, ignoreCase = true))

    /** The countries a list's flags name, the most common first. */
    fun countries(all: List<Candidate>, limit: Int = 30): List<String> = all.mapNotNull { it.flag }.groupingBy { it }.eachCount().entries.sortedByDescending { it.value }.take(limit).map { it.key }
}

/**
 * The public exit pool behind WARP: a free Xray config from the collector's list as the exit, always reached
 * INSIDE another way (WARP by default, or any way that works): the list is fetched through it and every config
 * is dialled through it (Xray's dialerProxy), never from the phone's own line. Configs are tested in random
 * order, a batch at a time, each with one request to ip-api.com through it, which also gives its country and
 * whether its address is a data centre's or a proxy's; the cleanest that fits is used and about four more are
 * kept ready. Traffic goes to a small local SOCKS port of Bulldozer's that passes it to the exit in use, so a
 * stalled exit is swapped for a spare (or by "Next exit") without the VPN reconnecting.
 */
class ExitPool(private val context: Context, private val note: (String) -> Unit) {
    private val dir = File(context.filesDir, "pool")
    private val listFile get() = File(dir, "list.txt")
    private val seenFile get() = File(dir, "seen.json")
    private val countriesFile get() = File(dir, "countries.json")

    /** One Xray running a batch of configs, one local port each; stopped once none of its ports is in use or ready. */
    private inner class Batch(val xray: XrayProcess, val log: File) {
        val inUse = AtomicInteger()
        fun release() {
            if (inUse.decrementAndGet() <= 0) stop()
        }
        fun stop() {
            xray.stop()
            log.delete()
            batches.remove(this)
        }
    }

    /** An exit that answered: its port in its batch, its config, and what ip-api.com said of its address. */
    private inner class Ready(val port: Int, val candidate: PoolList.Candidate, val report: IpCheck.Report, val ms: Int, val batch: Batch)

    private val ready = CopyOnWriteArrayList<Ready>()
    private val batches = CopyOnWriteArrayList<Batch>()

    @Volatile
    private var current: Ready? = null

    /** On a starred exit (Store.poolPin): no other exits are tested or switched to unless the user asks. */
    @Volatile
    private var pinned = false
    private val stopped = AtomicBoolean(false)
    private val refilling = AtomicBoolean(false)
    private var queue: ArrayDeque<PoolList.Candidate> = ArrayDeque()
    private var country = ""
    private var entry = 0
    private var front: ServerSocket? = null
    private val pumps = Executors.newCachedThreadPool { r -> Thread(r).apply { isDaemon = true } }
    private val seen = HashMap<String, PoolList.Seen>()

    /**
     * Opens the pool inside the way on local SOCKS port `through`: the list, a first batch of tests, the
     * front port. `country`: an exit there only (proved by ip-api.com); empty for any.
     */
    fun open(country: String, through: Int, o: FreeWays.Options): Opened {
        if (!XrayProcess(context).available) throw IOException("this build has no Xray")
        this.country = country.uppercase()
        entry = through
        dir.mkdirs()
        loadSeen()
        // A starred exit (Favorite): exactly that config, never a new pick from the list.
        val pin = Store(context).poolPin?.let { link -> runCatching { PoolList.parse(link) { OwnRelay.outbound(it) }.firstOrNull() }.getOrNull() }
        pinned = pin != null
        var tested = 0
        if (pin != null) {
            this.country = ""
            queue = ArrayDeque(listOf(pin))
            note("Public exits: connecting to the starred exit ${pin.key.substringAfterLast(':').let { "(port $it)" }} through local SOCKS $through")
            // Twice: a public server may miss one request.
            for (round in 1..PIN_TRIES) {
                if (ready.isNotEmpty() || o.cancelled()) break
                o.progress(R.string.progress_pool_pinned, "$round")
                if (queue.isEmpty()) queue = ArrayDeque(listOf(pin))
                tested += testBatch()
            }
        } else {
            o.progress(R.string.progress_pool_list, "")
            val list = list(through)
            if (list.isEmpty()) throw IOException("the public exit list didn't come and none was kept")
            queue = ArrayDeque(PoolList.order(list, this.country, seen, java.util.Random()))
            note("Public exits: ${list.size} configs in the list, testing them in random order through local SOCKS $through${if (this.country.isNotEmpty()) ", for an exit in ${this.country}" else ""}")
            val until = System.currentTimeMillis() + OPEN_MS
            while (ready.isEmpty() && !o.cancelled() && queue.isNotEmpty() && System.currentTimeMillis() < until) {
                o.progress(R.string.progress_pool_test, "$tested")
                tested += testBatch()
            }
        }
        if (o.cancelled()) {
            stop()
            throw IOException("cancelled")
        }
        val first = takeNext() ?: run {
            stop()
            if (pin != null) throw IOException("the starred public exit didn't answer through the way in (it may be down now); pick Public exits again for a new one, or try the star later")
            throw IOException("none of the $tested public exits tested answered${if (this.country.isNotEmpty()) " from ${this.country}" else ""}")
        }
        current = first
        val server = ServerSocket(0, 64, InetAddress.getByName("127.0.0.1"))
        front = server
        Thread({ accept(server) }, "pool-front").apply { isDaemon = true }.start()
        Thread({ watch() }, "pool-watch").apply { isDaemon = true }.start()
        refillLater()
        active = this
        say(first)
        // The front port passes bytes on to the exit's own Xray port, which asks for the local password: so does it.
        return Opened(server.localPort, check = { !stopped.get() && current != null }, authed = true) { stop() }
    }

    fun stop() {
        if (!stopped.compareAndSet(false, true)) return
        if (active === this) {
            active = null
            exitLink = null
        }
        runCatching { front?.close() }
        current = null
        ready.clear()
        for (b in batches) b.stop()
        batches.clear()
        pumps.shutdownNow()
        saveSeen()
    }

    /**
     * The user asked for the next exit while on a starred one: the pin is let go (also for later connects),
     * the list is loaded, and the pool goes on as usual.
     */
    private fun unpin() {
        if (!pinned) return
        pinned = false
        Store(context).poolPin = null
        note("Public exits: leaving the starred exit for the list's exits")
        val list = list(entry)
        if (list.isNotEmpty()) synchronized(this) { queue = ArrayDeque(PoolList.order(list, country, seen, java.util.Random())) }
    }

    /** Leaves the exit in use for the next ready one (the cleanest first); `why` goes in the log. */
    fun next(why: String, asked: Boolean = false) {
        if (stopped.get()) return
        if (asked) unpin()
        // While ipcheck.ing is open in Bulldozer (its sign-in spans several pages), the exit stays: a new exit in
        // the middle would mean a new address for the site and its Cloudflare check. Only Next exit moves it then.
        if (!asked && holds.get() > 0) {
            note("Public exits: $why; kept while ipcheck.ing is open (Next exit moves it)")
            return
        }
        // A starred exit that stalls stays: there is no other the user chose. Bulldozer's own check brings
        // the whole connection back if it stays silent, again with the same config.
        if (pinned) {
            note("Public exits: $why; it is the starred exit, so it is kept")
            return
        }
        val old = current
        val fresh = takeNext()
        if (fresh == null) {
            note("Public exits: $why, but no other exit is ready yet; testing more")
            refillNow()
            takeNext()?.let { switchTo(it, old) }
            return
        }
        note("Public exits: $why, so traffic moves to the next exit")
        switchTo(fresh, old)
    }

    private fun switchTo(fresh: Ready, old: Ready?) {
        current = fresh
        old?.let {
            remember(it.candidate.key, PoolList.Seen(false, at = System.currentTimeMillis()))
            it.batch.release()
        }
        say(fresh)
        refillLater()
    }

    private fun say(r: Ready) {
        val rep = r.report
        exitLink = r.candidate.link
        note("Public exits: using ${rep.ip} (${rep.country ?: "?"}${rep.city?.let { ", $it" } ?: ""}; ${rep.org ?: "?"}; score ${rep.score ?: "?"}${if (rep.hosting == true) ", hosting" else ""}${if (rep.proxy == true) ", proxy" else ""}), ${ready.size} more ready")
        exit = rep
        changed?.invoke()
    }

    private fun takeNext(): Ready? = synchronized(ready) {
        val best = PoolList.best(ready.toList(), { it.report.score }, { it.ms }).firstOrNull() ?: return null
        ready.remove(best)
        best
    }

    // ---------- the list ----------

    /** The list: fetched through the way in when the kept one is older than LIST_FRESH_MS, else the kept one, else the one in the app. */
    private fun list(through: Int): List<PoolList.Candidate> {
        val kept = listFile.takeIf { it.exists() }
        var text: String? = null
        if (kept == null || System.currentTimeMillis() - kept.lastModified() > LIST_FRESH_MS) {
            val page = Net.getThroughSocks(through, PoolList.HOST, PoolList.PATH, LIST_FETCH_MS)
            // A fetched list is trusted only when it parses to a real list: a truncated or replaced
            // answer (the way in is itself a free exit) must not wipe out a good kept list.
            val fetched = page?.takeIf { it.ok }?.body?.takeIf { body ->
                val parsed = PoolList.parse(body) { OwnRelay.outbound(it) }.size
                val keptCount = kept?.let { runCatching { PoolList.parse(it.readText()) { link -> OwnRelay.outbound(link) }.size }.getOrNull() } ?: 0
                parsed >= MIN_LIST && (keptCount == 0 || parsed * 4 >= keptCount)
            }
            if (fetched != null) {
                text = fetched
                runCatching { listFile.writeText(text) }
                note("Public exits: got the collector's list through the way in")
            } else {
                note("Public exits: the collector's list didn't come through the way in${if (kept != null) ", so the kept one is used" else ""}")
            }
        }
        if (text == null) text = kept?.let { runCatching { it.readText() }.getOrNull() }
        if (text == null) text = runCatching { context.assets.open("pool/seed.txt").bufferedReader().use { it.readText() } }.getOrNull()?.also { note("Public exits: using the list that came with the app") }
        val list = PoolList.parse(text ?: return emptyList()) { OwnRelay.outbound(it) }
        runCatching { countriesFile.writeText(JSONArray(PoolList.countries(list)).toString()) }
        return list
    }

    // ---------- testing ----------

    /** Tests the next batch from the queue at once; keeps the ones that fit. Returns how many were tested. */
    private fun testBatch(): Int {
        val picked = synchronized(this) { (1..BATCH).mapNotNull { queue.removeFirstOrNull() } }
        if (picked.isEmpty()) return 0
        val ports = picked.map { Programs.freePort() }
        val name = "xray-pool-${RUNS.incrementAndGet()}"
        val log = File(context.cacheDir, "$name.log").also { it.delete() }
        val xray = XrayProcess(context, name)
        // Plain VLESS and Trojan go through a relay inside the same Xray (Xray.needsRelay); its hop goes through the way in too.
        val config = Xray.config(picked.indices.map { Xray.Entry(ports[it], picked[it].outbound, if (Xray.needsRelay(picked[it].outbound)) Programs.freePort() else null) }, LocalSocks.user, LocalSocks.pass, through = entry)
        try {
            xray.start(config, ports[0], log)
        } catch (e: IOException) {
            note("Public exits: Xray didn't take a batch (${e.message?.take(200)})")
            log.delete()
            // One config Xray refuses spoils its batch: test them one by one next time.
            picked.forEach { remember(it.key, PoolList.Seen(false, at = System.currentTimeMillis())) }
            return picked.size
        }
        val batch = Batch(xray, log)
        val results = java.util.concurrent.ConcurrentHashMap<Int, Pair<IpCheck.Report, Int>>()
        val pool = Executors.newFixedThreadPool(minOf(BATCH, 12))
        for (i in picked.indices) pool.execute {
            if (stopped.get()) return@execute
            val began = System.nanoTime()
            val report = IpCheck.check({ url -> Net.urlThroughSocks(ports[i], url, TEST_MS)?.takeIf { it.ok }?.body }, full = false)
            val ms = ((System.nanoTime() - began) / 1_000_000).toInt()
            val now = System.currentTimeMillis()
            if (report == null) {
                remember(picked[i].key, PoolList.Seen(false, at = now))
                return@execute
            }
            remember(picked[i].key, PoolList.Seen(true, report.country, report.score, ms, now, report.ip))
            if (PoolList.fits(report, country)) results[i] = report to ms
        }
        pool.shutdown()
        pool.awaitTermination(TEST_MS + 5_000L, TimeUnit.MILLISECONDS)
        pool.shutdownNow()
        // Exits that leave from an address already in use or ready add nothing.
        val have = (ready.map { it.report.ip } + listOfNotNull(current?.report?.ip)).toMutableSet()
        // Spares from one /24 are one operator's: at most two of them are kept ready together.
        val subnets = (ready.map { it.report.ip } + listOfNotNull(current?.report?.ip))
            .mapNotNull { PoolList.subnetOf(it) }.groupingBy { it }.eachCount().toMutableMap()
        val keep = PoolList.best(results.entries.toList(), { it.value.first.score }, { it.value.second })
            .filter { e ->
                if (!have.add(e.value.first.ip)) return@filter false
                val subnet = PoolList.subnetOf(e.value.first.ip) ?: return@filter true
                val n = subnets[subnet] ?: 0
                if (n >= 2) false else { subnets[subnet] = n + 1; true }
            }
            .take((SPARES + 1 - ready.size).coerceAtLeast(0))
        note("Public exits: ${picked.size} tested, ${results.size} answered${if (country.isNotEmpty()) " from $country" else ""}, ${results.values.count { it.first.clean }} of them not flagged as hosting or proxy")
        if (keep.isEmpty() || stopped.get()) {
            batch.stop()
            return picked.size
        }
        batches += batch
        batch.inUse.set(keep.size)
        for (e in keep) ready += Ready(ports[e.key], picked[e.key], e.value.first, e.value.second, batch)
        saveSeen()
        return picked.size
    }

    private fun refillLater() {
        if (pinned || ready.size >= SPARES || stopped.get() || !refilling.compareAndSet(false, true)) return
        Thread({
            try {
                refillNow()
            } finally {
                refilling.set(false)
            }
        }, "pool-refill").apply { isDaemon = true }.start()
    }

    private fun refillNow() {
        if (pinned) return
        var rounds = 0
        while (ready.size < SPARES && !stopped.get() && queue.isNotEmpty() && rounds++ < 6) testBatch()
        if (queue.isEmpty() && !stopped.get()) {
            // Every config was tried once: start over, in a new random order.
            queue = ArrayDeque(PoolList.order(list(entry), country, seen, java.util.Random()))
        }
    }

    /** Every WATCH_MS, a real request through the exit in use; two in a row without an answer mean it stalled. */
    private fun watch() {
        var misses = 0
        while (!stopped.get()) {
            Programs.pause(WATCH_MS) { stopped.get() }
            val r = current ?: continue
            if (Net.pingThroughSocks(r.port, 8_000) || Net.askThroughSocks(r.port, "www.cloudflare.com", "/cdn-cgi/trace", 8_000) == 200) {
                misses = 0
                continue
            }
            if (current !== r) continue
            if (++misses >= 2) {
                misses = 0
                next("the exit ${r.report.ip} stopped answering")
            }
        }
    }

    // ---------- the front port ----------

    /** Each connection to the front port goes, byte for byte, to the local SOCKS port of the exit in use when it came. */
    private fun accept(server: ServerSocket) {
        while (!stopped.get()) {
            val client = runCatching { server.accept() }.getOrNull() ?: break
            val r = current
            if (r == null) {
                runCatching { client.close() }
                continue
            }
            runCatching {
                pumps.execute {
                    val upstream = Socket()
                    try {
                        upstream.connect(InetSocketAddress("127.0.0.1", r.port), 5_000)
                        upstream.tcpNoDelay = true
                        client.tcpNoDelay = true
                        val back = pumps.submit(Runnable { pipe(upstream, client) })
                        pipe(client, upstream)
                        back.get()
                    } catch (_: Exception) {
                    } finally {
                        runCatching { client.close() }
                        runCatching { upstream.close() }
                    }
                }
            }.onFailure { runCatching { client.close() } }
        }
    }

    private fun pipe(from: Socket, to: Socket) {
        val buf = ByteArray(32 * 1024)
        try {
            val input = from.getInputStream()
            val out = to.getOutputStream()
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
            }
        } catch (_: IOException) {
        } finally {
            runCatching { to.shutdownOutput() }
        }
    }

    // ---------- what was seen ----------

    private fun remember(key: String, s: PoolList.Seen) = synchronized(seen) { seen[key] = s }

    private fun loadSeen() = synchronized(seen) {
        seen.clear()
        runCatching {
            val o = JSONObject(seenFile.readText())
            for (k in o.keys()) {
                val v = o.getJSONObject(k)
                seen[k] = PoolList.Seen(v.optBoolean("ok"), v.optString("c").ifEmpty { null }, if (v.has("s")) v.getInt("s") else null, v.optInt("ms"), v.optLong("at"), v.optString("ip").ifEmpty { null })
            }
        }
    }

    private fun saveSeen() = synchronized(seen) {
        val o = JSONObject()
        seen.entries.sortedByDescending { it.value.at }.take(SEEN_KEPT).forEach { (k, v) ->
            o.put(k, JSONObject().put("ok", v.ok).put("at", v.at).put("ms", v.ms).also { j -> v.country?.let { j.put("c", it) }; v.score?.let { j.put("s", it) }; v.ip?.let { j.put("ip", it) } })
        }
        runCatching { seenFile.writeText(o.toString()) }
    }

    companion object {
        /** The pool in use now, for "Next exit"; and the exit it uses, for the screen. */
        @Volatile
        var active: ExitPool? = null
            private set

        @Volatile
        var exit: IpCheck.Report? = null
            private set

        /** The config of the exit in use, for the star on Home (Favorite); stays on the phone. */
        @Volatile
        var exitLink: String? = null
            private set

        private val holds = AtomicInteger()

        /** Keeps the exit in use (no automatic switch) until the returned function is called; for the ipcheck.ing screen. */
        fun hold(): () -> Unit {
            holds.incrementAndGet()
            val done = AtomicBoolean(false)
            return { if (done.compareAndSet(false, true)) holds.decrementAndGet() }
        }

        /** Whether the pool in use is on a starred exit. */
        val onPinned: Boolean get() = active?.pinned == true

        /** Called when the exit changes, so the screen can show it. */
        @Volatile
        var changed: (() -> Unit)? = null

        /** "Next exit": the pool in use moves to its next ready exit. Takes a while when none is ready; call off the main thread. */
        fun nextExit(): Boolean {
            val p = active ?: return false
            p.next("asked for the next exit", asked = true)
            return true
        }

        /** The countries the last list's flags name, for the Servers page. */
        fun places(context: Context): List<FreePlace> = runCatching {
            val a = JSONArray(File(File(context.filesDir, "pool"), "countries.json").readText())
            (0 until a.length()).map { FreePlace(a.getString(it), a.getString(it), "") }
        }.getOrDefault(emptyList())

        /** Where the list's configs said they were on 2026-12-29, shown until a list has come. */
        val COUNTRIES = listOf("DE", "NL", "US", "GB", "FR", "FI", "SE", "TR", "AE", "CA")

        private const val PIN_TRIES = 2
        private const val BATCH = 24
        private const val SPARES = 4
        private const val TEST_MS = 12_000
        private const val OPEN_MS = 150_000L
        private const val WATCH_MS = 20_000L
        private const val LIST_FRESH_MS = 6 * 3600_000L
        private const val LIST_FETCH_MS = 90_000
        private const val SEEN_KEPT = 4_000
        /** A fetched list with fewer usable configs than this is not a list; the kept one stays. */
        private const val MIN_LIST = 50
        private val RUNS = AtomicInteger()
    }
}
